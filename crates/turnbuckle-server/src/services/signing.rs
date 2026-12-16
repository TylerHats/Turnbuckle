//! Windows Code Signing API client matching Vitrine-RMM's EV Code Signing pipeline:
//! multipart `POST /sign` with `file`, configurable Bearer / X-API-Key / Custom Header auth,
//! optional self-signed TLS, strict PE Authenticode PKCS#7 verification, and connection/sign tests.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use turnbuckle_crypto::verify_pe_authenticode_structure;

use crate::state::SigningSettings;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningConnectionTestResult {
    pub reachable: bool,
    pub authenticated: bool,
    pub endpoint: String,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningPipelineResult {
    pub success: bool,
    pub signed_bytes_len: usize,
    pub authenticode_verified: bool,
    pub detail: String,
    pub duration_ms: u64,
}

const FORBIDDEN_CUSTOM_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "authorization",
    "transfer-encoding",
    "connection",
];

pub fn validate_custom_header_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && !FORBIDDEN_CUSTOM_HEADERS.contains(&trimmed.to_ascii_lowercase().as_str())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn validate_signing_url(raw: &str, allow_loopback: bool) -> Result<String> {
    let parsed = url::Url::parse(raw.trim()).context("invalid signing URL")?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        bail!("Signing endpoint must use http:// or https://");
    }
    let host = parsed.host_str().unwrap_or("");
    if !allow_loopback && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
        bail!("Loopback signing URLs are disabled unless allow_loopback is enabled.");
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

fn build_client(cfg: &SigningSettings) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(cfg.timeout_ms.clamp(2_000, 180_000)))
        .danger_accept_invalid_certs(cfg.allow_self_signed)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building signing HTTP client")
}

fn apply_auth(
    mut req: reqwest::RequestBuilder,
    cfg: &SigningSettings,
) -> Result<reqwest::RequestBuilder> {
    if cfg.api_key.trim().is_empty() || cfg.auth_mode == "none" {
        return Ok(req);
    }
    match cfg.auth_mode.as_str() {
        "x_api_key" => req = req.header("X-API-Key", cfg.api_key.trim()),
        "custom_header" => {
            if !validate_custom_header_name(&cfg.custom_header) {
                bail!("Invalid custom signing header name");
            }
            req = req.header(cfg.custom_header.trim(), cfg.api_key.trim());
        }
        _ => req = req.bearer_auth(cfg.api_key.trim()),
    }
    Ok(req)
}

pub async fn test_connection(cfg: &SigningSettings) -> SigningConnectionTestResult {
    let start = Instant::now();
    let normalized = match validate_signing_url(&cfg.endpoint_url, cfg.allow_loopback) {
        Ok(u) => u,
        Err(e) => {
            return SigningConnectionTestResult {
                reachable: false,
                authenticated: false,
                endpoint: cfg.endpoint_url.clone(),
                http_status: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            }
        }
    };

    let health_base = normalized.trim_end_matches("/sign");
    let client = match build_client(cfg) {
        Ok(c) => c,
        Err(e) => {
            return SigningConnectionTestResult {
                reachable: false,
                authenticated: false,
                endpoint: normalized,
                http_status: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            }
        }
    };

    let mut target = format!("{health_base}/health");
    let req = match apply_auth(client.get(&target), cfg) {
        Ok(r) => r,
        Err(e) => {
            return SigningConnectionTestResult {
                reachable: false,
                authenticated: false,
                endpoint: normalized,
                http_status: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            }
        }
    };

    let mut resp = req.send().await;
    if let Ok(ref r) = resp {
        if r.status().as_u16() == 404 || r.status().as_u16() == 405 {
            target = format!("{health_base}/");
            if let Ok(r2) = apply_auth(client.get(&target), cfg) {
                resp = r2.send().await;
            }
        }
    }

    match resp {
        Ok(r) => {
            let code = r.status().as_u16();
            if r.status().is_success() {
                SigningConnectionTestResult {
                    reachable: true,
                    authenticated: true,
                    endpoint: normalized,
                    http_status: Some(code),
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: None,
                }
            } else if code == 401 || code == 403 {
                SigningConnectionTestResult {
                    reachable: true,
                    authenticated: false,
                    endpoint: normalized,
                    http_status: Some(code),
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(format!("Signing server rejected credentials (HTTP {code})")),
                }
            } else {
                SigningConnectionTestResult {
                    reachable: true,
                    authenticated: false,
                    endpoint: normalized,
                    http_status: Some(code),
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(format!("Unexpected HTTP {code} from signing server")),
                }
            }
        }
        Err(e) => SigningConnectionTestResult {
            reachable: false,
            authenticated: false,
            endpoint: normalized,
            http_status: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some(e.to_string()),
        },
    }
}

pub async fn sign_pe_bytes(
    cfg: &SigningSettings,
    filename: &str,
    pe_bytes: Vec<u8>,
) -> Result<(Vec<u8>, SigningPipelineResult)> {
    let start = Instant::now();
    let normalized = validate_signing_url(&cfg.endpoint_url, cfg.allow_loopback)?;
    let target = if normalized.ends_with("/sign") {
        normalized
    } else {
        format!("{normalized}/sign")
    };
    let client = build_client(cfg)?;

    let safe_name: String = filename
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect();
    let batch_id = uuid::Uuid::new_v4().to_string();
    let part = multipart::Part::bytes(pe_bytes)
        .file_name(safe_name.clone())
        .mime_str("application/octet-stream")?;
    let form = multipart::Form::new()
        .part("file", part)
        .text("batch_id", batch_id.clone());

    let req = apply_auth(client.post(&target).multipart(form), cfg)?;
    let resp = req.send().await.context("calling remote code signing API")?;
    let status = resp.status();
    let body = resp.bytes().await?.to_vec();
    if !status.is_success() {
        let preview = String::from_utf8_lossy(&body[..body.len().min(300)]);
        bail!("Code signing API returned HTTP {}: {}", status.as_u16(), preview);
    }

    // Handle JSON status / batch_id / download_url / inline base64 responses
    let mut signed_bytes = if body.first() == Some(&b'{') {
        let val: serde_json::Value = serde_json::from_slice(&body)?;
        if val.get("status").and_then(|v| v.as_str()) == Some("Failed")
            || val.get("success").and_then(|v| v.as_bool()) == Some(false)
        {
            let err_msg = val
                .get("error")
                .or_else(|| val.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("Signing server reported failure.");
            bail!("{err_msg}");
        }
        if let Some(b64) = val
            .get("signed_base64")
            .or_else(|| val.get("file_base64"))
            .or_else(|| val.get("signed_file_b64"))
            .or_else(|| val.get("file_b64"))
            .or_else(|| val.get("data"))
            .and_then(|v| v.as_str())
        {
            B64.decode(b64).context("decoding base64 signed binary")?
        } else {
            let base_root = target.trim_end_matches("/sign");
            let dl_url = if let Some(raw_dl) = val
                .get("download_url")
                .or_else(|| val.get("signed_url"))
                .and_then(|v| v.as_str())
            {
                let base_parsed = url::Url::parse(&format!("{base_root}/"))?;
                let resolved = base_parsed.join(raw_dl.trim())?;
                if resolved.origin() != base_parsed.origin() {
                    bail!("Refusing cross-origin signing download redirect");
                }
                resolved.to_string()
            } else {
                let bid = val
                    .get("batch_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&batch_id);
                format!("{base_root}/download/{bid}")
            };
            let dl_req = apply_auth(client.get(&dl_url), cfg)?;
            let dl_resp = dl_req.send().await.context("fetching signed batch download")?;
            if !dl_resp.status().is_success() {
                bail!("Signing batch download returned HTTP {}", dl_resp.status().as_u16());
            }
            dl_resp.bytes().await?.to_vec()
        }
    } else {
        body
    };

    // Unpack ZIP if the signing server returned a batch ZIP archive (PK\x03\x04)
    if signed_bytes.len() >= 4 && &signed_bytes[..4] == b"PK\x03\x04" {
        use std::io::Read;
        let cursor = std::io::Cursor::new(signed_bytes);
        let mut archive = zip::ZipArchive::new(cursor).context("reading signed ZIP bundle")?;
        let mut extracted = None;
        for i in 0..archive.len() {
            let mut file = archive.by_index(i)?;
            if !file.is_dir() {
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)?;
                extracted = Some(buf);
                break;
            }
        }
        signed_bytes = extracted.context("Signing ZIP archive contained no file")?;
    }

    let pe_check = verify_pe_authenticode_structure(&signed_bytes);
    if cfg.strict_verify && !pe_check.signed {
        bail!("Strict Authenticode verification failed: {}", pe_check.reason);
    }

    let len = signed_bytes.len();
    Ok((
        signed_bytes,
        SigningPipelineResult {
            success: true,
            signed_bytes_len: len,
            authenticode_verified: pe_check.signed,
            detail: pe_check.reason,
            duration_ms: start.elapsed().as_millis() as u64,
        },
    ))
}
