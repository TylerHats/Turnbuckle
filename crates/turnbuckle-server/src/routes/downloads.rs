//! Public endpoint downloads (`/download`) & Admin Pre-Keyed Installer delivery:
//! - Anti-abuse safety nets: IP allowlist/blocklist, sliding-window per-IP rate limits,
//!   global concurrent download cap, self-hosted ALTCHA PoW, Cloudflare Turnstile, Access PIN
//! - Generic installers embed ONLY server URL + branding (zero tenant secrets)
//! - Pre-keyed installers embed single/multi-use user or floating-slot enrollment token
//! - Optional Windows PE Authenticode EV signing via external Signing API before delivery

use axum::{
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use turnbuckle_crypto::{
    issue_altcha_challenge, random_token_urlsafe, sha256_hex, verify_altcha_payload, AltchaPayload,
};

use crate::middleware::extract_client_info;
use crate::services::signing;
use crate::services::updater::slot_filename;
use crate::state::{AppState, DownloadSafetySettings, PendingDownloadTicket, SigningSettings};

const TRAILER_MAGIC: &[u8] = b"\nTURNBUCKLE_CONFIG_V1:";

fn safe_display_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\'' | '"' | '`' | '$' | '\\' | '<' | '>'))
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Turnbuckle".to_string()
    } else {
        trimmed.to_string()
    }
}

fn slug_filename(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(48)
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "Turnbuckle".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Serialize)]
pub struct PublicDownloadMeta {
    pub enabled: bool,
    pub branding: turnbuckle_proto::BrandingConfig,
    pub public_url: String,
    pub require_altcha_pow: bool,
    pub require_turnstile: bool,
    pub turnstile_site_key: String,
    pub require_access_pin: bool,
    pub available_slots: Vec<serde_json::Value>,
}

pub async fn get_public_download_meta(State(state): State<AppState>) -> impl IntoResponse {
    let safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let branding = state.branding.read().await.clone();
    let proxy = state.proxy_settings.read().await.clone();
    let slots = state.db.list_agent_slots().await.unwrap_or_default();
    let slot_items: Vec<_> = slots
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "os": s.os,
                "arch": s.arch,
                "version": s.version,
                "sha256": s.sha256,
                "signed_pe": s.signed_pe,
                "updated_at": s.updated_at
            })
        })
        .collect();

    Json(PublicDownloadMeta {
        enabled: safety.public_downloads_enabled,
        branding,
        public_url: proxy.public_url,
        require_altcha_pow: safety.require_altcha_pow,
        require_turnstile: safety.require_turnstile,
        turnstile_site_key: safety.turnstile_site_key,
        require_access_pin: safety.require_access_pin,
        available_slots: slot_items,
    })
}

pub async fn get_pow_challenge(State(state): State<AppState>) -> impl IntoResponse {
    let safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let challenge = issue_altcha_challenge(&state.vault, safety.altcha_max_number.max(5000), 300);
    Json(challenge)
}

#[derive(Deserialize)]
pub struct AuthorizeDownloadReq {
    pub altcha: Option<AltchaPayload>,
    pub turnstile_token: Option<String>,
    pub access_pin: Option<String>,
}

fn ip_in_list(ip: IpAddr, list: &[String]) -> bool {
    list.iter().any(|entry| {
        entry
            .trim()
            .parse::<IpNet>()
            .map(|n| n.contains(&ip))
            .or_else(|_| entry.trim().parse::<IpAddr>().map(|a| a == ip))
            .unwrap_or(false)
    })
}

pub async fn authorize_public_download(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<AuthorizeDownloadReq>,
) -> impl IntoResponse {
    let safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !safety.public_downloads_enabled {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "public_downloads_disabled"}))).into_response();
    }

    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !safety.ip_allowlist.is_empty() && !ip_in_list(cinfo.ip, &safety.ip_allowlist) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "ip_not_allowlisted"}))).into_response();
    }
    if ip_in_list(cinfo.ip, &safety.ip_blocklist) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "ip_blocked"}))).into_response();
    }

    if !state
        .rate_limiter
        .check_and_record(
            &format!("dl:{}", cinfo.ip),
            safety.rate_limit_per_ip_per_hour.max(1),
            3600,
        )
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"error": "download_rate_limited"}))).into_response();
    }

    if safety.require_access_pin {
        let pin = req.access_pin.as_deref().unwrap_or("");
        if !turnbuckle_crypto::constant_time_eq_str(pin, &safety.access_pin) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "invalid_access_pin"}))).into_response();
        }
    }

    if safety.require_altcha_pow {
        let Some(pow) = req.altcha else {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "pow_required"}))).into_response();
        };
        if let Err(e) = verify_altcha_payload(&state.vault, &pow) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": format!("pow_failed: {e}")}))).into_response();
        }
        // Prevent ALTCHA challenge replay until expiry
        let now = Utc::now();
        let mut spent = state.spent_altcha.write().await;
        spent.retain(|_, exp| *exp > now);
        if spent.contains_key(&pow.challenge) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "pow_already_used"}))).into_response();
        }
        spent.insert(pow.challenge, now + Duration::seconds(360));
    }

    if safety.require_turnstile && !safety.turnstile_secret_key.is_empty() {
        let tok = req.turnstile_token.as_deref().unwrap_or("");
        if tok.is_empty() {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "turnstile_required"}))).into_response();
        }
        let verify_res = state
            .http_client
            .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
            .form(&[
                ("secret", safety.turnstile_secret_key.as_str()),
                ("response", tok),
            ])
            .send()
            .await;
        let ok = match verify_res {
            Ok(r) => r
                .json::<serde_json::Value>()
                .await
                .map(|v| v.get("success").and_then(|s| s.as_bool()) == Some(true))
                .unwrap_or(false),
            Err(_) => false,
        };
        if !ok {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "turnstile_verification_failed"}))).into_response();
        }
    }

    let ticket = random_token_urlsafe(24);
    state.pending_download_tickets.write().await.insert(
        ticket.clone(),
        PendingDownloadTicket {
            ip: cinfo.ip.to_string(),
            expires_at: Utc::now() + Duration::minutes(5),
        },
    );

    Json(serde_json::json!({ "ok": true, "ticket": ticket, "expires_in_secs": 300 })).into_response()
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    pub ticket: Option<String>,
}

async fn build_installer_payload(
    state: &AppState,
    os: &str,
    arch: &str,
    enrollment_token: Option<&str>,
) -> anyhow::Result<(String, Vec<u8>)> {
    let proxy = state.proxy_settings.read().await.clone();
    let branding = state.branding.read().await.clone();
    let clean_os = os.trim().to_lowercase();
    let clean_arch = arch.trim().to_lowercase();

    let cfg_json = serde_json::json!({
        "server_url": proxy.public_url.trim_end_matches('/'),
        "app_name": branding.app_name,
        "primary_color": branding.primary_color,
        "accent_color": branding.accent_color,
        "theme_mode": branding.theme_mode,
        "enrollment_token": enrollment_token,
    });
    let cfg_bytes = serde_json::to_vec(&cfg_json)?;

    // Check if an uploaded/built agent binary slot exists
    let slot_arch = if clean_os == "macos" { "universal" } else { clean_arch.as_str() };
    let slot_file = state
        .agent_slots_dir
        .join(&clean_os)
        .join(slot_arch)
        .join(slot_filename(&clean_os, slot_arch));

    let safe_app = safe_display_name(&branding.app_name);
    let file_slug = slug_filename(&branding.app_name);
    let safe_token = enrollment_token
        .map(|t| {
            t.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect::<String>()
        })
        .unwrap_or_default();

    if slot_file.exists() {
        let mut bin = std::fs::read(&slot_file)?;
        if clean_os == "windows" {
            // Embed trailer config first, then sign with EV signing API if enabled so signature stays valid
            bin.extend_from_slice(TRAILER_MAGIC);
            bin.extend_from_slice(&cfg_bytes);
            if let Ok(Some(sign_cfg)) = state
                .db
                .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
                .await
            {
                if sign_cfg.enabled && sign_cfg.auto_sign_downloads {
                    let fname = format!("{}-{}-{}.exe", file_slug.to_lowercase(), clean_os, clean_arch);
                    if let Ok((signed, _)) = signing::sign_pe_bytes(&sign_cfg, &fname, bin.clone()).await {
                        bin = signed;
                    }
                }
            }
            let out_name = format!("{file_slug}-installer-{clean_os}-{clean_arch}.exe");
            return Ok((out_name, bin));
        }
        if clean_os == "macos" {
            // Never append raw trailer bytes to a signed/structured macOS .pkg XAR archive.
            // Serve a clean .command launcher that writes bootstrap.json, fetches + verifies the .pkg, and installs it.
            let server = proxy.public_url.trim_end_matches('/');
            let pkg_sha = sha256_hex(&bin);
            let pkg_url = if safe_token.is_empty() {
                format!("{server}/api/public/download/raw-pkg/macos/universal")
            } else {
                format!("{server}/api/public/download/raw-pkg/macos/universal?token={safe_token}")
            };
            let tok_arg = if safe_token.is_empty() {
                String::new()
            } else {
                format!(" --token '{safe_token}'")
            };
            let cmd_script = format!(
                "#!/usr/bin/env bash\nset -euo pipefail\n\
                 echo \"Installing {safe_app} macOS agent...\"\n\
                 sudo mkdir -p /etc/turnbuckle\n\
                 sudo tee /etc/turnbuckle/bootstrap.json >/dev/null <<'EOF'\n{}\nEOF\n\
                 sudo chmod 600 /etc/turnbuckle/bootstrap.json\n\
                 PKG_TMP=\"$(mktemp /tmp/turnbuckle-XXXXXX.pkg)\"\n\
                 trap 'rm -f \"$PKG_TMP\"' EXIT\n\
                 curl -fsSL '{pkg_url}' -o \"$PKG_TMP\"\n\
                 echo '{pkg_sha}  '$PKG_TMP | shasum -a 256 -c -\n\
                 sudo installer -pkg \"$PKG_TMP\" -target /\n\
                 /usr/local/bin/turnbuckle-agent enroll --server '{server}'{tok_arg}\n",
                serde_json::to_string_pretty(&cfg_json)?
            );
            return Ok((format!("{file_slug}-install-macos.command"), cmd_script.into_bytes()));
        }
        bin.extend_from_slice(TRAILER_MAGIC);
        bin.extend_from_slice(&cfg_bytes);
        return Ok((slot_filename(&clean_os, &clean_arch), bin));
    }

    // Fallback: generate a clean branded cross-platform bootstrap installer script
    let server = proxy.public_url.trim_end_matches('/');
    let tok_arg = if safe_token.is_empty() {
        String::new()
    } else {
        format!(" --token '{safe_token}'")
    };

    if clean_os == "windows" {
        let ps1 = format!(
            "# {safe_app} Windows Endpoint Bootstrap Installer\n\
             $ErrorActionPreference = 'Stop'\n\
             $ServerUrl = '{server}'\n\
             Write-Host 'Installing {safe_app} agent from' $ServerUrl\n\
             # Upload or sync the signed Windows PE slot binary under System Admin -> Updates to deliver an .exe.\n\
             Write-Host 'Enrollment command: turnbuckle-agent.exe enroll --server' $ServerUrl '{tok_arg}'\n"
        );
        Ok((
            format!("{file_slug}-bootstrap-{clean_arch}.ps1"),
            ps1.into_bytes(),
        ))
    } else {
        let sh = format!(
            "#!/usr/bin/env bash\nset -euo pipefail\n\
             SERVER_URL='{server}'\n\
             echo \"Installing {safe_app} endpoint agent for {clean_os}/{clean_arch}...\"\n\
             mkdir -p /etc/turnbuckle\n\
             cat > /etc/turnbuckle/bootstrap.json <<'EOF'\n{}\nEOF\n\
             chmod 600 /etc/turnbuckle/bootstrap.json\n\
             if command -v turnbuckle-agent >/dev/null 2>&1; then\n\
               turnbuckle-agent enroll --server \"$SERVER_URL\"{tok_arg}\n\
             else\n\
               echo \"Bootstrap config written to /etc/turnbuckle/bootstrap.json. Place turnbuckle-agent binary in /usr/local/bin/turnbuckle-agent.\"\n\
             fi\n",
            serde_json::to_string_pretty(&cfg_json)?
        );
        Ok((
            format!("{}-install-{clean_os}-{clean_arch}.sh", file_slug.to_lowercase()),
            sh.into_bytes(),
        ))
    }
}

#[derive(Deserialize)]
pub struct RawPkgQuery {
    pub token: Option<String>,
}

pub async fn download_raw_macos_pkg(
    State(state): State<AppState>,
    AxumPath((os, arch)): AxumPath<(String, String)>,
    Query(q): Query<RawPkgQuery>,
) -> impl IntoResponse {
    if !os.eq_ignore_ascii_case("macos") {
        return (StatusCode::NOT_FOUND, "Only macOS .pkg downloads are served here").into_response();
    }
    let safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if let Some(tok) = q.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let hash = sha256_hex(tok.as_bytes());
        let valid = match state.db.get_enrollment_token_by_hash(&hash).await {
            Ok(Some(found)) => {
                found.revoked_at.is_none()
                    && found.expires_at.map(|e| e > Utc::now()).unwrap_or(true)
                    && (found.max_uses <= 0 || found.use_count < found.max_uses)
            }
            _ => false,
        };
        if !valid {
            return (StatusCode::NOT_FOUND, "Pre-keyed token invalid").into_response();
        }
    } else if !safety.public_downloads_enabled {
        return (StatusCode::FORBIDDEN, "Public downloads are disabled").into_response();
    }
    let Ok((clean_os, slot_arch)) = crate::state::validate_os_arch(&os, if arch.trim().is_empty() { "universal" } else { arch.trim() }) else {
        return (StatusCode::BAD_REQUEST, "Unsupported OS or architecture").into_response();
    };
    let Ok(_permit) = state.download_semaphore.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many concurrent downloads").into_response();
    };
    let path = state
        .agent_slots_dir
        .join(clean_os)
        .join(slot_arch)
        .join(slot_filename(clean_os, slot_arch));
    match std::fs::read(&path) {
        Ok(bytes) => {
            state.downloads_total.fetch_add(1, Ordering::Relaxed);
            let sha = sha256_hex(&bytes);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", slot_filename("macos", slot_arch))),
                    (header::HeaderName::from_static("x-turnbuckle-sha256"), sha),
                ],
                Body::from(bytes),
            )
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "macOS package slot not uploaded").into_response(),
    }
}

pub async fn download_public_file(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    AxumPath((os, arch)): AxumPath<(String, String)>,
    Query(q): Query<DownloadQuery>,
) -> impl IntoResponse {
    let safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !safety.public_downloads_enabled {
        return (StatusCode::FORBIDDEN, "Public downloads are disabled").into_response();
    }

    let Ok((clean_os, clean_arch)) = crate::state::validate_os_arch(&os, &arch) else {
        return (StatusCode::BAD_REQUEST, "Unsupported OS or architecture").into_response();
    };
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !safety.ip_allowlist.is_empty() && !ip_in_list(cinfo.ip, &safety.ip_allowlist) {
        return (StatusCode::FORBIDDEN, "IP not allowlisted").into_response();
    }
    if ip_in_list(cinfo.ip, &safety.ip_blocklist) {
        return (StatusCode::FORBIDDEN, "IP blocked").into_response();
    }
    let requires_gate = safety.require_altcha_pow || safety.require_turnstile || safety.require_access_pin;
    if !requires_gate
        && !state
            .rate_limiter
            .check_and_record(
                &format!("dl:{}", cinfo.ip),
                safety.rate_limit_per_ip_per_hour.max(1),
                3600,
            )
            .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "Download rate limit exceeded").into_response();
    }
    if requires_gate {
        let Some(ticket) = q.ticket else {
            return (StatusCode::FORBIDDEN, "Missing download authorization ticket").into_response();
        };
        let Some(stored) = state.pending_download_tickets.write().await.remove(&ticket) else {
            return (StatusCode::FORBIDDEN, "Invalid or already used download ticket").into_response();
        };
        if stored.expires_at < Utc::now() || stored.ip != cinfo.ip.to_string() {
            return (StatusCode::FORBIDDEN, "Download ticket expired or IP mismatch").into_response();
        }
    }

    let Ok(_permit) = state.download_semaphore.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many concurrent downloads").into_response();
    };

    match build_installer_payload(&state, clean_os, clean_arch, None).await {
        Ok((fname, bytes)) => {
            state.downloads_total.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{fname}\""),
                    ),
                ],
                Body::from(bytes),
            )
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn download_prekeyed_file(
    State(state): State<AppState>,
    AxumPath((token, os, arch)): AxumPath<(String, String, String)>,
) -> impl IntoResponse {
    let Ok((clean_os, clean_arch)) = crate::state::validate_os_arch(&os, &arch) else {
        return (StatusCode::BAD_REQUEST, "Unsupported OS or architecture").into_response();
    };
    let hash = sha256_hex(token.as_bytes());
    // Indexed lookup (avoids scanning every tenant) without consuming until device actually enrolls
    let sql_ok = match state.db.get_enrollment_token_by_hash(&hash).await {
        Ok(Some(found)) => {
            found.revoked_at.is_none()
                && found.expires_at.map(|e| e > Utc::now()).unwrap_or(true)
                && (found.max_uses <= 0 || found.use_count < found.max_uses)
        }
        _ => false,
    };
    if !sql_ok {
        return (StatusCode::NOT_FOUND, "Pre-keyed enrollment link is invalid, revoked, or exhausted").into_response();
    }

    let Ok(_permit) = state.download_semaphore.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many concurrent downloads").into_response();
    };

    match build_installer_payload(&state, clean_os, clean_arch, Some(&token)).await {
        Ok((fname, bytes)) => {
            state.downloads_total.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{fname}\""),
                    ),
                ],
                Body::from(bytes),
            )
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
