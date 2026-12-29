//! Verified OTA Self-Updater with strict SHA-256, HTTPS enforcement, size cap,
//! Windows PE Authenticode check, Windows running-exe swap, and `.prev` rollback.

use anyhow::{bail, Result};
use std::fs;
use tracing::info;
use turnbuckle_crypto::{sha256_hex, verify_pe_authenticode_structure};

const MAX_OTA_BYTES: usize = 128 * 1024 * 1024; // 128 MiB

pub async fn perform_ota_update(
    client: &reqwest::Client,
    download_url: &str,
    expected_sha256: &str,
    device_auth: Option<(&str, &str)>,
    server_url: Option<&str>,
) -> Result<()> {
    let trimmed_sha = expected_sha256.trim();
    if trimmed_sha.len() != 64 || !trimmed_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("OTA update rejected: expected_sha256 must be a valid 64-character hex digest");
    }
    let parsed = url::Url::parse(download_url)?;
    let is_loopback = parsed
        .host_str()
        .map(|h| h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]")
        .unwrap_or(false);
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        bail!("OTA update rejected: HTTPS is required (got {})", parsed.scheme());
    }

    info!("Downloading OTA update from {download_url}");
    let mut req = client.get(download_url);
    let same_origin = server_url
        .and_then(|s| url::Url::parse(s).ok())
        .map(|s| s.origin() == parsed.origin())
        .unwrap_or(false);
    if same_origin && parsed.path().starts_with("/api/agent/ota/") {
        if let Some((did, dsec)) = device_auth {
            req = req
                .header("x-device-id", did)
                .header("x-device-secret", dsec);
        }
    }
    let resp = req.send().await?;
    if !resp.status().is_success() {
        bail!("OTA download failed with HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_OTA_BYTES {
            bail!("OTA binary exceeds maximum allowed size ({len} bytes)");
        }
    }
    let bytes = resp.bytes().await?.to_vec();
    if bytes.is_empty() || bytes.len() > MAX_OTA_BYTES {
        bail!("OTA binary size invalid ({} bytes)", bytes.len());
    }
    let actual = sha256_hex(&bytes);
    if !turnbuckle_crypto::constant_time_eq_hex(&actual, &trimmed_sha.to_ascii_lowercase()) {
        bail!("OTA SHA-256 mismatch: expected {trimmed_sha}, got {actual}");
    }

    #[cfg(target_os = "windows")]
    {
        let check = verify_pe_authenticode_structure(&bytes);
        if !check.signed {
            bail!("Refusing unsigned Windows OTA binary: {}", check.reason);
        }
    }
    let _ = verify_pe_authenticode_structure;

    let current = std::env::current_exe()?;
    let staging = current.with_extension("ota.new");
    let prev = current.with_extension("ota.prev");
    fs::write(&staging, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o755));
    }
    if current.exists() {
        let _ = fs::copy(&current, &prev);
    }
    #[cfg(target_os = "windows")]
    {
        // Windows forbids renaming directly over a running .exe; move current aside first.
        let old = current.with_extension("ota.old");
        let _ = fs::remove_file(&old);
        fs::rename(&current, &old)?;
        if let Err(e) = fs::rename(&staging, &current) {
            let _ = fs::rename(&old, &current);
            bail!("Atomic Windows OTA binary swap failed (rolled back): {e}");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&staging, &current) {
            if prev.exists() {
                let _ = fs::copy(&prev, &current);
            }
            bail!("Atomic OTA binary swap failed (rolled back): {e}");
        }
    }
    info!("OTA binary updated cleanly at {}", current.display());
    Ok(())
}
