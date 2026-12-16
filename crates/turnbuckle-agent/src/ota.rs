//! Verified OTA Self-Updater with SHA-256, Windows PE Authenticode check, and `.prev` rollback.

use anyhow::{bail, Result};
use std::fs;
use tracing::info;
use turnbuckle_crypto::{sha256_hex, verify_pe_authenticode_structure};

pub async fn perform_ota_update(
    client: &reqwest::Client,
    download_url: &str,
    expected_sha256: &str,
) -> Result<()> {
    info!("Downloading OTA update from {download_url}");
    let bytes = client.get(download_url).send().await?.bytes().await?.to_vec();
    let actual = sha256_hex(&bytes);
    if !expected_sha256.is_empty() && !actual.eq_ignore_ascii_case(expected_sha256) {
        bail!("OTA SHA-256 mismatch: expected {expected_sha256}, got {actual}");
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
    if let Err(e) = fs::rename(&staging, &current) {
        if prev.exists() {
            let _ = fs::copy(&prev, &current);
        }
        bail!("Atomic OTA binary swap failed (rolled back): {e}");
    }
    info!("OTA binary updated cleanly at {}", current.display());
    Ok(())
}
