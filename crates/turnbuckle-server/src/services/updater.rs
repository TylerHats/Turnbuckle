//! Dual-channel self-updater:
//! - `stable` channel: GitHub Releases API (named releases + release notes + checksums)
//! - `alpha` channel: Latest `main` branch commit
//! Plus per-OS agent binary slots (`windows/amd64`, `linux/amd64`, `linux/arm64`, `macos/universal`)
//! with SHA-256 verification, optional Windows EV auto-re-signing, and `.prev` rollback safety.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use turnbuckle_crypto::{sha256_hex, verify_pe_authenticode_structure};
use turnbuckle_db::AgentBinarySlotRecord;
use turnbuckle_proto::ControlWsMessage;

use crate::services::signing;
use crate::state::{AppState, SigningSettings, UpdaterSettings};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResponse {
    pub current_version: String,
    pub channel: String,
    pub update_available: bool,
    pub latest_version: String,
    pub release_notes: String,
    pub commit_sha: Option<String>,
    pub published_at: Option<String>,
    pub release_url: Option<String>,
}

pub async fn check_for_updates(state: &AppState, override_channel: Option<&str>) -> Result<UpdateCheckResponse> {
    let mut cfg = state
        .db
        .get_setting::<UpdaterSettings>("updater_settings")
        .await?
        .unwrap_or_default();
    if let Some(ch) = override_channel {
        cfg.channel = ch.to_string();
    }

    let repo = if cfg.github_repo.trim().is_empty() {
        "TylerHats/Turnbuckle"
    } else {
        cfg.github_repo.trim()
    };

    let result = if cfg.channel == "alpha" {
        let url = format!("https://api.github.com/repos/{repo}/commits/main");
        let resp = state
            .http_client
            .get(&url)
            .header("User-Agent", "Turnbuckle-Updater")
            .send()
            .await
            .context("querying GitHub main branch")?;
        if !resp.status().is_success() {
            bail!("GitHub API returned HTTP {}", resp.status().as_u16());
        }
        let body: serde_json::Value = resp.json().await?;
        let sha = body
            .get("sha")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let short = &sha[..sha.len().min(8)];
        let msg = body
            .pointer("/commit/message")
            .and_then(|v| v.as_str())
            .unwrap_or("Latest main branch build")
            .to_string();
        let date = body
            .pointer("/commit/author/date")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let html_url = body
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let latest_ver = format!("{}-alpha.{short}", state.version);
        UpdateCheckResponse {
            current_version: state.version.clone(),
            channel: "alpha".to_string(),
            update_available: true,
            latest_version: latest_ver,
            release_notes: msg,
            commit_sha: Some(sha),
            published_at: date,
            release_url: html_url,
        }
    } else {
        let url = format!("https://api.github.com/repos/{repo}/releases/latest");
        let resp = state
            .http_client
            .get(&url)
            .header("User-Agent", "Turnbuckle-Updater")
            .send()
            .await
            .context("querying GitHub latest release")?;
        if resp.status().as_u16() == 404 {
            UpdateCheckResponse {
                current_version: state.version.clone(),
                channel: "stable".to_string(),
                update_available: false,
                latest_version: format!("v{}", state.version),
                release_notes: "No published GitHub releases yet; currently running initial build."
                    .to_string(),
                commit_sha: None,
                published_at: None,
                release_url: Some(format!("https://github.com/{repo}/releases")),
            }
        } else if !resp.status().is_success() {
            bail!("GitHub Releases API returned HTTP {}", resp.status().as_u16());
        } else {
            let body: serde_json::Value = resp.json().await?;
            let tag = body
                .get("tag_name")
                .and_then(|v| v.as_str())
                .unwrap_or("v0.1.0")
                .to_string();
            let notes = body
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pub_at = body
                .get("published_at")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let html_url = body
                .get("html_url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let clean_tag = tag.trim_start_matches('v');
            UpdateCheckResponse {
                current_version: state.version.clone(),
                channel: "stable".to_string(),
                update_available: clean_tag != state.version,
                latest_version: tag,
                release_notes: notes,
                commit_sha: None,
                published_at: pub_at,
                release_url: html_url,
            }
        }
    };

    cfg.last_checked_at = Some(Utc::now());
    cfg.latest_available_version = Some(result.latest_version.clone());
    cfg.latest_release_notes = Some(result.release_notes.clone());
    cfg.latest_commit_sha = result.commit_sha.clone();
    state.db.set_setting("updater_settings", &cfg).await?;

    Ok(result)
}

pub fn slot_filename(os: &str, arch: &str) -> String {
    match os {
        "windows" => format!("turnbuckle-agent-{os}-{arch}.exe"),
        "macos" => format!("turnbuckle-agent-{os}-{arch}.pkg"),
        _ => format!("turnbuckle-agent-{os}-{arch}"),
    }
}

pub async fn store_agent_slot_binary(
    state: &AppState,
    os: &str,
    arch: &str,
    channel: &str,
    version: &str,
    mut bytes: Vec<u8>,
) -> Result<AgentBinarySlotRecord> {
    let dir = state.agent_slots_dir.join(os).join(arch);
    fs::create_dir_all(&dir)?;
    let filename = slot_filename(os, arch);
    let active_path: PathBuf = dir.join(&filename);
    let prev_path: PathBuf = dir.join(format!("{filename}.prev"));

    // Auto-sign Windows PE binaries if configured
    let mut signed_pe = false;
    if os == "windows" {
        if let Ok(Some(sign_cfg)) = state
            .db
            .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
            .await
        {
            if sign_cfg.enabled && sign_cfg.auto_resign_on_update {
                if let Ok((signed, _res)) = signing::sign_pe_bytes(&sign_cfg, &filename, bytes.clone()).await {
                    bytes = signed;
                    signed_pe = true;
                }
            }
        }
        if !signed_pe {
            signed_pe = verify_pe_authenticode_structure(&bytes).signed;
        }
    }

    if active_path.exists() {
        let _ = fs::copy(&active_path, &prev_path);
    }
    fs::write(&active_path, &bytes)?;
    let sha = sha256_hex(&bytes);
    let slot_key = format!("{os}:{arch}:{channel}");
    let rec = AgentBinarySlotRecord {
        slot_key,
        os: os.to_string(),
        arch: arch.to_string(),
        channel: channel.to_string(),
        version: version.to_string(),
        sha256: sha.clone(),
        signed_pe,
        file_path: active_path.to_string_lossy().to_string(),
        updated_at: Utc::now(),
    };
    state.db.upsert_agent_slot(&rec).await?;

    // Notify connected agents on matching OS/arch about OTA availability
    let proxy = state.proxy_settings.read().await.clone();
    let base = proxy.public_url.trim_end_matches('/');
    state
        .hub
        .broadcast(ControlWsMessage::OtaUpdateAvailable {
            version: version.to_string(),
            sha256: sha,
            download_url: format!("{base}/api/public/download/file/{os}/{arch}"),
            mandatory: false,
        })
        .await;

    Ok(rec)
}

pub async fn rollback_agent_slot(state: &AppState, os: &str, arch: &str, channel: &str) -> Result<AgentBinarySlotRecord> {
    let dir = state.agent_slots_dir.join(os).join(arch);
    let filename = slot_filename(os, arch);
    let active_path = dir.join(&filename);
    let prev_path = dir.join(format!("{filename}.prev"));
    if !prev_path.exists() {
        bail!("No previous rollback slot exists for {os}/{arch}");
    }
    let prev_bytes = fs::read(&prev_path)?;
    fs::write(&active_path, &prev_bytes)?;
    let sha = sha256_hex(&prev_bytes);
    let signed_pe = if os == "windows" {
        verify_pe_authenticode_structure(&prev_bytes).signed
    } else {
        false
    };
    let rec = AgentBinarySlotRecord {
        slot_key: format!("{os}:{arch}:{channel}"),
        os: os.to_string(),
        arch: arch.to_string(),
        channel: channel.to_string(),
        version: "rollback".to_string(),
        sha256: sha,
        signed_pe,
        file_path: active_path.to_string_lossy().to_string(),
        updated_at: Utc::now(),
    };
    state.db.upsert_agent_slot(&rec).await?;
    Ok(rec)
}
