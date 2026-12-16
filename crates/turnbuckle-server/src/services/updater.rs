//! Dual-channel self-updater:
//! - `stable` channel: GitHub Releases API (named releases + release notes + checksums)
//! - `alpha` channel: Latest `main` branch commit
//! Plus per-OS agent binary slots (`windows/amd64`, `linux/amd64`, `linux/arm64`, `macos/universal`)
//! with SHA-256 verification, optional Windows EV auto-re-signing, and `.prev` rollback safety.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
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

    // Notify ONLY connected agents matching this OS/arch about OTA availability
    let mut target_ids = Vec::new();
    if let Ok(devs) = state.db.list_all_devices().await {
        for d in devs {
            let os_match = d.os.eq_ignore_ascii_case(os);
            let arch_match = arch == "universal" || d.arch.eq_ignore_ascii_case(arch);
            if os_match && arch_match && state.hub.is_online(&d.id).await {
                target_ids.push(d.id);
            }
        }
    }
    let proxy = state.proxy_settings.read().await.clone();
    let base = proxy.public_url.trim_end_matches('/');
    let mandatory = state
        .db
        .get_setting::<UpdaterSettings>("updater_settings")
        .await
        .ok()
        .flatten()
        .map(|u| u.auto_push_mandatory_ota)
        .unwrap_or(false);
    let download_url = if os == "macos" {
        format!("{base}/api/public/download/raw-pkg/{os}/{arch}")
    } else {
        format!("{base}/api/public/download/file/{os}/{arch}")
    };
    state
        .hub
        .send_to_devices(
            &target_ids,
            ControlWsMessage::OtaUpdateAvailable {
                version: version.to_string(),
                sha256: sha,
                download_url,
                mandatory,
            },
        )
        .await;

    Ok(rec)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotSyncResult {
    pub os: String,
    pub arch: String,
    pub status: String, // updated | up_to_date | pending_asset | failed
    pub version: String,
    pub detail: String,
}

#[derive(Debug, Deserialize)]
struct GhReleaseAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GhReleasePayload {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GhReleaseAsset>,
}

fn parse_sha256sums(txt: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in txt.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(name)) = (parts.next(), parts.next()) {
            let clean_name = name.trim_start_matches('*');
            let base = clean_name.rsplit('/').next().unwrap_or(clean_name);
            map.insert(base.to_string(), hash.to_lowercase());
        }
    }
    map
}

fn extract_tar_gz_member(tar_gz_bytes: &[u8], member_name: &str) -> Result<Vec<u8>> {
    let gz = GzDecoder::new(tar_gz_bytes);
    let mut archive = tar::Archive::new(gz);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        if path.file_name().and_then(|n| n.to_str()) == Some(member_name) {
            let mut out = Vec::new();
            entry.read_to_end(&mut out)?;
            return Ok(out);
        }
    }
    bail!("Archive does not contain '{member_name}'")
}

pub async fn sync_release_slots_from_github(
    state: &AppState,
    filter_os: Option<&str>,
) -> Result<Vec<SlotSyncResult>> {
    let cfg = state
        .db
        .get_setting::<UpdaterSettings>("updater_settings")
        .await?
        .unwrap_or_default();
    let repo = if cfg.github_repo.trim().is_empty() {
        "TylerHats/Turnbuckle"
    } else {
        cfg.github_repo.trim()
    };
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let resp = state
        .http_client
        .get(&url)
        .header("User-Agent", "Turnbuckle-Updater")
        .send()
        .await
        .context("fetching latest GitHub release")?;
    if !resp.status().is_success() {
        bail!("GitHub Releases API returned HTTP {}", resp.status().as_u16());
    }
    let rel: GhReleasePayload = resp.json().await.context("parsing GitHub release JSON")?;
    sync_release_slots_from_payload(state, &rel, filter_os).await
}

async fn sync_release_slots_from_payload(
    state: &AppState,
    rel: &GhReleasePayload,
    filter_os: Option<&str>,
) -> Result<Vec<SlotSyncResult>> {
    let version = rel.tag_name.trim_start_matches('v').to_string();
    let mut checksums = HashMap::new();
    if let Some(sum_asset) = rel.assets.iter().find(|a| a.name == "SHA256SUMS.txt") {
        if let Ok(r) = state
            .http_client
            .get(&sum_asset.browser_download_url)
            .header("User-Agent", "Turnbuckle-Updater")
            .send()
            .await
        {
            if r.status().is_success() {
                if let Ok(txt) = r.text().await {
                    checksums = parse_sha256sums(&txt);
                }
            }
        }
    }

    let existing = state.db.list_agent_slots().await.unwrap_or_default();
    let targets = [
        ("windows", "amd64", "turnbuckle-agent-windows-amd64.exe", false),
        ("linux", "amd64", "turnbuckle-agent-linux-amd64.tar.gz", true),
        ("linux", "arm64", "turnbuckle-agent-linux-arm64.tar.gz", true),
        ("macos", "universal", ".pkg", false),
    ];

    let mut results = Vec::new();
    for (os, arch, matcher, is_targz) in targets {
        if let Some(f) = filter_os {
            if !f.eq_ignore_ascii_case("all") && !f.eq_ignore_ascii_case(os) {
                continue;
            }
        }
        let asset_opt = if os == "macos" {
            rel.assets
                .iter()
                .find(|a| a.name.ends_with(".pkg") && a.name.contains("universal"))
        } else {
            rel.assets.iter().find(|a| a.name == matcher)
        };
        let Some(asset) = asset_opt else {
            results.push(SlotSyncResult {
                os: os.to_string(),
                arch: arch.to_string(),
                status: "pending_asset".to_string(),
                version: version.clone(),
                detail: format!("Release '{}' asset not yet uploaded for {os}/{arch}; existing slot preserved.", rel.tag_name),
            });
            continue;
        };

        let existing_match = existing
            .iter()
            .find(|s| s.os == os && s.arch == arch && s.version == version);
        if existing_match.is_some() {
            results.push(SlotSyncResult {
                os: os.to_string(),
                arch: arch.to_string(),
                status: "up_to_date".to_string(),
                version: version.clone(),
                detail: "Slot already matches release version.".to_string(),
            });
            continue;
        }

        let dl = match state
            .http_client
            .get(&asset.browser_download_url)
            .header("User-Agent", "Turnbuckle-Updater")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => match r.bytes().await {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    results.push(SlotSyncResult {
                        os: os.to_string(),
                        arch: arch.to_string(),
                        status: "failed".to_string(),
                        version: version.clone(),
                        detail: e.to_string(),
                    });
                    continue;
                }
            },
            Ok(r) => {
                results.push(SlotSyncResult {
                    os: os.to_string(),
                    arch: arch.to_string(),
                    status: "failed".to_string(),
                    version: version.clone(),
                    detail: format!("Asset download HTTP {}", r.status().as_u16()),
                });
                continue;
            }
            Err(e) => {
                results.push(SlotSyncResult {
                    os: os.to_string(),
                    arch: arch.to_string(),
                    status: "failed".to_string(),
                    version: version.clone(),
                    detail: e.to_string(),
                });
                continue;
            }
        };

        if let Some(expected_sha) = checksums.get(&asset.name) {
            let actual_sha = sha256_hex(&dl).to_lowercase();
            if &actual_sha != expected_sha {
                results.push(SlotSyncResult {
                    os: os.to_string(),
                    arch: arch.to_string(),
                    status: "failed".to_string(),
                    version: version.clone(),
                    detail: format!("SHA256 mismatch for {}: expected {expected_sha}, got {actual_sha}", asset.name),
                });
                continue;
            }
        }

        let bin_bytes = if is_targz {
            match extract_tar_gz_member(&dl, "turnbuckle-agent") {
                Ok(b) => b,
                Err(e) => {
                    results.push(SlotSyncResult {
                        os: os.to_string(),
                        arch: arch.to_string(),
                        status: "failed".to_string(),
                        version: version.clone(),
                        detail: e.to_string(),
                    });
                    continue;
                }
            }
        } else {
            dl
        };

        match store_agent_slot_binary(state, os, arch, "stable", &version, bin_bytes).await {
            Ok(rec) => results.push(SlotSyncResult {
                os: os.to_string(),
                arch: arch.to_string(),
                status: "updated".to_string(),
                version: rec.version,
                detail: format!("Synced from {} (sha256: {}...)", asset.name, &rec.sha256[..12]),
            }),
            Err(e) => results.push(SlotSyncResult {
                os: os.to_string(),
                arch: arch.to_string(),
                status: "failed".to_string(),
                version: version.clone(),
                detail: e.to_string(),
            }),
        }
    }

    let mut cfg = state
        .db
        .get_setting::<UpdaterSettings>("updater_settings")
        .await?
        .unwrap_or_default();
    cfg.last_sync_summary = Some(
        results
            .iter()
            .map(|r| format!("{}/{}:{}", r.os, r.arch, r.status))
            .collect::<Vec<_>>()
            .join(", "),
    );
    let _ = state.db.set_setting("updater_settings", &cfg).await;

    Ok(results)
}

pub async fn push_device_ota_recovery(state: &AppState, device_id: &str, mandatory: bool) -> Result<()> {
    let dev = state
        .db
        .get_device(device_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Device not found"))?;
    let target_arch = if dev.os == "macos" { "universal" } else { dev.arch.as_str() };
    let slots = state.db.list_agent_slots().await?;
    let slot = slots
        .into_iter()
        .find(|s| s.os.eq_ignore_ascii_case(&dev.os) && s.arch.eq_ignore_ascii_case(target_arch))
        .ok_or_else(|| anyhow::anyhow!("No binary slot uploaded for {}/{}", dev.os, target_arch))?;
    let proxy = state.proxy_settings.read().await.clone();
    let base = proxy.public_url.trim_end_matches('/');
    let download_url = if dev.os == "macos" {
        format!("{base}/api/public/download/raw-pkg/{}/{}", slot.os, slot.arch)
    } else {
        format!("{base}/api/public/download/file/{}/{}", slot.os, slot.arch)
    };
    state
        .hub
        .send_to_device(
            &dev.id,
            ControlWsMessage::OtaUpdateAvailable {
                version: slot.version,
                sha256: slot.sha256,
                download_url,
                mandatory,
            },
        )
        .await;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn test_release_sync_keeps_existing_macos_slot_when_asset_pending() {
        let tmp = std::env::temp_dir().join(format!("tb-sync-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = crate::ServerConfig {
            bind_addr: "127.0.0.1".into(),
            http_port: 0,
            database_url: None,
            data_dir: tmp.clone(),
            branding_dir: tmp.join("branding"),
            web_dir: tmp.join("web"),
        };
        let state = crate::build_app_state(&cfg).await.unwrap();
        let prior = store_agent_slot_binary(&state, "macos", "universal", "stable", "0.1.0", b"xar!-old-pkg".to_vec())
            .await
            .unwrap();
        assert_eq!(prior.version, "0.1.0");

        // Release v0.2.0 only has no macOS .pkg asset yet
        let rel = GhReleasePayload {
            tag_name: "v0.2.0".to_string(),
            assets: vec![],
        };
        let res = sync_release_slots_from_payload(&state, &rel, Some("macos")).await.unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].os, "macos");
        assert_eq!(res[0].status, "pending_asset");

        let slots = state.db.list_agent_slots().await.unwrap();
        let mac_slot = slots.into_iter().find(|s| s.os == "macos").unwrap();
        assert_eq!(mac_slot.version, "0.1.0");
        assert_eq!(mac_slot.sha256, prior.sha256);

        let sums = parse_sha256sums("deadbeef  dist/turnbuckle-agent-windows-amd64.exe\n");
        assert_eq!(sums.get("turnbuckle-agent-windows-amd64.exe").map(String::as_str), Some("deadbeef"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
