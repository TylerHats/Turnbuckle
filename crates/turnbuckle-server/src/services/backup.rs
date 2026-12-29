//! AES-256-GCM encrypted backup archives (`.tb-backup.enc` / `.tb-backup.tar.gz`),
//! real SQLite (`VACUUM INTO`) & PostgreSQL (`pg_dump` / `pg_restore`) snapshots,
//! archive verifier, tar-slip/symlink-hardened restore, retention pruning,
//! and S3 SigV4 / SFTP off-box encrypted backup sync.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};
use turnbuckle_crypto::sha256_hex;
use turnbuckle_db::BackupHistoryRecord;
use uuid::Uuid;

use crate::state::{AppState, BackupScheduleSettings};

type HmacSha256 = Hmac<Sha256>;
const MAGIC_ENC_V1: &[u8; 8] = b"TBENC001";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub server_version: String,
    pub created_at: String,
    pub db_engine: String,
    pub file_count: usize,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupVerifyReport {
    pub ok: bool,
    pub filename: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub encrypted: bool,
    pub db_header_ok: bool,
    pub db_engine: String,
    pub manifest: BackupManifest,
}

pub async fn create_backup(state: &AppState, trigger_type: &str, encrypt: bool) -> Result<BackupHistoryRecord> {
    fs::create_dir_all(&state.backups_dir)?;
    let tmp_dir = state.data_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)?;
    let work_id = Uuid::new_v4().to_string();
    let is_sqlite = state.db.is_sqlite();
    let db_entry_name = if is_sqlite { "turnbuckle.db" } else { "turnbuckle.pgdump" };
    let db_snap = tmp_dir.join(format!("snap-{work_id}.{ext}", ext = if is_sqlite { "db" } else { "pgdump" }));

    if is_sqlite {
        state.db.snapshot_sqlite_backup(&db_snap).await?;
    } else {
        let out = Command::new("pg_dump")
            .args(["--format=custom", "--no-owner", "--no-privileges", "--file"])
            .arg(&db_snap)
            .arg(&state.db.database_url)
            .output()
            .await
            .context("Failed to execute pg_dump (ensure postgresql-client is installed)")?;
        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr);
            let _ = fs::remove_file(&db_snap);
            bail!("pg_dump failed: {}", err_msg.trim());
        }
    }

    let tar_gz_path = tmp_dir.join(format!("arc-{work_id}.tar.gz"));
    let mut manifest_files = vec![db_entry_name.to_string()];

    {
        let out_file = File::create(&tar_gz_path)?;
        let gz = GzEncoder::new(out_file, Compression::default());
        let mut tar = tar::Builder::new(gz);

        tar.append_path_with_name(&db_snap, db_entry_name)?;

        if state.branding_dir.exists() {
            for entry in fs::read_dir(&state.branding_dir)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        let rel = format!("branding/{name}");
                        tar.append_path_with_name(&p, &rel)?;
                        manifest_files.push(rel);
                    }
                }
            }
        }

        let manifest = BackupManifest {
            version: 1,
            server_version: state.version.clone(),
            created_at: Utc::now().to_rfc3339(),
            db_engine: if is_sqlite { "sqlite" } else { "postgres" }.to_string(),
            file_count: manifest_files.len() + 1,
            files: manifest_files.clone(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "manifest.json", manifest_bytes.as_slice())?;
        let gz_inner = tar.into_inner()?;
        gz_inner.finish()?;
    }

    let raw_archive = fs::read(&tar_gz_path)?;
    let _ = fs::remove_file(&db_snap);
    let _ = fs::remove_file(&tar_gz_path);

    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let ext = if encrypt { "tb-backup.enc" } else { "tb-backup.tar.gz" };
    let filename = format!("turnbuckle-{stamp}-{}.{ext}", &work_id[..8]);
    let dest_path = state.backups_dir.join(&filename);

    let final_bytes = if encrypt {
        let key = state.vault.derive_subkey("backup-archive-v1");
        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| anyhow!("{e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(&Nonce::from(nonce_bytes), raw_archive.as_slice())
            .map_err(|e| anyhow!("Backup encryption failed: {e}"))?;
        let mut out = Vec::with_capacity(8 + 12 + ct.len());
        out.extend_from_slice(MAGIC_ENC_V1);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        out
    } else {
        raw_archive
    };

    fs::write(&dest_path, &final_bytes)?;
    let sha = sha256_hex(&final_bytes);
    let rec = BackupHistoryRecord {
        id: work_id,
        filename: filename.clone(),
        size_bytes: final_bytes.len() as i64,
        sha256: sha,
        encrypted: encrypt,
        trigger_type: trigger_type.to_string(),
        created_at: Utc::now(),
    };
    state.db.insert_backup_history(&rec).await?;

    if let Ok(Some(sched)) = state
        .db
        .get_setting_secret::<BackupScheduleSettings>(&state.vault, "backup_schedule")
        .await
    {
        prune_old_backups(&state.backups_dir, sched.retention_count);
        if sched.offbox_enabled {
            if let Err(e) = upload_backup_offbox(state, &sched, &filename).await {
                warn!("Off-box backup sync failed for {filename}: {e}");
            }
        }
    }

    Ok(rec)
}

fn decrypt_if_needed(state: &AppState, raw: &[u8]) -> Result<(Vec<u8>, bool)> {
    if raw.len() > 20 && &raw[..8] == MAGIC_ENC_V1 {
        let nonce_bytes = &raw[8..20];
        let ct = &raw[20..];
        let key = state.vault.derive_subkey("backup-archive-v1");
        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| anyhow!("{e}"))?;
        let pt = cipher
            .decrypt(&Nonce::from(<[u8; 12]>::try_from(nonce_bytes).map_err(|_| anyhow::anyhow!("Invalid nonce length"))?), ct)
            .map_err(|_| anyhow!("Backup decryption failed (wrong master key or corrupted file)."))?;
        Ok((pt, true))
    } else {
        Ok((raw.to_vec(), false))
    }
}

fn validate_safe_tar_path(p: &Path) -> Result<()> {
    for c in p.components() {
        match c {
            Component::Normal(_) => {}
            _ => bail!("Unsafe path component in archive: {}", p.display()),
        }
    }
    Ok(())
}

pub fn inspect_backup_bytes(state: &AppState, raw: &[u8]) -> Result<BackupManifest> {
    let (tar_gz, _) = decrypt_if_needed(state, raw)?;
    let gz = GzDecoder::new(tar_gz.as_slice());
    let mut archive = tar::Archive::new(gz);
    let mut files = Vec::new();
    let mut parsed_manifest = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            bail!("Symlinks and hard links are forbidden inside Turnbuckle backup archives.");
        }
        let path = entry.path()?.into_owned();
        validate_safe_tar_path(&path)?;
        let name = path.to_string_lossy().to_string();
        if name == "manifest.json" {
            let mut s = String::new();
            entry.read_to_string(&mut s)?;
            parsed_manifest = Some(serde_json::from_str::<BackupManifest>(&s)?);
        } else {
            files.push(name);
        }
    }

    Ok(parsed_manifest.unwrap_or(BackupManifest {
        version: 1,
        server_version: "unknown".to_string(),
        created_at: Utc::now().to_rfc3339(),
        db_engine: "sqlite".to_string(),
        file_count: files.len(),
        files,
    }))
}

pub fn verify_backup_file(state: &AppState, filename: &str) -> Result<BackupVerifyReport> {
    let clean = Path::new(filename)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| anyhow!("Invalid backup filename"))?;
    let target = state.backups_dir.join(&clean);
    let raw = fs::read(&target).with_context(|| format!("Reading backup {clean}"))?;
    let sha256 = sha256_hex(&raw);
    let (tar_gz, encrypted) = decrypt_if_needed(state, &raw)?;
    let manifest = inspect_backup_bytes(state, &raw)?;

    let gz = GzDecoder::new(tar_gz.as_slice());
    let mut archive = tar::Archive::new(gz);
    let mut db_header_ok = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let name = path.to_string_lossy().to_string();
        if name == "turnbuckle.db" || name == "turnbuckle.pgdump" {
            let mut head = [0u8; 16];
            let n = entry.read(&mut head)?;
            db_header_ok = (name == "turnbuckle.db" && n >= 16 && &head[..16] == b"SQLite format 3\0")
                || (name == "turnbuckle.pgdump" && n >= 5 && &head[..5] == b"PGDMP");
        }
    }

    Ok(BackupVerifyReport {
        ok: db_header_ok,
        filename: clean,
        size_bytes: raw.len(),
        sha256,
        encrypted,
        db_header_ok,
        db_engine: manifest.db_engine.clone(),
        manifest,
    })
}

pub async fn restore_backup_async(state: &AppState, raw: &[u8]) -> Result<BackupManifest> {
    let manifest = inspect_backup_bytes(state, raw)?;
    let (tar_gz, _) = decrypt_if_needed(state, raw)?;
    let gz = GzDecoder::new(tar_gz.as_slice());
    let mut archive = tar::Archive::new(gz);
    let staging = state.data_dir.join("restore-staging");
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            bail!("Refusing symlink/hardlink in restore archive.");
        }
        let path = entry.path()?.into_owned();
        validate_safe_tar_path(&path)?;
        let fname = path.to_string_lossy().to_string();
        if fname == "turnbuckle.db" || fname == "turnbuckle.pgdump" {
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            fs::write(staging.join(&fname), &data)?;
        } else if path.starts_with("branding") && etype.is_file() {
            if let Some(bf) = path.file_name() {
                fs::create_dir_all(&state.branding_dir)?;
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                fs::write(state.branding_dir.join(bf), &data)?;
            }
        }
    }

    let staged_sqlite = staging.join("turnbuckle.db");
    let staged_pg = staging.join("turnbuckle.pgdump");
    if state.db.is_sqlite() {
        if !staged_sqlite.exists() {
            let _ = fs::remove_dir_all(&staging);
            bail!("Backup archive does not contain a SQLite snapshot.");
        }
        let target_db = state.data_dir.join("turnbuckle.db");
        let bak_db = state.data_dir.join("turnbuckle.db.pre-restore");
        if target_db.exists() {
            fs::copy(&target_db, &bak_db)?;
        }
        fs::copy(&staged_sqlite, &target_db)?;
    } else {
        if !staged_pg.exists() {
            let _ = fs::remove_dir_all(&staging);
            bail!("Backup archive does not contain a PostgreSQL dump.");
        }
        let out = Command::new("pg_restore")
            .args(["--clean", "--if-exists", "--no-owner", "--no-privileges", "--dbname"])
            .arg(&state.db.database_url)
            .arg(&staged_pg)
            .output()
            .await
            .context("Failed to execute pg_restore (ensure postgresql-client is installed)")?;
        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr);
            let _ = fs::remove_dir_all(&staging);
            bail!("pg_restore failed: {}", err_msg.trim());
        }
    }

    let _ = fs::remove_dir_all(&staging);
    Ok(manifest)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub async fn upload_backup_offbox(
    state: &AppState,
    cfg: &BackupScheduleSettings,
    filename: &str,
) -> Result<String> {
    let clean = Path::new(filename)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| anyhow!("Invalid backup filename"))?;
    let local_path = state.backups_dir.join(&clean);
    if !local_path.is_file() {
        bail!("Local backup file {clean} not found");
    }

    match cfg.offbox_provider.trim().to_lowercase().as_str() {
        "s3" => {
            if cfg.s3_endpoint.trim().is_empty()
                || cfg.s3_bucket.trim().is_empty()
                || cfg.s3_access_key.trim().is_empty()
                || cfg.s3_secret_key.trim().is_empty()
            {
                bail!("Incomplete S3 off-box backup settings");
            }
            let body = fs::read(&local_path)?;
            let payload_hash = sha256_hex(&body);
            let endpoint = cfg.s3_endpoint.trim().trim_end_matches('/');
            let parsed_ep = url::Url::parse(endpoint).context("Invalid S3 endpoint URL")?;
            let host_hdr = parsed_ep
                .port()
                .map(|p| format!("{}:{}", parsed_ep.host_str().unwrap_or(""), p))
                .unwrap_or_else(|| parsed_ep.host_str().unwrap_or("").to_string());
            let prefix = cfg.s3_prefix.trim().trim_matches('/');
            let object_key = if prefix.is_empty() {
                clean.clone()
            } else {
                format!("{prefix}/{clean}")
            };
            let canonical_uri = format!("/{}/{}", cfg.s3_bucket.trim(), object_key);
            let full_url = format!("{endpoint}{canonical_uri}");

            let now = Utc::now();
            let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
            let date_stamp = now.format("%Y%m%d").to_string();
            let region = if cfg.s3_region.trim().is_empty() {
                "us-east-1"
            } else {
                cfg.s3_region.trim()
            };

            let canonical_headers = format!(
                "host:{host_hdr}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
            );
            let signed_headers = "host;x-amz-content-sha256;x-amz-date";
            let canonical_req = format!(
                "PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
            );
            let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
            let scope = format!("{date_stamp}/{region}/s3/aws4_request");
            let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

            let k_date = hmac_sha256(format!("AWS4{}", cfg.s3_secret_key.trim()).as_bytes(), date_stamp.as_bytes());
            let k_region = hmac_sha256(&k_date, region.as_bytes());
            let k_service = hmac_sha256(&k_region, b"s3");
            let k_signing = hmac_sha256(&k_service, b"aws4_request");
            let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
            let auth_hdr = format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
                cfg.s3_access_key.trim()
            );

            let resp = state
                .http_client
                .put(&full_url)
                .header("Host", &host_hdr)
                .header("x-amz-date", &amz_date)
                .header("x-amz-content-sha256", &payload_hash)
                .header("Authorization", &auth_hdr)
                .header("Content-Type", "application/octet-stream")
                .body(body)
                .send()
                .await
                .context("Uploading backup to S3")?;
            if !resp.status().is_success() {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                bail!("S3 upload failed ({status}): {txt}");
            }
            info!("Uploaded encrypted backup {clean} to S3 {full_url}");
            Ok(full_url)
        }
        "sftp" => {
            let sftp_host = cfg.sftp_host.trim();
            let sftp_user = cfg.sftp_user.trim();
            if sftp_host.is_empty() || sftp_user.is_empty() {
                bail!("Incomplete SFTP off-box settings");
            }
            let is_safe_token = |s: &str| {
                !s.starts_with('-')
                    && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '!' | ';' | '|' | '&' | '`' | '$'))
            };
            if !is_safe_token(sftp_host) || !is_safe_token(sftp_user) {
                bail!("Invalid characters in SFTP host or user");
            }
            let remote_dir = cfg.sftp_remote_dir.trim();
            if !remote_dir.is_empty()
                && (remote_dir.starts_with('-')
                    || remote_dir.contains("..")
                    || remote_dir.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '!' | ';' | '|' | '&' | '`' | '$' | '"')))
            {
                bail!("Invalid characters in SFTP remote directory");
            }
            let remote_target = if remote_dir.is_empty() {
                clean.clone()
            } else {
                format!("{}/{}", remote_dir.trim_end_matches('/'), clean)
            };
            let local_str = local_path.to_string_lossy();
            if local_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
                bail!("Invalid local backup path for SFTP batch upload");
            }
            let mut cmd = Command::new("sftp");
            cmd.arg("-o").arg("BatchMode=yes")
                .arg("-o").arg("StrictHostKeyChecking=accept-new")
                .arg("-P").arg(cfg.sftp_port.max(1).to_string());
            if !cfg.sftp_key_path.trim().is_empty() {
                let key_path = Path::new(cfg.sftp_key_path.trim());
                if !key_path.exists()
                    || cfg.sftp_key_path.contains("..")
                    || cfg.sftp_key_path.chars().any(|c| c.is_control())
                {
                    bail!("Invalid SFTP identity key path");
                }
                cmd.arg("-i").arg(key_path);
            }
            cmd.arg("--")
                .arg(format!("{sftp_user}@{sftp_host}"))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());

            let mut child = cmd.spawn().context("Spawning sftp for off-box sync")?;
            if let Some(mut stdin) = child.stdin.take() {
                let batch = format!("put \"{local_str}\" \"{remote_target}\"\n");
                stdin.write_all(batch.as_bytes()).await?;
            }
            let out = child.wait_with_output().await?;
            if !out.status.success() {
                bail!("SFTP upload failed: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            info!("Uploaded encrypted backup {clean} to SFTP {sftp_host}");
            Ok(format!("sftp://{sftp_user}@{sftp_host}/{remote_target}"))
        }
        _ => bail!("Off-box provider not configured"),
    }
}

fn prune_old_backups(dir: &Path, keep: usize) {
    if keep == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            let mtime = meta.modified().ok()?;
            Some((mtime, e.path()))
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}
