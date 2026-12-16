//! AES-256-GCM encrypted backup archives (`.tb-backup.gz`), archive inspector,
//! tar-slip/symlink-hardened restore, and scheduled retention pruning.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path};
use turnbuckle_crypto::sha256_hex;
use turnbuckle_db::BackupHistoryRecord;
use uuid::Uuid;

use crate::state::{AppState, BackupScheduleSettings};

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

pub async fn create_backup(state: &AppState, trigger_type: &str, encrypt: bool) -> Result<BackupHistoryRecord> {
    fs::create_dir_all(&state.backups_dir)?;
    let tmp_dir = state.data_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)?;
    let work_id = Uuid::new_v4().to_string();
    let db_snap = tmp_dir.join(format!("snap-{work_id}.db"));

    // 1. WAL-safe SQLite snapshot
    if state.db.is_sqlite() {
        state.db.snapshot_sqlite_backup(&db_snap).await?;
    } else {
        fs::write(&db_snap, b"postgres-logical-backup-placeholder\n")?;
    }

    // 2. Pack tar.gz in memory/temp
    let tar_gz_path = tmp_dir.join(format!("arc-{work_id}.tar.gz"));
    let mut manifest_files = vec!["turnbuckle.db".to_string()];

    {
        let out_file = File::create(&tar_gz_path)?;
        let gz = GzEncoder::new(out_file, Compression::default());
        let mut tar = tar::Builder::new(gz);

        tar.append_path_with_name(&db_snap, "turnbuckle.db")?;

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
            db_engine: if state.db.is_sqlite() { "sqlite" } else { "postgres" }.to_string(),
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
        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), raw_archive.as_slice())
            .map_err(|e| anyhow::anyhow!("Backup encryption failed: {e}"))?;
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
        filename,
        size_bytes: final_bytes.len() as i64,
        sha256: sha,
        encrypted: encrypt,
        trigger_type: trigger_type.to_string(),
        created_at: Utc::now(),
    };
    state.db.insert_backup_history(&rec).await?;

    // Retention pruning
    if let Ok(Some(sched)) = state.db.get_setting::<BackupScheduleSettings>("backup_schedule").await {
        prune_old_backups(&state.backups_dir, sched.retention_count);
    }

    Ok(rec)
}

fn decrypt_if_needed(state: &AppState, raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() > 20 && &raw[..8] == MAGIC_ENC_V1 {
        let nonce_bytes = &raw[8..20];
        let ct = &raw[20..];
        let key = state.vault.derive_subkey("backup-archive-v1");
        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| anyhow::anyhow!("{e}"))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| anyhow::anyhow!("Backup decryption failed (wrong master key or corrupted file)."))?;
        Ok(pt)
    } else {
        Ok(raw.to_vec())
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
    let tar_gz = decrypt_if_needed(state, raw)?;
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

pub fn restore_backup_bytes(state: &AppState, raw: &[u8]) -> Result<BackupManifest> {
    let manifest = inspect_backup_bytes(state, raw)?;
    let tar_gz = decrypt_if_needed(state, raw)?;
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
        if path.to_string_lossy() == "turnbuckle.db" {
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            fs::write(staging.join("turnbuckle.db"), &data)?;
        } else if path.starts_with("branding") && etype.is_file() {
            if let Some(fname) = path.file_name() {
                fs::create_dir_all(&state.branding_dir)?;
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                fs::write(state.branding_dir.join(fname), &data)?;
            }
        }
    }

    let staged_db = staging.join("turnbuckle.db");
    if staged_db.exists() && state.db.is_sqlite() {
        let target_db = state.data_dir.join("turnbuckle.db");
        let bak_db = state.data_dir.join("turnbuckle.db.pre-restore");
        if target_db.exists() {
            fs::copy(&target_db, &bak_db)?;
        }
        fs::copy(&staged_db, &target_db)?;
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(manifest)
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
