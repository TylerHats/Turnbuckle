//! Agent local configuration, bootstrap trailer extraction, and state persistence.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use turnbuckle_crypto::{generate_wireguard_keypair, random_token_urlsafe};
use turnbuckle_proto::{BrandingConfig, LocalIpcConfig, RelayNetworkConfig, ThemeMode};

const TRAILER_MAGIC: &[u8] = b"\nTURNBUCKLE_CONFIG_V1:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapTrailerConfig {
    pub server_url: String,
    pub app_name: Option<String>,
    pub primary_color: Option<String>,
    pub accent_color: Option<String>,
    pub theme_mode: Option<ThemeMode>,
    pub enrollment_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentStateConfig {
    pub server_url: String,
    pub device_id: Option<String>,
    pub device_secret: Option<String>,
    pub tenant_id: Option<String>,
    pub device_name: String,
    pub wg_private_key_b64: String,
    pub wg_public_key_b64: String,
    pub user_email: Option<String>,
    pub branding: BrandingConfig,
    pub network_config: RelayNetworkConfig,
    pub local_ipc: LocalIpcConfig,
    pub advertised_routes: Vec<String>,
}

impl Default for AgentStateConfig {
    fn default() -> Self {
        let kp = generate_wireguard_keypair();
        let host = sysinfo::System::host_name().unwrap_or_else(|_| "turnbuckle-endpoint".to_string());
        Self {
            server_url: "http://127.0.0.1:8080".to_string(),
            device_id: None,
            device_secret: None,
            tenant_id: None,
            device_name: host,
            wg_private_key_b64: kp.private_key_b64,
            wg_public_key_b64: kp.public_key_b64,
            user_email: None,
            branding: BrandingConfig::default(),
            network_config: RelayNetworkConfig::default(),
            local_ipc: LocalIpcConfig::default(),
            advertised_routes: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcConnectionFile {
    pub port: u16,
    pub token: String,
}

pub fn default_state_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("TURNBUCKLE_AGENT_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join("Turnbuckle");
        }
    }
    if let Some(base) = dirs::data_local_dir() {
        return base.join("turnbuckle");
    }
    PathBuf::from("/etc/turnbuckle")
}

pub fn extract_trailer_from_bytes(buf: &[u8]) -> Option<BootstrapTrailerConfig> {
    let pos = buf
        .windows(TRAILER_MAGIC.len())
        .rposition(|w| w == TRAILER_MAGIC)?;
    let slice = &buf[pos + TRAILER_MAGIC.len()..];
    serde_json::from_slice::<BootstrapTrailerConfig>(slice).ok()
}

pub fn find_bootstrap_config(state_dir: &Path) -> Option<BootstrapTrailerConfig> {
    // 1. Check trailer embedded inside current executable
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(bytes) = fs::read(&exe) {
            if let Some(cfg) = extract_trailer_from_bytes(&bytes) {
                return Some(cfg);
            }
        }
    }
    // 2. Check bootstrap.json in state_dir or /etc/turnbuckle
    for p in [
        state_dir.join("bootstrap.json"),
        PathBuf::from("/etc/turnbuckle/bootstrap.json"),
    ] {
        if let Ok(text) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<BootstrapTrailerConfig>(&text) {
                return Some(cfg);
            }
        }
    }
    None
}

pub fn load_or_init_state(state_dir: &Path) -> Result<AgentStateConfig> {
    fs::create_dir_all(state_dir)?;
    let cfg_path = state_dir.join("agent-state.json");
    if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path).context("reading agent-state.json")?;
        let parsed: AgentStateConfig = serde_json::from_str(&raw)?;
        return Ok(parsed);
    }

    let mut cfg = AgentStateConfig::default();
    if let Some(boot) = find_bootstrap_config(state_dir) {
        cfg.server_url = boot.server_url;
        if let Some(name) = boot.app_name {
            cfg.branding.app_name = name;
        }
        if let Some(p) = boot.primary_color {
            cfg.branding.primary_color = p;
        }
        if let Some(a) = boot.accent_color {
            cfg.branding.accent_color = a;
        }
        if let Some(tm) = boot.theme_mode {
            cfg.branding.theme_mode = tm;
        }
    }
    save_state(state_dir, &cfg)?;
    Ok(cfg)
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(windows)]
    apply_windows_secret_dacl(path);
    Ok(())
}

#[cfg(windows)]
fn apply_windows_secret_dacl(path: &Path) {
    // Restrict secret files (`agent-state.json`, `ipc.json`) to SYSTEM and Built-in Administrators only.
    let path_str = path.to_string_lossy();
    let _ = std::process::Command::new("icacls")
        .args([
            path_str.as_ref(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
        ])
        .output();
}

pub fn save_state(state_dir: &Path, cfg: &AgentStateConfig) -> Result<()> {
    fs::create_dir_all(state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }
    let cfg_path = state_dir.join("agent-state.json");
    write_secret_file(&cfg_path, &serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

pub fn write_ipc_info(state_dir: &Path, port: u16) -> Result<String> {
    fs::create_dir_all(state_dir)?;
    let token = random_token_urlsafe(24);
    let info = IpcConnectionFile { port, token: token.clone() };
    let path = state_dir.join("ipc.json");
    write_secret_file(&path, &serde_json::to_string_pretty(&info)?)?;
    Ok(token)
}
