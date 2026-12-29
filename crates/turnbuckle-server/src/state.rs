//! Shared server state, configurable system settings structs, live WSS control hub,
//! peer-relay authorization oracle, and sliding-window rate limiter.

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use turnbuckle_crypto::SecretVault;
use turnbuckle_db::Database;
use turnbuckle_proto::{BrandingConfig, ControlWsMessage, LocalIpcConfig};
use turnbuckle_relay::{RelayAuthOracle, RelayManager};
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration, Webauthn, WebauthnBuilder};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub public_url: String,
    pub trusted_proxies: Vec<String>,
    pub behind_reverse_proxy: bool,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            public_url: "http://localhost:8080".to_string(),
            trusted_proxies: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            behind_reverse_proxy: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpSettings {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from_email: String,
    pub from_name: String,
    pub tls_mode: String, // starttls | smtps | none
}

impl Default for SmtpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 587,
            username: String::new(),
            password: String::new(),
            from_email: String::new(),
            from_name: "Turnbuckle VPN".to_string(),
            tls_mode: "starttls".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SigningSettings {
    pub enabled: bool,
    pub endpoint_url: String,
    pub auth_mode: String, // none | bearer | x_api_key | custom_header
    pub api_key: String,
    pub custom_header: String,
    pub timeout_ms: u64,
    pub allow_self_signed: bool,
    pub strict_verify: bool,
    pub auto_sign_downloads: bool,
    pub auto_resign_on_update: bool,
    pub allow_loopback: bool,
}

impl Default for SigningSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_url: String::new(),
            auth_mode: "none".to_string(),
            api_key: String::new(),
            custom_header: "X-API-Key".to_string(),
            timeout_ms: 45_000,
            allow_self_signed: false,
            strict_verify: true,
            auto_sign_downloads: true,
            auto_resign_on_update: true,
            allow_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DownloadSafetySettings {
    pub public_downloads_enabled: bool,
    pub rate_limit_per_ip_per_hour: u32,
    pub global_max_concurrent_streams: usize,
    pub require_altcha_pow: bool,
    pub altcha_max_number: u64,
    pub require_turnstile: bool,
    pub turnstile_site_key: String,
    pub turnstile_secret_key: String,
    pub require_access_pin: bool,
    pub access_pin: String,
    pub ip_allowlist: Vec<String>,
    pub ip_blocklist: Vec<String>,
}

impl Default for DownloadSafetySettings {
    fn default() -> Self {
        Self {
            public_downloads_enabled: true,
            rate_limit_per_ip_per_hour: 25,
            global_max_concurrent_streams: 20,
            require_altcha_pow: true,
            altcha_max_number: 25_000,
            require_turnstile: false,
            turnstile_site_key: String::new(),
            turnstile_secret_key: String::new(),
            require_access_pin: false,
            access_pin: String::new(),
            ip_allowlist: vec![],
            ip_blocklist: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupScheduleSettings {
    pub enabled: bool,
    pub cron_expr: String, // e.g. "0 0 3 * * *" (daily 03:00)
    pub retention_count: usize,
    pub encrypt_archives: bool,
    pub offbox_enabled: bool,
    pub offbox_provider: String, // none | s3 | sftp
    pub s3_endpoint: String,
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_prefix: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub sftp_host: String,
    pub sftp_port: u16,
    pub sftp_user: String,
    pub sftp_remote_dir: String,
    pub sftp_key_path: String,
}

impl Default for BackupScheduleSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            cron_expr: "0 0 3 * * *".to_string(),
            retention_count: 14,
            encrypt_archives: true,
            offbox_enabled: false,
            offbox_provider: "none".to_string(),
            s3_endpoint: String::new(),
            s3_region: "us-east-1".to_string(),
            s3_bucket: String::new(),
            s3_prefix: "turnbuckle-backups".to_string(),
            s3_access_key: String::new(),
            s3_secret_key: String::new(),
            sftp_host: String::new(),
            sftp_port: 22,
            sftp_user: String::new(),
            sftp_remote_dir: String::new(),
            sftp_key_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdaterSettings {
    pub channel: String, // stable | alpha
    pub github_repo: String,
    pub auto_check_enabled: bool,
    pub auto_sync_windows: bool,
    pub auto_sync_linux: bool,
    pub auto_sync_macos: bool,
    pub auto_push_mandatory_ota: bool,
    pub last_sync_summary: Option<String>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub latest_available_version: Option<String>,
    pub latest_release_notes: Option<String>,
    pub latest_commit_sha: Option<String>,
}

impl Default for UpdaterSettings {
    fn default() -> Self {
        Self {
            channel: "stable".to_string(),
            github_repo: "TylerHats/Turnbuckle".to_string(),
            auto_check_enabled: true,
            auto_sync_windows: false,
            auto_sync_linux: false,
            auto_sync_macos: false,
            auto_push_mandatory_ota: false,
            last_sync_summary: None,
            last_checked_at: None,
            latest_available_version: None,
            latest_release_notes: None,
            latest_commit_sha: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettings {
    pub require_admin_step_up_mfa: bool,
    pub step_up_window_secs: u64,
    pub metrics_token: String,
    pub allow_tokenless_enrollment: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            require_admin_step_up_mfa: false,
            step_up_window_secs: 600,
            metrics_token: String::new(),
            allow_tokenless_enrollment: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiemSettings {
    pub webhook_enabled: bool,
    pub webhook_url: String,
    pub webhook_format: String, // json | cef | slack | teams | discord
    pub webhook_secret: String,
    pub smtp_alerts_enabled: bool,
    pub smtp_alert_recipients: Vec<String>,
    pub alert_events: Vec<String>,
}

impl Default for SiemSettings {
    fn default() -> Self {
        Self {
            webhook_enabled: false,
            webhook_url: String::new(),
            webhook_format: "json".to_string(),
            webhook_secret: String::new(),
            smtp_alerts_enabled: false,
            smtp_alert_recipients: vec![],
            alert_events: vec![
                "auth.login_failed".to_string(),
                "device.enrolled".to_string(),
                "bridge.created".to_string(),
                "jit.requested".to_string(),
            ],
        }
    }
}

#[derive(Clone)]
pub struct HaClusterOutbound {
    pub target_device_ids: Option<Vec<String>>,
    pub msg: ControlWsMessage,
}

/// Validates `os` and `arch` path parameters against strict allowlists to prevent path traversal
/// and shell injection in generated installer scripts.
pub fn validate_os_arch(os: &str, arch: &str) -> Result<(&'static str, &'static str), &'static str> {
    let clean_os = match os.trim().to_ascii_lowercase().as_str() {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "macos",
        _ => return Err("Unsupported OS"),
    };
    let clean_arch = match arch.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => "amd64",
        "arm64" | "aarch64" => "arm64",
        "universal" => "universal",
        _ => return Err("Unsupported architecture"),
    };
    Ok((clean_os, clean_arch))
}

/// Returns true if `ip` is a loopback, link-local, cloud-metadata, multicast, unspecified, or private IP.
pub fn is_restricted_outbound_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_outbound_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Validates an outbound HTTP(S) URL against SSRF (loopback, link-local, metadata, private IPs).
pub fn validate_outbound_url(
    raw: &str,
    allow_loopback: bool,
    allow_http: bool,
) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http => {}
        other => return Err(format!("Disallowed URL scheme: {other}")),
    }
    let host = parsed.host_str().ok_or_else(|| "URL missing host".to_string())?;
    if host.eq_ignore_ascii_case("metadata.google.internal") {
        return Err("Blocked internal metadata host".to_string());
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if allow_loopback && ip.is_loopback() {
            return Ok(parsed);
        }
        if is_restricted_outbound_ip(ip) {
            return Err("Blocked restricted outbound IP address".to_string());
        }
    } else if unbracketed.eq_ignore_ascii_case("localhost") && !allow_loopback {
        return Err("Blocked localhost outbound target".to_string());
    }
    Ok(parsed)
}

/// Live WSS connected device session & relay adjacency table.
#[derive(Default)]
pub struct ControlHub {
    pub agent_senders: RwLock<HashMap<String, (uuid::Uuid, mpsc::Sender<ControlWsMessage>)>>,
    /// Map of src_wg_pubkey_bytes -> set of authorized dst_wg_pubkey_bytes (sync RwLock for lock-free reads in oracle).
    pub relay_adjacency: std::sync::RwLock<HashMap<[u8; 32], HashSet<[u8; 32]>>>,
    pub online_device_ids: RwLock<HashSet<String>>,
    pub ha_bus: RwLock<Option<mpsc::UnboundedSender<HaClusterOutbound>>>,
}

impl ControlHub {
    pub async fn set_ha_sender(&self, tx: mpsc::UnboundedSender<HaClusterOutbound>) {
        *self.ha_bus.write().await = Some(tx);
    }

    pub async fn local_send_to_device(&self, device_id: &str, msg: ControlWsMessage) {
        let sender = self
            .agent_senders
            .read()
            .await
            .get(device_id)
            .map(|(_, tx)| tx.clone());
        if let Some(tx) = sender {
            let _ = tx.try_send(msg);
        }
    }

    pub async fn local_send_to_devices(&self, device_ids: &[String], msg: ControlWsMessage) {
        let guard = self.agent_senders.read().await;
        for id in device_ids {
            if let Some((_, tx)) = guard.get(id) {
                let _ = tx.try_send(msg.clone());
            }
        }
    }

    pub async fn local_broadcast(&self, msg: ControlWsMessage) {
        let senders: Vec<_> = self
            .agent_senders
            .read()
            .await
            .values()
            .map(|(_, tx)| tx.clone())
            .collect();
        for tx in senders {
            let _ = tx.try_send(msg.clone());
        }
    }

    pub async fn register_agent(&self, device_id: String, conn_id: uuid::Uuid, tx: mpsc::Sender<ControlWsMessage>) {
        self.agent_senders
            .write()
            .await
            .insert(device_id.clone(), (conn_id, tx));
        self.online_device_ids.write().await.insert(device_id);
    }

    pub async fn unregister_agent(&self, device_id: &str, conn_id: uuid::Uuid) -> bool {
        let mut senders = self.agent_senders.write().await;
        if senders.get(device_id).map(|(id, _)| *id) == Some(conn_id) {
            senders.remove(device_id);
            self.online_device_ids.write().await.remove(device_id);
            return true;
        }
        false
    }

    pub async fn force_disconnect_agent(&self, device_id: &str) {
        self.agent_senders.write().await.remove(device_id);
        self.online_device_ids.write().await.remove(device_id);
    }

    pub async fn send_to_device(&self, device_id: &str, msg: ControlWsMessage) {
        self.local_send_to_device(device_id, msg.clone()).await;
        if let Some(ha) = self.ha_bus.read().await.as_ref() {
            let _ = ha.send(HaClusterOutbound {
                target_device_ids: Some(vec![device_id.to_string()]),
                msg,
            });
        }
    }

    pub async fn send_to_devices(&self, device_ids: &[String], msg: ControlWsMessage) {
        self.local_send_to_devices(device_ids, msg.clone()).await;
        if !device_ids.is_empty() {
            if let Some(ha) = self.ha_bus.read().await.as_ref() {
                let _ = ha.send(HaClusterOutbound {
                    target_device_ids: Some(device_ids.to_vec()),
                    msg,
                });
            }
        }
    }

    pub async fn broadcast(&self, msg: ControlWsMessage) {
        self.local_broadcast(msg.clone()).await;
        if let Some(ha) = self.ha_bus.read().await.as_ref() {
            let _ = ha.send(HaClusterOutbound {
                target_device_ids: None,
                msg,
            });
        }
    }

    pub async fn online_count(&self) -> usize {
        self.online_device_ids.read().await.len()
    }

    pub async fn set_adjacency(&self, src: [u8; 32], dsts: HashSet<[u8; 32]>) {
        if let Ok(mut guard) = self.relay_adjacency.write() {
            guard.insert(src, dsts);
        }
    }

    pub async fn remove_adjacency(&self, src: &[u8; 32]) {
        if let Ok(mut guard) = self.relay_adjacency.write() {
            guard.remove(src);
        }
    }

    pub async fn is_online(&self, device_id: &str) -> bool {
        self.online_device_ids.read().await.contains(device_id)
    }
}

pub struct ServerRelayOracle {
    hub: Arc<ControlHub>,
}

impl ServerRelayOracle {
    pub fn new(hub: Arc<ControlHub>) -> Self {
        Self { hub }
    }
}

impl RelayAuthOracle for ServerRelayOracle {
    fn can_relay(&self, src: &[u8; 32], dst: &[u8; 32]) -> bool {
        match self.hub.relay_adjacency.read() {
            Ok(guard) => guard.get(src).map(|s| s.contains(dst)).unwrap_or(false),
            Err(poisoned) => poisoned
                .into_inner()
                .get(src)
                .map(|s| s.contains(dst))
                .unwrap_or(false),
        }
    }
}

/// Sliding-window rate limiter keyed by `(bucket, ip)`.
#[derive(Default)]
pub struct RateLimiter {
    buckets: RwLock<HashMap<String, VecDeque<i64>>>,
}

impl RateLimiter {
    pub async fn check_and_record(&self, key: &str, max_hits: u32, window_secs: i64) -> bool {
        let now = Utc::now().timestamp();
        let cutoff = now - window_secs;
        let mut map = self.buckets.write().await;
        // Drop idle keys so unbounded client IPs cannot grow this map forever.
        if map.len() > 4096 {
            let stale_before = now - 3600;
            map.retain(|_, entries| entries.back().copied().unwrap_or(0) >= stale_before);
        }
        let q = map.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_hits as usize {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[derive(Clone)]
pub struct PendingOidcAuth {
    pub provider_id: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub device_auth_user_code: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PendingWebauthnReg {
    pub user_id: String,
    pub label: String,
    pub state: PasskeyRegistration,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PendingWebauthnAuth {
    pub user_id: String,
    pub device_auth_user_code: Option<String>,
    pub state: PasskeyAuthentication,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PendingDownloadTicket {
    pub ip: String,
    pub expires_at: DateTime<Utc>,
}

/// TOTP secret held until the user confirms a code. Starting enrollment must not
/// replace or disable an authenticator that is already on the account.
#[derive(Clone)]
pub struct PendingTotpEnrollment {
    pub secret_enc: String,
    pub recovery_codes_json: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PendingAdoptionToken {
    pub user_id: String,
    pub tenant_id: String,
    pub mfa_verified: bool,
    pub auth_source: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vault: SecretVault,
    pub relay: Arc<RelayManager>,
    pub hub: Arc<ControlHub>,
    pub rate_limiter: Arc<RateLimiter>,
    pub data_dir: PathBuf,
    pub branding_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub agent_slots_dir: PathBuf,
    pub http_port: u16,
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub oobe_completed: Arc<RwLock<bool>>,
    pub oobe_lock: Arc<Mutex<()>>,
    pub oobe_bootstrap_token: Arc<RwLock<Option<String>>>,
    pub proxy_settings: Arc<RwLock<ProxySettings>>,
    pub parsed_trusted_proxies: Arc<RwLock<Vec<IpNet>>>,
    pub branding: Arc<RwLock<BrandingConfig>>,
    pub local_ipc: Arc<RwLock<LocalIpcConfig>>,
    pub download_semaphore: Arc<tokio::sync::Semaphore>,
    pub spent_altcha: Arc<RwLock<HashMap<String, DateTime<Utc>>>>,
    pub totp_last_step: Arc<RwLock<HashMap<String, u64>>>,
    pub pending_oidc: Arc<RwLock<HashMap<String, PendingOidcAuth>>>,
    pub pending_totp: Arc<RwLock<HashMap<String, PendingTotpEnrollment>>>,
    pub pending_webauthn_reg: Arc<RwLock<HashMap<String, PendingWebauthnReg>>>,
    pub pending_webauthn_auth: Arc<RwLock<HashMap<String, PendingWebauthnAuth>>>,
    pub pending_download_tickets: Arc<RwLock<HashMap<String, PendingDownloadTicket>>>,
    pub pending_adoption_tokens: Arc<RwLock<HashMap<String, PendingAdoptionToken>>>,
    pub ha_mode: String,
    pub ha_node_id: String,
    pub ha_redis_url: Option<String>,
    pub http_client: reqwest::Client,
    pub auth_attempts_total: Arc<AtomicU64>,
    pub downloads_total: Arc<AtomicU64>,
}

impl AppState {
    pub async fn reload_runtime_settings(&self) -> anyhow::Result<()> {
        let oobe: bool = self.db.get_setting("oobe_completed").await?.unwrap_or(false);
        *self.oobe_completed.write().await = oobe;

        if let Some(p) = self.db.get_setting::<ProxySettings>("proxy_settings").await? {
            let parsed = parse_proxy_nets(&p.trusted_proxies);
            *self.proxy_settings.write().await = p;
            *self.parsed_trusted_proxies.write().await = parsed;
        } else {
            let def = ProxySettings::default();
            *self.parsed_trusted_proxies.write().await = parse_proxy_nets(&def.trusted_proxies);
        }
        if let Some(b) = self.db.get_setting::<BrandingConfig>("branding_config").await? {
            *self.branding.write().await = b;
        }
        if let Some(ipc) = self.db.get_setting::<LocalIpcConfig>("ipc_settings").await? {
            *self.local_ipc.write().await = ipc;
        }
        Ok(())
    }

    pub async fn build_webauthn(&self) -> anyhow::Result<Webauthn> {
        let proxy = self.proxy_settings.read().await.clone();
        let rp_origin = url::Url::parse(&proxy.public_url)
            .unwrap_or_else(|_| url::Url::parse("http://localhost:8080").unwrap());
        let rp_id = rp_origin
            .host_str()
            .unwrap_or("localhost")
            .to_string();
        let branding = self.branding.read().await;
        let builder = WebauthnBuilder::new(&rp_id, &rp_origin)?
            .rp_name(&branding.app_name);
        Ok(builder.build()?)
    }

    pub async fn trusted_proxy_nets(&self) -> Vec<IpNet> {
        self.parsed_trusted_proxies.read().await.clone()
    }
}

pub fn parse_proxy_nets(raw: &[String]) -> Vec<IpNet> {
    raw.iter()
        .filter_map(|s| {
            s.trim()
                .parse::<IpNet>()
                .ok()
                .or_else(|| s.trim().parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}
