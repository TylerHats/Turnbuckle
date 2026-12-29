//! System Administration routes:
//! - Proxy, Built-in STUN/STUNS/TURN/TURNS & WSS Relay (ports, external Coturn toggle, live self-tests)
//! - Public Download Safety Nets, SMTP (+ Test Email), Windows Code Signing API (+ Test & Test-Sign)
//! - White-Label Branding Studio (colors, name, Light/Dark theme override, logo upload -> auto tray icons)
//! - Cross-Tenant Bridges (temporary TTL or permanent, device or tenant scope)
//! - OIDC Providers, Global RBAC Roles, Encrypted Backups (create/inspect/restore/download)
//! - Dual-Channel Self-Updater (Stable Releases vs Alpha main + Agent Slots + Rollback)
//! - SIEM/Webhooks & Global Hash-Chained Audit Log (Verify + Export)

use axum::{
    body::Body,
    extract::{ConnectInfo, Multipart, Path as AxumPath, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::net::SocketAddr;
use turnbuckle_crypto::{random_token_urlsafe, sha256_hex};
use turnbuckle_db::{CrossTenantBridgeRecord, OidcProviderRecord};
use turnbuckle_proto::{BrandingConfig, ControlWsMessage, Permission, RelayNetworkConfig};
use uuid::Uuid;

use crate::middleware::{authenticate_request, peer_ip_opt, require_admin_step_up};
use crate::services::{alerts, backup, peermap, signing, smtp, updater};
use crate::state::{
    AppState, BackupScheduleSettings, DownloadSafetySettings, ProxySettings, SecuritySettings,
    SiemSettings, SigningSettings, SmtpSettings, UpdaterSettings,
};

pub async fn get_system_overview(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSettingsRead) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let proxy = state.proxy_settings.read().await.clone();
    let relay = state.relay.get_config().await;
    let branding = state.branding.read().await.clone();
    let mut download_safety = state
        .db
        .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !download_safety.access_pin.is_empty() {
        download_safety.access_pin = "••••••••".to_string();
    }
    if !download_safety.turnstile_secret_key.is_empty() {
        download_safety.turnstile_secret_key = "••••••••".to_string();
    }
    let mut security_cfg = state
        .db
        .get_setting_secret::<SecuritySettings>(&state.vault, "security_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !security_cfg.metrics_token.is_empty() {
        security_cfg.metrics_token = "••••••••".to_string();
    }
    let mut smtp_cfg = state
        .db
        .get_setting_secret::<SmtpSettings>(&state.vault, "smtp_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !smtp_cfg.password.is_empty() {
        smtp_cfg.password = "••••••••".to_string();
    }
    let mut sign_cfg = state
        .db
        .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !sign_cfg.api_key.is_empty() {
        sign_cfg.api_key = "••••••••".to_string();
    }
    let mut backup_schedule = state
        .db
        .get_setting_secret::<BackupScheduleSettings>(&state.vault, "backup_schedule")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !backup_schedule.s3_secret_key.is_empty() {
        backup_schedule.s3_secret_key = "••••••••".to_string();
    }
    let updater_cfg = state
        .db
        .get_setting::<UpdaterSettings>("updater_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut siem_cfg = state
        .db
        .get_setting_secret::<SiemSettings>(&state.vault, "siem_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !siem_cfg.webhook_secret.is_empty() {
        siem_cfg.webhook_secret = "••••••••".to_string();
    }

    let ipc_cfg = state.local_ipc.read().await.clone();

    Json(serde_json::json!({
        "version": state.version,
        "proxy": proxy,
        "relay": relay,
        "ipc": ipc_cfg,
        "branding": branding,
        "download_safety": download_safety,
        "smtp": smtp_cfg,
        "signing": sign_cfg,
        "backup_schedule": backup_schedule,
        "updater": updater_cfg,
        "siem": siem_cfg,
        "security": security_cfg,
        "online_agents": state.hub.online_device_ids.read().await.len(),
        "wss_relay_peers": state.relay.wss_hub.active_peer_count().await,
        "ha_cluster": {
            "mode": state.ha_mode,
            "node_id": state.ha_node_id,
            "active": state.ha_mode != "standalone"
        }
    }))
    .into_response()
}

pub async fn update_local_ipc_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<turnbuckle_proto::LocalIpcConfig>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSettingsWrite) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }

    // Validate configuration bounds & paths
    cfg.pipe_name = cfg.pipe_name.trim().to_string();
    if cfg.pipe_name.is_empty()
        || !cfg.pipe_name.starts_with(r"\\.\pipe\")
        || cfg.pipe_name.chars().any(|c| c.is_control())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "pipe_name must start with \\\\.\\pipe\\ and contain no control characters"})),
        )
            .into_response();
    }
    cfg.socket_path = cfg.socket_path.trim().to_string();
    if cfg.socket_path.is_empty()
        || !cfg.socket_path.starts_with('/')
        || cfg.socket_path.contains("..")
        || cfg.socket_path.chars().any(|c| c.is_control())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "socket_path must be an absolute path without '..'"})),
        )
            .into_response();
    }
    cfg.unix_group = cfg.unix_group.trim().to_string();
    if cfg.unix_group.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unix_group must not contain whitespace or control characters"})),
        )
            .into_response();
    }
    cfg.allowed_groups = cfg
        .allowed_groups
        .into_iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty() && !g.chars().any(|c| c.is_control()))
        .collect();
    if cfg.allowed_groups.is_empty() {
        cfg.allowed_groups = vec!["Authenticated Users".to_string()];
    }
    cfg.max_clients = cfg.max_clients.clamp(1, 256);

    let prev = state.local_ipc.read().await.clone();
    cfg.revision = prev.revision.saturating_add(1);

    if let Err(e) = state.db.set_setting("ipc_settings", &cfg).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    *state.local_ipc.write().await = cfg.clone();

    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            None,
            Some(&auth.user.id),
            Some(&auth.user.email),
            "ipc.config_updated",
            "local_ipc",
            Some("v1"),
            &auth.client_ip,
            &serde_json::json!({
                "enabled": cfg.enabled,
                "allow_check_target": cfg.allow_check_target,
                "max_clients": cfg.max_clients,
                "revision": cfg.revision
            }),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }

    // Push effective Local IPC configuration to every connected device (respecting tenant opt-out)
    let tenants = state.db.list_tenants().await.unwrap_or_default();
    let blocked_tenants: std::collections::HashSet<String> = tenants
        .into_iter()
        .filter(|t| !t.modules.local_ipc_allowed)
        .map(|t| t.id)
        .collect();
    let online_ids: Vec<String> = state.hub.online_device_ids.read().await.iter().cloned().collect();
    for dev_id in online_ids {
        let mut eff = cfg.clone();
        if eff.enabled {
            if let Ok(Some(dev)) = state.db.get_device(&dev_id).await {
                if blocked_tenants.contains(&dev.tenant_id) {
                    eff.enabled = false;
                }
            }
        }
        state
            .hub
            .send_to_device(&dev_id, ControlWsMessage::LocalIpcConfigUpdate { ipc: eff })
            .await;
    }

    Json(cfg).into_response()
}

pub async fn update_relay_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<RelayNetworkConfig>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemRelayManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let prev = state.relay.get_config().await;
    cfg.revision = prev.revision + 1;
    if let Err(e) = state.relay.apply_config(cfg.clone()).await {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    let _ = state.db.set_setting("relay_config", &cfg).await;
    state
        .hub
        .broadcast(ControlWsMessage::NetworkConfigUpdate { network: cfg.clone() })
        .await;
    Json(cfg).into_response()
}

pub async fn run_relay_self_tests(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemRelayManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.relay.run_self_tests(state.http_port).await).into_response()
}

pub async fn update_proxy_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(cfg): Json<ProxySettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSettingsWrite) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let _ = state.db.set_setting("proxy_settings", &cfg).await;
    let parsed = crate::state::parse_proxy_nets(&cfg.trusted_proxies);
    *state.proxy_settings.write().await = cfg.clone();
    *state.parsed_trusted_proxies.write().await = parsed;
    Json(cfg).into_response()
}

pub async fn update_download_safety(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<DownloadSafetySettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemDownloadSafetyManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if cfg.access_pin.contains('•') || cfg.turnstile_secret_key.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<DownloadSafetySettings>(&state.vault, "download_safety")
            .await
        {
            if cfg.access_pin.contains('•') {
                cfg.access_pin = prev.access_pin;
            }
            if cfg.turnstile_secret_key.contains('•') {
                cfg.turnstile_secret_key = prev.turnstile_secret_key;
            }
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "download_safety", &cfg)
        .await;
    if !cfg.access_pin.is_empty() {
        cfg.access_pin = "••••••••".to_string();
    }
    if !cfg.turnstile_secret_key.is_empty() {
        cfg.turnstile_secret_key = "••••••••".to_string();
    }
    Json(cfg).into_response()
}

pub async fn update_branding_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<BrandingConfig>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBrandingManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    for link in &cfg.tray_design.custom_links {
        let u = link.url.trim();
        if u.chars().any(|c| c.is_control()) || !(u.starts_with("https://") || u.starts_with("http://")) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "custom_links URLs must use https:// or http://"})),
            )
                .into_response();
        }
    }
    let prev = state.branding.read().await.clone();
    cfg.revision = prev.revision + 1;
    let _ = state.db.set_setting("branding_config", &cfg).await;
    *state.branding.write().await = cfg.clone();
    state
        .hub
        .broadcast(ControlWsMessage::BrandingUpdate { branding: cfg.clone() })
        .await;
    Json(cfg).into_response()
}

pub async fn upload_branding_logo(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBrandingManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }

    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") {
            let Ok(bytes) = field.bytes().await else {
                continue;
            };
            if bytes.len() > 5 * 1024 * 1024 {
                return (StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({"error": "logo_too_large"}))).into_response();
            }
            let Ok(img) = image::load_from_memory(&bytes) else {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_image_format"}))).into_response();
            };
            std::fs::create_dir_all(&state.branding_dir).ok();
            let logo_512 = img.resize(512, 512, image::imageops::FilterType::Lanczos3);
            let _ = logo_512.save(state.branding_dir.join("logo.png"));

            // Generate Light/Dark monochrome tray icons + favicon from uploaded logo
            let tray_src = img.resize(64, 64, image::imageops::FilterType::Lanczos3).to_rgba8();
            let mut tray_light = tray_src.clone();
            let mut tray_dark = tray_src.clone();
            for px in tray_light.pixels_mut() {
                if px[3] > 0 {
                    px[0] = 15;
                    px[1] = 23;
                    px[2] = 42;
                }
            }
            for px in tray_dark.pixels_mut() {
                if px[3] > 0 {
                    px[0] = 248;
                    px[1] = 250;
                    px[2] = 252;
                }
            }
            let _ = tray_light.save(state.branding_dir.join("tray-light.png"));
            let _ = tray_dark.save(state.branding_dir.join("tray-dark.png"));
            let _ = img
                .resize(32, 32, image::imageops::FilterType::Lanczos3)
                .save(state.branding_dir.join("favicon-32.png"));

            let mut brand = state.branding.write().await.clone();
            brand.revision += 1;
            let _ = state.db.set_setting("branding_config", &brand).await;
            *state.branding.write().await = brand.clone();
            state
                .hub
                .broadcast(ControlWsMessage::BrandingUpdate { branding: brand.clone() })
                .await;
            return Json(serde_json::json!({ "ok": true, "branding": brand })).into_response();
        }
    }
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing_file"}))).into_response()
}

pub async fn update_smtp_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<SmtpSettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSmtpManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if cfg.password.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<SmtpSettings>(&state.vault, "smtp_settings")
            .await
        {
            cfg.password = prev.password;
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "smtp_settings", &cfg)
        .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct AdminTestSmtpReq {
    pub recipient: String,
}

pub async fn test_smtp_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<AdminTestSmtpReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSmtpManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let Ok(Some(cfg)) = state
        .db
        .get_setting_secret::<SmtpSettings>(&state.vault, "smtp_settings")
        .await
    else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": "SMTP not configured"}))).into_response();
    };
    match smtp::send_email(&cfg, &req.recipient, "Turnbuckle SMTP Test", "Turnbuckle SMTP delivery verified.").await {
        Ok(_) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))).into_response(),
    }
}

pub async fn update_signing_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<SigningSettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSigningManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if cfg.api_key.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
            .await
        {
            cfg.api_key = prev.api_key;
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "signing_settings", &cfg)
        .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn test_signing_connection_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(override_cfg): Json<Option<SigningSettings>>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSigningManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let mut cfg = override_cfg.unwrap_or_default();
    if cfg.endpoint_url.trim().is_empty() || cfg.api_key.contains('•') {
        if let Ok(Some(stored)) = state
            .db
            .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
            .await
        {
            if cfg.endpoint_url.trim().is_empty() {
                cfg = stored;
            } else if cfg.api_key.contains('•') {
                cfg.api_key = stored.api_key;
            }
        }
    }
    Json(signing::test_connection(&cfg).await).into_response()
}

pub async fn test_signing_sign_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    body: Option<Json<SigningSettings>>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSigningManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let saved = state
        .db
        .get_setting_secret::<SigningSettings>(&state.vault, "signing_settings")
        .await
        .ok()
        .flatten();
    let cfg = match (body, saved) {
        (Some(Json(mut incoming)), Some(prev)) => {
            if incoming.api_key.contains('•') || incoming.api_key.is_empty() {
                incoming.api_key = prev.api_key;
            }
            incoming
        }
        (Some(Json(incoming)), None) => incoming,
        (None, Some(prev)) => prev,
        (None, None) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Signing API not configured"}))).into_response();
        }
    };
    // Try existing Windows slot if present, else return clear message
    let slots = state.db.list_agent_slots().await.unwrap_or_default();
    let Some(win_slot) = slots.into_iter().find(|s| s.os == "windows") else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Upload or build a Windows PE agent slot first to test full Authenticode signing."}))).into_response();
    };
    let Ok(bytes) = std::fs::read(&win_slot.file_path) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Windows slot file missing"}))).into_response();
    };
    match signing::sign_pe_bytes(&cfg, "test-agent.exe", bytes).await {
        Ok((_signed, res)) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"success": false, "error": e.to_string()}))).into_response(),
    }
}

// =============================================================================
// Cross-Tenant Bridges (Temporary TTL or Permanent, Device or Tenant scope)
// =============================================================================

pub async fn list_bridges(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBridgesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    Json(state.db.list_bridges().await.unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct CreateBridgeReq {
    pub name: String,
    pub scope: String, // device | tenant
    pub src_tenant_id: String,
    pub src_device_id: Option<String>,
    pub dst_tenant_id: String,
    pub dst_device_id: Option<String>,
    pub bidirectional: bool,
    pub allowed_ports: Option<Vec<String>>,
    /// None = permanent bridge; Some(mins) = temporary TTL bridge
    pub duration_minutes: Option<i64>,
}

pub async fn create_bridge(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateBridgeReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBridgesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let rec = CrossTenantBridgeRecord {
        id: Uuid::new_v4().to_string(),
        name: req.name,
        scope: req.scope,
        src_tenant_id: req.src_tenant_id.clone(),
        src_device_id: req.src_device_id.filter(|s| !s.is_empty()),
        dst_tenant_id: req.dst_tenant_id.clone(),
        dst_device_id: req.dst_device_id.filter(|s| !s.is_empty()),
        bidirectional: req.bidirectional,
        allowed_ports: req.allowed_ports.unwrap_or_else(|| vec!["*".to_string()]),
        expires_at: req.duration_minutes.map(|m| Utc::now() + Duration::minutes(m)),
        enabled: true,
        created_by: auth.user.id.clone(),
        created_at: Utc::now(),
    };
    let _ = state.db.create_bridge(&rec).await;
    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            None,
            Some(&auth.user.id),
            Some(&auth.user.email),
            "bridge.created",
            "cross_tenant_bridge",
            Some(&rec.id),
            &auth.client_ip,
            &serde_json::json!({"src": rec.src_tenant_id, "dst": rec.dst_tenant_id, "expires_at": rec.expires_at}),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }
    peermap::push_tenant_peer_maps(&state, &rec.src_tenant_id).await;
    peermap::push_tenant_peer_maps(&state, &rec.dst_tenant_id).await;
    Json(rec).into_response()
}

pub async fn delete_bridge(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(bridge_id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBridgesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let existing = state.db.list_bridges().await.unwrap_or_default();
    let _ = state.db.delete_bridge(&bridge_id).await;
    if let Some(b) = existing.into_iter().find(|x| x.id == bridge_id) {
        peermap::push_tenant_peer_maps(&state, &b.src_tenant_id).await;
        peermap::push_tenant_peer_maps(&state, &b.dst_tenant_id).await;
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

// =============================================================================
// OIDC Providers, Global Roles, SIEM, Backups, Dual-Channel Updater, Audit
// =============================================================================

pub async fn list_oidc_providers_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let list: Vec<serde_json::Value> = state
        .db
        .list_oidc_providers()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "name": p.name,
                "issuer_url": p.issuer_url,
                "client_id": p.client_id,
                "client_secret_configured": !p.client_secret_enc.is_empty(),
                "scopes": p.scopes,
                "group_claim": p.group_claim,
                "admin_group": p.admin_group,
                "tenant_group_map": p.tenant_group_map,
                "require_email_verified": p.require_email_verified,
                "enabled": p.enabled,
                "created_at": p.created_at,
            })
        })
        .collect();
    Json(list).into_response()
}

#[derive(Deserialize)]
pub struct UpsertOidcReq {
    pub id: Option<String>,
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Option<String>,
    pub group_claim: Option<String>,
    pub admin_group: Option<String>,
    pub tenant_group_map: Option<serde_json::Value>,
    pub require_email_verified: bool,
    pub enabled: bool,
}

pub async fn upsert_oidc_provider_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<UpsertOidcReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let id = req.id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let enc_secret = if req.client_secret.contains('•') || req.client_secret.is_empty() {
        state
            .db
            .list_oidc_providers()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|p| p.id == id)
            .map(|p| p.client_secret_enc)
            .unwrap_or_default()
    } else {
        state
            .vault
            .encrypt("oidc-client-secret", &req.client_secret)
            .unwrap_or_default()
    };

    let rec = OidcProviderRecord {
        id,
        name: req.name,
        issuer_url: req.issuer_url,
        client_id: req.client_id,
        client_secret_enc: enc_secret,
        scopes: req.scopes.unwrap_or_else(|| "openid profile email".to_string()),
        group_claim: req.group_claim.unwrap_or_else(|| "groups".to_string()),
        admin_group: req.admin_group.unwrap_or_default(),
        tenant_group_map: req.tenant_group_map.unwrap_or_else(|| serde_json::json!({})),
        require_email_verified: req.require_email_verified,
        enabled: req.enabled,
        created_at: Utc::now(),
    };
    let _ = state.db.upsert_oidc_provider(&rec).await;
    Json(serde_json::json!({
        "id": rec.id,
        "name": rec.name,
        "issuer_url": rec.issuer_url,
        "client_id": rec.client_id,
        "client_secret_configured": !rec.client_secret_enc.is_empty(),
        "scopes": rec.scopes,
        "group_claim": rec.group_claim,
        "admin_group": rec.admin_group,
        "tenant_group_map": rec.tenant_group_map,
        "require_email_verified": rec.require_email_verified,
        "enabled": rec.enabled,
        "created_at": rec.created_at,
    })).into_response()
}

pub async fn delete_oidc_provider_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let _ = state.db.delete_oidc_provider(&id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn list_backups(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_backup_history().await.unwrap_or_default()).into_response()
}

pub async fn trigger_manual_backup(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let sched = state
        .db
        .get_setting_secret::<BackupScheduleSettings>(&state.vault, "backup_schedule")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    match backup::create_backup(&state, "manual", sched.encrypt_archives).await {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn update_backup_schedule(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<BackupScheduleSettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if cfg.s3_secret_key.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<BackupScheduleSettings>(&state.vault, "backup_schedule")
            .await
        {
            cfg.s3_secret_key = prev.s3_secret_key;
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "backup_schedule", &cfg)
        .await;
    if !cfg.s3_secret_key.is_empty() {
        cfg.s3_secret_key = "••••••••".to_string();
    }
    Json(cfg).into_response()
}

pub async fn verify_backup_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(filename): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    match backup::verify_backup_file(&state, &filename) {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": e.to_string()}))).into_response(),
    }
}

pub async fn sync_offbox_backup_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(filename): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let cfg = state
        .db
        .get_setting_secret::<BackupScheduleSettings>(&state.vault, "backup_schedule")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    match backup::upload_backup_offbox(&state, &cfg, &filename).await {
        Ok(dest) => Json(serde_json::json!({ "ok": true, "destination": dest })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": e.to_string()}))).into_response(),
    }
}

pub async fn download_backup_file(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(filename): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let clean = std::path::Path::new(&filename)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let target = state.backups_dir.join(&clean);
    match std::fs::read(&target) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{clean}\"")),
            ],
            Body::from(bytes),
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Backup file not found").into_response(),
    }
}

pub async fn inspect_backup_upload(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") {
            let Ok(bytes) = field.bytes().await else { continue; };
            return match backup::inspect_backup_bytes(&state, &bytes) {
                Ok(m) => Json(m).into_response(),
                Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
            };
        }
    }
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing_file"}))).into_response()
}

pub async fn restore_backup_upload(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemBackupsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") {
            let Ok(bytes) = field.bytes().await else { continue; };
            return match backup::restore_backup_async(&state, &bytes).await {
                Ok(m) => Json(serde_json::json!({ "ok": true, "manifest": m })).into_response(),
                Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
            };
        }
    }
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing_file"}))).into_response()
}

pub async fn check_updates_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(body): Json<Option<serde_json::Value>>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let ch = body
        .as_ref()
        .and_then(|v| v.get("channel"))
        .and_then(|v| v.as_str());
    match updater::check_for_updates(&state, ch).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn update_updater_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(cfg): Json<UpdaterSettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let _ = state.db.set_setting("updater_settings", &cfg).await;
    Json(cfg).into_response()
}

#[derive(Deserialize)]
pub struct SyncUpdatesReq {
    pub os: Option<String>,
}

pub async fn sync_updates_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<Option<SyncUpdatesReq>>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let filter_os = req.as_ref().and_then(|r| r.os.as_deref());
    match updater::sync_release_slots_from_github(&state, filter_os).await {
        Ok(results) => Json(serde_json::json!({ "ok": true, "results": results })).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct PushOtaReq {
    pub mandatory: Option<bool>,
}

pub async fn push_device_ota_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(device_id): AxumPath<String>,
    Json(req): Json<Option<PushOtaReq>>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let mandatory = req.and_then(|r| r.mandatory).unwrap_or(true);
    match updater::push_device_ota_recovery(&state, &device_id, mandatory).await {
        Ok(_) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn update_security_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<SecuritySettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSettingsWrite) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    if cfg.metrics_token.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<SecuritySettings>(&state.vault, "security_settings")
            .await
        {
            cfg.metrics_token = prev.metrics_token;
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "security_settings", &cfg)
        .await;
    if !cfg.metrics_token.is_empty() {
        cfg.metrics_token = "••••••••".to_string();
    }
    Json(cfg).into_response()
}

pub async fn list_scim_tokens_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_scim_tokens().await.unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct CreateScimTokenReq {
    pub name: String,
}

pub async fn create_scim_token_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateScimTokenReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let raw = format!("tbscim_{}", random_token_urlsafe(32));
    let hash = sha256_hex(raw.as_bytes());
    match state.db.create_scim_token(&req.name, &hash, &auth.user.id).await {
        Ok(rec) => Json(serde_json::json!({ "record": rec, "plaintext_token": raw })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn revoke_scim_token_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemOidcManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let _ = state.db.revoke_scim_token(&id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn list_agent_slots_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    Json(state.db.list_agent_slots().await.unwrap_or_default()).into_response()
}

pub async fn upload_agent_slot_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((os, arch)): AxumPath<(String, String)>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let Ok((clean_os, clean_arch)) = crate::state::validate_os_arch(&os, &arch) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "unsupported_os_or_arch"}))).into_response();
    };
    let os = clean_os.to_string();
    let arch = clean_arch.to_string();
    let mut version = state.version.clone();
    let mut channel = "stable".to_string();
    let mut file_bytes = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("version") => {
                if let Ok(t) = field.text().await {
                    if !t.trim().is_empty() {
                        version = t.trim().to_string();
                    }
                }
            }
            Some("channel") => {
                if let Ok(t) = field.text().await {
                    if !t.trim().is_empty() {
                        channel = t.trim().to_string();
                    }
                }
            }
            Some("file") => {
                if let Ok(b) = field.bytes().await {
                    file_bytes = Some(b.to_vec());
                }
            }
            _ => {}
        }
    }

    let Some(bytes) = file_bytes else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing_file"}))).into_response();
    };
    match updater::store_agent_slot_binary(&state, &os, &arch, &channel, &version, bytes).await {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn rollback_agent_slot_admin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((os, arch)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemUpdatesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    let Ok((clean_os, clean_arch)) = crate::state::validate_os_arch(&os, &arch) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "unsupported_os_or_arch"}))).into_response();
    };
    let os = clean_os.to_string();
    let arch = clean_arch.to_string();
    match updater::rollback_agent_slot(&state, &os, &arch, "stable").await {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn update_siem_settings(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(mut cfg): Json<SiemSettings>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemSiemManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if cfg.webhook_secret.contains('•') {
        if let Ok(Some(prev)) = state
            .db
            .get_setting_secret::<SiemSettings>(&state.vault, "siem_settings")
            .await
        {
            cfg.webhook_secret = prev.webhook_secret;
        }
    }
    let _ = state
        .db
        .set_setting_secret(&state.vault, "siem_settings", &cfg)
        .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn list_global_audit_and_verify(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemAuditRead) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let logs = state.db.list_audit_logs(None, 500).await.unwrap_or_default();
    let (chain_valid, verified_count, broken_seq) = state
        .db
        .verify_audit_chain(&state.vault)
        .await
        .unwrap_or((false, 0, None));
    Json(serde_json::json!({
        "chain_valid": chain_valid,
        "verified_count": verified_count,
        "broken_seq": broken_seq,
        "logs": logs
    }))
    .into_response()
}
