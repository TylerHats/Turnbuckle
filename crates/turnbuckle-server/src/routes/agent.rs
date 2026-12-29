//! Agent endpoints:
//! - `GET /api/agent/network-config` (HTTPS port & STUN/TURN/WSS sync)
//! - `GET /api/agent/branding` (white-label sync)
//! - `POST /api/agent/enroll` (generic post-login OR pre-keyed user/floating-slot token)
//! - `POST /api/agent/switch-tenant` (Tray Tenant Switcher)
//! - `GET /ws/agent` (live control WSS + rolling-window activity heartbeats + posture)
//! - `GET /ws/relay` (authenticated WSS WireGuard packet relay)

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{Duration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::net::SocketAddr;
use tokio::sync::mpsc;
use turnbuckle_crypto::{is_valid_wireguard_pubkey, random_token_urlsafe, sha256_hex};
use turnbuckle_db::{DeviceRecord, VpnSessionRecord};
use turnbuckle_proto::{ControlWsMessage, DeviceState, SessionAuthMode};
use uuid::Uuid;

use crate::middleware::extract_client_info;
use crate::services::{alerts, peermap};
use crate::state::AppState;

fn clean_device_name(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "device".to_string()
    } else {
        trimmed.to_string()
    }
}

fn clean_routes(routes: Vec<String>) -> Vec<String> {
    routes
        .into_iter()
        .filter_map(|route| {
            let trimmed = route.trim();
            if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                None
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect()
}

pub async fn effective_local_ipc_for_device(
    state: &AppState,
    dev: &DeviceRecord,
) -> turnbuckle_proto::LocalIpcConfig {
    let mut cfg = state.local_ipc.read().await.clone();
    if !cfg.enabled {
        return cfg;
    }
    if let Ok(Some(tenant)) = state.db.get_tenant(&dev.tenant_id).await {
        if !tenant.modules.local_ipc_allowed {
            cfg.enabled = false;
        }
    }
    cfg
}

pub async fn get_network_config(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let net = state.relay.get_config().await;
    // Never leak admin pipe/group configuration details to unauthenticated or invalidly-authenticated callers
    let mut ipc = turnbuckle_proto::LocalIpcConfig::default();
    if let (Some(did), Some(dsec)) = (
        headers.get("x-device-id").and_then(|v| v.to_str().ok()),
        headers.get("x-device-secret").and_then(|v| v.to_str().ok()),
    ) {
        if let Ok(Some(dev)) = state.db.get_device(did).await {
            if turnbuckle_crypto::constant_time_eq_hex(
                &dev.device_secret_hash,
                &sha256_hex(dsec.as_bytes()),
            ) {
                ipc = effective_local_ipc_for_device(&state, &dev).await;
            }
        }
    }
    Json(serde_json::json!({
        "server_version": state.version,
        "network": net,
        "ipc": ipc
    }))
}

pub async fn build_personalized_branding_for_device(
    state: &AppState,
    dev: &DeviceRecord,
) -> turnbuckle_proto::BrandingConfig {
    let mut b = state.branding.read().await.clone();
    let proxy = state.proxy_settings.read().await.clone();
    let base_url = proxy.public_url.trim_end_matches('/');
    let tenant_name = state
        .db
        .get_tenant(&dev.tenant_id)
        .await
        .ok()
        .flatten()
        .map(|t| t.name)
        .unwrap_or_else(|| "Workspace".to_string());

    let mut user_label = String::from("Unassigned");
    let mut is_admin = false;
    let mut tenant_count = 0usize;

    if let Some(uid) = dev.owner_user_id.as_deref() {
        if let Ok(Some(user)) = state.db.get_user_by_id(uid).await {
            user_label = user.email;
            let memberships = state.db.list_user_memberships(uid).await.unwrap_or_default();
            tenant_count = memberships.len();
            is_admin = user.is_global_admin
                || memberships
                    .iter()
                    .any(|m| m.role_name.to_lowercase().contains("admin"));
        }
    }

    if tenant_count <= 1 {
        b.tray_design.show_tenant_switcher = false;
    }
    b.tray_design.header_template = b
        .tray_design
        .header_template
        .replace("{app_name}", &b.app_name)
        .replace("{tenant}", &tenant_name)
        .replace("{user}", &user_label);
    if is_admin && b.tray_design.show_admin_link_for_admins && !base_url.is_empty() {
        b.tray_design.custom_links.push(turnbuckle_proto::TrayCustomLink {
            label: format!("Admin Console ({})", b.app_name),
            url: base_url.to_string(),
        });
    }
    b
}

pub async fn get_agent_branding(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let (Some(did), Some(dsec)) = (
        headers.get("x-device-id").and_then(|v| v.to_str().ok()),
        headers.get("x-device-secret").and_then(|v| v.to_str().ok()),
    ) {
        if let Ok(Some(dev)) = state.db.get_device(did).await {
            if turnbuckle_crypto::constant_time_eq_hex(
                &dev.device_secret_hash,
                &sha256_hex(dsec.as_bytes()),
            ) {
                return Json(build_personalized_branding_for_device(&state, &dev).await);
            }
        }
    }
    let b = state.branding.read().await.clone();
    Json(b)
}

#[derive(Deserialize)]
pub struct EnrollReq {
    pub name: String,
    pub os: String,
    pub arch: String,
    pub agent_version: Option<String>,
    pub wg_public_key: String,
    pub enrollment_token: Option<String>,
    #[serde(default)]
    pub adoption_token: Option<String>,
    pub advertised_routes: Option<Vec<String>>,
    pub is_exit_node: Option<bool>,
}

pub async fn enroll_device(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<EnrollReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !state
        .rate_limiter
        .check_and_record(&format!("enroll:{}", cinfo.ip), 30, 300)
        .await
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }

    if !is_valid_wireguard_pubkey(&req.wg_public_key) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_wireguard_public_key" })),
        )
            .into_response();
    }

    let device_secret = random_token_urlsafe(32);
    let device_secret_hash = sha256_hex(device_secret.as_bytes());
    let dev_id = Uuid::new_v4().to_string();

    if let Some(raw_tok) = req
        .enrollment_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let tok_hash = sha256_hex(raw_tok.as_bytes());
        let Ok(Some(tok)) = state.db.consume_enrollment_token_by_hash(&tok_hash).await else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "invalid_or_expired_enrollment_token" })),
            )
                .into_response();
        };
        let Ok(Some(tenant)) = state.db.get_tenant(&tok.tenant_id).await else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "tenant_not_found" })),
            )
                .into_response();
        };
        let overlay_ip = match state
            .db
            .allocate_device_ip(&tenant.id, &tenant.overlay_cidr)
            .await
        {
            Ok(ip) => ip,
            Err(e) => {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response()
            }
        };

        // Determine whether this is a Floating Empty User Slot or User-Bound Token
        let dev_state = if tok.bound_user_id.is_none() {
            DeviceState::FloatingUnassigned
        } else if tok.auto_approve || !tenant.session_policy.require_admin_device_approval {
            DeviceState::Active
        } else {
            DeviceState::PendingApproval
        };

        let is_escape = tok.allow_escape
            && req
                .advertised_routes
                .as_ref()
                .map(|v| !v.is_empty())
                .unwrap_or(false);
        let is_exit = tok.allow_exit && req.is_exit_node.unwrap_or(false);

        let dev = DeviceRecord {
            id: dev_id.clone(),
            tenant_id: tenant.id.clone(),
            owner_user_id: tok.bound_user_id.clone(),
            name: clean_device_name(&req.name),
            os: req.os.trim().to_lowercase(),
            arch: req.arch.trim().to_lowercase(),
            agent_version: req
                .agent_version
                .unwrap_or_else(|| state.version.clone()),
            wg_public_key: req.wg_public_key.trim().to_string(),
            overlay_ip: overlay_ip.clone(),
            state: dev_state,
            device_secret_hash,
            is_escape_endpoint: is_escape,
            escape_priority: 100,
            advertised_routes: if is_escape {
                clean_routes(req.advertised_routes.unwrap_or_default())
            } else {
                vec![]
            },
            is_exit_node: is_exit,
            exit_priority: 100,
            selected_exit_node_id: None,
            tags: vec![],
            last_seen_at: Some(Utc::now()),
            last_activity_at: None,
            last_endpoint: None,
            posture_json: None,
            posture_ok: true,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            last_handshake_age_secs: None,
            transport_mode: None,
            last_rtt_ms: None,
            key_rotated_at: Some(Utc::now()),
            created_at: Utc::now(),
        };

        if let Err(e) = state.db.create_device(&dev).await {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }

        // If user-bound and active, create initial VPN session
        if let Some(uid) = &tok.bound_user_id {
            if dev.state == DeviceState::Active {
                let now = Utc::now();
                let idle_exp = match tenant.session_policy.mode {
                    SessionAuthMode::RollingWindow => {
                        Some(now + Duration::seconds(tenant.session_policy.idle_timeout_secs as i64))
                    }
                    _ => None,
                };
                let hard_exp = match tenant.session_policy.mode {
                    SessionAuthMode::AlwaysOn => None,
                    _ => tenant
                        .session_policy
                        .max_lifetime_secs
                        .map(|s| now + Duration::seconds(s as i64)),
                };
                let _ = state
                    .db
                    .upsert_vpn_session(&VpnSessionRecord {
                        id: Uuid::new_v4().to_string(),
                        device_id: dev.id.clone(),
                        user_id: uid.clone(),
                        tenant_id: tenant.id.clone(),
                        auth_method: "prekeyed_token".to_string(),
                        mfa_verified: false,
                        started_at: now,
                        last_activity_at: now,
                        idle_expires_at: idle_exp,
                        hard_expires_at: hard_exp,
                        warned_at: None,
                        revoked_at: None,
                    })
                    .await;
            }
        }

        if let Ok(audit) = state
            .db
            .append_audit(
                &state.vault,
                Some(&tenant.id),
                tok.bound_user_id.as_deref(),
                None,
                "device.enrolled",
                "device",
                Some(&dev.id),
                &cinfo.ip.to_string(),
                &serde_json::json!({ "mode": "prekeyed", "state": dev.state }),
            )
            .await
        {
            alerts::dispatch_audit_alert(state.clone(), audit);
        }

        return Json(serde_json::json!({
            "device_id": dev.id,
            "device_secret": device_secret,
            "tenant_id": tenant.id,
            "overlay_ip": overlay_ip,
            "state": dev.state
        }))
        .into_response();
    }

    // Check adoption_token or SecuritySettings.allow_tokenless_enrollment
    let adopted = if let Some(ad_tok) = req
        .adoption_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut map = state.pending_adoption_tokens.write().await;
        map.remove(ad_tok).filter(|entry| entry.expires_at > Utc::now())
    } else {
        None
    };

    if let Some(adopt) = adopted {
        let Ok(Some(tenant)) = state.db.get_tenant(&adopt.tenant_id).await else {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "tenant_not_found" }))).into_response();
        };
        if tenant.session_policy.require_mfa && !adopt.mfa_verified {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "mfa_required_for_tenant" }))).into_response();
        }
        if tenant.session_policy.require_oidc && adopt.auth_source != "oidc" {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "oidc_required_for_tenant" }))).into_response();
        }
        let overlay_ip = match state.db.allocate_device_ip(&tenant.id, &tenant.overlay_cidr).await {
            Ok(ip) => ip,
            Err(e) => return (StatusCode::CONFLICT, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
        };
        let dev_state = if tenant.session_policy.require_admin_device_approval {
            DeviceState::PendingApproval
        } else {
            DeviceState::Active
        };
        let dev = DeviceRecord {
            id: dev_id.clone(),
            tenant_id: tenant.id.clone(),
            owner_user_id: Some(adopt.user_id.clone()),
            name: clean_device_name(&req.name),
            os: req.os.trim().to_lowercase(),
            arch: req.arch.trim().to_lowercase(),
            agent_version: req.agent_version.unwrap_or_else(|| state.version.clone()),
            wg_public_key: req.wg_public_key.trim().to_string(),
            overlay_ip: overlay_ip.clone(),
            state: dev_state,
            device_secret_hash,
            is_escape_endpoint: false,
            escape_priority: 100,
            advertised_routes: vec![],
            is_exit_node: false,
            exit_priority: 100,
            selected_exit_node_id: None,
            tags: vec![],
            last_seen_at: Some(Utc::now()),
            last_activity_at: Some(Utc::now()),
            last_endpoint: None,
            posture_json: None,
            posture_ok: true,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            last_handshake_age_secs: None,
            transport_mode: None,
            last_rtt_ms: None,
            key_rotated_at: Some(Utc::now()),
            created_at: Utc::now(),
        };
        if let Err(e) = state.db.create_device(&dev).await {
            return (StatusCode::CONFLICT, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
        }
        if dev.state == DeviceState::Active {
            let now = Utc::now();
            let idle_exp = match tenant.session_policy.mode {
                SessionAuthMode::RollingWindow => Some(now + Duration::seconds(tenant.session_policy.idle_timeout_secs as i64)),
                _ => None,
            };
            let hard_exp = match tenant.session_policy.mode {
                SessionAuthMode::AlwaysOn => None,
                _ => tenant.session_policy.max_lifetime_secs.map(|s| now + Duration::seconds(s as i64)),
            };
            let _ = state.db.upsert_vpn_session(&VpnSessionRecord {
                id: Uuid::new_v4().to_string(),
                device_id: dev.id.clone(),
                user_id: adopt.user_id.clone(),
                tenant_id: tenant.id.clone(),
                auth_method: adopt.auth_source.clone(),
                mfa_verified: adopt.mfa_verified,
                started_at: now,
                last_activity_at: now,
                idle_expires_at: idle_exp,
                hard_expires_at: hard_exp,
                warned_at: None,
                revoked_at: None,
            }).await;
        }
        return Json(serde_json::json!({
            "device_id": dev.id,
            "device_secret": device_secret,
            "tenant_id": tenant.id,
            "overlay_ip": overlay_ip,
            "state": dev.state
        })).into_response();
    }

    let allow_tokenless = state
        .db
        .get_setting_secret::<crate::state::SecuritySettings>(&state.vault, "security_settings")
        .await
        .ok()
        .flatten()
        .map(|s| s.allow_tokenless_enrollment)
        .unwrap_or(false);
    if !allow_tokenless {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "enrollment_token_required",
                "message": "Provide a pre-keyed enrollment_token or signed adoption_token."
            })),
        )
            .into_response();
    }

    // Opt-in generic tokenless enrollment: attach to first tenant in FloatingUnassigned until user logs in!
    let tenants = state.db.list_tenants().await.unwrap_or_default();
    let Some(first_tenant) = tenants.into_iter().next() else {
        return (
            StatusCode::PRECONDITION_FAILED,
            Json(serde_json::json!({ "error": "no_tenants_configured" })),
        )
            .into_response();
    };
    let overlay_ip = match state
        .db
        .allocate_device_ip(&first_tenant.id, &first_tenant.overlay_cidr)
        .await
    {
        Ok(ip) => ip,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let dev = DeviceRecord {
        id: dev_id.clone(),
        tenant_id: first_tenant.id.clone(),
        owner_user_id: None,
        name: clean_device_name(&req.name),
        os: req.os.trim().to_lowercase(),
        arch: req.arch.trim().to_lowercase(),
        agent_version: req
            .agent_version
            .unwrap_or_else(|| state.version.clone()),
        wg_public_key: req.wg_public_key.trim().to_string(),
        overlay_ip: overlay_ip.clone(),
        state: DeviceState::FloatingUnassigned,
        device_secret_hash,
        is_escape_endpoint: false,
        escape_priority: 100,
        advertised_routes: vec![],
        is_exit_node: false,
        exit_priority: 100,
        selected_exit_node_id: None,
        tags: vec![],
        last_seen_at: Some(Utc::now()),
        last_activity_at: None,
        last_endpoint: None,
        posture_json: None,
        posture_ok: true,
        last_rx_bytes: 0,
        last_tx_bytes: 0,
        last_handshake_age_secs: None,
        transport_mode: None,
        last_rtt_ms: None,
        key_rotated_at: Some(Utc::now()),
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.create_device(&dev).await {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }

    Json(serde_json::json!({
        "device_id": dev.id,
        "device_secret": device_secret,
        "tenant_id": first_tenant.id,
        "overlay_ip": overlay_ip,
        "state": dev.state
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct AgentWsAuthQuery {
    pub device_id: Option<String>,
    pub device_secret: Option<String>,
}

async fn authenticate_device_headers_only(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<DeviceRecord> {
    let dev_id = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())?;
    let dev_sec = headers
        .get("x-device-secret")
        .and_then(|v| v.to_str().ok())?;
    let dev = state.db.get_device(dev_id).await.ok().flatten()?;
    let expected_hash = sha256_hex(dev_sec.as_bytes());
    if turnbuckle_crypto::constant_time_eq_hex(&dev.device_secret_hash, &expected_hash) {
        Some(dev)
    } else {
        None
    }
}

pub async fn ws_agent_control(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(_q): Query<AgentWsAuthQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let Some(dev) = authenticate_device_headers_only(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, "Invalid device credentials").into_response();
    };
    ws.on_upgrade(move |socket| handle_agent_ws(state, dev.id, socket))
}

/// Device-authenticated raw OTA binary download matching the exact `agent_binary_slots.sha256`.
pub async fn download_agent_ota(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path((os, arch)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    if authenticate_device_headers_only(&state, &headers).await.is_none() {
        return (StatusCode::UNAUTHORIZED, "Invalid device credentials").into_response();
    }
    let Ok((clean_os, clean_arch)) = crate::state::validate_os_arch(&os, &arch) else {
        return (StatusCode::BAD_REQUEST, "Unsupported OS or architecture").into_response();
    };
    let Ok(slots) = state.db.list_agent_slots().await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to list OTA slots").into_response();
    };
    let mut matching: Vec<_> = slots
        .into_iter()
        .filter(|s| s.os.eq_ignore_ascii_case(clean_os) && s.arch.eq_ignore_ascii_case(clean_arch))
        .collect();
    matching.sort_by_key(|s| (s.channel != "stable", std::cmp::Reverse(s.updated_at)));
    let Some(slot) = matching.into_iter().next() else {
        return (StatusCode::NOT_FOUND, "OTA binary slot not found").into_response();
    };
    let path = std::path::PathBuf::from(&slot.file_path);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (axum::http::header::HeaderName::from_static("x-turnbuckle-sha256"), slot.sha256),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "OTA binary file missing").into_response(),
    }
}

async fn handle_agent_ws(state: AppState, device_id: String, socket: WebSocket) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ControlWsMessage>(64);
    let conn_id = uuid::Uuid::new_v4();

    state.hub.register_agent(device_id.clone(), conn_id, tx.clone()).await;

    // Push initial personalized branding, network port config, Local IPC policy, and peer map
    let dev_opt = state.db.get_device(&device_id).await.ok().flatten();
    let brand = if let Some(ref dev) = dev_opt {
        build_personalized_branding_for_device(&state, dev).await
    } else {
        state.branding.read().await.clone()
    };
    let _ = tx.try_send(ControlWsMessage::BrandingUpdate { branding: brand });
    let net_cfg = state.relay.get_config().await;
    let _ = tx.try_send(ControlWsMessage::NetworkConfigUpdate { network: net_cfg });
    let ipc_cfg = if let Some(ref dev) = dev_opt {
        effective_local_ipc_for_device(&state, dev).await
    } else {
        turnbuckle_proto::LocalIpcConfig::default()
    };
    let _ = tx.try_send(ControlWsMessage::LocalIpcConfigUpdate { ipc: ipc_cfg });
    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &device_id).await {
        let _ = tx.try_send(ControlWsMessage::PeerMapUpdate { payload: pm });
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let Ok(text) = serde_json::to_string(&msg) {
                if ws_tx.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        let Message::Text(txt) = frame else {
            continue;
        };
        let Ok(msg) = serde_json::from_str::<ControlWsMessage>(&txt) else {
            continue;
        };
        match msg {
            ControlWsMessage::ActivityHeartbeat {
                rx_bytes,
                tx_bytes,
                user_active,
                wg_handshake_age_secs,
                transport_mode,
                rtt_ms,
            } => {
                if let Ok(Some(mut dev)) = state.db.get_device(&device_id).await {
                    let now = Utc::now();
                    dev.last_seen_at = Some(now);
                    if user_active {
                        dev.last_activity_at = Some(now);
                    }
                    let _ = state.db.update_device(&dev).await;
                    let _ = state
                        .db
                        .update_device_telemetry(
                            &device_id,
                            rx_bytes as i64,
                            tx_bytes as i64,
                            wg_handshake_age_secs.map(|v| v as i64),
                            transport_mode.as_deref(),
                            rtt_ms.map(|v| v as i64),
                        )
                        .await;

                    if user_active {
                        if let (Ok(Some(tenant)), Ok(Some(sess))) = (
                            state.db.get_tenant(&dev.tenant_id).await,
                            state.db.get_active_vpn_session(&device_id).await,
                        ) {
                            let new_idle = if tenant.session_policy.mode == SessionAuthMode::RollingWindow {
                                Some(now + Duration::seconds(tenant.session_policy.idle_timeout_secs as i64))
                            } else {
                                None
                            };
                            let _ = state.db.touch_vpn_session_activity(&sess.id, new_idle).await;
                        }
                    }
                }
            }
            ControlWsMessage::EndpointCandidate {
                public_addr,
                local_addrs: _,
            } => {
                let ep = public_addr.trim();
                let endpoint_ok = !ep.is_empty()
                    && ep.len() <= 128
                    && !ep.chars().any(|c| c.is_whitespace() || c.is_control());
                if endpoint_ok {
                    if let Ok(Some(mut dev)) = state.db.get_device(&device_id).await {
                        dev.last_endpoint = Some(ep.to_string());
                        dev.last_seen_at = Some(Utc::now());
                        let _ = state.db.update_device(&dev).await;
                        peermap::push_tenant_peer_maps(&state, &dev.tenant_id).await;
                    }
                }
            }
            ControlWsMessage::PostureSubmission { report } => {
                if let Ok(Some(mut dev)) = state.db.get_device(&device_id).await {
                    let val = serde_json::to_value(&report).ok();
                    if let Ok(Some(tenant)) = state.db.get_tenant(&dev.tenant_id).await {
                        let (ok, _) = peermap::evaluate_posture(&tenant.posture_policy, val.as_ref(), &dev.agent_version);
                        dev.posture_ok = ok;
                    }
                    dev.posture_json = val;
                    let _ = state.db.update_device(&dev).await;
                    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &device_id).await {
                        let _ = tx.try_send(ControlWsMessage::PeerMapUpdate { payload: pm });
                    }
                }
            }
            ControlWsMessage::SelectExitNode {
                exit_node_device_id,
            } => {
                if let Ok(Some(mut dev)) = state.db.get_device(&device_id).await {
                    dev.selected_exit_node_id = exit_node_device_id.map(|u| u.to_string());
                    let _ = state.db.update_device(&dev).await;
                    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &device_id).await {
                        let _ = tx.try_send(ControlWsMessage::PeerMapUpdate { payload: pm });
                    }
                }
            }
            ControlWsMessage::Ping { ts } => {
                let _ = tx.try_send(ControlWsMessage::Pong { ts });
            }
            _ => {}
        }
    }

    if state.hub.unregister_agent(&device_id, conn_id).await {
        if let Ok(Some(dev)) = state.db.get_device(&device_id).await {
            if dev.is_escape_endpoint {
                peermap::push_tenant_peer_maps(&state, &dev.tenant_id).await;
            }
        }
    }
    writer.abort();
}

#[derive(Deserialize)]
pub struct WssRelayQuery {
    pub ticket: String,
}

pub async fn ws_relay_upgrade(
    State(state): State<AppState>,
    Query(q): Query<WssRelayQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    // Ticket format: <device_id>|<wg_pubkey_b64>|<exp_unix>|<hmac_sig>
    let parts: Vec<&str> = q.ticket.splitn(4, '|').collect();
    if parts.len() != 4 {
        return (StatusCode::UNAUTHORIZED, "Malformed relay ticket").into_response();
    }
    let msg = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
    if !state
        .vault
        .verify_hmac_sha256_hex("wss-relay-ticket", msg.as_bytes(), parts[3])
    {
        return (StatusCode::UNAUTHORIZED, "Invalid relay ticket signature").into_response();
    }
    let Ok(exp) = parts[2].parse::<i64>() else {
        return (StatusCode::UNAUTHORIZED, "Invalid ticket expiry").into_response();
    };
    if Utc::now().timestamp() > exp {
        return (StatusCode::UNAUTHORIZED, "Expired relay ticket").into_response();
    }
    let Ok(pk_bytes) = B64.decode(parts[1]) else {
        return (StatusCode::BAD_REQUEST, "Invalid WG pubkey").into_response();
    };
    if pk_bytes.len() != 32 {
        return (StatusCode::BAD_REQUEST, "Invalid WG pubkey length").into_response();
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pk_bytes);

    let hub = state.relay.wss_hub.clone();
    ws.on_upgrade(move |socket| async move {
        hub.handle_connection(socket, pk).await;
    })
}

#[derive(Deserialize)]
pub struct SwitchTenantReq {
    pub device_id: String,
    pub device_secret: String,
    pub target_tenant_id: String,
}

pub async fn switch_device_tenant(
    State(state): State<AppState>,
    Json(req): Json<SwitchTenantReq>,
) -> impl IntoResponse {
    let Ok(Some(mut dev)) = state.db.get_device(&req.device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    if !turnbuckle_crypto::constant_time_eq_hex(
        &dev.device_secret_hash,
        &sha256_hex(req.device_secret.as_bytes()),
    ) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
    }
    if dev.state != DeviceState::Active {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "device_not_active"}))).into_response();
    }
    let Some(uid) = dev.owner_user_id.clone() else {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "floating_device_must_login"}))).into_response();
    };
    let memberships = state.db.list_user_memberships(&uid).await.unwrap_or_default();
    if !memberships.iter().any(|m| m.tenant_id == req.target_tenant_id) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "not_member_of_target_tenant"}))).into_response();
    }
    let Ok(Some(tenant)) = state.db.get_tenant(&req.target_tenant_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response();
    };
    let Ok(new_ip) = state
        .db
        .allocate_device_ip(&tenant.id, &tenant.overlay_cidr)
        .await
    else {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error": "no_free_overlay_ip"}))).into_response();
    };

    let old_tenant = dev.tenant_id.clone();
    if old_tenant == tenant.id {
        return Json(serde_json::json!({ "ok": true })).into_response();
    }
    // Enforce target tenant MFA/OIDC policy using existing active session metadata
    let old_sess = state
        .db
        .get_active_vpn_session_for_tenant(&dev.id, &old_tenant)
        .await
        .ok()
        .flatten();
    if tenant.session_policy.require_mfa
        && !old_sess.as_ref().map(|s| s.mfa_verified).unwrap_or(false)
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "target_tenant_requires_mfa_reauth"}))).into_response();
    }
    if tenant.session_policy.require_oidc
        && !old_sess
            .as_ref()
            .map(|s| s.auth_method.to_lowercase().contains("oidc"))
            .unwrap_or(false)
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "target_tenant_requires_oidc_reauth"}))).into_response();
    }

    if let Err(e) = state.db.move_device_tenant(&dev.id, &tenant.id, &new_ip).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    dev.tenant_id = tenant.id.clone();
    dev.overlay_ip = new_ip;
    dev.selected_exit_node_id = None;

    // Migrate active VPN session to target tenant with target tenant's expiry policy
    if let Some(prev) = old_sess {
        let now = chrono::Utc::now();
        let idle_exp = match tenant.session_policy.mode {
            SessionAuthMode::RollingWindow => Some(now + Duration::seconds(tenant.session_policy.idle_timeout_secs as i64)),
            _ => None,
        };
        let hard_exp = match tenant.session_policy.mode {
            SessionAuthMode::AlwaysOn => None,
            _ => tenant.session_policy.max_lifetime_secs.map(|s| now + Duration::seconds(s as i64)),
        };
        let mut migrated = prev.clone();
        migrated.id = uuid::Uuid::new_v4().to_string();
        migrated.tenant_id = tenant.id.clone();
        migrated.started_at = now;
        migrated.last_activity_at = now;
        migrated.idle_expires_at = idle_exp;
        migrated.hard_expires_at = hard_exp;
        migrated.warned_at = None;
        let _ = state.db.upsert_vpn_session(&migrated).await;
    }

    peermap::push_tenant_peer_maps(&state, &old_tenant).await;
    peermap::push_tenant_peer_maps(&state, &tenant.id).await;
    let personalized = build_personalized_branding_for_device(&state, &dev).await;
    state
        .hub
        .send_to_device(&dev.id, ControlWsMessage::BrandingUpdate { branding: personalized })
        .await;
    let ipc_cfg = effective_local_ipc_for_device(&state, &dev).await;
    state
        .hub
        .send_to_device(&dev.id, ControlWsMessage::LocalIpcConfigUpdate { ipc: ipc_cfg })
        .await;
    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &dev.id).await {
        state
            .hub
            .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm.clone() })
            .await;
        return Json(serde_json::json!({ "ok": true, "peer_map": pm })).into_response();
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct RotateKeyReq {
    pub wg_public_key: String,
}

pub async fn rotate_device_key(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<RotateKeyReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    let Some(dev) = authenticate_device_headers_only(&state, &headers).await else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
    };
    let new_pk = req.wg_public_key.trim();
    if !is_valid_wireguard_pubkey(new_pk) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_wireguard_public_key" })),
        )
            .into_response();
    }
    if let Err(e) = state.db.rotate_device_key(&dev.id, new_pk).await {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    // Evict old WireGuard public key from relay adjacency & WSS hub immediately
    if let Ok(old_pk_bytes) = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &dev.wg_public_key,
    ) {
        if let Ok(arr) = <[u8; 32]>::try_from(old_pk_bytes.as_slice()) {
            state.hub.remove_adjacency(&arr).await;
            state.relay.wss_hub.disconnect_peer(&arr).await;
        }
    }
    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            Some(&dev.tenant_id),
            dev.owner_user_id.as_deref(),
            None,
            "device.key_rotated",
            "device",
            Some(&dev.id),
            &cinfo.ip.to_string(),
            &serde_json::json!({ "device_name": dev.name }),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }
    peermap::push_tenant_peer_maps(&state, &dev.tenant_id).await;
    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &dev.id).await {
        state
            .hub
            .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm.clone() })
            .await;
        return Json(serde_json::json!({ "ok": true, "peer_map": pm })).into_response();
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}
