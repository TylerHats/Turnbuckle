//! User Self-Service routes:
//! - My devices across accessible tenants
//! - Standard WireGuard `.conf` + live SVG QR code generation (per-tenant module)
//! - JIT temporary resource access requests
//! - Active web sessions & Passkeys management

use axum::{
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::net::SocketAddr;
use turnbuckle_crypto::generate_wireguard_keypair;
use turnbuckle_db::{JitRequestRecord, WgStaticConfigRecord};
use uuid::Uuid;

use crate::middleware::{authenticate_request, peer_ip_opt};
use crate::services::{alerts, peermap};
use crate::state::AppState;

fn conf_line(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub async fn list_my_devices(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let all = state.db.list_all_devices().await.unwrap_or_default();
    let online = state.hub.online_device_ids.read().await.clone();
    let mine: Vec<_> = all
        .into_iter()
        .filter(|d| d.owner_user_id.as_deref() == Some(auth.user.id.as_str()))
        .map(|d| {
            let is_on = online.contains(&d.id);
            serde_json::json!({ "device": d, "online": is_on })
        })
        .collect();
    Json(mine).into_response()
}

#[derive(Deserialize)]
pub struct CreateWgConfigReq {
    pub tenant_id: String,
    pub name: String,
    pub full_tunnel: bool,
    pub expires_days: Option<i64>,
}

pub async fn create_standard_wg_config(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateWgConfigReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.user.is_global_admin && !auth.accessible_tenant_ids().contains(&req.tenant_id) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let Ok(Some(tenant)) = state.db.get_tenant(&req.tenant_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response();
    };
    if !tenant.modules.standard_wg_config_export {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "wg_export_module_disabled"}))).into_response();
    }

    let kp = generate_wireguard_keypair();
    let ip = match state
        .db
        .allocate_device_ip(&tenant.id, &tenant.overlay_cidr)
        .await
    {
        Ok(ip) => ip,
        Err(e) => return (StatusCode::CONFLICT, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    let allowed_ips = if req.full_tunnel {
        "0.0.0.0/0, ::/0".to_string()
    } else {
        tenant.overlay_cidr.clone()
    };
    let safe_name = conf_line(&req.name);
    let safe_tenant = conf_line(&tenant.name);
    let rec = WgStaticConfigRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.id.clone(),
        user_id: auth.user.id.clone(),
        name: if safe_name.is_empty() { "profile".to_string() } else { safe_name },
        wg_public_key: kp.public_key_b64.clone(),
        overlay_ip: ip.clone(),
        allowed_ips: allowed_ips.clone(),
        expires_at: req.expires_days.map(|d| Utc::now() + Duration::days(d)),
        revoked_at: None,
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.create_wg_static_config(&rec).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }

    // Build standard WireGuard .conf pointing at first active escape/exit peer or server endpoint
    let peers = state.db.list_devices_for_tenant(&tenant.id).await.unwrap_or_default();
    let relay_cfg = state.relay.get_config().await;
    let mut conf = format!(
        "[Interface]\n# Turnbuckle Static Profile ({})\nPrivateKey = {}\nAddress = {}/32\n",
        safe_tenant, kp.private_key_b64, ip
    );
    if tenant.dns_policy.use_vpn_dns && !tenant.dns_policy.upstream_servers.is_empty() {
        conf.push_str(&format!(
            "DNS = {}\n",
            conf_line(&tenant.dns_policy.upstream_servers.join(", "))
        ));
    }
    for p in peers.into_iter().filter(|d| d.is_escape_endpoint || d.is_exit_node).take(3) {
        let ep = conf_line(
            &p.last_endpoint
                .unwrap_or_else(|| format!("{}:51820", relay_cfg.public_host)),
        );
        conf.push_str(&format!(
            "\n[Peer]\n# {}\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\nPersistentKeepalive = 25\n",
            conf_line(&p.name),
            conf_line(&p.wg_public_key),
            conf_line(&allowed_ips),
            ep
        ));
    }

    let qr_svg = qrcode::QrCode::new(conf.as_bytes())
        .map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).build())
        .unwrap_or_default();

    peermap::push_tenant_peer_maps(&state, &tenant.id).await;
    Json(serde_json::json!({
        "record": rec,
        "config_text": conf,
        "qr_svg": qr_svg
    }))
    .into_response()
}

pub async fn list_my_wg_configs(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let list = state.db.list_wg_static_configs(&tenant_id).await.unwrap_or_default();
    let mine: Vec<_> = list
        .into_iter()
        .filter(|c| c.user_id == auth.user.id || auth.user.is_global_admin)
        .collect();
    Json(mine).into_response()
}

pub async fn revoke_my_wg_config(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, cfg_id)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let list = state.db.list_wg_static_configs(&tenant_id).await.unwrap_or_default();
    let Some(cfg) = list.into_iter().find(|c| c.id == cfg_id) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "config_not_found"}))).into_response();
    };
    if cfg.user_id != auth.user.id && !auth.user.is_global_admin {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let _ = state.db.revoke_wg_static_config(&cfg_id, &tenant_id).await;
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct CreateJitReq {
    pub tenant_id: String,
    pub device_id: String,
    pub resource_id: String,
    pub duration_minutes: i64,
    pub reason: String,
}

pub async fn submit_jit_request(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateJitReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(Some(tenant)) = state.db.get_tenant(&req.tenant_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response();
    };
    if !auth.user.is_global_admin && !auth.accessible_tenant_ids().contains(&tenant.id) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "no_tenant_access"}))).into_response();
    }
    if !tenant.modules.jit_temporary_access {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "jit_module_disabled"}))).into_response();
    }
    let Ok(Some(dev)) = state.db.get_device(&req.device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    if dev.tenant_id != tenant.id
        || (!auth.user.is_global_admin && dev.owner_user_id.as_deref() != Some(auth.user.id.as_str()))
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "device_not_owned"}))).into_response();
    }
    let rec = JitRequestRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.id.clone(),
        user_id: auth.user.id.clone(),
        device_id: req.device_id,
        resource_id: req.resource_id,
        duration_secs: (req.duration_minutes.clamp(5, 1440)) * 60,
        reason: req.reason,
        status: "pending".to_string(),
        approved_by: None,
        expires_at: None,
        created_at: Utc::now(),
    };
    let _ = state.db.create_jit_request(&rec).await;
    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            Some(&tenant.id),
            Some(&auth.user.id),
            Some(&auth.user.email),
            "jit.requested",
            "jit_request",
            Some(&rec.id),
            &auth.client_ip,
            &serde_json::json!({"resource_id": rec.resource_id, "reason": rec.reason}),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }
    Json(rec).into_response()
}

pub async fn list_my_sessions(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    Json(state.db.list_web_sessions_for_user(&auth.user.id).await.unwrap_or_default()).into_response()
}

pub async fn delete_my_session(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(session_id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let sessions = state.db.list_web_sessions_for_user(&auth.user.id).await.unwrap_or_default();
    if sessions.iter().any(|s| s.id == session_id) {
        let _ = state.db.delete_web_session(&session_id).await;
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn delete_my_passkey(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(passkey_id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let _ = state.db.delete_passkey(&auth.user.id, &passkey_id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct CreateAdoptionTokenReq {
    pub tenant_id: Option<String>,
}

pub async fn create_adoption_token(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateAdoptionTokenReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let tid = if let Some(t) = req.tenant_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !auth.user.is_global_admin && !auth.accessible_tenant_ids().contains(&t.to_string()) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
        }
        t.to_string()
    } else if let Some(first) = auth.accessible_tenant_ids().into_iter().next() {
        first
    } else if auth.user.is_global_admin {
        if let Some(t) = state.db.list_tenants().await.ok().and_then(|v| v.into_iter().next()) {
            t.id
        } else {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "no_tenant"}))).into_response();
        }
    } else {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "no_tenant_membership"}))).into_response();
    };
    let tok = turnbuckle_crypto::random_token_urlsafe(24);
    let expires_at = Utc::now() + Duration::minutes(10);
    state.pending_adoption_tokens.write().await.insert(
        tok.clone(),
        crate::state::PendingAdoptionToken {
            user_id: auth.user.id,
            tenant_id: tid.clone(),
            mfa_verified: auth.mfa_verified,
            auth_source: auth.user.auth_source.clone(),
            expires_at,
        },
    );
    Json(serde_json::json!({
        "adoption_token": tok,
        "tenant_id": tid,
        "expires_at": expires_at,
    }))
    .into_response()
}
