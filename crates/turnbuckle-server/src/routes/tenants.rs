//! Tenant Administration routes (Users, Roles, Devices, Pre-Keyed Tokens,
//! Session Policies, Smart/Conditional DNS, Modules, ACLs, FQDN Resources, JIT Approvals).

use axum::{
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::net::SocketAddr;
use turnbuckle_crypto::{hash_password, random_token_urlsafe, sha256_hex};
use turnbuckle_db::{AclRuleRecord, EnrollmentTokenRecord, FqdnResourceRecord};
use turnbuckle_proto::{
    ControlWsMessage, DeviceState, DnsPolicy, Permission, PosturePolicy, SessionAuthPolicy,
    TenantModuleFlags,
};
use uuid::Uuid;

use crate::middleware::{authenticate_request, peer_ip_opt};
use crate::services::{alerts, peermap};
use crate::state::AppState;

pub async fn list_tenants(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let all = state.db.list_tenants().await.unwrap_or_default();
    let filtered: Vec<_> = if auth.user.is_global_admin {
        all
    } else {
        let allowed = auth.accessible_tenant_ids();
        all.into_iter().filter(|t| allowed.contains(&t.id)).collect()
    };
    Json(filtered).into_response()
}

#[derive(Deserialize)]
pub struct CreateTenantReq {
    pub name: String,
    pub slug: String,
    pub overlay_cidr: Option<String>,
    pub max_devices: Option<i64>,
}

pub async fn create_tenant(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateTenantReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemTenantsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    match state
        .db
        .create_tenant(&req.name, &req.slug, req.overlay_cidr.as_deref(), req.max_devices.unwrap_or(500))
        .await
    {
        Ok(t) => {
            let _ = state
                .db
                .append_audit(
                    &state.vault,
                    Some(&t.id),
                    Some(&auth.user.id),
                    Some(&auth.user.email),
                    "tenant.created",
                    "tenant",
                    Some(&t.id),
                    &auth.client_ip,
                    &serde_json::json!({"slug": t.slug, "cidr": t.overlay_cidr}),
                )
                .await;
            (StatusCode::CREATED, Json(t)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn get_tenant_detail(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantSettingsRead) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    match state.db.get_tenant(&tenant_id).await {
        Ok(Some(t)) => Json(t).into_response(),
        _ => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct UpdateTenantReq {
    pub name: Option<String>,
    pub max_devices: Option<i64>,
    pub modules: Option<TenantModuleFlags>,
    pub session_policy: Option<SessionAuthPolicy>,
    pub dns_policy: Option<DnsPolicy>,
    pub posture_policy: Option<PosturePolicy>,
}

pub async fn update_tenant(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<UpdateTenantReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantSettingsWrite) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let Ok(Some(mut tenant)) = state.db.get_tenant(&tenant_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response();
    };
    if let Some(n) = req.name {
        tenant.name = n;
    }
    if let Some(m) = req.max_devices {
        tenant.max_devices = m;
    }
    let ipc_changed = if let Some(mods) = req.modules {
        let changed = mods.local_ipc_allowed != tenant.modules.local_ipc_allowed;
        tenant.modules = mods;
        changed
    } else {
        false
    };
    if let Some(sp) = req.session_policy {
        tenant.session_policy = sp;
    }
    if let Some(dp) = req.dns_policy {
        tenant.dns_policy = dp;
    }
    if let Some(pp) = req.posture_policy {
        tenant.posture_policy = pp;
    }
    if let Err(e) = state.db.update_tenant(&tenant).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    if ipc_changed {
        let mut eff_ipc = state.local_ipc.read().await.clone();
        if !tenant.modules.local_ipc_allowed {
            eff_ipc.enabled = false;
        }
        if let Ok(devs) = state.db.list_devices_for_tenant(&tenant.id).await {
            for d in devs {
                state
                    .hub
                    .send_to_device(
                        &d.id,
                        turnbuckle_proto::ControlWsMessage::LocalIpcConfigUpdate {
                            ipc: eff_ipc.clone(),
                        },
                    )
                    .await;
            }
        }
    }
    let _ = state
        .db
        .append_audit(
            &state.vault,
            Some(&tenant.id),
            Some(&auth.user.id),
            Some(&auth.user.email),
            "tenant.updated",
            "tenant",
            Some(&tenant.id),
            &auth.client_ip,
            &serde_json::json!({"name": tenant.name}),
        )
        .await;
    peermap::push_tenant_peer_maps(&state, &tenant.id).await;
    Json(tenant).into_response()
}

pub async fn delete_tenant(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_system_perm(Permission::SystemTenantsManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Err(e) = crate::middleware::require_admin_step_up(&state, &auth).await {
        return e.into_response();
    }
    // Evict live agents & relay entries for this tenant before deleting it
    if let Ok(devs) = state.db.list_devices_for_tenant(&tenant_id).await {
        for dev in devs {
            state.hub.force_disconnect_agent(&dev.id).await;
            if let Ok(pk_bytes) = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &dev.wg_public_key,
            ) {
                if let Ok(arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) {
                    state.hub.remove_adjacency(&arr).await;
                    state.relay.wss_hub.disconnect_peer(&arr).await;
                }
            }
        }
    }
    if let Err(e) = state.db.delete_tenant(&tenant_id).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    let _ = state
        .db
        .append_audit(
            &state.vault,
            None,
            Some(&auth.user.id),
            Some(&auth.user.email),
            "tenant.deleted",
            "tenant",
            Some(&tenant_id),
            &auth.client_ip,
            &serde_json::json!({}),
        )
        .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

// =============================================================================
// Tenant Users & Roles
// =============================================================================

pub async fn list_tenant_users(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantUsersManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let list = state.db.list_tenant_users(&tenant_id).await.unwrap_or_default();
    let payload: Vec<_> = list
        .into_iter()
        .map(|(u, m)| serde_json::json!({ "user": u, "membership": m }))
        .collect();
    Json(payload).into_response()
}

#[derive(Deserialize)]
pub struct AddTenantUserReq {
    pub email: String,
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub role_id: String,
}

pub async fn add_tenant_user(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<AddTenantUserReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantUsersManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let roles = state
        .db
        .list_roles(Some(&tenant_id))
        .await
        .unwrap_or_default();
    let Some(role) = roles.into_iter().find(|r| r.id == req.role_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unknown_role"})),
        )
            .into_response();
    };
    if !auth.user.is_global_admin && role.permissions.iter().any(|p| p.is_system()) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "cannot_assign_system_role"})),
        )
            .into_response();
    }
    let user = match state.db.get_user_by_email(&req.email).await.unwrap_or(None) {
        Some(u) => u,
        None => {
            let pw_hash = if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
                match hash_password(pw) {
                    Ok(h) => Some(h),
                    Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
                }
            } else {
                None
            };
            let dname = req.display_name.unwrap_or_else(|| req.email.clone());
            match state
                .db
                .create_user(&req.email, &dname, pw_hash.as_deref(), "local", None, false)
                .await
            {
                Ok(u) => u,
                Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
            }
        }
    };
    if let Err(e) = state.db.assign_user_tenant(&user.id, &tenant_id, &req.role_id, true).await {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    Json(serde_json::json!({ "ok": true, "user": user })).into_response()
}

pub async fn list_tenant_roles(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantRolesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let roles = state.db.list_roles(Some(&tenant_id)).await.unwrap_or_default();
    Json(roles).into_response()
}

#[derive(Deserialize)]
pub struct UpsertRoleReq {
    pub id: Option<String>,
    pub name: String,
    pub description: String,
    pub permissions: Vec<Permission>,
}

pub async fn upsert_tenant_role(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<UpsertRoleReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantRolesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    if let Some(id) = req.id.as_deref() {
        if let Some(existing) = state.db.get_role_by_id(id).await.unwrap_or(None) {
            let same_tenant = existing.tenant_id.as_deref() == Some(tenant_id.as_str());
            if existing.is_builtin || !same_tenant {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error": "cannot_modify_role"})),
                )
                    .into_response();
            }
        }
    }
    if !auth.user.is_global_admin && req.permissions.iter().any(|p| p.is_system()) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "system_permissions_require_global_admin"})),
        )
            .into_response();
    }
    match state
        .db
        .create_or_update_role(req.id.as_deref(), Some(&tenant_id), &req.name, &req.description, &req.permissions)
        .await
    {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

// =============================================================================
// Devices & Pre-Keyed Enrollment Tokens
// =============================================================================

pub async fn list_tenant_devices(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantDevicesRead) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let devices = state.db.list_devices_for_tenant(&tenant_id).await.unwrap_or_default();
    let online_ids = state.hub.online_device_ids.read().await.clone();
    let out: Vec<_> = devices
        .into_iter()
        .map(|d| {
            let online = online_ids.contains(&d.id);
            serde_json::json!({ "device": d, "online": online })
        })
        .collect();
    Json(out).into_response()
}

#[derive(Deserialize)]
pub struct UpdateDeviceReq {
    pub state: Option<DeviceState>,
    pub owner_user_id: Option<String>,
    pub is_escape_endpoint: Option<bool>,
    pub escape_priority: Option<i64>,
    pub advertised_routes: Option<Vec<String>>,
    pub is_exit_node: Option<bool>,
    pub exit_priority: Option<i64>,
    pub tags: Option<Vec<String>>,
}

pub async fn update_tenant_device(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
    Json(req): Json<UpdateDeviceReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantDevicesManage)
        && !auth.has_tenant_perm(&tenant_id, Permission::TenantDevicesApprove)
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let Ok(Some(mut dev)) = state.db.get_device(&device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    if dev.tenant_id != tenant_id {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_in_tenant"}))).into_response();
    }
    if let Some(st) = req.state {
        dev.state = st;
    }
    if let Some(uid) = req.owner_user_id {
        if uid.trim().is_empty() {
            dev.owner_user_id = None;
        } else {
            let Ok(Some(target_user)) = state.db.get_user_by_id(&uid).await else {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "owner_user_not_found"}))).into_response();
            };
            if target_user.is_global_admin && !auth.user.is_global_admin {
                return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "cannot_bind_global_admin"}))).into_response();
            }
            let memberships = state.db.list_user_memberships(&uid).await.unwrap_or_default();
            if !memberships.iter().any(|m| m.tenant_id == tenant_id) {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "owner_user_not_in_tenant"}))).into_response();
            }
            dev.owner_user_id = Some(uid);
        }
    }
    if let Some(esc) = req.is_escape_endpoint {
        dev.is_escape_endpoint = esc;
    }
    if let Some(ep) = req.escape_priority {
        dev.escape_priority = ep;
    }
    if let Some(routes) = req.advertised_routes {
        dev.advertised_routes = routes;
    }
    if let Some(exit) = req.is_exit_node {
        dev.is_exit_node = exit;
    }
    if let Some(xp) = req.exit_priority {
        dev.exit_priority = xp;
    }
    if let Some(tags) = req.tags {
        dev.tags = tags;
    }

    let _ = state.db.update_device(&dev).await;
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &dev.id).await {
        state
            .hub
            .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm })
            .await;
    }
    Json(dev).into_response()
}

pub async fn delete_tenant_device(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantDevicesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let existing_dev = state.db.get_device(&device_id).await.ok().flatten();
    match state.db.delete_device_in_tenant(&tenant_id, &device_id).await {
        Ok(true) => {
            state.hub.force_disconnect_agent(&device_id).await;
            if let Some(dev) = existing_dev {
                if let Ok(pk_bytes) = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &dev.wg_public_key,
                ) {
                    if let Ok(arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) {
                        state.hub.remove_adjacency(&arr).await;
                        state.relay.wss_hub.disconnect_peer(&arr).await;
                    }
                }
            }
            peermap::push_tenant_peer_maps(&state, &tenant_id).await;
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateEnrollmentTokenReq {
    pub label: String,
    /// Optional: None creates a Floating Empty User Slot token (connects & syncs, zero access until user login).
    pub bound_user_id: Option<String>,
    pub max_uses: Option<i64>,
    pub expires_hours: Option<i64>,
    pub auto_approve: Option<bool>,
    pub allow_escape: Option<bool>,
    pub allow_exit: Option<bool>,
}

pub async fn create_enrollment_token(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<CreateEnrollmentTokenReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantPrekeyedTokensManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let bound_uid = req.bound_user_id.filter(|s| !s.trim().is_empty());
    if let Some(ref uid) = bound_uid {
        let Ok(Some(target_user)) = state.db.get_user_by_id(uid).await else {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "bound_user_not_found"}))).into_response();
        };
        if target_user.is_global_admin && !auth.user.is_global_admin {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "cannot_bind_global_admin"}))).into_response();
        }
        let memberships = state.db.list_user_memberships(uid).await.unwrap_or_default();
        if !memberships.iter().any(|m| m.tenant_id == tenant_id) {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "bound_user_not_in_tenant"}))).into_response();
        }
    }
    let raw_token = format!("tbk_{}", random_token_urlsafe(24));
    let enc = state
        .vault
        .encrypt("enrollment-token", &raw_token)
        .unwrap_or_default();
    let rec = EnrollmentTokenRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant_id.clone(),
        bound_user_id: bound_uid,
        label: req.label,
        token_hash: sha256_hex(raw_token.as_bytes()),
        token_ciphertext_enc: enc,
        max_uses: req.max_uses.unwrap_or(1),
        use_count: 0,
        auto_approve: req.auto_approve.unwrap_or(true),
        allow_escape: req.allow_escape.unwrap_or(false),
        allow_exit: req.allow_exit.unwrap_or(false),
        expires_at: req.expires_hours.map(|h| Utc::now() + Duration::hours(h)),
        revoked_at: None,
        created_by: auth.user.id.clone(),
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.create_enrollment_token(&rec).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    let proxy = state.proxy_settings.read().await.clone();
    let base = proxy.public_url.trim_end_matches('/');
    Json(serde_json::json!({
        "token_record": rec,
        "plaintext_token": raw_token,
        "download_urls": {
            "windows_amd64": format!("{base}/api/public/download/prekeyed/{raw_token}/windows/amd64"),
            "linux_amd64": format!("{base}/api/public/download/prekeyed/{raw_token}/linux/amd64"),
            "linux_arm64": format!("{base}/api/public/download/prekeyed/{raw_token}/linux/arm64"),
            "macos_universal": format!("{base}/api/public/download/prekeyed/{raw_token}/macos/universal")
        }
    }))
    .into_response()
}

pub async fn list_enrollment_tokens(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantPrekeyedTokensManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let tokens = state.db.list_enrollment_tokens(&tenant_id).await.unwrap_or_default();
    let proxy = state.proxy_settings.read().await.clone();
    let base = proxy.public_url.trim_end_matches('/');
    let now = Utc::now();
    let enriched: Vec<_> = tokens
        .into_iter()
        .map(|t| {
            let active = t.revoked_at.is_none()
                && t.expires_at.map(|e| e > now).unwrap_or(true)
                && t.use_count < t.max_uses;
            let prekeyed_base = if active {
                state
                    .vault
                    .decrypt("enrollment-token", &t.token_ciphertext_enc)
                    .ok()
                    .map(|p| format!("{base}/api/public/download/prekeyed/{p}"))
            } else {
                None
            };
            serde_json::json!({
                "token": t,
                "prekeyed_base": prekeyed_base
            })
        })
        .collect();
    Json(enriched).into_response()
}

pub async fn revoke_enrollment_token(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, token_id)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantPrekeyedTokensManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    match state
        .db
        .revoke_enrollment_token_in_tenant(&tenant_id, &token_id)
        .await
    {
        Ok(true) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "token_not_found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

// =============================================================================
// Zero-Trust ACLs, FQDN Resources, JIT Approvals, Tenant Audit Log
// =============================================================================

pub async fn list_acl_rules(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantAclManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_acl_rules(&tenant_id).await.unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct UpsertAclReq {
    pub id: Option<String>,
    pub priority: i64,
    pub action: String,
    pub src_selector: serde_json::Value,
    pub dst_selector: serde_json::Value,
    pub protocols: Vec<String>,
    pub ports: Vec<String>,
    pub enabled: bool,
    pub description: String,
}

pub async fn upsert_acl_rule(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<UpsertAclReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantAclManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let rec = AclRuleRecord {
        id: req.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: tenant_id.clone(),
        priority: req.priority,
        action: req.action,
        src_selector: req.src_selector,
        dst_selector: req.dst_selector,
        protocols: req.protocols,
        ports: req.ports,
        enabled: req.enabled,
        description: req.description,
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.upsert_acl_rule(&rec).await {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(rec).into_response()
}

pub async fn delete_acl_rule(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, rule_id)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantAclManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let _ = state.db.delete_acl_rule(&rule_id, &tenant_id).await;
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn list_fqdn_resources(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantResourcesManage)
        && !auth.accessible_tenant_ids().contains(&tenant_id)
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_fqdn_resources(&tenant_id).await.unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct UpsertFqdnResourceReq {
    pub id: Option<String>,
    pub name: String,
    pub fqdn_pattern: String,
    pub ports: Vec<String>,
    pub escape_device_ids: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub enabled: bool,
}

pub async fn upsert_fqdn_resource(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<UpsertFqdnResourceReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantResourcesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    for esc_id in &req.escape_device_ids {
        match state.db.get_device(esc_id).await {
            Ok(Some(d)) if d.tenant_id == tenant_id => {}
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "escape_device_not_in_tenant"})),
                )
                    .into_response();
            }
        }
    }
    let rec = FqdnResourceRecord {
        id: req.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: tenant_id.clone(),
        name: req.name,
        fqdn_pattern: req.fqdn_pattern,
        ports: req.ports,
        escape_device_ids: req.escape_device_ids,
        allowed_groups: req.allowed_groups,
        enabled: req.enabled,
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.upsert_fqdn_resource(&rec).await {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(rec).into_response()
}

pub async fn delete_fqdn_resource(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, res_id)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantResourcesManage) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let _ = state.db.delete_fqdn_resource(&res_id, &tenant_id).await;
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn list_jit_requests(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantJitApprove) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_jit_requests(&tenant_id).await.unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct DecideJitReq {
    pub approve: bool,
}

pub async fn decide_jit_request(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((tenant_id, jit_id)): AxumPath<(String, String)>,
    Json(req): Json<DecideJitReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, peer_ip_opt(connect), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantJitApprove) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    let list = state.db.list_jit_requests(&tenant_id).await.unwrap_or_default();
    let Some(item) = list.into_iter().find(|j| j.id == jit_id) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "jit_not_found"}))).into_response();
    };
    let status = if req.approve { "approved" } else { "denied" };
    let exp = req.approve.then(|| Utc::now() + Duration::seconds(item.duration_secs));
    let _ = state
        .db
        .update_jit_status(&jit_id, status, Some(&auth.user.id), exp)
        .await;
    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            Some(&tenant_id),
            Some(&auth.user.id),
            Some(&auth.user.email),
            &format!("jit.{status}"),
            "jit_request",
            Some(&jit_id),
            &auth.client_ip,
            &serde_json::json!({ "resource_id": item.resource_id }),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }
    peermap::push_tenant_peer_maps(&state, &tenant_id).await;
    Json(serde_json::json!({ "ok": true, "status": status })).into_response()
}

pub async fn list_tenant_audit(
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
    if !auth.has_tenant_perm(&tenant_id, Permission::TenantAuditRead) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "forbidden"}))).into_response();
    }
    Json(state.db.list_audit_logs(Some(&tenant_id), 250).await.unwrap_or_default()).into_response()
}
