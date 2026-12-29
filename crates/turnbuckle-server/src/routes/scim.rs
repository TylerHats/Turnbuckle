//! RFC 7644 SCIM 2.0 provisioning & real-time de-provisioning endpoints (`/scim/v2/*`).
//! Authenticated via System Admin-issued SCIM Bearer tokens stored SHA-256 hashed in `scim_tokens`.

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use turnbuckle_crypto::sha256_hex;
use turnbuckle_db::UserRecord;
use turnbuckle_proto::{ControlWsMessage, DeviceState};

use crate::services::{alerts, peermap};
use crate::state::AppState;

async fn authenticate_scim(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let auth_hdr = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(token) = auth_hdr.strip_prefix("Bearer ").map(str::trim) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": "401",
                "detail": "Missing Bearer token"
            })),
        ));
    };
    let hash = sha256_hex(token.as_bytes());
    match state.db.validate_scim_token(&hash).await {
        Ok(Some(_)) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": "401",
                "detail": "Invalid or revoked SCIM token"
            })),
        )),
    }
}

fn user_to_scim(u: &UserRecord) -> serde_json::Value {
    serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": u.id,
        "userName": u.email,
        "displayName": u.display_name,
        "active": !u.disabled,
        "emails": [{ "value": u.email, "primary": true }],
        "meta": {
            "resourceType": "User",
            "created": u.created_at.to_rfc3339()
        }
    })
}

async fn deprovision_user_live(state: &AppState, user: &UserRecord, actor_action: &str) {
    let _ = state.db.delete_web_sessions_for_user(&user.id).await;
    let _ = state.db.revoke_vpn_sessions_for_user(&user.id, None).await;
    if let Ok(all_devs) = state.db.list_all_devices().await {
        let mut touched_tenants = std::collections::HashSet::new();
        for mut dev in all_devs
            .into_iter()
            .filter(|d| d.owner_user_id.as_deref() == Some(user.id.as_str()))
        {
            dev.state = DeviceState::PausedReauth;
            let _ = state.db.update_device(&dev).await;
            if let Ok(pm) = peermap::compile_peer_map_for_device(state, &dev.id).await {
                state
                    .hub
                    .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm })
                    .await;
            }
            touched_tenants.insert(dev.tenant_id);
        }
        for tid in touched_tenants {
            peermap::push_tenant_peer_maps(state, &tid).await;
        }
    }
    if let Ok(audit) = state
        .db
        .append_audit(
            &state.vault,
            None,
            None,
            Some(&user.email),
            actor_action,
            "user",
            Some(&user.id),
            "scim",
            &serde_json::json!({ "email": user.email, "disabled": true }),
        )
        .await
    {
        alerts::dispatch_audit_alert(state.clone(), audit);
    }
}

pub async fn service_provider_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    Json(serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": 200 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "name": "OAuth Bearer Token",
            "description": "Bearer token generated under Turnbuckle System Admin",
            "type": "oauthbearertoken"
        }]
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct ScimListQuery {
    pub filter: Option<String>,
}

pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ScimListQuery>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let mut users = state.db.list_users().await.unwrap_or_default();
    if let Some(f) = q.filter.as_deref() {
        // Basic RFC 7644 equality filter support: userName eq "alice@example.com"
        if let Some((_, rhs)) = f.split_once(" eq ") {
            let needle = rhs.trim().trim_matches('"').trim_matches('\'').to_lowercase();
            users.retain(|u| u.email.to_lowercase() == needle);
        }
    }
    let resources: Vec<_> = users.iter().map(user_to_scim).collect();
    Json(serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": resources.len(),
        "itemsPerPage": resources.len(),
        "startIndex": 1,
        "Resources": resources
    }))
    .into_response()
}

pub async fn get_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let Ok(Some(u)) = state.db.get_user_by_id(&id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"status":"404","detail":"User not found"}))).into_response();
    };
    Json(user_to_scim(&u)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimCreateUserReq {
    pub user_name: String,
    pub display_name: Option<String>,
    pub active: Option<bool>,
    pub external_id: Option<String>,
}

pub async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ScimCreateUserReq>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let email = req.user_name.trim().to_lowercase();
    if email.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"status":"400","detail":"userName required"}))).into_response();
    }
    if let Ok(Some(existing)) = state.db.get_user_by_email(&email).await {
        return (StatusCode::CONFLICT, Json(user_to_scim(&existing))).into_response();
    }
    let display = req.display_name.unwrap_or_else(|| email.clone());
    match state
        .db
        .create_user(&email, &display, None, "scim", req.external_id.as_deref(), false)
        .await
    {
        Ok(mut user) => {
            if req.active == Some(false) {
                let _ = state.db.set_user_disabled_and_global_admin(&user.id, true, false).await;
                user.disabled = true;
            }
            (StatusCode::CREATED, Json(user_to_scim(&user))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"status":"400","detail":e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct ScimPatchOp {
    pub op: String,
    pub path: Option<String>,
    pub value: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub struct ScimPatchReq {
    #[serde(rename = "Operations", default)]
    pub operations: Vec<ScimPatchOp>,
}

pub async fn patch_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ScimPatchReq>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let Ok(Some(mut user)) = state.db.get_user_by_id(&id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"status":"404","detail":"User not found"}))).into_response();
    };
    let mut active_val: Option<bool> = None;
    for op in req.operations {
        let path = op.path.as_deref().unwrap_or("").to_lowercase();
        let op_lower = op.op.to_lowercase();
        if matches!(op_lower.as_str(), "replace" | "add") {
            if path == "active" {
                if let Some(b) = op.value.as_ref().and_then(|v| v.as_bool()) {
                    active_val = Some(b);
                }
            } else if path.is_empty() {
                if let Some(b) = op.value.as_ref().and_then(|v| v.get("active")).and_then(|v| v.as_bool()) {
                    active_val = Some(b);
                }
            }
        }
    }
    if let Some(is_active) = active_val {
        let disabled = !is_active;
        let _ = state
            .db
            .set_user_disabled_and_global_admin(&user.id, disabled, user.is_global_admin)
            .await;
        user.disabled = disabled;
        if disabled {
            deprovision_user_live(&state, &user, "scim.user_deprovisioned").await;
        }
    }
    Json(user_to_scim(&user)).into_response()
}

pub async fn put_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ScimCreateUserReq>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let Ok(Some(mut user)) = state.db.get_user_by_id(&id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"status":"404","detail":"User not found"}))).into_response();
    };
    if let Some(active) = req.active {
        let disabled = !active;
        let _ = state
            .db
            .set_user_disabled_and_global_admin(&user.id, disabled, user.is_global_admin)
            .await;
        user.disabled = disabled;
        if disabled {
            deprovision_user_live(&state, &user, "scim.user_deprovisioned").await;
        }
    }
    Json(user_to_scim(&user)).into_response()
}

pub async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let Ok(Some(mut user)) = state.db.get_user_by_id(&id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"status":"404","detail":"User not found"}))).into_response();
    };
    user.disabled = true;
    let _ = state
        .db
        .set_user_disabled_and_global_admin(&user.id, true, false)
        .await;
    deprovision_user_live(&state, &user, "scim.user_deleted").await;
    StatusCode::NO_CONTENT.into_response()
}

pub async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = authenticate_scim(&state, &headers).await {
        return e.into_response();
    }
    let tenants = state.db.list_tenants().await.unwrap_or_default();
    let resources: Vec<_> = tenants
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "id": t.id,
                "displayName": t.name,
                "externalId": t.slug
            })
        })
        .collect();
    Json(serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": resources.len(),
        "itemsPerPage": resources.len(),
        "startIndex": 1,
        "Resources": resources
    }))
    .into_response()
}
