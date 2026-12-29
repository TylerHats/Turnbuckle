//! Authentication routes:
//! - Local Argon2id login + TOTP / Recovery code 2FA
//! - WebAuthn / Passkeys (platform passkeys + hardware security keys)
//! - OIDC SSO (Authentik-first discovery, S256 PKCE, group->role mapping, verified email guard)
//! - SMTP self-service password reset
//! - Desktop/CLI Endpoint Browser Device Auth flow (`/api/auth/device/*`)

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Redirect},
    Json,
};
use axum_extra::extract::cookie::{Cookie, SameSite};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use turnbuckle_crypto::{
    create_totp_setup, hash_password, random_token_urlsafe, sha256_hex, verify_password,
    verify_totp_code,
};
use turnbuckle_db::{DeviceAuthRequestRecord, VpnSessionRecord};
use turnbuckle_proto::{ControlWsMessage, DeviceState, SessionAuthMode};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, RegisterPublicKeyCredential};

use crate::middleware::{authenticate_request, extract_client_info, SESSION_COOKIE_NAME};
use crate::services::{alerts, oidc as oidc_svc, peermap, smtp};
use crate::state::{
    AppState, PendingOidcAuth, PendingTotpEnrollment, PendingWebauthnAuth, PendingWebauthnReg,
    SmtpSettings,
};

fn dummy_argon2_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("turnbuckle-unknown-user-timing-pad").expect("dummy argon2"))
}

async fn issue_session_cookie_and_json(
    state: &AppState,
    user_id: &str,
    mfa_verified: bool,
    ip: &str,
    ua: &str,
    secure_cookie: bool,
) -> anyhow::Result<(HeaderMap, serde_json::Value)> {
    let raw_tok = random_token_urlsafe(32);
    let hash = sha256_hex(raw_tok.as_bytes());
    let exp = Utc::now() + Duration::days(7);
    let sess = state
        .db
        .create_web_session(user_id, &hash, mfa_verified, ip, ua, exp)
        .await?;

    let cookie = Cookie::build((SESSION_COOKIE_NAME, raw_tok))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure_cookie)
        .max_age(time::Duration::seconds(7 * 24 * 3600))
        .build();

    let mut hdrs = HeaderMap::new();
    hdrs.insert(header::SET_COOKIE, cookie.to_string().parse()?);
    let user = state
        .db
        .get_user_by_id(user_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("user_not_found"))?;
    let memberships = state.db.list_user_memberships(user_id).await?;
    Ok((
        hdrs,
        serde_json::json!({
            "ok": true,
            "session_id": sess.id,
            "mfa_verified": mfa_verified,
            "user": user,
            "memberships": memberships
        }),
    ))
}

#[derive(Deserialize)]
pub struct LocalLoginReq {
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
}

pub async fn login_local(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<LocalLoginReq>,
) -> impl IntoResponse {
    state.auth_attempts_total.fetch_add(1, Ordering::Relaxed);
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    let rl_key = format!("login:{}", cinfo.ip);
    if !state.rate_limiter.check_and_record(&rl_key, 20, 300).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }

    let Ok(Some(user)) = state.db.get_user_by_email(&req.email).await else {
        let _ = verify_password(&req.password, dummy_argon2_hash());
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_credentials" })),
        )
            .into_response();
    };
    let Some(pw_hash) = user.password_hash.as_deref() else {
        let _ = verify_password(&req.password, dummy_argon2_hash());
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "sso_required" })),
        )
            .into_response();
    };
    if !verify_password(&req.password, pw_hash) {
        if let Ok(audit) = state
            .db
            .append_audit(
                &state.vault,
                None,
                Some(&user.id),
                Some(&user.email),
                "auth.login_failed",
                "user",
                Some(&user.id),
                &cinfo.ip.to_string(),
                &serde_json::json!({ "reason": "bad_password" }),
            )
            .await
        {
            alerts::dispatch_audit_alert(state.clone(), audit);
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_credentials" })),
        )
            .into_response();
    }
    if user.disabled {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "account_disabled" })),
        )
            .into_response();
    }

    let mut mfa_verified = false;
    if user.totp_enabled {
        let Some(code) = req.totp_code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "totp_required", "mfa_required": true })),
            )
                .into_response();
        };
        let secret_enc = user.totp_secret_enc.as_deref().unwrap_or("");
        let secret_b32 = state
            .vault
            .decrypt("user-totp", secret_enc)
            .unwrap_or_default();
        let valid_totp = match turnbuckle_crypto::verify_totp_code_with_step(&secret_b32, code) {
            Some(step) => {
                let mut last_map = state.totp_last_step.write().await;
                if last_map.get(&user.id).copied() == Some(step) {
                    false
                } else {
                    last_map.insert(user.id.clone(), step);
                    true
                }
            }
            None => false,
        };
        let valid_recovery = if !valid_totp {
            let normalized = code.trim().to_uppercase();
            let code_hash = state.vault.hmac_sha256_hex("totp-recovery", normalized.as_bytes());
            if let Some(rc_json) = &user.recovery_codes_json {
                let mut list: Vec<String> = serde_json::from_str(rc_json).unwrap_or_default();
                if let Some(pos) = list
                    .iter()
                    .position(|h| turnbuckle_crypto::constant_time_eq_hex(h, &code_hash))
                {
                    list.remove(pos);
                    let updated = serde_json::to_string(&list).unwrap_or_default();
                    let _ = state
                        .db
                        .update_user_totp(&user.id, user.totp_secret_enc.as_deref(), true, Some(&updated))
                        .await;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if !valid_totp && !valid_recovery {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "invalid_totp" })),
            )
                .into_response();
        }
        mfa_verified = true;
    }

    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let secure = cinfo.proto == "https";
    match issue_session_cookie_and_json(&state, &user.id, mfa_verified, &cinfo.ip.to_string(), ua, secure).await {
        Ok((hdrs, body)) => (StatusCode::OK, hdrs, Json(body)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn logout(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    if let Ok(auth) = authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        let _ = state.db.delete_web_session(&auth.session_id).await;
    }
    let cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .max_age(time::Duration::seconds(0))
        .build();
    let mut hdrs = HeaderMap::new();
    if let Ok(val) = cookie.to_string().parse() {
        let _ = hdrs.insert(header::SET_COOKIE, val);
    }
    (StatusCode::OK, hdrs, Json(serde_json::json!({ "ok": true })))
}

pub async fn get_me(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    match authenticate_request(&state, &headers, connect.map(|c| c.0), false, &method).await {
        Ok(auth) => {
            let passkeys = state.db.list_passkeys_for_user(&auth.user.id).await.unwrap_or_default();
            Json(serde_json::json!({
                "user": auth.user,
                "mfa_verified": auth.mfa_verified,
                "memberships": auth.memberships,
                "passkeys": passkeys
            }))
            .into_response()
        }
        Err(e) => e.into_response(),
    }
}

pub async fn get_auth_providers_public(State(state): State<AppState>) -> impl IntoResponse {
    let providers = state
        .db
        .list_oidc_providers()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| serde_json::json!({ "id": p.id, "name": p.name }))
        .collect::<Vec<_>>();
    Json(serde_json::json!({ "oidc_providers": providers }))
}

// =============================================================================
// TOTP Self-Enrollment
// =============================================================================

pub async fn totp_begin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let brand = state.branding.read().await.app_name.clone();
    let setup = match create_totp_setup(&state.vault, &brand, &auth.user.email) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    let secret_enc = match state.vault.encrypt("user-totp", &setup.secret_base32) {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    let rc_json = match serde_json::to_string(&setup.recovery_codes_hashes) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    state.pending_totp.write().await.insert(
        auth.user.id.clone(),
        PendingTotpEnrollment {
            secret_enc,
            recovery_codes_json: rc_json,
            expires_at: Utc::now() + Duration::minutes(10),
        },
    );

    let qr_svg = qrcode::QrCode::new(setup.otpauth_uri.as_bytes())
        .map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).build())
        .unwrap_or_default();

    Json(serde_json::json!({
        "secret": setup.secret_base32,
        "otpauth_uri": setup.otpauth_uri,
        "qr_svg": qr_svg,
        "recovery_codes": setup.recovery_codes_plain
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct TotpConfirmReq {
    pub code: String,
}

pub async fn totp_confirm(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<TotpConfirmReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !state
        .rate_limiter
        .check_and_record(&format!("totp:{}", auth.user.id), 10, 300)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": "rate_limited" }))).into_response();
    }
    let Some(pending) = state.pending_totp.write().await.remove(&auth.user.id) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "totp_not_initialized" }))).into_response();
    };
    if pending.expires_at < Utc::now() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "totp_enrollment_expired" }))).into_response();
    }
    let secret_b32 = state.vault.decrypt("user-totp", &pending.secret_enc).unwrap_or_default();
    if !verify_totp_code(&secret_b32, &req.code) {
        state.pending_totp.write().await.insert(auth.user.id.clone(), pending);
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "invalid_totp_code" }))).into_response();
    }
    if let Err(e) = state
        .db
        .update_user_totp(
            &auth.user.id,
            Some(&pending.secret_enc),
            true,
            Some(&pending.recovery_codes_json),
        )
        .await
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn step_up_mfa(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<TotpConfirmReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !auth.user.totp_enabled {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "totp_not_enabled" }))).into_response();
    }
    if !state
        .rate_limiter
        .check_and_record(&format!("totp:{}", auth.user.id), 10, 300)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": "rate_limited" }))).into_response();
    }
    let secret_enc = auth.user.totp_secret_enc.as_deref().unwrap_or("");
    let secret_b32 = state.vault.decrypt("user-totp", secret_enc).unwrap_or_default();
    let Some(step) = turnbuckle_crypto::verify_totp_code_with_step(&secret_b32, &req.code) else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "invalid_totp" }))).into_response();
    };
    {
        let mut last_map = state.totp_last_step.write().await;
        if last_map.get(&auth.user.id).copied() == Some(step) {
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "totp_already_used" }))).into_response();
        }
        last_map.insert(auth.user.id.clone(), step);
    }
    if let Err(e) = state.db.touch_web_session_mfa_verified(&auth.session_id).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn totp_disable(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<TotpConfirmReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Some(enc) = auth.user.totp_secret_enc.as_deref() {
        let secret_b32 = state.vault.decrypt("user-totp", enc).unwrap_or_default();
        if !verify_totp_code(&secret_b32, &req.code) {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "invalid_totp_code" }))).into_response();
        }
    }
    let _ = state.db.update_user_totp(&auth.user.id, None, false, None).await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

// =============================================================================
// WebAuthn / Passkeys (Platform Passkeys + Hardware Security Keys)
// =============================================================================

#[derive(Deserialize)]
pub struct PasskeyRegBeginReq {
    pub label: String,
}

pub async fn passkey_register_begin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<PasskeyRegBeginReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let webauthn = match state.build_webauthn().await {
        Ok(w) => w,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    let existing = state.db.list_passkeys_for_user(&auth.user.id).await.unwrap_or_default();
    let exclude_ids: Vec<_> = existing
        .iter()
        .filter_map(|p| serde_json::from_str::<Passkey>(&p.passkey_json).ok())
        .map(|pk| pk.cred_id().clone())
        .collect();
    let uid = Uuid::parse_str(&auth.user.id).unwrap_or_else(|_| Uuid::new_v4());
    match webauthn.start_passkey_registration(uid, &auth.user.email, &auth.user.display_name, Some(exclude_ids)) {
        Ok((ccr, reg_state)) => {
            let challenge_id = random_token_urlsafe(16);
            state.pending_webauthn_reg.write().await.insert(
                challenge_id.clone(),
                PendingWebauthnReg {
                    user_id: auth.user.id,
                    label: req.label,
                    state: reg_state,
                    expires_at: Utc::now() + Duration::minutes(5),
                },
            );
            Json(serde_json::json!({ "challenge_id": challenge_id, "options": ccr })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasskeyRegFinishReq {
    pub challenge_id: String,
    pub credential: RegisterPublicKeyCredential,
}

pub async fn passkey_register_finish(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<PasskeyRegFinishReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Some(pending) = state.pending_webauthn_reg.write().await.remove(&req.challenge_id) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "challenge_expired"}))).into_response();
    };
    if pending.user_id != auth.user.id || pending.expires_at < Utc::now() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "challenge_invalid"}))).into_response();
    }
    let webauthn = match state.build_webauthn().await {
        Ok(w) => w,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match webauthn.finish_passkey_registration(&req.credential, &pending.state) {
        Ok(pk) => {
            let cred_id = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, pk.cred_id().as_slice());
            let Ok(pk_json) = serde_json::to_string(&pk) else {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": "passkey_serialize_failed"}))).into_response();
            };
            let rec = match state
                .db
                .insert_passkey(&auth.user.id, &cred_id, &pk_json, &pending.label)
                .await
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
            };
            Json(serde_json::json!({ "ok": true, "passkey": rec })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasskeyAuthBeginReq {
    pub email: String,
    pub device_auth_user_code: Option<String>,
}

pub async fn passkey_login_begin(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAuthBeginReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !state
        .rate_limiter
        .check_and_record(&format!("passkey-login:{}", cinfo.ip), 20, 300)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"error": "rate_limited"}))).into_response();
    }
    let Ok(Some(user)) = state.db.get_user_by_email(&req.email).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "user_not_found"}))).into_response();
    };
    if user.disabled {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "account_disabled"}))).into_response();
    }
    let pks: Vec<Passkey> = state
        .db
        .list_passkeys_for_user(&user.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| serde_json::from_str(&p.passkey_json).ok())
        .collect();
    if pks.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "no_passkeys_registered"}))).into_response();
    }
    let webauthn = match state.build_webauthn().await {
        Ok(w) => w,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match webauthn.start_passkey_authentication(&pks) {
        Ok((rcr, auth_state)) => {
            let challenge_id = random_token_urlsafe(16);
            state.pending_webauthn_auth.write().await.insert(
                challenge_id.clone(),
                PendingWebauthnAuth {
                    user_id: user.id,
                    device_auth_user_code: req.device_auth_user_code,
                    state: auth_state,
                    expires_at: Utc::now() + Duration::minutes(5),
                },
            );
            Json(serde_json::json!({ "challenge_id": challenge_id, "options": rcr })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasskeyAuthFinishReq {
    pub challenge_id: String,
    pub credential: PublicKeyCredential,
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAuthFinishReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !state
        .rate_limiter
        .check_and_record(&format!("passkey-login:{}", cinfo.ip), 20, 300)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"error": "rate_limited"}))).into_response();
    }
    let Some(pending) = state.pending_webauthn_auth.write().await.remove(&req.challenge_id) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "challenge_expired"}))).into_response();
    };
    if pending.expires_at < Utc::now() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "challenge_expired"}))).into_response();
    }
    let Ok(Some(user)) = state.db.get_user_by_id(&pending.user_id).await else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "user_not_found"}))).into_response();
    };
    if user.disabled {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "account_disabled"}))).into_response();
    }
    let webauthn = match state.build_webauthn().await {
        Ok(w) => w,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match webauthn.finish_passkey_authentication(&req.credential, &pending.state) {
        Ok(auth_res) => {
            let new_count = auth_res.counter() as i64;
            let stored = state.db.list_passkeys_for_user(&pending.user_id).await.unwrap_or_default();
            for row in stored {
                if let Ok(mut pk) = serde_json::from_str::<Passkey>(&row.passkey_json) {
                    if pk.cred_id() == auth_res.cred_id() {
                        if row.sign_count > 0 && new_count <= row.sign_count {
                            let _ = state
                                .db
                                .append_audit(
                                    &state.vault,
                                    None,
                                    Some(&pending.user_id),
                                    None,
                                    "security.passkey_clone_suspected",
                                    "passkey",
                                    Some(&row.id),
                                    &cinfo.ip.to_string(),
                                    &serde_json::json!({ "prev_count": row.sign_count, "new_count": new_count }),
                                )
                                .await;
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({ "error": "passkey_clone_suspected" })),
                            )
                                .into_response();
                        }
                        pk.update_credential(&auth_res);
                        if let Ok(pk_json) = serde_json::to_string(&pk) {
                            let _ = state
                                .db
                                .update_passkey_json_and_last_used(&row.id, &pk_json, new_count)
                                .await;
                        }
                    }
                }
            }
            state.auth_attempts_total.fetch_add(1, Ordering::Relaxed);
            let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
            let secure = cinfo.proto == "https";
            match issue_session_cookie_and_json(&state, &pending.user_id, true, &cinfo.ip.to_string(), ua, secure).await {
                Ok((hdrs, body)) => (StatusCode::OK, hdrs, Json(body)).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
            }
        }
        Err(e) => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

// =============================================================================
// OIDC SSO (Authentik-first PKCE S256 + Group Mapping)
// =============================================================================

#[derive(Deserialize)]
pub struct OidcStartQuery {
    pub provider_id: String,
    pub device_user_code: Option<String>,
}

pub async fn oidc_start(
    State(state): State<AppState>,
    Query(q): Query<OidcStartQuery>,
) -> impl IntoResponse {
    state.auth_attempts_total.fetch_add(1, Ordering::Relaxed);
    let providers = state.db.list_oidc_providers().await.unwrap_or_default();
    let Some(prov) = providers.into_iter().find(|p| p.id == q.provider_id && p.enabled) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "oidc_provider_not_found"}))).into_response();
    };
    let proxy = state.proxy_settings.read().await.clone();
    let redirect_uri = format!("{}/api/auth/oidc/callback", proxy.public_url.trim_end_matches('/'));

    let disc = match oidc_svc::discover(&state.http_client, &prov.issuer_url).await {
        Ok(m) => m,
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"error": format!("OIDC discovery failed: {e}")}))).into_response(),
    };
    let (pkce_verifier, pkce_challenge) = oidc_svc::generate_pkce_s256();
    let csrf_state = random_token_urlsafe(24);
    let nonce = random_token_urlsafe(24);
    let auth_url = match oidc_svc::build_auth_url(
        &disc,
        &prov.client_id,
        &redirect_uri,
        &prov.scopes,
        &csrf_state,
        &nonce,
        &pkce_challenge,
    ) {
        Ok(u) => u,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };

    state.pending_oidc.write().await.insert(
        csrf_state,
        PendingOidcAuth {
            provider_id: prov.id,
            pkce_verifier,
            nonce,
            device_auth_user_code: q.device_user_code,
            expires_at: Utc::now() + Duration::minutes(10),
        },
    );

    Redirect::temporary(&auth_url).into_response()
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> impl IntoResponse {
    if let Some(err) = q.error.as_deref() {
        let msg = q
            .error_description
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(err);
        let enc: String = url::form_urlencoded::byte_serialize(msg.as_bytes()).collect();
        let redir = format!("/?oidc_error={enc}");
        return Redirect::to(&redir).into_response();
    }
    let (Some(code), Some(state_param)) = (q.code, q.state) else {
        return Redirect::to("/?oidc_error=missing_oidc_parameters").into_response();
    };
    let Some(pending) = state.pending_oidc.write().await.remove(&state_param) else {
        return (StatusCode::BAD_REQUEST, "Invalid or expired OIDC state.").into_response();
    };
    if pending.expires_at < Utc::now() {
        return (StatusCode::BAD_REQUEST, "OIDC login timed out.").into_response();
    }
    let providers = state.db.list_oidc_providers().await.unwrap_or_default();
    let Some(prov) = providers.into_iter().find(|p| p.id == pending.provider_id && p.enabled) else {
        return (StatusCode::BAD_REQUEST, "OIDC provider missing or disabled.").into_response();
    };
    let secret = state
        .vault
        .decrypt("oidc-client-secret", &prov.client_secret_enc)
        .unwrap_or_default();
    let proxy = state.proxy_settings.read().await.clone();
    let redirect_uri = format!("{}/api/auth/oidc/callback", proxy.public_url.trim_end_matches('/'));
    let disc = match oidc_svc::discover(&state.http_client, &prov.issuer_url).await {
        Ok(m) => m,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("OIDC discovery failed: {e}")).into_response(),
    };

    let token_res = match oidc_svc::exchange_code(
        &state.http_client,
        &disc,
        &prov.client_id,
        &secret,
        &code,
        &redirect_uri,
        &pending.pkce_verifier,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return (StatusCode::UNAUTHORIZED, format!("OIDC token exchange failed: {e}")).into_response(),
    };

    let Some(id_token) = token_res.id_token.as_deref() else {
        return (StatusCode::UNAUTHORIZED, "OIDC response missing ID token.").into_response();
    };
    let claims = match oidc_svc::fetch_jwks_and_verify_id_token(
        &state.http_client,
        &disc,
        id_token,
        &prov.client_id,
        &pending.nonce,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return (StatusCode::UNAUTHORIZED, format!("OIDC ID token verification failed: {e}")).into_response(),
    };

    // Fetch raw JSON from OIDC userinfo endpoint for Authentik group claims & verified email fallback
    let mut userinfo_json = serde_json::Value::Null;
    if let (Some(ui_url), Some(access_tok)) = (disc.userinfo_endpoint.as_deref(), token_res.access_token.as_deref()) {
        match oidc_svc::fetch_userinfo(&state.http_client, ui_url, access_tok).await {
            Ok(val) => userinfo_json = val,
            Err(e) => tracing::warn!("OIDC userinfo fetch failed: {e}"),
        }
    }

    let email = claims
        .email
        .as_deref()
        .map(str::to_lowercase)
        .or_else(|| {
            userinfo_json
                .get("email")
                .and_then(|v| v.as_str())
                .map(|s| s.to_lowercase())
        })
        .unwrap_or_default();
    if email.is_empty() {
        return (StatusCode::UNAUTHORIZED, "OIDC ID token missing email claim.").into_response();
    }
    let email_verified = claims.email_verified.unwrap_or_else(|| {
        userinfo_json
            .get("email_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    });
    if prov.require_email_verified && !email_verified {
        return (StatusCode::FORBIDDEN, "OIDC email_verified claim must be true.").into_response();
    }

    let groups: Vec<String> = userinfo_json
        .get(&prov.group_claim)
        .or_else(|| claims.extra.get(&prov.group_claim))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let admin_grp = prov.admin_group.trim();
    let is_admin_by_group = !admin_grp.is_empty() && groups.iter().any(|g| g == admin_grp);

    let display = claims
        .name
        .as_deref()
        .map(|s| s.to_string())
        .or_else(|| {
            userinfo_json
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| email.clone());

    let user = match state.db.get_user_by_email(&email).await.unwrap_or(None) {
        Some(mut u) => {
            if u.disabled {
                return (StatusCode::FORBIDDEN, "Account disabled.").into_response();
            }
            if !admin_grp.is_empty() && u.is_global_admin != is_admin_by_group {
                let _ = state
                    .db
                    .set_user_global_admin(&u.id, is_admin_by_group)
                    .await;
                u.is_global_admin = is_admin_by_group;
            }
            u
        }
        None => {
            match state
                .db
                .create_user(
                    &email,
                    &display,
                    None,
                    "oidc",
                    Some(&claims.sub),
                    is_admin_by_group,
                )
                .await
            {
                Ok(u) => u,
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            }
        }
    };

    // Two-way sync of tenant_group_map memberships (assign matching groups, de-provision removed groups)
    let mut mapped_any = false;
    let mut desired_tenants: HashSet<String> = HashSet::new();
    let mut managed_tenants: HashSet<String> = HashSet::new();
    if let Some(map_obj) = prov.tenant_group_map.as_object() {
        for (grp_name, target) in map_obj {
            let (slug_or_id, role_id) = if let Some(s) = target.as_str() {
                (s.to_string(), "role-user".to_string())
            } else {
                (
                    target
                        .get("tenant_slug")
                        .or_else(|| target.get("tenant_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    target
                        .get("role_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("role-user")
                        .to_string(),
                )
            };
            if let Ok(Some(t)) = state.db.get_tenant(&slug_or_id).await {
                managed_tenants.insert(t.id.clone());
                if groups.iter().any(|g| g == grp_name) {
                    desired_tenants.insert(t.id.clone());
                    let _ = state
                        .db
                        .assign_user_tenant(&user.id, &t.id, &role_id, !mapped_any)
                        .await;
                    mapped_any = true;
                }
            }
        }
        // De-provision user from mapped tenants whose group they no longer hold
        for managed_tid in managed_tenants {
            if !desired_tenants.contains(&managed_tid) {
                let _ = state
                    .db
                    .remove_user_tenant_membership(&user.id, &managed_tid)
                    .await;
                let _ = state
                    .db
                    .revoke_vpn_sessions_for_user(&user.id, Some(&managed_tid))
                    .await;
                if let Ok(devs) = state.db.list_devices_for_tenant(&managed_tid).await {
                    for mut dev in devs
                        .into_iter()
                        .filter(|d| d.owner_user_id.as_deref() == Some(user.id.as_str()))
                    {
                        dev.state = DeviceState::PausedReauth;
                        let _ = state.db.update_device(&dev).await;
                        if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &dev.id).await {
                            state
                                .hub
                                .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm })
                                .await;
                        }
                    }
                }
                peermap::push_tenant_peer_maps(&state, &managed_tid).await;
            }
        }
    }
    if !mapped_any
        && state
            .db
            .list_user_memberships(&user.id)
            .await
            .map(|m| m.is_empty())
            .unwrap_or(true)
    {
        if let Ok(tenants) = state.db.list_tenants().await {
            if let Some(first) = tenants.first() {
                let role = if is_admin_by_group { "role-global-admin" } else { "role-user" };
                let _ = state.db.assign_user_tenant(&user.id, &first.id, role, true).await;
            }
        }
    }

    if user.disabled {
        return (StatusCode::FORBIDDEN, "Account disabled.").into_response();
    }

    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let secure = cinfo.proto == "https";
    let (hdrs, _) = match issue_session_cookie_and_json(&state, &user.id, true, &cinfo.ip.to_string(), ua, secure).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let target = if let Some(ucode) = pending.device_auth_user_code {
        let encoded: String = url::form_urlencoded::byte_serialize(ucode.as_bytes()).collect();
        format!("/device-auth?code={encoded}")
    } else {
        "/".to_string()
    };
    (hdrs, Redirect::to(&target)).into_response()
}

// =============================================================================
// Self-Service Password Reset via SMTP
// =============================================================================

#[derive(Deserialize)]
pub struct PasswordResetReq {
    pub email: String,
}

pub async fn request_password_reset(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<PasswordResetReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !state.rate_limiter.check_and_record(&format!("pwreset:{}", cinfo.ip), 5, 900).await {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"error": "rate_limited"}))).into_response();
    }

    if let Ok(Some(user)) = state.db.get_user_by_email(&req.email).await {
        if user.auth_source == "local" && !user.disabled {
            // Check that at least one user tenant allows self-service password reset
            let memberships = state.db.list_user_memberships(&user.id).await.unwrap_or_default();
            let mut allowed = user.is_global_admin;
            for m in &memberships {
                if let Ok(Some(t)) = state.db.get_tenant(&m.tenant_id).await {
                    if t.modules.self_service_password_reset {
                        allowed = true;
                        break;
                    }
                }
            }
            if allowed {
                if let Ok(Some(smtp_cfg)) = state
                    .db
                    .get_setting_secret::<SmtpSettings>(&state.vault, "smtp_settings")
                    .await
                {
                    let raw_tok = random_token_urlsafe(32);
                    let hash = sha256_hex(raw_tok.as_bytes());
                    let exp = Utc::now() + Duration::minutes(30);
                    let _ = state.db.create_password_reset_token(&user.id, &hash, exp).await;
                    let proxy = state.proxy_settings.read().await.clone();
                    let link = format!("{}/reset-password?token={raw_tok}", proxy.public_url.trim_end_matches('/'));
                    let _ = smtp::send_email(
                        &smtp_cfg,
                        &user.email,
                        "Turnbuckle Password Reset",
                        &format!("Use the link below within 30 minutes to reset your password:\n\n{link}\n"),
                    )
                    .await;
                }
            }
        }
    }
    Json(serde_json::json!({ "ok": true, "message": "If an eligible account exists, a reset email has been sent." })).into_response()
}

#[derive(Deserialize)]
pub struct PasswordResetConfirmReq {
    pub token: String,
    pub new_password: String,
}

pub async fn confirm_password_reset(
    State(state): State<AppState>,
    Json(req): Json<PasswordResetConfirmReq>,
) -> impl IntoResponse {
    let new_hash = match hash_password(&req.new_password) {
        Ok(h) => h,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    let tok_hash = sha256_hex(req.token.as_bytes());
    match state.db.consume_password_reset_token(&tok_hash).await {
        Ok(Some(user_id)) => {
            if let Err(e) = state.db.set_user_password(&user_id, &new_hash).await {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            let _ = state.db.delete_web_sessions_for_user(&user_id).await;
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        _ => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_or_expired_token"}))).into_response(),
    }
}

// =============================================================================
// Endpoint Device Browser Auth Flow (Desktop Tray -> Web Login -> VPN Session)
// =============================================================================

#[derive(Deserialize)]
pub struct DeviceAuthStartReq {
    pub device_id: String,
}

pub async fn device_auth_start(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<DeviceAuthStartReq>,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    if !state
        .rate_limiter
        .check_and_record(&format!("device-auth-start:{}", cinfo.ip), 10, 300)
        .await
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }
    let Ok(Some(dev)) = state.db.get_device(&req.device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    // Require matching device authentication headers to prevent unauthenticated device-auth spam
    let hdr_id = headers.get("x-device-id").and_then(|v| v.to_str().ok()).unwrap_or("");
    let hdr_sec = headers.get("x-device-secret").and_then(|v| v.to_str().ok()).unwrap_or("");
    if hdr_id != dev.id
        || hdr_sec.is_empty()
        || !turnbuckle_crypto::constant_time_eq_hex(
            &dev.device_secret_hash,
            &sha256_hex(hdr_sec.as_bytes()),
        )
    {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_device_credentials"}))).into_response();
    }
    let user_code = format!(
        "{}-{}",
        &Uuid::new_v4().to_string()[..4].to_uppercase(),
        &Uuid::new_v4().to_string()[..4].to_uppercase()
    );
    let device_code = random_token_urlsafe(24);
    let rec = DeviceAuthRequestRecord {
        id: Uuid::new_v4().to_string(),
        device_id: dev.id.clone(),
        user_code: user_code.clone(),
        device_code_hash: sha256_hex(device_code.as_bytes()),
        state: "pending".to_string(),
        tenant_id: Some(dev.tenant_id),
        user_id: None,
        auth_method: None,
        mfa_verified: false,
        expires_at: Utc::now() + Duration::minutes(10),
        created_at: Utc::now(),
    };
    if let Err(e) = state.db.create_device_auth_request(&rec).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response();
    }
    let proxy = state.proxy_settings.read().await.clone();
    let verify_url = format!(
        "{}/device-auth?code={user_code}",
        proxy.public_url.trim_end_matches('/')
    );
    Json(serde_json::json!({
        "user_code": user_code,
        "device_code": device_code,
        "verification_url": verify_url,
        "expires_in_secs": 600
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct DeviceAuthApproveReq {
    pub user_code: String,
    pub tenant_id: Option<String>,
}

pub async fn device_auth_lookup(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<DeviceAuthApproveReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), false, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !state
        .rate_limiter
        .check_and_record(&format!("device-auth-lookup:{}", auth.user.id), 30, 300)
        .await
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }
    let Ok(Some(dar)) = state.db.get_device_auth_by_user_code(&q.user_code).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "code_not_found"}))).into_response();
    };
    if dar.expires_at < Utc::now() || dar.state != "pending" {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "code_expired_or_used"}))).into_response();
    }
    let Ok(Some(dev)) = state.db.get_device(&dar.device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    if !auth.user.is_global_admin && !auth.accessible_tenant_ids().contains(&dev.tenant_id) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "no_tenant_access"}))).into_response();
    }
    Json(serde_json::json!({
        "device_name": dev.name,
        "os": dev.os,
        "arch": dev.arch,
        "state": dev.state
    }))
    .into_response()
}

pub async fn device_auth_approve(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<DeviceAuthApproveReq>,
) -> impl IntoResponse {
    let auth = match authenticate_request(&state, &headers, connect.map(|c| c.0), true, &method).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if !state
        .rate_limiter
        .check_and_record(&format!("device-auth-approve:{}", auth.user.id), 20, 300)
        .await
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }
    let Ok(Some(dar)) = state.db.get_device_auth_by_user_code(&req.user_code).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "code_not_found"}))).into_response();
    };
    if dar.expires_at < Utc::now() || dar.state != "pending" {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "code_expired_or_used"}))).into_response();
    }
    let Ok(Some(mut dev)) = state.db.get_device(&dar.device_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "device_not_found"}))).into_response();
    };
    if dev.state == DeviceState::Revoked {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "device_revoked"}))).into_response();
    }
    // Never allow overriding a device's tenant with an arbitrary req.tenant_id
    if let Some(ref requested_tid) = req.tenant_id {
        if requested_tid != &dev.tenant_id {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "tenant_mismatch"}))).into_response();
        }
    }
    let target_tenant_id = dev.tenant_id.clone();
    if !auth.user.is_global_admin && !auth.accessible_tenant_ids().contains(&target_tenant_id) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "no_tenant_access"}))).into_response();
    }
    // Prevent taking over a device already bound to another user unless caller has TenantDevicesManage
    if let Some(ref existing_owner) = dev.owner_user_id {
        if existing_owner != &auth.user.id
            && !auth.has_tenant_perm(&target_tenant_id, turnbuckle_proto::Permission::TenantDevicesManage)
        {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "device_owned_by_other_user"}))).into_response();
        }
    }
    let Ok(Some(tenant)) = state.db.get_tenant(&target_tenant_id).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "tenant_not_found"}))).into_response();
    };

    // Enforce tenant MFA/Passkey/OIDC requirements for VPN session approval
    if tenant.session_policy.require_mfa && !auth.mfa_verified {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "mfa_required_for_tenant" })),
        )
            .into_response();
    }
    if tenant.session_policy.require_oidc && auth.user.auth_source != "oidc" {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "oidc_required_for_tenant" })),
        )
            .into_response();
    }

    // Atomically claim the device auth request BEFORE mutating device/session state (prevents TOCTOU races)
    match state
        .db
        .approve_device_auth(&dar.id, &auth.user.id, &tenant.id, &auth.user.auth_source, auth.mfa_verified)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "code_expired_or_used"})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response();
        }
    }

    // Bind floating device or re-activate paused device
    dev.owner_user_id = Some(auth.user.id.clone());
    if dev.state == DeviceState::FloatingUnassigned {
        dev.state = if tenant.session_policy.require_admin_device_approval {
            DeviceState::PendingApproval
        } else {
            DeviceState::Active
        };
    } else if dev.state == DeviceState::PausedReauth {
        dev.state = DeviceState::Active;
    }
    let _ = state.db.update_device(&dev).await;

    let now = Utc::now();
    let idle_exp = match tenant.session_policy.mode {
        SessionAuthMode::AlwaysOn => None,
        SessionAuthMode::Fixed => None,
        SessionAuthMode::RollingWindow => {
            Some(now + Duration::seconds(tenant.session_policy.idle_timeout_secs as i64))
        }
    };
    let hard_exp = match tenant.session_policy.mode {
        SessionAuthMode::AlwaysOn => None,
        _ => tenant
            .session_policy
            .max_lifetime_secs
            .map(|s| now + Duration::seconds(s as i64)),
    };

    let vpn_sess = VpnSessionRecord {
        id: Uuid::new_v4().to_string(),
        device_id: dev.id.clone(),
        user_id: auth.user.id.clone(),
        tenant_id: tenant.id.clone(),
        auth_method: auth.user.auth_source.clone(),
        mfa_verified: auth.mfa_verified,
        started_at: now,
        last_activity_at: now,
        idle_expires_at: idle_exp,
        hard_expires_at: hard_exp,
        warned_at: None,
        revoked_at: None,
    };
    let _ = state.db.upsert_vpn_session(&vpn_sess).await;

    // Immediately compile and push personalized branding + updated PeerMap over live WSS
    let brand = crate::routes::agent::build_personalized_branding_for_device(&state, &dev).await;
    state
        .hub
        .send_to_device(&dev.id, ControlWsMessage::BrandingUpdate { branding: brand })
        .await;
    if let Ok(pm) = peermap::compile_peer_map_for_device(&state, &dev.id).await {
        state
            .hub
            .send_to_device(&dev.id, ControlWsMessage::PeerMapUpdate { payload: pm })
            .await;
    }

    Json(serde_json::json!({
        "ok": true,
        "device_id": dev.id,
        "device_state": dev.state,
        "tenant_id": tenant.id
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct DeviceAuthPollQuery {
    pub device_code: String,
}

pub async fn device_auth_poll(
    State(state): State<AppState>,
    Query(q): Query<DeviceAuthPollQuery>,
) -> impl IntoResponse {
    let hash = sha256_hex(q.device_code.as_bytes());
    let Ok(Some(dar)) = state.db.get_device_auth_by_code_hash(&hash).await else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "not_found"}))).into_response();
    };
    if dar.expires_at < Utc::now() {
        return (StatusCode::GONE, Json(serde_json::json!({"status": "expired"}))).into_response();
    }
    Json(serde_json::json!({
        "status": dar.state,
        "user_id": dar.user_id,
        "tenant_id": dar.tenant_id
    }))
    .into_response()
}
