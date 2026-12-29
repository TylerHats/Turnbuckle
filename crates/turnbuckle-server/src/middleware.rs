//! Security middleware, reverse-proxy-aware client IP extraction, CSRF protection,
//! strict Content-Security-Policy headers, OOBE gate, and RBAC permission checks.

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use turnbuckle_crypto::sha256_hex;
use turnbuckle_db::{UserRecord, UserTenantMembership};
use turnbuckle_proto::Permission;

use crate::state::AppState;

pub const SESSION_COOKIE_NAME: &str = "tb_session";

#[derive(Clone, Debug)]
pub struct ClientInfo {
    pub ip: IpAddr,
    pub proto: String,
    pub host: String,
    pub via_trusted_proxy: bool,
    pub forwarded_for_raw: Option<String>,
}

pub fn extract_client_info(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_nets: &[IpNet],
) -> ClientInfo {
    let peer_ip = peer
        .map(|s| s.ip())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
    let is_trusted = trusted_nets.iter().any(|net| net.contains(&peer_ip));

    let forwarded_for_raw = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let ip = if is_trusted {
        // Walk X-Forwarded-For right-to-left, skipping trusted proxy hops, to prevent spoofing
        // of the client IP (e.g., forging 127.0.0.1 to bypass /metrics auth or rate limits).
        forwarded_for_raw
            .as_deref()
            .and_then(|s| {
                let hops: Vec<IpAddr> = s
                    .split(',')
                    .filter_map(|p| p.trim().parse::<IpAddr>().ok())
                    .collect();
                hops.iter()
                    .rev()
                    .find(|hop| !trusted_nets.iter().any(|net| net.contains(*hop)))
                    .copied()
                    .or_else(|| hops.last().copied())
            })
            .or_else(|| {
                headers
                    .get("x-real-ip")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    let proto = if is_trusted {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(',').next().unwrap_or("http").trim().to_lowercase())
            .unwrap_or_else(|| "http".to_string())
    } else {
        "http".to_string()
    };

    let host = headers
        .get("x-forwarded-host")
        .filter(|_| is_trusted)
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .to_string();

    ClientInfo {
        ip,
        proto,
        host,
        via_trusted_proxy: is_trusted,
        forwarded_for_raw,
    }
}

pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    headers.insert(
        header::REFERRER_POLICY,
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    // Strict CSP: zero 'unsafe-eval', self-hosted scripts & styles
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'".parse().unwrap(),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=15552000".parse().unwrap(),
    );
    headers.insert(
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=()".parse().unwrap(),
    );
    headers.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
    headers.insert("x-dns-prefetch-control", "off".parse().unwrap());
    resp
}

pub async fn oobe_gate_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let completed = *state.oobe_completed.read().await;
    if !completed
        && path.starts_with("/api/")
        && !path.starts_with("/api/oobe")
        && !path.starts_with("/api/health")
        && !path.starts_with("/api/readyz")
        && !path.starts_with("/api/branding/public")
    {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            Json(serde_json::json!({
                "error": "oobe_required",
                "message": "Initial Out-of-Box Setup (OOBE) has not been completed yet."
            })),
        )
            .into_response();
    }
    next.run(req).await
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub user: UserRecord,
    pub session_id: String,
    pub mfa_verified: bool,
    pub mfa_verified_at: Option<chrono::DateTime<Utc>>,
    pub memberships: Vec<UserTenantMembership>,
    pub client_ip: String,
}

impl AuthContext {
    pub fn has_system_perm(&self, perm: Permission) -> bool {
        self.user.is_global_admin
            || self
                .memberships
                .iter()
                .any(|m| m.permissions.contains(&perm))
    }

    pub fn has_tenant_perm(&self, tenant_id: &str, perm: Permission) -> bool {
        if self.user.is_global_admin {
            return true;
        }
        self.memberships
            .iter()
            .any(|m| m.tenant_id == tenant_id && m.permissions.contains(&perm))
    }

    pub fn accessible_tenant_ids(&self) -> BTreeSet<String> {
        self.memberships.iter().map(|m| m.tenant_id.clone()).collect()
    }
}

pub async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    require_csrf_on_mutation: bool,
    method: &Method,
) -> Result<AuthContext, (StatusCode, Json<serde_json::Value>)> {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(peer, headers, &trusted);

    // Check Bearer token first, else HttpOnly session cookie
    let mut from_cookie = false;
    let raw_token = if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
            .map(|s| s.trim().to_string())
    } else {
        None
    }
    .or_else(|| {
        from_cookie = true;
        headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|cookies| {
                cookies.split(';').find_map(|part| {
                    let (k, v) = part.trim().split_once('=')?;
                    (k == SESSION_COOKIE_NAME).then(|| v.trim().to_string())
                })
            })
    });

    let Some(token) = raw_token.filter(|t| !t.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        ));
    };

    if from_cookie && require_csrf_on_mutation && is_mutating_method(method) {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs.eq_ignore_ascii_case("cross-site") {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "csrf_cross_site" })),
                ));
            }
        }
        let proxy = state.proxy_settings.read().await;
        let expected_origin = origin_of(&proxy.public_url);
        let req_origin = format!("{}://{}", cinfo.proto, cinfo.host);
        let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "csrf_origin_required" })),
            ));
        };
        if origin != expected_origin && origin != req_origin {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "csrf_origin_mismatch" })),
            ));
        }
    }

    let token_hash = sha256_hex(token.as_bytes());
    let Ok(Some(sess)) = state.db.get_web_session_by_hash(&token_hash).await else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_session" })),
        ));
    };

    if sess.expires_at < Utc::now() {
        let _ = state.db.delete_web_session(&sess.id).await;
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "session_expired" })),
        ));
    }

    let Ok(Some(user)) = state.db.get_user_by_id(&sess.user_id).await else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "user_not_found" })),
        ));
    };

    if user.disabled {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "account_disabled" })),
        ));
    }

    let memberships = state
        .db
        .list_user_memberships(&user.id)
        .await
        .unwrap_or_default();

    Ok(AuthContext {
        user,
        session_id: sess.id,
        mfa_verified: sess.mfa_verified,
        mfa_verified_at: sess.mfa_verified_at,
        memberships,
        client_ip: cinfo.ip.to_string(),
    })
}

pub async fn require_admin_step_up(
    state: &AppState,
    auth: &AuthContext,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let sec = state
        .db
        .get_setting_secret::<crate::state::SecuritySettings>(&state.vault, "security_settings")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    if !sec.require_admin_step_up_mfa {
        return Ok(());
    }
    let window = chrono::Duration::seconds(sec.step_up_window_secs.max(60) as i64);
    let fresh = auth
        .mfa_verified_at
        .map(|ts| Utc::now() - ts <= window)
        .unwrap_or(false);
    if !fresh {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "step_up_mfa_required" })),
        ));
    }
    Ok(())
}

fn is_mutating_method(m: &Method) -> bool {
    matches!(*m, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
}

fn origin_of(url_str: &str) -> String {
    url::Url::parse(url_str)
        .map(|u| {
            let host = u.host_str().unwrap_or("localhost");
            match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
                None => format!("{}://{}", u.scheme(), host),
            }
        })
        .unwrap_or_else(|_| url_str.to_string())
}

pub fn peer_ip_opt(connect: Option<ConnectInfo<SocketAddr>>) -> Option<SocketAddr> {
    connect.map(|ConnectInfo(addr)| addr)
}
