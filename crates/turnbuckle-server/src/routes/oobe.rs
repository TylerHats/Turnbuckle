//! Step-by-step Out-Of-Box Experience (OOBE) wizard & live self-tests.

use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use turnbuckle_crypto::{constant_time_eq_str, hash_password};
use turnbuckle_proto::{BrandingConfig, RelayNetworkConfig};

use crate::middleware::extract_client_info;
use crate::services::smtp;
use crate::state::{AppState, ProxySettings, SmtpSettings};

#[derive(Serialize)]
pub struct OobeStatusResponse {
    pub oobe_completed: bool,
    pub bootstrap_token_required: bool,
    pub detected_host: String,
    pub detected_proto: String,
    pub detected_ip: String,
    pub via_trusted_proxy: bool,
    pub branding: BrandingConfig,
    pub relay: RelayNetworkConfig,
}

async fn verify_oobe_bootstrap(
    state: &AppState,
    headers: &HeaderMap,
    body_token: Option<&str>,
) -> Result<(), axum::response::Response> {
    let expected = state.oobe_bootstrap_token.read().await.clone();
    let Some(exp) = expected else {
        return Ok(());
    };
    let supplied = headers
        .get("x-oobe-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| body_token.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");
    if !supplied.is_empty() && constant_time_eq_str(supplied, &exp) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "oobe_bootstrap_token_required",
                "message": "Valid first-boot setup token (X-Oobe-Token) is required."
            })),
        )
            .into_response())
    }
}

pub async fn get_oobe_status(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    let completed = *state.oobe_completed.read().await;
    let bootstrap_token_required = state.oobe_bootstrap_token.read().await.is_some();
    let branding = state.branding.read().await.clone();
    let relay = state.relay.get_config().await;
    Json(OobeStatusResponse {
        oobe_completed: completed,
        bootstrap_token_required,
        detected_host: cinfo.host,
        detected_proto: cinfo.proto,
        detected_ip: cinfo.ip.to_string(),
        via_trusted_proxy: cinfo.via_trusted_proxy,
        branding,
        relay,
    })
}

#[derive(Deserialize)]
pub struct TestProxyReq {
    pub public_url: String,
    pub behind_reverse_proxy: bool,
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub bootstrap_token: Option<String>,
}

#[derive(Serialize)]
pub struct ProxySelfTestCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

pub async fn test_proxy_setup(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<TestProxyReq>,
) -> impl IntoResponse {
    if *state.oobe_completed.read().await {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "OOBE already completed" })),
        )
            .into_response();
    }
    if let Err(e) = verify_oobe_bootstrap(&state, &headers, req.bootstrap_token.as_deref()).await {
        return e;
    }

    let nets: Vec<ipnet::IpNet> = req
        .trusted_proxies
        .iter()
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let peer = connect.map(|c| c.0);
    let cinfo = extract_client_info(peer, &headers, &nets);

    let mut checks = Vec::new();
    let parsed_url = url::Url::parse(req.public_url.trim());
    checks.push(match &parsed_url {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => ProxySelfTestCheck {
            name: "Public URL Format".to_string(),
            ok: true,
            detail: format!("Valid public origin: {u}"),
        },
        _ => ProxySelfTestCheck {
            name: "Public URL Format".to_string(),
            ok: false,
            detail: "Public URL must be a valid http:// or https:// URL.".to_string(),
        },
    });

    if req.behind_reverse_proxy {
        checks.push(ProxySelfTestCheck {
            name: "Trusted Proxy Peer Match".to_string(),
            ok: cinfo.via_trusted_proxy,
            detail: if cinfo.via_trusted_proxy {
                format!("Socket peer {} matches trusted proxy CIDR.", peer.map(|p| p.ip().to_string()).unwrap_or_default())
            } else {
                format!("Socket peer {} is NOT in trusted_proxies; X-Forwarded-* headers will be ignored.", peer.map(|p| p.ip().to_string()).unwrap_or_default())
            },
        });
        checks.push(ProxySelfTestCheck {
            name: "Forwarded Headers Present".to_string(),
            ok: cinfo.forwarded_for_raw.is_some(),
            detail: cinfo
                .forwarded_for_raw
                .map(|v| format!("X-Forwarded-For={v}, X-Forwarded-Proto={}", cinfo.proto))
                .unwrap_or_else(|| "No X-Forwarded-For header seen on this request.".to_string()),
        });
        if let Ok(u) = &parsed_url {
            let host_matches = u.host_str().map(|h| cinfo.host.starts_with(h)).unwrap_or(false);
            checks.push(ProxySelfTestCheck {
                name: "Host Header Alignment".to_string(),
                ok: host_matches,
                detail: format!("Request Host '{}' vs Public URL host '{}'", cinfo.host, u.host_str().unwrap_or("")),
            });
        }
    } else {
        checks.push(ProxySelfTestCheck {
            name: "Direct Listener Mode".to_string(),
            ok: true,
            detail: format!("Serving directly without reverse proxy header rewriting (client IP: {}).", cinfo.ip),
        });
    }

    let all_ok = checks.iter().all(|c| c.ok);
    Json(serde_json::json!({
        "all_ok": all_ok,
        "detected": {
            "ip": cinfo.ip.to_string(),
            "proto": cinfo.proto,
            "host": cinfo.host,
        },
        "checks": checks
    }))
    .into_response()
}

pub async fn test_relay_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(cfg): Json<RelayNetworkConfig>,
) -> impl IntoResponse {
    if *state.oobe_completed.read().await {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "OOBE already completed" })),
        )
            .into_response();
    }
    if let Err(e) = verify_oobe_bootstrap(&state, &headers, None).await {
        return e;
    }

    if let Err(e) = state.relay.apply_config(cfg).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "all_ok": false,
                "error": format!("Failed to bind relay ports: {e}")
            })),
        )
            .into_response();
    }

    let report = state.relay.run_self_tests(state.http_port).await;
    Json(report).into_response()
}

#[derive(Deserialize)]
pub struct TestSmtpReq {
    pub smtp: SmtpSettings,
    pub test_recipient: String,
    #[serde(default)]
    pub bootstrap_token: Option<String>,
}

pub async fn test_smtp_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TestSmtpReq>,
) -> impl IntoResponse {
    if *state.oobe_completed.read().await {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "OOBE already completed" })),
        )
            .into_response();
    }
    if let Err(e) = verify_oobe_bootstrap(&state, &headers, req.bootstrap_token.as_deref()).await {
        return e;
    }
    match smtp::send_email(
        &req.smtp,
        &req.test_recipient,
        "Turnbuckle OOBE SMTP Verification",
        "Your Turnbuckle SMTP configuration is working properly!",
    )
    .await
    {
        Ok(_) => Json(serde_json::json!({ "ok": true, "message": "Test email delivered." })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct CompleteOobeReq {
    pub app_name: String,
    pub primary_color: Option<String>,
    pub accent_color: Option<String>,
    pub secondary_color: Option<String>,
    pub proxy: ProxySettings,
    pub relay: RelayNetworkConfig,
    pub smtp: Option<SmtpSettings>,
    pub admin_email: String,
    pub admin_display_name: String,
    pub admin_password: String,
    pub initial_tenant_name: String,
    pub initial_tenant_slug: String,
    #[serde(default)]
    pub bootstrap_token: Option<String>,
}

pub async fn complete_oobe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CompleteOobeReq>,
) -> impl IntoResponse {
    let _guard = state.oobe_lock.lock().await;
    if *state.oobe_completed.read().await {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "OOBE already completed" })),
        )
            .into_response();
    }
    if let Err(e) = verify_oobe_bootstrap(&state, &headers, req.bootstrap_token.as_deref()).await {
        return e;
    }

    let pw_hash = match hash_password(&req.admin_password) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    let mut branding = state.branding.read().await.clone();
    if !req.app_name.trim().is_empty() {
        branding.app_name = req.app_name.trim().to_string();
    }
    if let Some(c) = req.primary_color {
        branding.primary_color = c;
    }
    if let Some(c) = req.accent_color {
        branding.accent_color = c;
    }
    if let Some(c) = req.secondary_color {
        branding.secondary_color = c;
    }
    branding.revision += 1;

    let res: anyhow::Result<()> = async {
        state.db.set_setting("branding_config", &branding).await?;
        state.db.set_setting("proxy_settings", &req.proxy).await?;
        state.db.set_setting("relay_config", &req.relay).await?;
        if let Some(smtp_cfg) = &req.smtp {
            state
                .db
                .set_setting_secret(&state.vault, "smtp_settings", smtp_cfg)
                .await?;
        }

        let tenant = state
            .db
            .create_tenant(&req.initial_tenant_name, &req.initial_tenant_slug, None, 500)
            .await?;
        let user = state
            .db
            .create_user(
                &req.admin_email,
                &req.admin_display_name,
                Some(&pw_hash),
                "local",
                None,
                true,
            )
            .await?;
        state
            .db
            .assign_user_tenant(&user.id, &tenant.id, "role-global-admin", true)
            .await?;
        state.db.set_setting("oobe_completed", &true).await?;
        state
            .db
            .append_audit(
                &state.vault,
                Some(&tenant.id),
                Some(&user.id),
                Some(&user.email),
                "oobe.completed",
                "system",
                Some(&tenant.id),
                "oobe",
                &serde_json::json!({ "tenant_slug": tenant.slug }),
            )
            .await?;
        Ok(())
    }
    .await;

    if let Err(e) = res {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response();
    }

    let parsed_nets = crate::state::parse_proxy_nets(&req.proxy.trusted_proxies);
    *state.branding.write().await = branding;
    *state.proxy_settings.write().await = req.proxy;
    *state.parsed_trusted_proxies.write().await = parsed_nets;
    *state.oobe_completed.write().await = true;
    *state.oobe_bootstrap_token.write().await = None;
    let _ = std::fs::remove_file(state.data_dir.join(".oobe-bootstrap-token"));
    let _ = state.relay.apply_config(req.relay).await;

    Json(serde_json::json!({ "ok": true, "message": "Turnbuckle setup complete." })).into_response()
}
