//! Operational health, readiness, and Prometheus `/metrics` endpoints.

use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use turnbuckle_crypto::constant_time_eq_hex;

use crate::middleware::extract_client_info;
use crate::state::{AppState, SecuritySettings};

pub async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": state.version
    }))
}

pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.list_tenants().await {
        Ok(tenants) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "oobe_completed": *state.oobe_completed.read().await,
                "tenants": tenants.len(),
                "ha_mode": state.ha_mode,
                "ha_node_id": state.ha_node_id
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "unavailable",
                "error": e.to_string()
            })),
        )
            .into_response(),
    }
}

pub async fn prometheus_metrics(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let trusted = state.trusted_proxy_nets().await;
    let cinfo = extract_client_info(connect.map(|c| c.0), &headers, &trusted);
    let is_loopback = cinfo.ip.is_loopback();

    let env_tok = std::env::var("TURNBUCKLE_METRICS_TOKEN").unwrap_or_default();
    let cfg_tok = state
        .db
        .get_setting_secret::<SecuritySettings>(&state.vault, "security_settings")
        .await
        .ok()
        .flatten()
        .map(|s| s.metrics_token)
        .unwrap_or_default();
    let expected_tok = if !env_tok.trim().is_empty() {
        env_tok.trim().to_string()
    } else {
        cfg_tok.trim().to_string()
    };

    let bearer_ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .map(|given| !expected_tok.is_empty() && constant_time_eq_hex(given, &expected_tok))
        .unwrap_or(false);

    if !is_loopback && !bearer_ok {
        return (StatusCode::UNAUTHORIZED, "Metrics require loopback access or Bearer token").into_response();
    }

    let uptime = (Utc::now() - state.started_at).num_seconds().max(0);
    let tenants = state.db.list_tenants().await.unwrap_or_default().len();
    let devices = state.db.list_all_devices().await.unwrap_or_default();
    let active_vpn = state.db.list_active_vpn_sessions().await.unwrap_or_default().len();
    let online_agents = state.hub.online_count().await;

    let mut state_counts: HashMap<&'static str, usize> = HashMap::new();
    for d in &devices {
        *state_counts
            .entry(turnbuckle_db::state_str(d.state))
            .or_insert(0) += 1;
    }

    let auth_attempts = state.auth_attempts_total.load(Ordering::Relaxed);
    let downloads_total = state.downloads_total.load(Ordering::Relaxed);

    let mut body = String::new();
    body.push_str("# HELP turnbuckle_info Build metadata.\n# TYPE turnbuckle_info gauge\n");
    body.push_str(&format!("turnbuckle_info{{version=\"{}\"}} 1\n", state.version));
    body.push_str("# HELP turnbuckle_uptime_seconds Control plane uptime in seconds.\n# TYPE turnbuckle_uptime_seconds gauge\n");
    body.push_str(&format!("turnbuckle_uptime_seconds {uptime}\n"));
    body.push_str("# HELP turnbuckle_tenants_total Total configured tenants.\n# TYPE turnbuckle_tenants_total gauge\n");
    body.push_str(&format!("turnbuckle_tenants_total {tenants}\n"));
    body.push_str("# HELP turnbuckle_devices_total Devices grouped by state.\n# TYPE turnbuckle_devices_total gauge\n");
    for st in ["floating_unassigned", "pending_approval", "active", "paused_reauth", "paused_posture", "revoked"] {
        let c = state_counts.get(st).copied().unwrap_or(0);
        body.push_str(&format!("turnbuckle_devices_total{{state=\"{st}\"}} {c}\n"));
    }
    body.push_str("# HELP turnbuckle_agents_online Connected agent WSS sessions.\n# TYPE turnbuckle_agents_online gauge\n");
    body.push_str(&format!("turnbuckle_agents_online {online_agents}\n"));
    body.push_str("# HELP turnbuckle_vpn_sessions_active Active non-revoked VPN sessions.\n# TYPE turnbuckle_vpn_sessions_active gauge\n");
    body.push_str(&format!("turnbuckle_vpn_sessions_active {active_vpn}\n"));
    body.push_str("# HELP turnbuckle_auth_attempts_total Total login and SSO attempts.\n# TYPE turnbuckle_auth_attempts_total counter\n");
    body.push_str(&format!("turnbuckle_auth_attempts_total {auth_attempts}\n"));
    body.push_str("# HELP turnbuckle_downloads_total Total installer downloads served.\n# TYPE turnbuckle_downloads_total counter\n");
    body.push_str(&format!("turnbuckle_downloads_total {downloads_total}\n"));

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}
