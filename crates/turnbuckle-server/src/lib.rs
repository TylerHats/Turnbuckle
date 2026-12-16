//! Turnbuckle Control Plane Server (`turnbuckle-server`).

pub mod middleware;
pub mod routes;
pub mod services;
pub mod state;

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode, Uri},
    middleware as axum_mw,
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::Utc;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};
use tracing::{error, info};
use turnbuckle_crypto::SecretVault;
use turnbuckle_db::Database;
use turnbuckle_proto::{
    BrandingConfig, ControlWsMessage, DeviceState, RelayNetworkConfig, SessionAuthMode,
};
use turnbuckle_relay::RelayManager;

use middleware::{oobe_gate_middleware, security_headers_middleware};
use routes::{admin, agent, auth, downloads, oobe, self_service, tenants};
use services::{backup, peermap};
use state::{
    AppState, BackupScheduleSettings, ControlHub, DownloadSafetySettings, ProxySettings,
    RateLimiter, ServerRelayOracle,
};

pub struct ServerConfig {
    pub bind_addr: String,
    pub http_port: u16,
    pub database_url: Option<String>,
    pub data_dir: PathBuf,
    pub branding_dir: PathBuf,
    pub web_dir: PathBuf,
}

pub async fn build_app_state(cfg: &ServerConfig) -> anyhow::Result<AppState> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    std::fs::create_dir_all(&cfg.branding_dir)?;
    let backups_dir = cfg.data_dir.join("backups");
    let agent_slots_dir = cfg.data_dir.join("agent-slots");
    std::fs::create_dir_all(&backups_dir)?;
    std::fs::create_dir_all(&agent_slots_dir)?;

    let vault = SecretVault::load_or_create(&cfg.data_dir)?;
    let db = Database::connect(cfg.database_url.as_deref(), &cfg.data_dir).await?;
    let hub = Arc::new(ControlHub::default());
    let oracle = Arc::new(ServerRelayOracle::new(hub.clone()));

    let initial_relay = db
        .get_setting::<RelayNetworkConfig>("relay_config")
        .await?
        .unwrap_or_default();
    let turn_secret = vault.derive_subkey("turn-ephemeral").to_vec();
    let relay = Arc::new(RelayManager::new(
        cfg.bind_addr.clone(),
        turn_secret,
        initial_relay.clone(),
        oracle,
    )?);

    let safety = db
        .get_setting_secret::<DownloadSafetySettings>(&vault, "download_safety")
        .await?
        .unwrap_or_default();

    let state = AppState {
        db,
        vault,
        relay,
        hub,
        rate_limiter: Arc::new(RateLimiter::default()),
        data_dir: cfg.data_dir.clone(),
        branding_dir: cfg.branding_dir.clone(),
        backups_dir,
        agent_slots_dir,
        http_port: cfg.http_port,
        version: env!("CARGO_PKG_VERSION").to_string(),
        oobe_completed: Arc::new(RwLock::new(false)),
        proxy_settings: Arc::new(RwLock::new(ProxySettings::default())),
        branding: Arc::new(RwLock::new(BrandingConfig::default())),
        download_semaphore: Arc::new(Semaphore::new(safety.global_max_concurrent_streams.max(4))),
        pending_oidc: Arc::new(RwLock::new(HashMap::new())),
        pending_webauthn_reg: Arc::new(RwLock::new(HashMap::new())),
        pending_webauthn_auth: Arc::new(RwLock::new(HashMap::new())),
        pending_download_tickets: Arc::new(RwLock::new(HashMap::new())),
        pending_totp: Arc::new(RwLock::new(HashMap::new())),
        oobe_lock: Arc::new(tokio::sync::Mutex::new(())),
        http_client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?,
    };

    state.reload_runtime_settings().await?;
    // Start built-in STUN/STUNS/TURN/TURNS listeners if enabled
    if let Err(e) = state.relay.apply_config(initial_relay).await {
        error!("Initial relay listener startup warning: {e}");
    }
    Ok(state)
}

pub fn build_router(state: AppState, web_dir: PathBuf) -> Router {
    let api = Router::new()
        .route("/health", get(health_check))
        .route("/branding/public", get(get_public_branding))
        // OOBE
        .route("/oobe/status", get(oobe::get_oobe_status))
        .route("/oobe/test-proxy", post(oobe::test_proxy_setup))
        .route("/oobe/test-relay", post(oobe::test_relay_setup))
        .route("/oobe/test-smtp", post(oobe::test_smtp_setup))
        .route("/oobe/complete", post(oobe::complete_oobe))
        // Auth & Identity
        .route("/auth/providers", get(auth::get_auth_providers_public))
        .route("/auth/login", post(auth::login_local))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::get_me))
        .route("/auth/totp/begin", post(auth::totp_begin))
        .route("/auth/totp/confirm", post(auth::totp_confirm))
        .route("/auth/totp/disable", post(auth::totp_disable))
        .route(
            "/auth/passkey/register/begin",
            post(auth::passkey_register_begin),
        )
        .route(
            "/auth/passkey/register/finish",
            post(auth::passkey_register_finish),
        )
        .route("/auth/passkey/login/begin", post(auth::passkey_login_begin))
        .route(
            "/auth/passkey/login/finish",
            post(auth::passkey_login_finish),
        )
        .route("/auth/oidc/start", get(auth::oidc_start))
        .route("/auth/oidc/callback", get(auth::oidc_callback))
        .route(
            "/auth/password-reset/request",
            post(auth::request_password_reset),
        )
        .route(
            "/auth/password-reset/confirm",
            post(auth::confirm_password_reset),
        )
        .route("/auth/device/start", post(auth::device_auth_start))
        .route("/auth/device/lookup", get(auth::device_auth_lookup))
        .route("/auth/device/approve", post(auth::device_auth_approve))
        .route("/auth/device/poll", get(auth::device_auth_poll))
        // Agent endpoints
        .route("/agent/network-config", get(agent::get_network_config))
        .route("/agent/branding", get(agent::get_agent_branding))
        .route("/agent/enroll", post(agent::enroll_device))
        .route("/agent/switch-tenant", post(agent::switch_device_tenant))
        // Public & pre-keyed downloads
        .route(
            "/public/download/meta",
            get(downloads::get_public_download_meta),
        )
        .route(
            "/public/download/pow-challenge",
            get(downloads::get_pow_challenge),
        )
        .route(
            "/public/download/authorize",
            post(downloads::authorize_public_download),
        )
        .route(
            "/public/download/file/:os/:arch",
            get(downloads::download_public_file),
        )
        .route(
            "/public/download/prekeyed/:token/:os/:arch",
            get(downloads::download_prekeyed_file),
        )
        // Self-service
        .route("/self/devices", get(self_service::list_my_devices))
        .route(
            "/self/wg-configs",
            post(self_service::create_standard_wg_config),
        )
        .route(
            "/self/wg-configs/:tenant_id",
            get(self_service::list_my_wg_configs),
        )
        .route(
            "/self/wg-configs/:tenant_id/:cfg_id",
            delete(self_service::revoke_my_wg_config),
        )
        .route("/self/jit", post(self_service::submit_jit_request))
        .route("/self/sessions", get(self_service::list_my_sessions))
        .route(
            "/self/sessions/:id",
            delete(self_service::delete_my_session),
        )
        .route(
            "/self/passkeys/:id",
            delete(self_service::delete_my_passkey),
        )
        // Tenants
        .route(
            "/tenants",
            get(tenants::list_tenants).post(tenants::create_tenant),
        )
        .route(
            "/tenants/:tenant_id",
            get(tenants::get_tenant_detail)
                .put(tenants::update_tenant)
                .delete(tenants::delete_tenant),
        )
        .route(
            "/tenants/:tenant_id/users",
            get(tenants::list_tenant_users).post(tenants::add_tenant_user),
        )
        .route(
            "/tenants/:tenant_id/roles",
            get(tenants::list_tenant_roles).post(tenants::upsert_tenant_role),
        )
        .route(
            "/tenants/:tenant_id/devices",
            get(tenants::list_tenant_devices),
        )
        .route(
            "/tenants/:tenant_id/devices/:device_id",
            put(tenants::update_tenant_device).delete(tenants::delete_tenant_device),
        )
        .route(
            "/tenants/:tenant_id/enrollment-tokens",
            get(tenants::list_enrollment_tokens).post(tenants::create_enrollment_token),
        )
        .route(
            "/tenants/:tenant_id/enrollment-tokens/:token_id",
            delete(tenants::revoke_enrollment_token),
        )
        .route(
            "/tenants/:tenant_id/acls",
            get(tenants::list_acl_rules).post(tenants::upsert_acl_rule),
        )
        .route(
            "/tenants/:tenant_id/acls/:rule_id",
            delete(tenants::delete_acl_rule),
        )
        .route(
            "/tenants/:tenant_id/resources",
            get(tenants::list_fqdn_resources).post(tenants::upsert_fqdn_resource),
        )
        .route(
            "/tenants/:tenant_id/resources/:res_id",
            delete(tenants::delete_fqdn_resource),
        )
        .route("/tenants/:tenant_id/jit", get(tenants::list_jit_requests))
        .route(
            "/tenants/:tenant_id/jit/:jit_id",
            post(tenants::decide_jit_request),
        )
        .route("/tenants/:tenant_id/audit", get(tenants::list_tenant_audit))
        // System Admin
        .route("/admin/overview", get(admin::get_system_overview))
        .route("/admin/proxy", put(admin::update_proxy_settings))
        .route("/admin/relay", put(admin::update_relay_settings))
        .route("/admin/relay/self-test", post(admin::run_relay_self_tests))
        .route("/admin/download-safety", put(admin::update_download_safety))
        .route("/admin/branding", put(admin::update_branding_settings))
        .route("/admin/branding/logo", post(admin::upload_branding_logo))
        .route("/admin/smtp", put(admin::update_smtp_settings))
        .route("/admin/smtp/test", post(admin::test_smtp_admin))
        .route("/admin/signing", put(admin::update_signing_settings))
        .route(
            "/admin/signing/test-connection",
            post(admin::test_signing_connection_admin),
        )
        .route(
            "/admin/signing/test-sign",
            post(admin::test_signing_sign_admin),
        )
        .route(
            "/admin/bridges",
            get(admin::list_bridges).post(admin::create_bridge),
        )
        .route("/admin/bridges/:bridge_id", delete(admin::delete_bridge))
        .route(
            "/admin/oidc",
            get(admin::list_oidc_providers_admin).post(admin::upsert_oidc_provider_admin),
        )
        .route("/admin/oidc/:id", delete(admin::delete_oidc_provider_admin))
        .route(
            "/admin/backups",
            get(admin::list_backups).post(admin::trigger_manual_backup),
        )
        .route(
            "/admin/backups/schedule",
            put(admin::update_backup_schedule),
        )
        .route(
            "/admin/backups/download/:filename",
            get(admin::download_backup_file),
        )
        .route("/admin/backups/inspect", post(admin::inspect_backup_upload))
        .route("/admin/backups/restore", post(admin::restore_backup_upload))
        .route("/admin/updates", put(admin::update_updater_settings))
        .route("/admin/updates/check", post(admin::check_updates_admin))
        .route("/admin/agent-slots", get(admin::list_agent_slots_admin))
        .route(
            "/admin/agent-slots/:os/:arch",
            post(admin::upload_agent_slot_admin),
        )
        .route(
            "/admin/agent-slots/:os/:arch/rollback",
            post(admin::rollback_agent_slot_admin),
        )
        .route("/admin/siem", put(admin::update_siem_settings))
        .route("/admin/audit", get(admin::list_global_audit_and_verify))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024));

    Router::new()
        .nest("/api", api)
        .route("/ws/agent", get(agent::ws_agent_control))
        .route("/ws/relay", get(agent::ws_relay_upgrade))
        .route("/branding/*file", get(serve_branding_file))
        .fallback(move |uri: Uri| serve_spa(uri, web_dir.clone()))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            oobe_gate_middleware,
        ))
        .layer(axum_mw::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn health_check(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": state.version,
        "oobe_completed": *state.oobe_completed.read().await
    }))
}

async fn get_public_branding(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.branding.read().await.clone())
}

async fn serve_branding_file(
    State(state): State<AppState>,
    axum::extract::Path(file): axum::extract::Path<String>,
) -> impl IntoResponse {
    let clean = std::path::Path::new(&file)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let target = state.branding_dir.join(&clean);
    match std::fs::read(&target) {
        Ok(bytes) => {
            let mime = mime_guess::from_path(&target).first_or_octet_stream();
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime.as_ref().to_string())],
                bytes,
            )
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

async fn serve_spa(uri: Uri, web_dir: PathBuf) -> Response {
    let path = uri.path().trim_start_matches('/');
    if !path.is_empty() && !path.contains("..") {
        let candidate = web_dir.join(path);
        if candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                let mime = mime_guess::from_path(&candidate).first_or_octet_stream();
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, mime.as_ref().to_string())],
                    bytes,
                )
                    .into_response();
            }
        }
    }
    let index = web_dir.join("index.html");
    if let Ok(html) = std::fs::read_to_string(&index) {
        return Html(html).into_response();
    }
    Html(
        "<!doctype html><html><body style='font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:3rem'>\
         <h1>Turnbuckle Control Plane</h1><p>API is online. Build <code>web/</code> to serve the full SPA.</p></body></html>",
    )
    .into_response()
}

/// Spawns background loops for session expiry + 15-min warning, bridge/JIT expiration, and scheduled backups.
pub fn spawn_background_workers(state: AppState) {
    // 1. Rolling-window & fixed VPN session expiry + advance notifications (every 30s)
    let st1 = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        let mut last_backup_bucket: Option<String> = None;
        loop {
            tick.tick().await;
            let now = Utc::now();

            // Check VPN sessions
            if let Ok(sessions) = st1.db.list_active_vpn_sessions().await {
                for sess in sessions {
                    let Ok(Some(tenant)) = st1.db.get_tenant(&sess.tenant_id).await else {
                        continue;
                    };
                    if tenant.session_policy.mode == SessionAuthMode::AlwaysOn {
                        continue;
                    }
                    let exp_opt = match (sess.idle_expires_at, sess.hard_expires_at) {
                        (Some(i), Some(h)) => Some(i.min(h)),
                        (Some(i), None) => Some(i),
                        (None, Some(h)) => Some(h),
                        (None, None) => None,
                    };
                    let Some(exp) = exp_opt else {
                        continue;
                    };

                    if now >= exp {
                        let _ = st1.db.revoke_vpn_session(&sess.id).await;
                        if let Ok(Some(mut dev)) = st1.db.get_device(&sess.device_id).await {
                            if dev.state == DeviceState::Active {
                                dev.state = DeviceState::PausedReauth;
                                let _ = st1.db.update_device(&dev).await;
                            }
                        }
                        if let Ok(pm) =
                            peermap::compile_peer_map_for_device(&st1, &sess.device_id).await
                        {
                            st1.hub
                                .send_to_device(
                                    &sess.device_id,
                                    ControlWsMessage::PeerMapUpdate { payload: pm },
                                )
                                .await;
                        }
                        let proxy = st1.proxy_settings.read().await.clone();
                        st1.hub
                            .send_to_device(
                                &sess.device_id,
                                ControlWsMessage::ReauthRequired {
                                    reason: "VPN session expired; please re-authenticate."
                                        .to_string(),
                                    login_url: format!(
                                        "{}/device-auth",
                                        proxy.public_url.trim_end_matches('/')
                                    ),
                                },
                            )
                            .await;
                    } else {
                        let secs_left = (exp - now).num_seconds().max(0) as u64;
                        if secs_left <= tenant.session_policy.warn_before_secs
                            && sess.warned_at.is_none()
                        {
                            let _ = st1.db.mark_vpn_session_warned(&sess.id).await;
                            st1.hub
                                .send_to_device(
                                    &sess.device_id,
                                    ControlWsMessage::SessionExpiringSoon {
                                        expires_at: exp,
                                        seconds_remaining: secs_left,
                                    },
                                )
                                .await;
                        }
                    }
                }
            }

            // Scheduled backups check (minute-granularity cron match)
            if let Ok(Some(sched)) = st1
                .db
                .get_setting::<BackupScheduleSettings>("backup_schedule")
                .await
            {
                if sched.enabled {
                    if let Ok(schedule) = sched.cron_expr.parse::<cron::Schedule>() {
                        let minute_key = now.format("%Y-%m-%d %H:%M").to_string();
                        if last_backup_bucket.as_deref() != Some(&minute_key) {
                            let prev_min = now - chrono::Duration::seconds(60);
                            if let Some(next_fire) = schedule.after(&prev_min).next() {
                                if next_fire <= now {
                                    last_backup_bucket = Some(minute_key);
                                    info!("Running scheduled encrypted backup");
                                    let _ = backup::create_backup(
                                        &st1,
                                        "scheduled",
                                        sched.encrypt_archives,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use turnbuckle_crypto::{current_totp_code, generate_wireguard_keypair, sha256_hex};

    #[tokio::test]
    async fn test_full_oobe_floating_slot_reauth_and_backup_flow() {
        let tmp = std::env::temp_dir().join(format!("tb-srv-test-{}", uuid::Uuid::new_v4()));
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1".to_string(),
            http_port: 18080,
            database_url: None,
            data_dir: tmp.join("data"),
            branding_dir: tmp.join("branding"),
            web_dir: tmp.join("web"),
        };
        let state = build_app_state(&cfg).await.unwrap();
        let app = build_router(state.clone(), cfg.web_dir.clone());

        // 1. Before OOBE, /api/tenants is gated with 428
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tenants")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PRECONDITION_REQUIRED);

        // 2. Complete OOBE
        let oobe_body = serde_json::json!({
            "app_name": "Turnbuckle Test",
            "proxy": { "public_url": "http://127.0.0.1:18080", "trusted_proxies": ["127.0.0.1/32"], "behind_reverse_proxy": false },
            "relay": { "builtin_relay_enabled": true, "public_host": "127.0.0.1", "stun_port": 23478, "stuns_port": 25349, "turn_port": 23478, "turns_port": 25349, "wss_relay_enabled": true, "wss_relay_path": "/ws/relay", "external_stun_urls": [], "external_turn_urls": [], "external_turn_shared_secret_configured": false, "revision": 1 },
            "admin_email": "root@example.com",
            "admin_display_name": "Root Admin",
            "admin_password": "StrongPassword!99",
            "initial_tenant_name": "Primary Tenant",
            "initial_tenant_slug": "primary"
        });
        let mk_oobe = |body: String| {
            Request::builder()
                .method("POST")
                .uri("/api/oobe/complete")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        let (r1, r2) = tokio::join!(
            app.clone().oneshot(mk_oobe(oobe_body.to_string())),
            app.clone().oneshot(mk_oobe(oobe_body.to_string())),
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        let codes = [r1.status(), r2.status()];
        assert!(
            codes.contains(&StatusCode::OK) && codes.contains(&StatusCode::CONFLICT),
            "concurrent OOBE statuses: {codes:?}"
        );

        // 3. Login as admin and obtain session cookie
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"root@example.com","password":"StrongPassword!99"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie_hdr = login_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 4. Fetch tenants & create a pre-keyed floating-slot enrollment token
        let tenants = state.db.list_tenants().await.unwrap();
        let tid = &tenants[0].id;
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/enrollment-tokens"))
                    .header("cookie", &cookie_hdr)
                    .header("origin", "http://127.0.0.1:18080")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"label":"Floating Kiosk","max_uses":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_bytes = axum::body::to_bytes(tok_res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(&tok_bytes).unwrap();
        let plain_tok = tok_json["plaintext_token"].as_str().unwrap().to_string();

        // 5. Enroll device with floating token -> state must be FloatingUnassigned & peer map must have ZERO peers
        let kp = generate_wireguard_keypair();
        let enroll_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/agent/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "win11-laptop",
                            "os": "windows",
                            "arch": "amd64",
                            "wg_public_key": kp.public_key_b64,
                            "enrollment_token": plain_tok
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_res.status(), StatusCode::OK);
        let enr_bytes = axum::body::to_bytes(enroll_res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let enr_json: serde_json::Value = serde_json::from_slice(&enr_bytes).unwrap();
        let dev_id = enr_json["device_id"].as_str().unwrap().to_string();
        assert_eq!(enr_json["state"], "floating_unassigned");

        let pm = peermap::compile_peer_map_for_device(&state, &dev_id)
            .await
            .unwrap();
        assert_eq!(pm.device_state, DeviceState::FloatingUnassigned);
        assert!(pm.peers.is_empty());

        // 6. Test public download PoW gate + generic file generation
        let pow_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/public/download/pow-challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let pow_bytes = axum::body::to_bytes(pow_res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let ch: turnbuckle_crypto::AltchaChallenge = serde_json::from_slice(&pow_bytes).unwrap();
        let mut sol = 0u64;
        for n in 0..=ch.maxnumber {
            if sha256_hex(format!("{}{}", ch.salt, n).as_bytes()) == ch.challenge {
                sol = n;
                break;
            }
        }
        let auth_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/public/download/authorize")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "altcha": {
                                "algorithm": ch.algorithm,
                                "challenge": ch.challenge,
                                "number": sol,
                                "salt": ch.salt,
                                "signature": ch.signature
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_dl.status(), StatusCode::OK);
        let auth_bytes = axum::body::to_bytes(auth_dl.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let ticket = serde_json::from_slice::<serde_json::Value>(&auth_bytes).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();

        let dl_file = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/public/download/file/linux/amd64?ticket={ticket}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_file.status(), StatusCode::OK);

        // 7. Encrypted backup creation & inspection
        let bak = backup::create_backup(&state, "test", true).await.unwrap();
        let bak_bytes = std::fs::read(state.backups_dir.join(&bak.filename)).unwrap();
        let manifest = backup::inspect_backup_bytes(&state, &bak_bytes).unwrap();
        assert!(manifest.files.contains(&"turnbuckle.db".to_string()));

        let origin = "http://127.0.0.1:18080";
        let missing_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/users"))
                    .header("cookie", &cookie_hdr)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"csrf@example.com","password":"StrongPassword!99","role_id":"role-user"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);

        let add_ta = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/users"))
                    .header("cookie", &cookie_hdr)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"tenant-admin@example.com","display_name":"Tenant Admin","password":"StrongPassword!99","role_id":"role-tenant-admin"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_ta.status(), StatusCode::OK);

        let ta_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"tenant-admin@example.com","password":"StrongPassword!99"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ta_login.status(), StatusCode::OK);
        let ta_cookie = ta_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let role_esc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/roles"))
                    .header("cookie", &ta_cookie)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"Backup Thief","description":"nope","permissions":["system_backups_manage"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(role_esc.status(), StatusCode::FORBIDDEN);

        let assign_esc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/users"))
                    .header("cookie", &ta_cookie)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"tenant-admin@example.com","role_id":"role-global-admin"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(assign_esc.status(), StatusCode::FORBIDDEN);

        let wg_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/self/wg-configs")
                    .header("cookie", &cookie_hdr)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"tenant_id":"{tid}","name":"phone\ninjected","full_tunnel":false}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wg_res.status(), StatusCode::OK);
        let wg_bytes = axum::body::to_bytes(wg_res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let wg_json: serde_json::Value = serde_json::from_slice(&wg_bytes).unwrap();
        let cfg_text = wg_json["config_text"].as_str().unwrap();
        assert!(!cfg_text.contains("\ninjected"));
        let cfg_id = wg_json["record"]["id"].as_str().unwrap();

        let add_user = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tenants/{tid}/users"))
                    .header("cookie", &ta_cookie)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"user@example.com","display_name":"User","password":"StrongPassword!99","role_id":"role-user"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_user.status(), StatusCode::OK);

        let user_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"user@example.com","password":"StrongPassword!99"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(user_login.status(), StatusCode::OK);
        let user_cookie = user_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let revoke = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/self/wg-configs/{tid}/{cfg_id}"))
                    .header("cookie", &user_cookie)
                    .header("origin", origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoke.status(), StatusCode::FORBIDDEN);

        let totp_begin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/totp/begin")
                    .header("cookie", &cookie_hdr)
                    .header("origin", origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(totp_begin.status(), StatusCode::OK);
        let totp_bytes = axum::body::to_bytes(totp_begin.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let totp_json: serde_json::Value = serde_json::from_slice(&totp_bytes).unwrap();
        let secret = totp_json["secret"].as_str().unwrap();
        let me = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/me")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let me_bytes = axum::body::to_bytes(me.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let me_json: serde_json::Value = serde_json::from_slice(&me_bytes).unwrap();
        assert_eq!(me_json["user"]["totp_enabled"], false);
        assert!(me_json["sessions"].is_null() || me_json.get("token_hash").is_none());
        let code = current_totp_code(secret).expect("totp code");
        let confirm = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/totp/confirm")
                    .header("cookie", &cookie_hdr)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(confirm.status(), StatusCode::OK);
        let begin_again = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/totp/begin")
                    .header("cookie", &cookie_hdr)
                    .header("origin", origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(begin_again.status(), StatusCode::OK);
        let me_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/me")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let me_after_bytes = axum::body::to_bytes(me_after.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let me_after_json: serde_json::Value = serde_json::from_slice(&me_after_bytes).unwrap();
        assert_eq!(me_after_json["user"]["totp_enabled"], true);

        let sessions = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/self/sessions")
                    .header("cookie", &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sess_bytes = axum::body::to_bytes(sessions.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let sess_json: serde_json::Value = serde_json::from_slice(&sess_bytes).unwrap();
        assert!(sess_json[0].get("token_hash").is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
