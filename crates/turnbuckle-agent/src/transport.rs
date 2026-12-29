//! Control-plane HTTPS sync, STUN endpoint discovery, Browser Device Auth, and live `/ws/agent` loop.

use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use serde::Deserialize;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, RwLock};
use tokio::time::{interval, sleep, Duration};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tracing::{info, warn};
use turnbuckle_crypto::generate_wireguard_keypair;
use turnbuckle_proto::{
    AgentIpcRequest, AgentStatusSnapshot, BrandingConfig, ControlWsMessage, DeviceState,
    ExitNodeSummary, LocalIpcConfig, PeerMapPayload, RelayNetworkConfig, TenantMembershipSummary,
};
use uuid::Uuid;

use crate::config::{save_state, AgentStateConfig};
use crate::dns::{collect_local_interfaces, detect_is_metered, evaluate_dns_and_network_rules};
use crate::ipc::IpcResponse;
use crate::local_ipc::{
    normalize_routes, normalize_transport_mode, now_unix_ms, ExternalIpcHub, ExternalIpcStatus,
    TargetRouteIndex,
};
use crate::ota::perform_ota_update;
use crate::posture::collect_posture_report;
use crate::relay_proxy::WssRelayProxy;
use crate::wireguard::{apply_peer_map, read_wireguard_telemetry, teardown_tunnel, TunnelRuntimeState};

const MAX_BRANDING_ICON_BYTES: usize = 1024 * 1024; // 1 MiB cap

#[derive(Deserialize)]
struct NetworkConfigResp {
    pub network: RelayNetworkConfig,
    #[serde(default)]
    pub ipc: Option<LocalIpcConfig>,
}

pub async fn sync_network_and_branding(
    client: &reqwest::Client,
    cfg: &mut AgentStateConfig,
    state_dir: &Path,
) -> Result<()> {
    let base = cfg.server_url.trim_end_matches('/');
    let mut net_req = client.get(format!("{base}/api/agent/network-config"));
    if let (Some(did), Some(dsec)) = (cfg.device_id.as_deref(), cfg.device_secret.as_deref()) {
        net_req = net_req
            .header("x-device-id", did)
            .header("x-device-secret", dsec);
    }
    if let Ok(resp) = net_req.send().await {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<NetworkConfigResp>().await {
                cfg.network_config = parsed.network;
                if let Some(ipc) = parsed.ipc {
                    cfg.local_ipc = ipc;
                }
            }
        }
    }

    let prev_brand_rev = cfg.branding.revision;
    let mut brand_req = client.get(format!("{base}/api/agent/branding"));
    if let (Some(did), Some(dsec)) = (cfg.device_id.as_deref(), cfg.device_secret.as_deref()) {
        brand_req = brand_req
            .header("x-device-id", did)
            .header("x-device-secret", dsec);
    }
    if let Ok(resp) = brand_req.send().await {
        if resp.status().is_success() {
            if let Ok(b) = resp.json::<BrandingConfig>().await {
                let need_icons = b.revision != prev_brand_rev || !state_dir.join("branding/logo.png").exists();
                cfg.branding = b.clone();
                if need_icons {
                    let bdir = state_dir.join("branding");
                    let _ = fs::create_dir_all(&bdir);
                    for (url_path, fname) in [
                        (&b.tray_light_url, "tray-light.png"),
                        (&b.tray_dark_url, "tray-dark.png"),
                        (&b.logo_url, "logo.png"),
                    ] {
                        // Only fetch relative paths from our own control plane to avoid SSRF
                        if !url_path.starts_with('/') {
                            continue;
                        }
                        let full = format!("{base}{url_path}");
                        if let Ok(img_res) = client.get(&full).send().await {
                            if img_res.status().is_success() {
                                if img_res.content_length().unwrap_or(0) as usize <= MAX_BRANDING_ICON_BYTES {
                                    if let Ok(bytes) = img_res.bytes().await {
                                        if bytes.len() <= MAX_BRANDING_ICON_BYTES {
                                            let _ = fs::write(bdir.join(fname), &bytes);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    save_state(state_dir, cfg)?;
    Ok(())
}

#[derive(Deserialize)]
pub struct EnrollResponse {
    pub device_id: String,
    pub device_secret: String,
    pub tenant_id: String,
    pub overlay_ip: String,
    pub state: DeviceState,
}

pub async fn enroll_with_server(
    client: &reqwest::Client,
    cfg: &mut AgentStateConfig,
    state_dir: &Path,
    enrollment_token: Option<&str>,
    adoption_token: Option<&str>,
    advertised_routes: Option<Vec<String>>,
    is_exit_node: bool,
) -> Result<EnrollResponse> {
    let base = cfg.server_url.trim_end_matches('/');
    let body = serde_json::json!({
        "name": cfg.device_name,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "wg_public_key": cfg.wg_public_key_b64,
        "enrollment_token": enrollment_token,
        "adoption_token": adoption_token,
        "advertised_routes": advertised_routes,
        "is_exit_node": is_exit_node
    });
    let resp = client
        .post(format!("{base}/api/agent/enroll"))
        .json(&body)
        .send()
        .await
        .context("sending enrollment request")?;
    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        bail!("Enrollment failed: {txt}");
    }
    let enr: EnrollResponse = resp.json().await?;
    cfg.device_id = Some(enr.device_id.clone());
    cfg.device_secret = Some(enr.device_secret.clone());
    cfg.tenant_id = Some(enr.tenant_id.clone());
    if let Some(routes) = advertised_routes {
        cfg.advertised_routes = routes;
    }
    save_state(state_dir, cfg)?;
    Ok(enr)
}

#[derive(Deserialize)]
pub struct DeviceAuthStartResp {
    pub user_code: String,
    pub device_code: String,
    pub verification_url: String,
    #[allow(dead_code)]
    pub expires_in_secs: u64,
}

pub async fn start_device_auth(
    client: &reqwest::Client,
    server_url: &str,
    device_id: &str,
    device_secret: &str,
) -> Result<DeviceAuthStartResp> {
    let base = server_url.trim_end_matches('/');
    let resp = client
        .post(format!("{base}/api/auth/device/start"))
        .header("x-device-id", device_id)
        .header("x-device-secret", device_secret)
        .json(&serde_json::json!({ "device_id": device_id }))
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("Device auth start failed: HTTP {}", resp.status());
    }
    Ok(resp.json().await?)
}

pub async fn poll_device_auth_until_approved(
    client: &reqwest::Client,
    server_url: &str,
    device_code: &str,
) -> Result<()> {
    let base = server_url.trim_end_matches('/');
    for _ in 0..120 {
        let resp = client
            .get(format!("{base}/api/auth/device/poll?device_code={device_code}"))
            .send()
            .await?;
        if resp.status().is_success() {
            let v: serde_json::Value = resp.json().await?;
            if v.get("status").and_then(|s| s.as_str()) == Some("approved") {
                return Ok(());
            }
        } else if resp.status().as_u16() == 410 {
            bail!("Device authorization code expired.");
        }
        sleep(Duration::from_secs(3)).await;
    }
    bail!("Timed out waiting for browser authorization.");
}

pub fn open_system_browser(url: &str) {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return;
    }
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(trimmed).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", trimmed])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(trimmed).spawn();
}

pub async fn discover_stun_public_addr(net: &RelayNetworkConfig) -> Option<String> {
    if net.builtin_relay_enabled {
        let target = format!("{}:{}", net.public_host, net.stun_port);
        if let Ok(Ok(mapped)) = tokio::time::timeout(
            Duration::from_secs(3),
            turnbuckle_relay::probe_udp_stun(&target),
        )
        .await
        {
            return Some(mapped.to_string());
        }
    } else if let Some(first) = net.external_stun_urls.first() {
        let target = first.trim_start_matches("stun:").trim_start_matches("stuns:");
        if let Ok(Ok(mapped)) = tokio::time::timeout(
            Duration::from_secs(3),
            turnbuckle_relay::probe_udp_stun(target),
        )
        .await
        {
            return Some(mapped.to_string());
        }
    }
    None
}

fn build_routes_and_index(payload: &PeerMapPayload) -> (Vec<String>, TargetRouteIndex) {
    let mut raw_routes = Vec::new();
    let mut cidrs = Vec::new();
    let mut has_default = false;
    if let Ok(net) = payload.overlay_cidr.trim().parse::<IpNet>() {
        raw_routes.push(net.to_string());
        cidrs.push(net);
    }
    for peer in &payload.peers {
        for r in &peer.allowed_ips {
            let trimmed = r.trim();
            if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
                has_default = true;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                raw_routes.push(net.to_string());
                cidrs.push(net);
            }
        }
    }
    for r in &payload.advertised_routes {
        if let Ok(net) = r.trim().parse::<IpNet>() {
            raw_routes.push(net.to_string());
        }
    }
    let routes = normalize_routes(&raw_routes);
    let idx = TargetRouteIndex {
        cidrs,
        fqdn_targets: payload.fqdn_targets.clone(),
        custom_records: payload.dns_policy.custom_records.clone(),
        mesh_domain_suffix: payload.dns_policy.mesh_domain_suffix.clone(),
        has_default_route: has_default,
    };
    (routes, idx)
}

async fn publish_ext_ipc(
    ext_ipc_hub: &ExternalIpcHub,
    snap: &AgentStatusSnapshot,
    state_label: &str,
    error: Option<String>,
    index: Option<TargetRouteIndex>,
) {
    let profile_name = snap
        .active_tenant
        .as_ref()
        .map(|t| t.tenant_name.clone())
        .unwrap_or_else(|| snap.branding.app_name.clone());
    let tenant_id = snap
        .active_tenant
        .as_ref()
        .map(|t| t.tenant_slug.clone())
        .filter(|s| !s.is_empty());
    let status = ExternalIpcStatus {
        state: state_label.to_string(),
        error,
        profile_name,
        tenant_id,
        transport_mode: normalize_transport_mode(snap.transport_mode.as_deref()),
        rtt_ms: snap.rtt_ms.map(|v| v as f64),
        is_metered: snap.is_metered.unwrap_or(false),
        tunnel_ip: snap.overlay_ip.clone().unwrap_or_default(),
        routes: snap.routes.clone(),
        timestamp_unix_ms: now_unix_ms(),
    };
    ext_ipc_hub.update_status(status, index).await;
}

pub async fn run_daemon_loop(
    client: reqwest::Client,
    state_dir: std::path::PathBuf,
    cfg: Arc<RwLock<AgentStateConfig>>,
    snapshot: Arc<RwLock<AgentStatusSnapshot>>,
    mut ipc_rx: mpsc::Receiver<(AgentIpcRequest, tokio::sync::oneshot::Sender<IpcResponse>)>,
    ext_ipc_hub: ExternalIpcHub,
    local_ipc_tx: watch::Sender<LocalIpcConfig>,
    headless: bool,
) -> Result<()> {
    let mut user_connected = true;
    let mut runtime = TunnelRuntimeState::default();
    let mut latest_peermap: Option<PeerMapPayload> = None;
    let relay_proxy = WssRelayProxy::new();
    let mut last_rx = 0u64;
    let mut last_tx = 0u64;
    let backoff_steps = [2u64, 5, 15, 30];
    let mut backoff_idx = 0usize;

    loop {
        let mut cfg_copy = cfg.read().await.clone();
        let _ = sync_network_and_branding(&client, &mut cfg_copy, &state_dir).await;
        {
            let mut guard = cfg.write().await;
            guard.network_config = cfg_copy.network_config.clone();
            guard.branding = cfg_copy.branding.clone();
            guard.local_ipc = cfg_copy.local_ipc.clone();
        }
        let _ = local_ipc_tx.send(cfg_copy.local_ipc.clone());

        {
            let mut snap = snapshot.write().await;
            snap.branding = cfg_copy.branding.clone();
            snap.network_config = cfg_copy.network_config.clone();
            snap.server_url = cfg_copy.server_url.clone();
            snap.headless = headless;
        }

        let (Some(dev_id), Some(dev_secret)) = (cfg_copy.device_id.clone(), cfg_copy.device_secret.clone()) else {
            // Wait briefly for enrollment via CLI/IPC and reload state from disk periodically
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    teardown_tunnel(&state_dir, &mut runtime);
                    ext_ipc_hub.emit_disconnected().await;
                    return Ok(());
                }
                msg = ipc_rx.recv() => {
                    if let Some((req, reply)) = msg {
                        let resp = handle_offline_ipc(&client, &state_dir, &cfg, req).await;
                        let _ = reply.send(resp);
                    }
                }
                _ = sleep(Duration::from_secs(5)) => {
                    if let Ok(reloaded) = crate::config::load_or_init_state(&state_dir) {
                        if reloaded.device_id.is_some() {
                            *cfg.write().await = reloaded;
                        }
                    }
                }
            }
            continue;
        };

        let base_ws = cfg_copy
            .server_url
            .trim_end_matches('/')
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1);
        let ws_url = format!("{base_ws}/ws/agent");
        let mut ws_req = match ws_url.into_client_request() {
            Ok(r) => r,
            Err(e) => {
                warn!("Invalid WS URL: {e}");
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let (Ok(did_hdr), Ok(dsec_hdr)) = (dev_id.parse(), dev_secret.parse()) else {
            warn!("Invalid device credential characters in agent-state.json");
            sleep(Duration::from_secs(10)).await;
            continue;
        };
        ws_req.headers_mut().insert("x-device-id", did_hdr);
        ws_req.headers_mut().insert("x-device-secret", dsec_hdr);

        {
            let snap = snapshot.read().await.clone();
            publish_ext_ipc(&ext_ipc_hub, &snap, "connecting", None, None).await;
        }

        match tokio_tungstenite::connect_async(ws_req).await {
            Ok((ws_stream, _)) => {
                info!("Connected to Turnbuckle control plane WebSocket");
                backoff_idx = 0;
                snapshot.write().await.connected = true;
                let (mut ws_tx, mut ws_rx) = ws_stream.split();

                // Advertise STUN-discovered public endpoint + initial device posture
                if let Some(pub_addr) = discover_stun_public_addr(&cfg_copy.network_config).await {
                    let msg = ControlWsMessage::EndpointCandidate {
                        public_addr: pub_addr,
                        local_addrs: vec![],
                    };
                    let _ = ws_tx.send(Message::Text(serde_json::to_string(&msg)?.into())).await;
                }
                let posture = tokio::task::spawn_blocking(collect_posture_report)
                    .await
                    .unwrap_or_default();
                let posture_msg = ControlWsMessage::PostureSubmission { report: posture };
                let _ = ws_tx.send(Message::Text(serde_json::to_string(&posture_msg)?.into())).await;

                let mut hb_tick = interval(Duration::from_secs(20));
                let mut dns_tick = interval(Duration::from_secs(15));

                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            info!("Received shutdown signal; tearing down tunnel and Local IPC v1 cleanly.");
                            relay_proxy.stop().await;
                            teardown_tunnel(&state_dir, &mut runtime);
                            ext_ipc_hub.emit_disconnected().await;
                            return Ok(());
                        }
                        frame = ws_rx.next() => {
                            match frame {
                                Some(Ok(Message::Text(txt))) => {
                                    if let Ok(msg) = serde_json::from_str::<ControlWsMessage>(&txt) {
                                        match msg {
                                            ControlWsMessage::PeerMapUpdate { payload } => {
                                                let priv_key = cfg.read().await.wg_private_key_b64.clone();
                                                let _ = apply_peer_map(
                                                    &state_dir,
                                                    &priv_key,
                                                    &payload,
                                                    user_connected,
                                                    &mut runtime,
                                                );
                                                let exit_nodes: Vec<ExitNodeSummary> = payload
                                                    .peers
                                                    .iter()
                                                    .filter(|p| p.is_exit_node)
                                                    .map(|p| ExitNodeSummary {
                                                        device_id: p.device_id,
                                                        name: p.name.clone(),
                                                        overlay_ip: p.overlay_ip.clone(),
                                                        online: !p.endpoints.is_empty(),
                                                    })
                                                    .collect();
                                                let (routes, route_idx) = build_routes_and_index(&payload);
                                                let is_metered = tokio::task::spawn_blocking(detect_is_metered)
                                                    .await
                                                    .unwrap_or(false);

                                                let snap_clone = {
                                                    let mut snap = snapshot.write().await;
                                                    snap.device_id = Some(payload.device_id);
                                                    snap.device_state = payload.device_state;
                                                    snap.overlay_ip = Some(payload.overlay_ip.clone());
                                                    snap.tunnel_up = runtime.tunnel_up;
                                                    snap.peer_count = payload.peers.len();
                                                    snap.session_expires_at = payload.session_expires_at;
                                                    snap.available_exit_nodes = exit_nodes;
                                                    snap.selected_exit_node_id = payload.selected_exit_node_id;
                                                    snap.active_tenant = Some(TenantMembershipSummary {
                                                        tenant_id: payload.tenant_id,
                                                        tenant_name: payload.tenant_name.clone(),
                                                        tenant_slug: payload.tenant_slug.clone(),
                                                        role_name: String::new(),
                                                        active: true,
                                                    });
                                                    snap.routes = routes;
                                                    snap.is_metered = Some(is_metered);
                                                    snap.dns_bypassed_reason = runtime.last_rule_eval.bypass_vpn_dns.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
                                                    snap.trusted_network_paused_reason = runtime.last_rule_eval.pause_tunnel.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
                                                    snap.clone()
                                                };
                                                let ipc_state = if runtime.tunnel_up {
                                                    "connected"
                                                } else {
                                                    "disconnected"
                                                };
                                                publish_ext_ipc(&ext_ipc_hub, &snap_clone, ipc_state, None, Some(route_idx)).await;
                                                latest_peermap = Some(payload);
                                            }
                                            ControlWsMessage::BrandingUpdate { branding } => {
                                                let mut c = cfg.write().await;
                                                c.branding = branding.clone();
                                                let _ = save_state(&state_dir, &c);
                                                snapshot.write().await.branding = branding;
                                            }
                                            ControlWsMessage::NetworkConfigUpdate { network } => {
                                                let mut c = cfg.write().await;
                                                c.network_config = network.clone();
                                                let _ = save_state(&state_dir, &c);
                                                snapshot.write().await.network_config = network;
                                            }
                                            ControlWsMessage::LocalIpcConfigUpdate { ipc } => {
                                                info!(
                                                    "Updated Local IPC v1 config from control plane (enabled={}, allow_check_target={})",
                                                    ipc.enabled, ipc.allow_check_target
                                                );
                                                {
                                                    let mut c = cfg.write().await;
                                                    c.local_ipc = ipc.clone();
                                                    let _ = save_state(&state_dir, &c);
                                                }
                                                let _ = local_ipc_tx.send(ipc);
                                            }
                                            ControlWsMessage::SessionExpiringSoon { expires_at, seconds_remaining } => {
                                                let mut snap = snapshot.write().await;
                                                snap.session_expires_at = Some(expires_at);
                                                snap.session_warning = Some(format!("Session expires in {} min — re-authenticate soon.", seconds_remaining / 60));
                                            }
                                            ControlWsMessage::ReauthRequired { reason, login_url } => {
                                                teardown_tunnel(&state_dir, &mut runtime);
                                                let snap_clone = {
                                                    let mut snap = snapshot.write().await;
                                                    snap.tunnel_up = false;
                                                    snap.device_state = DeviceState::PausedReauth;
                                                    snap.pending_login_url = Some(login_url);
                                                    snap.session_warning = Some(reason.clone());
                                                    snap.clone()
                                                };
                                                publish_ext_ipc(&ext_ipc_hub, &snap_clone, "disconnected", Some(reason), None).await;
                                            }
                                            ControlWsMessage::OtaUpdateAvailable { version: _, sha256, download_url, mandatory } => {
                                                if mandatory {
                                                    let srv_url = cfg.read().await.server_url.clone();
                                                    let _ = perform_ota_update(
                                                        &client,
                                                        &download_url,
                                                        &sha256,
                                                        Some((dev_id.as_str(), dev_secret.as_str())),
                                                        Some(srv_url.as_str()),
                                                    )
                                                    .await;
                                                }
                                            }
                                            ControlWsMessage::RotateKeyRequired { reason } => {
                                                info!("Control plane requested WireGuard key rotation: {reason}");
                                                let mut kp = generate_wireguard_keypair();
                                                let (server_url, did_opt, dsec_opt) = {
                                                    let g = cfg.read().await;
                                                    (g.server_url.clone(), g.device_id.clone(), g.device_secret.clone())
                                                };
                                                if let (Some(did), Some(dsec)) = (did_opt.as_deref(), dsec_opt.as_deref()) {
                                                    let url = format!("{}/api/agent/rotate-key", server_url.trim_end_matches('/'));
                                                    if let Ok(resp) = client
                                                        .post(&url)
                                                        .header("x-device-id", did)
                                                        .header("x-device-secret", dsec)
                                                        .json(&serde_json::json!({ "wg_public_key": kp.public_key_b64 }))
                                                        .send()
                                                        .await
                                                    {
                                                        if resp.status().is_success() {
                                                            let new_priv = {
                                                                let mut guard = cfg.write().await;
                                                                std::mem::swap(&mut guard.wg_private_key_b64, &mut kp.private_key_b64);
                                                                std::mem::swap(&mut guard.wg_public_key_b64, &mut kp.public_key_b64);
                                                                let _ = save_state(&state_dir, &guard);
                                                                guard.wg_private_key_b64.clone()
                                                            };
                                                            if let Some(ref pm) = latest_peermap {
                                                                let _ = apply_peer_map(&state_dir, &new_priv, pm, user_connected, &mut runtime);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            ControlWsMessage::RequestPostureRefresh => {
                                                let report = tokio::task::spawn_blocking(collect_posture_report)
                                                    .await
                                                    .unwrap_or_default();
                                                let m = ControlWsMessage::PostureSubmission { report };
                                                let _ = ws_tx.send(Message::Text(serde_json::to_string(&m)?.into())).await;
                                            }
                                            ControlWsMessage::Ping { ts } => {
                                                let pong = ControlWsMessage::Pong { ts };
                                                let _ = ws_tx.send(Message::Text(serde_json::to_string(&pong)?.into())).await;
                                            }
                                            ControlWsMessage::Pong { ts } => {
                                                let now = now_unix_ms();
                                                if now >= ts && (now - ts) < 60_000 {
                                                    let rtt = (now - ts) as u32;
                                                    let snap_clone = {
                                                        let mut snap = snapshot.write().await;
                                                        snap.rtt_ms = Some(rtt);
                                                        snap.clone()
                                                    };
                                                    let st = if runtime.tunnel_up { "connected" } else { "disconnected" };
                                                    publish_ext_ipc(&ext_ipc_hub, &snap_clone, st, None, None).await;
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                Some(Ok(Message::Close(_))) | None => break,
                                Some(Err(e)) => {
                                    warn!("WSS receive error: {e}");
                                    break;
                                }
                                _ => {}
                            }
                        }
                        _ = hb_tick.tick() => {
                            let (rx, tx, handshake_age) = tokio::task::spawn_blocking(read_wireguard_telemetry)
                                .await
                                .unwrap_or((0, 0, None));
                            let is_metered = tokio::task::spawn_blocking(detect_is_metered)
                                .await
                                .unwrap_or(false);
                            let active_delta = rx != last_rx || tx != last_tx;
                            last_rx = rx;
                            last_tx = tx;
                            runtime.rx_bytes = rx;
                            runtime.tx_bytes = tx;
                            let transport_mode = if !runtime.tunnel_up {
                                Some("disconnected".to_string())
                            } else if handshake_age.map(|a| a <= 180).unwrap_or(false) {
                                Some("direct_p2p".to_string())
                            } else if relay_proxy.is_connected() && relay_proxy.relayed_packet_count() > 0 {
                                Some("wss_relay".to_string())
                            } else if latest_peermap.as_ref().and_then(|p| p.turn_credentials.as_ref()).is_some() {
                                Some("turn_relay".to_string())
                            } else if latest_peermap.as_ref().and_then(|p| p.wss_relay_ticket.as_ref()).is_some() {
                                Some("wss_relay".to_string())
                            } else {
                                Some("direct_p2p".to_string())
                            };
                            let (rtt_ms, snap_clone) = {
                                let mut snap = snapshot.write().await;
                                snap.rx_bytes = rx;
                                snap.tx_bytes = tx;
                                snap.wg_handshake_age_secs = handshake_age;
                                snap.transport_mode = transport_mode.clone();
                                snap.is_metered = Some(is_metered);
                                (snap.rtt_ms, snap.clone())
                            };
                            let ipc_st = if runtime.tunnel_up { "connected" } else { "disconnected" };
                            publish_ext_ipc(&ext_ipc_hub, &snap_clone, ipc_st, None, None).await;

                            let hb = ControlWsMessage::ActivityHeartbeat {
                                rx_bytes: rx,
                                tx_bytes: tx,
                                user_active: active_delta,
                                wg_handshake_age_secs: handshake_age,
                                transport_mode,
                                rtt_ms,
                            };
                            if ws_tx.send(Message::Text(serde_json::to_string(&hb)?.into())).await.is_err() {
                                break;
                            }
                            let ping = ControlWsMessage::Ping { ts: now_unix_ms() };
                            let _ = ws_tx.send(Message::Text(serde_json::to_string(&ping)?.into())).await;
                        }
                        _ = dns_tick.tick() => {
                            if let Some(ref pm) = latest_peermap {
                                let ifaces = tokio::task::spawn_blocking(collect_local_interfaces)
                                    .await
                                    .unwrap_or_default();
                                let eval = evaluate_dns_and_network_rules(&pm.dns_policy, &ifaces);
                                if eval.bypass_vpn_dns != runtime.last_rule_eval.bypass_vpn_dns
                                    || eval.pause_tunnel != runtime.last_rule_eval.pause_tunnel
                                {
                                    let priv_key = cfg.read().await.wg_private_key_b64.clone();
                                    let _ = apply_peer_map(&state_dir, &priv_key, pm, user_connected, &mut runtime);
                                    let snap_clone = {
                                        let mut snap = snapshot.write().await;
                                        snap.tunnel_up = runtime.tunnel_up;
                                        snap.dns_bypassed_reason = runtime.last_rule_eval.bypass_vpn_dns.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
                                        snap.trusted_network_paused_reason = runtime.last_rule_eval.pause_tunnel.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
                                        snap.clone()
                                    };
                                    let ipc_st = if runtime.tunnel_up { "connected" } else { "disconnected" };
                                    publish_ext_ipc(&ext_ipc_hub, &snap_clone, ipc_st, None, None).await;
                                }
                            }
                        }
                        Some((ipc_req, reply)) = ipc_rx.recv() => {
                            let mut err = None;
                            let mut detail = None;
                            match ipc_req {
                                AgentIpcRequest::Connect => {
                                    user_connected = true;
                                    if let Some(ref pm) = latest_peermap {
                                        let priv_key = cfg.read().await.wg_private_key_b64.clone();
                                        let _ = apply_peer_map(&state_dir, &priv_key, pm, true, &mut runtime);
                                    }
                                    let snap_clone = {
                                        let mut s = snapshot.write().await;
                                        s.tunnel_up = runtime.tunnel_up;
                                        s.clone()
                                    };
                                    let ipc_st = if runtime.tunnel_up { "connected" } else { "disconnected" };
                                    publish_ext_ipc(&ext_ipc_hub, &snap_clone, ipc_st, None, None).await;
                                }
                                AgentIpcRequest::Disconnect => {
                                    user_connected = false;
                                    teardown_tunnel(&state_dir, &mut runtime);
                                    let snap_clone = {
                                        let mut s = snapshot.write().await;
                                        s.tunnel_up = false;
                                        s.clone()
                                    };
                                    publish_ext_ipc(&ext_ipc_hub, &snap_clone, "disconnected", None, None).await;
                                }
                                AgentIpcRequest::Logout => {
                                    user_connected = false;
                                    teardown_tunnel(&state_dir, &mut runtime);
                                    let snap_clone = {
                                        let mut s = snapshot.write().await;
                                        s.tunnel_up = false;
                                        s.device_state = DeviceState::FloatingUnassigned;
                                        s.user_email = None;
                                        s.clone()
                                    };
                                    publish_ext_ipc(&ext_ipc_hub, &snap_clone, "disconnected", None, None).await;
                                }
                                AgentIpcRequest::SelectExitNode { device_id } => {
                                    let m = ControlWsMessage::SelectExitNode { exit_node_device_id: device_id };
                                    let _ = ws_tx.send(Message::Text(serde_json::to_string(&m)?.into())).await;
                                }
                                AgentIpcRequest::SwitchTenant { tenant_id } => {
                                    let base = cfg.read().await.server_url.trim_end_matches('/').to_string();
                                    match client
                                        .post(format!("{base}/api/agent/switch-tenant"))
                                        .json(&serde_json::json!({
                                            "device_id": dev_id,
                                            "device_secret": dev_secret,
                                            "target_tenant_id": tenant_id
                                        }))
                                        .send()
                                        .await
                                    {
                                        Ok(r) if r.status().is_success() => {
                                            let mut g = cfg.write().await;
                                            g.tenant_id = Some(tenant_id.to_string());
                                            let _ = save_state(&state_dir, &g);
                                        }
                                        Ok(r) => err = Some(format!("Switch tenant HTTP {}", r.status())),
                                        Err(e) => err = Some(e.to_string()),
                                    }
                                }
                                AgentIpcRequest::StartLogin { .. } => {
                                    let server_url = cfg.read().await.server_url.clone();
                                    match start_device_auth(&client, &server_url, &dev_id, &dev_secret).await {
                                        Ok(da) => {
                                            if !headless {
                                                open_system_browser(&da.verification_url);
                                            }
                                            snapshot.write().await.pending_login_url = Some(da.verification_url.clone());
                                            detail = Some(serde_json::json!({
                                                "user_code": da.user_code,
                                                "verification_url": da.verification_url
                                            }));
                                        }
                                        Err(e) => err = Some(e.to_string()),
                                    }
                                }
                                AgentIpcRequest::RunDiagnostics => {
                                    let net = cfg.read().await.network_config.clone();
                                    let stun_addr = discover_stun_public_addr(&net).await;
                                    let ifaces = tokio::task::spawn_blocking(collect_local_interfaces)
                                        .await
                                        .unwrap_or_default();
                                    detail = Some(serde_json::json!({
                                        "stun_mapped_addr": stun_addr,
                                        "interfaces": ifaces,
                                        "tunnel_up": runtime.tunnel_up
                                    }));
                                }
                                _ => {}
                            }
                            let _ = reply.send(IpcResponse {
                                ok: err.is_none(),
                                error: err,
                                snapshot: Some(snapshot.read().await.clone()),
                                detail,
                            });
                        }
                    }
                }
            }
            Err(e) => {
                warn!("Control plane WSS connect failed: {e}");
            }
        }
        {
            let snap_clone = {
                let mut snap = snapshot.write().await;
                snap.connected = false;
                snap.clone()
            };
            publish_ext_ipc(&ext_ipc_hub, &snap_clone, "reconnecting", None, None).await;
        }
        let delay = backoff_steps[backoff_idx.min(backoff_steps.len() - 1)];
        backoff_idx = (backoff_idx + 1).min(backoff_steps.len() - 1);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                teardown_tunnel(&state_dir, &mut runtime);
                ext_ipc_hub.emit_disconnected().await;
                return Ok(());
            }
            _ = sleep(Duration::from_secs(delay)) => {}
        }
    }
}

async fn handle_offline_ipc(
    _client: &reqwest::Client,
    _state_dir: &Path,
    _cfg: &Arc<RwLock<AgentStateConfig>>,
    req: AgentIpcRequest,
) -> IpcResponse {
    IpcResponse {
        ok: false,
        error: Some(format!("Agent not enrolled yet (ignored {:?})", req)),
        snapshot: None,
        detail: None,
    }
}

#[allow(dead_code)]
pub fn parse_uuid_opt(s: Option<&str>) -> Option<Uuid> {
    s.and_then(|v| Uuid::parse_str(v).ok())
}
