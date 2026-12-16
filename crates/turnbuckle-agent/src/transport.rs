//! Control-plane HTTPS sync, STUN endpoint discovery, Browser Device Auth, and live `/ws/agent` loop.

use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio::time::{interval, sleep, Duration};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tracing::{info, warn};
use turnbuckle_crypto::generate_wireguard_keypair;
use turnbuckle_proto::{
    AgentIpcRequest, AgentStatusSnapshot, BrandingConfig, ControlWsMessage, DeviceState,
    ExitNodeSummary, PeerMapPayload, RelayNetworkConfig,
};
use uuid::Uuid;

use crate::config::{save_state, AgentStateConfig};
use crate::dns::{collect_local_interfaces, evaluate_dns_and_network_rules};
use crate::ipc::IpcResponse;
use crate::ota::perform_ota_update;
use crate::posture::collect_posture_report;
use crate::wireguard::{apply_peer_map, read_wireguard_telemetry, teardown_tunnel, TunnelRuntimeState};

#[derive(Deserialize)]
struct NetworkConfigResp {
    pub network: RelayNetworkConfig,
}

pub async fn sync_network_and_branding(
    client: &reqwest::Client,
    cfg: &mut AgentStateConfig,
    state_dir: &Path,
) -> Result<()> {
    let base = cfg.server_url.trim_end_matches('/');
    if let Ok(resp) = client.get(format!("{base}/api/agent/network-config")).send().await {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<NetworkConfigResp>().await {
                cfg.network_config = parsed.network;
            }
        }
    }
    let mut brand_req = client.get(format!("{base}/api/agent/branding"));
    if let (Some(did), Some(dsec)) = (cfg.device_id.as_deref(), cfg.device_secret.as_deref()) {
        brand_req = brand_req
            .header("x-device-id", did)
            .header("x-device-secret", dsec);
    }
    if let Ok(resp) = brand_req.send().await {
        if resp.status().is_success() {
            if let Ok(b) = resp.json::<BrandingConfig>().await {
                cfg.branding = b.clone();
                let bdir = state_dir.join("branding");
                let _ = fs::create_dir_all(&bdir);
                for (url_path, fname) in [
                    (&b.tray_light_url, "tray-light.png"),
                    (&b.tray_dark_url, "tray-dark.png"),
                    (&b.logo_url, "logo.png"),
                ] {
                    let full = if url_path.starts_with("http") {
                        url_path.clone()
                    } else {
                        format!("{base}{url_path}")
                    };
                    if let Ok(img_res) = client.get(&full).send().await {
                        if img_res.status().is_success() {
                            if let Ok(bytes) = img_res.bytes().await {
                                let _ = fs::write(bdir.join(fname), &bytes);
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
    save_state(state_dir, cfg)?;
    Ok(enr)
}

#[derive(Deserialize)]
pub struct DeviceAuthStartResp {
    pub user_code: String,
    pub device_code: String,
    pub verification_url: String,
    pub expires_in_secs: u64,
}

pub async fn start_device_auth(
    client: &reqwest::Client,
    server_url: &str,
    device_id: &str,
) -> Result<DeviceAuthStartResp> {
    let base = server_url.trim_end_matches('/');
    let resp = client
        .post(format!("{base}/api/auth/device/start"))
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
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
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

pub async fn run_daemon_loop(
    client: reqwest::Client,
    state_dir: std::path::PathBuf,
    cfg: Arc<RwLock<AgentStateConfig>>,
    snapshot: Arc<RwLock<AgentStatusSnapshot>>,
    mut ipc_rx: mpsc::Receiver<(AgentIpcRequest, tokio::sync::oneshot::Sender<IpcResponse>)>,
    headless: bool,
) -> Result<()> {
    let mut user_connected = true;
    let mut runtime = TunnelRuntimeState::default();
    let mut latest_peermap: Option<PeerMapPayload> = None;
    let mut last_rx = 0u64;
    let mut last_tx = 0u64;

    loop {
        let mut cfg_copy = cfg.read().await.clone();
        let _ = sync_network_and_branding(&client, &mut cfg_copy, &state_dir).await;
        *cfg.write().await = cfg_copy.clone();

        {
            let mut snap = snapshot.write().await;
            snap.branding = cfg_copy.branding.clone();
            snap.network_config = cfg_copy.network_config.clone();
            snap.server_url = cfg_copy.server_url.clone();
            snap.headless = headless;
        }

        let (Some(dev_id), Some(dev_secret)) = (cfg_copy.device_id.clone(), cfg_copy.device_secret.clone()) else {
            // Wait for enrollment via CLI/IPC before connecting WS
            if let Some((req, reply)) = ipc_rx.recv().await {
                let resp = handle_offline_ipc(&client, &state_dir, &cfg, req).await;
                let _ = reply.send(resp);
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
        ws_req.headers_mut().insert("x-device-id", dev_id.parse().unwrap());
        ws_req.headers_mut().insert("x-device-secret", dev_secret.parse().unwrap());

        match tokio_tungstenite::connect_async(ws_req).await {
            Ok((ws_stream, _)) => {
                info!("Connected to Turnbuckle control plane WebSocket");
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
                let posture_msg = ControlWsMessage::PostureSubmission {
                    report: collect_posture_report(),
                };
                let _ = ws_tx.send(Message::Text(serde_json::to_string(&posture_msg)?.into())).await;

                let mut hb_tick = interval(Duration::from_secs(20));
                let mut dns_tick = interval(Duration::from_secs(10));

                loop {
                    tokio::select! {
                        frame = ws_rx.next() => {
                            match frame {
                                Some(Ok(Message::Text(txt))) => {
                                    if let Ok(msg) = serde_json::from_str::<ControlWsMessage>(&txt) {
                                        match msg {
                                            ControlWsMessage::PeerMapUpdate { payload } => {
                                                let state_copy = cfg.read().await.clone();
                                                let _ = apply_peer_map(
                                                    &state_dir,
                                                    &state_copy.wg_private_key_b64,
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
                                                let mut snap = snapshot.write().await;
                                                snap.device_id = Some(payload.device_id);
                                                snap.device_state = payload.device_state;
                                                snap.overlay_ip = Some(payload.overlay_ip.clone());
                                                snap.tunnel_up = runtime.tunnel_up;
                                                snap.peer_count = payload.peers.len();
                                                snap.session_expires_at = payload.session_expires_at;
                                                snap.available_exit_nodes = exit_nodes;
                                                snap.selected_exit_node_id = payload.selected_exit_node_id;
                                                snap.dns_bypassed_reason = runtime.last_rule_eval.bypass_vpn_dns.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
                                                snap.trusted_network_paused_reason = runtime.last_rule_eval.pause_tunnel.then(|| runtime.last_rule_eval.matched_rule_name.clone()).flatten();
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
                                            ControlWsMessage::SessionExpiringSoon { expires_at, seconds_remaining } => {
                                                let mut snap = snapshot.write().await;
                                                snap.session_expires_at = Some(expires_at);
                                                snap.session_warning = Some(format!("Session expires in {} min — re-authenticate soon.", seconds_remaining / 60));
                                            }
                                            ControlWsMessage::ReauthRequired { reason, login_url } => {
                                                teardown_tunnel(&state_dir, &mut runtime);
                                                let mut snap = snapshot.write().await;
                                                snap.tunnel_up = false;
                                                snap.device_state = DeviceState::PausedReauth;
                                                snap.pending_login_url = Some(login_url);
                                                snap.session_warning = Some(reason);
                                            }
                                            ControlWsMessage::OtaUpdateAvailable { version: _, sha256, download_url, mandatory } => {
                                                if mandatory {
                                                    let _ = perform_ota_update(&client, &download_url, &sha256).await;
                                                }
                                            }
                                            ControlWsMessage::RotateKeyRequired { reason } => {
                                                info!("Control plane requested WireGuard key rotation: {reason}");
                                                let mut kp = generate_wireguard_keypair();
                                                let state_copy = cfg.read().await.clone();
                                                if let (Some(did), Some(dsec)) = (state_copy.device_id.as_deref(), state_copy.device_secret.as_deref()) {
                                                    let url = format!("{}/api/agent/rotate-key", state_copy.server_url.trim_end_matches('/'));
                                                    if let Ok(resp) = client
                                                        .post(&url)
                                                        .header("x-device-id", did)
                                                        .header("x-device-secret", dsec)
                                                        .json(&serde_json::json!({ "wg_public_key": kp.public_key_b64 }))
                                                        .send()
                                                        .await
                                                    {
                                                        if resp.status().is_success() {
                                                            let mut guard = cfg.write().await;
                                                            std::mem::swap(&mut guard.wg_private_key_b64, &mut kp.private_key_b64);
                                                            std::mem::swap(&mut guard.wg_public_key_b64, &mut kp.public_key_b64);
                                                            let _ = save_state(&state_dir, &guard);
                                                        }
                                                    }
                                                }
                                            }
                                            ControlWsMessage::RequestPostureRefresh => {
                                                let m = ControlWsMessage::PostureSubmission { report: collect_posture_report() };
                                                let _ = ws_tx.send(Message::Text(serde_json::to_string(&m)?.into())).await;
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
                            let (rx, tx, handshake_age) = read_wireguard_telemetry();
                            let active_delta = rx != last_rx || tx != last_tx;
                            last_rx = rx;
                            last_tx = tx;
                            runtime.rx_bytes = rx;
                            runtime.tx_bytes = tx;
                            let transport_mode = if !runtime.tunnel_up {
                                Some("disconnected".to_string())
                            } else if handshake_age.map(|a| a <= 180).unwrap_or(false) {
                                Some("direct_p2p".to_string())
                            } else if latest_peermap.as_ref().and_then(|p| p.turn_credentials.as_ref()).is_some() {
                                Some("turn_relay".to_string())
                            } else if latest_peermap.as_ref().and_then(|p| p.wss_relay_ticket.as_ref()).is_some() {
                                Some("wss_relay".to_string())
                            } else {
                                Some("direct_p2p".to_string())
                            };
                            {
                                let mut snap = snapshot.write().await;
                                snap.rx_bytes = rx;
                                snap.tx_bytes = tx;
                                snap.wg_handshake_age_secs = handshake_age;
                                snap.transport_mode = transport_mode.clone();
                            }
                            let hb = ControlWsMessage::ActivityHeartbeat {
                                rx_bytes: rx,
                                tx_bytes: tx,
                                user_active: active_delta || runtime.tunnel_up,
                                wg_handshake_age_secs: handshake_age,
                                transport_mode,
                                rtt_ms: None,
                            };
                            if ws_tx.send(Message::Text(serde_json::to_string(&hb)?.into())).await.is_err() {
                                break;
                            }
                        }
                        _ = dns_tick.tick() => {
                            if let Some(ref pm) = latest_peermap {
                                let ifaces = collect_local_interfaces();
                                let eval = evaluate_dns_and_network_rules(&pm.dns_policy, &ifaces);
                                if eval.bypass_vpn_dns != runtime.last_rule_eval.bypass_vpn_dns
                                    || eval.pause_tunnel != runtime.last_rule_eval.pause_tunnel
                                {
                                    let state_copy = cfg.read().await.clone();
                                    let _ = apply_peer_map(&state_dir, &state_copy.wg_private_key_b64, pm, user_connected, &mut runtime);
                                    snapshot.write().await.tunnel_up = runtime.tunnel_up;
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
                                        let state_copy = cfg.read().await.clone();
                                        let _ = apply_peer_map(&state_dir, &state_copy.wg_private_key_b64, pm, true, &mut runtime);
                                    }
                                    snapshot.write().await.tunnel_up = runtime.tunnel_up;
                                }
                                AgentIpcRequest::Disconnect => {
                                    user_connected = false;
                                    teardown_tunnel(&state_dir, &mut runtime);
                                    snapshot.write().await.tunnel_up = false;
                                }
                                AgentIpcRequest::SelectExitNode { device_id } => {
                                    let m = ControlWsMessage::SelectExitNode { exit_node_device_id: device_id };
                                    let _ = ws_tx.send(Message::Text(serde_json::to_string(&m)?.into())).await;
                                }
                                AgentIpcRequest::SwitchTenant { tenant_id } => {
                                    let c = cfg.read().await.clone();
                                    let base = c.server_url.trim_end_matches('/');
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
                                            cfg.write().await.tenant_id = Some(tenant_id.to_string());
                                        }
                                        Ok(r) => err = Some(format!("Switch tenant HTTP {}", r.status())),
                                        Err(e) => err = Some(e.to_string()),
                                    }
                                }
                                AgentIpcRequest::StartLogin { .. } => {
                                    let c = cfg.read().await.clone();
                                    match start_device_auth(&client, &c.server_url, &dev_id).await {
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
                                    let c = cfg.read().await.clone();
                                    let stun_addr = discover_stun_public_addr(&c.network_config).await;
                                    let ifaces = collect_local_interfaces();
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
        snapshot.write().await.connected = false;
        sleep(Duration::from_secs(5)).await;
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

pub fn parse_uuid_opt(s: Option<&str>) -> Option<Uuid> {
    s.and_then(|v| Uuid::parse_str(v).ok())
}
