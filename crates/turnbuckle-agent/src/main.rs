//! Turnbuckle Endpoint Agent Daemon & Headless CLI (`turnbuckle-agent`).

mod config;
mod dns;
mod headless;
mod ipc;
mod local_ipc;
mod ota;
mod posture;
mod relay_proxy;
mod transport;
mod win_service;
mod wireguard;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, RwLock};
use tokio::time::{timeout, Duration};
use tracing::info;
use tracing_subscriber::EnvFilter;
use turnbuckle_proto::{AgentIpcRequest, AgentStatusSnapshot, DeviceState};
use uuid::Uuid;

use config::{default_state_dir, find_bootstrap_config, load_or_init_state, IpcConnectionFile};
use dns::{collect_local_interfaces, evaluate_dns_and_network_rules};
use headless::is_headless_environment;
use ipc::{start_ipc_server, IpcEnvelope, IpcResponse};
use local_ipc::{spawn_local_ipc_manager, ExternalIpcHub};
use ota::perform_ota_update;
use posture::collect_posture_report;
use transport::{
    discover_stun_public_addr, enroll_with_server, open_system_browser,
    poll_device_auth_until_approved, run_daemon_loop, start_device_auth, sync_network_and_branding,
};

#[derive(Parser, Debug)]
#[command(name = "turnbuckle-agent", about = "Turnbuckle Enterprise WireGuard Endpoint Agent & CLI")]
struct Cli {
    #[arg(long, global = true, help = "Force headless CLI/daemon mode")]
    headless: bool,
    #[arg(long, global = true, help = "Override agent state directory")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run background agent daemon (auto-enrolls if bootstrap trailer/token present)
    Service,
    /// Enroll this endpoint with a Turnbuckle control plane
    Enroll {
        #[arg(long)]
        server: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        adoption_token: Option<String>,
        #[arg(long, help = "Advertised escape subnet CIDRs (comma-separated)")]
        advertise_routes: Option<String>,
        #[arg(long)]
        exit_node: bool,
    },
    /// Authenticate this endpoint session via browser/device-code login
    Login,
    /// Disconnect VPN tunnel
    Down,
    /// Connect VPN tunnel
    Up,
    /// Show live endpoint status, tenant, DNS, and session timer
    Status,
    /// Switch active tenant profile (for multi-tenant users/MSPs)
    SwitchTenant { tenant_id: String },
    /// Show DNS policy & local subnet/adapter bypass diagnostics
    DnsTest,
    /// Run full STUN/network/posture diagnostics
    Diagnostics,
    /// Apply an OTA binary update from URL + SHA-256
    Update { url: String, sha256: String },
}

async fn send_ipc(state_dir: &PathBuf, req: AgentIpcRequest) -> anyhow::Result<IpcResponse> {
    let info_raw = std::fs::read_to_string(state_dir.join("ipc.json"))?;
    let info: IpcConnectionFile = serde_json::from_str(&info_raw)?;
    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(("127.0.0.1", info.port))).await??;
    let mut payload = serde_json::to_string(&IpcEnvelope {
        token: info.token,
        request: req,
    })?;
    payload.push('\n');
    timeout(Duration::from_secs(5), stream.write_all(payload.as_bytes())).await??;
    let mut reader = BufReader::new(stream).lines();
    let line = timeout(Duration::from_secs(5), reader.next_line())
        .await??
        .ok_or_else(|| anyhow::anyhow!("Empty IPC response"))?;
    Ok(serde_json::from_str(&line)?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("turnbuckle_agent=info,warn")),
        )
        .init();

    let cli = Cli::parse();
    let state_dir = cli.state_dir.unwrap_or_else(default_state_dir);
    let headless = is_headless_environment(cli.headless);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    let cmd = cli.cmd.unwrap_or(Commands::Service);
    match cmd {
        Commands::Service => {
            let mut cfg = load_or_init_state(&state_dir)?;
            if cfg.device_id.is_none() {
                if let Some(boot) = find_bootstrap_config(&state_dir) {
                    cfg.server_url = boot.server_url;
                    let _ = sync_network_and_branding(&client, &mut cfg, &state_dir).await;
                    if let Some(tok) = boot.enrollment_token.as_deref() {
                        info!("Auto-enrolling via pre-keyed bootstrap configuration...");
                        let _ = enroll_with_server(&client, &mut cfg, &state_dir, Some(tok), None, None, false).await;
                    }
                }
            }
            let snap = AgentStatusSnapshot {
                connected: false,
                tunnel_up: false,
                headless,
                device_id: cfg.device_id.as_deref().and_then(|s| Uuid::parse_str(s).ok()),
                device_name: cfg.device_name.clone(),
                device_state: DeviceState::FloatingUnassigned,
                overlay_ip: None,
                server_url: cfg.server_url.clone(),
                user_email: cfg.user_email.clone(),
                active_tenant: None,
                available_tenants: vec![],
                available_exit_nodes: vec![],
                selected_exit_node_id: None,
                dns_bypassed_reason: None,
                trusted_network_paused_reason: None,
                session_expires_at: None,
                session_warning: None,
                pending_login_url: None,
                branding: cfg.branding.clone(),
                network_config: cfg.network_config.clone(),
                peer_count: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                transport_mode: None,
                wg_handshake_age_secs: None,
                rtt_ms: None,
                is_metered: None,
                routes: vec![],
                is_admin: false,
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
            };
            let initial_ipc = cfg.local_ipc.clone();
            let cfg_arc = Arc::new(RwLock::new(cfg));
            let snap_arc = Arc::new(RwLock::new(snap));
            let (ipc_tx, ipc_rx) = mpsc::channel(32);
            start_ipc_server(state_dir.clone(), snap_arc.clone(), ipc_tx).await?;

            // Opt-in Local IPC v1 server (SyncCrest-compatible); disabled by default -> endpoint absent.
            let ext_ipc_hub = ExternalIpcHub::new();
            let (local_ipc_tx, local_ipc_rx) = watch::channel(initial_ipc);
            let _local_ipc_task = spawn_local_ipc_manager(ext_ipc_hub.clone(), local_ipc_rx);

            info!(
                "Turnbuckle agent daemon starting (headless={}, state_dir={})",
                headless,
                state_dir.display()
            );
            #[cfg(windows)]
            {
                let client_svc = client.clone();
                let dir_svc = state_dir.clone();
                let cfg_svc = cfg_arc.clone();
                let snap_svc = snap_arc.clone();
                let hub_svc = ext_ipc_hub.clone();
                let tx_svc = local_ipc_tx.clone();
                let rx_holder = Arc::new(std::sync::Mutex::new(Some(ipc_rx)));
                let rx_svc = rx_holder.clone();
                let handled = win_service::imp::try_run_as_service(move |mut stop_rx| {
                    let taken = rx_svc.lock().ok().and_then(|mut g| g.take());
                    if let Some(rx) = taken {
                        if let Ok(rt) = tokio::runtime::Runtime::new() {
                            rt.block_on(async {
                                tokio::select! {
                                    _ = stop_rx.changed() => {
                                        hub_svc.emit_disconnected().await;
                                    }
                                    _ = run_daemon_loop(client_svc.clone(), dir_svc.clone(), cfg_svc.clone(), snap_svc.clone(), rx, hub_svc.clone(), tx_svc.clone(), headless) => {}
                                }
                            });
                        }
                    }
                })?;
                if handled {
                    return Ok(());
                }
                if let Some(rx) = rx_holder.lock().ok().and_then(|mut g| g.take()) {
                    run_daemon_loop(client, state_dir, cfg_arc, snap_arc, rx, ext_ipc_hub, local_ipc_tx, headless).await?;
                }
            }
            #[cfg(not(windows))]
            run_daemon_loop(client, state_dir, cfg_arc, snap_arc, ipc_rx, ext_ipc_hub, local_ipc_tx, headless).await?;
        }
        Commands::Enroll {
            server,
            token,
            adoption_token,
            advertise_routes,
            exit_node,
        } => {
            let mut cfg = load_or_init_state(&state_dir)?;
            cfg.server_url = server;
            sync_network_and_branding(&client, &mut cfg, &state_dir).await?;
            let routes = advertise_routes.map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            });
            let res = enroll_with_server(&client, &mut cfg, &state_dir, token.as_deref(), adoption_token.as_deref(), routes, exit_node).await?;
            println!(
                "Enrolled device {} (state={:?}, overlay_ip={})",
                res.device_id, res.state, res.overlay_ip
            );
            if res.state == DeviceState::FloatingUnassigned {
                println!("Device is in a floating unassigned slot. Run `turnbuckle-agent login` to authenticate.");
            }
        }
        Commands::Login => {
            let cfg = load_or_init_state(&state_dir)?;
            let dev_id = cfg
                .device_id
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Device not enrolled yet. Run `turnbuckle-agent enroll` first."))?;
            let dev_secret = cfg
                .device_secret
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Device secret missing. Re-enroll device."))?;
            let da = start_device_auth(&client, &cfg.server_url, dev_id, dev_secret).await?;
            println!("To authenticate this endpoint, open:\n  {}\nUser code: {}", da.verification_url, da.user_code);
            if !headless {
                open_system_browser(&da.verification_url);
            }
            poll_device_auth_until_approved(&client, &cfg.server_url, &da.device_code).await?;
            println!("Authentication approved! Tunnel will activate momentarily.");
        }
        Commands::Up => {
            let resp = send_ipc(&state_dir, AgentIpcRequest::Connect).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Down => {
            let resp = send_ipc(&state_dir, AgentIpcRequest::Disconnect).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Status => {
            match send_ipc(&state_dir, AgentIpcRequest::GetStatus).await {
                Ok(resp) => println!("{}", serde_json::to_string_pretty(&resp)?),
                Err(_) => {
                    let cfg = load_or_init_state(&state_dir)?;
                    println!(
                        "Daemon not running. Server: {}, Device ID: {:?}, Brand: {}, Headless: {}",
                        cfg.server_url, cfg.device_id, cfg.branding.app_name, headless
                    );
                }
            }
        }
        Commands::SwitchTenant { tenant_id } => {
            let tid = Uuid::parse_str(&tenant_id)?;
            let resp = send_ipc(&state_dir, AgentIpcRequest::SwitchTenant { tenant_id: tid }).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::DnsTest => {
            let ifaces = collect_local_interfaces();
            let policy = turnbuckle_proto::DnsPolicy::default();
            let eval = evaluate_dns_and_network_rules(&policy, &ifaces);
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "interfaces": ifaces,
                "evaluation": eval
            }))?);
        }
        Commands::Diagnostics => {
            let mut cfg = load_or_init_state(&state_dir)?;
            let _ = sync_network_and_branding(&client, &mut cfg, &state_dir).await;
            let stun = discover_stun_public_addr(&cfg.network_config).await;
            let posture = collect_posture_report();
            let ifaces = collect_local_interfaces();
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "headless": headless,
                "server_url": cfg.server_url,
                "network_config": cfg.network_config,
                "local_ipc_enabled": cfg.local_ipc.enabled,
                "stun_mapped_addr": stun,
                "local_interfaces": ifaces,
                "posture": posture
            }))?);
        }
        Commands::Update { url, sha256 } => {
            let cfg = load_or_init_state(&state_dir).ok();
            let auth = cfg
                .as_ref()
                .and_then(|c| Some((c.device_id.as_deref()?, c.device_secret.as_deref()?)));
            let srv = cfg.as_ref().map(|c| c.server_url.as_str());
            perform_ota_update(&client, &url, &sha256, auth, srv).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::config::*;

    #[test]
    fn test_trailer_config_extraction() {
        let mut buf = b"MZ\x90\x00fake-pe-binary".to_vec();
        buf.extend_from_slice(
            b"\nTURNBUCKLE_CONFIG_V1:{\"server_url\":\"https://vpn.example.com\",\"app_name\":\"AcmeVPN\",\"enrollment_token\":\"tbk_123\"}",
        );
        let parsed = extract_trailer_from_bytes(&buf).expect("trailer should parse");
        assert_eq!(parsed.server_url, "https://vpn.example.com");
        assert_eq!(parsed.app_name.as_deref(), Some("AcmeVPN"));
        assert_eq!(parsed.enrollment_token.as_deref(), Some("tbk_123"));
    }
}
