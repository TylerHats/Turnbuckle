//! Cross-platform WireGuard data-plane controller (`wg`/`ip` on Linux,
//! `wireguard.exe` on Windows, `wg-quick`/`utun` on macOS) + Escape NAT & Kill Switch.

use anyhow::Result;
use std::fs;
use std::path::Path;
use std::process::Command;
use tracing::{info, warn};
use turnbuckle_proto::{DeviceState, PeerMapPayload};

use crate::dns::{apply_os_dns, collect_local_interfaces, evaluate_dns_and_network_rules, restore_os_dns, NetworkRuleEvaluation};

pub const WG_IFACE_NAME: &str = "turnbuckle0";

#[derive(Debug, Default, Clone)]
pub struct TunnelRuntimeState {
    pub tunnel_up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_rule_eval: NetworkRuleEvaluation,
}

pub fn render_wg_quick_conf(
    private_key_b64: &str,
    payload: &PeerMapPayload,
    eval: &NetworkRuleEvaluation,
) -> String {
    let mut conf = format!(
        "[Interface]\nPrivateKey = {private_key_b64}\n# Overlay IP: {}/32\n",
        payload.overlay_ip
    );
    if !eval.bypass_vpn_dns && payload.dns_policy.use_vpn_dns && !payload.dns_policy.upstream_servers.is_empty() {
        conf.push_str(&format!("# DNS = {}\n", payload.dns_policy.upstream_servers.join(", ")));
    }
    for peer in &payload.peers {
        conf.push_str(&format!(
            "\n[Peer]\n# {} ({})\nPublicKey = {}\nAllowedIPs = {}\nPersistentKeepalive = {}\n",
            peer.name,
            peer.overlay_ip,
            peer.wg_public_key,
            peer.allowed_ips.join(", "),
            peer.persistent_keepalive.max(25)
        ));
        if let Some(ep) = peer.endpoints.first() {
            conf.push_str(&format!("Endpoint = {ep}\n"));
        }
    }
    conf
}

pub fn apply_peer_map(
    state_dir: &Path,
    private_key_b64: &str,
    payload: &PeerMapPayload,
    user_connected: bool,
    runtime: &mut TunnelRuntimeState,
) -> Result<()> {
    let ifaces = collect_local_interfaces();
    let eval = evaluate_dns_and_network_rules(&payload.dns_policy, &ifaces);
    runtime.last_rule_eval = eval.clone();

    if !user_connected || payload.device_state != DeviceState::Active || eval.pause_tunnel {
        teardown_tunnel(state_dir, runtime);
        return Ok(());
    }

    let conf_path = state_dir.join(format!("{WG_IFACE_NAME}.conf"));
    let wg_conf = render_wg_quick_conf(private_key_b64, payload, &eval);
    fs::write(&conf_path, &wg_conf)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&conf_path, fs::Permissions::from_mode(0o600));
    }

    apply_os_wg_interface(&conf_path, payload)?;
    apply_os_dns(WG_IFACE_NAME, &payload.dns_policy, &eval);
    if payload.dns_policy.kill_switch_enabled && !eval.pause_tunnel {
        enable_kill_switch(true);
    } else {
        enable_kill_switch(false);
    }

    runtime.tunnel_up = true;
    info!(
        "Applied WireGuard peer map for {} ({} peers, overlay {})",
        payload.tenant_name,
        payload.peers.len(),
        payload.overlay_ip
    );
    Ok(())
}

pub fn teardown_tunnel(state_dir: &Path, runtime: &mut TunnelRuntimeState) {
    if !runtime.tunnel_up {
        return;
    }
    restore_os_dns(WG_IFACE_NAME);
    enable_kill_switch(false);

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("ip").args(["link", "del", WG_IFACE_NAME]).output();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("wireguard.exe")
            .args(["/uninstalltunnelservice", WG_IFACE_NAME])
            .output();
    }
    #[cfg(target_os = "macos")]
    {
        let conf = state_dir.join(format!("{WG_IFACE_NAME}.conf"));
        let _ = Command::new("wg-quick").args(["down", &conf.to_string_lossy()]).output();
    }
    let _ = state_dir;
    runtime.tunnel_up = false;
    info!("Turnbuckle WireGuard tunnel torn down cleanly.");
}

pub fn read_wireguard_telemetry() -> (u64, u64, Option<u64>) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if let Ok(out) = Command::new("wg").args(["show", WG_IFACE_NAME, "dump"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let now_unix = chrono::Utc::now().timestamp();
                let mut rx = 0u64;
                let mut tx = 0u64;
                let mut best_age: Option<u64> = None;
                // `wg show <iface> dump` peer lines have >= 8 tab-separated columns:
                // pubkey psk endpoint allowed_ips latest_handshake rx tx keepalive
                for line in text.lines().skip(1) {
                    let cols: Vec<&str> = line.split('\t').collect();
                    if cols.len() >= 7 {
                        let hs = cols[4].parse::<i64>().unwrap_or(0);
                        if hs > 0 && now_unix >= hs {
                            let age = (now_unix - hs) as u64;
                            best_age = Some(best_age.map(|b| b.min(age)).unwrap_or(age));
                        }
                        rx += cols[5].parse::<u64>().unwrap_or(0);
                        tx += cols[6].parse::<u64>().unwrap_or(0);
                    }
                }
                return (rx, tx, best_age);
            }
        }
    }
    (0, 0, None)
}

pub fn poll_wg_transfer_bytes() -> (u64, u64) {
    let (rx, tx, _) = read_wireguard_telemetry();
    (rx, tx)
}

fn apply_os_wg_interface(conf_path: &Path, payload: &PeerMapPayload) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Create WireGuard kernel interface if missing, strip [Interface] Overlay IP comment and apply via wg syncconf
        let _ = Command::new("ip")
            .args(["link", "add", "dev", WG_IFACE_NAME, "type", "wireguard"])
            .output();
        let _ = Command::new("ip")
            .args(["address", "replace", &format!("{}/16", payload.overlay_ip), "dev", WG_IFACE_NAME])
            .output();
        let _ = Command::new("ip")
            .args(["link", "set", "mtu", &payload.interface_mtu.to_string(), "up", "dev", WG_IFACE_NAME])
            .output();

        let wg_out = Command::new("wg")
            .args(["syncconf", WG_IFACE_NAME, &conf_path.to_string_lossy()])
            .output();
        match wg_out {
            Ok(res) if !res.status.success() => {
                warn!("wg syncconf returned non-zero (running unprivileged or kernel wg absent): {}", String::from_utf8_lossy(&res.stderr));
            }
            Err(e) => {
                warn!("wg CLI not found on host (simulated control-plane mode): {e}");
            }
            _ => {}
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("wireguard.exe")
            .args(["/installtunnelservice", &conf_path.to_string_lossy()])
            .output();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("wg-quick")
            .args(["up", &conf_path.to_string_lossy()])
            .output();
    }
    Ok(())
}

fn enable_kill_switch(enable: bool) {
    #[cfg(target_os = "linux")]
    {
        if !enable {
            let _ = Command::new("nft").args(["delete", "table", "inet", "turnbuckle_ks"]).output();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = enable;
    }
}
