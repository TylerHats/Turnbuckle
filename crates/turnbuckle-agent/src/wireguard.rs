//! Cross-platform WireGuard data-plane controller (`wg`/`ip` on Linux,
//! `wireguard.exe` on Windows, `wg-quick`/`utun` on macOS) + Escape NAT & Kill Switch.

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Command;
use tracing::{info, warn};
use turnbuckle_crypto::is_valid_wireguard_pubkey;
use turnbuckle_proto::{DeviceState, PeerMapPayload};

use crate::dns::{apply_os_dns, collect_local_interfaces, evaluate_dns_and_network_rules, restore_os_dns, NetworkRuleEvaluation};

pub const WG_IFACE_NAME: &str = "turnbuckle0";

#[derive(Debug, Default, Clone)]
pub struct TunnelRuntimeState {
    pub tunnel_up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_rule_eval: NetworkRuleEvaluation,
    pub applied_routes: Vec<String>,
}

fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

/// Renders a validated WireGuard configuration free from directive/newline injection.
/// When `include_wg_quick_fields` is true (Windows/macOS), emits `Address =`, `MTU =`, and `DNS =`.
/// When false (Linux `wg syncconf`), omits `wg-quick`-only directives.
pub fn render_wg_conf(
    private_key_b64: &str,
    payload: &PeerMapPayload,
    eval: &NetworkRuleEvaluation,
    include_wg_quick_fields: bool,
) -> Result<String> {
    if !is_valid_wireguard_pubkey(private_key_b64) {
        bail!("Invalid local WireGuard private key");
    }
    let overlay_ip: IpAddr = payload
        .overlay_ip
        .trim()
        .parse()
        .context("Invalid overlay_ip in PeerMapPayload")?;
    let prefix = payload
        .overlay_cidr
        .trim()
        .parse::<IpNet>()
        .map(|n| n.prefix_len())
        .unwrap_or(16);

    let mut conf = format!("[Interface]\nPrivateKey = {}\n", private_key_b64.trim());
    if include_wg_quick_fields {
        conf.push_str(&format!("Address = {overlay_ip}/{prefix}\n"));
        conf.push_str(&format!("MTU = {}\n", payload.interface_mtu.clamp(1200, 1500)));
        if !eval.bypass_vpn_dns && payload.dns_policy.use_vpn_dns {
            let valid_dns: Vec<String> = payload
                .dns_policy
                .upstream_servers
                .iter()
                .filter_map(|s| s.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string()))
                .collect();
            if !valid_dns.is_empty() {
                conf.push_str(&format!("DNS = {}\n", valid_dns.join(", ")));
            }
        }
    }

    for peer in &payload.peers {
        if !is_valid_wireguard_pubkey(&peer.wg_public_key) {
            warn!("Skipping peer with invalid WireGuard public key");
            continue;
        }
        let valid_allowed: Vec<String> = peer
            .allowed_ips
            .iter()
            .filter_map(|c| c.trim().parse::<IpNet>().ok().map(|n| n.to_string()))
            .collect();
        if valid_allowed.is_empty() {
            continue;
        }
        let peer_ip = peer
            .overlay_ip
            .trim()
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        conf.push_str(&format!(
            "\n[Peer]\n# {} ({})\nPublicKey = {}\nAllowedIPs = {}\nPersistentKeepalive = {}\n",
            sanitize_comment(&peer.name),
            peer_ip,
            peer.wg_public_key.trim(),
            valid_allowed.join(", "),
            peer.persistent_keepalive.max(25)
        ));
        if let Some(ep) = peer.endpoints.iter().find_map(|e| e.trim().parse::<SocketAddr>().ok()) {
            conf.push_str(&format!("Endpoint = {ep}\n"));
        }
    }
    Ok(conf)
}

#[cfg(test)]
pub fn render_wg_quick_conf(
    private_key_b64: &str,
    payload: &PeerMapPayload,
    eval: &NetworkRuleEvaluation,
) -> Result<String> {
    render_wg_conf(private_key_b64, payload, eval, true)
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
    let include_quick = !cfg!(target_os = "linux");
    let wg_conf = render_wg_conf(private_key_b64, payload, &eval, include_quick)?;
    write_conf_secure(&conf_path, &wg_conf)?;

    let ok = apply_os_wg_interface(&conf_path, private_key_b64, payload, runtime)?;
    apply_os_dns(WG_IFACE_NAME, &payload.dns_policy, &eval);
    if payload.dns_policy.kill_switch_enabled && !eval.pause_tunnel {
        enable_kill_switch(true);
    } else {
        enable_kill_switch(false);
    }

    runtime.tunnel_up = ok;
    if ok {
        info!(
            "Applied WireGuard peer map for {} ({} peers, overlay {})",
            payload.tenant_name,
            payload.peers.len(),
            payload.overlay_ip
        );
    }
    Ok(())
}

fn write_conf_secure(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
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
    runtime.applied_routes.clear();
    runtime.tunnel_up = false;
    info!("Turnbuckle WireGuard tunnel torn down cleanly.");
}

pub fn read_wireguard_telemetry() -> (u64, u64, Option<u64>) {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let iface_name: String = {
            #[cfg(target_os = "macos")]
            {
                let name_file = format!("/var/run/wireguard/{WG_IFACE_NAME}.name");
                fs::read_to_string(&name_file)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|_| WG_IFACE_NAME.to_string())
            }
            #[cfg(not(target_os = "macos"))]
            {
                WG_IFACE_NAME.to_string()
            }
        };
        let wg_bin = if cfg!(target_os = "windows") { "wg.exe" } else { "wg" };
        if let Ok(out) = Command::new(wg_bin).args(["show", &iface_name, "dump"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let now_unix = chrono::Utc::now().timestamp();
                let mut rx = 0u64;
                let mut tx = 0u64;
                let mut best_age: Option<u64> = None;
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

#[allow(dead_code)]
pub fn poll_wg_transfer_bytes() -> (u64, u64) {
    let (rx, tx, _) = read_wireguard_telemetry();
    (rx, tx)
}

fn apply_os_wg_interface(
    conf_path: &Path,
    _private_key_b64: &str,
    _payload: &PeerMapPayload,
    runtime: &mut TunnelRuntimeState,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let payload = _payload;
        let overlay_ip: IpAddr = payload.overlay_ip.trim().parse()?;
        let prefix = payload
            .overlay_cidr
            .trim()
            .parse::<IpNet>()
            .map(|n| n.prefix_len())
            .unwrap_or(16);

        let _ = Command::new("ip")
            .args(["link", "add", "dev", WG_IFACE_NAME, "type", "wireguard"])
            .output();
        let _ = Command::new("ip")
            .args(["address", "replace", &format!("{overlay_ip}/{prefix}"), "dev", WG_IFACE_NAME])
            .output();
        let _ = Command::new("ip")
            .args(["link", "set", "mtu", &payload.interface_mtu.clamp(1200, 1500).to_string(), "up", "dev", WG_IFACE_NAME])
            .output();

        let wg_out = Command::new("wg")
            .args(["syncconf", WG_IFACE_NAME, &conf_path.to_string_lossy()])
            .output();
        let wg_ok = match wg_out {
            Ok(res) if res.status.success() => true,
            Ok(res) => {
                warn!("wg syncconf returned non-zero (running unprivileged or kernel wg absent): {}", String::from_utf8_lossy(&res.stderr));
                false
            }
            Err(e) => {
                warn!("wg CLI not found on host (control-plane-only mode): {e}");
                false
            }
        };

        if wg_ok {
            let mut desired = Vec::new();
            for peer in &payload.peers {
                for cidr in &peer.allowed_ips {
                    if let Ok(net) = cidr.trim().parse::<IpNet>() {
                        let s = net.to_string();
                        if !desired.contains(&s) && s != "0.0.0.0/0" && s != "::/0" {
                            desired.push(s);
                        }
                    }
                }
            }
            for old in &runtime.applied_routes {
                if !desired.contains(old) {
                    let _ = Command::new("ip").args(["route", "del", old, "dev", WG_IFACE_NAME]).output();
                }
            }
            for r in &desired {
                let _ = Command::new("ip").args(["route", "replace", r, "dev", WG_IFACE_NAME]).output();
            }
            runtime.applied_routes = desired;
        }
        Ok(wg_ok)
    }
    #[cfg(target_os = "windows")]
    {
        if runtime.tunnel_up {
            // Re-sync live tunnel without reinstalling service; strip wg-quick-only directives
            let sync_path = conf_path.with_extension("sync.conf");
            if let Ok(sync_conf) = render_wg_conf(_private_key_b64, _payload, &runtime.last_rule_eval, false) {
                if write_conf_secure(&sync_path, &sync_conf).is_ok() {
                    if let Ok(res) = Command::new("wg.exe")
                        .args(["syncconf", WG_IFACE_NAME, &sync_path.to_string_lossy()])
                        .output()
                    {
                        return Ok(res.status.success());
                    }
                }
            }
        }
        let res = Command::new("wireguard.exe")
            .args(["/installtunnelservice", &conf_path.to_string_lossy()])
            .output();
        Ok(res.map(|r| r.status.success()).unwrap_or(false))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = runtime;
        let res = Command::new("wg-quick")
            .args(["up", &conf_path.to_string_lossy()])
            .output();
        Ok(res.map(|r| r.status.success()).unwrap_or(false))
    }
}

fn enable_kill_switch(enable: bool) {
    #[cfg(target_os = "linux")]
    {
        if !enable {
            let _ = Command::new("nft").args(["delete", "table", "inet", "turnbuckle_ks"]).output();
        } else {
            let script = format!(
                "add table inet turnbuckle_ks; flush table inet turnbuckle_ks; \
                 add chain inet turnbuckle_ks output {{ type filter hook output priority 0; policy drop; }}; \
                 add rule inet turnbuckle_ks output oifname \"lo\" accept; \
                 add rule inet turnbuckle_ks output oifname \"{WG_IFACE_NAME}\" accept; \
                 add rule inet turnbuckle_ks output udp dport 51820 accept; \
                 add rule inet turnbuckle_ks output tcp dport 443 accept; \
                 add rule inet turnbuckle_ks output ct state established,related accept;"
            );
            let _ = Command::new("nft").args(["-f", "-"]).stdin(std::process::Stdio::piped()).spawn().and_then(|mut c| {
                use std::io::Write;
                if let Some(mut s) = c.stdin.take() {
                    let _ = s.write_all(script.as_bytes());
                }
                c.wait()
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = enable;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turnbuckle_crypto::generate_wireguard_keypair;
    use turnbuckle_proto::{CompiledPeer, DnsPolicy, PosturePolicy, SessionAuthMode};
    use uuid::Uuid;

    #[test]
    fn test_wg_conf_blocks_directive_injection() {
        let kp = generate_wireguard_keypair();
        let peer_kp = generate_wireguard_keypair();
        let payload = PeerMapPayload {
            device_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            tenant_name: "Acme".to_string(),
            tenant_slug: "acme".to_string(),
            device_state: DeviceState::Active,
            overlay_ip: "100.64.0.2".to_string(),
            overlay_cidr: "100.64.0.0/16".to_string(),
            interface_mtu: 1280,
            peers: vec![CompiledPeer {
                device_id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                name: "evil\nPostUp = /bin/sh -c id".to_string(),
                fqdn: None,
                wg_public_key: peer_kp.public_key_b64,
                overlay_ip: "100.64.0.3".to_string(),
                allowed_ips: vec!["100.64.0.3/32".to_string(), "10.0.0.0/8\nPreUp=bad".to_string()],
                endpoints: vec!["203.0.113.1:51820".to_string()],
                is_escape_endpoint: false,
                is_exit_node: false,
                is_bridged: false,
                persistent_keepalive: 25,
                allowed_ports: vec!["*".to_string()],
            }],
            advertised_routes: vec![],
            dns_policy: DnsPolicy {
                upstream_servers: vec!["1.1.1.1\nPostUp = pwn".to_string(), "9.9.9.9".to_string()],
                ..Default::default()
            },
            fqdn_targets: vec![],
            selected_exit_node_id: None,
            turn_credentials: None,
            wss_relay_ticket: None,
            session_expires_at: None,
            session_mode: SessionAuthMode::AlwaysOn,
            posture_policy: PosturePolicy::default(),
            status_reason: None,
            compiled_at: chrono::Utc::now(),
        };
        let conf = render_wg_quick_conf(&kp.private_key_b64, &payload, &NetworkRuleEvaluation::default()).unwrap();
        assert!(!conf.contains("\nPostUp"));
        assert!(!conf.contains("\nPreUp"));
        assert!(conf.contains("Address = 100.64.0.2/16"));
        assert!(conf.contains("DNS = 9.9.9.9"));
    }
}
