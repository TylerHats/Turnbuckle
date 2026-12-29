//! Smart & Conditional DNS Evaluator + Trusted-Network Auto-Pause + OS DNS Apply/Restore.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Command;
use turnbuckle_proto::{DnsPolicy, LocalRuleAction, LocalRuleMatchType};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalInterfaceInfo {
    pub name: String,
    pub adapter_type: String,
    pub cidrs: Vec<String>,
    pub dns_suffixes: Vec<String>,
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkRuleEvaluation {
    pub bypass_vpn_dns: bool,
    pub pause_tunnel: bool,
    pub split_tunnel_local: bool,
    pub matched_rule_name: Option<String>,
}

pub fn collect_local_interfaces() -> Vec<LocalInterfaceInfo> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ip").args(["-o", "-4", "addr", "show"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let iface = parts[1].to_string();
                    if iface == "lo" || iface.starts_with("turnbuckle") {
                        continue;
                    }
                    let cidr = parts[3].to_string();
                    let adapter_type = if iface.starts_with("wl") {
                        "wifi"
                    } else {
                        "ethernet"
                    }
                    .to_string();
                    out.push(LocalInterfaceInfo {
                        name: iface,
                        adapter_type,
                        cidrs: vec![cidr],
                        dns_suffixes: vec![],
                        gateway: None,
                    });
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notmatch 'Loopback|Turnbuckle'} | ForEach-Object { \"$($_.InterfaceAlias)|$($_.IPAddress)/$($_.PrefixLength)\" }",
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if let Some((iface, cidr)) = line.trim().split_once('|') {
                    let adapter_type = if iface.to_lowercase().contains("wi-fi") || iface.to_lowercase().contains("wlan") {
                        "wifi"
                    } else {
                        "ethernet"
                    }.to_string();
                    out.push(LocalInterfaceInfo {
                        name: iface.to_string(),
                        adapter_type,
                        cidrs: vec![cidr.to_string()],
                        dns_suffixes: vec![],
                        gateway: None,
                    });
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("ifconfig").output() {
            let text = String::from_utf8_lossy(&output.stdout);
            let mut cur_if = String::new();
            for line in text.lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') {
                    if let Some((name, _)) = line.split_once(':') {
                        cur_if = name.to_string();
                    }
                } else if line.trim().starts_with("inet ") && cur_if != "lo0" && !cur_if.starts_with("utun") {
                    if let Some(ip) = line.split_whitespace().nth(1) {
                        out.push(LocalInterfaceInfo {
                            name: cur_if.clone(),
                            adapter_type: "ethernet".to_string(),
                            cidrs: vec![format!("{ip}/24")],
                            dns_suffixes: vec![],
                            gateway: None,
                        });
                    }
                }
            }
        }
    }
    out
}

pub fn evaluate_dns_and_network_rules(
    policy: &DnsPolicy,
    interfaces: &[LocalInterfaceInfo],
) -> NetworkRuleEvaluation {
    let mut eval = NetworkRuleEvaluation::default();
    if !policy.use_vpn_dns {
        eval.bypass_vpn_dns = true;
        eval.matched_rule_name = Some("Tenant VPN DNS disabled".to_string());
    }

    for rule in &policy.local_bypass_rules {
        if !rule.enabled {
            continue;
        }
        let pattern = rule.pattern.trim();
        let matched = match rule.match_type {
            LocalRuleMatchType::LocalSubnetCidr => {
                if let Ok(target_net) = pattern.parse::<IpNet>() {
                    interfaces.iter().any(|iface| {
                        iface.cidrs.iter().any(|c| {
                            c.split('/')
                                .next()
                                .and_then(|ip| ip.parse::<IpAddr>().ok())
                                .map(|ip| target_net.contains(&ip))
                                .unwrap_or(false)
                        })
                    })
                } else {
                    false
                }
            }
            LocalRuleMatchType::AdapterName => interfaces
                .iter()
                .any(|i| i.name.eq_ignore_ascii_case(pattern) || i.name.contains(pattern)),
            LocalRuleMatchType::AdapterType => interfaces
                .iter()
                .any(|i| i.adapter_type.eq_ignore_ascii_case(pattern)),
            LocalRuleMatchType::DnsSuffix => interfaces.iter().any(|i| {
                i.dns_suffixes
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(pattern))
            }),
            LocalRuleMatchType::DefaultGatewayMacOrIp => interfaces
                .iter()
                .any(|i| i.gateway.as_deref() == Some(pattern)),
        };

        if matched {
            eval.matched_rule_name = Some(rule.name.clone());
            match rule.action {
                LocalRuleAction::BypassVpnDns => eval.bypass_vpn_dns = true,
                LocalRuleAction::PauseTunnel => eval.pause_tunnel = true,
                LocalRuleAction::SplitTunnelLocal => eval.split_tunnel_local = true,
            }
        }
    }
    eval
}

pub fn detect_is_metered() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nmcli")
            .args(["-t", "-f", "GENERAL.METERED", "dev", "show"])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if txt.contains("yes") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn apply_os_dns(iface_name: &str, policy: &DnsPolicy, eval: &NetworkRuleEvaluation) {
    if eval.bypass_vpn_dns || !policy.use_vpn_dns || policy.upstream_servers.is_empty() {
        restore_os_dns(iface_name);
        return;
    }
    let valid_servers: Vec<String> = policy
        .upstream_servers
        .iter()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string()))
        .collect();
    if valid_servers.is_empty() {
        return;
    }
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let valid_domains: Vec<String> = policy
        .split_domains
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| {
            !d.is_empty()
                && !d.starts_with('-')
                && !d.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        .collect();

    #[cfg(target_os = "linux")]
    {
        let mut args = vec!["dns", iface_name];
        let srefs: Vec<&str> = valid_servers.iter().map(|s| s.as_str()).collect();
        args.extend(srefs);
        let _ = Command::new("resolvectl").args(&args).output();
        if !valid_domains.is_empty() {
            let mut dargs = vec!["domain", iface_name];
            let doms: Vec<String> = valid_domains.iter().map(|d| format!("~{d}")).collect();
            let drefs: Vec<&str> = doms.iter().map(|s| s.as_str()).collect();
            dargs.extend(drefs);
            let _ = Command::new("resolvectl").args(&dargs).output();
        } else {
            let _ = Command::new("resolvectl")
                .args(["domain", iface_name, "~."])
                .output();
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(first_dns) = valid_servers.first() {
            let _ = Command::new("netsh")
                .args(["interface", "ip", "set", "dns", iface_name, "static", first_dns])
                .output();
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = iface_name;
    }
}

pub fn restore_os_dns(iface_name: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("resolvectl").args(["revert", iface_name]).output();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("netsh")
            .args(["interface", "ip", "set", "dns", iface_name, "dhcp"])
            .output();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = iface_name;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turnbuckle_proto::LocalBypassRule;

    #[test]
    fn test_local_subnet_and_adapter_bypass_evaluation() {
        let ifaces = vec![LocalInterfaceInfo {
            name: "eth0".to_string(),
            adapter_type: "ethernet".to_string(),
            cidrs: vec!["192.168.50.42/24".to_string()],
            dns_suffixes: vec!["office.local".to_string()],
            gateway: Some("192.168.50.1".to_string()),
        }];

        let mut policy = DnsPolicy::default();
        policy.local_bypass_rules.push(LocalBypassRule {
            id: "1".to_string(),
            name: "HQ Subnet Bypass DNS".to_string(),
            match_type: LocalRuleMatchType::LocalSubnetCidr,
            pattern: "192.168.50.0/24".to_string(),
            action: LocalRuleAction::BypassVpnDns,
            enabled: true,
        });
        let eval = evaluate_dns_and_network_rules(&policy, &ifaces);
        assert!(eval.bypass_vpn_dns);
        assert!(!eval.pause_tunnel);
        assert_eq!(eval.matched_rule_name.as_deref(), Some("HQ Subnet Bypass DNS"));

        policy.local_bypass_rules.push(LocalBypassRule {
            id: "2".to_string(),
            name: "Trusted Adapter Auto-Pause".to_string(),
            match_type: LocalRuleMatchType::AdapterName,
            pattern: "eth0".to_string(),
            action: LocalRuleAction::PauseTunnel,
            enabled: true,
        });
        let eval2 = evaluate_dns_and_network_rules(&policy, &ifaces);
        assert!(eval2.pause_tunnel);
    }
}
