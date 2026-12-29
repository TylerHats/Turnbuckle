//! Multi-tenant WireGuard peer-map compiler.
//! Enforces strict tenant isolation, floating-unassigned/pending/reauth-paused isolation,
//! Zero-Trust micro-segmentation ACLs, HA Escape Endpoint failover, Exit Nodes,
//! Twingate-style FQDN/App Resources + JIT grants, Cross-Tenant Bridges, and Device Posture.

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use std::collections::HashSet;
use turnbuckle_crypto::generate_turn_ephemeral_creds;
use turnbuckle_db::{AclRuleRecord, CrossTenantBridgeRecord, DeviceRecord, TenantRecord};
use turnbuckle_proto::{
    CompiledPeer, DeviceState, FqdnTargetRoute, PeerMapPayload, PosturePolicy, PostureReport,
    PrivateDnsRecord, SessionAuthMode, TurnCredential,
};
use uuid::Uuid;

use crate::state::AppState;

fn version_lt(actual: &str, min_req: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let a = parse(actual);
    let b = parse(min_req);
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        if av < bv {
            return true;
        }
        if av > bv {
            return false;
        }
    }
    false
}

pub fn evaluate_posture(
    policy: &PosturePolicy,
    report_opt: Option<&serde_json::Value>,
    agent_version: &str,
) -> (bool, Vec<String>) {
    if !policy.enabled {
        return (true, vec![]);
    }
    let Some(raw) = report_opt else {
        return (false, vec!["No device posture report received yet.".to_string()]);
    };
    let Ok(report) = serde_json::from_value::<PostureReport>(raw.clone()) else {
        return (false, vec!["Malformed posture report.".to_string()]);
    };
    let mut failures = Vec::new();
    if let Some(min_win) = policy.min_windows_build {
        if report.os.eq_ignore_ascii_case("windows") {
            if report.windows_build.unwrap_or(0) < min_win {
                failures.push(format!("Windows build < {min_win}"));
            }
        }
    }
    if let Some(min_mac) = policy.min_macos_version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if report.os.eq_ignore_ascii_case("macos") && version_lt(&report.os_version, min_mac) {
            failures.push(format!("macOS version < {min_mac}"));
        }
    }
    if let Some(min_kern) = policy.min_linux_kernel.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if report.os.eq_ignore_ascii_case("linux") {
            let actual_k = report.kernel_version.as_deref().unwrap_or("");
            if actual_k.is_empty() || version_lt(actual_k, min_kern) {
                failures.push(format!("Linux kernel < {min_kern}"));
            }
        }
    }
    if let Some(min_agent) = policy.min_agent_version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if version_lt(agent_version, min_agent) {
            failures.push(format!("Agent version < {min_agent}"));
        }
    }
    if policy.require_disk_encryption && report.disk_encrypted != Some(true) {
        failures.push("Disk encryption required".to_string());
    }
    if policy.require_firewall_enabled && report.firewall_enabled != Some(true) {
        failures.push("Host firewall required".to_string());
    }
    if policy.require_domain_or_mdm_join && report.domain_or_mdm_joined != Some(true) {
        failures.push("Domain or MDM enrollment required".to_string());
    }
    for req_proc in &policy.required_processes {
        let needle = req_proc.trim().to_lowercase();
        if !needle.is_empty()
            && !report
                .running_processes
                .iter()
                .any(|p| p.to_lowercase().contains(&needle))
        {
            failures.push(format!("Required process '{req_proc}' not running"));
        }
    }
    (failures.is_empty(), failures)
}

fn selector_matches(sel: &serde_json::Value, dev: &DeviceRecord) -> bool {
    if sel.is_null() {
        return true;
    }
    if sel.get("all").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    if let Some(tag) = sel.get("tag").and_then(|v| v.as_str()) {
        if tag == "*" || dev.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            return true;
        }
    }
    if let Some(uid) = sel.get("user_id").and_then(|v| v.as_str()) {
        if dev.owner_user_id.as_deref() == Some(uid) {
            return true;
        }
    }
    if let Some(did) = sel.get("device_id").and_then(|v| v.as_str()) {
        if dev.id == did {
            return true;
        }
    }
    false
}

fn acl_allows_pair(
    rules: &[AclRuleRecord],
    src: &DeviceRecord,
    dst: &DeviceRecord,
) -> (bool, Vec<String>) {
    for r in rules {
        if !r.enabled {
            continue;
        }
        let fwd = selector_matches(&r.src_selector, src) && selector_matches(&r.dst_selector, dst);
        let rev = selector_matches(&r.src_selector, dst) && selector_matches(&r.dst_selector, src);
        if fwd || rev {
            if r.action.eq_ignore_ascii_case("allow") {
                return (true, r.ports.clone());
            } else {
                return (false, vec![]);
            }
        }
    }
    // Zero-trust default deny
    (false, vec![])
}

fn bridge_allows(
    bridge: &CrossTenantBridgeRecord,
    a: &DeviceRecord,
    b: &DeviceRecord,
) -> Option<Vec<String>> {
    if !bridge.enabled {
        return None;
    }
    if let Some(exp) = bridge.expires_at {
        if Utc::now() > exp {
            return None;
        }
    }
    let matches_side = |tenant: &str, dev_opt: &Option<String>, dev: &DeviceRecord| {
        dev.tenant_id == tenant
            && (bridge.scope == "tenant" || dev_opt.as_deref() == Some(dev.id.as_str()))
    };
    let forward = matches_side(&bridge.src_tenant_id, &bridge.src_device_id, a)
        && matches_side(&bridge.dst_tenant_id, &bridge.dst_device_id, b);
    let reverse = bridge.bidirectional
        && matches_side(&bridge.src_tenant_id, &bridge.src_device_id, b)
        && matches_side(&bridge.dst_tenant_id, &bridge.dst_device_id, a);
    if forward || reverse {
        Some(bridge.allowed_ports.clone())
    } else {
        None
    }
}

pub async fn compile_peer_map_for_device(state: &AppState, device_id: &str) -> Result<PeerMapPayload> {
    let device = state
        .db
        .get_device(device_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Device not found"))?;
    let tenant: TenantRecord = state
        .db
        .get_tenant(&device.tenant_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Tenant not found"))?;

    let now = Utc::now();
    let active_sess = state
        .db
        .get_active_vpn_session_for_tenant(&device.id, &tenant.id)
        .await?;
    let mut effective_state = device.state;
    let mut status_reason: Option<String> = None;
    let mut session_expires_at = None;

    // Floating unassigned, pending approval, or revoked devices get ZERO tunnel peers.
    if matches!(
        effective_state,
        DeviceState::FloatingUnassigned | DeviceState::PendingApproval | DeviceState::Revoked
    ) {
        status_reason = Some(match effective_state {
            DeviceState::FloatingUnassigned => {
                "Device is in a floating unassigned slot; sign in to activate tunnel access."
            }
            DeviceState::PendingApproval => {
                "Device is waiting for administrator approval."
            }
            _ => "Device access has been revoked.",
        }
        .to_string());
    } else {
        // Evaluate session expiry unless AlwaysOn
        if tenant.session_policy.mode != SessionAuthMode::AlwaysOn {
            match active_sess {
                Some(ref sess) => {
                    let idle_expired = sess.idle_expires_at.map(|d| now > d).unwrap_or(false);
                    let hard_expired = sess.hard_expires_at.map(|d| now > d).unwrap_or(false);
                    if idle_expired || hard_expired {
                        effective_state = DeviceState::PausedReauth;
                        status_reason = Some("VPN session expired; re-authentication required.".to_string());
                    } else {
                        session_expires_at = match (sess.idle_expires_at, sess.hard_expires_at) {
                            (Some(i), Some(h)) => Some(i.min(h)),
                            (Some(i), None) => Some(i),
                            (None, Some(h)) => Some(h),
                            (None, None) => None,
                        };
                    }
                }
                None => {
                    effective_state = DeviceState::PausedReauth;
                    status_reason = Some("No active authenticated VPN session.".to_string());
                }
            }
        }

        // Evaluate Device Posture if module enabled
        if effective_state == DeviceState::Active && tenant.modules.device_posture_checks {
            let (ok, failures) = evaluate_posture(&tenant.posture_policy, device.posture_json.as_ref(), &device.agent_version);
            if !ok && tenant.posture_policy.quarantine_on_failure {
                effective_state = DeviceState::PausedPosture;
                status_reason = Some(format!("Device posture failed: {}", failures.join(", ")));
            }
        }
    }

    if effective_state != DeviceState::Active {
        if let Ok(pk) = B64.decode(&device.wg_public_key) {
            if pk.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&pk);
                state.hub.remove_adjacency(&arr).await;
                state.relay.wss_hub.disconnect_peer(&arr).await;
            }
        }
        return Ok(PeerMapPayload {
            device_id: Uuid::parse_str(&device.id).unwrap_or_default(),
            tenant_id: Uuid::parse_str(&tenant.id).unwrap_or_default(),
            tenant_name: tenant.name,
            tenant_slug: tenant.slug,
            device_state: effective_state,
            overlay_ip: device.overlay_ip,
            overlay_cidr: tenant.overlay_cidr,
            interface_mtu: 1280,
            peers: vec![],
            advertised_routes: device.advertised_routes,
            dns_policy: tenant.dns_policy,
            fqdn_targets: vec![],
            selected_exit_node_id: None,
            turn_credentials: None,
            wss_relay_ticket: None,
            session_expires_at,
            session_mode: tenant.session_policy.mode,
            posture_policy: tenant.posture_policy,
            status_reason,
            compiled_at: now,
        });
    }

    // Device is ACTIVE -> compile authorized peers, HA Escape routes, Exit Node, FQDN resources, Bridges
    let all_devices = state.db.list_all_devices().await?;
    let acls = if tenant.modules.zero_trust_acls {
        state.db.list_acl_rules(&tenant.id).await?
    } else {
        vec![]
    };
    let bridges = state.db.list_bridges().await?;
    let online_ids = state.hub.online_device_ids.read().await.clone();

    // Determine best active HA Escape Endpoint for each overlapping advertised route
    let mut best_escape_by_route: std::collections::HashMap<String, (i64, String)> =
        std::collections::HashMap::new();
    if tenant.modules.ha_escape_failover {
        let mut escapes: Vec<&DeviceRecord> = all_devices
            .iter()
            .filter(|d| {
                d.tenant_id == tenant.id
                    && d.state == DeviceState::Active
                    && d.is_escape_endpoint
                    && online_ids.contains(&d.id)
            })
            .collect();
        escapes.sort_by_key(|d| d.escape_priority);
        for esc in escapes {
            for route in &esc.advertised_routes {
                best_escape_by_route
                    .entry(route.clone())
                    .or_insert((esc.escape_priority, esc.id.clone()));
            }
        }
    }

    let mut compiled_peers = Vec::new();
    let mut relay_dsts = HashSet::new();
    let mut magic_dns_records = tenant.dns_policy.custom_records.clone();

    for peer in &all_devices {
        if peer.id == device.id || peer.state != DeviceState::Active {
            continue;
        }
        let same_tenant = peer.tenant_id == tenant.id;
        let mut allowed_ports = vec!["*".to_string()];
        let mut is_bridged = false;

        if same_tenant {
            if tenant.modules.zero_trust_acls {
                let (ok, ports) = acl_allows_pair(&acls, &device, peer);
                if !ok {
                    continue;
                }
                allowed_ports = ports;
            }
        } else {
            let mut bridge_match = None;
            for br in &bridges {
                if let Some(ports) = bridge_allows(br, &device, peer) {
                    bridge_match = Some(ports);
                    break;
                }
            }
            let Some(ports) = bridge_match else {
                continue;
            };
            allowed_ports = ports;
            is_bridged = true;
        }

        let mut allowed_ips = vec![format!("{}/32", peer.overlay_ip)];
        if same_tenant && peer.is_escape_endpoint {
            for route in &peer.advertised_routes {
                if !tenant.modules.ha_escape_failover
                    || best_escape_by_route
                        .get(route)
                        .map(|(_, winner)| winner == &peer.id)
                        .unwrap_or(true)
                {
                    allowed_ips.push(route.clone());
                }
            }
        }
        if same_tenant
            && peer.is_exit_node
            && device.selected_exit_node_id.as_deref() == Some(peer.id.as_str())
        {
            allowed_ips.push("0.0.0.0/0".to_string());
        }

        let mut endpoints = Vec::new();
        if let Some(ep) = &peer.last_endpoint {
            endpoints.push(ep.clone());
        }

        if let Ok(pk) = B64.decode(&peer.wg_public_key) {
            if pk.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&pk);
                relay_dsts.insert(arr);
            }
        }

        let clean_name = peer
            .name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect::<String>();
        let peer_fqdn = format!(
            "{}.{}.{}",
            clean_name, tenant.slug, tenant.dns_policy.mesh_domain_suffix
        );
        if same_tenant && tenant.modules.internal_mesh_dns {
            magic_dns_records.push(PrivateDnsRecord {
                id: format!("mesh-{}", peer.id),
                hostname: peer_fqdn.clone(),
                record_type: "A".to_string(),
                value: peer.overlay_ip.clone(),
                ttl: 60,
            });
        }

        compiled_peers.push(CompiledPeer {
            device_id: Uuid::parse_str(&peer.id).unwrap_or_default(),
            tenant_id: Uuid::parse_str(&peer.tenant_id).unwrap_or_default(),
            name: peer.name.clone(),
            fqdn: Some(peer_fqdn),
            wg_public_key: peer.wg_public_key.clone(),
            overlay_ip: peer.overlay_ip.clone(),
            allowed_ips,
            endpoints,
            is_escape_endpoint: peer.is_escape_endpoint,
            is_exit_node: peer.is_exit_node,
            is_bridged,
            persistent_keepalive: 25,
            allowed_ports,
        });
    }

    // Standard static WG configs (e.g. mobile/router appliances)
    if tenant.modules.standard_wg_config_export {
        for st in state.db.list_wg_static_configs(&tenant.id).await? {
            if st.revoked_at.is_some() {
                continue;
            }
            if let Some(exp) = st.expires_at {
                if now > exp {
                    continue;
                }
            }
            let mut static_ports = vec!["*".to_string()];
            if tenant.modules.zero_trust_acls {
                let synthetic_peer = DeviceRecord {
                    id: st.id.clone(),
                    tenant_id: tenant.id.clone(),
                    owner_user_id: Some(st.user_id.clone()),
                    name: st.name.clone(),
                    os: "static".to_string(),
                    arch: "wg".to_string(),
                    agent_version: "0.0.0".to_string(),
                    wg_public_key: st.wg_public_key.clone(),
                    overlay_ip: st.overlay_ip.clone(),
                    state: DeviceState::Active,
                    device_secret_hash: String::new(),
                    is_escape_endpoint: false,
                    escape_priority: 100,
                    advertised_routes: vec![],
                    is_exit_node: false,
                    exit_priority: 100,
                    selected_exit_node_id: None,
                    tags: vec!["static-wg".to_string()],
                    last_seen_at: None,
                    last_activity_at: None,
                    last_endpoint: None,
                    posture_json: None,
                    posture_ok: true,
                    last_rx_bytes: 0,
                    last_tx_bytes: 0,
                    last_handshake_age_secs: None,
                    transport_mode: None,
                    last_rtt_ms: None,
                    key_rotated_at: None,
                    created_at: st.created_at,
                };
                let (ok, ports) = acl_allows_pair(&acls, &device, &synthetic_peer);
                if !ok {
                    continue;
                }
                static_ports = ports;
            }
            compiled_peers.push(CompiledPeer {
                device_id: Uuid::parse_str(&st.id).unwrap_or_default(),
                tenant_id: Uuid::parse_str(&tenant.id).unwrap_or_default(),
                name: st.name,
                fqdn: None,
                wg_public_key: st.wg_public_key,
                overlay_ip: st.overlay_ip.clone(),
                allowed_ips: vec![format!("{}/32", st.overlay_ip)],
                endpoints: vec![],
                is_escape_endpoint: false,
                is_exit_node: false,
                is_bridged: false,
                persistent_keepalive: 25,
                allowed_ports: static_ports,
            });
        }
    }

    // Update live relay hub adjacency for this device
    if let Ok(pk) = B64.decode(&device.wg_public_key) {
        if pk.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&pk);
            state.hub.set_adjacency(arr, relay_dsts).await;
        }
    }

    // Twingate-style FQDN/App Resources + JIT approved grants
    let mut fqdn_targets = Vec::new();
    if tenant.modules.fqdn_app_resources {
        let resources = state.db.list_fqdn_resources(&tenant.id).await?;
        let jit_approved_ids: HashSet<String> = if tenant.modules.jit_temporary_access {
            state
                .db
                .list_jit_requests(&tenant.id)
                .await?
                .into_iter()
                .filter(|j| {
                    j.status == "approved"
                        && j.device_id == device.id
                        && j.expires_at.map(|e| e > now).unwrap_or(false)
                })
                .map(|j| j.resource_id)
                .collect()
        } else {
            HashSet::new()
        };

        for res in resources {
            if !res.enabled {
                continue;
            }
            // If JIT module is active and resource restricts groups/requires JIT
            let has_access = res.allowed_groups.is_empty()
                || jit_approved_ids.contains(&res.id)
                || device
                    .tags
                    .iter()
                    .any(|t| res.allowed_groups.iter().any(|g| g.eq_ignore_ascii_case(t)));
            if !has_access {
                continue;
            }
            // Pick healthiest escape connector for this resource
            if let Some(esc) = res
                .escape_device_ids
                .iter()
                .filter_map(|eid| {
                    all_devices
                        .iter()
                        .find(|d| &d.id == eid && d.tenant_id == tenant.id && d.state == DeviceState::Active)
                })
                .min_by_key(|d| (!online_ids.contains(&d.id) as i64, d.escape_priority))
            {
                fqdn_targets.push(FqdnTargetRoute {
                    resource_id: Uuid::parse_str(&res.id).unwrap_or_default(),
                    fqdn_pattern: res.fqdn_pattern,
                    ports: res.ports,
                    escape_device_id: Uuid::parse_str(&esc.id).unwrap_or_default(),
                    escape_overlay_ip: esc.overlay_ip.clone(),
                });
            }
        }
    }

    // Generate ephemeral TURN & WSS relay credentials
    let net_cfg = state.relay.get_config().await;
    let turn_secret = state.vault.derive_subkey("turn-ephemeral");
    let (turn_user, turn_pass, turn_exp) =
        generate_turn_ephemeral_creds(&*turn_secret, &device.id, 3600);
    let turn_urls = if net_cfg.builtin_relay_enabled {
        vec![
            format!("turn:{}:{}?transport=udp", net_cfg.public_host, net_cfg.turn_port),
            format!("turns:{}:{}?transport=tcp", net_cfg.public_host, net_cfg.turns_port),
        ]
    } else {
        net_cfg.external_turn_urls.clone()
    };

    let relay_exp = (now + chrono::Duration::hours(2)).timestamp();
    let relay_msg = format!("{}|{}|{}", device.id, device.wg_public_key, relay_exp);
    let relay_sig = state.vault.hmac_sha256_hex("wss-relay-ticket", relay_msg.as_bytes());
    let wss_relay_ticket = format!("{relay_msg}|{relay_sig}");

    let mut dns_policy = tenant.dns_policy.clone();
    dns_policy.custom_records = magic_dns_records;

    Ok(PeerMapPayload {
        device_id: Uuid::parse_str(&device.id).unwrap_or_default(),
        tenant_id: Uuid::parse_str(&tenant.id).unwrap_or_default(),
        tenant_name: tenant.name,
        tenant_slug: tenant.slug,
        device_state: effective_state,
        overlay_ip: device.overlay_ip,
        overlay_cidr: tenant.overlay_cidr,
        interface_mtu: 1280,
        peers: compiled_peers,
        advertised_routes: device.advertised_routes,
        dns_policy,
        fqdn_targets,
        selected_exit_node_id: device
            .selected_exit_node_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok()),
        turn_credentials: Some(TurnCredential {
            urls: turn_urls,
            username: turn_user,
            password: turn_pass,
            expires_at: turn_exp,
        }),
        wss_relay_ticket: net_cfg.wss_relay_enabled.then_some(wss_relay_ticket),
        session_expires_at,
        session_mode: tenant.session_policy.mode,
        posture_policy: tenant.posture_policy,
        status_reason,
        compiled_at: now,
    })
}

pub async fn push_tenant_peer_maps(state: &AppState, tenant_id: &str) {
    if let Ok(devices) = state.db.list_devices_for_tenant(tenant_id).await {
        for d in devices {
            if state.hub.is_online(&d.id).await {
                if let Ok(pm) = compile_peer_map_for_device(state, &d.id).await {
                    state
                        .hub
                        .send_to_device(&d.id, turnbuckle_proto::ControlWsMessage::PeerMapUpdate { payload: pm })
                        .await;
                }
            }
        }
    }
}
