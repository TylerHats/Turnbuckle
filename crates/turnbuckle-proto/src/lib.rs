//! Shared protocol types, RBAC permissions, tenant policies, WireGuard peer-map payloads,
//! control-plane WebSocket messages, and agent-tray IPC contracts for Turnbuckle.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Fine-grained RBAC permissions across Global Admin, Tenant Admin, and User scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    // Global / System permissions
    SystemSettingsRead,
    SystemSettingsWrite,
    SystemTenantsManage,
    SystemBridgesManage,
    SystemOidcManage,
    SystemRelayManage,
    SystemBrandingManage,
    SystemSmtpManage,
    SystemSigningManage,
    SystemBackupsManage,
    SystemUpdatesManage,
    SystemAuditRead,
    SystemAuditExport,
    SystemSiemManage,
    SystemDownloadSafetyManage,

    // Tenant permissions
    TenantSettingsRead,
    TenantSettingsWrite,
    TenantUsersManage,
    TenantRolesManage,
    TenantDevicesRead,
    TenantDevicesApprove,
    TenantDevicesManage,
    TenantPrekeyedTokensManage,
    TenantModulesManage,
    TenantAclManage,
    TenantResourcesManage,
    TenantDnsManage,
    TenantPostureManage,
    TenantJitApprove,
    TenantAuditRead,
    TenantWgConfigManage,

    // Self-service permissions
    SelfDevicesManage,
    SelfWgConfigCreate,
    SelfJitRequest,
    SelfMfaManage,
}

impl Permission {
    pub fn all() -> BTreeSet<Self> {
        use Permission::*;
        [
            SystemSettingsRead,
            SystemSettingsWrite,
            SystemTenantsManage,
            SystemBridgesManage,
            SystemOidcManage,
            SystemRelayManage,
            SystemBrandingManage,
            SystemSmtpManage,
            SystemSigningManage,
            SystemBackupsManage,
            SystemUpdatesManage,
            SystemAuditRead,
            SystemAuditExport,
            SystemSiemManage,
            SystemDownloadSafetyManage,
            TenantSettingsRead,
            TenantSettingsWrite,
            TenantUsersManage,
            TenantRolesManage,
            TenantDevicesRead,
            TenantDevicesApprove,
            TenantDevicesManage,
            TenantPrekeyedTokensManage,
            TenantModulesManage,
            TenantAclManage,
            TenantResourcesManage,
            TenantDnsManage,
            TenantPostureManage,
            TenantJitApprove,
            TenantAuditRead,
            TenantWgConfigManage,
            SelfDevicesManage,
            SelfWgConfigCreate,
            SelfJitRequest,
            SelfMfaManage,
        ]
        .into_iter()
        .collect()
    }

    pub fn default_tenant_admin() -> BTreeSet<Self> {
        use Permission::*;
        [
            TenantSettingsRead,
            TenantSettingsWrite,
            TenantUsersManage,
            TenantRolesManage,
            TenantDevicesRead,
            TenantDevicesApprove,
            TenantDevicesManage,
            TenantPrekeyedTokensManage,
            TenantModulesManage,
            TenantAclManage,
            TenantResourcesManage,
            TenantDnsManage,
            TenantPostureManage,
            TenantJitApprove,
            TenantAuditRead,
            TenantWgConfigManage,
            SelfDevicesManage,
            SelfWgConfigCreate,
            SelfJitRequest,
            SelfMfaManage,
        ]
        .into_iter()
        .collect()
    }

    pub fn default_standard_user() -> BTreeSet<Self> {
        use Permission::*;
        [
            SelfDevicesManage,
            SelfWgConfigCreate,
            SelfJitRequest,
            SelfMfaManage,
        ]
        .into_iter()
        .collect()
    }

    /// Control-plane permissions. Tenant role editors must not grant these.
    pub fn is_system(self) -> bool {
        matches!(
            self,
            Self::SystemSettingsRead
                | Self::SystemSettingsWrite
                | Self::SystemTenantsManage
                | Self::SystemBridgesManage
                | Self::SystemOidcManage
                | Self::SystemRelayManage
                | Self::SystemBrandingManage
                | Self::SystemSmtpManage
                | Self::SystemSigningManage
                | Self::SystemBackupsManage
                | Self::SystemUpdatesManage
                | Self::SystemAuditRead
                | Self::SystemAuditExport
                | Self::SystemSiemManage
                | Self::SystemDownloadSafetyManage
        )
    }
}

fn default_true() -> bool {
    true
}

/// Optional enterprise modules toggleable independently per tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TenantModuleFlags {
    pub zero_trust_acls: bool,
    pub fqdn_app_resources: bool,
    pub ha_escape_failover: bool,
    pub device_posture_checks: bool,
    pub trusted_network_auto_pause: bool,
    pub internal_mesh_dns: bool,
    pub jit_temporary_access: bool,
    pub standard_wg_config_export: bool,
    pub audit_logs_siem_alerts: bool,
    pub self_service_password_reset: bool,
    /// When global Local IPC v1 is enabled by System Admin, tenants may opt out here.
    #[serde(default = "default_true")]
    pub local_ipc_allowed: bool,
}

impl Default for TenantModuleFlags {
    fn default() -> Self {
        Self {
            zero_trust_acls: false, // false = flat Standard VPN mode; true = Zero-Trust micro-segmentation
            fqdn_app_resources: true,
            ha_escape_failover: true,
            device_posture_checks: false,
            trusted_network_auto_pause: true,
            internal_mesh_dns: true,
            jit_temporary_access: false,
            standard_wg_config_export: true,
            audit_logs_siem_alerts: true,
            self_service_password_reset: true,
            local_ipc_allowed: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAuthMode {
    /// Tailscale-like Always-On mode: no periodic re-authentication required once enrolled.
    AlwaysOn,
    /// Fixed absolute lifetime from sign-in.
    Fixed,
    /// Rolling inactivity window: stays alive during active workday use, expires overnight/weekends.
    RollingWindow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionAuthPolicy {
    pub mode: SessionAuthMode,
    /// Rolling inactivity timeout in seconds (e.g. 28800 = 8h).
    pub idle_timeout_secs: u64,
    /// Maximum hard lifetime cap in seconds (optional for RollingWindow, required for Fixed).
    pub max_lifetime_secs: Option<u64>,
    /// Advance notification warning threshold in seconds before expiry (e.g. 900 = 15 min).
    pub warn_before_secs: u64,
    pub require_mfa: bool,
    pub require_passkey: bool,
    pub require_oidc: bool,
    pub allow_local_auth: bool,
    pub require_admin_device_approval: bool,
    /// Scheduled WireGuard key rotation interval in days (0 = disabled).
    #[serde(default)]
    pub wg_key_rotation_days: u32,
    /// Automatic cleanup TTL in hours for unassigned floating devices (0 = never).
    #[serde(default)]
    pub floating_device_expiry_hours: u32,
}

impl Default for SessionAuthPolicy {
    fn default() -> Self {
        Self {
            mode: SessionAuthMode::RollingWindow,
            idle_timeout_secs: 8 * 3600,
            max_lifetime_secs: Some(7 * 24 * 3600),
            warn_before_secs: 15 * 60,
            require_mfa: false,
            require_passkey: false,
            require_oidc: false,
            allow_local_auth: true,
            require_admin_device_approval: false,
            wg_key_rotation_days: 0,
            floating_device_expiry_hours: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRuleMatchType {
    LocalSubnetCidr,
    AdapterName,
    AdapterType,
    DnsSuffix,
    DefaultGatewayMacOrIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRuleAction {
    BypassVpnDns,
    PauseTunnel,
    SplitTunnelLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalBypassRule {
    pub id: String,
    pub name: String,
    pub match_type: LocalRuleMatchType,
    pub pattern: String,
    pub action: LocalRuleAction,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateDnsRecord {
    pub id: String,
    pub hostname: String,
    pub record_type: String, // A, AAAA, CNAME
    pub value: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsPolicy {
    /// Master toggle: whether VPN endpoints use VPN DNS at all.
    pub use_vpn_dns: bool,
    /// Upstream DNS servers pushed when VPN DNS is active.
    pub upstream_servers: Vec<String>,
    /// Search/split-DNS domains routed through VPN DNS.
    pub split_domains: Vec<String>,
    /// Enable `<device>.<tenant>.internal` automatic Mesh DNS.
    pub mesh_magic_dns: bool,
    pub mesh_domain_suffix: String,
    /// Custom tenant split-horizon DNS records.
    pub custom_records: Vec<PrivateDnsRecord>,
    /// Local network / adapter conditional bypass and trusted-network auto-pause rules.
    pub local_bypass_rules: Vec<LocalBypassRule>,
    /// Strict kill switch when off trusted local networks.
    pub kill_switch_enabled: bool,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            use_vpn_dns: true,
            upstream_servers: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
            split_domains: vec![],
            mesh_magic_dns: true,
            mesh_domain_suffix: "turnbuckle.internal".to_string(),
            custom_records: vec![],
            local_bypass_rules: vec![],
            kill_switch_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PosturePolicy {
    pub enabled: bool,
    pub min_windows_build: Option<u32>,
    pub min_macos_version: Option<String>,
    pub min_linux_kernel: Option<String>,
    pub min_agent_version: Option<String>,
    pub require_disk_encryption: bool,
    pub require_firewall_enabled: bool,
    pub require_domain_or_mdm_join: bool,
    pub required_processes: Vec<String>,
    pub quarantine_on_failure: bool,
}

impl Default for PosturePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_windows_build: None,
            min_macos_version: None,
            min_linux_kernel: None,
            min_agent_version: None,
            require_disk_encryption: false,
            require_firewall_enabled: false,
            require_domain_or_mdm_join: false,
            required_processes: vec![],
            quarantine_on_failure: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PostureReport {
    pub os: String,
    pub os_version: String,
    pub kernel_version: Option<String>,
    pub windows_build: Option<u32>,
    pub disk_encrypted: Option<bool>,
    pub firewall_enabled: Option<bool>,
    pub domain_or_mdm_joined: Option<bool>,
    pub running_processes: Vec<String>,
    pub reported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrayCustomLink {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TrayDesignConfig {
    pub show_tenant_switcher: bool,
    pub show_exit_nodes: bool,
    pub show_telemetry: bool,
    pub show_portal_link: bool,
    pub show_admin_link_for_admins: bool,
    pub custom_links: Vec<TrayCustomLink>,
    pub header_template: String,
    pub accent_color: Option<String>,
}

impl Default for TrayDesignConfig {
    fn default() -> Self {
        Self {
            show_tenant_switcher: true,
            show_exit_nodes: true,
            show_telemetry: true,
            show_portal_link: true,
            show_admin_link_for_admins: true,
            custom_links: vec![],
            header_template: "{app_name} — {status}".to_string(),
            accent_color: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BrandingConfig {
    pub app_name: String,
    pub tagline: String,
    pub primary_color: String,
    pub accent_color: String,
    pub secondary_color: String,
    pub theme_mode: ThemeMode,
    pub logo_url: String,
    pub tray_light_url: String,
    pub tray_dark_url: String,
    pub favicon_url: String,
    pub tray_design: TrayDesignConfig,
    pub revision: u64,
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            app_name: "Turnbuckle".to_string(),
            tagline: "Multi-Tenant Enterprise WireGuard VPN & Zero-Trust Access".to_string(),
            primary_color: "#2563EB".to_string(),
            accent_color: "#0EA5E9".to_string(),
            secondary_color: "#2DD4BF".to_string(),
            theme_mode: ThemeMode::System,
            logo_url: "/branding/logo.png".to_string(),
            tray_light_url: "/branding/tray-light.png".to_string(),
            tray_dark_url: "/branding/tray-dark.png".to_string(),
            favicon_url: "/branding/favicon.ico".to_string(),
            tray_design: TrayDesignConfig::default(),
            revision: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayNetworkConfig {
    /// Server-wide module switch: true = built-in STUN/STUNS/TURN/TURNS/WSS-Relay; false = external Coturn.
    pub builtin_relay_enabled: bool,
    pub public_host: String,
    pub stun_port: u16,
    pub stuns_port: u16,
    pub turn_port: u16,
    pub turns_port: u16,
    pub wss_relay_enabled: bool,
    pub wss_relay_path: String,
    /// Used when `builtin_relay_enabled == false`.
    pub external_stun_urls: Vec<String>,
    pub external_turn_urls: Vec<String>,
    pub external_turn_shared_secret_configured: bool,
    pub revision: u64,
}

impl Default for RelayNetworkConfig {
    fn default() -> Self {
        Self {
            builtin_relay_enabled: true,
            public_host: "localhost".to_string(),
            stun_port: 3478,
            stuns_port: 5349,
            turn_port: 3478,
            turns_port: 5349,
            wss_relay_enabled: true,
            wss_relay_path: "/ws/relay".to_string(),
            external_stun_urls: vec![],
            external_turn_urls: vec![],
            external_turn_shared_secret_configured: false,
            revision: 1,
        }
    }
}

/// Opt-in, read-only Local IPC v1 configuration (SyncCrest-compatible).
/// Disabled by default: when `enabled` is false, the endpoint pipe/socket MUST NOT be created.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LocalIpcConfig {
    pub enabled: bool,
    pub pipe_name: String,
    pub socket_path: String,
    pub allowed_groups: Vec<String>,
    pub unix_group: String,
    pub allow_check_target: bool,
    pub max_clients: u32,
    pub revision: u64,
}

impl Default for LocalIpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pipe_name: r"\\.\pipe\TurnBuckle\v1\ipc".to_string(),
            socket_path: "/run/turnbuckle/v1/ipc.sock".to_string(),
            allowed_groups: vec!["Authenticated Users".to_string()],
            unix_group: "turnbuckle".to_string(),
            allow_check_target: true,
            max_clients: 32,
            revision: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    FloatingUnassigned,
    PendingApproval,
    Active,
    PausedReauth,
    PausedPosture,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledPeer {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub fqdn: Option<String>,
    pub wg_public_key: String,
    pub overlay_ip: String,
    pub allowed_ips: Vec<String>,
    pub endpoints: Vec<String>,
    pub is_escape_endpoint: bool,
    pub is_exit_node: bool,
    pub is_bridged: bool,
    pub persistent_keepalive: u16,
    pub allowed_ports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnCredential {
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FqdnTargetRoute {
    pub resource_id: Uuid,
    pub fqdn_pattern: String,
    pub ports: Vec<String>,
    pub escape_device_id: Uuid,
    pub escape_overlay_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerMapPayload {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub tenant_name: String,
    #[serde(default)]
    pub tenant_slug: String,
    pub device_state: DeviceState,
    pub overlay_ip: String,
    pub overlay_cidr: String,
    pub interface_mtu: u16,
    pub peers: Vec<CompiledPeer>,
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    pub dns_policy: DnsPolicy,
    pub fqdn_targets: Vec<FqdnTargetRoute>,
    pub selected_exit_node_id: Option<Uuid>,
    pub turn_credentials: Option<TurnCredential>,
    pub wss_relay_ticket: Option<String>,
    pub session_expires_at: Option<DateTime<Utc>>,
    pub session_mode: SessionAuthMode,
    pub posture_policy: PosturePolicy,
    pub status_reason: Option<String>,
    pub compiled_at: DateTime<Utc>,
}

/// Messages exchanged over `/ws/agent` between control plane and endpoint daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlWsMessage {
    PeerMapUpdate { payload: PeerMapPayload },
    BrandingUpdate { branding: BrandingConfig },
    NetworkConfigUpdate { network: RelayNetworkConfig },
    LocalIpcConfigUpdate { ipc: LocalIpcConfig },
    SessionExpiringSoon { expires_at: DateTime<Utc>, seconds_remaining: u64 },
    ReauthRequired { reason: String, login_url: String },
    OtaUpdateAvailable { version: String, sha256: String, download_url: String, mandatory: bool },
    RotateKeyRequired { reason: String },
    RequestPostureRefresh,
    EndpointCandidate { public_addr: String, local_addrs: Vec<String> },
    ActivityHeartbeat {
        rx_bytes: u64,
        tx_bytes: u64,
        user_active: bool,
        #[serde(default)]
        wg_handshake_age_secs: Option<u64>,
        #[serde(default)]
        transport_mode: Option<String>,
        #[serde(default)]
        rtt_ms: Option<u32>,
    },
    PostureSubmission { report: PostureReport },
    SelectExitNode { exit_node_device_id: Option<Uuid> },
    Ping { ts: i64 },
    Pong { ts: i64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proto_forward_backward_compat() {
        // Older server/client payload lacking newly added optional fields still deserializes cleanly
        let legacy_policy = r#"{"mode":"rolling_window","idle_timeout_secs":3600,"max_lifetime_secs":86400,"warn_before_secs":300,"require_mfa":false,"require_passkey":false,"require_oidc":false,"allow_local_auth":true,"require_admin_device_approval":false}"#;
        let parsed: SessionAuthPolicy = serde_json::from_str(legacy_policy).unwrap();
        assert_eq!(parsed.wg_key_rotation_days, 0);
        assert_eq!(parsed.floating_device_expiry_hours, 0);

        let ota_json = serde_json::json!({
            "type": "ota_update_available",
            "version": "0.2.0",
            "sha256": "deadbeef",
            "download_url": "https://vpn.example.com/api/public/download/file/linux/amd64",
            "mandatory": true
        });
        let msg: ControlWsMessage = serde_json::from_value(ota_json).unwrap();
        assert!(matches!(msg, ControlWsMessage::OtaUpdateAvailable { mandatory: true, .. }));
    }

    #[test]
    fn test_local_ipc_defaults_and_legacy_modules_compat() {
        let ipc = LocalIpcConfig::default();
        assert!(!ipc.enabled);
        assert_eq!(ipc.pipe_name, r"\\.\pipe\TurnBuckle\v1\ipc");
        assert_eq!(ipc.socket_path, "/run/turnbuckle/v1/ipc.sock");
        assert_eq!(ipc.allowed_groups, vec!["Authenticated Users".to_string()]);
        assert!(ipc.allow_check_target);
        assert_eq!(ipc.max_clients, 32);

        let legacy_modules = r#"{"zero_trust_acls":true}"#;
        let parsed_mods: TenantModuleFlags = serde_json::from_str(legacy_modules).unwrap();
        assert!(parsed_mods.zero_trust_acls);
        assert!(parsed_mods.local_ipc_allowed);

        let ipc_msg = ControlWsMessage::LocalIpcConfigUpdate { ipc: ipc.clone() };
        let encoded = serde_json::to_string(&ipc_msg).unwrap();
        let decoded: ControlWsMessage = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(decoded, ControlWsMessage::LocalIpcConfigUpdate { .. }));
    }
}

/// Local IPC contract between `turnbuckle-agent` daemon and `turnbuckle-tray`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AgentIpcRequest {
    GetStatus,
    Connect,
    Disconnect,
    SwitchTenant { tenant_id: Uuid },
    SelectExitNode { device_id: Option<Uuid> },
    StartLogin { tenant_slug: Option<String> },
    Logout,
    RunDiagnostics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMembershipSummary {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub role_name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitNodeSummary {
    pub device_id: Uuid,
    pub name: String,
    pub overlay_ip: String,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatusSnapshot {
    pub connected: bool,
    pub tunnel_up: bool,
    pub headless: bool,
    pub device_id: Option<Uuid>,
    pub device_name: String,
    pub device_state: DeviceState,
    pub overlay_ip: Option<String>,
    pub server_url: String,
    pub user_email: Option<String>,
    pub active_tenant: Option<TenantMembershipSummary>,
    pub available_tenants: Vec<TenantMembershipSummary>,
    pub available_exit_nodes: Vec<ExitNodeSummary>,
    pub selected_exit_node_id: Option<Uuid>,
    pub dns_bypassed_reason: Option<String>,
    pub trusted_network_paused_reason: Option<String>,
    pub session_expires_at: Option<DateTime<Utc>>,
    pub session_warning: Option<String>,
    pub pending_login_url: Option<String>,
    pub branding: BrandingConfig,
    pub network_config: RelayNetworkConfig,
    pub peer_count: usize,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default)]
    pub transport_mode: Option<String>,
    #[serde(default)]
    pub wg_handshake_age_secs: Option<u64>,
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub is_metered: Option<bool>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub is_admin: bool,
    pub agent_version: String,
}
