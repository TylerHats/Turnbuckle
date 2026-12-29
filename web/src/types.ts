export type ThemeMode = 'system' | 'light' | 'dark';

export interface TrayCustomLink {
  label: string;
  url: string;
}

export interface TrayDesignConfig {
  show_tenant_switcher: boolean;
  show_exit_nodes: boolean;
  show_telemetry: boolean;
  show_portal_link: boolean;
  show_admin_link_for_admins: boolean;
  custom_links: TrayCustomLink[];
  header_template: string;
  accent_color?: string | null;
}

export interface BrandingConfig {
  app_name: string;
  tagline: string;
  primary_color: string;
  accent_color: string;
  secondary_color: string;
  theme_mode: ThemeMode;
  logo_url: string;
  tray_light_url: string;
  tray_dark_url: string;
  favicon_url: string;
  tray_design?: TrayDesignConfig;
  revision: number;
}

export interface RelayNetworkConfig {
  builtin_relay_enabled: boolean;
  public_host: string;
  stun_port: number;
  stuns_port: number;
  turn_port: number;
  turns_port: number;
  wss_relay_enabled: boolean;
  wss_relay_path: string;
  external_stun_urls: string[];
  external_turn_urls: string[];
  external_turn_shared_secret_configured: boolean;
  revision: number;
}

export interface LocalIpcConfig {
  enabled: boolean;
  pipe_name: string;
  socket_path: string;
  allowed_groups: string[];
  unix_group: string;
  allow_check_target: boolean;
  max_clients: number;
  revision: number;
}

export interface ProxySettings {
  public_url: string;
  trusted_proxies: string[];
  behind_reverse_proxy: boolean;
}

export interface UserRecord {
  id: string;
  email: string;
  display_name: string;
  auth_source: string;
  is_global_admin: boolean;
  totp_enabled: boolean;
  disabled: boolean;
  created_at: string;
}

export interface TenantMembership {
  user_id: string;
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  role_id: string;
  role_name: string;
  permissions: string[];
  is_default: boolean;
}

export interface TenantModuleFlags {
  zero_trust_acls: boolean;
  fqdn_app_resources: boolean;
  ha_escape_failover: boolean;
  device_posture_checks: boolean;
  trusted_network_auto_pause: boolean;
  internal_mesh_dns: boolean;
  jit_temporary_access: boolean;
  standard_wg_config_export: boolean;
  audit_logs_siem_alerts: boolean;
  self_service_password_reset: boolean;
  local_ipc_allowed?: boolean;
}

export interface SessionAuthPolicy {
  mode: 'always_on' | 'fixed' | 'rolling_window';
  idle_timeout_secs: number;
  max_lifetime_secs: number | null;
  warn_before_secs: number;
  require_mfa: boolean;
  require_passkey: boolean;
  require_oidc: boolean;
  allow_local_auth: boolean;
  require_admin_device_approval: boolean;
  wg_key_rotation_days?: number;
  floating_device_expiry_hours?: number;
}

export interface LocalBypassRule {
  id: string;
  name: string;
  match_type: 'local_subnet_cidr' | 'adapter_name' | 'adapter_type' | 'dns_suffix' | 'default_gateway_mac_or_ip';
  pattern: string;
  action: 'bypass_vpn_dns' | 'pause_tunnel' | 'split_tunnel_local';
  enabled: boolean;
}

export interface PrivateDnsRecord {
  id: string;
  hostname: string;
  record_type: string;
  value: string;
  ttl: number;
}

export interface DnsPolicy {
  use_vpn_dns: boolean;
  upstream_servers: string[];
  split_domains: string[];
  mesh_magic_dns: boolean;
  mesh_domain_suffix: string;
  custom_records: PrivateDnsRecord[];
  local_bypass_rules: LocalBypassRule[];
  kill_switch_enabled: boolean;
}

export interface PosturePolicy {
  enabled: boolean;
  min_windows_build: number | null;
  min_macos_version: string | null;
  min_linux_kernel: string | null;
  min_agent_version?: string | null;
  require_disk_encryption: boolean;
  require_firewall_enabled: boolean;
  require_domain_or_mdm_join: boolean;
  required_processes: string[];
  quarantine_on_failure: boolean;
}

export interface TenantRecord {
  id: string;
  name: string;
  slug: string;
  overlay_cidr: string;
  modules: TenantModuleFlags;
  session_policy: SessionAuthPolicy;
  dns_policy: DnsPolicy;
  posture_policy: PosturePolicy;
  max_devices: number;
  created_at: string;
}

export interface DeviceRecord {
  id: string;
  tenant_id: string;
  owner_user_id: string | null;
  name: string;
  os: string;
  arch: string;
  agent_version: string;
  wg_public_key: string;
  overlay_ip: string;
  state: 'floating_unassigned' | 'pending_approval' | 'active' | 'paused_reauth' | 'paused_posture' | 'revoked';
  is_escape_endpoint: boolean;
  escape_priority: number;
  advertised_routes: string[];
  is_exit_node: boolean;
  exit_priority: number;
  tags: string[];
  last_seen_at: string | null;
  last_activity_at: string | null;
  last_endpoint: string | null;
  posture_ok: boolean;
  last_rx_bytes?: number;
  last_tx_bytes?: number;
  last_handshake_age_secs?: number | null;
  transport_mode?: string;
  last_rtt_ms?: number | null;
  created_at: string;
}
