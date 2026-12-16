use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use turnbuckle_proto::{
    DeviceState, DnsPolicy, Permission, PosturePolicy, SessionAuthPolicy, TenantModuleFlags,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub overlay_cidr: String,
    pub modules: TenantModuleFlags,
    pub session_policy: SessionAuthPolicy,
    pub dns_policy: DnsPolicy,
    pub posture_policy: PosturePolicy,
    pub branding_override_json: Option<serde_json::Value>,
    pub max_devices: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleRecord {
    pub id: String,
    pub tenant_id: Option<String>,
    pub name: String,
    pub description: String,
    pub permissions: Vec<Permission>,
    pub is_builtin: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
    pub display_name: String,
    #[serde(skip_serializing)]
    pub password_hash: Option<String>,
    pub auth_source: String,
    pub oidc_subject: Option<String>,
    pub is_global_admin: bool,
    #[serde(skip_serializing)]
    pub totp_secret_enc: Option<String>,
    pub totp_enabled: bool,
    #[serde(skip_serializing)]
    pub recovery_codes_json: Option<String>,
    pub token_version: i64,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserTenantMembership {
    pub user_id: String,
    pub tenant_id: String,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub role_id: String,
    pub role_name: String,
    pub permissions: Vec<Permission>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub user_id: String,
    pub credential_id: String,
    #[serde(skip_serializing)]
    pub passkey_json: String,
    pub label: String,
    pub sign_count: i64,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSessionRecord {
    pub id: String,
    pub user_id: String,
    /// SHA-256 of the session cookie. Never send this to browsers.
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub mfa_verified: bool,
    pub mfa_verified_at: Option<DateTime<Utc>>,
    pub ip: String,
    pub user_agent: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcProviderRecord {
    pub id: String,
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret_enc: String,
    pub scopes: String,
    pub group_claim: String,
    pub admin_group: String,
    pub tenant_group_map: serde_json::Value,
    pub require_email_verified: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentTokenRecord {
    pub id: String,
    pub tenant_id: String,
    pub bound_user_id: Option<String>,
    pub label: String,
    pub token_hash: String,
    #[serde(skip_serializing)]
    pub token_ciphertext_enc: String,
    pub max_uses: i64,
    pub use_count: i64,
    pub auto_approve: bool,
    pub allow_escape: bool,
    pub allow_exit: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub tenant_id: String,
    pub owner_user_id: Option<String>,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    pub wg_public_key: String,
    pub overlay_ip: String,
    pub state: DeviceState,
    #[serde(skip_serializing)]
    pub device_secret_hash: String,
    pub is_escape_endpoint: bool,
    pub escape_priority: i64,
    pub advertised_routes: Vec<String>,
    pub is_exit_node: bool,
    pub exit_priority: i64,
    pub selected_exit_node_id: Option<String>,
    pub tags: Vec<String>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub last_activity_at: Option<DateTime<Utc>>,
    pub last_endpoint: Option<String>,
    pub posture_json: Option<serde_json::Value>,
    pub posture_ok: bool,
    #[serde(default)]
    pub last_rx_bytes: i64,
    #[serde(default)]
    pub last_tx_bytes: i64,
    #[serde(default)]
    pub last_handshake_age_secs: Option<i64>,
    #[serde(default)]
    pub transport_mode: Option<String>,
    #[serde(default)]
    pub last_rtt_ms: Option<i64>,
    pub key_rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnSessionRecord {
    pub id: String,
    pub device_id: String,
    pub user_id: String,
    pub tenant_id: String,
    pub auth_method: String,
    pub mfa_verified: bool,
    pub started_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub idle_expires_at: Option<DateTime<Utc>>,
    pub hard_expires_at: Option<DateTime<Utc>>,
    pub warned_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthRequestRecord {
    pub id: String,
    pub device_id: String,
    pub user_code: String,
    #[serde(skip_serializing)]
    pub device_code_hash: String,
    pub state: String,
    pub tenant_id: Option<String>,
    pub user_id: Option<String>,
    pub auth_method: Option<String>,
    pub mfa_verified: bool,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRuleRecord {
    pub id: String,
    pub tenant_id: String,
    pub priority: i64,
    pub action: String,
    pub src_selector: serde_json::Value,
    pub dst_selector: serde_json::Value,
    pub protocols: Vec<String>,
    pub ports: Vec<String>,
    pub enabled: bool,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FqdnResourceRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub fqdn_pattern: String,
    pub ports: Vec<String>,
    pub escape_device_ids: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JitRequestRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub device_id: String,
    pub resource_id: String,
    pub duration_secs: i64,
    pub reason: String,
    pub status: String,
    pub approved_by: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossTenantBridgeRecord {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub src_tenant_id: String,
    pub src_device_id: Option<String>,
    pub dst_tenant_id: String,
    pub dst_device_id: Option<String>,
    pub bidirectional: bool,
    pub allowed_ports: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgStaticConfigRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub name: String,
    pub wg_public_key: String,
    pub overlay_ip: String,
    pub allowed_ips: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub seq: i64,
    pub id: String,
    pub tenant_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub actor_email: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub ip: String,
    pub details_json: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupHistoryRecord {
    pub id: String,
    pub filename: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub encrypted: bool,
    pub trigger_type: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBinarySlotRecord {
    pub slot_key: String,
    pub os: String,
    pub arch: String,
    pub channel: String,
    pub version: String,
    pub sha256: String,
    pub signed_pe: bool,
    pub file_path: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimTokenRecord {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub created_by: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}
