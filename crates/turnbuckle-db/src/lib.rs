//! Dual SQLite (WAL mode) + PostgreSQL database layer for Turnbuckle.

pub mod models;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use ipnet::Ipv4Net;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Row, SqlitePool};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;
use turnbuckle_crypto::{compute_audit_entry_hash, SecretVault};
use turnbuckle_proto::{
    DeviceState, DnsPolicy, Permission, PosturePolicy, SessionAuthPolicy, TenantModuleFlags,
};
use uuid::Uuid;

pub use models::*;

const SQLITE_MIGRATION_0001: &str = include_str!("../migrations/sqlite/0001_initial.sql");
const POSTGRES_MIGRATION_0001: &str = include_str!("../migrations/postgres/0001_initial.sql");
const SQLITE_MIGRATION_0002: &str = include_str!("../migrations/sqlite/0002_enterprise_hardening.sql");
const POSTGRES_MIGRATION_0002: &str = include_str!("../migrations/postgres/0002_enterprise_hardening.sql");
const SQLITE_MIGRATION_0003: &str = include_str!("../migrations/sqlite/0003_telemetry_and_tray.sql");
const POSTGRES_MIGRATION_0003: &str = include_str!("../migrations/postgres/0003_telemetry_and_tray.sql");
const SQLITE_MIGRATION_0004: &str = include_str!("../migrations/sqlite/0004_hardening_and_indexes.sql");
const POSTGRES_MIGRATION_0004: &str = include_str!("../migrations/postgres/0004_hardening_and_indexes.sql");

#[derive(Clone)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

#[derive(Clone)]
pub struct Database {
    pub pool: DbPool,
    pub database_url: String,
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn opt_dt(raw: Option<String>) -> Option<DateTime<Utc>> {
    raw.as_deref().map(parse_dt)
}

fn parse_state(s: &str) -> DeviceState {
    match s {
        "floating_unassigned" => DeviceState::FloatingUnassigned,
        "pending_approval" => DeviceState::PendingApproval,
        "active" => DeviceState::Active,
        "paused_reauth" => DeviceState::PausedReauth,
        "paused_posture" => DeviceState::PausedPosture,
        _ => DeviceState::Revoked,
    }
}

pub fn state_str(s: DeviceState) -> &'static str {
    match s {
        DeviceState::FloatingUnassigned => "floating_unassigned",
        DeviceState::PendingApproval => "pending_approval",
        DeviceState::Active => "active",
        DeviceState::PausedReauth => "paused_reauth",
        DeviceState::PausedPosture => "paused_posture",
        DeviceState::Revoked => "revoked",
    }
}

/// Rewrites static SQLite `?` placeholders into PostgreSQL `$N` placeholders.
fn pg_sql(sqlite_sql: &str) -> sqlx::AssertSqlSafe<String> {
    let mut out = String::with_capacity(sqlite_sql.len() + 16);
    let mut idx = 1usize;
    let mut in_single = false;
    for ch in sqlite_sql.chars() {
        if ch == '\'' {
            in_single = !in_single;
            out.push(ch);
        } else if ch == '?' && !in_single {
            out.push('$');
            out.push_str(&idx.to_string());
            idx += 1;
        } else {
            out.push(ch);
        }
    }
    sqlx::AssertSqlSafe(out)
}

impl Database {
    pub async fn connect(database_url: Option<&str>, data_dir: &Path) -> Result<Self> {
        let resolved = database_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let db_path = data_dir.join("turnbuckle.db");
                format!("sqlite://{}", db_path.display())
            });

        let pool = if resolved.starts_with("postgres://") || resolved.starts_with("postgresql://") {
            let opts = PgConnectOptions::from_str(&resolved)
                .context("parsing PostgreSQL DATABASE_URL")?;
            let pg = PgPoolOptions::new()
                .max_connections(24)
                .acquire_timeout(std::time::Duration::from_secs(10))
                .idle_timeout(std::time::Duration::from_secs(300))
                .connect_with(opts)
                .await
                .context("connecting to PostgreSQL")?;
            DbPool::Postgres(pg)
        } else {
            std::fs::create_dir_all(data_dir).context("creating SQLite data directory")?;
            let opts = SqliteConnectOptions::from_str(&resolved)
                .context("parsing SQLite DATABASE_URL")?
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .foreign_keys(true)
                .busy_timeout(std::time::Duration::from_secs(5))
                .pragma("temp_store", "MEMORY")
                .pragma("cache_size", "-16000");
            let sqlite = SqlitePoolOptions::new()
                .max_connections(12)
                .connect_with(opts)
                .await
                .context("connecting to SQLite")?;
            DbPool::Sqlite(sqlite)
        };

        let db = Self {
            pool,
            database_url: resolved,
        };
        db.migrate().await?;
        db.seed_builtin_roles().await?;
        Ok(db)
    }

    pub fn is_sqlite(&self) -> bool {
        matches!(self.pool, DbPool::Sqlite(_))
    }

    async fn migrate(&self) -> Result<()> {
        match &self.pool {
            DbPool::Sqlite(pool) => {
                for stmt in SQLITE_MIGRATION_0001.split(';') {
                    let trimmed = stmt.trim();
                    if !trimmed.is_empty() {
                        sqlx::query(sqlx::AssertSqlSafe(trimmed.to_string())).execute(pool).await?;
                    }
                }
                for stmt in SQLITE_MIGRATION_0002
                    .split(';')
                    .chain(SQLITE_MIGRATION_0003.split(';'))
                    .chain(SQLITE_MIGRATION_0004.split(';'))
                {
                    let trimmed = stmt.trim();
                    if !trimmed.is_empty() {
                        if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(trimmed.to_string())).execute(pool).await {
                            // SQLite has no ALTER TABLE ADD COLUMN IF NOT EXISTS
                            let msg = e.to_string().to_lowercase();
                            if !msg.contains("duplicate column") {
                                return Err(e.into());
                            }
                        }
                    }
                }
            }
            DbPool::Postgres(pool) => {
                for stmt in POSTGRES_MIGRATION_0001
                    .split(';')
                    .chain(POSTGRES_MIGRATION_0002.split(';'))
                    .chain(POSTGRES_MIGRATION_0003.split(';'))
                    .chain(POSTGRES_MIGRATION_0004.split(';'))
                {
                    let trimmed = stmt.trim();
                    if !trimmed.is_empty() {
                        sqlx::query(sqlx::AssertSqlSafe(trimmed.to_string())).execute(pool).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn seed_builtin_roles(&self) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let builtins = [
            (
                "role-global-admin",
                "Global Admin",
                "Full system and multi-tenant control plane administration",
                Permission::all().into_iter().collect::<Vec<_>>(),
            ),
            (
                "role-tenant-admin",
                "Tenant Admin",
                "Tenant-scoped user, device, ACL, DNS, and module administration",
                Permission::default_tenant_admin().into_iter().collect::<Vec<_>>(),
            ),
            (
                "role-user",
                "Standard User",
                "Self-service endpoint login, personal devices, and JIT requests",
                Permission::default_standard_user().into_iter().collect::<Vec<_>>(),
            ),
        ];
        for (id, name, desc, perms) in builtins {
            let perms_json = serde_json::to_string(&perms)?;
            let sql = if self.is_sqlite() {
                "INSERT OR IGNORE INTO roles (id, tenant_id, name, description, permissions_json, is_builtin, created_at) VALUES (?, NULL, ?, ?, ?, 1, ?)"
            } else {
                "INSERT INTO roles (id, tenant_id, name, description, permissions_json, is_builtin, created_at) VALUES ($1, NULL, $2, $3, $4, 1, $5) ON CONFLICT (id) DO NOTHING"
            };
            match &self.pool {
                DbPool::Sqlite(p) => {
                    sqlx::query(sql)
                        .bind(id)
                        .bind(name)
                        .bind(desc)
                        .bind(&perms_json)
                        .bind(&now)
                        .execute(p)
                        .await?;
                }
                DbPool::Postgres(p) => {
                    sqlx::query(sql)
                        .bind(id)
                        .bind(name)
                        .bind(desc)
                        .bind(&perms_json)
                        .bind(&now)
                        .execute(p)
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn snapshot_sqlite_backup(&self, dest_path: &Path) -> Result<()> {
        match &self.pool {
            DbPool::Sqlite(pool) => {
                if dest_path.exists() {
                    let _ = std::fs::remove_file(dest_path);
                }
                let dest = dest_path.to_string_lossy().to_string();
                sqlx::query("VACUUM INTO ?")
                    .bind(&dest)
                    .execute(pool)
                    .await?;
                Ok(())
            }
            DbPool::Postgres(_) => {
                bail!("Use JSON logical export or pg_dump for PostgreSQL backups.")
            }
        }
    }

    // =========================================================================
    // System Settings KV
    // =========================================================================

    pub async fn get_setting_raw(&self, key: &str) -> Result<Option<(String, bool)>> {
        let sql = "SELECT value_json, is_secret FROM system_settings WHERE key = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(key).fetch_optional(p).await?;
                Ok(row.map(|r| (r.get::<String, _>(0), r.get::<i32, _>(1) != 0)))
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(pg_sql(sql)).bind(key).fetch_optional(p).await?;
                Ok(row.map(|r| (r.get::<String, _>(0), r.get::<i32, _>(1) != 0)))
            }
        }
    }

    pub async fn get_setting<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let Some((raw, _)) = self.get_setting_raw(key).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&raw)?))
    }

    pub async fn get_setting_secret<T: DeserializeOwned>(
        &self,
        vault: &SecretVault,
        key: &str,
    ) -> Result<Option<T>> {
        let Some((raw, is_secret)) = self.get_setting_raw(key).await? else {
            return Ok(None);
        };
        if is_secret {
            let enc: String = serde_json::from_str(&raw)?;
            let dec = vault.decrypt(&format!("setting:{key}"), &enc)?;
            Ok(Some(serde_json::from_str(&dec)?))
        } else {
            Ok(Some(serde_json::from_str(&raw)?))
        }
    }

    pub async fn set_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let raw = serde_json::to_string(value)?;
        self.upsert_setting(key, &raw, false).await
    }

    pub async fn set_setting_secret<T: Serialize>(
        &self,
        vault: &SecretVault,
        key: &str,
        value: &T,
    ) -> Result<()> {
        let plain = serde_json::to_string(value)?;
        let enc = vault.encrypt(&format!("setting:{key}"), &plain)?;
        let raw = serde_json::to_string(&enc)?;
        self.upsert_setting(key, &raw, true).await
    }

    async fn upsert_setting(&self, key: &str, raw_json: &str, is_secret: bool) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sec_int: i32 = if is_secret { 1 } else { 0 };
        let sql = if self.is_sqlite() {
            "INSERT INTO system_settings (key, value_json, is_secret, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, is_secret=excluded.is_secret, updated_at=excluded.updated_at"
        } else {
            "INSERT INTO system_settings (key, value_json, is_secret, updated_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT(key) DO UPDATE SET value_json=EXCLUDED.value_json, is_secret=EXCLUDED.is_secret, updated_at=EXCLUDED.updated_at"
        };
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(key)
                    .bind(raw_json)
                    .bind(sec_int)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(key)
                    .bind(raw_json)
                    .bind(sec_int)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // Tenants & Isolated CIDR Allocation
    // =========================================================================

    pub async fn list_tenants(&self) -> Result<Vec<TenantRecord>> {
        let sql = "SELECT id, name, slug, overlay_cidr, modules_json, session_policy_json, dns_policy_json, posture_policy_json, branding_override_json, max_devices, created_at FROM tenants ORDER BY created_at ASC";
        let rows = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_tenant_sqlite(&r))
                .collect::<Result<Vec<_>>>()?,
            DbPool::Postgres(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_tenant_pg(&r))
                .collect::<Result<Vec<_>>>()?,
        };
        Ok(rows)
    }

    pub async fn get_tenant(&self, id_or_slug: &str) -> Result<Option<TenantRecord>> {
        let sql = "SELECT id, name, slug, overlay_cidr, modules_json, session_policy_json, dns_policy_json, posture_policy_json, branding_override_json, max_devices, created_at FROM tenants WHERE id = ? OR slug = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql)
                    .bind(id_or_slug)
                    .bind(id_or_slug)
                    .fetch_optional(p)
                    .await?;
                row.map(|r| Self::map_tenant_sqlite(&r)).transpose()
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(pg_sql(sql))
                    .bind(id_or_slug)
                    .bind(id_or_slug)
                    .fetch_optional(p)
                    .await?;
                row.map(|r| Self::map_tenant_pg(&r)).transpose()
            }
        }
    }

    pub async fn allocate_next_tenant_cidr(&self) -> Result<String> {
        let existing = self.list_tenants().await?;
        let used: HashSet<String> = existing.into_iter().map(|t| t.overlay_cidr).collect();
        // Carve /16 blocks inside 100.64.0.0/10 (100.64.0.0/16 through 100.127.0.0/16)
        for second_octet in 64u8..=127u8 {
            let candidate = format!("100.{second_octet}.0.0/16");
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        // Fallback into 10.200..254.0.0/16
        for second_octet in 200u8..=254u8 {
            let candidate = format!("10.{second_octet}.0.0/16");
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        bail!("Exhausted automatic tenant overlay CIDR pool.")
    }

    pub async fn create_tenant(
        &self,
        name: &str,
        slug: &str,
        overlay_cidr: Option<&str>,
        max_devices: i64,
    ) -> Result<TenantRecord> {
        let cidr = match overlay_cidr {
            Some(c) if !c.trim().is_empty() => {
                let net: Ipv4Net = c.trim().parse().context("invalid overlay CIDR")?;
                net.to_string()
            }
            _ => self.allocate_next_tenant_cidr().await?,
        };
        let rec = TenantRecord {
            id: Uuid::new_v4().to_string(),
            name: name.trim().to_string(),
            slug: slug.trim().to_lowercase(),
            overlay_cidr: cidr,
            modules: TenantModuleFlags::default(),
            session_policy: SessionAuthPolicy::default(),
            dns_policy: DnsPolicy::default(),
            posture_policy: PosturePolicy::default(),
            branding_override_json: None,
            max_devices,
            created_at: Utc::now(),
        };
        let modules_json = serde_json::to_string(&rec.modules)?;
        let session_json = serde_json::to_string(&rec.session_policy)?;
        let dns_json = serde_json::to_string(&rec.dns_policy)?;
        let posture_json = serde_json::to_string(&rec.posture_policy)?;
        let created_str = rec.created_at.to_rfc3339();
        let sql = "INSERT INTO tenants (id, name, slug, overlay_cidr, modules_json, session_policy_json, dns_policy_json, posture_policy_json, branding_override_json, max_devices, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.name)
                    .bind(&rec.slug)
                    .bind(&rec.overlay_cidr)
                    .bind(&modules_json)
                    .bind(&session_json)
                    .bind(&dns_json)
                    .bind(&posture_json)
                    .bind(rec.max_devices)
                    .bind(&created_str)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&rec.id)
                    .bind(&rec.name)
                    .bind(&rec.slug)
                    .bind(&rec.overlay_cidr)
                    .bind(&modules_json)
                    .bind(&session_json)
                    .bind(&dns_json)
                    .bind(&posture_json)
                    .bind(rec.max_devices)
                    .bind(&created_str)
                    .execute(p)
                    .await?;
            }
        }
        Ok(rec)
    }

    pub async fn update_tenant(&self, t: &TenantRecord) -> Result<()> {
        let modules_json = serde_json::to_string(&t.modules)?;
        let session_json = serde_json::to_string(&t.session_policy)?;
        let dns_json = serde_json::to_string(&t.dns_policy)?;
        let posture_json = serde_json::to_string(&t.posture_policy)?;
        let branding_json = t.branding_override_json.as_ref().map(|v| v.to_string());
        let sql = "UPDATE tenants SET name = ?, overlay_cidr = ?, modules_json = ?, session_policy_json = ?, dns_policy_json = ?, posture_policy_json = ?, branding_override_json = ?, max_devices = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&t.name)
                    .bind(&t.overlay_cidr)
                    .bind(&modules_json)
                    .bind(&session_json)
                    .bind(&dns_json)
                    .bind(&posture_json)
                    .bind(&branding_json)
                    .bind(t.max_devices)
                    .bind(&t.id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&t.name)
                    .bind(&t.overlay_cidr)
                    .bind(&modules_json)
                    .bind(&session_json)
                    .bind(&dns_json)
                    .bind(&posture_json)
                    .bind(&branding_json)
                    .bind(t.max_devices)
                    .bind(&t.id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_tenant(&self, tenant_id: &str) -> Result<()> {
        let sql = "DELETE FROM tenants WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(tenant_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(tenant_id).execute(p).await?;
            }
        }
        Ok(())
    }

    fn map_tenant_sqlite(r: &sqlx::sqlite::SqliteRow) -> Result<TenantRecord> {
        let branding_raw: Option<String> = r.get(8);
        Ok(TenantRecord {
            id: r.get(0),
            name: r.get(1),
            slug: r.get(2),
            overlay_cidr: r.get(3),
            modules: serde_json::from_str(&r.get::<String, _>(4))?,
            session_policy: serde_json::from_str(&r.get::<String, _>(5))?,
            dns_policy: serde_json::from_str(&r.get::<String, _>(6))?,
            posture_policy: serde_json::from_str(&r.get::<String, _>(7))?,
            branding_override_json: branding_raw.as_deref().map(serde_json::from_str).transpose()?,
            max_devices: r.get(9),
            created_at: parse_dt(&r.get::<String, _>(10)),
        })
    }

    fn map_tenant_pg(r: &sqlx::postgres::PgRow) -> Result<TenantRecord> {
        let branding_raw: Option<String> = r.get(8);
        Ok(TenantRecord {
            id: r.get(0),
            name: r.get(1),
            slug: r.get(2),
            overlay_cidr: r.get(3),
            modules: serde_json::from_str(&r.get::<String, _>(4))?,
            session_policy: serde_json::from_str(&r.get::<String, _>(5))?,
            dns_policy: serde_json::from_str(&r.get::<String, _>(6))?,
            posture_policy: serde_json::from_str(&r.get::<String, _>(7))?,
            branding_override_json: branding_raw.as_deref().map(serde_json::from_str).transpose()?,
            max_devices: r.get(9),
            created_at: parse_dt(&r.get::<String, _>(10)),
        })
    }

    // =========================================================================
    // Users, Roles & Memberships
    // =========================================================================

    pub async fn create_user(
        &self,
        email: &str,
        display_name: &str,
        password_hash: Option<&str>,
        auth_source: &str,
        oidc_subject: Option<&str>,
        is_global_admin: bool,
    ) -> Result<UserRecord> {
        let rec = UserRecord {
            id: Uuid::new_v4().to_string(),
            email: email.trim().to_lowercase(),
            display_name: display_name.trim().to_string(),
            password_hash: password_hash.map(|s| s.to_string()),
            auth_source: auth_source.to_string(),
            oidc_subject: oidc_subject.map(|s| s.to_string()),
            is_global_admin,
            totp_secret_enc: None,
            totp_enabled: false,
            recovery_codes_json: None,
            token_version: 1,
            disabled: false,
            created_at: Utc::now(),
        };
        let created_str = rec.created_at.to_rfc3339();
        let ga: i32 = if is_global_admin { 1 } else { 0 };
        let sql = "INSERT INTO users (id, email, display_name, password_hash, auth_source, oidc_subject, is_global_admin, totp_enabled, token_version, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, 0, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.email)
                    .bind(&rec.display_name)
                    .bind(&rec.password_hash)
                    .bind(&rec.auth_source)
                    .bind(&rec.oidc_subject)
                    .bind(ga)
                    .bind(&created_str)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&rec.id)
                    .bind(&rec.email)
                    .bind(&rec.display_name)
                    .bind(&rec.password_hash)
                    .bind(&rec.auth_source)
                    .bind(&rec.oidc_subject)
                    .bind(ga)
                    .bind(&created_str)
                    .execute(p)
                    .await?;
            }
        }
        Ok(rec)
    }

    pub async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>> {
        let norm = email.trim().to_lowercase();
        let sql = "SELECT id, email, display_name, password_hash, auth_source, oidc_subject, is_global_admin, totp_secret_enc, totp_enabled, recovery_codes_json, token_version, disabled, created_at FROM users WHERE email = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(&norm).fetch_optional(p).await?;
                Ok(row.map(|r| Self::map_user_sqlite(&r)))
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(pg_sql(sql)).bind(&norm).fetch_optional(p).await?;
                Ok(row.map(|r| Self::map_user_pg(&r)))
            }
        }
    }

    pub async fn get_user_by_id(&self, id: &str) -> Result<Option<UserRecord>> {
        let sql = "SELECT id, email, display_name, password_hash, auth_source, oidc_subject, is_global_admin, totp_secret_enc, totp_enabled, recovery_codes_json, token_version, disabled, created_at FROM users WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(id).fetch_optional(p).await?;
                Ok(row.map(|r| Self::map_user_sqlite(&r)))
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(pg_sql(sql)).bind(id).fetch_optional(p).await?;
                Ok(row.map(|r| Self::map_user_pg(&r)))
            }
        }
    }

    pub async fn list_users(&self) -> Result<Vec<UserRecord>> {
        let sql = "SELECT id, email, display_name, password_hash, auth_source, oidc_subject, is_global_admin, totp_secret_enc, totp_enabled, recovery_codes_json, token_version, disabled, created_at FROM users ORDER BY created_at ASC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_user_sqlite(&r))
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_user_pg(&r))
                .collect()),
        }
    }

    pub async fn list_tenant_users(&self, tenant_id: &str) -> Result<Vec<(UserRecord, UserTenantMembership)>> {
        let sql = "SELECT u.id, u.email, u.display_name, u.password_hash, u.auth_source, u.oidc_subject, u.is_global_admin, u.totp_secret_enc, u.totp_enabled, u.recovery_codes_json, u.token_version, u.disabled, u.created_at, \
                   t.name, t.slug, r.id, r.name, r.permissions_json, ut.is_default \
                   FROM user_tenants ut \
                   JOIN users u ON u.id = ut.user_id \
                   JOIN tenants t ON t.id = ut.tenant_id \
                   JOIN roles r ON r.id = ut.role_id \
                   WHERE ut.tenant_id = ? ORDER BY u.email ASC";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(tenant_id).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        let user = Self::map_user_sqlite(&r);
                        let perms: Vec<Permission> = serde_json::from_str(&r.get::<String, _>(17))?;
                        let m = UserTenantMembership {
                            user_id: user.id.clone(),
                            tenant_id: tenant_id.to_string(),
                            tenant_name: r.get(13),
                            tenant_slug: r.get(14),
                            role_id: r.get(15),
                            role_name: r.get(16),
                            permissions: perms,
                            is_default: r.get::<i32, _>(18) != 0,
                        };
                        Ok((user, m))
                    })
                    .collect()
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(pg_sql(sql)).bind(tenant_id).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        let user = Self::map_user_pg(&r);
                        let perms: Vec<Permission> = serde_json::from_str(&r.get::<String, _>(17))?;
                        let m = UserTenantMembership {
                            user_id: user.id.clone(),
                            tenant_id: tenant_id.to_string(),
                            tenant_name: r.get(13),
                            tenant_slug: r.get(14),
                            role_id: r.get(15),
                            role_name: r.get(16),
                            permissions: perms,
                            is_default: r.get::<i32, _>(18) != 0,
                        };
                        Ok((user, m))
                    })
                    .collect()
            }
        }
    }

    pub async fn assign_user_tenant(
        &self,
        user_id: &str,
        tenant_id: &str,
        role_id: &str,
        is_default: bool,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let def: i32 = if is_default { 1 } else { 0 };
        let sql = if self.is_sqlite() {
            "INSERT INTO user_tenants (user_id, tenant_id, role_id, is_default, created_at) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(user_id, tenant_id) DO UPDATE SET role_id=excluded.role_id, is_default=excluded.is_default"
        } else {
            "INSERT INTO user_tenants (user_id, tenant_id, role_id, is_default, created_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT(user_id, tenant_id) DO UPDATE SET role_id=EXCLUDED.role_id, is_default=EXCLUDED.is_default"
        };
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(user_id)
                    .bind(tenant_id)
                    .bind(role_id)
                    .bind(def)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(user_id)
                    .bind(tenant_id)
                    .bind(role_id)
                    .bind(def)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn remove_user_tenant_membership(&self, user_id: &str, tenant_id: &str) -> Result<()> {
        let sql = "DELETE FROM user_tenants WHERE user_id = ? AND tenant_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(user_id).bind(tenant_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(user_id).bind(tenant_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn set_user_global_admin(&self, user_id: &str, is_global_admin: bool) -> Result<()> {
        let ga: i32 = if is_global_admin { 1 } else { 0 };
        let sql = "UPDATE users SET is_global_admin = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(ga).bind(user_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(ga).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn list_user_memberships(&self, user_id: &str) -> Result<Vec<UserTenantMembership>> {
        let sql = "SELECT ut.user_id, ut.tenant_id, t.name, t.slug, ut.role_id, r.name, r.permissions_json, ut.is_default \
                   FROM user_tenants ut \
                   JOIN tenants t ON t.id = ut.tenant_id \
                   JOIN roles r ON r.id = ut.role_id \
                   WHERE ut.user_id = ? ORDER BY ut.is_default DESC, t.name ASC";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(user_id).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(UserTenantMembership {
                            user_id: r.get(0),
                            tenant_id: r.get(1),
                            tenant_name: r.get(2),
                            tenant_slug: r.get(3),
                            role_id: r.get(4),
                            role_name: r.get(5),
                            permissions: serde_json::from_str(&r.get::<String, _>(6))?,
                            is_default: r.get::<i32, _>(7) != 0,
                        })
                    })
                    .collect()
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(pg_sql(sql)).bind(user_id).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(UserTenantMembership {
                            user_id: r.get(0),
                            tenant_id: r.get(1),
                            tenant_name: r.get(2),
                            tenant_slug: r.get(3),
                            role_id: r.get(4),
                            role_name: r.get(5),
                            permissions: serde_json::from_str(&r.get::<String, _>(6))?,
                            is_default: r.get::<i32, _>(7) != 0,
                        })
                    })
                    .collect()
            }
        }
    }

    pub async fn set_user_password(&self, user_id: &str, new_hash: &str) -> Result<()> {
        let sql = "UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(new_hash).bind(user_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(new_hash).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn update_user_totp(
        &self,
        user_id: &str,
        secret_enc: Option<&str>,
        enabled: bool,
        recovery_codes_json: Option<&str>,
    ) -> Result<()> {
        let en: i32 = if enabled { 1 } else { 0 };
        let sql = "UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, recovery_codes_json = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(secret_enc)
                    .bind(en)
                    .bind(recovery_codes_json)
                    .bind(user_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(secret_enc)
                    .bind(en)
                    .bind(recovery_codes_json)
                    .bind(user_id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn set_user_disabled_and_global_admin(
        &self,
        user_id: &str,
        disabled: bool,
        is_global_admin: bool,
    ) -> Result<()> {
        let dis: i32 = if disabled { 1 } else { 0 };
        let ga: i32 = if is_global_admin { 1 } else { 0 };
        let sql = "UPDATE users SET disabled = ?, is_global_admin = ?, token_version = token_version + 1 WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(dis).bind(ga).bind(user_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(dis).bind(ga).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn list_roles(&self, tenant_id: Option<&str>) -> Result<Vec<RoleRecord>> {
        let sql = "SELECT id, tenant_id, name, description, permissions_json, is_builtin, created_at FROM roles WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY is_builtin DESC, name ASC";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(tenant_id.unwrap_or("")).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(RoleRecord {
                            id: r.get(0),
                            tenant_id: r.get(1),
                            name: r.get(2),
                            description: r.get(3),
                            permissions: serde_json::from_str(&r.get::<String, _>(4))?,
                            is_builtin: r.get::<i32, _>(5) != 0,
                            created_at: parse_dt(&r.get::<String, _>(6)),
                        })
                    })
                    .collect()
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(pg_sql(sql)).bind(tenant_id.unwrap_or("")).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(RoleRecord {
                            id: r.get(0),
                            tenant_id: r.get(1),
                            name: r.get(2),
                            description: r.get(3),
                            permissions: serde_json::from_str(&r.get::<String, _>(4))?,
                            is_builtin: r.get::<i32, _>(5) != 0,
                            created_at: parse_dt(&r.get::<String, _>(6)),
                        })
                    })
                    .collect()
            }
        }
    }

    pub async fn get_role_by_id(&self, id: &str) -> Result<Option<RoleRecord>> {
        let sql = "SELECT id, tenant_id, name, description, permissions_json, is_builtin, created_at FROM roles WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let Some(r) = sqlx::query(sql).bind(id).fetch_optional(p).await? else {
                    return Ok(None);
                };
                Ok(Some(RoleRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    name: r.get(2),
                    description: r.get(3),
                    permissions: serde_json::from_str(&r.get::<String, _>(4))?,
                    is_builtin: r.get::<i32, _>(5) != 0,
                    created_at: parse_dt(&r.get::<String, _>(6)),
                }))
            }
            DbPool::Postgres(p) => {
                let Some(r) = sqlx::query(pg_sql(sql)).bind(id).fetch_optional(p).await? else {
                    return Ok(None);
                };
                Ok(Some(RoleRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    name: r.get(2),
                    description: r.get(3),
                    permissions: serde_json::from_str(&r.get::<String, _>(4))?,
                    is_builtin: r.get::<i32, _>(5) != 0,
                    created_at: parse_dt(&r.get::<String, _>(6)),
                }))
            }
        }
    }

    pub async fn create_or_update_role(
        &self,
        id: Option<&str>,
        tenant_id: Option<&str>,
        name: &str,
        description: &str,
        permissions: &[Permission],
    ) -> Result<RoleRecord> {
        let rec = RoleRecord {
            id: id.map(|s| s.to_string()).unwrap_or_else(|| Uuid::new_v4().to_string()),
            tenant_id: tenant_id.map(|s| s.to_string()),
            name: name.trim().to_string(),
            description: description.trim().to_string(),
            permissions: permissions.to_vec(),
            is_builtin: false,
            created_at: Utc::now(),
        };
        let perms_json = serde_json::to_string(&rec.permissions)?;
        let now = rec.created_at.to_rfc3339();
        let sql = if self.is_sqlite() {
            "INSERT INTO roles (id, tenant_id, name, description, permissions_json, is_builtin, created_at) VALUES (?, ?, ?, ?, ?, 0, ?) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, permissions_json=excluded.permissions_json WHERE is_builtin = 0 AND roles.tenant_id IS excluded.tenant_id"
        } else {
            "INSERT INTO roles (id, tenant_id, name, description, permissions_json, is_builtin, created_at) VALUES ($1, $2, $3, $4, $5, 0, $6) \
             ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, permissions_json=EXCLUDED.permissions_json WHERE roles.is_builtin = 0 AND roles.tenant_id IS NOT DISTINCT FROM EXCLUDED.tenant_id"
        };
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(&rec.id)
                .bind(&rec.tenant_id)
                .bind(&rec.name)
                .bind(&rec.description)
                .bind(&perms_json)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .bind(&rec.id)
                .bind(&rec.tenant_id)
                .bind(&rec.name)
                .bind(&rec.description)
                .bind(&perms_json)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
        };
        if affected == 0 {
            bail!("Role ID conflict or cannot modify builtin/other-tenant role");
        }
        Ok(rec)
    }

    fn map_user_sqlite(r: &sqlx::sqlite::SqliteRow) -> UserRecord {
        UserRecord {
            id: r.get(0),
            email: r.get(1),
            display_name: r.get(2),
            password_hash: r.get(3),
            auth_source: r.get(4),
            oidc_subject: r.get(5),
            is_global_admin: r.get::<i32, _>(6) != 0,
            totp_secret_enc: r.get(7),
            totp_enabled: r.get::<i32, _>(8) != 0,
            recovery_codes_json: r.get(9),
            token_version: r.get(10),
            disabled: r.get::<i32, _>(11) != 0,
            created_at: parse_dt(&r.get::<String, _>(12)),
        }
    }

    fn map_user_pg(r: &sqlx::postgres::PgRow) -> UserRecord {
        UserRecord {
            id: r.get(0),
            email: r.get(1),
            display_name: r.get(2),
            password_hash: r.get(3),
            auth_source: r.get(4),
            oidc_subject: r.get(5),
            is_global_admin: r.get::<i32, _>(6) != 0,
            totp_secret_enc: r.get(7),
            totp_enabled: r.get::<i32, _>(8) != 0,
            recovery_codes_json: r.get(9),
            token_version: r.get(10),
            disabled: r.get::<i32, _>(11) != 0,
            created_at: parse_dt(&r.get::<String, _>(12)),
        }
    }

    // =========================================================================
    // Passkeys, Web Sessions & Password Reset
    // =========================================================================

    pub async fn insert_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        passkey_json: &str,
        label: &str,
    ) -> Result<PasskeyRecord> {
        let rec = PasskeyRecord {
            id: Uuid::new_v4().to_string(),
            user_id: user_id.to_string(),
            credential_id: credential_id.to_string(),
            passkey_json: passkey_json.to_string(),
            label: label.trim().to_string(),
            sign_count: 0,
            created_at: Utc::now(),
            last_used_at: None,
        };
        let now = rec.created_at.to_rfc3339();
        let sql = "INSERT INTO passkeys (id, user_id, credential_id, passkey_json, label, sign_count, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.user_id)
                    .bind(&rec.credential_id)
                    .bind(&rec.passkey_json)
                    .bind(&rec.label)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&rec.id)
                    .bind(&rec.user_id)
                    .bind(&rec.credential_id)
                    .bind(&rec.passkey_json)
                    .bind(&rec.label)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(rec)
    }

    pub async fn list_passkeys_for_user(&self, user_id: &str) -> Result<Vec<PasskeyRecord>> {
        let sql = "SELECT id, user_id, credential_id, passkey_json, label, sign_count, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| PasskeyRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    credential_id: r.get(2),
                    passkey_json: r.get(3),
                    label: r.get(4),
                    sign_count: r.get(5),
                    created_at: parse_dt(&r.get::<String, _>(6)),
                    last_used_at: opt_dt(r.get(7)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| PasskeyRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    credential_id: r.get(2),
                    passkey_json: r.get(3),
                    label: r.get(4),
                    sign_count: r.get(5),
                    created_at: parse_dt(&r.get::<String, _>(6)),
                    last_used_at: opt_dt(r.get(7)),
                })
                .collect()),
        }
    }

    pub async fn update_passkey_json_and_last_used(
        &self,
        id: &str,
        passkey_json: &str,
        sign_count: i64,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE passkeys SET passkey_json = ?, sign_count = ?, last_used_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(passkey_json).bind(sign_count).bind(&now).bind(id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(passkey_json).bind(sign_count).bind(&now).bind(id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn delete_passkey(&self, user_id: &str, passkey_id: &str) -> Result<()> {
        let sql = "DELETE FROM passkeys WHERE id = ? AND user_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(passkey_id).bind(user_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(passkey_id).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_web_session(
        &self,
        user_id: &str,
        token_hash: &str,
        mfa_verified: bool,
        ip: &str,
        user_agent: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<WebSessionRecord> {
        let now_dt = Utc::now();
        let mfa_verified_at = if mfa_verified { Some(now_dt) } else { None };
        let rec = WebSessionRecord {
            id: Uuid::new_v4().to_string(),
            user_id: user_id.to_string(),
            token_hash: token_hash.to_string(),
            mfa_verified,
            mfa_verified_at,
            ip: ip.to_string(),
            user_agent: user_agent.to_string(),
            expires_at,
            created_at: now_dt,
        };
        let mfa: i32 = if mfa_verified { 1 } else { 0 };
        let mfa_at = mfa_verified_at.map(|d| d.to_rfc3339());
        let exp = rec.expires_at.to_rfc3339();
        let now = rec.created_at.to_rfc3339();
        let sql = "INSERT INTO web_sessions (id, user_id, token_hash, mfa_verified, mfa_verified_at, ip, user_agent, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.user_id)
                    .bind(&rec.token_hash)
                    .bind(mfa)
                    .bind(&mfa_at)
                    .bind(&rec.ip)
                    .bind(&rec.user_agent)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&rec.id)
                    .bind(&rec.user_id)
                    .bind(&rec.token_hash)
                    .bind(mfa)
                    .bind(&mfa_at)
                    .bind(&rec.ip)
                    .bind(&rec.user_agent)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(rec)
    }

    pub async fn get_web_session_by_hash(&self, token_hash: &str) -> Result<Option<WebSessionRecord>> {
        let sql = "SELECT id, user_id, token_hash, mfa_verified, mfa_verified_at, ip, user_agent, expires_at, created_at FROM web_sessions WHERE token_hash = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(token_hash).fetch_optional(p).await?;
                Ok(row.map(|r| WebSessionRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    token_hash: r.get(2),
                    mfa_verified: r.get::<i32, _>(3) != 0,
                    mfa_verified_at: opt_dt(r.get(4)),
                    ip: r.get(5),
                    user_agent: r.get(6),
                    expires_at: parse_dt(&r.get::<String, _>(7)),
                    created_at: parse_dt(&r.get::<String, _>(8)),
                }))
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(pg_sql(sql)).bind(token_hash).fetch_optional(p).await?;
                Ok(row.map(|r| WebSessionRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    token_hash: r.get(2),
                    mfa_verified: r.get::<i32, _>(3) != 0,
                    mfa_verified_at: opt_dt(r.get(4)),
                    ip: r.get(5),
                    user_agent: r.get(6),
                    expires_at: parse_dt(&r.get::<String, _>(7)),
                    created_at: parse_dt(&r.get::<String, _>(8)),
                }))
            }
        }
    }

    pub async fn list_web_sessions_for_user(&self, user_id: &str) -> Result<Vec<WebSessionRecord>> {
        let sql = "SELECT id, user_id, token_hash, mfa_verified, mfa_verified_at, ip, user_agent, expires_at, created_at FROM web_sessions WHERE user_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| WebSessionRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    token_hash: r.get(2),
                    mfa_verified: r.get::<i32, _>(3) != 0,
                    mfa_verified_at: opt_dt(r.get(4)),
                    ip: r.get(5),
                    user_agent: r.get(6),
                    expires_at: parse_dt(&r.get::<String, _>(7)),
                    created_at: parse_dt(&r.get::<String, _>(8)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| WebSessionRecord {
                    id: r.get(0),
                    user_id: r.get(1),
                    token_hash: r.get(2),
                    mfa_verified: r.get::<i32, _>(3) != 0,
                    mfa_verified_at: opt_dt(r.get(4)),
                    ip: r.get(5),
                    user_agent: r.get(6),
                    expires_at: parse_dt(&r.get::<String, _>(7)),
                    created_at: parse_dt(&r.get::<String, _>(8)),
                })
                .collect()),
        }
    }

    pub async fn delete_web_session(&self, session_id: &str) -> Result<()> {
        let sql = "DELETE FROM web_sessions WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(session_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(session_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn delete_web_sessions_for_user(&self, user_id: &str) -> Result<()> {
        let sql = "DELETE FROM web_sessions WHERE user_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(user_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn touch_web_session_mfa_verified(&self, session_id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE web_sessions SET mfa_verified = 1, mfa_verified_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(session_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(session_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_password_reset_token(
        &self,
        user_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        let exp = expires_at.to_rfc3339();
        let now = Utc::now().to_rfc3339();
        let sql = "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&id)
                    .bind(user_id)
                    .bind(token_hash)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&id)
                    .bind(user_id)
                    .bind(token_hash)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn consume_password_reset_token(&self, token_hash: &str) -> Result<Option<String>> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE password_reset_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING user_id";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(&now)
                .bind(token_hash)
                .bind(&now)
                .fetch_optional(p)
                .await?
                .map(|r| r.get(0))),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(&now)
                .bind(token_hash)
                .bind(&now)
                .fetch_optional(p)
                .await?
                .map(|r| r.get(0))),
        }
    }

    // =========================================================================
    // OIDC Providers
    // =========================================================================

    pub async fn list_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>> {
        let sql = "SELECT id, name, issuer_url, client_id, client_secret_enc, scopes, group_claim, admin_group, tenant_group_map_json, require_email_verified, enabled, created_at FROM oidc_providers ORDER BY created_at ASC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(OidcProviderRecord {
                        id: r.get(0),
                        name: r.get(1),
                        issuer_url: r.get(2),
                        client_id: r.get(3),
                        client_secret_enc: r.get(4),
                        scopes: r.get(5),
                        group_claim: r.get(6),
                        admin_group: r.get(7),
                        tenant_group_map: serde_json::from_str(&r.get::<String, _>(8))?,
                        require_email_verified: r.get::<i32, _>(9) != 0,
                        enabled: r.get::<i32, _>(10) != 0,
                        created_at: parse_dt(&r.get::<String, _>(11)),
                    })
                })
                .collect(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(OidcProviderRecord {
                        id: r.get(0),
                        name: r.get(1),
                        issuer_url: r.get(2),
                        client_id: r.get(3),
                        client_secret_enc: r.get(4),
                        scopes: r.get(5),
                        group_claim: r.get(6),
                        admin_group: r.get(7),
                        tenant_group_map: serde_json::from_str(&r.get::<String, _>(8))?,
                        require_email_verified: r.get::<i32, _>(9) != 0,
                        enabled: r.get::<i32, _>(10) != 0,
                        created_at: parse_dt(&r.get::<String, _>(11)),
                    })
                })
                .collect(),
        }
    }

    pub async fn upsert_oidc_provider(&self, rec: &OidcProviderRecord) -> Result<()> {
        let map_json = serde_json::to_string(&rec.tenant_group_map)?;
        let req_ev: i32 = if rec.require_email_verified { 1 } else { 0 };
        let en: i32 = if rec.enabled { 1 } else { 0 };
        let created = rec.created_at.to_rfc3339();
        let sql = if self.is_sqlite() {
            "INSERT INTO oidc_providers (id, name, issuer_url, client_id, client_secret_enc, scopes, group_claim, admin_group, tenant_group_map_json, require_email_verified, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, issuer_url=excluded.issuer_url, client_id=excluded.client_id, client_secret_enc=excluded.client_secret_enc, scopes=excluded.scopes, group_claim=excluded.group_claim, admin_group=excluded.admin_group, tenant_group_map_json=excluded.tenant_group_map_json, require_email_verified=excluded.require_email_verified, enabled=excluded.enabled"
        } else {
            "INSERT INTO oidc_providers (id, name, issuer_url, client_id, client_secret_enc, scopes, group_claim, admin_group, tenant_group_map_json, require_email_verified, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, issuer_url=EXCLUDED.issuer_url, client_id=EXCLUDED.client_id, client_secret_enc=EXCLUDED.client_secret_enc, scopes=EXCLUDED.scopes, group_claim=EXCLUDED.group_claim, admin_group=EXCLUDED.admin_group, tenant_group_map_json=EXCLUDED.tenant_group_map_json, require_email_verified=EXCLUDED.require_email_verified, enabled=EXCLUDED.enabled"
        };
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.name)
                    .bind(&rec.issuer_url)
                    .bind(&rec.client_id)
                    .bind(&rec.client_secret_enc)
                    .bind(&rec.scopes)
                    .bind(&rec.group_claim)
                    .bind(&rec.admin_group)
                    .bind(&map_json)
                    .bind(req_ev)
                    .bind(en)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.name)
                    .bind(&rec.issuer_url)
                    .bind(&rec.client_id)
                    .bind(&rec.client_secret_enc)
                    .bind(&rec.scopes)
                    .bind(&rec.group_claim)
                    .bind(&rec.admin_group)
                    .bind(&map_json)
                    .bind(req_ev)
                    .bind(en)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_oidc_provider(&self, id: &str) -> Result<()> {
        let sql = "DELETE FROM oidc_providers WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(id).execute(p).await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // Enrollment Tokens (User-bound OR Floating Empty User Slot)
    // =========================================================================

    pub async fn create_enrollment_token(
        &self,
        rec: &EnrollmentTokenRecord,
    ) -> Result<()> {
        let auto_app: i32 = if rec.auto_approve { 1 } else { 0 };
        let esc: i32 = if rec.allow_escape { 1 } else { 0 };
        let exit: i32 = if rec.allow_exit { 1 } else { 0 };
        let exp = rec.expires_at.map(|d| d.to_rfc3339());
        let created = rec.created_at.to_rfc3339();
        let sql = "INSERT INTO enrollment_tokens (id, tenant_id, bound_user_id, label, token_hash, token_ciphertext_enc, max_uses, use_count, auto_approve, allow_escape, allow_exit, expires_at, revoked_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.tenant_id)
                    .bind(&rec.bound_user_id)
                    .bind(&rec.label)
                    .bind(&rec.token_hash)
                    .bind(&rec.token_ciphertext_enc)
                    .bind(rec.max_uses)
                    .bind(rec.use_count)
                    .bind(auto_app)
                    .bind(esc)
                    .bind(exit)
                    .bind(&exp)
                    .bind(&rec.created_by)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&rec.id)
                    .bind(&rec.tenant_id)
                    .bind(&rec.bound_user_id)
                    .bind(&rec.label)
                    .bind(&rec.token_hash)
                    .bind(&rec.token_ciphertext_enc)
                    .bind(rec.max_uses)
                    .bind(rec.use_count)
                    .bind(auto_app)
                    .bind(esc)
                    .bind(exit)
                    .bind(&exp)
                    .bind(&rec.created_by)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_enrollment_tokens(&self, tenant_id: &str) -> Result<Vec<EnrollmentTokenRecord>> {
        let sql = "SELECT id, tenant_id, bound_user_id, label, token_hash, token_ciphertext_enc, max_uses, use_count, auto_approve, allow_escape, allow_exit, expires_at, revoked_at, created_by, created_at FROM enrollment_tokens WHERE tenant_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_token_sqlite(&r))
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_token_pg(&r))
                .collect()),
        }
    }

    pub async fn consume_enrollment_token_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<EnrollmentTokenRecord>> {
        let sql = "SELECT id, tenant_id, bound_user_id, label, token_hash, token_ciphertext_enc, max_uses, use_count, auto_approve, allow_escape, allow_exit, expires_at, revoked_at, created_by, created_at FROM enrollment_tokens WHERE token_hash = ?";
        let found = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(token_hash)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_token_sqlite(&r)),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(token_hash)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_token_pg(&r)),
        };
        let Some(tok) = found else {
            return Ok(None);
        };
        if tok.revoked_at.is_some() {
            return Ok(None);
        }
        if let Some(exp) = tok.expires_at {
            if Utc::now() > exp {
                return Ok(None);
            }
        }
        if tok.max_uses > 0 && tok.use_count >= tok.max_uses {
            return Ok(None);
        }
        let now = Utc::now().to_rfc3339();
        let upd = "UPDATE enrollment_tokens SET use_count = use_count + 1 WHERE id = ? AND revoked_at IS NULL AND (max_uses <= 0 OR use_count < max_uses) AND (expires_at IS NULL OR expires_at > ?)";
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(upd)
                .bind(&tok.id)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(upd))
                .bind(&tok.id)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
        };
        if affected == 0 {
            return Ok(None);
        }
        Ok(Some(tok))
    }

    pub async fn revoke_enrollment_token(&self, token_id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE enrollment_tokens SET revoked_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(token_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(token_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn revoke_enrollment_token_in_tenant(
        &self,
        tenant_id: &str,
        token_id: &str,
    ) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE enrollment_tokens SET revoked_at = ? WHERE id = ? AND tenant_id = ?";
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(&now)
                .bind(token_id)
                .bind(tenant_id)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(&now)
                .bind(token_id)
                .bind(tenant_id)
                .execute(p)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    pub async fn get_enrollment_token_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<EnrollmentTokenRecord>> {
        let sql = "SELECT id, tenant_id, bound_user_id, label, token_hash, token_ciphertext_enc, max_uses, use_count, auto_approve, allow_escape, allow_exit, expires_at, revoked_at, created_by, created_at FROM enrollment_tokens WHERE token_hash = ?";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(token_hash)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_token_sqlite(&r))),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(token_hash)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_token_pg(&r))),
        }
    }

    fn map_token_sqlite(r: &sqlx::sqlite::SqliteRow) -> EnrollmentTokenRecord {
        EnrollmentTokenRecord {
            id: r.get(0),
            tenant_id: r.get(1),
            bound_user_id: r.get(2),
            label: r.get(3),
            token_hash: r.get(4),
            token_ciphertext_enc: r.get(5),
            max_uses: r.get(6),
            use_count: r.get(7),
            auto_approve: r.get::<i32, _>(8) != 0,
            allow_escape: r.get::<i32, _>(9) != 0,
            allow_exit: r.get::<i32, _>(10) != 0,
            expires_at: opt_dt(r.get(11)),
            revoked_at: opt_dt(r.get(12)),
            created_by: r.get(13),
            created_at: parse_dt(&r.get::<String, _>(14)),
        }
    }

    fn map_token_pg(r: &sqlx::postgres::PgRow) -> EnrollmentTokenRecord {
        EnrollmentTokenRecord {
            id: r.get(0),
            tenant_id: r.get(1),
            bound_user_id: r.get(2),
            label: r.get(3),
            token_hash: r.get(4),
            token_ciphertext_enc: r.get(5),
            max_uses: r.get(6),
            use_count: r.get(7),
            auto_approve: r.get::<i32, _>(8) != 0,
            allow_escape: r.get::<i32, _>(9) != 0,
            allow_exit: r.get::<i32, _>(10) != 0,
            expires_at: opt_dt(r.get(11)),
            revoked_at: opt_dt(r.get(12)),
            created_by: r.get(13),
            created_at: parse_dt(&r.get::<String, _>(14)),
        }
    }

    // =========================================================================
    // Devices & Overlay IP Allocation
    // =========================================================================

    pub async fn allocate_device_ip(&self, tenant_id: &str, tenant_cidr: &str) -> Result<String> {
        let net: Ipv4Net = tenant_cidr.parse().context("invalid tenant overlay CIDR")?;
        let sql = "SELECT overlay_ip FROM devices WHERE tenant_id = ? UNION SELECT overlay_ip FROM wg_static_configs WHERE tenant_id = ?";
        let ips: Vec<String> = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(tenant_id)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect(),
        };
        let mut used: HashSet<Ipv4Addr> = HashSet::with_capacity(ips.len());
        for ip_str in ips {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                used.insert(ip);
            }
        }
        for host in net.hosts().skip(1) {
            if !used.contains(&host) {
                return Ok(host.to_string());
            }
        }
        bail!("No free overlay IPs left in tenant CIDR {}", tenant_cidr)
    }

    pub async fn create_device(&self, dev: &DeviceRecord) -> Result<()> {
        let routes_json = serde_json::to_string(&dev.advertised_routes)?;
        let tags_json = serde_json::to_string(&dev.tags)?;
        let posture_json = dev.posture_json.as_ref().map(|v| v.to_string());
        let created = dev.created_at.to_rfc3339();
        let rotated = dev.key_rotated_at.map(|d| d.to_rfc3339()).unwrap_or_else(|| created.clone());
        let esc: i32 = if dev.is_escape_endpoint { 1 } else { 0 };
        let exit: i32 = if dev.is_exit_node { 1 } else { 0 };
        let pos_ok: i32 = if dev.posture_ok { 1 } else { 0 };
        let sql = "INSERT INTO devices (id, tenant_id, owner_user_id, name, os, arch, agent_version, wg_public_key, overlay_ip, state, device_secret_hash, is_escape_endpoint, escape_priority, advertised_routes_json, is_exit_node, exit_priority, selected_exit_node_id, tags_json, last_seen_at, last_activity_at, last_endpoint, posture_json, posture_ok, key_rotated_at, created_at) \
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&dev.id)
                    .bind(&dev.tenant_id)
                    .bind(&dev.owner_user_id)
                    .bind(&dev.name)
                    .bind(&dev.os)
                    .bind(&dev.arch)
                    .bind(&dev.agent_version)
                    .bind(&dev.wg_public_key)
                    .bind(&dev.overlay_ip)
                    .bind(state_str(dev.state))
                    .bind(&dev.device_secret_hash)
                    .bind(esc)
                    .bind(dev.escape_priority)
                    .bind(&routes_json)
                    .bind(exit)
                    .bind(dev.exit_priority)
                    .bind(&dev.selected_exit_node_id)
                    .bind(&tags_json)
                    .bind(&posture_json)
                    .bind(pos_ok)
                    .bind(&rotated)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&dev.id)
                    .bind(&dev.tenant_id)
                    .bind(&dev.owner_user_id)
                    .bind(&dev.name)
                    .bind(&dev.os)
                    .bind(&dev.arch)
                    .bind(&dev.agent_version)
                    .bind(&dev.wg_public_key)
                    .bind(&dev.overlay_ip)
                    .bind(state_str(dev.state))
                    .bind(&dev.device_secret_hash)
                    .bind(esc)
                    .bind(dev.escape_priority)
                    .bind(&routes_json)
                    .bind(exit)
                    .bind(dev.exit_priority)
                    .bind(&dev.selected_exit_node_id)
                    .bind(&tags_json)
                    .bind(&posture_json)
                    .bind(pos_ok)
                    .bind(&rotated)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn get_device(&self, id: &str) -> Result<Option<DeviceRecord>> {
        let sql = "SELECT id, tenant_id, owner_user_id, name, os, arch, agent_version, wg_public_key, overlay_ip, state, device_secret_hash, is_escape_endpoint, escape_priority, advertised_routes_json, is_exit_node, exit_priority, selected_exit_node_id, tags_json, last_seen_at, last_activity_at, last_endpoint, posture_json, posture_ok, created_at, key_rotated_at, last_rx_bytes, last_tx_bytes, last_handshake_age_secs, transport_mode, last_rtt_ms FROM devices WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_device_sqlite(&r))
                .transpose(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_device_pg(&r))
                .transpose(),
        }
    }

    pub async fn list_devices_for_tenant(&self, tenant_id: &str) -> Result<Vec<DeviceRecord>> {
        let sql = "SELECT id, tenant_id, owner_user_id, name, os, arch, agent_version, wg_public_key, overlay_ip, state, device_secret_hash, is_escape_endpoint, escape_priority, advertised_routes_json, is_exit_node, exit_priority, selected_exit_node_id, tags_json, last_seen_at, last_activity_at, last_endpoint, posture_json, posture_ok, created_at, key_rotated_at, last_rx_bytes, last_tx_bytes, last_handshake_age_secs, transport_mode, last_rtt_ms FROM devices WHERE tenant_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_sqlite(&r))
                .collect(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_pg(&r))
                .collect(),
        }
    }

    pub async fn list_all_devices(&self) -> Result<Vec<DeviceRecord>> {
        let sql = "SELECT id, tenant_id, owner_user_id, name, os, arch, agent_version, wg_public_key, overlay_ip, state, device_secret_hash, is_escape_endpoint, escape_priority, advertised_routes_json, is_exit_node, exit_priority, selected_exit_node_id, tags_json, last_seen_at, last_activity_at, last_endpoint, posture_json, posture_ok, created_at, key_rotated_at, last_rx_bytes, last_tx_bytes, last_handshake_age_secs, transport_mode, last_rtt_ms FROM devices ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_sqlite(&r))
                .collect(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_pg(&r))
                .collect(),
        }
    }

    pub async fn update_device(&self, dev: &DeviceRecord) -> Result<()> {
        let routes_json = serde_json::to_string(&dev.advertised_routes)?;
        let tags_json = serde_json::to_string(&dev.tags)?;
        let posture_json = dev.posture_json.as_ref().map(|v| v.to_string());
        let esc: i32 = if dev.is_escape_endpoint { 1 } else { 0 };
        let exit: i32 = if dev.is_exit_node { 1 } else { 0 };
        let pos_ok: i32 = if dev.posture_ok { 1 } else { 0 };
        let seen = dev.last_seen_at.map(|d| d.to_rfc3339());
        let act = dev.last_activity_at.map(|d| d.to_rfc3339());
        let sql = "UPDATE devices SET owner_user_id = ?, name = ?, state = ?, is_escape_endpoint = ?, escape_priority = ?, advertised_routes_json = ?, is_exit_node = ?, exit_priority = ?, selected_exit_node_id = ?, tags_json = ?, last_seen_at = ?, last_activity_at = ?, last_endpoint = ?, posture_json = ?, posture_ok = ?, agent_version = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&dev.owner_user_id)
                    .bind(&dev.name)
                    .bind(state_str(dev.state))
                    .bind(esc)
                    .bind(dev.escape_priority)
                    .bind(&routes_json)
                    .bind(exit)
                    .bind(dev.exit_priority)
                    .bind(&dev.selected_exit_node_id)
                    .bind(&tags_json)
                    .bind(&seen)
                    .bind(&act)
                    .bind(&dev.last_endpoint)
                    .bind(&posture_json)
                    .bind(pos_ok)
                    .bind(&dev.agent_version)
                    .bind(&dev.id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&dev.owner_user_id)
                    .bind(&dev.name)
                    .bind(state_str(dev.state))
                    .bind(esc)
                    .bind(dev.escape_priority)
                    .bind(&routes_json)
                    .bind(exit)
                    .bind(dev.exit_priority)
                    .bind(&dev.selected_exit_node_id)
                    .bind(&tags_json)
                    .bind(&seen)
                    .bind(&act)
                    .bind(&dev.last_endpoint)
                    .bind(&posture_json)
                    .bind(pos_ok)
                    .bind(&dev.agent_version)
                    .bind(&dev.id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_device(&self, device_id: &str) -> Result<()> {
        let sql = "DELETE FROM devices WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(device_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(device_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn delete_device_in_tenant(&self, tenant_id: &str, device_id: &str) -> Result<bool> {
        let sql = "DELETE FROM devices WHERE id = ? AND tenant_id = ?";
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(device_id)
                .bind(tenant_id)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(device_id)
                .bind(tenant_id)
                .execute(p)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    pub async fn move_device_tenant(
        &self,
        device_id: &str,
        new_tenant_id: &str,
        new_overlay_ip: &str,
    ) -> Result<()> {
        let sql = "UPDATE devices SET tenant_id = ?, overlay_ip = ?, selected_exit_node_id = NULL WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(new_tenant_id)
                    .bind(new_overlay_ip)
                    .bind(device_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(new_tenant_id)
                    .bind(new_overlay_ip)
                    .bind(device_id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_devices_by_owner(&self, user_id: &str) -> Result<Vec<DeviceRecord>> {
        let sql = "SELECT id, tenant_id, owner_user_id, name, os, arch, agent_version, wg_public_key, overlay_ip, state, device_secret_hash, is_escape_endpoint, escape_priority, advertised_routes_json, is_exit_node, exit_priority, selected_exit_node_id, tags_json, last_seen_at, last_activity_at, last_endpoint, posture_json, posture_ok, created_at, key_rotated_at, last_rx_bytes, last_tx_bytes, last_handshake_age_secs, transport_mode, last_rtt_ms FROM devices WHERE owner_user_id = ? ORDER BY created_at ASC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_sqlite(&r))
                .collect(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(user_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_device_pg(&r))
                .collect(),
        }
    }

    fn map_device_sqlite(r: &sqlx::sqlite::SqliteRow) -> Result<DeviceRecord> {
        let posture_raw: Option<String> = r.get(21);
        Ok(DeviceRecord {
            id: r.get(0),
            tenant_id: r.get(1),
            owner_user_id: r.get(2),
            name: r.get(3),
            os: r.get(4),
            arch: r.get(5),
            agent_version: r.get(6),
            wg_public_key: r.get(7),
            overlay_ip: r.get(8),
            state: parse_state(&r.get::<String, _>(9)),
            device_secret_hash: r.get(10),
            is_escape_endpoint: r.get::<i32, _>(11) != 0,
            escape_priority: r.get(12),
            advertised_routes: serde_json::from_str(&r.get::<String, _>(13))?,
            is_exit_node: r.get::<i32, _>(14) != 0,
            exit_priority: r.get(15),
            selected_exit_node_id: r.get(16),
            tags: serde_json::from_str(&r.get::<String, _>(17))?,
            last_seen_at: opt_dt(r.get(18)),
            last_activity_at: opt_dt(r.get(19)),
            last_endpoint: r.get(20),
            posture_json: posture_raw.as_deref().map(serde_json::from_str).transpose()?,
            posture_ok: r.get::<i32, _>(22) != 0,
            last_rx_bytes: r.get(25),
            last_tx_bytes: r.get(26),
            last_handshake_age_secs: r.get(27),
            transport_mode: r.get(28),
            last_rtt_ms: r.get(29),
            key_rotated_at: opt_dt(r.get(24)),
            created_at: parse_dt(&r.get::<String, _>(23)),
        })
    }

    fn map_device_pg(r: &sqlx::postgres::PgRow) -> Result<DeviceRecord> {
        let posture_raw: Option<String> = r.get(21);
        Ok(DeviceRecord {
            id: r.get(0),
            tenant_id: r.get(1),
            owner_user_id: r.get(2),
            name: r.get(3),
            os: r.get(4),
            arch: r.get(5),
            agent_version: r.get(6),
            wg_public_key: r.get(7),
            overlay_ip: r.get(8),
            state: parse_state(&r.get::<String, _>(9)),
            device_secret_hash: r.get(10),
            is_escape_endpoint: r.get::<i32, _>(11) != 0,
            escape_priority: r.get(12),
            advertised_routes: serde_json::from_str(&r.get::<String, _>(13))?,
            is_exit_node: r.get::<i32, _>(14) != 0,
            exit_priority: r.get(15),
            selected_exit_node_id: r.get(16),
            tags: serde_json::from_str(&r.get::<String, _>(17))?,
            last_seen_at: opt_dt(r.get(18)),
            last_activity_at: opt_dt(r.get(19)),
            last_endpoint: r.get(20),
            posture_json: posture_raw.as_deref().map(serde_json::from_str).transpose()?,
            posture_ok: r.get::<i32, _>(22) != 0,
            last_rx_bytes: r.get(25),
            last_tx_bytes: r.get(26),
            last_handshake_age_secs: r.get(27),
            transport_mode: r.get(28),
            last_rtt_ms: r.get(29),
            key_rotated_at: opt_dt(r.get(24)),
            created_at: parse_dt(&r.get::<String, _>(23)),
        })
    }

    pub async fn update_device_telemetry(
        &self,
        device_id: &str,
        rx_bytes: i64,
        tx_bytes: i64,
        handshake_age_secs: Option<i64>,
        transport_mode: Option<&str>,
        rtt_ms: Option<i64>,
    ) -> Result<()> {
        let sql = "UPDATE devices SET last_rx_bytes = ?, last_tx_bytes = ?, last_handshake_age_secs = ?, transport_mode = ?, last_rtt_ms = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(rx_bytes)
                    .bind(tx_bytes)
                    .bind(handshake_age_secs)
                    .bind(transport_mode)
                    .bind(rtt_ms)
                    .bind(device_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(rx_bytes)
                    .bind(tx_bytes)
                    .bind(handshake_age_secs)
                    .bind(transport_mode)
                    .bind(rtt_ms)
                    .bind(device_id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn rotate_device_key(&self, device_id: &str, new_pubkey: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE devices SET wg_public_key = ?, key_rotated_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(new_pubkey).bind(&now).bind(device_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(new_pubkey).bind(&now).bind(device_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn revoke_vpn_sessions_for_user(&self, user_id: &str, tenant_id: Option<&str>) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        match (tenant_id, &self.pool) {
            (Some(tid), DbPool::Sqlite(p)) => {
                sqlx::query("UPDATE vpn_sessions SET revoked_at = ? WHERE user_id = ? AND tenant_id = ? AND revoked_at IS NULL")
                    .bind(&now).bind(user_id).bind(tid).execute(p).await?;
            }
            (Some(tid), DbPool::Postgres(p)) => {
                sqlx::query(pg_sql("UPDATE vpn_sessions SET revoked_at = ? WHERE user_id = ? AND tenant_id = ? AND revoked_at IS NULL"))
                    .bind(&now).bind(user_id).bind(tid).execute(p).await?;
            }
            (None, DbPool::Sqlite(p)) => {
                sqlx::query("UPDATE vpn_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
                    .bind(&now).bind(user_id).execute(p).await?;
            }
            (None, DbPool::Postgres(p)) => {
                sqlx::query(pg_sql("UPDATE vpn_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL"))
                    .bind(&now).bind(user_id).execute(p).await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // VPN Sessions & Device Auth Flows
    // =========================================================================

    pub async fn upsert_vpn_session(&self, sess: &VpnSessionRecord) -> Result<()> {
        let mfa: i32 = if sess.mfa_verified { 1 } else { 0 };
        let started = sess.started_at.to_rfc3339();
        let last_act = sess.last_activity_at.to_rfc3339();
        let idle_exp = sess.idle_expires_at.map(|d| d.to_rfc3339());
        let hard_exp = sess.hard_expires_at.map(|d| d.to_rfc3339());
        let warned = sess.warned_at.map(|d| d.to_rfc3339());
        let rev = sess.revoked_at.map(|d| d.to_rfc3339());
        // Revoke any prior active session and insert the new one atomically in a transaction
        let revoke_old = "UPDATE vpn_sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL AND id != ?";
        let ins = "INSERT INTO vpn_sessions (id, device_id, user_id, tenant_id, auth_method, mfa_verified, started_at, last_activity_at, idle_expires_at, hard_expires_at, warned_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = p.begin().await?;
                sqlx::query(revoke_old)
                    .bind(&started)
                    .bind(&sess.device_id)
                    .bind(&sess.id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(ins)
                    .bind(&sess.id)
                    .bind(&sess.device_id)
                    .bind(&sess.user_id)
                    .bind(&sess.tenant_id)
                    .bind(&sess.auth_method)
                    .bind(mfa)
                    .bind(&started)
                    .bind(&last_act)
                    .bind(&idle_exp)
                    .bind(&hard_exp)
                    .bind(&warned)
                    .bind(&rev)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query(pg_sql(revoke_old))
                    .bind(&started)
                    .bind(&sess.device_id)
                    .bind(&sess.id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(pg_sql(ins))
                    .bind(&sess.id)
                    .bind(&sess.device_id)
                    .bind(&sess.user_id)
                    .bind(&sess.tenant_id)
                    .bind(&sess.auth_method)
                    .bind(mfa)
                    .bind(&started)
                    .bind(&last_act)
                    .bind(&idle_exp)
                    .bind(&hard_exp)
                    .bind(&warned)
                    .bind(&rev)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    pub async fn get_active_vpn_session(&self, device_id: &str) -> Result<Option<VpnSessionRecord>> {
        let sql = "SELECT id, device_id, user_id, tenant_id, auth_method, mfa_verified, started_at, last_activity_at, idle_expires_at, hard_expires_at, warned_at, revoked_at FROM vpn_sessions WHERE device_id = ? AND revoked_at IS NULL ORDER BY started_at DESC LIMIT 1";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(device_id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_vpn_session_sqlite(&r))),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(device_id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_vpn_session_pg(&r))),
        }
    }

    pub async fn get_active_vpn_session_for_tenant(
        &self,
        device_id: &str,
        tenant_id: &str,
    ) -> Result<Option<VpnSessionRecord>> {
        let sql = "SELECT id, device_id, user_id, tenant_id, auth_method, mfa_verified, started_at, last_activity_at, idle_expires_at, hard_expires_at, warned_at, revoked_at FROM vpn_sessions WHERE device_id = ? AND tenant_id = ? AND revoked_at IS NULL ORDER BY started_at DESC LIMIT 1";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(device_id)
                .bind(tenant_id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_vpn_session_sqlite(&r))),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(device_id)
                .bind(tenant_id)
                .fetch_optional(p)
                .await?
                .map(|r| Self::map_vpn_session_pg(&r))),
        }
    }

    pub async fn list_active_vpn_sessions(&self) -> Result<Vec<VpnSessionRecord>> {
        let sql = "SELECT id, device_id, user_id, tenant_id, auth_method, mfa_verified, started_at, last_activity_at, idle_expires_at, hard_expires_at, warned_at, revoked_at FROM vpn_sessions WHERE revoked_at IS NULL";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_vpn_session_sqlite(&r))
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| Self::map_vpn_session_pg(&r))
                .collect()),
        }
    }

    pub async fn touch_vpn_session_activity(
        &self,
        session_id: &str,
        new_idle_expires_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let idle = new_idle_expires_at.map(|d| d.to_rfc3339());
        let sql = "UPDATE vpn_sessions SET last_activity_at = ?, idle_expires_at = COALESCE(?, idle_expires_at) WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(&idle).bind(session_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(&idle).bind(session_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn mark_vpn_session_warned(&self, session_id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE vpn_sessions SET warned_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(session_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(session_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn revoke_vpn_session(&self, session_id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE vpn_sessions SET revoked_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(session_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(session_id).execute(p).await?;
            }
        }
        Ok(())
    }

    fn map_vpn_session_sqlite(r: &sqlx::sqlite::SqliteRow) -> VpnSessionRecord {
        VpnSessionRecord {
            id: r.get(0),
            device_id: r.get(1),
            user_id: r.get(2),
            tenant_id: r.get(3),
            auth_method: r.get(4),
            mfa_verified: r.get::<i32, _>(5) != 0,
            started_at: parse_dt(&r.get::<String, _>(6)),
            last_activity_at: parse_dt(&r.get::<String, _>(7)),
            idle_expires_at: opt_dt(r.get(8)),
            hard_expires_at: opt_dt(r.get(9)),
            warned_at: opt_dt(r.get(10)),
            revoked_at: opt_dt(r.get(11)),
        }
    }

    fn map_vpn_session_pg(r: &sqlx::postgres::PgRow) -> VpnSessionRecord {
        VpnSessionRecord {
            id: r.get(0),
            device_id: r.get(1),
            user_id: r.get(2),
            tenant_id: r.get(3),
            auth_method: r.get(4),
            mfa_verified: r.get::<i32, _>(5) != 0,
            started_at: parse_dt(&r.get::<String, _>(6)),
            last_activity_at: parse_dt(&r.get::<String, _>(7)),
            idle_expires_at: opt_dt(r.get(8)),
            hard_expires_at: opt_dt(r.get(9)),
            warned_at: opt_dt(r.get(10)),
            revoked_at: opt_dt(r.get(11)),
        }
    }

    pub async fn create_device_auth_request(&self, req: &DeviceAuthRequestRecord) -> Result<()> {
        let mfa: i32 = if req.mfa_verified { 1 } else { 0 };
        let exp = req.expires_at.to_rfc3339();
        let now = req.created_at.to_rfc3339();
        let sql = "INSERT INTO device_auth_requests (id, device_id, user_code, device_code_hash, state, tenant_id, user_id, auth_method, mfa_verified, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&req.id)
                    .bind(&req.device_id)
                    .bind(&req.user_code)
                    .bind(&req.device_code_hash)
                    .bind(&req.state)
                    .bind(&req.tenant_id)
                    .bind(&req.user_id)
                    .bind(&req.auth_method)
                    .bind(mfa)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&req.id)
                    .bind(&req.device_id)
                    .bind(&req.user_code)
                    .bind(&req.device_code_hash)
                    .bind(&req.state)
                    .bind(&req.tenant_id)
                    .bind(&req.user_id)
                    .bind(&req.auth_method)
                    .bind(mfa)
                    .bind(&exp)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn get_device_auth_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthRequestRecord>> {
        let sql = "SELECT id, device_id, user_code, device_code_hash, state, tenant_id, user_id, auth_method, mfa_verified, expires_at, created_at FROM device_auth_requests WHERE user_code = ?";
        self.fetch_device_auth(sql, user_code.trim()).await
    }

    pub async fn get_device_auth_by_code_hash(
        &self,
        device_code_hash: &str,
    ) -> Result<Option<DeviceAuthRequestRecord>> {
        let sql = "SELECT id, device_id, user_code, device_code_hash, state, tenant_id, user_id, auth_method, mfa_verified, expires_at, created_at FROM device_auth_requests WHERE device_code_hash = ?";
        self.fetch_device_auth(sql, device_code_hash).await
    }

    async fn fetch_device_auth(&self, sql: &'static str, param: &str) -> Result<Option<DeviceAuthRequestRecord>> {
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(param)
                .fetch_optional(p)
                .await?
                .map(|r| DeviceAuthRequestRecord {
                    id: r.get(0),
                    device_id: r.get(1),
                    user_code: r.get(2),
                    device_code_hash: r.get(3),
                    state: r.get(4),
                    tenant_id: r.get(5),
                    user_id: r.get(6),
                    auth_method: r.get(7),
                    mfa_verified: r.get::<i32, _>(8) != 0,
                    expires_at: parse_dt(&r.get::<String, _>(9)),
                    created_at: parse_dt(&r.get::<String, _>(10)),
                })),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(param)
                .fetch_optional(p)
                .await?
                .map(|r| DeviceAuthRequestRecord {
                    id: r.get(0),
                    device_id: r.get(1),
                    user_code: r.get(2),
                    device_code_hash: r.get(3),
                    state: r.get(4),
                    tenant_id: r.get(5),
                    user_id: r.get(6),
                    auth_method: r.get(7),
                    mfa_verified: r.get::<i32, _>(8) != 0,
                    expires_at: parse_dt(&r.get::<String, _>(9)),
                    created_at: parse_dt(&r.get::<String, _>(10)),
                })),
        }
    }

    pub async fn approve_device_auth(
        &self,
        id: &str,
        user_id: &str,
        tenant_id: &str,
        auth_method: &str,
        mfa_verified: bool,
    ) -> Result<bool> {
        let mfa: i32 = if mfa_verified { 1 } else { 0 };
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE device_auth_requests SET state = 'approved', user_id = ?, tenant_id = ?, auth_method = ?, mfa_verified = ? WHERE id = ? AND state = 'pending' AND expires_at > ?";
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(user_id)
                .bind(tenant_id)
                .bind(auth_method)
                .bind(mfa)
                .bind(id)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(user_id)
                .bind(tenant_id)
                .bind(auth_method)
                .bind(mfa)
                .bind(id)
                .bind(&now)
                .execute(p)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    // =========================================================================
    // ACLs, FQDN Resources, JIT Requests, Cross-Tenant Bridges, Static WG
    // =========================================================================

    pub async fn list_acl_rules(&self, tenant_id: &str) -> Result<Vec<AclRuleRecord>> {
        let sql = "SELECT id, tenant_id, priority, action, src_selector_json, dst_selector_json, protocols_json, ports_json, enabled, description, created_at FROM acl_rules WHERE tenant_id = ? ORDER BY priority ASC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(AclRuleRecord {
                        id: r.get(0),
                        tenant_id: r.get(1),
                        priority: r.get(2),
                        action: r.get(3),
                        src_selector: serde_json::from_str(&r.get::<String, _>(4))?,
                        dst_selector: serde_json::from_str(&r.get::<String, _>(5))?,
                        protocols: serde_json::from_str(&r.get::<String, _>(6))?,
                        ports: serde_json::from_str(&r.get::<String, _>(7))?,
                        enabled: r.get::<i32, _>(8) != 0,
                        description: r.get(9),
                        created_at: parse_dt(&r.get::<String, _>(10)),
                    })
                })
                .collect(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(AclRuleRecord {
                        id: r.get(0),
                        tenant_id: r.get(1),
                        priority: r.get(2),
                        action: r.get(3),
                        src_selector: serde_json::from_str(&r.get::<String, _>(4))?,
                        dst_selector: serde_json::from_str(&r.get::<String, _>(5))?,
                        protocols: serde_json::from_str(&r.get::<String, _>(6))?,
                        ports: serde_json::from_str(&r.get::<String, _>(7))?,
                        enabled: r.get::<i32, _>(8) != 0,
                        description: r.get(9),
                        created_at: parse_dt(&r.get::<String, _>(10)),
                    })
                })
                .collect(),
        }
    }

    pub async fn upsert_acl_rule(&self, r: &AclRuleRecord) -> Result<()> {
        let src = serde_json::to_string(&r.src_selector)?;
        let dst = serde_json::to_string(&r.dst_selector)?;
        let proto = serde_json::to_string(&r.protocols)?;
        let ports = serde_json::to_string(&r.ports)?;
        let en: i32 = if r.enabled { 1 } else { 0 };
        let created = r.created_at.to_rfc3339();
        let sql = if self.is_sqlite() {
            "INSERT INTO acl_rules (id, tenant_id, priority, action, src_selector_json, dst_selector_json, protocols_json, ports_json, enabled, description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET priority=excluded.priority, action=excluded.action, src_selector_json=excluded.src_selector_json, dst_selector_json=excluded.dst_selector_json, protocols_json=excluded.protocols_json, ports_json=excluded.ports_json, enabled=excluded.enabled, description=excluded.description \
             WHERE acl_rules.tenant_id = excluded.tenant_id"
        } else {
            "INSERT INTO acl_rules (id, tenant_id, priority, action, src_selector_json, dst_selector_json, protocols_json, ports_json, enabled, description, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT(id) DO UPDATE SET priority=EXCLUDED.priority, action=EXCLUDED.action, src_selector_json=EXCLUDED.src_selector_json, dst_selector_json=EXCLUDED.dst_selector_json, protocols_json=EXCLUDED.protocols_json, ports_json=EXCLUDED.ports_json, enabled=EXCLUDED.enabled, description=EXCLUDED.description \
             WHERE acl_rules.tenant_id = EXCLUDED.tenant_id"
        };
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(&r.id)
                .bind(&r.tenant_id)
                .bind(r.priority)
                .bind(&r.action)
                .bind(&src)
                .bind(&dst)
                .bind(&proto)
                .bind(&ports)
                .bind(en)
                .bind(&r.description)
                .bind(&created)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .bind(&r.id)
                .bind(&r.tenant_id)
                .bind(r.priority)
                .bind(&r.action)
                .bind(&src)
                .bind(&dst)
                .bind(&proto)
                .bind(&ports)
                .bind(en)
                .bind(&r.description)
                .bind(&created)
                .execute(p)
                .await?
                .rows_affected(),
        };
        if affected == 0 {
            bail!("ACL rule ID belongs to another tenant");
        }
        Ok(())
    }

    pub async fn delete_acl_rule(&self, id: &str, tenant_id: &str) -> Result<()> {
        let sql = "DELETE FROM acl_rules WHERE id = ? AND tenant_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(id).bind(tenant_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(id).bind(tenant_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn list_fqdn_resources(&self, tenant_id: &str) -> Result<Vec<FqdnResourceRecord>> {
        let sql = "SELECT id, tenant_id, name, fqdn_pattern, ports_json, escape_device_ids_json, allowed_groups_json, enabled, created_at FROM fqdn_resources WHERE tenant_id = ? ORDER BY name ASC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(FqdnResourceRecord {
                        id: r.get(0),
                        tenant_id: r.get(1),
                        name: r.get(2),
                        fqdn_pattern: r.get(3),
                        ports: serde_json::from_str(&r.get::<String, _>(4))?,
                        escape_device_ids: serde_json::from_str(&r.get::<String, _>(5))?,
                        allowed_groups: serde_json::from_str(&r.get::<String, _>(6))?,
                        enabled: r.get::<i32, _>(7) != 0,
                        created_at: parse_dt(&r.get::<String, _>(8)),
                    })
                })
                .collect(),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(FqdnResourceRecord {
                        id: r.get(0),
                        tenant_id: r.get(1),
                        name: r.get(2),
                        fqdn_pattern: r.get(3),
                        ports: serde_json::from_str(&r.get::<String, _>(4))?,
                        escape_device_ids: serde_json::from_str(&r.get::<String, _>(5))?,
                        allowed_groups: serde_json::from_str(&r.get::<String, _>(6))?,
                        enabled: r.get::<i32, _>(7) != 0,
                        created_at: parse_dt(&r.get::<String, _>(8)),
                    })
                })
                .collect(),
        }
    }

    pub async fn upsert_fqdn_resource(&self, r: &FqdnResourceRecord) -> Result<()> {
        let ports = serde_json::to_string(&r.ports)?;
        let esc = serde_json::to_string(&r.escape_device_ids)?;
        let grp = serde_json::to_string(&r.allowed_groups)?;
        let en: i32 = if r.enabled { 1 } else { 0 };
        let created = r.created_at.to_rfc3339();
        let sql = if self.is_sqlite() {
            "INSERT INTO fqdn_resources (id, tenant_id, name, fqdn_pattern, ports_json, escape_device_ids_json, allowed_groups_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, fqdn_pattern=excluded.fqdn_pattern, ports_json=excluded.ports_json, escape_device_ids_json=excluded.escape_device_ids_json, allowed_groups_json=excluded.allowed_groups_json, enabled=excluded.enabled \
             WHERE fqdn_resources.tenant_id = excluded.tenant_id"
        } else {
            "INSERT INTO fqdn_resources (id, tenant_id, name, fqdn_pattern, ports_json, escape_device_ids_json, allowed_groups_json, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, fqdn_pattern=EXCLUDED.fqdn_pattern, ports_json=EXCLUDED.ports_json, escape_device_ids_json=EXCLUDED.escape_device_ids_json, allowed_groups_json=EXCLUDED.allowed_groups_json, enabled=EXCLUDED.enabled \
             WHERE fqdn_resources.tenant_id = EXCLUDED.tenant_id"
        };
        let affected = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .bind(&r.id)
                .bind(&r.tenant_id)
                .bind(&r.name)
                .bind(&r.fqdn_pattern)
                .bind(&ports)
                .bind(&esc)
                .bind(&grp)
                .bind(en)
                .bind(&created)
                .execute(p)
                .await?
                .rows_affected(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .bind(&r.id)
                .bind(&r.tenant_id)
                .bind(&r.name)
                .bind(&r.fqdn_pattern)
                .bind(&ports)
                .bind(&esc)
                .bind(&grp)
                .bind(en)
                .bind(&created)
                .execute(p)
                .await?
                .rows_affected(),
        };
        if affected == 0 {
            bail!("FQDN resource ID belongs to another tenant");
        }
        Ok(())
    }

    pub async fn delete_fqdn_resource(&self, id: &str, tenant_id: &str) -> Result<()> {
        let sql = "DELETE FROM fqdn_resources WHERE id = ? AND tenant_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(id).bind(tenant_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(id).bind(tenant_id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_jit_request(&self, r: &JitRequestRecord) -> Result<()> {
        let exp = r.expires_at.map(|d| d.to_rfc3339());
        let created = r.created_at.to_rfc3339();
        let sql = "INSERT INTO jit_requests (id, tenant_id, user_id, device_id, resource_id, duration_secs, reason, status, approved_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&r.id)
                    .bind(&r.tenant_id)
                    .bind(&r.user_id)
                    .bind(&r.device_id)
                    .bind(&r.resource_id)
                    .bind(r.duration_secs)
                    .bind(&r.reason)
                    .bind(&r.status)
                    .bind(&r.approved_by)
                    .bind(&exp)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&r.id)
                    .bind(&r.tenant_id)
                    .bind(&r.user_id)
                    .bind(&r.device_id)
                    .bind(&r.resource_id)
                    .bind(r.duration_secs)
                    .bind(&r.reason)
                    .bind(&r.status)
                    .bind(&r.approved_by)
                    .bind(&exp)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_jit_requests(&self, tenant_id: &str) -> Result<Vec<JitRequestRecord>> {
        let sql = "SELECT id, tenant_id, user_id, device_id, resource_id, duration_secs, reason, status, approved_by, expires_at, created_at FROM jit_requests WHERE tenant_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| JitRequestRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    user_id: r.get(2),
                    device_id: r.get(3),
                    resource_id: r.get(4),
                    duration_secs: r.get(5),
                    reason: r.get(6),
                    status: r.get(7),
                    approved_by: r.get(8),
                    expires_at: opt_dt(r.get(9)),
                    created_at: parse_dt(&r.get::<String, _>(10)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| JitRequestRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    user_id: r.get(2),
                    device_id: r.get(3),
                    resource_id: r.get(4),
                    duration_secs: r.get(5),
                    reason: r.get(6),
                    status: r.get(7),
                    approved_by: r.get(8),
                    expires_at: opt_dt(r.get(9)),
                    created_at: parse_dt(&r.get::<String, _>(10)),
                })
                .collect()),
        }
    }

    pub async fn update_jit_status(
        &self,
        id: &str,
        status: &str,
        approved_by: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let exp = expires_at.map(|d| d.to_rfc3339());
        let sql = "UPDATE jit_requests SET status = ?, approved_by = ?, expires_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(status)
                    .bind(approved_by)
                    .bind(&exp)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(status)
                    .bind(approved_by)
                    .bind(&exp)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_bridges(&self) -> Result<Vec<CrossTenantBridgeRecord>> {
        let sql = "SELECT id, name, scope, src_tenant_id, src_device_id, dst_tenant_id, dst_device_id, bidirectional, allowed_ports_json, expires_at, enabled, created_by, created_at FROM cross_tenant_bridges ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(CrossTenantBridgeRecord {
                        id: r.get(0),
                        name: r.get(1),
                        scope: r.get(2),
                        src_tenant_id: r.get(3),
                        src_device_id: r.get(4),
                        dst_tenant_id: r.get(5),
                        dst_device_id: r.get(6),
                        bidirectional: r.get::<i32, _>(7) != 0,
                        allowed_ports: serde_json::from_str(&r.get::<String, _>(8))?,
                        expires_at: opt_dt(r.get(9)),
                        enabled: r.get::<i32, _>(10) != 0,
                        created_by: r.get(11),
                        created_at: parse_dt(&r.get::<String, _>(12)),
                    })
                })
                .collect(),
            DbPool::Postgres(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| {
                    Ok(CrossTenantBridgeRecord {
                        id: r.get(0),
                        name: r.get(1),
                        scope: r.get(2),
                        src_tenant_id: r.get(3),
                        src_device_id: r.get(4),
                        dst_tenant_id: r.get(5),
                        dst_device_id: r.get(6),
                        bidirectional: r.get::<i32, _>(7) != 0,
                        allowed_ports: serde_json::from_str(&r.get::<String, _>(8))?,
                        expires_at: opt_dt(r.get(9)),
                        enabled: r.get::<i32, _>(10) != 0,
                        created_by: r.get(11),
                        created_at: parse_dt(&r.get::<String, _>(12)),
                    })
                })
                .collect(),
        }
    }

    pub async fn create_bridge(&self, b: &CrossTenantBridgeRecord) -> Result<()> {
        let ports = serde_json::to_string(&b.allowed_ports)?;
        let bi: i32 = if b.bidirectional { 1 } else { 0 };
        let en: i32 = if b.enabled { 1 } else { 0 };
        let exp = b.expires_at.map(|d| d.to_rfc3339());
        let created = b.created_at.to_rfc3339();
        let sql = "INSERT INTO cross_tenant_bridges (id, name, scope, src_tenant_id, src_device_id, dst_tenant_id, dst_device_id, bidirectional, allowed_ports_json, expires_at, enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&b.id)
                    .bind(&b.name)
                    .bind(&b.scope)
                    .bind(&b.src_tenant_id)
                    .bind(&b.src_device_id)
                    .bind(&b.dst_tenant_id)
                    .bind(&b.dst_device_id)
                    .bind(bi)
                    .bind(&ports)
                    .bind(&exp)
                    .bind(en)
                    .bind(&b.created_by)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&b.id)
                    .bind(&b.name)
                    .bind(&b.scope)
                    .bind(&b.src_tenant_id)
                    .bind(&b.src_device_id)
                    .bind(&b.dst_tenant_id)
                    .bind(&b.dst_device_id)
                    .bind(bi)
                    .bind(&ports)
                    .bind(&exp)
                    .bind(en)
                    .bind(&b.created_by)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_bridge(&self, id: &str) -> Result<()> {
        let sql = "DELETE FROM cross_tenant_bridges WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_wg_static_config(&self, c: &WgStaticConfigRecord) -> Result<()> {
        let exp = c.expires_at.map(|d| d.to_rfc3339());
        let created = c.created_at.to_rfc3339();
        let sql = "INSERT INTO wg_static_configs (id, tenant_id, user_id, name, wg_public_key, overlay_ip, allowed_ips, expires_at, revoked_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&c.id)
                    .bind(&c.tenant_id)
                    .bind(&c.user_id)
                    .bind(&c.name)
                    .bind(&c.wg_public_key)
                    .bind(&c.overlay_ip)
                    .bind(&c.allowed_ips)
                    .bind(&exp)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&c.id)
                    .bind(&c.tenant_id)
                    .bind(&c.user_id)
                    .bind(&c.name)
                    .bind(&c.wg_public_key)
                    .bind(&c.overlay_ip)
                    .bind(&c.allowed_ips)
                    .bind(&exp)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_wg_static_configs(&self, tenant_id: &str) -> Result<Vec<WgStaticConfigRecord>> {
        let sql = "SELECT id, tenant_id, user_id, name, wg_public_key, overlay_ip, allowed_ips, expires_at, revoked_at, created_at FROM wg_static_configs WHERE tenant_id = ? ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| WgStaticConfigRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    user_id: r.get(2),
                    name: r.get(3),
                    wg_public_key: r.get(4),
                    overlay_ip: r.get(5),
                    allowed_ips: r.get(6),
                    expires_at: opt_dt(r.get(7)),
                    revoked_at: opt_dt(r.get(8)),
                    created_at: parse_dt(&r.get::<String, _>(9)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(pg_sql(sql))
                .bind(tenant_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| WgStaticConfigRecord {
                    id: r.get(0),
                    tenant_id: r.get(1),
                    user_id: r.get(2),
                    name: r.get(3),
                    wg_public_key: r.get(4),
                    overlay_ip: r.get(5),
                    allowed_ips: r.get(6),
                    expires_at: opt_dt(r.get(7)),
                    revoked_at: opt_dt(r.get(8)),
                    created_at: parse_dt(&r.get::<String, _>(9)),
                })
                .collect()),
        }
    }

    pub async fn revoke_wg_static_config(&self, id: &str, tenant_id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE wg_static_configs SET revoked_at = ? WHERE id = ? AND tenant_id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&now).bind(id).bind(tenant_id).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&now).bind(id).bind(tenant_id).execute(p).await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // Hash-Chained Audit Log, Backups & Agent Binary Slots
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub async fn append_audit(
        &self,
        vault: &SecretVault,
        tenant_id: Option<&str>,
        actor_user_id: Option<&str>,
        actor_email: Option<&str>,
        action: &str,
        target_type: &str,
        target_id: Option<&str>,
        ip: &str,
        details: &serde_json::Value,
    ) -> Result<AuditLogRecord> {
        let id = Uuid::new_v4().to_string();
        let details_str = serde_json::to_string(details)?;
        let created_at = Utc::now();
        let created_str = created_at.to_rfc3339();

        // Serialize hash-chain read + insert inside a transaction to prevent concurrent seq collisions
        let (next_seq, prev_hash, entry_hash) = match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = p.begin().await?;
                let row = sqlx::query("SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?;
                let (prev_seq, prev_hash): (i64, String) = row
                    .map(|r| (r.get(0), r.get(1)))
                    .unwrap_or((0, "GENESIS".to_string()));
                let next_seq = prev_seq + 1;
                let entry_hash = compute_audit_entry_hash(
                    vault,
                    next_seq,
                    &id,
                    tenant_id,
                    actor_email,
                    action,
                    target_type,
                    target_id,
                    &details_str,
                    &created_str,
                    &prev_hash,
                );
                let sql = "INSERT INTO audit_logs (seq, id, tenant_id, actor_user_id, actor_email, action, target_type, target_id, ip, details_json, prev_hash, entry_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                sqlx::query(sql)
                    .bind(next_seq)
                    .bind(&id)
                    .bind(tenant_id)
                    .bind(actor_user_id)
                    .bind(actor_email)
                    .bind(action)
                    .bind(target_type)
                    .bind(target_id)
                    .bind(ip)
                    .bind(&details_str)
                    .bind(&prev_hash)
                    .bind(&entry_hash)
                    .bind(&created_str)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                (next_seq, prev_hash, entry_hash)
            }
            DbPool::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query("SELECT pg_advisory_xact_lock(7742001)")
                    .execute(&mut *tx)
                    .await?;
                let row = sqlx::query("SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?;
                let (prev_seq, prev_hash): (i64, String) = row
                    .map(|r| (r.get(0), r.get(1)))
                    .unwrap_or((0, "GENESIS".to_string()));
                let next_seq = prev_seq + 1;
                let entry_hash = compute_audit_entry_hash(
                    vault,
                    next_seq,
                    &id,
                    tenant_id,
                    actor_email,
                    action,
                    target_type,
                    target_id,
                    &details_str,
                    &created_str,
                    &prev_hash,
                );
                let sql = "INSERT INTO audit_logs (seq, id, tenant_id, actor_user_id, actor_email, action, target_type, target_id, ip, details_json, prev_hash, entry_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)";
                sqlx::query(sql)
                    .bind(next_seq)
                    .bind(&id)
                    .bind(tenant_id)
                    .bind(actor_user_id)
                    .bind(actor_email)
                    .bind(action)
                    .bind(target_type)
                    .bind(target_id)
                    .bind(ip)
                    .bind(&details_str)
                    .bind(&prev_hash)
                    .bind(&entry_hash)
                    .bind(&created_str)
                    .execute(&mut *tx)
                    .await?;
                let _ = sqlx::query("SELECT setval(pg_get_serial_sequence('audit_logs', 'seq'), $1, true)")
                    .bind(next_seq)
                    .execute(&mut *tx)
                    .await;
                tx.commit().await?;
                (next_seq, prev_hash, entry_hash)
            }
        };

        Ok(AuditLogRecord {
            seq: next_seq,
            id,
            tenant_id: tenant_id.map(|s| s.to_string()),
            actor_user_id: actor_user_id.map(|s| s.to_string()),
            actor_email: actor_email.map(|s| s.to_string()),
            action: action.to_string(),
            target_type: target_type.to_string(),
            target_id: target_id.map(|s| s.to_string()),
            ip: ip.to_string(),
            details_json: details.clone(),
            prev_hash,
            entry_hash,
            created_at,
        })
    }

    pub async fn list_audit_logs(
        &self,
        tenant_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AuditLogRecord>> {
        let (sql, bind_tenant) = if let Some(tid) = tenant_id {
            (
                "SELECT seq, id, tenant_id, actor_user_id, actor_email, action, target_type, target_id, ip, details_json, prev_hash, entry_hash, created_at FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                Some(tid),
            )
        } else {
            (
                "SELECT seq, id, tenant_id, actor_user_id, actor_email, action, target_type, target_id, ip, details_json, prev_hash, entry_hash, created_at FROM audit_logs ORDER BY seq DESC LIMIT ?",
                None,
            )
        };
        match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = if let Some(tid) = bind_tenant {
                    sqlx::query(sql).bind(tid).bind(limit).fetch_all(p).await?
                } else {
                    sqlx::query(sql).bind(limit).fetch_all(p).await?
                };
                rows.into_iter()
                    .map(|r| {
                        Ok(AuditLogRecord {
                            seq: r.get(0),
                            id: r.get(1),
                            tenant_id: r.get(2),
                            actor_user_id: r.get(3),
                            actor_email: r.get(4),
                            action: r.get(5),
                            target_type: r.get(6),
                            target_id: r.get(7),
                            ip: r.get(8),
                            details_json: serde_json::from_str(&r.get::<String, _>(9))?,
                            prev_hash: r.get(10),
                            entry_hash: r.get(11),
                            created_at: parse_dt(&r.get::<String, _>(12)),
                        })
                    })
                    .collect()
            }
            DbPool::Postgres(p) => {
                let psql = pg_sql(sql);
                let rows = if let Some(tid) = bind_tenant {
                    sqlx::query(psql).bind(tid).bind(limit).fetch_all(p).await?
                } else {
                    sqlx::query(psql).bind(limit).fetch_all(p).await?
                };
                rows.into_iter()
                    .map(|r| {
                        Ok(AuditLogRecord {
                            seq: r.get(0),
                            id: r.get(1),
                            tenant_id: r.get(2),
                            actor_user_id: r.get(3),
                            actor_email: r.get(4),
                            action: r.get(5),
                            target_type: r.get(6),
                            target_id: r.get(7),
                            ip: r.get(8),
                            details_json: serde_json::from_str(&r.get::<String, _>(9))?,
                            prev_hash: r.get(10),
                            entry_hash: r.get(11),
                            created_at: parse_dt(&r.get::<String, _>(12)),
                        })
                    })
                    .collect()
            }
        }
    }

    pub async fn verify_audit_chain(&self, vault: &SecretVault) -> Result<(bool, usize, Option<i64>)> {
        let sql = "SELECT seq, id, tenant_id, actor_email, action, target_type, target_id, details_json, prev_hash, entry_hash, created_at FROM audit_logs WHERE seq > ? ORDER BY seq ASC LIMIT 1000";
        let mut cursor = i64::MIN;
        let mut total_checked = 0usize;
        let mut expected_prev = "GENESIS".to_string();

        loop {
            let batch: Vec<(
                i64,
                String,
                Option<String>,
                Option<String>,
                String,
                String,
                Option<String>,
                String,
                String,
                String,
                String,
            )> = match &self.pool {
                DbPool::Sqlite(p) => sqlx::query(sql)
                    .bind(cursor)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| {
                        (
                            r.get(0),
                            r.get(1),
                            r.get(2),
                            r.get(3),
                            r.get(4),
                            r.get(5),
                            r.get(6),
                            r.get(7),
                            r.get(8),
                            r.get(9),
                            r.get(10),
                        )
                    })
                    .collect(),
                DbPool::Postgres(p) => sqlx::query(pg_sql(sql))
                    .bind(cursor)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| {
                        (
                            r.get(0),
                            r.get(1),
                            r.get(2),
                            r.get(3),
                            r.get(4),
                            r.get(5),
                            r.get(6),
                            r.get(7),
                            r.get(8),
                            r.get(9),
                            r.get(10),
                        )
                    })
                    .collect(),
            };
            if batch.is_empty() {
                break;
            }
            for (seq, id, tid, actor_email, action, ttype, target_id, details_str, prev_hash, entry_hash, created_str) in &batch {
                total_checked += 1;
                cursor = *seq;
                if prev_hash != &expected_prev {
                    return Ok((false, total_checked, Some(*seq)));
                }
                let recomputed = compute_audit_entry_hash(
                    vault,
                    *seq,
                    id,
                    tid.as_deref(),
                    actor_email.as_deref(),
                    action,
                    ttype,
                    target_id.as_deref(),
                    details_str,
                    created_str,
                    prev_hash,
                );
                if recomputed != *entry_hash {
                    return Ok((false, total_checked, Some(*seq)));
                }
                expected_prev = entry_hash.clone();
            }
            if batch.len() < 1000 {
                break;
            }
        }
        Ok((true, total_checked, None))
    }

    pub async fn insert_backup_history(&self, b: &BackupHistoryRecord) -> Result<()> {
        let enc: i32 = if b.encrypted { 1 } else { 0 };
        let created = b.created_at.to_rfc3339();
        let sql = "INSERT INTO backup_history (id, filename, size_bytes, sha256, encrypted, trigger_type, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&b.id)
                    .bind(&b.filename)
                    .bind(b.size_bytes)
                    .bind(&b.sha256)
                    .bind(enc)
                    .bind(&b.trigger_type)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql))
                    .bind(&b.id)
                    .bind(&b.filename)
                    .bind(b.size_bytes)
                    .bind(&b.sha256)
                    .bind(enc)
                    .bind(&b.trigger_type)
                    .bind(&created)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_backup_history(&self) -> Result<Vec<BackupHistoryRecord>> {
        let sql = "SELECT id, filename, size_bytes, sha256, encrypted, trigger_type, created_at FROM backup_history ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| BackupHistoryRecord {
                    id: r.get(0),
                    filename: r.get(1),
                    size_bytes: r.get(2),
                    sha256: r.get(3),
                    encrypted: r.get::<i32, _>(4) != 0,
                    trigger_type: r.get(5),
                    created_at: parse_dt(&r.get::<String, _>(6)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| BackupHistoryRecord {
                    id: r.get(0),
                    filename: r.get(1),
                    size_bytes: r.get(2),
                    sha256: r.get(3),
                    encrypted: r.get::<i32, _>(4) != 0,
                    trigger_type: r.get(5),
                    created_at: parse_dt(&r.get::<String, _>(6)),
                })
                .collect()),
        }
    }

    pub async fn upsert_agent_slot(&self, s: &AgentBinarySlotRecord) -> Result<()> {
        let signed: i32 = if s.signed_pe { 1 } else { 0 };
        let updated = s.updated_at.to_rfc3339();
        let sql = if self.is_sqlite() {
            "INSERT INTO agent_binary_slots (slot_key, os, arch, channel, version, sha256, signed_pe, file_path, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(slot_key) DO UPDATE SET version=excluded.version, sha256=excluded.sha256, signed_pe=excluded.signed_pe, file_path=excluded.file_path, updated_at=excluded.updated_at"
        } else {
            "INSERT INTO agent_binary_slots (slot_key, os, arch, channel, version, sha256, signed_pe, file_path, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT(slot_key) DO UPDATE SET version=EXCLUDED.version, sha256=EXCLUDED.sha256, signed_pe=EXCLUDED.signed_pe, file_path=EXCLUDED.file_path, updated_at=EXCLUDED.updated_at"
        };
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&s.slot_key)
                    .bind(&s.os)
                    .bind(&s.arch)
                    .bind(&s.channel)
                    .bind(&s.version)
                    .bind(&s.sha256)
                    .bind(signed)
                    .bind(&s.file_path)
                    .bind(&updated)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&s.slot_key)
                    .bind(&s.os)
                    .bind(&s.arch)
                    .bind(&s.channel)
                    .bind(&s.version)
                    .bind(&s.sha256)
                    .bind(signed)
                    .bind(&s.file_path)
                    .bind(&updated)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_agent_slots(&self) -> Result<Vec<AgentBinarySlotRecord>> {
        let sql = "SELECT slot_key, os, arch, channel, version, sha256, signed_pe, file_path, updated_at FROM agent_binary_slots ORDER BY os ASC, arch ASC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| AgentBinarySlotRecord {
                    slot_key: r.get(0),
                    os: r.get(1),
                    arch: r.get(2),
                    channel: r.get(3),
                    version: r.get(4),
                    sha256: r.get(5),
                    signed_pe: r.get::<i32, _>(6) != 0,
                    file_path: r.get(7),
                    updated_at: parse_dt(&r.get::<String, _>(8)),
                })
                .collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| AgentBinarySlotRecord {
                    slot_key: r.get(0),
                    os: r.get(1),
                    arch: r.get(2),
                    channel: r.get(3),
                    version: r.get(4),
                    sha256: r.get(5),
                    signed_pe: r.get::<i32, _>(6) != 0,
                    file_path: r.get(7),
                    updated_at: parse_dt(&r.get::<String, _>(8)),
                })
                .collect()),
        }
    }

    pub async fn create_scim_token(&self, name: &str, token_hash: &str, created_by: &str) -> Result<ScimTokenRecord> {
        let rec = ScimTokenRecord {
            id: Uuid::new_v4().to_string(),
            name: name.trim().to_string(),
            token_hash: token_hash.to_string(),
            created_by: created_by.to_string(),
            last_used_at: None,
            revoked_at: None,
            created_at: Utc::now(),
        };
        let now = rec.created_at.to_rfc3339();
        let sql = "INSERT INTO scim_tokens (id, name, token_hash, created_by, last_used_at, revoked_at, created_at) VALUES (?, ?, ?, ?, NULL, NULL, ?)";
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&rec.id).bind(&rec.name).bind(&rec.token_hash).bind(&rec.created_by).bind(&now).execute(p).await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(pg_sql(sql)).bind(&rec.id).bind(&rec.name).bind(&rec.token_hash).bind(&rec.created_by).bind(&now).execute(p).await?;
            }
        }
        Ok(rec)
    }

    pub async fn list_scim_tokens(&self) -> Result<Vec<ScimTokenRecord>> {
        let sql = "SELECT id, name, token_hash, created_by, last_used_at, revoked_at, created_at FROM scim_tokens ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Sqlite(p) => Ok(sqlx::query(sql).fetch_all(p).await?.into_iter().map(|r| ScimTokenRecord {
                id: r.get(0),
                name: r.get(1),
                token_hash: r.get(2),
                created_by: r.get(3),
                last_used_at: opt_dt(r.get(4)),
                revoked_at: opt_dt(r.get(5)),
                created_at: parse_dt(&r.get::<String, _>(6)),
            }).collect()),
            DbPool::Postgres(p) => Ok(sqlx::query(sql).fetch_all(p).await?.into_iter().map(|r| ScimTokenRecord {
                id: r.get(0),
                name: r.get(1),
                token_hash: r.get(2),
                created_by: r.get(3),
                last_used_at: opt_dt(r.get(4)),
                revoked_at: opt_dt(r.get(5)),
                created_at: parse_dt(&r.get::<String, _>(6)),
            }).collect()),
        }
    }

    pub async fn validate_scim_token(&self, token_hash: &str) -> Result<Option<ScimTokenRecord>> {
        let sql = "SELECT id, name, token_hash, created_by, last_used_at, revoked_at, created_at FROM scim_tokens WHERE token_hash = ? AND revoked_at IS NULL";
        let found = match &self.pool {
            DbPool::Sqlite(p) => sqlx::query(sql).bind(token_hash).fetch_optional(p).await?.map(|r| ScimTokenRecord {
                id: r.get(0),
                name: r.get(1),
                token_hash: r.get(2),
                created_by: r.get(3),
                last_used_at: opt_dt(r.get(4)),
                revoked_at: opt_dt(r.get(5)),
                created_at: parse_dt(&r.get::<String, _>(6)),
            }),
            DbPool::Postgres(p) => sqlx::query(pg_sql(sql)).bind(token_hash).fetch_optional(p).await?.map(|r| ScimTokenRecord {
                id: r.get(0),
                name: r.get(1),
                token_hash: r.get(2),
                created_by: r.get(3),
                last_used_at: opt_dt(r.get(4)),
                revoked_at: opt_dt(r.get(5)),
                created_at: parse_dt(&r.get::<String, _>(6)),
            }),
        };
        if let Some(ref rec) = found {
            let now = Utc::now().to_rfc3339();
            let upd = "UPDATE scim_tokens SET last_used_at = ? WHERE id = ?";
            match &self.pool {
                DbPool::Sqlite(p) => { let _ = sqlx::query(upd).bind(&now).bind(&rec.id).execute(p).await; }
                DbPool::Postgres(p) => { let _ = sqlx::query(pg_sql(upd)).bind(&now).bind(&rec.id).execute(p).await; }
            }
        }
        Ok(found)
    }

    pub async fn revoke_scim_token(&self, id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE scim_tokens SET revoked_at = ? WHERE id = ?";
        match &self.pool {
            DbPool::Sqlite(p) => { sqlx::query(sql).bind(&now).bind(id).execute(p).await?; }
            DbPool::Postgres(p) => { sqlx::query(pg_sql(sql)).bind(&now).bind(id).execute(p).await?; }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turnbuckle_crypto::hash_password;

    #[tokio::test]
    async fn test_sqlite_migrations_tenants_audit_chain() {
        let tmp = std::env::temp_dir().join(format!("tb-db-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let vault = SecretVault::load_or_create(&tmp).unwrap();
        let db = Database::connect(None, &tmp).await.unwrap();

        let t1 = db.create_tenant("Acme Corp", "acme", None, 250).await.unwrap();
        let t2 = db.create_tenant("Beta LLC", "beta", None, 250).await.unwrap();
        assert_eq!(t1.overlay_cidr, "100.64.0.0/16");
        assert_eq!(t2.overlay_cidr, "100.65.0.0/16");

        let hash = hash_password("Passw0rd!123").unwrap();
        let u = db
            .create_user("admin@acme.com", "Admin", Some(&hash), "local", None, true)
            .await
            .unwrap();
        db.assign_user_tenant(&u.id, &t1.id, "role-tenant-admin", true)
            .await
            .unwrap();
        let memberships = db.list_user_memberships(&u.id).await.unwrap();
        assert_eq!(memberships.len(), 1);
        assert_eq!(memberships[0].tenant_slug, "acme");

        let ip1 = db.allocate_device_ip(&t1.id, &t1.overlay_cidr).await.unwrap();
        assert_eq!(ip1, "100.64.0.2");

        db.append_audit(
            &vault,
            Some(&t1.id),
            Some(&u.id),
            Some(&u.email),
            "tenant.created",
            "tenant",
            Some(&t1.id),
            "127.0.0.1",
            &serde_json::json!({"slug": "acme"}),
        )
        .await
        .unwrap();
        db.append_audit(
            &vault,
            Some(&t2.id),
            Some(&u.id),
            Some(&u.email),
            "tenant.created",
            "tenant",
            Some(&t2.id),
            "127.0.0.1",
            &serde_json::json!({"slug": "beta"}),
        )
        .await
        .unwrap();

        let (ok, count, bad_seq) = db.verify_audit_chain(&vault).await.unwrap();
        assert!(ok);
        assert_eq!(count, 2);
        assert!(bad_seq.is_none());

        // Cross-tenant ACL rule overwrite must be rejected
        let acl1 = AclRuleRecord {
            id: "acl-shared-id".to_string(),
            tenant_id: t1.id.clone(),
            priority: 100,
            action: "allow".to_string(),
            src_selector: serde_json::json!({"all": true}),
            dst_selector: serde_json::json!({"all": true}),
            protocols: vec!["any".to_string()],
            ports: vec!["*".to_string()],
            enabled: true,
            description: "t1 rule".to_string(),
            created_at: Utc::now(),
        };
        db.upsert_acl_rule(&acl1).await.unwrap();
        let mut acl_attack = acl1.clone();
        acl_attack.tenant_id = t2.id.clone();
        acl_attack.action = "deny".to_string();
        assert!(db.upsert_acl_rule(&acl_attack).await.is_err());

        // Cross-tenant FQDN resource overwrite must be rejected
        let res1 = FqdnResourceRecord {
            id: "res-shared-id".to_string(),
            tenant_id: t1.id.clone(),
            name: "Internal Git".to_string(),
            fqdn_pattern: "git.internal".to_string(),
            ports: vec!["443".to_string()],
            escape_device_ids: vec![],
            allowed_groups: vec![],
            enabled: true,
            created_at: Utc::now(),
        };
        db.upsert_fqdn_resource(&res1).await.unwrap();
        let mut res_attack = res1.clone();
        res_attack.tenant_id = t2.id.clone();
        res_attack.fqdn_pattern = "evil.example".to_string();
        assert!(db.upsert_fqdn_resource(&res_attack).await.is_err());

        // Password reset token must only be consumed once
        db.create_password_reset_token(&u.id, "reset-hash-1", Utc::now() + chrono::Duration::minutes(10))
            .await
            .unwrap();
        assert_eq!(
            db.consume_password_reset_token("reset-hash-1").await.unwrap().as_deref(),
            Some(u.id.as_str())
        );
        assert!(db.consume_password_reset_token("reset-hash-1").await.unwrap().is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
