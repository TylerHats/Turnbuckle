CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_tenant_overlay ON devices(tenant_id, overlay_ip);

ALTER TABLE devices ADD COLUMN key_rotated_at TEXT;

ALTER TABLE passkeys ADD COLUMN sign_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE web_sessions ADD COLUMN mfa_verified_at TEXT;

CREATE TABLE IF NOT EXISTS scim_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
