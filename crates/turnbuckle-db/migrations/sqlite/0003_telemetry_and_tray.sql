ALTER TABLE devices ADD COLUMN last_rx_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN last_tx_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN last_handshake_age_secs BIGINT;
ALTER TABLE devices ADD COLUMN transport_mode TEXT;
ALTER TABLE devices ADD COLUMN last_rtt_ms INTEGER;
