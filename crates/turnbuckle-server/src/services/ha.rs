//! Multi-node High-Availability (HA) control plane event bus.
//! Supports:
//! - `standalone` (single control-plane instance)
//! - `postgres` (PostgreSQL `LISTEN/NOTIFY` fan-out across stateless replicas)
//! - `redis` (Redis RESP `PUBLISH/SUBSCRIBE` fan-out via `TURNBUCKLE_REDIS_URL`)

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{info, warn};
use turnbuckle_db::DbPool;
use turnbuckle_proto::ControlWsMessage;

use crate::state::{AppState, HaClusterOutbound};

const HA_CHANNEL: &str = "turnbuckle_ha_events";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HaEnvelope {
    origin_node_id: String,
    target_device_ids: Option<Vec<String>>,
    msg: ControlWsMessage,
}

#[derive(Debug, Clone, Serialize)]
pub struct HaRuntimeConfig {
    pub mode: String, // standalone | postgres | redis
    pub node_id: String,
    pub active: bool,
    pub redis_configured: bool,
}

pub fn resolve_ha_mode(is_postgres_db: bool) -> (String, Option<String>) {
    let redis_url = std::env::var("TURNBUCKLE_REDIS_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit = std::env::var("TURNBUCKLE_HA_MODE")
        .ok()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mode = match explicit.as_deref() {
        Some("redis") if redis_url.is_some() => "redis".to_string(),
        Some("postgres") if is_postgres_db => "postgres".to_string(),
        Some("standalone") => "standalone".to_string(),
        _ if redis_url.is_some() => "redis".to_string(),
        _ if is_postgres_db => "postgres".to_string(),
        _ => "standalone".to_string(),
    };
    (mode, redis_url)
}

pub async fn start_ha_cluster_bus(state: AppState, mut rx: mpsc::UnboundedReceiver<HaClusterOutbound>) {
    let mode = state.ha_mode.clone();
    if mode == "standalone" {
        // Drain outbound events cleanly without network fan-out
        while rx.recv().await.is_some() {}
        return;
    }

    info!(mode = %mode, node_id = %state.ha_node_id, "Starting Turnbuckle HA control-plane cluster bus");

    if mode == "postgres" {
        if let DbPool::Postgres(pg_pool) = &state.db.pool {
            let pool_pub = pg_pool.clone();
            let node_id_pub = state.ha_node_id.clone();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let env = HaEnvelope {
                        origin_node_id: node_id_pub.clone(),
                        target_device_ids: ev.target_device_ids,
                        msg: ev.msg,
                    };
                    if let Ok(payload) = serde_json::to_string(&env) {
                        let _ = sqlx::query("SELECT pg_notify($1, $2)")
                            .bind(HA_CHANNEL)
                            .bind(&payload)
                            .execute(&pool_pub)
                            .await;
                    }
                }
            });

            let listener_pool = pg_pool.clone();
            let st_sub = state.clone();
            tokio::spawn(async move {
                loop {
                    match PgListener::connect_with(&listener_pool).await {
                        Ok(mut listener) => {
                            if let Err(e) = listener.listen(HA_CHANNEL).await {
                                warn!("PostgreSQL HA LISTEN error: {e}");
                                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                continue;
                            }
                            while let Ok(notif) = listener.recv().await {
                                handle_incoming_payload(&st_sub, notif.payload()).await;
                            }
                        }
                        Err(e) => {
                            warn!("PostgreSQL HA listener connect failed: {e}");
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        }
                    }
                }
            });
        }
        return;
    }

    if mode == "redis" {
        let Some(redis_url) = state.ha_redis_url.clone() else {
            return;
        };
        if let Some((addr, auth_pw)) = parse_redis_addr(&redis_url) {
            let addr_pub = addr.clone();
            let pw_pub = auth_pw.clone();
            let node_id_pub = state.ha_node_id.clone();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let env = HaEnvelope {
                        origin_node_id: node_id_pub.clone(),
                        target_device_ids: ev.target_device_ids,
                        msg: ev.msg,
                    };
                    if let Ok(payload) = serde_json::to_string(&env) {
                        let _ = redis_publish(&addr_pub, pw_pub.as_deref(), HA_CHANNEL, &payload).await;
                    }
                }
            });

            let st_sub = state.clone();
            tokio::spawn(async move {
                loop {
                    if let Err(e) = redis_subscribe_loop(&st_sub, &addr, auth_pw.as_deref()).await {
                        warn!("Redis HA subscriber reconnecting: {e}");
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
            });
        }
    }
}

async fn handle_incoming_payload(state: &AppState, raw: &str) {
    let Ok(env) = serde_json::from_str::<HaEnvelope>(raw) else {
        return;
    };
    if env.origin_node_id == state.ha_node_id {
        return;
    }
    match env.target_device_ids {
        Some(ids) => state.hub.local_send_to_devices(&ids, env.msg).await,
        None => state.hub.local_broadcast(env.msg).await,
    }
}

fn parse_redis_addr(url: &str) -> Option<(String, Option<String>)> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let port = parsed.port().unwrap_or(6379);
    let pw = parsed
        .password()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    Some((format!("{host}:{port}"), pw))
}

fn encode_resp_cmd(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn redis_publish(addr: &str, pw: Option<&str>, channel: &str, payload: &str) -> anyhow::Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    if let Some(p) = pw {
        stream.write_all(&encode_resp_cmd(&["AUTH", p])).await?;
    }
    stream
        .write_all(&encode_resp_cmd(&["PUBLISH", channel, payload]))
        .await?;
    Ok(())
}

async fn redis_subscribe_loop(state: &AppState, addr: &str, pw: Option<&str>) -> anyhow::Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    if let Some(p) = pw {
        stream.write_all(&encode_resp_cmd(&["AUTH", p])).await?;
    }
    stream
        .write_all(&encode_resp_cmd(&["SUBSCRIBE", HA_CHANNEL]))
        .await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut saw_message = false;
    let mut next_is_payload = false;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("Redis connection closed");
        }
        let trimmed = line.trim();
        if trimmed == "message" {
            saw_message = true;
            next_is_payload = false;
        } else if saw_message && trimmed == HA_CHANNEL {
            next_is_payload = true;
        } else if next_is_payload && !trimmed.starts_with('$') {
            handle_incoming_payload(state, trimmed).await;
            saw_message = false;
            next_is_payload = false;
        }
    }
}
