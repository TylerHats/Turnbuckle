//! DERP-style encrypted WireGuard packet relay over HTTPS/WSS (`/ws/relay`).
//! Zero open forwarding: every relayed packet requires an authenticated device ticket AND
//! real-time peer-authorization confirmation from the control plane's PeerAuthorizationOracle.

use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio::time::{interval, timeout, Duration, Instant};
use tracing::{debug, warn};

const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const PEER_PING_INTERVAL: Duration = Duration::from_secs(30);
const PEER_MAX_PKTS_PER_SEC: u64 = 10_000;

/// Callback trait implemented by the control plane to enforce tenant isolation, session validity,
/// ACLs, and cross-tenant bridges on every relayed WireGuard packet.
pub trait RelayAuthOracle: Send + Sync {
    fn can_relay(&self, src_wg_pubkey: &[u8; 32], dst_wg_pubkey: &[u8; 32]) -> bool;
}

/// Permissive oracle for standalone relay unit tests.
pub struct AllowAllOracle;
impl RelayAuthOracle for AllowAllOracle {
    fn can_relay(&self, _src: &[u8; 32], _dst: &[u8; 32]) -> bool {
        true
    }
}

struct PeerEntry {
    conn_id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Clone)]
pub struct WssRelayHub {
    peers: Arc<RwLock<HashMap<[u8; 32], PeerEntry>>>,
    next_conn_id: Arc<AtomicU64>,
    oracle: Arc<dyn RelayAuthOracle>,
}

impl WssRelayHub {
    pub fn new(oracle: Arc<dyn RelayAuthOracle>) -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            oracle,
        }
    }

    pub async fn active_peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Forcefully drops an active peer entry so revoked/rotated keys stop receiving traffic immediately.
    pub async fn disconnect_peer(&self, pubkey: &[u8; 32]) {
        self.peers.write().await.remove(pubkey);
    }

    /// Attempts to register a peer channel (exposed for unit tests of reconnect semantics).
    #[cfg(test)]
    pub(crate) async fn register_peer_for_test(
        &self,
        pubkey: [u8; 32],
        tx: mpsc::Sender<Vec<u8>>,
    ) -> u64 {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.peers
            .write()
            .await
            .insert(pubkey, PeerEntry { conn_id, tx });
        conn_id
    }

    #[cfg(test)]
    pub(crate) async fn unregister_if_match(&self, pubkey: &[u8; 32], conn_id: u64) -> bool {
        let mut map = self.peers.write().await;
        if map.get(pubkey).map(|e| e.conn_id) == Some(conn_id) {
            map.remove(pubkey);
            return true;
        }
        false
    }

    pub async fn handle_connection(&self, socket: WebSocket, src_pubkey: [u8; 32]) {
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);

        {
            let mut map = self.peers.write().await;
            map.insert(src_pubkey, PeerEntry { conn_id, tx });
        }

        let (writer_done_tx, mut writer_done_rx) = tokio::sync::oneshot::channel::<()>();
        let writer = tokio::spawn(async move {
            let mut ping_tick = interval(PEER_PING_INTERVAL);
            ping_tick.tick().await;
            loop {
                tokio::select! {
                    frame = rx.recv() => {
                        match frame {
                            Some(data) => {
                                if timeout(Duration::from_secs(10), ws_tx.send(Message::Binary(data)))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = ping_tick.tick() => {
                        if timeout(Duration::from_secs(10), ws_tx.send(Message::Ping(vec![])))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = writer_done_tx.send(());
        });

        let mut last_seen = Instant::now();
        let mut rate_window = Instant::now();
        let mut pkts_in_window = 0u64;
        let mut idle_tick = interval(Duration::from_secs(15));
        idle_tick.tick().await;

        loop {
            tokio::select! {
                _ = &mut writer_done_rx => {
                    break;
                }
                _ = idle_tick.tick() => {
                    if last_seen.elapsed() > PEER_IDLE_TIMEOUT {
                        debug!("Closing idle WSS relay peer");
                        break;
                    }
                }
                incoming = ws_rx.next() => {
                    match incoming {
                        Some(Ok(Message::Binary(mut data))) => {
                            last_seen = Instant::now();
                            // Minimum frame: [32-byte dest_pubkey][WireGuard payload >= 1 byte]
                            if data.len() < 33 || data.len() > 65_536 {
                                continue;
                            }
                            // Lightweight per-peer packet rate limit
                            if rate_window.elapsed() >= Duration::from_secs(1) {
                                rate_window = Instant::now();
                                pkts_in_window = 0;
                            }
                            pkts_in_window += 1;
                            if pkts_in_window > PEER_MAX_PKTS_PER_SEC {
                                continue;
                            }
                            let mut dst_pubkey = [0u8; 32];
                            dst_pubkey.copy_from_slice(&data[..32]);
                            if !self.oracle.can_relay(&src_pubkey, &dst_pubkey) {
                                debug!("Rejected unauthorized WSS relay packet");
                                continue;
                            }
                            let target_tx = {
                                let map = self.peers.read().await;
                                map.get(&dst_pubkey).map(|e| e.tx.clone())
                            };
                            if let Some(target) = target_tx {
                                // Zero-copy in-place header rewrite: [src_pubkey: 32B][encrypted_wg_payload]
                                data[..32].copy_from_slice(&src_pubkey);
                                match target.try_send(data) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        warn!("WSS relay target queue full; dropping frame");
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        debug!("WSS relay target channel closed; dropping frame");
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Ping(_))) => {
                            last_seen = Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }

        // Only remove our own connection entry so a concurrent reconnect is never evicted.
        {
            let mut map = self.peers.write().await;
            if map.get(&src_pubkey).map(|e| e.conn_id) == Some(conn_id) {
                map.remove(&src_pubkey);
            }
        }
        writer.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_wss_reconnect_does_not_evict_new_peer() {
        let hub = WssRelayHub::new(Arc::new(AllowAllOracle));
        let pk = [7u8; 32];
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);

        let c1 = hub.register_peer_for_test(pk, tx1).await;
        let c2 = hub.register_peer_for_test(pk, tx2).await;

        assert!(!hub.unregister_if_match(&pk, c1).await);
        assert_eq!(hub.active_peer_count().await, 1);
        assert!(hub.unregister_if_match(&pk, c2).await);
        assert_eq!(hub.active_peer_count().await, 0);
    }

    #[tokio::test]
    async fn test_wss_disconnect_peer() {
        let hub = WssRelayHub::new(Arc::new(AllowAllOracle));
        let pk = [9u8; 32];
        let (tx, _rx) = mpsc::channel(4);
        hub.register_peer_for_test(pk, tx).await;
        assert_eq!(hub.active_peer_count().await, 1);
        hub.disconnect_peer(&pk).await;
        assert_eq!(hub.active_peer_count().await, 0);
    }
}
