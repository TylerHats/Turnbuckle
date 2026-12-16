//! DERP-style encrypted WireGuard packet relay over HTTPS/WSS (`/ws/relay`).
//! Zero open forwarding: every relayed packet requires an authenticated device ticket AND
//! real-time peer-authorization confirmation from the control plane's PeerAuthorizationOracle.

use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, warn};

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

#[derive(Clone)]
pub struct WssRelayHub {
    peers: Arc<RwLock<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>,
    oracle: Arc<dyn RelayAuthOracle>,
}

impl WssRelayHub {
    pub fn new(oracle: Arc<dyn RelayAuthOracle>) -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            oracle,
        }
    }

    pub async fn active_peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    pub async fn handle_connection(&self, socket: WebSocket, src_pubkey: [u8; 32]) {
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);

        {
            let mut map = self.peers.write().await;
            map.insert(src_pubkey, tx);
        }

        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if ws_tx.send(Message::Binary(frame)).await.is_err() {
                    break;
                }
            }
        });

        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => {
                    // Minimum frame: [32-byte dest_pubkey][WireGuard payload >= 1 byte]
                    if data.len() < 33 || data.len() > 65_536 {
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
                        map.get(&dst_pubkey).cloned()
                    };
                    if let Some(target) = target_tx {
                        // Rewrite header to [src_pubkey: 32B][encrypted_wg_payload]
                        let mut out = Vec::with_capacity(data.len());
                        out.extend_from_slice(&src_pubkey);
                        out.extend_from_slice(&data[32..]);
                        if target.try_send(out).is_err() {
                            warn!("WSS relay target queue full; dropping frame");
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }

        {
            let mut map = self.peers.write().await;
            map.remove(&src_pubkey);
        }
        writer.abort();
    }
}
