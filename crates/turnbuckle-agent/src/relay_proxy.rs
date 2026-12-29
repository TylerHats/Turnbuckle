//! Agent-side WSS Relay data-plane UDP forwarder (`/ws/relay`).
//! Bridges local WireGuard UDP peers through Turnbuckle's authenticated HTTPS/WSS relay
//! using `[peer_pubkey: 32B][encrypted_wireguard_payload]` binary framing.

use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, RwLock};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

pub const PUBKEY_LEN: usize = 32;
pub const MAX_RELAY_FRAME: usize = 65_536;

/// Packs an outbound relay frame: `[dst_pubkey: 32B][wg_payload]`.
#[allow(dead_code)]
pub fn pack_relay_frame(dst_pubkey: &[u8; PUBKEY_LEN], payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() || PUBKEY_LEN + payload.len() > MAX_RELAY_FRAME {
        return None;
    }
    let mut out = Vec::with_capacity(PUBKEY_LEN + payload.len());
    out.extend_from_slice(dst_pubkey);
    out.extend_from_slice(payload);
    Some(out)
}

/// Unpacks an inbound relay frame into `(src_pubkey, wg_payload)`.
#[allow(dead_code)]
pub fn unpack_relay_frame(frame: &[u8]) -> Option<([u8; PUBKEY_LEN], &[u8])> {
    if frame.len() < PUBKEY_LEN + 1 || frame.len() > MAX_RELAY_FRAME {
        return None;
    }
    let mut src = [0u8; PUBKEY_LEN];
    src.copy_from_slice(&frame[..PUBKEY_LEN]);
    Some((src, &frame[PUBKEY_LEN..]))
}

#[derive(Clone)]
pub struct RelayPeerSlot {
    pub pubkey: [u8; PUBKEY_LEN],
    pub local_listen_addr: SocketAddr,
    sock: Arc<UdpSocket>,
}

/// Manages a live WSS relay session and per-peer loopback UDP sockets.
#[derive(Clone)]
pub struct WssRelayProxy {
    connected: Arc<AtomicBool>,
    relayed_packets: Arc<AtomicU64>,
    peers: Arc<RwLock<HashMap<[u8; PUBKEY_LEN], RelayPeerSlot>>>,
    stop_tx: Arc<RwLock<Option<watch::Sender<bool>>>>,
}

impl Default for WssRelayProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl WssRelayProxy {
    pub fn new() -> Self {
        Self {
            connected: Arc::new(AtomicBool::new(false)),
            relayed_packets: Arc::new(AtomicU64::new(0)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            stop_tx: Arc::new(RwLock::new(None)),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn relayed_packet_count(&self) -> u64 {
        self.relayed_packets.load(Ordering::Relaxed)
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.write().await.take() {
            let _ = tx.send(true);
        }
        self.connected.store(false, Ordering::Relaxed);
        self.peers.write().await.clear();
    }

    /// Ensures a loopback UDP proxy socket exists for `peer_pubkey_b64` and returns its local endpoint.
    #[allow(dead_code)]
    pub async fn ensure_peer_endpoint(&self, peer_pubkey_b64: &str) -> Result<SocketAddr> {
        let raw = B64.decode(peer_pubkey_b64.trim())?;
        let Ok(pubkey) = <[u8; PUBKEY_LEN]>::try_from(raw.as_slice()) else {
            bail!("Invalid peer WireGuard public key length");
        };
        if let Some(existing) = self.peers.read().await.get(&pubkey) {
            return Ok(existing.local_listen_addr);
        }
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let addr = sock.local_addr()?;
        self.peers.write().await.insert(
            pubkey,
            RelayPeerSlot {
                pubkey,
                local_listen_addr: addr,
                sock,
            },
        );
        Ok(addr)
    }

    /// Connects to the control plane `/ws/relay` endpoint and forwards packets bidirectionally.
    #[allow(dead_code)]
    pub async fn start_session(
        &self,
        relay_ws_url: String,
        wg_local_addr: SocketAddr,
    ) -> Result<()> {
        if let Some(tx) = self.stop_tx.write().await.take() {
            let _ = tx.send(true);
        }
        self.connected.store(false, Ordering::Relaxed);
        let (ws_stream, _) = tokio_tungstenite::connect_async(&relay_ws_url).await?;
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.stop_tx.write().await = Some(stop_tx);
        self.connected.store(true, Ordering::Relaxed);
        info!("WSS relay data-plane proxy connected");

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let connected_flag = self.connected.clone();
        let pkt_counter = self.relayed_packets.clone();
        let peers_map = self.peers.clone();

        // Spawn reader tasks for currently registered peer loopback sockets
        let initial_slots: Vec<RelayPeerSlot> = peers_map.read().await.values().cloned().collect();
        for slot in initial_slots {
            let tx = outbound_tx.clone();
            let mut rxc = stop_rx.clone();
            let pk = slot.pubkey;
            let sock = slot.sock.clone();
            let counter = pkt_counter.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_RELAY_FRAME];
                loop {
                    tokio::select! {
                        _ = rxc.changed() => {
                            if *rxc.borrow() { break; }
                        }
                        res = sock.recv_from(&mut buf) => {
                            match res {
                                Ok((n, _)) => {
                                    if let Some(frame) = pack_relay_frame(&pk, &buf[..n]) {
                                        counter.fetch_add(1, Ordering::Relaxed);
                                        if tx.try_send(frame).is_err() {
                                            debug!("WSS relay outbound queue full; dropping packet");
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!("WSS relay peer UDP recv error: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    out = outbound_rx.recv() => {
                        match out {
                            Some(frame) => {
                                if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    incoming = ws_rx.next() => {
                        match incoming {
                            Some(Ok(Message::Binary(data))) => {
                                if let Some((src_pk, payload)) = unpack_relay_frame(&data) {
                                    let slot = peers_map.read().await.get(&src_pk).cloned();
                                    if let Some(s) = slot {
                                        pkt_counter.fetch_add(1, Ordering::Relaxed);
                                        let _ = s.sock.send_to(payload, wg_local_addr).await;
                                    }
                                }
                            }
                            Some(Ok(Message::Close(_))) | None => break,
                            Some(Err(e)) => {
                                warn!("WSS relay receive error: {e}");
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            connected_flag.store(false, Ordering::Relaxed);
            debug!("WSS relay data-plane proxy disconnected");
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relay_frame_pack_unpack() {
        let pk = [42u8; PUBKEY_LEN];
        let payload = b"encrypted-wg-bytes";
        let frame = pack_relay_frame(&pk, payload).expect("pack should succeed");
        assert_eq!(frame.len(), PUBKEY_LEN + payload.len());
        let (decoded_pk, decoded_payload) = unpack_relay_frame(&frame).expect("unpack should succeed");
        assert_eq!(decoded_pk, pk);
        assert_eq!(decoded_payload, payload);

        assert!(pack_relay_frame(&pk, &[]).is_none());
        assert!(unpack_relay_frame(&[0u8; PUBKEY_LEN]).is_none());
    }

    #[tokio::test]
    async fn test_peer_endpoint_registration() {
        let proxy = WssRelayProxy::new();
        let pk = B64.encode([7u8; PUBKEY_LEN]);
        let a1 = proxy.ensure_peer_endpoint(&pk).await.unwrap();
        let a2 = proxy.ensure_peer_endpoint(&pk).await.unwrap();
        assert_eq!(a1, a2);
        assert!(a1.ip().is_loopback());
        proxy.stop().await;
    }
}
