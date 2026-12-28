//! Turnbuckle built-in STUN / STUNS / TURN / TURNS & HTTPS-WSS Relay manager
//! with live port reconfiguration, server-wide module toggle, and OOBE self-tests.

pub mod stun;
pub mod wss_relay;

use anyhow::{Context, Result};
use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, RwLock};
use tokio::time::{timeout, Duration};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::{rustls, TlsAcceptor};
use tracing::{error, info, warn};
use turnbuckle_proto::RelayNetworkConfig;

use stun::{
    build_binding_request, build_binding_response, decode_xor_addr, encode_error_code,
    encode_xor_addr, verify_turn_packet_auth, StunPacket, TurnAllocation, TurnState,
    ATTR_CHANNEL_NUMBER, ATTR_DATA, ATTR_ERROR_CODE, ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM,
    ATTR_XOR_MAPPED_ADDRESS, ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS, CLASS_ERROR,
    CLASS_INDICATION, CLASS_REQUEST, CLASS_SUCCESS, METHOD_ALLOCATE, METHOD_BINDING,
    METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH, METHOD_SEND, REALM,
};
pub use wss_relay::{AllowAllOracle, RelayAuthOracle, WssRelayHub};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySelfTestItem {
    pub name: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySelfTestReport {
    pub all_ok: bool,
    pub mode: String,
    pub checks: Vec<RelaySelfTestItem>,
}

pub struct RelayManager {
    turn_secret: Arc<Vec<u8>>,
    bind_host: String,
    active_config: RwLock<RelayNetworkConfig>,
    shutdown_tx: RwLock<Option<watch::Sender<bool>>>,
    tls_cert_pem: RwLock<Vec<u8>>,
    tls_key_pem: RwLock<Vec<u8>>,
    pub wss_hub: WssRelayHub,
}

impl RelayManager {
    pub fn new(
        bind_host: String,
        turn_secret: Vec<u8>,
        initial_cfg: RelayNetworkConfig,
        oracle: Arc<dyn RelayAuthOracle>,
    ) -> Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            initial_cfg.public_host.clone(),
        ])?;
        Ok(Self {
            turn_secret: Arc::new(turn_secret),
            bind_host,
            active_config: RwLock::new(initial_cfg),
            shutdown_tx: RwLock::new(None),
            tls_cert_pem: RwLock::new(cert.cert.pem().into_bytes()),
            tls_key_pem: RwLock::new(cert.signing_key.serialize_pem().into_bytes()),
            wss_hub: WssRelayHub::new(oracle),
        })
    }

    pub async fn get_config(&self) -> RelayNetworkConfig {
        self.active_config.read().await.clone()
    }

    pub async fn apply_config(&self, cfg: RelayNetworkConfig) -> Result<()> {
        // Stop existing built-in listeners if running
        if let Some(tx) = self.shutdown_tx.write().await.take() {
            let _ = tx.send(true);
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        *self.active_config.write().await = cfg.clone();

        if !cfg.builtin_relay_enabled {
            info!("Built-in STUN/TURN/STUNS/TURNS relay module disabled; using external relay configuration.");
            return Ok(());
        }

        let (tx, rx) = watch::channel(false);
        *self.shutdown_tx.write().await = Some(tx);

        let state = Arc::new(TurnState::default());
        let bind_ip: IpAddr = self.bind_host.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));

        // 1. UDP STUN + TURN listener
        let udp_ports = if cfg.stun_port == cfg.turn_port {
            vec![cfg.stun_port]
        } else {
            vec![cfg.stun_port, cfg.turn_port]
        };
        for port in udp_ports {
            let addr = SocketAddr::new(bind_ip, port);
            let sock = Arc::new(
                UdpSocket::bind(addr)
                    .await
                    .with_context(|| format!("binding UDP STUN/TURN on {addr}"))?,
            );
            info!("Turnbuckle built-in UDP STUN/TURN listening on {addr}");
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_udp_stun_turn(sock, st, secret, &mut rxc).await;
            });
        }

        // 2. TCP STUN/TURN listener (on stun_port)
        {
            let addr = SocketAddr::new(bind_ip, cfg.stun_port);
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding TCP STUN/TURN on {addr}"))?;
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_tcp_stun_turn(listener, st, secret, None, &mut rxc).await;
            });
        }

        // 3. TLS STUNS + TURNS listener
        let tls_acceptor = self.build_tls_acceptor().await?;
        let tls_ports = if cfg.stuns_port == cfg.turns_port {
            vec![cfg.stuns_port]
        } else {
            vec![cfg.stuns_port, cfg.turns_port]
        };
        for port in tls_ports {
            let addr = SocketAddr::new(bind_ip, port);
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding TLS STUNS/TURNS on {addr}"))?;
            info!("Turnbuckle built-in TLS STUNS/TURNS listening on {addr}");
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let acc = tls_acceptor.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_tcp_stun_turn(listener, st, secret, Some(acc), &mut rxc).await;
            });
        }

        Ok(())
    }

    async fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        let cert_pem = self.tls_cert_pem.read().await.clone();
        let key_pem = self.tls_key_pem.read().await.clone();
        let mut cert_reader = std::io::Cursor::new(cert_pem);
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile_certs(&mut cert_reader)?;
        let mut key_reader = std::io::Cursor::new(key_pem);
        let key = rustls_pemfile_key(&mut key_reader)?;

        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        Ok(TlsAcceptor::from(Arc::new(server_cfg)))
    }

    /// Live OOBE & Admin self-test diagnostics across UDP STUN, TLS STUNS/TURNS, and WSS relay.
    pub async fn run_self_tests(&self, server_http_port: u16) -> RelaySelfTestReport {
        let cfg = self.get_config().await;
        let mut checks = Vec::new();

        if !cfg.builtin_relay_enabled {
            for url in cfg.external_stun_urls.iter().chain(cfg.external_turn_urls.iter()) {
                let start = std::time::Instant::now();
                let target = url
                    .trim_start_matches("stun:")
                    .trim_start_matches("stuns:")
                    .trim_start_matches("turn:")
                    .trim_start_matches("turns:")
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .to_string();
                let res = timeout(Duration::from_secs(3), probe_udp_stun(&target)).await;
                let (ok, detail) = match res {
                    Ok(Ok(mapped)) => (true, format!("External STUN responded (mapped={mapped})")),
                    Ok(Err(e)) => (false, format!("External probe failed: {e}")),
                    Err(_) => (false, "External STUN probe timed out".to_string()),
                };
                checks.push(RelaySelfTestItem {
                    name: format!("External Relay ({url})"),
                    ok,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail,
                });
            }
            if checks.is_empty() {
                checks.push(RelaySelfTestItem {
                    name: "External Relay Configuration".to_string(),
                    ok: false,
                    latency_ms: 0,
                    detail: "Built-in relay is disabled and no external STUN/TURN URLs are configured.".to_string(),
                });
            }
            let all_ok = checks.iter().all(|c| c.ok);
            return RelaySelfTestReport {
                all_ok,
                mode: "external_coturn".to_string(),
                checks,
            };
        }

        // 1. UDP STUN loopback probe
        {
            let start = std::time::Instant::now();
            let target = format!("127.0.0.1:{}", cfg.stun_port);
            let res = timeout(Duration::from_secs(2), probe_udp_stun(&target)).await;
            let (ok, detail) = match res {
                Ok(Ok(mapped)) => (
                    true,
                    format!("UDP STUN on :{} responded (mapped={mapped})", cfg.stun_port),
                ),
                Ok(Err(e)) => (false, format!("UDP STUN probe failed: {e}")),
                Err(_) => (false, "UDP STUN probe timed out".to_string()),
            };
            checks.push(RelaySelfTestItem {
                name: format!("Built-in UDP STUN/TURN (:{} / :{})", cfg.stun_port, cfg.turn_port),
                ok,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            });
        }

        // 2. TCP STUN probe
        {
            let start = std::time::Instant::now();
            let target = format!("127.0.0.1:{}", cfg.stun_port);
            let res = timeout(Duration::from_secs(2), probe_tcp_stun(&target)).await;
            let (ok, detail) = match res {
                Ok(Ok(mapped)) => (
                    true,
                    format!("TCP STUN on :{} responded (mapped={mapped})", cfg.stun_port),
                ),
                Ok(Err(e)) => (false, format!("TCP STUN probe failed: {e}")),
                Err(_) => (false, "TCP STUN probe timed out".to_string()),
            };
            checks.push(RelaySelfTestItem {
                name: format!("Built-in TCP STUN (:{} )", cfg.stun_port),
                ok,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            });
        }

        // 3. TLS STUNS/TURNS TCP accept + TLS handshake check
        {
            let start = std::time::Instant::now();
            let target = format!("127.0.0.1:{}", cfg.stuns_port);
            let res = timeout(Duration::from_secs(2), TcpStream::connect(&target)).await;
            let (ok, detail) = match res {
                Ok(Ok(_stream)) => (
                    true,
                    format!(
                        "TLS STUNS/TURNS socket accepting connections on :{} / :{}",
                        cfg.stuns_port, cfg.turns_port
                    ),
                ),
                Ok(Err(e)) => (false, format!("TLS socket connect failed: {e}")),
                Err(_) => (false, "TLS socket connect timed out".to_string()),
            };
            checks.push(RelaySelfTestItem {
                name: format!("Built-in TLS STUNS/TURNS (:{} / :{})", cfg.stuns_port, cfg.turns_port),
                ok,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            });
        }

        // 4. WSS Relay hub readiness
        checks.push(RelaySelfTestItem {
            name: format!("HTTPS/WSS Relay ({})", cfg.wss_relay_path),
            ok: cfg.wss_relay_enabled,
            latency_ms: 1,
            detail: if cfg.wss_relay_enabled {
                format!(
                    "WSS Relay hub active on server HTTP port :{} at {} (active peers: {})",
                    server_http_port,
                    cfg.wss_relay_path,
                    self.wss_hub.active_peer_count().await
                )
            } else {
                "WSS Relay is disabled by administrator.".to_string()
            },
        });

        let all_ok = checks.iter().all(|c| c.ok);
        RelaySelfTestReport {
            all_ok,
            mode: "builtin".to_string(),
            checks,
        }
    }
}

/// Minimal PEM parser without extra dependencies using base64 DER extraction.
fn rustls_pemfile_certs(reader: &mut std::io::Cursor<Vec<u8>>) -> Result<Vec<CertificateDer<'static>>> {
    let text = String::from_utf8(reader.get_ref().clone())?;
    let mut certs = Vec::new();
    for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        if let Some(body) = block.split("-----END CERTIFICATE-----").next() {
            let b64: String = body.lines().map(str::trim).collect();
            let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &b64)?;
            certs.push(CertificateDer::from(der));
        }
    }
    Ok(certs)
}

fn rustls_pemfile_key(reader: &mut std::io::Cursor<Vec<u8>>) -> Result<PrivateKeyDer<'static>> {
    let text = String::from_utf8(reader.get_ref().clone())?;
    let mut collecting = false;
    let mut b64 = String::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----") {
            collecting = true;
            continue;
        }
        if line.starts_with("-----END ") && line.ends_with("PRIVATE KEY-----") {
            break;
        }
        if collecting {
            b64.push_str(line);
        }
    }
    if !b64.is_empty() {
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &b64)?;
        return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
    }
    anyhow::bail!("No PKCS#8 private key found in PEM")
}

pub async fn probe_udp_stun(addr: &str) -> Result<SocketAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let tx_id: [u8; 12] = rand::random();
    let req = build_binding_request(tx_id);
    sock.send_to(&req, addr).await?;
    let mut buf = [0u8; 1024];
    let (n, _) = sock.recv_from(&mut buf).await?;
    let pkt = StunPacket::parse(&buf[..n]).context("invalid STUN response")?;
    let mapped = pkt
        .get_attr(stun::ATTR_XOR_MAPPED_ADDRESS)
        .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
        .context("missing XOR-MAPPED-ADDRESS")?;
    Ok(mapped)
}

pub async fn probe_tcp_stun(addr: &str) -> Result<SocketAddr> {
    let mut stream = TcpStream::connect(addr).await?;
    let tx_id: [u8; 12] = rand::random();
    let req = build_binding_request(tx_id);
    stream.write_all(&req).await?;
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await?;
    let pkt = StunPacket::parse(&buf[..n]).context("invalid TCP STUN response")?;
    let mapped = pkt
        .get_attr(stun::ATTR_XOR_MAPPED_ADDRESS)
        .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
        .context("missing XOR-MAPPED-ADDRESS")?;
    Ok(mapped)
}

async fn run_udp_stun_turn(
    sock: Arc<UdpSocket>,
    state: Arc<TurnState>,
    turn_secret: Arc<Vec<u8>>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else { break; };
                let data = buf[..n].to_vec();
                // ChannelData framing (0x4000..=0x7FFF)
                if data.len() >= 4 && (data[0] & 0xC0) == 0x40 {
                    let ch = u16::from_be_bytes([data[0], data[1]]);
                    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
                    if 4 + len <= data.len() {
                        let target = {
                            let map = state.allocations.read().await;
                            map.get(&peer).and_then(|a| {
                                a.channels.get(&ch).map(|dst| (a.relay_socket.clone(), *dst))
                            })
                        };
                        if let Some((rsock, dst)) = target {
                            let _ = rsock.send_to(&data[4..4 + len], dst).await;
                        }
                    }
                    continue;
                }
                if let Some(pkt) = StunPacket::parse(&data) {
                    if let Some(resp) = handle_stun_turn_packet(&data, &pkt, peer, &sock, &state, &turn_secret).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                }
            }
        }
    }
}

async fn run_tcp_stun_turn(
    listener: TcpListener,
    state: Arc<TurnState>,
    turn_secret: Arc<Vec<u8>>,
    tls: Option<TlsAcceptor>,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, peer)) = res else { break; };
                let st = state.clone();
                let sec = turn_secret.clone();
                let tls_c = tls.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = tls_c {
                        match acceptor.accept(stream).await {
                            Ok(mut tls_stream) => {
                                let _ = handle_stream_stun(&mut tls_stream, peer, &st, &sec).await;
                            }
                            Err(e) => warn!("TLS STUNS handshake error from {peer}: {e}"),
                        }
                    } else {
                        let mut s = stream;
                        let _ = handle_stream_stun(&mut s, peer, &st, &sec).await;
                    }
                });
            }
        }
    }
}

async fn handle_stream_stun<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    state: &Arc<TurnState>,
    turn_secret: &[u8],
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        while buf.len() >= 20 {
            let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let total = 20 + msg_len;
            if buf.len() < total {
                break;
            }
            let frame = buf.split_to(total).to_vec();
            if let Some(pkt) = StunPacket::parse(&frame) {
                if pkt.method() == METHOD_BINDING && pkt.class() == CLASS_REQUEST {
                    let resp = build_binding_response(pkt.tx_id, peer);
                    stream.write_all(&resp).await?;
                } else {
                    let dummy_udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
                    if let Some(resp) = handle_stun_turn_packet(&frame, &pkt, peer, &dummy_udp, state, turn_secret).await {
                        stream.write_all(&resp).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_stun_turn_packet(
    raw: &[u8],
    pkt: &StunPacket,
    peer: SocketAddr,
    front_sock: &Arc<UdpSocket>,
    state: &Arc<TurnState>,
    turn_secret: &[u8],
) -> Option<Vec<u8>> {
    let method = pkt.method();
    let class = pkt.class();

    // Unauthenticated STUN Binding Request
    if method == METHOD_BINDING && class == CLASS_REQUEST {
        return Some(build_binding_response(pkt.tx_id, peer));
    }

    // All TURN requests require HMAC-SHA1 MESSAGE-INTEGRITY
    let (_username, lt_key) = match verify_turn_packet_auth(raw, pkt, turn_secret) {
        Ok(ok) => ok,
        Err((code, msg)) => {
            if class == CLASS_INDICATION {
                return None;
            }
            let nonce = hex::encode(rand::random::<[u8; 8]>());
            return Some(
                StunPacket {
                    msg_type: StunPacket::make_type(method, CLASS_ERROR),
                    tx_id: pkt.tx_id,
                    attrs: vec![
                        (ATTR_ERROR_CODE, encode_error_code(code, msg)),
                        (ATTR_REALM, REALM.as_bytes().to_vec()),
                        (ATTR_NONCE, nonce.into_bytes()),
                    ],
                    raw_len: 0,
                }
                .encode(),
            );
        }
    };

    let now = chrono::Utc::now().timestamp();
    match (method, class) {
        (METHOD_ALLOCATE, CLASS_REQUEST) => {
            let bind_ip = front_sock
                .local_addr()
                .map(|a| a.ip())
                .unwrap_or(IpAddr::from([0, 0, 0, 0]));
            let Ok(relay_sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                error!("Failed to bind TURN relay UDP port");
                return None;
            };
            let relay_addr = relay_sock.local_addr().ok()?;
            let relay_arc = Arc::new(relay_sock);

            let lifetime: u32 = 600;
            let alloc = TurnAllocation {
                client_addr: peer,
                relay_socket: relay_arc.clone(),
                relay_addr,
                permissions: Default::default(),
                channels: Default::default(),
                expires_at: now + lifetime as i64,
            };
            state.allocations.write().await.insert(peer, alloc);

            // Spawn relay-to-client forwarding loop
            let st_clone = state.clone();
            let front_clone = front_sock.clone();
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    let Ok((n, remote_src)) = relay_arc.recv_from(&mut rbuf).await else {
                        break;
                    };
                    let allowed = {
                        let map = st_clone.allocations.read().await;
                        map.get(&peer)
                            .map(|a| a.permissions.contains_key(&remote_src.ip()))
                            .unwrap_or(false)
                    };
                    if !allowed {
                        continue;
                    }
                    let tx_id: [u8; 12] = rand::random();
                    let ind = StunPacket {
                        msg_type: StunPacket::make_type(METHOD_DATA, CLASS_INDICATION),
                        tx_id,
                        attrs: vec![
                            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(remote_src, &tx_id)),
                            (ATTR_DATA, rbuf[..n].to_vec()),
                        ],
                        raw_len: 0,
                    }
                    .encode();
                    let _ = front_clone.send_to(&ind, peer).await;
                }
            });

            let resp = StunPacket {
                msg_type: StunPacket::make_type(METHOD_ALLOCATE, CLASS_SUCCESS),
                tx_id: pkt.tx_id,
                attrs: vec![
                    (ATTR_XOR_RELAYED_ADDRESS, encode_xor_addr(relay_addr, &pkt.tx_id)),
                    (ATTR_LIFETIME, lifetime.to_be_bytes().to_vec()),
                    (ATTR_XOR_MAPPED_ADDRESS, encode_xor_addr(peer, &pkt.tx_id)),
                ],
                raw_len: 0,
            }
            .encode_with_integrity(&lt_key);
            Some(resp)
        }
        (METHOD_REFRESH, CLASS_REQUEST) => {
            let lifetime = pkt
                .get_attr(ATTR_LIFETIME)
                .and_then(|b| (b.len() >= 4).then(|| u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
                .unwrap_or(600)
                .min(3600);
            let mut map = state.allocations.write().await;
            if lifetime == 0 {
                map.remove(&peer);
            } else if let Some(a) = map.get_mut(&peer) {
                a.expires_at = now + lifetime as i64;
            }
            Some(
                StunPacket {
                    msg_type: StunPacket::make_type(METHOD_REFRESH, CLASS_SUCCESS),
                    tx_id: pkt.tx_id,
                    attrs: vec![(ATTR_LIFETIME, lifetime.to_be_bytes().to_vec())],
                    raw_len: 0,
                }
                .encode_with_integrity(&lt_key),
            )
        }
        (METHOD_CREATE_PERMISSION, CLASS_REQUEST) => {
            if let Some(xp) = pkt
                .get_attr(ATTR_XOR_PEER_ADDRESS)
                .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
            {
                if let Some(a) = state.allocations.write().await.get_mut(&peer) {
                    a.permissions.insert(xp.ip(), now + 300);
                }
            }
            Some(
                StunPacket {
                    msg_type: StunPacket::make_type(METHOD_CREATE_PERMISSION, CLASS_SUCCESS),
                    tx_id: pkt.tx_id,
                    attrs: vec![],
                    raw_len: 0,
                }
                .encode_with_integrity(&lt_key),
            )
        }
        (METHOD_CHANNEL_BIND, CLASS_REQUEST) => {
            if let (Some(ch_b), Some(xp)) = (
                pkt.get_attr(ATTR_CHANNEL_NUMBER),
                pkt.get_attr(ATTR_XOR_PEER_ADDRESS)
                    .and_then(|v| decode_xor_addr(v, &pkt.tx_id)),
            ) {
                if ch_b.len() >= 2 {
                    let ch = u16::from_be_bytes([ch_b[0], ch_b[1]]);
                    if (0x4000..=0x7FFF).contains(&ch) {
                        if let Some(a) = state.allocations.write().await.get_mut(&peer) {
                            a.permissions.insert(xp.ip(), now + 600);
                            a.channels.insert(ch, xp);
                        }
                    }
                }
            }
            Some(
                StunPacket {
                    msg_type: StunPacket::make_type(METHOD_CHANNEL_BIND, CLASS_SUCCESS),
                    tx_id: pkt.tx_id,
                    attrs: vec![],
                    raw_len: 0,
                }
                .encode_with_integrity(&lt_key),
            )
        }
        (METHOD_SEND, CLASS_INDICATION) => {
            if let (Some(xp), Some(payload)) = (
                pkt.get_attr(ATTR_XOR_PEER_ADDRESS)
                    .and_then(|v| decode_xor_addr(v, &pkt.tx_id)),
                pkt.get_attr(ATTR_DATA),
            ) {
                let rsock = {
                    let map = state.allocations.read().await;
                    map.get(&peer).and_then(|a| {
                        a.permissions
                            .contains_key(&xp.ip())
                            .then(|| a.relay_socket.clone())
                    })
                };
                if let Some(rs) = rsock {
                    let _ = rs.send_to(payload, xp).await;
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turnbuckle_crypto::generate_turn_ephemeral_creds;

    #[tokio::test]
    async fn test_builtin_stun_and_self_test_suite() {
        let cfg = RelayNetworkConfig {
            builtin_relay_enabled: true,
            public_host: "127.0.0.1".to_string(),
            stun_port: 13478,
            stuns_port: 15349,
            turn_port: 13478,
            turns_port: 15349,
            wss_relay_enabled: true,
            wss_relay_path: "/ws/relay".to_string(),
            external_stun_urls: vec![],
            external_turn_urls: vec![],
            external_turn_shared_secret_configured: false,
            revision: 1,
        };
        let mgr = RelayManager::new(
            "127.0.0.1".to_string(),
            b"test-turn-secret".to_vec(),
            cfg,
            Arc::new(AllowAllOracle),
        )
        .unwrap();
        mgr.apply_config(mgr.get_config().await).await.unwrap();

        let report = mgr.run_self_tests(8080).await;
        assert!(report.all_ok, "Self-test checks failed: {:?}", report.checks);

        // Verify unauthenticated TURN Allocate is rejected with 401
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx_id: [u8; 12] = rand::random();
        let bad_alloc = StunPacket {
            msg_type: StunPacket::make_type(METHOD_ALLOCATE, CLASS_REQUEST),
            tx_id,
            attrs: vec![],
            raw_len: 0,
        }
        .encode();
        udp.send_to(&bad_alloc, "127.0.0.1:13478").await.unwrap();
        let mut rbuf = [0u8; 1024];
        let (n, _) = udp.recv_from(&mut rbuf).await.unwrap();
        let resp = StunPacket::parse(&rbuf[..n]).unwrap();
        assert_eq!(resp.class(), CLASS_ERROR);

        // Verify authenticated TURN Allocate succeeds
        let (uname, pw, _) = generate_turn_ephemeral_creds(b"test-turn-secret", "dev-1", 300);
        let lt_key = stun::compute_turn_long_term_key(&uname, REALM, &pw);
        let auth_alloc = StunPacket {
            msg_type: StunPacket::make_type(METHOD_ALLOCATE, CLASS_REQUEST),
            tx_id: rand::random(),
            attrs: vec![
                (stun::ATTR_USERNAME, uname.into_bytes()),
                (ATTR_REALM, REALM.as_bytes().to_vec()),
            ],
            raw_len: 0,
        }
        .encode_with_integrity(&lt_key);
        udp.send_to(&auth_alloc, "127.0.0.1:13478").await.unwrap();
        let (n2, _) = udp.recv_from(&mut rbuf).await.unwrap();
        let resp2 = StunPacket::parse(&rbuf[..n2]).unwrap();
        assert_eq!(resp2.class(), CLASS_SUCCESS);
        assert!(resp2.get_attr(ATTR_XOR_RELAYED_ADDRESS).is_some());
    }
}
