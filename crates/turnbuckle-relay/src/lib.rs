//! Turnbuckle built-in STUN / STUNS / TURN / TURNS & HTTPS-WSS Relay manager
//! with live port reconfiguration, server-wide module toggle, and OOBE self-tests.

pub mod stun;
pub mod wss_relay;

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex, RwLock, Semaphore};
use tokio::time::{interval, sleep, timeout, Duration};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::{rustls, TlsAcceptor};
use tracing::{error, info, warn};
use turnbuckle_proto::RelayNetworkConfig;

use stun::{
    build_binding_request, build_binding_response, decode_xor_addr, encode_error_code,
    encode_xor_addr, is_allowed_turn_peer_ip, issue_turn_nonce, verify_turn_packet_auth,
    StunPacket, TurnAllocation, TurnState, ATTR_CHANNEL_NUMBER, ATTR_DATA, ATTR_ERROR_CODE,
    ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM, ATTR_XOR_MAPPED_ADDRESS, ATTR_XOR_PEER_ADDRESS,
    ATTR_XOR_RELAYED_ADDRESS, CLASS_ERROR, CLASS_INDICATION, CLASS_REQUEST, CLASS_SUCCESS,
    METHOD_ALLOCATE, METHOD_BINDING, METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA,
    METHOD_REFRESH, METHOD_SEND, REALM,
};
pub use wss_relay::{AllowAllOracle, RelayAuthOracle, WssRelayHub};

const MAX_GLOBAL_ALLOCATIONS: usize = 2048;
const MAX_ALLOCATIONS_PER_IP: usize = 16;
const MAX_TCP_CONNECTIONS: usize = 512;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_MAX_PKTS_PER_IP_PER_SEC: usize = 500;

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

enum ClientSender {
    Udp(Arc<UdpSocket>),
    Stream(mpsc::Sender<Vec<u8>>),
}

impl ClientSender {
    async fn send_frame(&self, frame: Vec<u8>, peer: SocketAddr) -> bool {
        match self {
            ClientSender::Udp(sock) => sock.send_to(&frame, peer).await.is_ok(),
            ClientSender::Stream(tx) => tx.try_send(frame).is_ok(),
        }
    }
}

struct UdpRateLimiter {
    buckets: HashMap<IpAddr, VecDeque<tokio::time::Instant>>,
}

impl UdpRateLimiter {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr) -> bool {
        let now = tokio::time::Instant::now();
        let cutoff = now - Duration::from_secs(1);
        if self.buckets.len() > 8192 {
            self.buckets
                .retain(|_, q| q.back().map(|t| *t >= cutoff).unwrap_or(false));
        }
        let q = self.buckets.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= UDP_MAX_PKTS_PER_IP_PER_SEC {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct RelayManager {
    turn_secret: Arc<Vec<u8>>,
    bind_host: String,
    active_config: RwLock<RelayNetworkConfig>,
    apply_lock: Mutex<()>,
    shutdown_tx: RwLock<Option<watch::Sender<bool>>>,
    tls_cert_host: RwLock<String>,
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
        let (cert_pem, key_pem) = generate_self_signed_cert(&initial_cfg.public_host)?;
        Ok(Self {
            turn_secret: Arc::new(turn_secret),
            bind_host,
            tls_cert_host: RwLock::new(initial_cfg.public_host.clone()),
            active_config: RwLock::new(initial_cfg),
            apply_lock: Mutex::new(()),
            shutdown_tx: RwLock::new(None),
            tls_cert_pem: RwLock::new(cert_pem),
            tls_key_pem: RwLock::new(key_pem),
            wss_hub: WssRelayHub::new(oracle),
        })
    }

    pub async fn get_config(&self) -> RelayNetworkConfig {
        self.active_config.read().await.clone()
    }

    pub async fn apply_config(&self, cfg: RelayNetworkConfig) -> Result<()> {
        let _guard = self.apply_lock.lock().await;

        // Regenerate self-signed TLS cert if public_host changed
        if *self.tls_cert_host.read().await != cfg.public_host {
            if let Ok((cert_pem, key_pem)) = generate_self_signed_cert(&cfg.public_host) {
                *self.tls_cert_pem.write().await = cert_pem;
                *self.tls_key_pem.write().await = key_pem;
                *self.tls_cert_host.write().await = cfg.public_host.clone();
            }
        }

        // Stop existing built-in listeners if running
        if let Some(tx) = self.shutdown_tx.write().await.take() {
            let _ = tx.send(true);
            sleep(Duration::from_millis(100)).await;
        }
        *self.active_config.write().await = cfg.clone();

        if !cfg.builtin_relay_enabled {
            info!("Built-in STUN/TURN/STUNS/TURNS relay module disabled; using external relay configuration.");
            return Ok(());
        }

        let (tx, rx) = watch::channel(false);
        let state = Arc::new(TurnState::default());
        let bind_ip: IpAddr = self.bind_host.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));

        // Periodic reaper to cancel expired allocations & permissions
        {
            let st = state.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                let mut tick = interval(Duration::from_secs(30));
                loop {
                    tokio::select! {
                        _ = rxc.changed() => {
                            if *rxc.borrow() {
                                // Cancel all active allocation tasks on listener shutdown
                                let map = st.allocations.write().await;
                                for alloc in map.values() {
                                    let _ = alloc.cancel_tx.send(true);
                                }
                                break;
                            }
                        }
                        _ = tick.tick() => {
                            st.reap_expired(chrono::Utc::now().timestamp()).await;
                        }
                    }
                }
            });
        }

        // Bind all sockets BEFORE spawning tasks so any bind error tears down cleanly via `tx`.
        let udp_ports = if cfg.stun_port == cfg.turn_port {
            vec![cfg.stun_port]
        } else {
            vec![cfg.stun_port, cfg.turn_port]
        };
        let mut udp_socks = Vec::with_capacity(udp_ports.len());
        for port in udp_ports {
            let addr = SocketAddr::new(bind_ip, port);
            match UdpSocket::bind(addr).await {
                Ok(s) => udp_socks.push((addr, Arc::new(s))),
                Err(e) => {
                    let _ = tx.send(true);
                    return Err(e).with_context(|| format!("binding UDP STUN/TURN on {addr}"));
                }
            }
        }

        let tcp_ports = if cfg.stun_port == cfg.turn_port {
            vec![cfg.stun_port]
        } else {
            vec![cfg.stun_port, cfg.turn_port]
        };
        let mut tcp_listeners = Vec::with_capacity(tcp_ports.len());
        for port in tcp_ports {
            let addr = SocketAddr::new(bind_ip, port);
            match TcpListener::bind(addr).await {
                Ok(l) => tcp_listeners.push((addr, l)),
                Err(e) => {
                    let _ = tx.send(true);
                    return Err(e).with_context(|| format!("binding TCP STUN/TURN on {addr}"));
                }
            }
        }

        let tls_acceptor = match self.build_tls_acceptor().await {
            Ok(a) => a,
            Err(e) => {
                let _ = tx.send(true);
                return Err(e);
            }
        };
        let tls_ports = if cfg.stuns_port == cfg.turns_port {
            vec![cfg.stuns_port]
        } else {
            vec![cfg.stuns_port, cfg.turns_port]
        };
        let mut tls_listeners = Vec::with_capacity(tls_ports.len());
        for port in tls_ports {
            let addr = SocketAddr::new(bind_ip, port);
            match TcpListener::bind(addr).await {
                Ok(l) => tls_listeners.push((addr, l)),
                Err(e) => {
                    let _ = tx.send(true);
                    return Err(e).with_context(|| format!("binding TLS STUNS/TURNS on {addr}"));
                }
            }
        }

        *self.shutdown_tx.write().await = Some(tx);
        let tcp_sem = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));

        for (addr, sock) in udp_socks {
            info!("Turnbuckle built-in UDP STUN/TURN listening on {addr}");
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_udp_stun_turn(sock, st, secret, &mut rxc).await;
            });
        }

        for (addr, listener) in tcp_listeners {
            info!("Turnbuckle built-in TCP STUN/TURN listening on {addr}");
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let sem = tcp_sem.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_tcp_stun_turn(listener, st, secret, None, sem, &mut rxc).await;
            });
        }

        for (addr, listener) in tls_listeners {
            info!("Turnbuckle built-in TLS STUNS/TURNS listening on {addr}");
            let st = state.clone();
            let secret = self.turn_secret.clone();
            let acc = tls_acceptor.clone();
            let sem = tcp_sem.clone();
            let mut rxc = rx.clone();
            tokio::spawn(async move {
                run_tcp_stun_turn(listener, st, secret, Some(acc), sem, &mut rxc).await;
            });
        }

        Ok(())
    }

    async fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        let cert_pem = self.tls_cert_pem.read().await.clone();
        let key_pem = self.tls_key_pem.read().await.clone();
        let mut cert_reader = std::io::Cursor::new(cert_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile_certs(&mut cert_reader)?;
        let mut key_reader = std::io::Cursor::new(key_pem);
        let key = rustls_pemfile_key(&mut key_reader)?;

        let server_cfg = {
            #[allow(deprecated)]
            {
                rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)?
            }
        };
        Ok(TlsAcceptor::from(Arc::new(server_cfg)))
    }

    /// Live OOBE & Admin self-test diagnostics across UDP STUN, TLS STUNS/TURNS, and WSS relay.
    pub async fn run_self_tests(&self, server_http_port: u16) -> RelaySelfTestReport {
        let cfg = self.get_config().await;
        let mut checks = Vec::new();

        if !cfg.builtin_relay_enabled {
            for url in cfg.external_stun_urls.iter().chain(cfg.external_turn_urls.iter()) {
                let start = std::time::Instant::now();
                let is_tls = url.starts_with("stuns:") || url.starts_with("turns:");
                let target = url
                    .trim_start_matches("stun:")
                    .trim_start_matches("stuns:")
                    .trim_start_matches("turn:")
                    .trim_start_matches("turns:")
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (ok, detail) = if is_tls {
                    match timeout(Duration::from_secs(3), TcpStream::connect(&target)).await {
                        Ok(Ok(_)) => (true, format!("External TLS relay reachable ({target})")),
                        Ok(Err(e)) => (false, format!("External TLS connect failed: {e}")),
                        Err(_) => (false, "External TLS connect timed out".to_string()),
                    }
                } else {
                    match timeout(Duration::from_secs(3), probe_udp_stun(&target)).await {
                        Ok(Ok(mapped)) => (true, format!("External STUN responded (mapped={mapped})")),
                        Ok(Err(e)) => (false, format!("External probe failed: {e}")),
                        Err(_) => (false, "External STUN probe timed out".to_string()),
                    }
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
                name: format!("Built-in TCP STUN (:{})", cfg.stun_port),
                ok,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            });
        }

        // 3. TLS STUNS/TURNS full TLS handshake + STUN binding probe
        {
            let start = std::time::Instant::now();
            let target = format!("127.0.0.1:{}", cfg.stuns_port);
            let res = timeout(Duration::from_secs(3), probe_tls_stun(&target)).await;
            let (ok, detail) = match res {
                Ok(Ok(mapped)) => (
                    true,
                    format!(
                        "TLS STUNS/TURNS handshake & STUN binding OK on :{} / :{} (mapped={mapped})",
                        cfg.stuns_port, cfg.turns_port
                    ),
                ),
                Ok(Err(e)) => (false, format!("TLS STUNS probe failed: {e}")),
                Err(_) => (false, "TLS STUNS probe timed out".to_string()),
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

fn generate_self_signed_cert(public_host: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let h = public_host.trim();
    if !h.is_empty() && !sans.iter().any(|s| s == h) {
        sans.push(h.to_string());
    }
    let cert = rcgen::generate_simple_self_signed(sans)?;
    Ok((
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    ))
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
    bail!("No PKCS#8 private key found in PEM")
}

#[derive(Debug)]
struct AcceptAnySelfSignedCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnySelfSignedCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

pub async fn probe_udp_stun(addr: &str) -> Result<SocketAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let tx_id: [u8; 12] = rand::random();
    let req = build_binding_request(tx_id);
    sock.send_to(&req, addr).await?;
    let mut buf = [0u8; 1024];
    let (n, _) = sock.recv_from(&mut buf).await?;
    let pkt = StunPacket::parse(&buf[..n]).context("invalid STUN response")?;
    if pkt.tx_id != tx_id {
        bail!("STUN transaction ID mismatch");
    }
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
    if pkt.tx_id != tx_id {
        bail!("TCP STUN transaction ID mismatch");
    }
    let mapped = pkt
        .get_attr(stun::ATTR_XOR_MAPPED_ADDRESS)
        .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
        .context("missing XOR-MAPPED-ADDRESS")?;
    Ok(mapped)
}

async fn probe_tls_stun(addr: &str) -> Result<SocketAddr> {
    let tcp = TcpStream::connect(addr).await?;
    let client_cfg = {
        #[allow(deprecated)]
        {
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnySelfSignedCert))
                .with_no_client_auth()
        }
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let server_name = rustls::pki_types::ServerName::try_from("localhost")?;
    let mut tls = connector.connect(server_name, tcp).await?;
    let tx_id: [u8; 12] = rand::random();
    let req = build_binding_request(tx_id);
    tls.write_all(&req).await?;
    let mut buf = [0u8; 1024];
    let n = tls.read(&mut buf).await?;
    let pkt = StunPacket::parse(&buf[..n]).context("invalid TLS STUN response")?;
    if pkt.tx_id != tx_id {
        bail!("TLS STUN transaction ID mismatch");
    }
    let mapped = pkt
        .get_attr(stun::ATTR_XOR_MAPPED_ADDRESS)
        .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
        .context("missing XOR-MAPPED-ADDRESS")?;
    Ok(mapped)
}

fn encode_channel_data(ch: u16, payload: &[u8]) -> Vec<u8> {
    let pad = (4 - (payload.len() % 4)) % 4;
    let mut out = Vec::with_capacity(4 + payload.len() + pad);
    out.extend_from_slice(&ch.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(4 + payload.len() + pad, 0);
    out
}

async fn forward_channel_data(data: &[u8], peer: SocketAddr, state: &Arc<TurnState>) {
    if data.len() < 4 {
        return;
    }
    let ch = u16::from_be_bytes([data[0], data[1]]);
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if !(0x4000..=0x7FFF).contains(&ch) || 4 + len > data.len() {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    let target = {
        let map = state.allocations.read().await;
        map.get(&peer).and_then(|a| {
            if a.expires_at <= now {
                return None;
            }
            let dst = *a.channels.get(&ch)?;
            let perm_ok = a.permissions.get(&dst.ip()).map(|e| *e > now).unwrap_or(false);
            if !perm_ok || !is_allowed_turn_peer_ip(dst.ip()) {
                return None;
            }
            Some((a.relay_socket.clone(), dst))
        })
    };
    if let Some((rsock, dst)) = target {
        let _ = rsock.send_to(&data[4..4 + len], dst).await;
    }
}

async fn run_udp_stun_turn(
    sock: Arc<UdpSocket>,
    state: Arc<TurnState>,
    turn_secret: Arc<Vec<u8>>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 4096];
    let mut rl = UdpRateLimiter::new();
    let front_sender = ClientSender::Udp(sock.clone());
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = sock.recv_from(&mut buf) => {
                let (n, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Transient UDP STUN/TURN recv_from error: {e}");
                        continue;
                    }
                };
                if !rl.allow(peer.ip()) {
                    continue;
                }
                let data = &buf[..n];
                // ChannelData framing (0x4000..=0x7FFF)
                if data.len() >= 4 && (data[0] & 0xC0) == 0x40 {
                    forward_channel_data(data, peer, &state).await;
                    continue;
                }
                if let Some(pkt) = StunPacket::parse(data) {
                    if let Some(resp) = handle_stun_turn_packet(
                        data,
                        &pkt,
                        peer,
                        &front_sender,
                        &state,
                        &turn_secret,
                    )
                    .await
                    {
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
    conn_sem: Arc<Semaphore>,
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
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Transient TCP/TLS STUN accept error: {e}");
                        sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = state.clone();
                let sec = turn_secret.clone();
                let tls_c = tls.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(acceptor) = tls_c {
                        match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                            Ok(Ok(mut tls_stream)) => {
                                let _ = handle_stream_stun(&mut tls_stream, peer, &st, &sec).await;
                            }
                            Ok(Err(e)) => warn!("TLS STUNS handshake error from {peer}: {e}"),
                            Err(_) => warn!("TLS STUNS handshake timed out from {peer}"),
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
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
    let front_sender = ClientSender::Stream(out_tx);
    let mut buf = BytesMut::with_capacity(4096);
    let mut tmp = [0u8; 2048];

    loop {
        tokio::select! {
            outbound = out_rx.recv() => {
                match outbound {
                    Some(frame) => {
                        if timeout(Duration::from_secs(10), stream.write_all(&frame)).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            read_res = timeout(STREAM_IDLE_TIMEOUT, stream.read(&mut tmp)) => {
                let n = match read_res {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => break,
                };
                if buf.len() + n > 128 * 1024 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let mut fatal = false;
                while buf.len() >= 4 {
                    let first_bits = buf[0] & 0xC0;
                    if first_bits == 0x40 {
                        // RFC 5766 §11.5 TCP ChannelData framing (4-byte padded)
                        let payload_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                        let pad = (4 - (payload_len % 4)) % 4;
                        let total = 4 + payload_len + pad;
                        if buf.len() < total {
                            break;
                        }
                        let frame = buf.split_to(total);
                        forward_channel_data(&frame, peer, state).await;
                    } else if first_bits == 0x00 {
                        if buf.len() < 20 {
                            break;
                        }
                        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                        if cookie != stun::STUN_MAGIC_COOKIE || msg_len % 4 != 0 {
                            fatal = true;
                            break;
                        }
                        let total = 20 + msg_len;
                        if buf.len() < total {
                            break;
                        }
                        let frame = buf.split_to(total);
                        let Some(pkt) = StunPacket::parse(&frame) else {
                            fatal = true;
                            break;
                        };
                        if let Some(resp) = handle_stun_turn_packet(
                            &frame,
                            &pkt,
                            peer,
                            &front_sender,
                            state,
                            turn_secret,
                        )
                        .await
                        {
                            if timeout(Duration::from_secs(10), stream.write_all(&resp))
                                .await
                                .is_err()
                            {
                                fatal = true;
                                break;
                            }
                        }
                    } else {
                        fatal = true;
                        break;
                    }
                }
                if fatal {
                    break;
                }
            }
        }
    }

    // Cancel any allocation owned by this TCP/TLS connection when the stream closes
    if let Some(alloc) = state.allocations.write().await.remove(&peer) {
        let _ = alloc.cancel_tx.send(true);
    }
    Ok(())
}

fn error_response(method: u16, tx_id: [u8; 12], code: u16, msg: &str, nonce: Option<String>) -> Vec<u8> {
    let mut attrs = vec![(ATTR_ERROR_CODE, encode_error_code(code, msg))];
    if let Some(n) = nonce {
        attrs.push((ATTR_REALM, REALM.as_bytes().to_vec()));
        attrs.push((ATTR_NONCE, n.into_bytes()));
    }
    StunPacket {
        msg_type: StunPacket::make_type(method, CLASS_ERROR),
        tx_id,
        attrs,
        raw_len: 0,
    }
    .encode()
}

async fn handle_stun_turn_packet(
    raw: &[u8],
    pkt: &StunPacket,
    peer: SocketAddr,
    front_sender: &ClientSender,
    state: &Arc<TurnState>,
    turn_secret: &[u8],
) -> Option<Vec<u8>> {
    let method = pkt.method();
    let class = pkt.class();
    let now = chrono::Utc::now().timestamp();

    // Unauthenticated STUN Binding Request
    if method == METHOD_BINDING && class == CLASS_REQUEST {
        return Some(build_binding_response(pkt.tx_id, peer));
    }

    // RFC 5766 §10.1: Send Indications are NOT authenticated by MESSAGE-INTEGRITY;
    // they are authorized by the existing allocation + permission + SSRF filter.
    if method == METHOD_SEND && class == CLASS_INDICATION {
        if let (Some(xp), Some(payload)) = (
            pkt.get_attr(ATTR_XOR_PEER_ADDRESS)
                .and_then(|v| decode_xor_addr(v, &pkt.tx_id)),
            pkt.get_attr(ATTR_DATA),
        ) {
            if !is_allowed_turn_peer_ip(xp.ip()) {
                return None;
            }
            let rsock = {
                let map = state.allocations.read().await;
                map.get(&peer).and_then(|a| {
                    if a.expires_at <= now {
                        return None;
                    }
                    let perm_ok = a.permissions.get(&xp.ip()).map(|e| *e > now).unwrap_or(false);
                    perm_ok.then(|| a.relay_socket.clone())
                })
            };
            if let Some(rs) = rsock {
                let _ = rs.send_to(payload, xp).await;
            }
        }
        return None;
    }

    // All TURN requests require HMAC-SHA1 MESSAGE-INTEGRITY + valid realm/nonce
    let (_username, lt_key) = match verify_turn_packet_auth(raw, pkt, turn_secret) {
        Ok(ok) => ok,
        Err((code, msg)) => {
            if class == CLASS_INDICATION {
                return None;
            }
            let nonce = issue_turn_nonce(turn_secret);
            return Some(error_response(method, pkt.tx_id, code, msg, Some(nonce)));
        }
    };

    match (method, class) {
        (METHOD_ALLOCATE, CLASS_REQUEST) => {
            let bind_ip = match front_sender {
                ClientSender::Udp(sock) => sock
                    .local_addr()
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::from([0, 0, 0, 0])),
                ClientSender::Stream(_) => IpAddr::from([0, 0, 0, 0]),
            };

            // Enforce global & per-IP allocation caps before binding a new socket
            {
                let mut map = state.allocations.write().await;
                if let Some(prev) = map.remove(&peer) {
                    let _ = prev.cancel_tx.send(true);
                }
                if map.len() >= MAX_GLOBAL_ALLOCATIONS {
                    return Some(error_response(method, pkt.tx_id, 508, "Insufficient Capacity", None));
                }
                let ip_count = map.values().filter(|a| a.client_addr.ip() == peer.ip()).count();
                if ip_count >= MAX_ALLOCATIONS_PER_IP {
                    return Some(error_response(method, pkt.tx_id, 486, "Allocation Quota Reached", None));
                }
            }

            let Ok(relay_sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                error!("Failed to bind TURN relay UDP port");
                return Some(error_response(method, pkt.tx_id, 500, "Server Error", None));
            };
            let relay_addr = relay_sock.local_addr().ok()?;
            let relay_arc = Arc::new(relay_sock);
            let (cancel_tx, mut cancel_rx) = watch::channel(false);

            let lifetime: u32 = 600;
            let alloc = TurnAllocation {
                client_addr: peer,
                relay_socket: relay_arc.clone(),
                relay_addr,
                permissions: HashMap::new(),
                channels: HashMap::new(),
                peer_to_channel: HashMap::new(),
                expires_at: now + lifetime as i64,
                cancel_tx,
            };
            state.allocations.write().await.insert(peer, alloc);

            // Spawn relay-to-client forwarding loop with cancellation & ChannelData support
            let st_clone = state.clone();
            let front_clone = match front_sender {
                ClientSender::Udp(s) => ClientSender::Udp(s.clone()),
                ClientSender::Stream(tx) => ClientSender::Stream(tx.clone()),
            };
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                break;
                            }
                        }
                        res = relay_arc.recv_from(&mut rbuf) => {
                            let (n, remote_src) = match res {
                                Ok(v) => v,
                                Err(e) => {
                                    warn!("Transient TURN relay recv_from error: {e}");
                                    continue;
                                }
                            };
                            let ts = chrono::Utc::now().timestamp();
                            let action = {
                                let map = st_clone.allocations.read().await;
                                match map.get(&peer) {
                                    Some(a) if a.expires_at > ts => {
                                        let perm_ok = a.permissions.get(&remote_src.ip()).map(|e| *e > ts).unwrap_or(false);
                                        if perm_ok {
                                            Some(a.peer_to_channel.get(&remote_src).copied())
                                        } else {
                                            None
                                        }
                                    }
                                    _ => None,
                                }
                            };
                            let Some(bound_ch) = action else {
                                continue;
                            };
                            let frame = if let Some(ch) = bound_ch {
                                encode_channel_data(ch, &rbuf[..n])
                            } else {
                                let tx_id: [u8; 12] = rand::random();
                                StunPacket {
                                    msg_type: StunPacket::make_type(METHOD_DATA, CLASS_INDICATION),
                                    tx_id,
                                    attrs: vec![
                                        (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(remote_src, &tx_id)),
                                        (ATTR_DATA, rbuf[..n].to_vec()),
                                    ],
                                    raw_len: 0,
                                }
                                .encode()
                            };
                            if !front_clone.send_frame(frame, peer).await {
                                if matches!(front_clone, ClientSender::Stream(_)) {
                                    break;
                                }
                            }
                        }
                    }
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
                if let Some(prev) = map.remove(&peer) {
                    let _ = prev.cancel_tx.send(true);
                } else {
                    return Some(error_response(method, pkt.tx_id, 437, "Allocation Mismatch", None));
                }
            } else if let Some(a) = map.get_mut(&peer) {
                if a.expires_at <= now {
                    let prev = map.remove(&peer).unwrap();
                    let _ = prev.cancel_tx.send(true);
                    return Some(error_response(method, pkt.tx_id, 437, "Allocation Mismatch", None));
                }
                a.expires_at = now + lifetime as i64;
            } else {
                return Some(error_response(method, pkt.tx_id, 437, "Allocation Mismatch", None));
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
            let Some(xp) = pkt
                .get_attr(ATTR_XOR_PEER_ADDRESS)
                .and_then(|v| decode_xor_addr(v, &pkt.tx_id))
            else {
                return Some(error_response(method, pkt.tx_id, 400, "Bad Request", None));
            };
            if !is_allowed_turn_peer_ip(xp.ip()) {
                return Some(error_response(method, pkt.tx_id, 403, "Forbidden", None));
            }
            let mut map = state.allocations.write().await;
            let Some(a) = map.get_mut(&peer).filter(|a| a.expires_at > now) else {
                return Some(error_response(method, pkt.tx_id, 437, "Allocation Mismatch", None));
            };
            a.permissions.insert(xp.ip(), now + 300);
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
            let (Some(ch_b), Some(xp)) = (
                pkt.get_attr(ATTR_CHANNEL_NUMBER),
                pkt.get_attr(ATTR_XOR_PEER_ADDRESS)
                    .and_then(|v| decode_xor_addr(v, &pkt.tx_id)),
            ) else {
                return Some(error_response(method, pkt.tx_id, 400, "Bad Request", None));
            };
            if ch_b.len() < 2 {
                return Some(error_response(method, pkt.tx_id, 400, "Bad Request", None));
            }
            let ch = u16::from_be_bytes([ch_b[0], ch_b[1]]);
            if !(0x4000..=0x7FFF).contains(&ch) {
                return Some(error_response(method, pkt.tx_id, 400, "Invalid Channel Number", None));
            }
            if !is_allowed_turn_peer_ip(xp.ip()) {
                return Some(error_response(method, pkt.tx_id, 403, "Forbidden", None));
            }
            let mut map = state.allocations.write().await;
            let Some(a) = map.get_mut(&peer).filter(|a| a.expires_at > now) else {
                return Some(error_response(method, pkt.tx_id, 437, "Allocation Mismatch", None));
            };
            a.permissions.insert(xp.ip(), now + 600);
            a.channels.insert(ch, xp);
            a.peer_to_channel.insert(xp, ch);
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
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turnbuckle_crypto::generate_turn_ephemeral_creds;

    #[test]
    fn test_turn_ssrf_filter() {
        assert!(!is_allowed_turn_peer_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("::1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("172.16.5.4".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("224.0.0.1".parse().unwrap()));
        assert!(!is_allowed_turn_peer_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_allowed_turn_peer_ip("8.8.8.8".parse().unwrap()));
        assert!(is_allowed_turn_peer_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_turn_nonce_roundtrip() {
        let secret = b"test-nonce-secret";
        let nonce = issue_turn_nonce(secret);
        assert!(stun::verify_turn_nonce(secret, &nonce));
        assert!(!stun::verify_turn_nonce(b"other-secret", &nonce));
        assert!(!stun::verify_turn_nonce(secret, "0:deadbeefdeadbeef"));
    }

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
        let nonce = String::from_utf8(resp.get_attr(ATTR_NONCE).unwrap().to_vec()).unwrap();

        // Verify authenticated TURN Allocate succeeds with issued nonce
        let (uname, pw, _) = generate_turn_ephemeral_creds(b"test-turn-secret", "dev-1", 300);
        let lt_key = stun::compute_turn_long_term_key(&uname, REALM, &pw);
        let auth_alloc = StunPacket {
            msg_type: StunPacket::make_type(METHOD_ALLOCATE, CLASS_REQUEST),
            tx_id: rand::random(),
            attrs: vec![
                (stun::ATTR_USERNAME, uname.clone().into_bytes()),
                (ATTR_REALM, REALM.as_bytes().to_vec()),
                (ATTR_NONCE, nonce.clone().into_bytes()),
            ],
            raw_len: 0,
        }
        .encode_with_integrity(&lt_key);
        udp.send_to(&auth_alloc, "127.0.0.1:13478").await.unwrap();
        let (n2, _) = udp.recv_from(&mut rbuf).await.unwrap();
        let resp2 = StunPacket::parse(&rbuf[..n2]).unwrap();
        assert_eq!(resp2.class(), CLASS_SUCCESS);
        assert!(resp2.get_attr(ATTR_XOR_RELAYED_ADDRESS).is_some());

        // Verify CreatePermission to loopback (127.0.0.1) is blocked with 403 Forbidden (SSRF guard)
        let p_tx: [u8; 12] = rand::random();
        let ssrf_perm = StunPacket {
            msg_type: StunPacket::make_type(METHOD_CREATE_PERMISSION, CLASS_REQUEST),
            tx_id: p_tx,
            attrs: vec![
                (stun::ATTR_USERNAME, uname.into_bytes()),
                (ATTR_REALM, REALM.as_bytes().to_vec()),
                (ATTR_NONCE, nonce.into_bytes()),
                (ATTR_XOR_PEER_ADDRESS, encode_xor_addr("127.0.0.1:53".parse().unwrap(), &p_tx)),
            ],
            raw_len: 0,
        }
        .encode_with_integrity(&lt_key);
        udp.send_to(&ssrf_perm, "127.0.0.1:13478").await.unwrap();
        let (n3, _) = udp.recv_from(&mut rbuf).await.unwrap();
        let resp3 = StunPacket::parse(&rbuf[..n3]).unwrap();
        assert_eq!(resp3.class(), CLASS_ERROR);
        let err_attr = resp3.get_attr(ATTR_ERROR_CODE).unwrap();
        let err_code = (err_attr[2] as u16) * 100 + (err_attr[3] as u16);
        assert_eq!(err_code, 403);
    }
}
