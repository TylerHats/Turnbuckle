//! RFC 5389 STUN & RFC 5766 TURN wire protocol codec and relay state.

use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

type HmacSha1 = Hmac<Sha1>;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const REALM: &str = "turnbuckle";

pub const METHOD_BINDING: u16 = 0x0001;
pub const METHOD_ALLOCATE: u16 = 0x0003;
pub const METHOD_REFRESH: u16 = 0x0004;
pub const METHOD_SEND: u16 = 0x0006;
pub const METHOD_DATA: u16 = 0x0007;
pub const METHOD_CREATE_PERMISSION: u16 = 0x0008;
pub const METHOD_CHANNEL_BIND: u16 = 0x0009;

pub const CLASS_REQUEST: u16 = 0x0000;
pub const CLASS_INDICATION: u16 = 0x0010;
pub const CLASS_SUCCESS: u16 = 0x0100;
pub const CLASS_ERROR: u16 = 0x0110;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub const ATTR_LIFETIME: u16 = 0x000D;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_SOFTWARE: u16 = 0x8022;

#[derive(Debug, Clone)]
pub struct StunPacket {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub attrs: Vec<(u16, Vec<u8>)>,
    pub raw_len: usize,
}

impl StunPacket {
    pub fn method(&self) -> u16 {
        (self.msg_type & 0x000f)
            | ((self.msg_type & 0x00e0) >> 1)
            | ((self.msg_type & 0x3e00) >> 2)
    }

    pub fn class(&self) -> u16 {
        (self.msg_type & 0x0010) | (self.msg_type & 0x0100)
    }

    pub fn make_type(method: u16, class: u16) -> u16 {
        (method & 0x000f)
            | ((method & 0x0070) << 1)
            | ((method & 0x0f80) << 2)
            | (class & 0x0110)
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
        if (msg_type & 0xC000) != 0 {
            return None;
        }
        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if cookie != STUN_MAGIC_COOKIE || 20 + msg_len > buf.len() {
            return None;
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&buf[8..20]);

        let mut attrs = Vec::new();
        let mut pos = 20usize;
        let end = 20 + msg_len;
        while pos + 4 <= end {
            let atype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let alen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos + alen > end {
                return None;
            }
            attrs.push((atype, buf[pos..pos + alen].to_vec()));
            let pad = (4 - (alen % 4)) % 4;
            pos += alen + pad;
        }
        Some(Self {
            msg_type,
            tx_id,
            attrs,
            raw_len: 20 + msg_len,
        })
    }

    pub fn get_attr(&self, kind: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| v.as_slice())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = BytesMut::new();
        for (k, v) in &self.attrs {
            if v.len() > u16::MAX as usize {
                continue;
            }
            body.put_u16(*k);
            body.put_u16(v.len() as u16);
            body.put_slice(v);
            let pad = (4 - (v.len() % 4)) % 4;
            for _ in 0..pad {
                body.put_u8(0);
            }
        }
        if body.len() > u16::MAX as usize {
            return Vec::new();
        }
        let mut out = BytesMut::with_capacity(20 + body.len());
        out.put_u16(self.msg_type);
        out.put_u16(body.len() as u16);
        out.put_u32(STUN_MAGIC_COOKIE);
        out.put_slice(&self.tx_id);
        out.put_slice(&body);
        out.to_vec()
    }

    pub fn encode_with_integrity(mut self, long_term_key: &[u8; 16]) -> Vec<u8> {
        // Compute STUN MESSAGE-INTEGRITY over message with length adjusted to include MI (24 bytes)
        let mut body = BytesMut::new();
        for (k, v) in &self.attrs {
            if v.len() > u16::MAX as usize {
                continue;
            }
            body.put_u16(*k);
            body.put_u16(v.len() as u16);
            body.put_slice(v);
            let pad = (4 - (v.len() % 4)) % 4;
            for _ in 0..pad {
                body.put_u8(0);
            }
        }
        if body.len() + 24 > u16::MAX as usize {
            return Vec::new();
        }
        let len_with_mi = (body.len() + 24) as u16;
        let mut header_and_body = BytesMut::with_capacity(20 + body.len());
        header_and_body.put_u16(self.msg_type);
        header_and_body.put_u16(len_with_mi);
        header_and_body.put_u32(STUN_MAGIC_COOKIE);
        header_and_body.put_slice(&self.tx_id);
        header_and_body.put_slice(&body);

        let mut mac = <HmacSha1 as Mac>::new_from_slice(long_term_key).expect("16B key valid");
        mac.update(&header_and_body);
        let digest = mac.finalize().into_bytes();
        self.attrs.push((ATTR_MESSAGE_INTEGRITY, digest.to_vec()));
        self.encode()
    }
}

pub fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let mut b = BytesMut::with_capacity(20);
    b.put_u8(0);
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            b.put_u8(0x01);
            b.put_u16(xport);
            let ip_num = u32::from(v4) ^ STUN_MAGIC_COOKIE;
            b.put_u32(ip_num);
        }
        IpAddr::V6(v6) => {
            b.put_u8(0x02);
            b.put_u16(xport);
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let octets = v6.octets();
            for i in 0..16 {
                b.put_u8(octets[i] ^ mask[i]);
            }
        }
    }
    b.to_vec()
}

pub fn decode_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 if val.len() >= 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE)),
                port,
            ))
        }
        0x02 if val.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

pub fn is_allowed_turn_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)) // CGNAT shared space
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_turn_peer_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

pub fn issue_turn_nonce(turn_secret: &[u8]) -> String {
    let bucket = chrono::Utc::now().timestamp() / 300; // 5-minute buckets
    let mut mac = <HmacSha1 as Mac>::new_from_slice(turn_secret).expect("HMAC key valid");
    mac.update(format!("turn-nonce:{bucket}").as_bytes());
    let sig = hex::encode(&mac.finalize().into_bytes()[..8]);
    format!("{bucket}:{sig}")
}

pub fn verify_turn_nonce(turn_secret: &[u8], nonce: &str) -> bool {
    let Some((bucket_str, sig)) = nonce.split_once(':') else {
        return false;
    };
    let Ok(bucket) = bucket_str.parse::<i64>() else {
        return false;
    };
    let now_bucket = chrono::Utc::now().timestamp() / 300;
    // Allow current and previous 2 buckets (~15 minutes)
    if bucket > now_bucket + 1 || bucket < now_bucket - 2 {
        return false;
    }
    let mut mac = <HmacSha1 as Mac>::new_from_slice(turn_secret).expect("HMAC key valid");
    mac.update(format!("turn-nonce:{bucket}").as_bytes());
    let expected = hex::encode(&mac.finalize().into_bytes()[..8]);
    if expected.len() != sig.len() {
        return false;
    }
    subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), sig.as_bytes()).into()
}

pub fn encode_error_code(code: u16, reason: &str) -> Vec<u8> {
    let class = (code / 100) as u8;
    let num = (code % 100) as u8;
    let mut b = BytesMut::with_capacity(4 + reason.len());
    b.put_u16(0);
    b.put_u8(class & 0x07);
    b.put_u8(num);
    b.put_slice(reason.as_bytes());
    b.to_vec()
}

pub fn compute_turn_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let digest = md5::compute(format!("{username}:{realm}:{password}").as_bytes());
    digest.0
}

pub fn build_binding_request(tx_id: [u8; 12]) -> Vec<u8> {
    StunPacket {
        msg_type: StunPacket::make_type(METHOD_BINDING, CLASS_REQUEST),
        tx_id,
        attrs: vec![(ATTR_SOFTWARE, b"turnbuckle-probe".to_vec())],
        raw_len: 0,
    }
    .encode()
}

pub fn build_binding_response(tx_id: [u8; 12], peer: SocketAddr) -> Vec<u8> {
    // Omit ATTR_SOFTWARE to keep unauthenticated UDP STUN responses compact (reduces amplification).
    StunPacket {
        msg_type: StunPacket::make_type(METHOD_BINDING, CLASS_SUCCESS),
        tx_id,
        attrs: vec![(ATTR_XOR_MAPPED_ADDRESS, encode_xor_addr(peer, &tx_id))],
        raw_len: 0,
    }
    .encode()
}

/// Active TURN allocation state for a single authenticated client.
#[derive(Clone)]
pub struct TurnAllocation {
    pub client_addr: SocketAddr,
    pub relay_socket: Arc<UdpSocket>,
    pub relay_addr: SocketAddr,
    pub permissions: HashMap<IpAddr, i64>,
    pub channels: HashMap<u16, SocketAddr>,
    pub peer_to_channel: HashMap<SocketAddr, u16>,
    pub expires_at: i64,
    pub cancel_tx: tokio::sync::watch::Sender<bool>,
}

#[derive(Default)]
pub struct TurnState {
    pub allocations: RwLock<HashMap<SocketAddr, TurnAllocation>>,
}

impl TurnState {
    pub async fn reap_expired(&self, now: i64) {
        let mut map = self.allocations.write().await;
        map.retain(|_, alloc| {
            if alloc.expires_at <= now {
                let _ = alloc.cancel_tx.send(true);
                false
            } else {
                alloc.permissions.retain(|_, exp| *exp > now);
                true
            }
        });
    }
}

pub fn verify_turn_packet_auth(
    raw_buf: &[u8],
    pkt: &StunPacket,
    turn_secret: &[u8],
) -> Result<(String, [u8; 16]), (u16, &'static str)> {
    let Some(user_bytes) = pkt.get_attr(ATTR_USERNAME) else {
        return Err((401, "Unauthorized"));
    };
    let Ok(username) = std::str::from_utf8(user_bytes) else {
        return Err((400, "Bad Request"));
    };
    let Some(realm_bytes) = pkt.get_attr(ATTR_REALM) else {
        return Err((401, "Missing Realm"));
    };
    if realm_bytes != REALM.as_bytes() {
        return Err((401, "Invalid Realm"));
    }
    let Some(nonce_bytes) = pkt.get_attr(ATTR_NONCE) else {
        return Err((401, "Missing Nonce"));
    };
    let Ok(nonce_str) = std::str::from_utf8(nonce_bytes) else {
        return Err((438, "Stale Nonce"));
    };
    if !verify_turn_nonce(turn_secret, nonce_str) {
        return Err((438, "Stale Nonce"));
    }
    // Derive the expected ephemeral password using Turnbuckle's HMAC-SHA1 TURN REST scheme
    let Some((exp_str, _)) = username.split_once(':') else {
        return Err((401, "Unauthorized"));
    };
    let Ok(exp_ts) = exp_str.parse::<i64>() else {
        return Err((401, "Unauthorized"));
    };
    if chrono::Utc::now().timestamp() > exp_ts {
        return Err((438, "Stale Nonce"));
    }
    let mut mac = <HmacSha1 as Mac>::new_from_slice(turn_secret).expect("HMAC key valid");
    mac.update(username.as_bytes());
    let expected_pw = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes(),
    );
    let lt_key = compute_turn_long_term_key(username, REALM, &expected_pw);

    // Verify MESSAGE-INTEGRITY if supplied by client (or verify up to MI offset)
    let Some(mi_val) = pkt.get_attr(ATTR_MESSAGE_INTEGRITY) else {
        return Err((401, "Missing Message Integrity"));
    };
    if mi_val.len() != 20 {
        return Err((400, "Invalid Message Integrity"));
    }
    // Locate MESSAGE-INTEGRITY offset in raw_buf
    let mut pos = 20usize;
    let mut mi_offset = None;
    while pos + 4 <= pkt.raw_len {
        let atype = u16::from_be_bytes([raw_buf[pos], raw_buf[pos + 1]]);
        let alen = u16::from_be_bytes([raw_buf[pos + 2], raw_buf[pos + 3]]) as usize;
        if atype == ATTR_MESSAGE_INTEGRITY {
            mi_offset = Some(pos);
            break;
        }
        let pad = (4 - (alen % 4)) % 4;
        pos += 4 + alen + pad;
    }
    let Some(mi_pos) = mi_offset else {
        return Err((401, "Missing Message Integrity"));
    };
    let mut signed_slice = raw_buf[..mi_pos].to_vec();
    let adjusted_len = ((mi_pos - 20) + 24) as u16;
    signed_slice[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
    let mut mi_mac = <HmacSha1 as Mac>::new_from_slice(&lt_key).expect("16B key valid");
    mi_mac.update(&signed_slice);
    let computed_mi = mi_mac.finalize().into_bytes();
    if subtle::ConstantTimeEq::ct_eq(computed_mi.as_slice(), mi_val).unwrap_u8() != 1 {
        return Err((401, "Invalid Credentials"));
    }
    Ok((username.to_string(), lt_key))
}
