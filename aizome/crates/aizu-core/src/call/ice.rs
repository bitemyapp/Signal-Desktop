//! Pure-Rust ICE / STUN (RFC 5389 / 8489) + IPv4/IPv6 + TURN UDP/TCP/TLS relay (RFC 5766)
//! compatible with Signal RingRTC V3/V4 ICE candidate exchange.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

type HmacSha1 = Hmac<Sha1>;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_BINDING_ERROR: u16 = 0x0111;
pub const TURN_ALLOCATE_REQUEST: u16 = 0x0003;
pub const TURN_ALLOCATE_RESPONSE: u16 = 0x0103;
pub const TURN_ALLOCATE_ERROR: u16 = 0x0113;
pub const TURN_REFRESH_REQUEST: u16 = 0x0004;
pub const TURN_REFRESH_ERROR: u16 = 0x0114;
pub const TURN_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
pub const TURN_CREATE_PERMISSION_RESPONSE: u16 = 0x0108;
pub const TURN_CREATE_PERMISSION_ERROR: u16 = 0x0118;
pub const TURN_SEND_INDICATION: u16 = 0x0016;
pub const TURN_DATA_INDICATION: u16 = 0x0017;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_PRIORITY: u16 = 0x0024;
const ATTR_USE_CANDIDATE: u16 = 0x0025;
const ATTR_FINGERPRINT: u16 = 0x8028;
const ATTR_ICE_CONTROLLED: u16 = 0x8029;
const ATTR_ICE_CONTROLLING: u16 = 0x802A;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateKind {
    Host,
    Srflx,
    Prflx,
    Relay,
}

impl CandidateKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Srflx => "srflx",
            Self::Prflx => "prflx",
            Self::Relay => "relay",
        }
    }

    pub fn type_preference(&self) -> u32 {
        match self {
            Self::Host => 126,
            Self::Prflx => 110,
            Self::Srflx => 100,
            Self::Relay => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCandidate {
    pub foundation: String,
    pub component: u32,
    pub addr: SocketAddr,
    pub priority: u32,
    pub kind: CandidateKind,
}

impl ParsedCandidate {
    /// Format as a RingRTC V3 `IceCandidateV3.sdp` line (no `a=` prefix, matching WebRTC).
    pub fn to_sdp_line(&self, related: Option<SocketAddr>) -> String {
        let mut s = format!(
            "candidate:{} {} udp {} {} {} typ {}",
            self.foundation,
            self.component,
            self.priority,
            self.addr.ip(),
            self.addr.port(),
            self.kind.as_str(),
        );
        if let Some(r) = related {
            s.push_str(&format!(" raddr {} rport {}", r.ip(), r.port()));
        }
        s.push_str(" generation 0");
        s
    }

    /// Parse a RingRTC V3 ICE candidate SDP line (accepts optional `a=` prefix).
    pub fn parse_sdp_line(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().strip_prefix("a=").unwrap_or(raw.trim());
        let rest = trimmed.strip_prefix("candidate:")?;
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 8 {
            return None;
        }
        let foundation = parts[0].to_owned();
        let component: u32 = parts[1].parse().ok()?;
        let proto = parts[2];
        if !proto.eq_ignore_ascii_case("udp") {
            return None;
        }
        let priority: u32 = parts[3].parse().ok()?;
        let ip: IpAddr = parts[4].parse().ok()?;
        let port: u16 = parts[5].parse().ok()?;
        let is_v6_link_local = matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xFFC0) == 0xFE80);
        if port == 0 || ip.is_loopback() || ip.is_unspecified() || is_v6_link_local {
            return None;
        }
        let kind = if parts[6] == "typ" {
            match parts[7] {
                "host" => CandidateKind::Host,
                "srflx" => CandidateKind::Srflx,
                "prflx" => CandidateKind::Prflx,
                "relay" => CandidateKind::Relay,
                _ => CandidateKind::Host,
            }
        } else {
            CandidateKind::Host
        };
        Some(Self {
            foundation,
            component,
            addr: SocketAddr::new(ip, port),
            priority,
            kind,
        })
    }
}

pub fn compute_priority(kind: &CandidateKind, local_pref: u16) -> u32 {
    (kind.type_preference() << 24) | ((local_pref as u32) << 8) | 255
}

pub fn random_ice_ufrag() -> String {
    random_alnum(8)
}

pub fn random_ice_pwd() -> String {
    random_alnum(24)
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = vec![0u8; len];
    rand::rng().fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| CHARS[(b as usize) % CHARS.len()] as char)
        .collect()
}

pub fn random_tx_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    rand::rng().fill_bytes(&mut id);
    id
}

/// Discover primary outbound local IPv4 address without sending any packets.
pub fn discover_local_ipv4() -> Option<Ipv4Addr> {
    let sock = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

/// Discover primary outbound globally-routable local IPv6 address without sending any packets.
/// Filters out loopback (`::1`), unspecified (`::`), and link-local (`fe80::/10`).
pub fn discover_local_ipv6() -> Option<Ipv6Addr> {
    let sock = StdUdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V6(v6)
            if !v6.is_loopback()
                && !v6.is_unspecified()
                && (v6.segments()[0] & 0xFFC0) != 0xFE80 =>
        {
            Some(v6)
        }
        _ => None,
    }
}

/// Quick RFC 7983 check: is this UDP payload a STUN message?
pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20
        && (buf[0] & 0xC0) == 0
        && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == STUN_MAGIC_COOKIE
}

#[derive(Debug)]
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub xor_mapped_address: Option<SocketAddr>,
    pub xor_relayed_address: Option<SocketAddr>,
    pub xor_peer_address: Option<SocketAddr>,
    pub data: Option<Vec<u8>>,
    pub username: Option<String>,
    pub realm: Option<String>,
    pub nonce: Option<String>,
    pub error_code: Option<u16>,
    pub use_candidate: bool,
    pub ice_controlling: Option<u64>,
    pub ice_controlled: Option<u64>,
}

pub fn parse_stun_message(buf: &[u8]) -> Option<StunMessage> {
    if !is_stun_packet(buf) {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + msg_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);

    let mut out = StunMessage {
        msg_type,
        tx_id,
        xor_mapped_address: None,
        xor_relayed_address: None,
        xor_peer_address: None,
        data: None,
        username: None,
        realm: None,
        nonce: None,
        error_code: None,
        use_candidate: false,
        ice_controlling: None,
        ice_controlled: None,
    };

    let mut pos = 20usize;
    let end = 20 + msg_len;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => out.xor_mapped_address = decode_xor_addr(val, &tx_id),
            ATTR_MAPPED_ADDRESS if out.xor_mapped_address.is_none() => {
                out.xor_mapped_address = decode_plain_addr(val);
            }
            ATTR_XOR_RELAYED_ADDRESS => out.xor_relayed_address = decode_xor_addr(val, &tx_id),
            ATTR_XOR_PEER_ADDRESS => out.xor_peer_address = decode_xor_addr(val, &tx_id),
            ATTR_DATA => out.data = Some(val.to_vec()),
            ATTR_USERNAME => out.username = std::str::from_utf8(val).ok().map(ToOwned::to_owned),
            ATTR_REALM => out.realm = std::str::from_utf8(val).ok().map(ToOwned::to_owned),
            ATTR_NONCE => out.nonce = std::str::from_utf8(val).ok().map(ToOwned::to_owned),
            ATTR_ERROR_CODE if val.len() >= 4 => {
                let class = (val[2] & 0x07) as u16;
                let number = val[3] as u16;
                out.error_code = Some(class * 100 + number);
            }
            ATTR_USE_CANDIDATE => out.use_candidate = true,
            ATTR_ICE_CONTROLLING if val.len() == 8 => {
                out.ice_controlling = Some(u64::from_be_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            ATTR_ICE_CONTROLLED if val.len() == 8 => {
                out.ice_controlled = Some(u64::from_be_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    Some(out)
}

/// Verify RFC 5389 §15.4 `MESSAGE-INTEGRITY` (HMAC-SHA1) on a STUN packet using `key`.
/// Returns `false` if the attribute is missing, malformed, or fails constant-time verification.
pub fn verify_stun_integrity(buf: &[u8], key: &[u8]) -> bool {
    if !is_stun_packet(buf) {
        return false;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + msg_len {
        return false;
    }
    let end = 20 + msg_len;
    let mut pos = 20usize;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        let val_start = pos + 4;
        if val_start + attr_len > end {
            return false;
        }
        if attr_type == ATTR_MESSAGE_INTEGRITY {
            if attr_len != 20 {
                return false;
            }
            let expected_tag = &buf[val_start..val_start + 20];
            // Adjust STUN length header to cover up through the end of MESSAGE-INTEGRITY (pos + 24 - 20).
            let adjusted_len = (pos + 4) as u16;
            let mut header_copy = [0u8; 20];
            header_copy.copy_from_slice(&buf[..20]);
            header_copy[2..4].copy_from_slice(&adjusted_len.to_be_bytes());

            let Ok(mut mac) = <HmacSha1 as Mac>::new_from_slice(key) else {
                return false;
            };
            mac.update(&header_copy);
            mac.update(&buf[20..pos]);
            return mac.verify_slice(expected_tag).is_ok();
        }
        let padded = (attr_len + 3) & !3;
        pos = val_start + padded;
    }
    false
}

/// Build a plain STUN Binding Request (used to discover our server-reflexive IP:port).
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(28);
    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    append_fingerprint(&mut pkt);
    pkt
}

/// Build an ICE connectivity check STUN Binding Request (with USERNAME, PRIORITY,
/// ICE-CONTROLLING/CONTROLLED, optional USE-CANDIDATE, MESSAGE-INTEGRITY, FINGERPRINT).
#[allow(clippy::too_many_arguments)]
pub fn build_ice_binding_request(
    tx_id: [u8; 12],
    remote_ufrag: &str,
    local_ufrag: &str,
    remote_pwd: &str,
    priority: u32,
    is_controlling: bool,
    tie_breaker: u64,
    use_candidate: bool,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(128);
    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);

    let username = format!("{remote_ufrag}:{local_ufrag}");
    push_attr(&mut pkt, ATTR_USERNAME, username.as_bytes());
    push_attr(&mut pkt, ATTR_PRIORITY, &priority.to_be_bytes());
    if is_controlling {
        push_attr(&mut pkt, ATTR_ICE_CONTROLLING, &tie_breaker.to_be_bytes());
        if use_candidate {
            push_attr(&mut pkt, ATTR_USE_CANDIDATE, &[]);
        }
    } else {
        push_attr(&mut pkt, ATTR_ICE_CONTROLLED, &tie_breaker.to_be_bytes());
    }
    append_message_integrity(&mut pkt, remote_pwd.as_bytes());
    append_fingerprint(&mut pkt);
    pkt
}

/// Build an ICE STUN Binding Success Response with XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY, FINGERPRINT.
pub fn build_ice_binding_response(tx_id: [u8; 12], peer: SocketAddr, local_pwd: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(96);
    pkt.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);

    let xor_addr = encode_xor_addr(peer, &tx_id);
    push_attr(&mut pkt, ATTR_XOR_MAPPED_ADDRESS, &xor_addr);
    append_message_integrity(&mut pkt, local_pwd.as_bytes());
    append_fingerprint(&mut pkt);
    pkt
}

/// Build an ICE STUN Binding Error Response with `487 Role Conflict` (RFC 8445 §7.3.1.1).
pub fn build_ice_role_conflict_response(tx_id: [u8; 12], local_pwd: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(96);
    pkt.extend_from_slice(&STUN_BINDING_ERROR.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);

    let mut err_val = vec![0u8, 0u8, 4u8, 87u8];
    err_val.extend_from_slice(b"Role Conflict");
    push_attr(&mut pkt, ATTR_ERROR_CODE, &err_val);
    append_message_integrity(&mut pkt, local_pwd.as_bytes());
    append_fingerprint(&mut pkt);
    pkt
}

/// Build an initial (unauthenticated) TURN Allocate Request (UDP transport = 17).
pub fn build_turn_allocate_request(tx_id: [u8; 12]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&TURN_ALLOCATE_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    push_attr(&mut pkt, ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
    update_stun_len(&mut pkt);
    pkt
}

/// Build an authenticated TURN Allocate Request (MD5(user:realm:pass) long-term key).
pub fn build_turn_allocate_auth(
    tx_id: [u8; 12],
    username: &str,
    realm: &str,
    nonce: &str,
    password: &str,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(160);
    pkt.extend_from_slice(&TURN_ALLOCATE_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    push_attr(&mut pkt, ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
    push_attr(&mut pkt, ATTR_USERNAME, username.as_bytes());
    push_attr(&mut pkt, ATTR_REALM, realm.as_bytes());
    push_attr(&mut pkt, ATTR_NONCE, nonce.as_bytes());
    let key = md5_long_term_key(username, realm, password);
    append_message_integrity(&mut pkt, &key);
    pkt
}

/// Build an authenticated TURN CreatePermission Request for a peer IP.
pub fn build_turn_create_permission(
    tx_id: [u8; 12],
    peer: SocketAddr,
    username: &str,
    realm: &str,
    nonce: &str,
    password: &str,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(160);
    pkt.extend_from_slice(&TURN_CREATE_PERMISSION_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    let xor_peer = encode_xor_addr(peer, &tx_id);
    push_attr(&mut pkt, ATTR_XOR_PEER_ADDRESS, &xor_peer);
    push_attr(&mut pkt, ATTR_USERNAME, username.as_bytes());
    push_attr(&mut pkt, ATTR_REALM, realm.as_bytes());
    push_attr(&mut pkt, ATTR_NONCE, nonce.as_bytes());
    let key = md5_long_term_key(username, realm, password);
    append_message_integrity(&mut pkt, &key);
    pkt
}

/// Build an authenticated TURN Refresh Request.
pub fn build_turn_refresh(
    tx_id: [u8; 12],
    username: &str,
    realm: &str,
    nonce: &str,
    password: &str,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(160);
    pkt.extend_from_slice(&TURN_REFRESH_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    push_attr(&mut pkt, ATTR_USERNAME, username.as_bytes());
    push_attr(&mut pkt, ATTR_REALM, realm.as_bytes());
    push_attr(&mut pkt, ATTR_NONCE, nonce.as_bytes());
    let key = md5_long_term_key(username, realm, password);
    append_message_integrity(&mut pkt, &key);
    pkt
}

/// Wrap an outbound payload (STUN check or SRTP packet) inside a TURN Send Indication.
pub fn build_turn_send_indication(peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let tx_id = random_tx_id();
    let mut pkt = Vec::with_capacity(48 + payload.len());
    pkt.extend_from_slice(&TURN_SEND_INDICATION.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    let xor_peer = encode_xor_addr(peer, &tx_id);
    push_attr(&mut pkt, ATTR_XOR_PEER_ADDRESS, &xor_peer);
    push_attr(&mut pkt, ATTR_DATA, payload);
    update_stun_len(&mut pkt);
    pkt
}

fn push_attr(pkt: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    pkt.extend_from_slice(&attr_type.to_be_bytes());
    pkt.extend_from_slice(&(value.len() as u16).to_be_bytes());
    pkt.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    for _ in 0..pad {
        pkt.push(0);
    }
}

fn update_stun_len(pkt: &mut [u8]) {
    let body_len = (pkt.len() - 20) as u16;
    pkt[2..4].copy_from_slice(&body_len.to_be_bytes());
}

fn append_message_integrity(pkt: &mut Vec<u8>, key: &[u8]) {
    // Length field MUST include MESSAGE-INTEGRITY (24 bytes) before computing HMAC.
    let len_with_mi = (pkt.len() - 20 + 24) as u16;
    pkt[2..4].copy_from_slice(&len_with_mi.to_be_bytes());
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC-SHA1 key");
    mac.update(pkt);
    let tag = mac.finalize().into_bytes();
    push_attr(pkt, ATTR_MESSAGE_INTEGRITY, &tag);
}

fn append_fingerprint(pkt: &mut Vec<u8>) {
    let len_with_fp = (pkt.len() - 20 + 8) as u16;
    pkt[2..4].copy_from_slice(&len_with_fp.to_be_bytes());
    let crc = crc32fast::hash(pkt) ^ 0x5354_554E;
    push_attr(pkt, ATTR_FINGERPRINT, &crc.to_be_bytes());
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            let mut out = Vec::with_capacity(8);
            out.push(0x00);
            out.push(0x01); // IPv4
            out.extend_from_slice(&xport.to_be_bytes());
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let oct = v4.octets();
            for i in 0..4 {
                out.push(oct[i] ^ cookie[i]);
            }
            out
        }
        IpAddr::V6(v6) => {
            let mut out = Vec::with_capacity(20);
            out.push(0x00);
            out.push(0x02); // IPv6
            out.extend_from_slice(&xport.to_be_bytes());
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let oct = v6.octets();
            for i in 0..4 {
                out.push(oct[i] ^ cookie[i]);
            }
            for i in 0..12 {
                out.push(oct[4 + i] ^ tx_id[i]);
            }
            out
        }
    }
}

fn decode_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    match family {
        0x01 if val.len() >= 8 => {
            let mut ip = [0u8; 4];
            for i in 0..4 {
                ip[i] = val[4 + i] ^ cookie[i];
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut ip = [0u8; 16];
            for i in 0..4 {
                ip[i] = val[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                ip[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Some(SocketAddr::new(IpAddr::V6(ip.into()), port))
        }
        _ => None,
    }
}

fn decode_plain_addr(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([val[2], val[3]]);
    match val[1] {
        0x01 if val.len() >= 8 => {
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&val[4..20]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => None,
    }
}

/// RFC 5389 §15.4 TURN long-term credential key = MD5(username ":" realm ":" password).
fn md5_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let input = format!("{username}:{realm}:{password}");
    md5_digest(input.as_bytes())
}

/// Minimal pure-Rust RFC 1321 MD5 (used solely for RFC 5389/5766 TURN long-term credentials).
fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// RFC 5766 §11.5 STUN / ChannelData stream framer over TCP or TLS.
/// Handles arbitrarily fragmented or coalesced stream reads safely.
#[derive(Default)]
pub struct StunTcpFramer {
    buf: Vec<u8>,
}

impl StunTcpFramer {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
        // Hard cap against unbounded memory growth from malformed stream peers.
        if self.buf.len() > 256 * 1024 {
            self.buf.clear();
        }
    }

    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.buf.len() < 4 {
                return None;
            }
            let first_two = self.buf[0] & 0xC0;
            if first_two == 0x00 {
                // STUN message: 20-byte header + msg_len (must be multiple of 4).
                if self.buf.len() < 20 {
                    return None;
                }
                if u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]])
                    != STUN_MAGIC_COOKIE
                {
                    // Re-sync past corrupt byte.
                    self.buf.remove(0);
                    continue;
                }
                let msg_len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
                let total = 20 + msg_len;
                if self.buf.len() < total {
                    return None;
                }
                let frame: Vec<u8> = self.buf.drain(..total).collect();
                return Some(frame);
            } else if first_two == 0x40 {
                // TURN ChannelData over TCP (RFC 5766 §11.5): 4-byte header + payload padded to 4 bytes.
                let data_len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
                let total = 4 + ((data_len + 3) & !3);
                if self.buf.len() < total {
                    return None;
                }
                let frame: Vec<u8> = self.buf.drain(..total).collect();
                return Some(frame);
            } else {
                // Unexpected framing byte; skip to re-sync.
                self.buf.remove(0);
            }
        }
    }
}

/// Parsed TURN-over-TCP or TURN-over-TLS (`turns:`) relay endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnTcpRelaySpec {
    pub connect_host: String,
    pub tls_server_name: String,
    pub port: u16,
    pub use_tls: bool,
    pub username: String,
    pub password: String,
}

/// Extract TURN-over-TLS (`turns:`) and TURN-over-TCP (`turn:...?transport=tcp`) endpoints
/// from Signal's `/v2/calling/relays` response, preferring `turns:` (TLS) first.
pub fn parse_tcp_turn_relays(relays: &[super::IceRelay]) -> Vec<TurnTcpRelaySpec> {
    let mut tls_specs = Vec::new();
    let mut tcp_specs = Vec::new();
    let mut seen: HashSet<(String, u16, bool)> = HashSet::new();

    for r in relays {
        let sni_fallback = r.hostname.clone().unwrap_or_default();
        for url in r.urls.iter().chain(r.urls_with_ips.iter()) {
            let (use_tls, rest) = if let Some(s) = url.strip_prefix("turns:") {
                (true, s)
            } else if let Some(s) = url.strip_prefix("turn:") {
                if !s.contains("transport=tcp") {
                    continue;
                }
                (false, s)
            } else {
                continue;
            };
            let host_port = rest.split('?').next().unwrap_or(rest);
            let (host, port) = split_host_port(host_port, if use_tls { 443 } else { 3478 });
            if host.is_empty() {
                continue;
            }
            if !seen.insert((host.clone(), port, use_tls)) {
                continue;
            }
            let tls_name = if host.parse::<IpAddr>().is_ok() && !sni_fallback.is_empty() {
                sni_fallback.clone()
            } else {
                host.clone()
            };
            let spec = TurnTcpRelaySpec {
                connect_host: host,
                tls_server_name: tls_name,
                port,
                use_tls,
                username: r.username.clone(),
                password: r.password.clone(),
            };
            if use_tls {
                tls_specs.push(spec);
            } else {
                tcp_specs.push(spec);
            }
        }
    }
    tls_specs.extend(tcp_specs);
    tls_specs
}

pub(crate) fn split_host_port(host_port: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ip, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (ip.to_owned(), port);
        }
    }
    if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_owned(), port);
    }
    (host_port.to_owned(), default_port)
}

pub enum TurnTcpOutbound {
    CreatePermission(SocketAddr),
    SendPacket { peer: SocketAddr, payload: Vec<u8> },
}

pub enum TurnTcpInbound {
    Allocated(SocketAddr),
    Data { peer: SocketAddr, payload: Vec<u8> },
    Closed,
}

enum TcpOrTls {
    Tcp(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl TcpOrTls {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }
}

/// Asynchronous TURN-over-TCP / TURN-over-TLS (`turns:`) fallback relay client.
pub struct TurnTcpClient {
    pub tx: mpsc::UnboundedSender<TurnTcpOutbound>,
    pub rx: mpsc::UnboundedReceiver<TurnTcpInbound>,
    pub relayed_addr: Option<SocketAddr>,
    pub permitted_ips: HashSet<IpAddr>,
    task: tokio::task::JoinHandle<()>,
}

impl TurnTcpClient {
    pub fn spawn(specs: Vec<TurnTcpRelaySpec>) -> Self {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<TurnTcpOutbound>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<TurnTcpInbound>();

        let task = tokio::spawn(async move {
            let mut known_peers: Vec<SocketAddr> = Vec::new();
            let mut spec_offset = 0usize;

            // Try each TCP/TLS relay spec in order; if a relay fails allocation before succeeding,
            // fall through to the remaining specs instead of immediately emitting Closed.
            while spec_offset < specs.len() {
                let Some((mut stream, spec, matched_rel_idx)) =
                    connect_first_turn_tcp(&specs[spec_offset..]).await
                else {
                    break;
                };
                spec_offset += matched_rel_idx + 1;

                let mut alloc_tx_id = random_tx_id();
                let alloc = build_turn_allocate_request(alloc_tx_id);
                if stream.write_all(&alloc).await.is_err() {
                    continue;
                }

                let mut framer = StunTcpFramer::default();
                let mut read_buf = vec![0u8; 4096];
                let mut realm: Option<String> = None;
                let mut nonce: Option<String> = None;
                let mut relayed_addr: Option<SocketAddr> = None;
                let mut alloc_auth_retries: u8 = 0;
                let mut refresh_auth_retries: u8 = 0;
                let mut permitted: HashSet<IpAddr> = HashSet::new();
                let mut last_refresh = Instant::now();
                let mut refresh_tick = tokio::time::interval(Duration::from_secs(30));

                let mut allocated_ever = false;
                let mut out_closed = false;

                loop {
                    tokio::select! {
                        rd = stream.read(&mut read_buf) => {
                            let Ok(n) = rd else { break };
                            if n == 0 {
                                break;
                            }
                            framer.push(&read_buf[..n]);
                            let mut fatal_alloc_err = false;
                            while let Some(frame) = framer.next_frame() {
                                if !is_stun_packet(&frame) {
                                    continue;
                                }
                                let Some(stun) = parse_stun_message(&frame) else { continue };
                                match stun.msg_type {
                                    TURN_ALLOCATE_ERROR => {
                                        if stun.tx_id == alloc_tx_id
                                            && matches!(stun.error_code, Some(401 | 438))
                                            && alloc_auth_retries < 3
                                            && let (Some(r), Some(nc)) = (stun.realm, stun.nonce)
                                        {
                                            alloc_auth_retries += 1;
                                            realm = Some(r.clone());
                                            nonce = Some(nc.clone());
                                            alloc_tx_id = random_tx_id();
                                            let req = build_turn_allocate_auth(
                                                alloc_tx_id, &spec.username, &r, &nc, &spec.password,
                                            );
                                            if stream.write_all(&req).await.is_err() {
                                                fatal_alloc_err = true;
                                                break;
                                            }
                                        } else if stun.tx_id == alloc_tx_id {
                                            fatal_alloc_err = true;
                                            break;
                                        }
                                    }
                                    TURN_ALLOCATE_RESPONSE => {
                                        if stun.tx_id == alloc_tx_id
                                            && let Some(relayed) = stun.xor_relayed_address
                                        {
                                            relayed_addr = Some(relayed);
                                            allocated_ever = true;
                                            alloc_auth_retries = 0;
                                            refresh_auth_retries = 0;
                                            last_refresh = Instant::now();
                                            let _ = in_tx.send(TurnTcpInbound::Allocated(relayed));
                                            if let (Some(r), Some(nc)) = (realm.as_deref(), nonce.as_deref()) {
                                                for &p in &known_peers {
                                                    if p.is_ipv4() == relayed.is_ipv4() && permitted.insert(p.ip()) {
                                                        let perm = build_turn_create_permission(
                                                            random_tx_id(), p, &spec.username, r, nc, &spec.password,
                                                        );
                                                        let _ = stream.write_all(&perm).await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    TURN_REFRESH_ERROR | TURN_CREATE_PERMISSION_ERROR => {
                                        if matches!(stun.error_code, Some(401 | 438))
                                            && refresh_auth_retries < 3
                                            && let Some(nc) = stun.nonce
                                        {
                                            refresh_auth_retries += 1;
                                            if let Some(r) = stun.realm {
                                                realm = Some(r);
                                            }
                                            nonce = Some(nc.clone());
                                            if let (Some(r), Some(relayed)) = (realm.as_deref(), relayed_addr) {
                                                let ref_pkt = build_turn_refresh(
                                                    random_tx_id(), &spec.username, r, &nc, &spec.password,
                                                );
                                                let _ = stream.write_all(&ref_pkt).await;
                                                for &p in &known_peers {
                                                    if p.is_ipv4() == relayed.is_ipv4() {
                                                        let perm = build_turn_create_permission(
                                                            random_tx_id(), p, &spec.username, r, &nc, &spec.password,
                                                        );
                                                        let _ = stream.write_all(&perm).await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    0x0104 => {
                                        // TURN Refresh Success Response resets stale-nonce retry budget.
                                        refresh_auth_retries = 0;
                                    }
                                    TURN_DATA_INDICATION => {
                                        if let (Some(peer), Some(payload)) = (stun.xor_peer_address, stun.data) {
                                            let _ = in_tx.send(TurnTcpInbound::Data { peer, payload });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            if fatal_alloc_err {
                                break;
                            }
                        }
                        cmd = out_rx.recv() => match cmd {
                            Some(TurnTcpOutbound::CreatePermission(peer)) => {
                                if !known_peers.contains(&peer) {
                                    known_peers.push(peer);
                                }
                                if let Some(relayed) = relayed_addr
                                    && peer.is_ipv4() == relayed.is_ipv4()
                                    && permitted.insert(peer.ip())
                                    && let (Some(r), Some(nc)) = (realm.as_deref(), nonce.as_deref())
                                {
                                    let perm = build_turn_create_permission(
                                        random_tx_id(), peer, &spec.username, r, nc, &spec.password,
                                    );
                                    if stream.write_all(&perm).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(TurnTcpOutbound::SendPacket { peer, payload }) => {
                                if let Some(relayed) = relayed_addr
                                    && peer.is_ipv4() == relayed.is_ipv4()
                                {
                                    if permitted.insert(peer.ip()) {
                                        if !known_peers.contains(&peer) {
                                            known_peers.push(peer);
                                        }
                                        if let (Some(r), Some(nc)) = (realm.as_deref(), nonce.as_deref()) {
                                            let perm = build_turn_create_permission(
                                                random_tx_id(), peer, &spec.username, r, nc, &spec.password,
                                            );
                                            let _ = stream.write_all(&perm).await;
                                        }
                                    }
                                    let ind = build_turn_send_indication(peer, &payload);
                                    if stream.write_all(&ind).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            None => {
                                out_closed = true;
                                break;
                            }
                        },
                        _ = refresh_tick.tick() => {
                            if let Some(relayed) = relayed_addr
                                && last_refresh.elapsed() >= Duration::from_secs(240)
                                && let (Some(r), Some(nc)) = (realm.as_deref(), nonce.as_deref())
                            {
                                last_refresh = Instant::now();
                                refresh_auth_retries = 0;
                                let ref_pkt = build_turn_refresh(
                                    random_tx_id(), &spec.username, r, nc, &spec.password,
                                );
                                if stream.write_all(&ref_pkt).await.is_err() {
                                    break;
                                }
                                for &p in &known_peers {
                                    if p.is_ipv4() == relayed.is_ipv4() {
                                        let perm = build_turn_create_permission(
                                            random_tx_id(), p, &spec.username, r, nc, &spec.password,
                                        );
                                        let _ = stream.write_all(&perm).await;
                                    }
                                }
                            }
                        }
                    }
                }
                if allocated_ever || out_closed {
                    break;
                }
            }
            let _ = in_tx.send(TurnTcpInbound::Closed);
        });

        Self {
            tx: out_tx,
            rx: in_rx,
            relayed_addr: None,
            permitted_ips: HashSet::new(),
            task,
        }
    }

    pub fn family_matches(&self, peer: SocketAddr) -> bool {
        self.relayed_addr.is_some_and(|r| r.is_ipv4() == peer.is_ipv4())
    }

    pub fn create_permission(&mut self, peer: SocketAddr) {
        if self.relayed_addr.is_some_and(|r| r.is_ipv4() != peer.is_ipv4()) {
            return;
        }
        if self.permitted_ips.insert(peer.ip()) {
            let _ = self.tx.send(TurnTcpOutbound::CreatePermission(peer));
        }
    }

    pub fn send_packet(&self, peer: SocketAddr, payload: &[u8]) {
        if !self.family_matches(peer) {
            return;
        }
        let _ = self.tx.send(TurnTcpOutbound::SendPacket {
            peer,
            payload: payload.to_vec(),
        });
    }
}

impl Drop for TurnTcpClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn connect_first_turn_tcp(specs: &[TurnTcpRelaySpec]) -> Option<(TcpOrTls, TurnTcpRelaySpec, usize)> {
    let mut root_store = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let libsignal_net::certs::RootCertificates::FromStaticDers(ders) =
        libsignal_net::certs::SIGNAL_ROOT_CERTIFICATES
    {
        for der in ders {
            let _ = root_store.add(rustls_pki_types::CertificateDer::from(der.as_ref()).into_owned());
        }
    }
    let tls_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    for (idx, spec) in specs.iter().enumerate() {
        // Use (host, port) tuple so bare IPv6 literals connect cleanly without bracket formatting bugs.
        let Ok(Ok(tcp)) =
            tokio::time::timeout(Duration::from_secs(4), TcpStream::connect((spec.connect_host.as_str(), spec.port))).await
        else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        if spec.use_tls {
            let Ok(server_name) = rustls_pki_types::ServerName::try_from(spec.tls_server_name.clone()) else {
                continue;
            };
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls_cfg));
            if let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp)).await
            {
                return Some((TcpOrTls::Tls(tls), spec.clone(), idx));
            }
        } else {
            return Some((TcpOrTls::Tcp(tcp), spec.clone(), idx));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_test_vectors() {
        let hex = |b: [u8; 16]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5_digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(md5_digest(b"message digest")), "f96b697d7cb7938d525a2f31aaf161d0");
    }

    #[test]
    fn ipv6_xor_mapped_and_candidate_sdp_roundtrip() {
        let tx = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
        let v6_peer: SocketAddr = "[2001:db8:85a3::8a2e:370:7334]:54321".parse().unwrap();
        let resp = build_ice_binding_response(tx, v6_peer, "localpwd_v6");
        let parsed = parse_stun_message(&resp).expect("parse v6 resp");
        assert_eq!(parsed.xor_mapped_address, Some(v6_peer));
        assert!(verify_stun_integrity(&resp, b"localpwd_v6"));

        let cand = ParsedCandidate {
            foundation: "4".into(),
            component: 1,
            addr: v6_peer,
            priority: compute_priority(&CandidateKind::Host, 65535),
            kind: CandidateKind::Host,
        };
        let line = cand.to_sdp_line(None);
        let reparsed = ParsedCandidate::parse_sdp_line(&line).expect("reparse v6 candidate");
        assert_eq!(reparsed, cand);
    }

    #[test]
    fn stun_tcp_framer_handles_split_and_coalesced_frames() {
        let tx1 = [1u8; 12];
        let p1 = build_stun_binding_request(tx1);
        let p2 = build_turn_send_indication("203.0.113.5:5000".parse().unwrap(), b"hello-srtp-over-tls");

        let mut combined = Vec::new();
        combined.extend_from_slice(&p1);
        combined.extend_from_slice(&p2);

        let mut framer = StunTcpFramer::default();
        let mut out = Vec::new();
        // Feed 7 bytes at a time to exercise split header + split body + coalesced boundary.
        for chunk in combined.chunks(7) {
            framer.push(chunk);
            while let Some(frame) = framer.next_frame() {
                out.push(frame);
            }
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], p1);
        assert_eq!(out[1], p2);
    }

    #[test]
    fn parse_tcp_and_tls_turn_relay_urls() {
        let relays = vec![super::super::IceRelay {
            username: "u".into(),
            password: "p".into(),
            urls: vec![
                "turn:turn1.voip.signal.org:3478?transport=udp".into(),
                "turn:turn1.voip.signal.org:80?transport=tcp".into(),
                "turns:turn1.voip.signal.org:443?transport=tcp".into(),
            ],
            urls_with_ips: vec!["turns:198.51.100.10:443?transport=tcp".into()],
            hostname: Some("turn1.voip.signal.org".into()),
        }];
        let specs = parse_tcp_turn_relays(&relays);
        assert_eq!(specs.len(), 3);
        // TLS relays come before plain TCP.
        assert!(specs[0].use_tls);
        assert_eq!(specs[0].port, 443);
        assert!(specs[1].use_tls);
        assert_eq!(specs[1].tls_server_name, "turn1.voip.signal.org");
        assert!(!specs[2].use_tls);
        assert_eq!(specs[2].port, 80);
    }

    #[test]
    fn stun_ice_roundtrip_and_candidate_sdp() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_ice_binding_request(tx, "remu", "locu", "secretpwd1234567890", 12345, true, 999, true);
        let parsed = parse_stun_message(&req).expect("parse req");
        assert_eq!(parsed.msg_type, STUN_BINDING_REQUEST);
        assert_eq!(parsed.username.as_deref(), Some("remu:locu"));
        assert!(parsed.use_candidate);
        assert!(verify_stun_integrity(&req, b"secretpwd1234567890"));
        assert!(!verify_stun_integrity(&req, b"wrongpwd"));
        let mut tampered = req.clone();
        tampered[25] ^= 0x01;
        assert!(!verify_stun_integrity(&tampered, b"secretpwd1234567890"));

        let peer: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        let resp = build_ice_binding_response(tx, peer, "localpwd");
        let parsed_resp = parse_stun_message(&resp).expect("parse resp");
        assert_eq!(parsed_resp.msg_type, STUN_BINDING_RESPONSE);
        assert_eq!(parsed_resp.xor_mapped_address, Some(peer));
        assert!(verify_stun_integrity(&resp, b"localpwd"));
        assert!(!verify_stun_integrity(&resp, b"otherpwd"));

        let cand = ParsedCandidate {
            foundation: "1".into(),
            component: 1,
            addr: peer,
            priority: compute_priority(&CandidateKind::Srflx, 65535),
            kind: CandidateKind::Srflx,
        };
        let line = cand.to_sdp_line(Some("192.168.1.5:40000".parse().unwrap()));
        let reparsed = ParsedCandidate::parse_sdp_line(&line).expect("reparse candidate");
        assert_eq!(reparsed, cand);

        // RFC 1321 MD5 sanity check ("message digest")
        assert_eq!(hex::encode(md5_digest(b"message digest")), "f96b697d7cb7938d525a2f31aaf161d0");
    }

    #[test]
    fn ice_rejects_link_local_ipv6_and_parses_role_conflict_487() {
        // L2: Link-local IPv6 candidates (fe80::/10) must be rejected while global IPv6 is accepted.
        let ll = "candidate:1 1 UDP 2122260223 fe80::1234:5678:9abc:def0 54321 typ host";
        assert!(ParsedCandidate::parse_sdp_line(ll).is_none());
        let global = "candidate:1 1 UDP 2122260223 2001:db8::1 54321 typ host";
        assert!(ParsedCandidate::parse_sdp_line(global).is_some());

        // L3: ICE-CONTROLLING / ICE-CONTROLLED tie-breaker parsing and 487 Role Conflict roundtrip.
        let tx = [0xAA; 12];
        let req_ctrl = build_ice_binding_request(tx, "ru", "lu", "pwd123", 1000, true, 0x0102_0304_0506_0708, false);
        let parsed_ctrl = parse_stun_message(&req_ctrl).expect("parse controlling");
        assert_eq!(parsed_ctrl.ice_controlling, Some(0x0102_0304_0506_0708));
        assert_eq!(parsed_ctrl.ice_controlled, None);

        let req_ctld = build_ice_binding_request(tx, "ru", "lu", "pwd123", 1000, false, 0x1112_1314_1516_1718, false);
        let parsed_ctld = parse_stun_message(&req_ctld).expect("parse controlled");
        assert_eq!(parsed_ctld.ice_controlling, None);
        assert_eq!(parsed_ctld.ice_controlled, Some(0x1112_1314_1516_1718));

        let err487 = build_ice_role_conflict_response(tx, "localpwd487");
        let parsed_err = parse_stun_message(&err487).expect("parse 487");
        assert_eq!(parsed_err.msg_type, STUN_BINDING_ERROR);
        assert_eq!(parsed_err.tx_id, tx);
        assert_eq!(parsed_err.error_code, Some(487));
        assert!(verify_stun_integrity(&err487, b"localpwd487"));
        assert!(!verify_stun_integrity(&err487, b"wrongpwd"));
    }

    #[tokio::test]
    async fn turn_tcp_client_filters_mismatched_address_family() {
        let mut client = TurnTcpClient::spawn(Vec::new());
        let v4_relay: SocketAddr = "198.51.100.1:49152".parse().unwrap();
        let v4_peer: SocketAddr = "203.0.113.5:5000".parse().unwrap();
        let v6_peer: SocketAddr = "[2001:db8::5]:5000".parse().unwrap();

        // Unallocated client matches nothing.
        assert!(!client.family_matches(v4_peer));
        assert!(!client.family_matches(v6_peer));

        // Allocated IPv4 relay matches IPv4 peers and rejects IPv6 peers (M1).
        client.relayed_addr = Some(v4_relay);
        assert!(client.family_matches(v4_peer));
        assert!(!client.family_matches(v6_peer));
        client.create_permission(v6_peer);
        assert!(client.permitted_ips.is_empty());
        client.create_permission(v4_peer);
        assert!(client.permitted_ips.contains(&v4_peer.ip()));
    }
}
