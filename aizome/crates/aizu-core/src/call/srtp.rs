//! Signal RingRTC V4 X25519 + HKDF-SHA256 key negotiation and
//! RFC 7714 `AEAD_AES_256_GCM` SRTP packet protection/unprotection.

use aes::{Aes128, Aes256};
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as GcmKeyInit};
use hmac::{Hmac, Mac};
use libsignal_protocol::{KeyPair, PublicKey};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const SIGNAL_V4_KDF_INFO_PREFIX: &[u8] = b"Signal_Calling_20200807_SignallingDH_SRTPKey_KDF";
const SIGNAL_GROUP_KDF_INFO_PREFIX: &[u8] = b"Signal_Group_Call_20211105_SignallingDH_SRTPKey_KDF";
pub const SRTP_KEY_LEN: usize = 32;
pub const SRTP_AES128_KEY_LEN: usize = 16;
pub const SRTP_SALT_LEN: usize = 12;
pub const SRTP_GCM_TAG_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum SrtpError {
    #[error("invalid remote X25519 public key")]
    InvalidRemotePublicKey,
    #[error("X25519 key agreement failed")]
    KeyAgreementFailed,
    #[error("RTP packet too short ({0} bytes)")]
    PacketTooShort(usize),
    #[error("SRTP authentication failed")]
    AuthFailed,
    #[error("SRTP replay detected")]
    Replay,
}

/// Ephemeral X25519 key pair exchanged in RingRTC V4 `ConnectionParametersV4.public_key`.
pub struct CallKeyPair {
    inner: KeyPair,
}

impl CallKeyPair {
    pub fn generate() -> Self {
        Self {
            inner: KeyPair::generate(&mut rand::rng()),
        }
    }

    /// Raw 32-byte X25519 public key (no Signal `0x05` prefix).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key.public_key_bytes().to_vec()
    }

    /// Derive the caller (`offer_key`) and callee (`answer_key`) SRTP master keys & salts
    /// per `signalapp/ringrtc` `negotiate_srtp_keys` (`connection.rs`).
    ///
    /// Both `caller_identity_key` and `callee_identity_key` may be either 33-byte Signal
    /// serialized keys (`0x05 || 32B`) or raw 32-byte Curve25519 keys; the leading `0x05`
    /// type byte is stripped to match Signal Desktop's `publicKey.subarray(1)`.
    pub fn negotiate_srtp_keys(
        &self,
        remote_public_key: &[u8],
        caller_identity_key: &[u8],
        callee_identity_key: &[u8],
    ) -> Result<NegotiatedSrtpKeys, SrtpError> {
        let remote_32: [u8; 32] = remote_public_key
            .try_into()
            .map_err(|_| SrtpError::InvalidRemotePublicKey)?;
        let remote_pk = PublicKey::from_djb_public_key_bytes(&remote_32)
            .map_err(|_| SrtpError::InvalidRemotePublicKey)?;
        let shared = self
            .inner
            .private_key
            .calculate_agreement(&remote_pk)
            .map_err(|_| SrtpError::KeyAgreementFailed)?;
        // Reject all-zero non-contributory DH output.
        if shared.iter().all(|&b| b == 0) {
            return Err(SrtpError::InvalidRemotePublicKey);
        }

        let caller_id = strip_signal_key_prefix(caller_identity_key);
        let callee_id = strip_signal_key_prefix(callee_identity_key);

        let mut info =
            Vec::with_capacity(SIGNAL_V4_KDF_INFO_PREFIX.len() + caller_id.len() + callee_id.len());
        info.extend_from_slice(SIGNAL_V4_KDF_INFO_PREFIX);
        info.extend_from_slice(caller_id);
        info.extend_from_slice(callee_id);

        let salt = [0u8; 32];
        let okm = hkdf_sha256(&salt, &shared, &info, (SRTP_KEY_LEN + SRTP_SALT_LEN) * 2);

        let mut offer_key = [0u8; SRTP_KEY_LEN];
        let mut offer_salt = [0u8; SRTP_SALT_LEN];
        let mut answer_key = [0u8; SRTP_KEY_LEN];
        let mut answer_salt = [0u8; SRTP_SALT_LEN];

        offer_key.copy_from_slice(&okm[0..32]);
        offer_salt.copy_from_slice(&okm[32..44]);
        answer_key.copy_from_slice(&okm[44..76]);
        answer_salt.copy_from_slice(&okm[76..88]);

        Ok(NegotiatedSrtpKeys {
            offer: SrtpMasterKey { key: offer_key, salt: offer_salt },
            answer: SrtpMasterKey { key: answer_key, salt: answer_salt },
        })
    }

    /// Derive Signal Group Call SFU transport `AEAD_AES_128_GCM` SRTP keys
    /// per `signalapp/ringrtc` `core/group_call.rs` (`DheState::negotiate`).
    pub fn negotiate_group_sfu_srtp_keys(
        &self,
        server_dhe_pub_key: &[u8; 32],
        hkdf_extra_info: &[u8],
    ) -> Result<NegotiatedGroupSrtpKeys, SrtpError> {
        let remote_pk = PublicKey::from_djb_public_key_bytes(server_dhe_pub_key)
            .map_err(|_| SrtpError::InvalidRemotePublicKey)?;
        let shared = self
            .inner
            .private_key
            .calculate_agreement(&remote_pk)
            .map_err(|_| SrtpError::KeyAgreementFailed)?;
        if shared.iter().all(|&b| b == 0) {
            return Err(SrtpError::InvalidRemotePublicKey);
        }

        let mut info = Vec::with_capacity(SIGNAL_GROUP_KDF_INFO_PREFIX.len() + hkdf_extra_info.len());
        info.extend_from_slice(SIGNAL_GROUP_KDF_INFO_PREFIX);
        info.extend_from_slice(hkdf_extra_info);

        let salt = [0u8; 32];
        let okm = hkdf_sha256(&salt, &shared, &info, (SRTP_AES128_KEY_LEN + SRTP_SALT_LEN) * 2);

        let mut client_key = [0u8; SRTP_AES128_KEY_LEN];
        let mut client_salt = [0u8; SRTP_SALT_LEN];
        let mut server_key = [0u8; SRTP_AES128_KEY_LEN];
        let mut server_salt = [0u8; SRTP_SALT_LEN];
        client_key.copy_from_slice(&okm[0..16]);
        client_salt.copy_from_slice(&okm[16..28]);
        server_key.copy_from_slice(&okm[28..44]);
        server_salt.copy_from_slice(&okm[44..56]);

        Ok(NegotiatedGroupSrtpKeys {
            client: SrtpMasterKey128 { key: client_key, salt: client_salt },
            server: SrtpMasterKey128 { key: server_key, salt: server_salt },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrtpMasterKey128 {
    pub key: [u8; SRTP_AES128_KEY_LEN],
    pub salt: [u8; SRTP_SALT_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedGroupSrtpKeys {
    pub client: SrtpMasterKey128,
    pub server: SrtpMasterKey128,
}

pub fn strip_signal_key_prefix(key: &[u8]) -> &[u8] {
    if key.len() == 33 && key[0] == 0x05 {
        &key[1..]
    } else {
        key
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrtpMasterKey {
    pub key: [u8; SRTP_KEY_LEN],
    pub salt: [u8; SRTP_SALT_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedSrtpKeys {
    pub offer: SrtpMasterKey,
    pub answer: SrtpMasterKey,
}

/// Per-SSRC ROC + 64-packet sliding replay window (RFC 3711 §3.3.2).
#[derive(Clone, Copy, Debug, Default)]
struct SsrcState {
    roc: u32,
    s_l: u16,
    init: bool,
    replay_mask: u64,
}

impl SsrcState {
    fn highest_index(&self) -> u64 {
        ((self.roc as u64) << 16) | (self.s_l as u64)
    }

    fn check_replay(&self, index: u64) -> Result<(), SrtpError> {
        if !self.init {
            return Ok(());
        }
        let top = self.highest_index();
        if index > top {
            return Ok(());
        }
        let delta = top - index;
        if delta >= 64 {
            return Err(SrtpError::Replay);
        }
        if (self.replay_mask & (1u64 << delta)) != 0 {
            return Err(SrtpError::Replay);
        }
        Ok(())
    }

    fn accept_index(&mut self, index: u64) {
        if !self.init {
            self.roc = (index >> 16) as u32;
            self.s_l = (index & 0xFFFF) as u16;
            self.init = true;
            self.replay_mask = 1;
            return;
        }
        let top = self.highest_index();
        if index > top {
            let delta = index - top;
            self.replay_mask = if delta >= 64 { 1 } else { (self.replay_mask << delta) | 1 };
            self.roc = (index >> 16) as u32;
            self.s_l = (index & 0xFFFF) as u16;
        } else {
            let delta = top - index;
            if delta < 64 {
                self.replay_mask |= 1u64 << delta;
            }
        }
    }
}

enum SrtpAead {
    Aes256(Aes256Gcm),
    Aes128(Aes128Gcm),
}

impl SrtpAead {
    fn encrypt(&self, iv: &[u8; 12], payload: Payload<'_, '_>) -> Result<Vec<u8>, SrtpError> {
        match self {
            Self::Aes256(c) => c.encrypt(iv.into(), payload).map_err(|_| SrtpError::AuthFailed),
            Self::Aes128(c) => c.encrypt(iv.into(), payload).map_err(|_| SrtpError::AuthFailed),
        }
    }

    fn decrypt(&self, iv: &[u8; 12], payload: Payload<'_, '_>) -> Result<Vec<u8>, SrtpError> {
        match self {
            Self::Aes256(c) => c.decrypt(iv.into(), payload).map_err(|_| SrtpError::AuthFailed),
            Self::Aes128(c) => c.decrypt(iv.into(), payload).map_err(|_| SrtpError::AuthFailed),
        }
    }
}

#[derive(Default)]
struct RtcpReplayState {
    init: bool,
    max_idx: u32,
    mask: u64,
}

/// RFC 7714 `AEAD_AES_256_GCM` / `AEAD_AES_128_GCM` SRTP/SRTCP directional cipher state.
pub struct SrtpDirection {
    rtp_cipher: SrtpAead,
    rtp_salt: [u8; SRTP_SALT_LEN],
    rtcp_cipher: SrtpAead,
    rtcp_salt: [u8; SRTP_SALT_LEN],
    ssrc_state: std::collections::HashMap<u32, SsrcState>,
    rtcp_index: u32,
    rtcp_recv_by_ssrc: std::collections::HashMap<u32, RtcpReplayState>,
}

impl SrtpDirection {
    pub fn from_master(master: &SrtpMasterKey) -> Self {
        let mut rtp_key = [0u8; SRTP_KEY_LEN];
        let mut rtp_salt = [0u8; SRTP_SALT_LEN];
        let mut rtcp_key = [0u8; SRTP_KEY_LEN];
        let mut rtcp_salt = [0u8; SRTP_SALT_LEN];

        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x00, &mut rtp_key);
        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x02, &mut rtp_salt);
        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x03, &mut rtcp_key);
        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x05, &mut rtcp_salt);

        Self {
            rtp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&rtp_key.into())),
            rtp_salt,
            rtcp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&rtcp_key.into())),
            rtcp_salt,
            ssrc_state: std::collections::HashMap::new(),
            rtcp_index: 0,
            rtcp_recv_by_ssrc: std::collections::HashMap::new(),
        }
    }

    pub fn from_master_aes128(master: &SrtpMasterKey128) -> Self {
        let mut rtp_key = [0u8; SRTP_AES128_KEY_LEN];
        let mut rtp_salt = [0u8; SRTP_SALT_LEN];
        let mut rtcp_key = [0u8; SRTP_AES128_KEY_LEN];
        let mut rtcp_salt = [0u8; SRTP_SALT_LEN];

        srtp_kdf_aes128_ctr(&master.key, &master.salt, 0x00, &mut rtp_key);
        srtp_kdf_aes128_ctr(&master.key, &master.salt, 0x02, &mut rtp_salt);
        srtp_kdf_aes128_ctr(&master.key, &master.salt, 0x03, &mut rtcp_key);
        srtp_kdf_aes128_ctr(&master.key, &master.salt, 0x05, &mut rtcp_salt);

        Self {
            rtp_cipher: SrtpAead::Aes128(Aes128Gcm::new(&rtp_key.into())),
            rtp_salt,
            rtcp_cipher: SrtpAead::Aes128(Aes128Gcm::new(&rtcp_key.into())),
            rtcp_salt,
            ssrc_state: std::collections::HashMap::new(),
            rtcp_index: 0,
            rtcp_recv_by_ssrc: std::collections::HashMap::new(),
        }
    }

    /// Protect a plaintext RTP packet into an RFC 7714 AEAD-AES-GCM SRTP packet.
    pub fn protect_rtp(&mut self, rtp: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let header_len = rtp_header_len(rtp)?;
        let seq = u16::from_be_bytes([rtp[2], rtp[3]]);
        let ssrc = u32::from_be_bytes([rtp[8], rtp[9], rtp[10], rtp[11]]);

        let roc = self.advance_send_roc(ssrc, seq);
        let iv = build_srtp_gcm_iv(&self.rtp_salt, ssrc, roc, seq);

        let header = &rtp[..header_len];
        let payload = &rtp[header_len..];

        let ct = self
            .rtp_cipher
            .encrypt(&iv, Payload { msg: payload, aad: header })?;

        let mut out = Vec::with_capacity(header_len + ct.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Unprotect an RFC 7714 AEAD-AES-GCM SRTP packet back into a plaintext RTP packet.
    pub fn unprotect_rtp(&mut self, srtp: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let header_len = rtp_header_len(srtp)?;
        if srtp.len() < header_len + SRTP_GCM_TAG_LEN {
            return Err(SrtpError::PacketTooShort(srtp.len()));
        }
        let seq = u16::from_be_bytes([srtp[2], srtp[3]]);
        let ssrc = u32::from_be_bytes([srtp[8], srtp[9], srtp[10], srtp[11]]);

        let est_roc = self.estimate_recv_roc(ssrc, seq)?;
        let packet_index = ((est_roc as u64) << 16) | (seq as u64);
        if let Some(st) = self.ssrc_state.get(&ssrc) {
            st.check_replay(packet_index)?;
        }

        let iv = build_srtp_gcm_iv(&self.rtp_salt, ssrc, est_roc, seq);

        let header = &srtp[..header_len];
        let ciphertext = &srtp[header_len..];

        let plain = self
            .rtp_cipher
            .decrypt(&iv, Payload { msg: ciphertext, aad: header })?;

        self.ssrc_state.entry(ssrc).or_default().accept_index(packet_index);

        let mut out = Vec::with_capacity(header_len + plain.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&plain);
        Ok(out)
    }

    /// Protect an RTCP packet into an RFC 7714 AEAD-AES-GCM SRTCP packet.
    pub fn protect_rtcp(&mut self, rtcp: &[u8]) -> Result<Vec<u8>, SrtpError> {
        if rtcp.len() < 8 {
            return Err(SrtpError::PacketTooShort(rtcp.len()));
        }
        let ssrc = u32::from_be_bytes([rtcp[4], rtcp[5], rtcp[6], rtcp[7]]);
        let idx = self.rtcp_index & 0x7FFF_FFFF;
        self.rtcp_index = self.rtcp_index.wrapping_add(1) & 0x7FFF_FFFF;
        let e_and_idx = 0x8000_0000u32 | idx;

        let mut iv = [0u8; 12];
        iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
        iv[8..12].copy_from_slice(&idx.to_be_bytes());
        for i in 0..12 {
            iv[i] ^= self.rtcp_salt[i];
        }

        let mut aad = Vec::with_capacity(12);
        aad.extend_from_slice(&rtcp[..8]);
        aad.extend_from_slice(&e_and_idx.to_be_bytes());

        let ct = self
            .rtcp_cipher
            .encrypt(&iv, Payload { msg: &rtcp[8..], aad: &aad })?;

        let mut out = Vec::with_capacity(8 + ct.len() + 4);
        out.extend_from_slice(&rtcp[..8]);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&e_and_idx.to_be_bytes());
        Ok(out)
    }

    /// Unprotect an RFC 7714 AEAD-AES-GCM SRTCP packet back into plaintext RTCP.
    pub fn unprotect_rtcp(&mut self, srtcp: &[u8]) -> Result<Vec<u8>, SrtpError> {
        // Minimum: 8B RTCP header + 16B GCM tag + 4B E|SRTCP_index = 28 bytes.
        if srtcp.len() < 8 + SRTP_GCM_TAG_LEN + 4 {
            return Err(SrtpError::PacketTooShort(srtcp.len()));
        }
        let trailer_off = srtcp.len() - 4;
        let e_and_idx = u32::from_be_bytes([
            srtcp[trailer_off],
            srtcp[trailer_off + 1],
            srtcp[trailer_off + 2],
            srtcp[trailer_off + 3],
        ]);
        let encrypted = (e_and_idx & 0x8000_0000) != 0;
        let idx = e_and_idx & 0x7FFF_FFFF;
        let ssrc = u32::from_be_bytes([srtcp[4], srtcp[5], srtcp[6], srtcp[7]]);

        // RFC 3711 §3.4 SRTCP 64-packet sliding replay window check before decrypting.
        // Pre-check per-SSRC SRTCP replay window (64-packet sliding window) before decryption.
        if let Some(st) = self.rtcp_recv_by_ssrc.get(&ssrc)
            && st.init
            && idx <= st.max_idx
        {
            let delta = st.max_idx - idx;
            if delta >= 64 || (st.mask & (1u64 << delta)) != 0 {
                return Err(SrtpError::Replay);
            }
        }

        let mut iv = [0u8; 12];
        iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
        iv[8..12].copy_from_slice(&idx.to_be_bytes());
        for i in 0..12 {
            iv[i] ^= self.rtcp_salt[i];
        }

        let out = if encrypted {
            let mut aad = Vec::with_capacity(12);
            aad.extend_from_slice(&srtcp[..8]);
            aad.extend_from_slice(&e_and_idx.to_be_bytes());

            let plain = self
                .rtcp_cipher
                .decrypt(&iv, Payload { msg: &srtcp[8..trailer_off], aad: &aad })?;

            let mut out = Vec::with_capacity(8 + plain.len());
            out.extend_from_slice(&srtcp[..8]);
            out.extend_from_slice(&plain);
            out
        } else {
            // Unencrypted SRTCP (E=0): header + plaintext body + E|index authenticated, empty msg.
            let body_end = trailer_off - SRTP_GCM_TAG_LEN;
            let mut aad = Vec::with_capacity(body_end + 4);
            aad.extend_from_slice(&srtcp[..body_end]);
            aad.extend_from_slice(&e_and_idx.to_be_bytes());
            let tag = &srtcp[body_end..trailer_off];

            self.rtcp_cipher
                .decrypt(&iv, Payload { msg: tag, aad: &aad })?;

            srtcp[..body_end].to_vec()
        };

        // Commit per-SSRC SRTCP replay state only after AEAD authentication succeeded.
        let st = self.rtcp_recv_by_ssrc.entry(ssrc).or_default();
        if !st.init {
            st.init = true;
            st.max_idx = idx;
            st.mask = 1;
        } else if idx > st.max_idx {
            let delta = idx - st.max_idx;
            st.mask = if delta >= 64 { 1 } else { (st.mask << delta) | 1 };
            st.max_idx = idx;
        } else {
            let delta = st.max_idx - idx;
            if delta < 64 {
                st.mask |= 1u64 << delta;
            }
        }
        Ok(out)
    }

    fn advance_send_roc(&mut self, ssrc: u32, seq: u16) -> u32 {
        let entry = self.ssrc_state.entry(ssrc).or_default();
        if entry.init {
            // Detect 16-bit sequence wraparound
            if seq < entry.s_l && entry.s_l.wrapping_sub(seq) > 32768 {
                entry.roc = entry.roc.wrapping_add(1);
            }
            if seq.wrapping_sub(entry.s_l) < 32768 {
                entry.s_l = seq;
            }
        } else {
            entry.s_l = seq;
            entry.init = true;
        }
        entry.roc
    }

    /// RFC 3711 Appendix A ROC estimation (fixes unsigned wrap bug for `seq < s_l` when `s_l < 32768`).
    fn estimate_recv_roc(&self, ssrc: u32, seq: u16) -> Result<u32, SrtpError> {
        let Some(st) = self.ssrc_state.get(&ssrc) else {
            return Ok(0);
        };
        if !st.init {
            return Ok(0);
        }
        let s_l = st.s_l;
        let roc = st.roc;
        if s_l < 32768 {
            if seq > s_l && (seq - s_l) > 32768 {
                // Packet wrapped backward into the previous ROC.
                roc.checked_sub(1).ok_or(SrtpError::Replay)
            } else {
                Ok(roc)
            }
        } else if s_l - 32768 > seq {
            Ok(roc.wrapping_add(1))
        } else {
            Ok(roc)
        }
    }
}

/// Paired send + receive SRTP contexts for an active call.
pub struct SrtpSession {
    pub send: SrtpDirection,
    pub recv: SrtpDirection,
}

impl SrtpSession {
    pub fn new(keys: &NegotiatedSrtpKeys, is_caller: bool) -> Self {
        if is_caller {
            Self {
                send: SrtpDirection::from_master(&keys.offer),
                recv: SrtpDirection::from_master(&keys.answer),
            }
        } else {
            Self {
                send: SrtpDirection::from_master(&keys.answer),
                recv: SrtpDirection::from_master(&keys.offer),
            }
        }
    }

    pub fn new_group_sfu(keys: &NegotiatedGroupSrtpKeys) -> Self {
        Self {
            send: SrtpDirection::from_master_aes128(&keys.client),
            recv: SrtpDirection::from_master_aes128(&keys.server),
        }
    }
}

/// Compute the byte length of an RTP header (12B fixed + CSRC list + optional extension).
pub fn rtp_header_len(pkt: &[u8]) -> Result<usize, SrtpError> {
    if pkt.len() < 12 {
        return Err(SrtpError::PacketTooShort(pkt.len()));
    }
    let cc = (pkt[0] & 0x0F) as usize;
    let has_ext = (pkt[0] & 0x10) != 0;
    let mut len = 12 + cc * 4;
    if pkt.len() < len {
        return Err(SrtpError::PacketTooShort(pkt.len()));
    }
    if has_ext {
        if pkt.len() < len + 4 {
            return Err(SrtpError::PacketTooShort(pkt.len()));
        }
        let ext_words = u16::from_be_bytes([pkt[len + 2], pkt[len + 3]]) as usize;
        len += 4 + ext_words * 4;
        if pkt.len() < len {
            return Err(SrtpError::PacketTooShort(pkt.len()));
        }
    }
    Ok(len)
}

/// Extract the unpadded RTP payload slice from a decrypted RFC 3550 RTP packet.
/// Strips trailing RFC 3550 padding when the P bit (`0x20`) is set, and returns
/// `None` if the header or padding length is malformed.
pub fn rtp_payload_slice(plain_rtp: &[u8]) -> Option<&[u8]> {
    let hdr_len = rtp_header_len(plain_rtp).ok()?;
    let has_padding = (plain_rtp[0] & 0x20) != 0;
    let payload_end = if has_padding {
        if plain_rtp.len() <= hdr_len {
            return None;
        }
        let pad_len = *plain_rtp.last()? as usize;
        if pad_len == 0 || hdr_len + pad_len > plain_rtp.len() {
            return None;
        }
        plain_rtp.len() - pad_len
    } else {
        plain_rtp.len()
    };
    Some(&plain_rtp[hdr_len..payload_end])
}

/// RFC 7714 §8.1 12-byte GCM IV:
/// `salt XOR (0x0000 || SSRC (4B) || ROC (4B) || SEQ (2B))`.
fn build_srtp_gcm_iv(salt: &[u8; SRTP_SALT_LEN], ssrc: u32, roc: u32, seq: u16) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
    iv[6..10].copy_from_slice(&roc.to_be_bytes());
    iv[10..12].copy_from_slice(&seq.to_be_bytes());
    for i in 0..12 {
        iv[i] ^= salt[i];
    }
    iv
}

/// RFC 3711 §4.3.1 / RFC 7714 §13 AES-256-CTR PRF KDF (index = 0, key_derivation_rate = 0).
///
/// For 12-byte master salt (RFC 7714):
/// `x = (master_salt || 0x0000) XOR (0^7 || label || 0^6)` -> 14 bytes,
/// counter block = `x || block_index(u16 BE)` -> 16 bytes.
fn srtp_kdf_aes256_ctr(
    master_key: &[u8; SRTP_KEY_LEN],
    master_salt: &[u8; SRTP_SALT_LEN],
    label: u8,
    out: &mut [u8],
) {
    let cipher = Aes256::new(GenericArray::from_slice(master_key));
    let mut base = [0u8; 16];
    base[..12].copy_from_slice(master_salt);
    base[7] ^= label;

    let mut written = 0usize;
    let mut ctr = 0u16;
    while written < out.len() {
        let mut block = GenericArray::clone_from_slice(&base);
        let ctr_be = ctr.to_be_bytes();
        block[14] = ctr_be[0];
        block[15] = ctr_be[1];
        cipher.encrypt_block(&mut block);
        let take = (out.len() - written).min(16);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        ctr = ctr.wrapping_add(1);
    }
}

fn srtp_kdf_aes128_ctr(
    master_key: &[u8; SRTP_AES128_KEY_LEN],
    master_salt: &[u8; SRTP_SALT_LEN],
    label: u8,
    out: &mut [u8],
) {
    let cipher = Aes128::new(GenericArray::from_slice(master_key));
    let mut base = [0u8; 16];
    base[..12].copy_from_slice(master_salt);
    base[7] ^= label;

    let mut written = 0usize;
    let mut ctr = 0u16;
    while written < out.len() {
        let mut block = GenericArray::clone_from_slice(&base);
        let ctr_be = ctr.to_be_bytes();
        block[14] = ctr_be[0];
        block[15] = ctr_be[1];
        cipher.encrypt_block(&mut block);
        let take = (out.len() - written).min(16);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        ctr = ctr.wrapping_add(1);
    }
}

/// RFC 5869 HKDF-SHA256 (extract + expand).
pub(crate) fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC key");
    mac.update(ikm);
    let prk = mac.finalize().into_bytes();

    let mut okm = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC PRK");
        m.update(&prev);
        m.update(info);
        m.update(&[counter]);
        let t = m.finalize().into_bytes();
        prev = t.to_vec();
        let take = (len - okm.len()).min(t.len());
        okm.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }
    okm
}

/// Build a standard 12-byte RTP packet (V=2, no padding, no extension, no CSRCs).
pub fn build_rtp_packet(pt: u8, marker: bool, seq: u16, timestamp: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + payload.len());
    pkt.push(0x80); // V=2, P=0, X=0, CC=0
    pkt.push((pt & 0x7F) | if marker { 0x80 } else { 0x00 });
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&timestamp.to_be_bytes());
    pkt.extend_from_slice(&ssrc.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Demux check per RFC 5761: RTCP packet types 200..=211 (SR, RR, SDES, BYE, APP, RTPFB, PSFB).
pub fn is_rtcp_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && (pkt[0] & 0xC0) == 0x80 && (200..=211).contains(&pkt[1])
}

/// Build an RFC 4585 §6.3.1 Picture Loss Indication (PLI, PT=206, FMT=1) RTCP packet.
pub fn build_rtcp_pli(sender_ssrc: u32, media_ssrc: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12);
    pkt.push(0x81); // V=2, P=0, FMT=1 (PLI)
    pkt.push(206);  // PSFB
    pkt.extend_from_slice(&2u16.to_be_bytes()); // length = 2 (3 words - 1)
    pkt.extend_from_slice(&sender_ssrc.to_be_bytes());
    pkt.extend_from_slice(&media_ssrc.to_be_bytes());
    pkt
}

/// Build an RFC 5104 §4.3.1 Full Intra Request (FIR, PT=206, FMT=4) RTCP packet.
pub fn build_rtcp_fir(sender_ssrc: u32, media_ssrc: u32, seq_nr: u8) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(20);
    pkt.push(0x84); // V=2, P=0, FMT=4 (FIR)
    pkt.push(206);  // PSFB
    pkt.extend_from_slice(&4u16.to_be_bytes()); // length = 4 (5 words - 1)
    pkt.extend_from_slice(&sender_ssrc.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // media source SSRC = 0 for FIR
    pkt.extend_from_slice(&media_ssrc.to_be_bytes());
    pkt.push(seq_nr);
    pkt.extend_from_slice(&[0, 0, 0]);
    pkt
}

/// Walk a compound RTCP packet and return `true` if it contains a PLI or FIR requesting
/// a keyframe for `target_ssrc`.
pub fn rtcp_contains_keyframe_request(rtcp: &[u8], target_ssrc: u32) -> bool {
    let mut off = 0usize;
    while off + 4 <= rtcp.len() {
        let v = (rtcp[off] >> 6) & 0x03;
        if v != 2 {
            break;
        }
        let fmt = rtcp[off] & 0x1F;
        let pt = rtcp[off + 1];
        let words = u16::from_be_bytes([rtcp[off + 2], rtcp[off + 3]]) as usize;
        let pkt_len = (words + 1) * 4;
        if off + pkt_len > rtcp.len() {
            break;
        }
        let chunk = &rtcp[off..off + pkt_len];
        if pt == 206 {
            // PSFB: FMT=1 is PLI, FMT=4 is FIR.
            if fmt == 1 && chunk.len() >= 12 {
                let media_ssrc = u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                if media_ssrc == target_ssrc || media_ssrc == 0 {
                    return true;
                }
            } else if fmt == 4 && chunk.len() >= 20 {
                let mut fci = 12;
                while fci + 8 <= chunk.len() {
                    let ssrc = u32::from_be_bytes([
                        chunk[fci],
                        chunk[fci + 1],
                        chunk[fci + 2],
                        chunk[fci + 3],
                    ]);
                    if ssrc == target_ssrc {
                        return true;
                    }
                    fci += 8;
                }
            }
        }
        off += pkt_len;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7714 §16.2 official `AEAD_AES_256_GCM` test vector!
    #[test]
    fn rfc7714_aes256_gcm_test_vector() {
        let session_key: [u8; 32] = hex::decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let session_salt: [u8; 12] = hex::decode("517569642070726f2071756f")
            .unwrap()
            .try_into()
            .unwrap();
        let rtp_pkt = hex::decode(
            "8040f17b8041f8d35501a0b247616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573",
        )
        .unwrap();
        let expected_srtp = hex::decode(
            "8040f17b8041f8d35501a0b232b1de78a822fe12ef9f78fa332e33aab18012389a58e2f3b50b2a0276ffae0f1ba63799b87b7aa3db36dfffd6b0f9bb7878d7a76c13",
        )
        .unwrap();

        let mut dir = SrtpDirection {
            rtp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&session_key.into())),
            rtp_salt: session_salt,
            rtcp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&session_key.into())),
            rtcp_salt: session_salt,
            ssrc_state: std::collections::HashMap::new(),
            rtcp_index: 0,
            rtcp_recv_by_ssrc: std::collections::HashMap::new(),
        };
        let protected = dir.protect_rtp(&rtp_pkt).expect("protect");
        assert_eq!(protected, expected_srtp);

        let mut recv = SrtpDirection {
            rtp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&session_key.into())),
            rtp_salt: session_salt,
            rtcp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&session_key.into())),
            rtcp_salt: session_salt,
            ssrc_state: std::collections::HashMap::new(),
            rtcp_index: 0,
            rtcp_recv_by_ssrc: std::collections::HashMap::new(),
        };
        let unprotected = recv.unprotect_rtp(&protected).expect("unprotect");
        assert_eq!(unprotected, rtp_pkt);
        // Replay MUST be rejected.
        assert!(matches!(recv.unprotect_rtp(&protected), Err(SrtpError::Replay)));
    }

    /// Verify RFC 7714 §13 AES-256-CTR KDF inside `SrtpDirection::from_master` end-to-end
    /// (ensuring label placement `base[7] ^= label`, session key/salt derivation, AEAD
    /// protection, tamper detection, and replay rejection are all exercised via `from_master`).
    #[test]
    fn srtp_from_master_kdf_roundtrip_and_tamper() {
        let master = SrtpMasterKey {
            key: [0xA5; SRTP_KEY_LEN],
            salt: [0x5A; SRTP_SALT_LEN],
        };
        // Cross-check KDF labels 0x00 (RTP key) and 0x02 (RTP salt) match direct AES-256-CTR PRF.
        let mut expected_rtp_key = [0u8; SRTP_KEY_LEN];
        let mut expected_rtp_salt = [0u8; SRTP_SALT_LEN];
        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x00, &mut expected_rtp_key);
        srtp_kdf_aes256_ctr(&master.key, &master.salt, 0x02, &mut expected_rtp_salt);

        let mut sender = SrtpDirection::from_master(&master);
        assert_eq!(sender.rtp_salt, expected_rtp_salt);
        assert_ne!(sender.rtp_salt, master.salt);
        assert_ne!(sender.rtcp_salt, sender.rtp_salt);

        let mut manual_recv = SrtpDirection {
            rtp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&expected_rtp_key.into())),
            rtp_salt: expected_rtp_salt,
            rtcp_cipher: SrtpAead::Aes256(Aes256Gcm::new(&expected_rtp_key.into())),
            rtcp_salt: expected_rtp_salt,
            ssrc_state: std::collections::HashMap::new(),
            rtcp_index: 0,
            rtcp_recv_by_ssrc: std::collections::HashMap::new(),
        };
        let mut kdf_recv = SrtpDirection::from_master(&master);

        let rtp = build_rtp_packet(102, false, 42, 9600, 0x1234_5678, b"kdf-derived-payload");
        let enc = sender.protect_rtp(&rtp).expect("protect");
        assert_eq!(manual_recv.unprotect_rtp(&enc).expect("manual unprotect"), rtp);
        assert_eq!(kdf_recv.unprotect_rtp(&enc).expect("kdf unprotect"), rtp);

        // Tampered header AAD or ciphertext must fail AEAD authentication.
        let mut bad_hdr = enc.clone();
        bad_hdr[3] ^= 0x01;
        assert!(matches!(kdf_recv.unprotect_rtp(&bad_hdr), Err(SrtpError::AuthFailed)));
        assert!(matches!(kdf_recv.unprotect_rtp(&enc), Err(SrtpError::Replay)));
    }

    #[test]
    fn signal_v4_negotiation_and_duplex_srtp_roundtrip() {
        let caller_kp = CallKeyPair::generate();
        let callee_kp = CallKeyPair::generate();

        let mut caller_id = vec![0x05u8];
        caller_id.extend_from_slice(&[0x11u8; 32]);
        let mut callee_id = vec![0x05u8];
        callee_id.extend_from_slice(&[0x22u8; 32]);

        let caller_keys = caller_kp
            .negotiate_srtp_keys(&callee_kp.public_key_bytes(), &caller_id, &callee_id)
            .expect("caller keys");
        let callee_keys = callee_kp
            .negotiate_srtp_keys(&caller_kp.public_key_bytes(), &caller_id, &callee_id)
            .expect("callee keys");
        assert_eq!(caller_keys, callee_keys);

        let mut caller_srtp = SrtpSession::new(&caller_keys, true);
        let mut callee_srtp = SrtpSession::new(&callee_keys, false);

        // Caller -> Callee Opus packet (PT=102, SSRC=1002)
        let pkt = build_rtp_packet(102, false, 1, 2880, 1002, b"opus-frame-1");
        let enc = caller_srtp.send.protect_rtp(&pkt).expect("caller protect");
        let dec = callee_srtp.recv.unprotect_rtp(&enc).expect("callee unprotect");
        assert_eq!(dec, pkt);

        // Callee -> Caller RTP Data packet (PT=101, SSRC=0xD)
        let dpkt = build_rtp_packet(101, false, 1, 1, 0xD, b"accepted-proto");
        let denc = callee_srtp.send.protect_rtp(&dpkt).expect("callee protect");
        let ddec = caller_srtp.recv.unprotect_rtp(&denc).expect("caller unprotect");
        assert_eq!(ddec, dpkt);

        // SRTCP PLI + FIR round-trip
        let pli = build_rtcp_pli(2003, 1003);
        assert!(is_rtcp_packet(&pli));
        let enc_pli = callee_srtp.send.protect_rtcp(&pli).expect("protect pli");
        assert!(is_rtcp_packet(&enc_pli));
        let dec_pli = caller_srtp.recv.unprotect_rtcp(&enc_pli).expect("unprotect pli");
        assert_eq!(dec_pli, pli);
        assert!(rtcp_contains_keyframe_request(&dec_pli, 1003));
        assert!(!rtcp_contains_keyframe_request(&dec_pli, 2003));

        let fir = build_rtcp_fir(1003, 2003, 7);
        let enc_fir = caller_srtp.send.protect_rtcp(&fir).expect("protect fir");
        let dec_fir = callee_srtp.recv.unprotect_rtcp(&enc_fir).expect("unprotect fir");
        assert_eq!(dec_fir, fir);
        assert!(rtcp_contains_keyframe_request(&dec_fir, 2003));
        // SRTCP replay MUST be rejected.
        assert!(matches!(callee_srtp.recv.unprotect_rtcp(&enc_fir), Err(SrtpError::Replay)));

        // Out-of-order packets in first half of seq space (`s_l < 32768`) MUST succeed!
        let p498 = build_rtp_packet(108, false, 498, 90000, 1003, b"vp8-498");
        let p499 = build_rtp_packet(108, false, 499, 90000, 1003, b"vp8-499");
        let p500 = build_rtp_packet(108, true, 500, 90000, 1003, b"vp8-500");
        let e498 = caller_srtp.send.protect_rtp(&p498).expect("e498");
        let e499 = caller_srtp.send.protect_rtp(&p499).expect("e499");
        let e500 = caller_srtp.send.protect_rtp(&p500).expect("e500");
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e500).expect("recv 500"), p500);
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e499).expect("recv 499 out-of-order"), p499);
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e498).expect("recv 498 out-of-order"), p498);
        assert!(matches!(callee_srtp.recv.unprotect_rtp(&e499), Err(SrtpError::Replay)));

        // Wraparound across ROC 0 -> 1 and late packet from ROC 0 MUST succeed!
        let p65534 = build_rtp_packet(108, false, 65534, 180000, 1004, b"vp8-wrap-a");
        let p65535 = build_rtp_packet(108, false, 65535, 180000, 1004, b"vp8-wrap-b");
        let p0 = build_rtp_packet(108, false, 0, 180000, 1004, b"vp8-wrap-c");
        let p1 = build_rtp_packet(108, true, 1, 180000, 1004, b"vp8-wrap-d");
        let e65534 = caller_srtp.send.protect_rtp(&p65534).expect("e65534");
        let e65535 = caller_srtp.send.protect_rtp(&p65535).expect("e65535");
        let e0 = caller_srtp.send.protect_rtp(&p0).expect("e0");
        let e1 = caller_srtp.send.protect_rtp(&p1).expect("e1");
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e65535).expect("recv 65535"), p65535);
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e1).expect("recv 1 across wrap"), p1);
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e0).expect("recv 0 out-of-order"), p0);
        assert_eq!(callee_srtp.recv.unprotect_rtp(&e65534).expect("recv 65534 across ROC 1->0"), p65534);
    }

    #[test]
    fn rtp_payload_slice_strips_rfc3550_padding_and_rejects_malformed() {
        // 1. Unpadded packet returns full payload.
        let unpadded = build_rtp_packet(102, false, 1, 960, 1002, b"opus-frame");
        assert_eq!(rtp_payload_slice(&unpadded), Some(b"opus-frame".as_slice()));

        // 2. Padded packet (P = 0x20) trims trailing padding bytes.
        let mut padded = build_rtp_packet(102, false, 2, 1920, 1002, b"opus-frame\x00\x00\x00\x04");
        padded[0] |= 0x20;
        assert_eq!(rtp_payload_slice(&padded), Some(b"opus-frame".as_slice()));

        // 3. Padding-only bandwidth probing packet returns empty payload slice.
        let mut probe = build_rtp_packet(102, false, 3, 2880, 1002, &[0, 0, 0, 0, 5]);
        probe[0] |= 0x20;
        assert_eq!(rtp_payload_slice(&probe), Some([].as_slice()));

        // 4. Zero pad_len or pad_len exceeding payload length is rejected.
        let mut bad_zero = build_rtp_packet(102, false, 4, 3840, 1002, &[1, 2, 0]);
        bad_zero[0] |= 0x20;
        assert_eq!(rtp_payload_slice(&bad_zero), None);

        let mut bad_over = build_rtp_packet(102, false, 5, 4800, 1002, &[1, 2, 10]);
        bad_over[0] |= 0x20;
        assert_eq!(rtp_payload_slice(&bad_over), None);
    }
}
