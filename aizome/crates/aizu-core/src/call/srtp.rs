//! Signal RingRTC V4 X25519 + HKDF-SHA256 key negotiation and
//! RFC 7714 `AEAD_AES_256_GCM` SRTP packet protection/unprotection.

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as GcmKeyInit};
use hmac::{Hmac, Mac};
use libsignal_protocol::{KeyPair, PublicKey};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const SIGNAL_V4_KDF_INFO_PREFIX: &[u8] = b"Signal_Calling_20200807_SignallingDH_SRTPKey_KDF";
pub const SRTP_KEY_LEN: usize = 32;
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

/// RFC 7714 `AEAD_AES_256_GCM` SRTP/SRTCP directional cipher state.
pub struct SrtpDirection {
    rtp_cipher: Aes256Gcm,
    rtp_salt: [u8; SRTP_SALT_LEN],
    rtcp_cipher: Aes256Gcm,
    rtcp_salt: [u8; SRTP_SALT_LEN],
    ssrc_roc: std::collections::HashMap<u32, (u32, u16, bool)>,
    rtcp_index: u32,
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
            rtp_cipher: Aes256Gcm::new(&rtp_key.into()),
            rtp_salt,
            rtcp_cipher: Aes256Gcm::new(&rtcp_key.into()),
            rtcp_salt,
            ssrc_roc: std::collections::HashMap::new(),
            rtcp_index: 0,
        }
    }

    /// Protect a plaintext RTP packet into an RFC 7714 `AEAD_AES_256_GCM` SRTP packet.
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
            .encrypt(&iv.into(), Payload { msg: payload, aad: header })
            .map_err(|_| SrtpError::AuthFailed)?;

        let mut out = Vec::with_capacity(header_len + ct.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Unprotect an RFC 7714 `AEAD_AES_256_GCM` SRTP packet back into a plaintext RTP packet.
    pub fn unprotect_rtp(&mut self, srtp: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let header_len = rtp_header_len(srtp)?;
        if srtp.len() < header_len + SRTP_GCM_TAG_LEN {
            return Err(SrtpError::PacketTooShort(srtp.len()));
        }
        let seq = u16::from_be_bytes([srtp[2], srtp[3]]);
        let ssrc = u32::from_be_bytes([srtp[8], srtp[9], srtp[10], srtp[11]]);

        let (est_roc, should_advance) = self.estimate_recv_roc(ssrc, seq);
        let iv = build_srtp_gcm_iv(&self.rtp_salt, ssrc, est_roc, seq);

        let header = &srtp[..header_len];
        let ciphertext = &srtp[header_len..];

        let plain = self
            .rtp_cipher
            .decrypt(&iv.into(), Payload { msg: ciphertext, aad: header })
            .map_err(|_| SrtpError::AuthFailed)?;

        if should_advance {
            self.commit_recv_roc(ssrc, est_roc, seq);
        }

        let mut out = Vec::with_capacity(header_len + plain.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&plain);
        Ok(out)
    }

    /// Protect an RTCP packet into an RFC 7714 `AEAD_AES_256_GCM` SRTCP packet.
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
            .encrypt(&iv.into(), Payload { msg: &rtcp[8..], aad: &aad })
            .map_err(|_| SrtpError::AuthFailed)?;

        let mut out = Vec::with_capacity(8 + ct.len() + 4);
        out.extend_from_slice(&rtcp[..8]);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&e_and_idx.to_be_bytes());
        Ok(out)
    }

    /// Unprotect an RFC 7714 `AEAD_AES_256_GCM` SRTCP packet back into plaintext RTCP.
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

        let mut iv = [0u8; 12];
        iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
        iv[8..12].copy_from_slice(&idx.to_be_bytes());
        for i in 0..12 {
            iv[i] ^= self.rtcp_salt[i];
        }

        if encrypted {
            let mut aad = Vec::with_capacity(12);
            aad.extend_from_slice(&srtcp[..8]);
            aad.extend_from_slice(&e_and_idx.to_be_bytes());

            let plain = self
                .rtcp_cipher
                .decrypt(&iv.into(), Payload { msg: &srtcp[8..trailer_off], aad: &aad })
                .map_err(|_| SrtpError::AuthFailed)?;

            let mut out = Vec::with_capacity(8 + plain.len());
            out.extend_from_slice(&srtcp[..8]);
            out.extend_from_slice(&plain);
            Ok(out)
        } else {
            // Unencrypted SRTCP (E=0): header + plaintext body + E|index authenticated, empty msg.
            let body_end = trailer_off - SRTP_GCM_TAG_LEN;
            let mut aad = Vec::with_capacity(body_end + 4);
            aad.extend_from_slice(&srtcp[..body_end]);
            aad.extend_from_slice(&e_and_idx.to_be_bytes());
            let tag = &srtcp[body_end..trailer_off];

            self.rtcp_cipher
                .decrypt(&iv.into(), Payload { msg: tag, aad: &aad })
                .map_err(|_| SrtpError::AuthFailed)?;

            Ok(srtcp[..body_end].to_vec())
        }
    }

    fn advance_send_roc(&mut self, ssrc: u32, seq: u16) -> u32 {
        let entry = self.ssrc_roc.entry(ssrc).or_insert((0, seq, false));
        if entry.2 {
            // Detect 16-bit sequence wraparound
            if seq < entry.1 && entry.1.wrapping_sub(seq) > 32768 {
                entry.0 = entry.0.wrapping_add(1);
            }
            if seq.wrapping_sub(entry.1) < 32768 {
                entry.1 = seq;
            }
        } else {
            entry.1 = seq;
            entry.2 = true;
        }
        entry.0
    }

    fn estimate_recv_roc(&self, ssrc: u32, seq: u16) -> (u32, bool) {
        let Some(&(roc, s_l, init)) = self.ssrc_roc.get(&ssrc) else {
            return (0, true);
        };
        if !init {
            return (0, true);
        }
        if s_l < 32768 {
            if seq.wrapping_sub(s_l) > 32768 {
                (roc.wrapping_sub(1), false)
            } else {
                (roc, seq > s_l)
            }
        } else if s_l.wrapping_sub(32768) > seq {
            (roc.wrapping_add(1), true)
        } else {
            (roc, seq > s_l)
        }
    }

    fn commit_recv_roc(&mut self, ssrc: u32, roc: u32, seq: u16) {
        self.ssrc_roc.insert(ssrc, (roc, seq, true));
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

/// RFC 5869 HKDF-SHA256 (extract + expand).
fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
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
            rtp_cipher: Aes256Gcm::new(&session_key.into()),
            rtp_salt: session_salt,
            rtcp_cipher: Aes256Gcm::new(&session_key.into()),
            rtcp_salt: session_salt,
            ssrc_roc: std::collections::HashMap::new(),
            rtcp_index: 0,
        };
        let protected = dir.protect_rtp(&rtp_pkt).expect("protect");
        assert_eq!(protected, expected_srtp);

        let mut recv = SrtpDirection {
            rtp_cipher: Aes256Gcm::new(&session_key.into()),
            rtp_salt: session_salt,
            rtcp_cipher: Aes256Gcm::new(&session_key.into()),
            rtcp_salt: session_salt,
            ssrc_roc: std::collections::HashMap::new(),
            rtcp_index: 0,
        };
        let unprotected = recv.unprotect_rtp(&protected).expect("unprotect");
        assert_eq!(unprotected, rtp_pkt);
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
    }
}
