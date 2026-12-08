//! Pure-Rust Signal Group Call SFU client & E2EE media frame cipher
//! (wire-compatible with `signalapp/ringrtc` v2.75.0 & `Signal-Calling-Service`).
//!
//! Architecture:
//! - Group membership proof via `zkgroup` (`GroupSecretParams` + `AuthCredentialWithPni` ->
//!   `GET https://storage.signal.org/v2/groups/token` -> `ExternalGroupCredential.token`)
//! - SFU signaling via `PUT https://sfu.voip.signal.org/v2/conference/participants`
//! - Transport encryption: X25519 + HKDF-SHA256 -> RFC 7714 `AEAD_AES_128_GCM` SRTP/SRTCP
//! - End-to-end media encryption: RingRTC ratcheting AES-256-CTR + 16B HMAC-SHA256 + 21B footer
//! - SSRC multiplexing by `demux_id`:
//!   - `SSRC = 1, PT = 101`: `DeviceToSfu` / `SfuToDevice` SFU control channel
//!   - `SSRC = demux_id | 0x0, PT = 102`: E2EE Opus audio (multi-participant mixer -> PipeWire)
//!   - `SSRC = demux_id | 0x2, PT = 108`: E2EE VP8 video (per-participant depacketizer + decoder)
//!   - `SSRC = demux_id | 0xD, PT = 101`: E2EE `DeviceToDevice` heartbeat / leaving

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes::Aes256;
use aizu_protocol::{
    CallPhase, CoreError, WireCallParticipant, WireCallState, WireVideoFrame,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use prost::Message as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::call::audio::{
    OPUS_FRAME_SAMPLES, OpusVoiceDecoder, OpusVoiceEncoder, PipeWireCallAudio,
};
use crate::call::devices::SelectedMediaDevices;
use crate::call::screencast::{ScreenCastCapture, ScreenCastPickerHandle};
use crate::call::ice::{
    CandidateKind, STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, build_ice_binding_request,
    build_ice_binding_response, compute_priority, is_stun_packet, parse_stun_message,
    random_ice_pwd, random_ice_ufrag, random_tx_id, verify_stun_integrity,
};
use crate::call::srtp::{
    CallKeyPair, SrtpSession, build_rtcp_pli, build_rtp_packet, hkdf_sha256, is_rtcp_packet,
    rtcp_contains_keyframe_request, rtp_payload_slice,
};
use crate::call::video::{
    CameraCapture, DEFAULT_VIDEO_BITRATE_KBPS, DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_HEIGHT,
    DEFAULT_VIDEO_WIDTH, MAX_VP8_RTP_PAYLOAD, RED_PT, VIDEO_CLOCK_HZ, VP8_PT,
    Vp8Decoder, Vp8Depacketizer, Vp8Encoder, packetize_vp8, unwrap_red_primary,
};
use crate::call::{CallManager, OPUS_PT, RTP_DATA_PT};
use crate::db::{AccountCredentials, core_err, now_ms};
use crate::net::SignalNet;
use crate::proto::group_call::{
    DeviceToDevice, DeviceToSfu, MrpHeader, SfuToDevice,
    device_to_device::{Heartbeat, Leaving, MediaKey},
    device_to_sfu::{LeaveMessage, VideoRequestMessage, video_request_message::VideoRequest},
};
use crate::proto::signalservice::{
    self, CallMessage, Content, DataMessage, GroupContextV2,
    call_message::Opaque as CallOpaque,
    data_message::GroupCallUpdate,
};

type HmacSha256 = Hmac<Sha256>;

pub const SIGNAL_SFU_URL: &str = "https://sfu.voip.signal.org";
pub const SIGNAL_STORAGE_URL: &str = "https://storage.signal.org";

/// Signal production zkgroup `serverPublicParams` (from `Signal-Desktop/config/production.json`).
pub(crate) const PROD_SERVER_PUBLIC_PARAMS_B64: &str = "AMhf5ywVwITZMsff/eCyudZx9JDmkkkbV6PInzG4p8x3VqVJSFiMvnvlEKWuRob/1eaIetR31IYeAbm0NdOuHH8Qi+Rexi1wLlpzIo1gstHWBfZzy1+qHRV5A4TqPp15YzBPm0WSggW6PbSn+F4lf57VCnHF7p8SvzAA2ZZJPYJURt8X7bbg+H3i+PEjH9DXItNEqs2sNcug37xZQDLm7X36nOoGPs54XsEGzPdEV+itQNGUFEjY6X9Uv+Acuks7NpyGvCoKxGwgKgE5XyJ+nNKlyHHOLb6N1NuHyBrZrgtY/JYJHRooo5CEqYKBqdFnmbTVGEkCvJKxLnjwKWf+fEPoWeQFj5ObDjcKMZf2Jm2Ae69x+ikU5gBXsRmoF94GXTLfN0/vLt98KDPnxwAQL9j5V1jGOY8jQl6MLxEs56cwXN0dqCnImzVH3TZT1cJ8SW1BRX6qIVxEzjsSGx3yxF3suAilPMqGRp4ffyopjMD1JXiKR2RwLKzizUe5e8XyGOy9fplzhw3jVzTRyUZTRSZKkMLWcQ/gv0E4aONNqs4P+NameAZYOD12qRkxosQQP5uux6B2nRyZ7sAV54DgFyLiRcq1FvwKw2EPQdk4HDoePrO/RNUbyNddnM/mMgj4FW65xCoT1LmjrIjsv/Ggdlx46ueczhMgtBunx1/w8k8V+l8LVZ8gAT6wkU5J+DPQalQguMg12Jzug3q4TbdHiGCmD9EunCwOmsLuLJkz6EcSYXtrlDEnAM+hicw7iergYLLlMXpfTdGxJCWJmP4zqUFeTTmsmhsjGBt7NiEB/9pFFEB3pSbf4iiUukw63Eo8Aqnf4iwob6X1QviCWuc8t0LUlT9vALgh/f2DPVOOmR0RW6bgRvc7DSF20V/omg+YBw==";

/// SFU SSRC LayerId offsets (from `Signal-Calling-Service/backend/src/call.rs`).
pub const SFU_CONTROL_SSRC: u32 = 1;
pub const LAYER_AUDIO: u32 = 0x0;
pub const LAYER_VIDEO0: u32 = 0x2;
pub const LAYER_RTP_DATA: u32 = 0xD;

pub const FRAME_MAC_LEN: usize = 16;
pub const FRAME_FOOTER_LEN: usize = 1 + 4 + FRAME_MAC_LEN; // ratchet(1) + counter(4) + mac(16) = 21

// ============================================================================
// RingRTC Group Call E2EE Media Frame Cipher (exact wire format of ringrtc core/crypto.rs)
// ============================================================================

#[derive(Clone, Copy)]
struct RatchetKeys {
    secret: [u8; 32],
    aes_key: [u8; 32],
    hmac_key: [u8; 32],
    ratchet_counter: u8,
}

impl RatchetKeys {
    fn new(ratchet_counter: u8, secret: [u8; 32]) -> Self {
        let mut aes_key = [0u8; 32];
        let mut hmac_key = [0u8; 32];
        aes_key.copy_from_slice(&hkdf_sha256(&[], &secret, b"RingRTC AES Key", 32));
        hmac_key.copy_from_slice(&hkdf_sha256(&[], &secret, b"RingRTC HMAC Key", 32));
        Self {
            secret,
            aes_key,
            hmac_key,
            ratchet_counter,
        }
    }

    fn advance(&mut self) {
        let next = hkdf_sha256(&[], &self.secret, b"RingRTC Ratchet", 32);
        let mut next_secret = [0u8; 32];
        next_secret.copy_from_slice(&next);
        *self = Self::new(self.ratchet_counter.wrapping_add(1), next_secret);
    }
}

/// Signal RingRTC Group Call E2EE frame encryption/decryption context.
pub struct FrameCryptoContext {
    sender: RatchetKeys,
    next_frame_counter: u32,
    receivers: HashMap<u32, Vec<RatchetKeys>>,
}

impl FrameCryptoContext {
    pub fn new(initial_secret: [u8; 32]) -> Self {
        Self {
            sender: RatchetKeys::new(0, initial_secret),
            next_frame_counter: 1,
            receivers: HashMap::new(),
        }
    }

    pub fn random() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self::new(secret)
    }

    pub fn current_send_key(&self) -> (u8, [u8; 32]) {
        (self.sender.ratchet_counter, self.sender.secret)
    }

    pub fn advance_send_ratchet(&mut self) -> (u8, [u8; 32]) {
        self.sender.advance();
        self.current_send_key()
    }

    /// Rotate to a cryptographically fresh random 32-byte secret (with incremented ratchet counter)
    /// for true post-compromise / forward secrecy when a participant leaves the group call.
    pub fn rotate_to_fresh_send_key(&mut self) -> (u8, [u8; 32]) {
        let mut next_secret = [0u8; 32];
        rand::rng().fill_bytes(&mut next_secret);
        let next_counter = self.sender.ratchet_counter.wrapping_add(1);
        self.sender = RatchetKeys::new(next_counter, next_secret);
        self.current_send_key()
    }

    pub fn add_receive_secret(&mut self, sender_demux_id: u32, ratchet_counter: u8, secret: [u8; 32]) {
        let list = self.receivers.entry(sender_demux_id).or_default();
        if list.len() >= 5 {
            list.remove(0);
        }
        list.push(RatchetKeys::new(ratchet_counter, secret));
    }

    /// Evict all receive keys bound to `sender_demux_id` (e.g. on participant departure or SFU owner mismatch).
    pub fn remove_receive_secret(&mut self, sender_demux_id: u32) {
        self.receivers.remove(&sender_demux_id);
    }

    /// Encrypt a plaintext audio/data frame (zero unencrypted header bytes) and append the 21-byte RingRTC footer.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.encrypt_frame_with_header(plaintext, 0)
    }

    /// Encrypt a plaintext frame while keeping the first `unencrypted_len` bytes in the clear
    /// (authenticated by the HMAC, matching RingRTC's VP8 SFrame-like header bypass for SFU routing).
    pub fn encrypt_frame_with_header(&mut self, plaintext: &[u8], unencrypted_len: usize) -> Vec<u8> {
        let frame_counter = self.next_frame_counter;
        self.next_frame_counter = self.next_frame_counter.wrapping_add(1).max(1);

        let hdr_len = unencrypted_len.min(plaintext.len());
        let (unenc, enc_plain) = plaintext.split_at(hdr_len);

        let iv = frame_counter_to_iv(u64::from(frame_counter));
        let mut out = Vec::with_capacity(plaintext.len() + FRAME_FOOTER_LEN);
        out.extend_from_slice(unenc);
        out.extend_from_slice(enc_plain);
        aes256_ctr64_be_in_place(&self.sender.aes_key, iv, &mut out[hdr_len..]);

        let mac = compute_frame_mac(&self.sender.hmac_key, &iv, unenc, &out[hdr_len..]);
        out.push(self.sender.ratchet_counter);
        out.extend_from_slice(&frame_counter.to_be_bytes());
        out.extend_from_slice(&mac);
        out
    }

    /// Verify MAC and decrypt a RingRTC E2EE frame from `sender_demux_id` (zero unencrypted header bytes).
    pub fn decrypt_frame(&mut self, sender_demux_id: u32, ciphertext_with_footer: &[u8]) -> Option<Vec<u8>> {
        self.decrypt_frame_with_header(sender_demux_id, ciphertext_with_footer, 0)
    }

    /// Verify MAC (covering both unencrypted header and ciphertext) and decrypt a RingRTC E2EE frame.
    pub fn decrypt_frame_with_header(
        &mut self,
        sender_demux_id: u32,
        ciphertext_with_footer: &[u8],
        unencrypted_len: usize,
    ) -> Option<Vec<u8>> {
        if ciphertext_with_footer.len() < FRAME_FOOTER_LEN {
            return None;
        }
        let body_len = ciphertext_with_footer.len() - FRAME_FOOTER_LEN;
        if unencrypted_len > body_len {
            return None;
        }
        let body = &ciphertext_with_footer[..body_len];
        let (unenc, ct) = body.split_at(unencrypted_len);
        let ratchet_goal = ciphertext_with_footer[body_len];
        let frame_counter = u32::from_be_bytes([
            ciphertext_with_footer[body_len + 1],
            ciphertext_with_footer[body_len + 2],
            ciphertext_with_footer[body_len + 3],
            ciphertext_with_footer[body_len + 4],
        ]);
        let mac = &ciphertext_with_footer[body_len + 5..];
        let iv = frame_counter_to_iv(u64::from(frame_counter));

        let states = self.receivers.get_mut(&sender_demux_id)?;
        for st in states.iter_mut().rev() {
            let steps = ratchet_goal.wrapping_sub(st.ratchet_counter);
            if steps > 16 {
                continue;
            }
            let mut candidate = *st;
            for _ in 0..steps {
                candidate.advance();
            }
            let expected = compute_frame_mac(&candidate.hmac_key, &iv, unenc, ct);
            let mut diff = 0u8;
            for (a, b) in expected.iter().zip(mac.iter()) {
                diff |= a ^ b;
            }
            if diff == 0 {
                if steps > 0 {
                    *st = candidate;
                }
                let mut plain = Vec::with_capacity(body_len);
                plain.extend_from_slice(unenc);
                plain.extend_from_slice(ct);
                aes256_ctr64_be_in_place(&candidate.aes_key, iv, &mut plain[unencrypted_len..]);
                return Some(plain);
            }
        }
        None
    }
}

/// Number of leading VP8 bitstream header bytes left unencrypted (authenticated by HMAC)
/// so Signal's SFU can inspect keyframe vs interframe flags and dimensions (RFC 6386 §9.1 / RingRTC).
pub fn vp8_unencrypted_header_len(frame: &[u8]) -> usize {
    if frame.is_empty() {
        0
    } else if (frame[0] & 0x01) == 0 {
        // Keyframe: 3-byte frame tag + 7-byte start code/dimensions = 10 bytes.
        10.min(frame.len())
    } else {
        // Interframe: 3-byte frame tag.
        3.min(frame.len())
    }
}

fn frame_counter_to_iv(frame_counter: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&frame_counter.to_be_bytes());
    iv
}

/// AES-256-CTR with 64-bit big-endian counter in the lower 8 bytes of the 16-byte IV
/// (matching `ctr::Ctr64BE<Aes256>` in `signalapp/ringrtc`).
fn aes256_ctr64_be_in_place(key: &[u8; 32], iv: [u8; 16], data: &mut [u8]) {
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let prefix: [u8; 8] = iv[..8].try_into().unwrap();
    let mut ctr = u64::from_be_bytes(iv[8..16].try_into().unwrap());
    for chunk in data.chunks_mut(16) {
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&prefix);
        block[8..16].copy_from_slice(&ctr.to_be_bytes());
        let mut ga = GenericArray::from(block);
        cipher.encrypt_block(&mut ga);
        for (b, k) in chunk.iter_mut().zip(ga.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

fn compute_frame_mac(
    hmac_key: &[u8; 32],
    iv: &[u8; 16],
    unencrypted: &[u8],
    ciphertext: &[u8],
) -> [u8; FRAME_MAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_key).expect("hmac");
    mac.update(iv);
    mac.update(&(ciphertext.len() as u32).to_be_bytes());
    mac.update(ciphertext);
    mac.update(&(unencrypted.len() as u32).to_be_bytes());
    mac.update(unencrypted);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; FRAME_MAC_LEN];
    out.copy_from_slice(&full[..FRAME_MAC_LEN]);
    out
}

/// Sum multiple simultaneous remote speakers' 48 kHz mono float PCM frames cleanly with clipping.
pub fn mix_pcm_frames(frames: &[Vec<f32>]) -> [f32; OPUS_FRAME_SAMPLES] {
    let mut out = [0.0f32; OPUS_FRAME_SAMPLES];
    for frame in frames {
        let n = frame.len().min(OPUS_FRAME_SAMPLES);
        for i in 0..n {
            out[i] += frame[i];
        }
    }
    for s in &mut out {
        *s = s.clamp(-1.0, 1.0);
    }
    out
}

// ============================================================================
// SFU HTTP Join & Group Membership Proof
// ============================================================================

#[derive(Clone, Debug)]
pub struct GroupCallContext {
    pub conversation_id: String,
    pub group_name: String,
    pub group_id_bytes: Vec<u8>,
    pub master_key: [u8; 32],
    pub revision: u32,
    /// `(service_id, display_name)` for each member in the group.
    pub members: Vec<(String, String)>,
    /// Normalized service IDs of group members currently blocked by the local user
    /// (matching Desktop `sendCallingMessage.preload.ts:69` -> `getValidRecipients.dom.ts:30`:
    /// blocked contacts NEVER receive group-call media keys!).
    pub blocked_members: HashSet<String>,
}

impl GroupCallContext {
    pub fn is_key_eligible(&self, sid: &str, our_aci: &str) -> bool {
        if sid.eq_ignore_ascii_case(our_aci) {
            return true;
        }
        let norm = crate::db::normalize_service_id(sid);
        !self.blocked_members.contains(&norm)
            && self.members.iter().any(|(m, _)| m.eq_ignore_ascii_case(&norm))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SfuJoinRequest<'a> {
    ice_ufrag: &'a str,
    ice_pwd: &'a str,
    dhe_public_key: String,
    hkdf_extra_info: String,
    requires_svc: bool,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct SfuJoinResponse {
    demux_id: u32,
    #[serde(default)]
    udp_addresses: Vec<SocketAddr>,
    #[serde(default)]
    #[allow(dead_code)]
    tcp_addresses: Vec<SocketAddr>,
    #[serde(default)]
    #[allow(dead_code)]
    tls_addresses: Vec<SocketAddr>,
    ice_ufrag: String,
    ice_pwd: String,
    dhe_public_key: String,
    #[serde(rename = "conferenceId")]
    era_id: String,
}

/// Compute `hex(sha256(group_secret_params.encrypt_service_id(aci)))` matching RingRTC `OpaqueUserId`.
pub fn build_opaque_member_map(
    master_key: &[u8; 32],
    members: &[(String, String)],
) -> HashMap<String, (String, String)> {
    let mut out = HashMap::new();
    let gmk = zkgroup::groups::GroupMasterKey::new(*master_key);
    let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
    for (sid, name) in members {
        if let Some(parsed) = libsignal_core::ServiceId::parse_from_service_id_string(sid) {
            let ct = secret_params.encrypt_service_id(parsed);
            let ct_bytes = zkgroup::serialize(&ct);
            let digest = Sha256::digest(&ct_bytes);
            out.insert(hex::encode(digest), (sid.clone(), name.clone()));
        }
    }
    out
}

fn sfu_auth_header_from_token(token: &str) -> Option<String> {
    let uuid = token.split(':').next()?;
    Some(format!("Basic {}", B64.encode(format!("{uuid}:{token}"))))
}

/// Fetch a `zkgroup` membership proof token from `https://storage.signal.org/v2/groups/token`.
async fn fetch_group_membership_proof(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    master_key: &[u8; 32],
) -> Result<String, CoreError> {
    let gmk = zkgroup::groups::GroupMasterKey::new(*master_key);
    let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
    let public_params = secret_params.get_public_params();

    let server_pub_bytes = B64
        .decode(PROD_SERVER_PUBLIC_PARAMS_B64)
        .map_err(|e| core_err(format!("Decode serverPublicParams: {e}")))?;
    let server_pub: zkgroup::ServerPublicParams = zkgroup::deserialize(&server_pub_bytes)
        .map_err(|_| core_err("Invalid Signal zkgroup serverPublicParams".into()))?;

    let auth_cred = net.fetch_today_group_auth_credential(creds, &server_pub).await?;
    let mut rand_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut rand_bytes);
    let presentation = auth_cred.present(&server_pub, &secret_params, rand_bytes);
    let pres_bytes = zkgroup::serialize(&presentation);
    let pub_hex = hex::encode(zkgroup::serialize(&public_params));
    let pres_hex = hex::encode(&pres_bytes);

    let resp_bytes = net
        .http_get_with_basic_auth(
            &format!("{SIGNAL_STORAGE_URL}/v2/groups/token"),
            &pub_hex,
            &pres_hex,
        )
        .await?;

    let ext_cred = crate::proto::signalservice::ExternalGroupCredential::decode(resp_bytes.as_slice())
        .map_err(|e| core_err(format!("Decode ExternalGroupCredential: {e}")))?;
    if ext_cred.token.is_empty() {
        return Err(core_err("Empty group call membership token from storage service".into()));
    }
    Ok(ext_cred.token)
}

// ============================================================================
// Group Call Session State Machine
// ============================================================================

pub enum GroupCallCmd {
    SetMuted(bool),
    SetVideoEnabled(bool),
    RemoteMediaKey {
        sender_sid: String,
        demux_id: u32,
        ratchet_counter: u8,
        secret: [u8; 32],
    },
    RemoteLeaving {
        sender_sid: String,
        demux_id: u32,
    },
    SetScreenSharing(bool),
    SwitchDevices(SelectedMediaDevices),
    Leave,
}

pub struct GroupCallSessionArgs {
    pub mgr: Arc<CallManager>,
    pub net: Arc<SignalNet>,
    pub creds: AccountCredentials,
    pub call_id: u64,
    pub group: GroupCallContext,
    pub start_with_video: bool,
    pub cmd_rx: mpsc::UnboundedReceiver<GroupCallCmd>,
}

struct RemoteParticipantState {
    demux_id: u32,
    service_id: Option<String>,
    opaque_user_id: Option<String>,
    display_name: String,
    audio_muted: bool,
    video_enabled: bool,
    last_speaking_at: Option<Instant>,
    opus_dec: Option<OpusVoiceDecoder>,
    vp8_dec: Option<Vp8Decoder>,
    depack: Vp8Depacketizer,
    needs_pli: bool,
    last_pli: Instant,
    pending_pcm: VecDeque<Vec<f32>>,
}

impl RemoteParticipantState {
    fn new(demux_id: u32, service_id: Option<String>, display_name: String) -> Self {
        Self {
            demux_id,
            service_id,
            opaque_user_id: None,
            display_name,
            audio_muted: false,
            video_enabled: false,
            last_speaking_at: None,
            opus_dec: OpusVoiceDecoder::new().ok(),
            vp8_dec: Vp8Decoder::new().ok(),
            depack: Vp8Depacketizer::new(),
            needs_pli: false,
            last_pli: Instant::now() - Duration::from_secs(5),
            pending_pcm: VecDeque::with_capacity(8),
        }
    }
}

pub async fn run_group_call_session(mut args: GroupCallSessionArgs) {
    let emit_error = |msg: String| {
        log::warn!("Signal group call {} failed: {msg}", args.call_id);
        args.mgr.set_snapshot(None);
        args.mgr.emit_core_error(msg);
    };

    let screen_sharing_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let screen_sharing_snap = Arc::clone(&screen_sharing_flag);

    let emit_snapshot = |phase: CallPhase,
                         muted: bool,
                         local_video_enabled: bool,
                         camera_available: bool,
                         connected_at_ms: Option<u64>,
                         local_level: u8,
                         remote_level: u8,
                         era_id: Option<&str>,
                         local_demux_id: u32,
                         remote_map: &HashMap<u32, RemoteParticipantState>,
                         detail: Option<String>| {
        let mut participants = Vec::with_capacity(1 + remote_map.len());
        participants.push(WireCallParticipant {
            demux_id: local_demux_id,
            service_id: Some(args.creds.aci.clone()),
            display_name: "You".into(),
            audio_muted: muted,
            video_enabled: local_video_enabled,
            is_speaking: !muted && local_level > 6,
            is_self: true,
        });
        let mut remotes: Vec<&RemoteParticipantState> = remote_map.values().collect();
        remotes.sort_by_key(|r| r.demux_id);
        for r in remotes {
            let speaking = r
                .last_speaking_at
                .is_some_and(|t| t.elapsed() < Duration::from_millis(1800));
            participants.push(WireCallParticipant {
                demux_id: r.demux_id,
                service_id: r.service_id.clone(),
                display_name: r.display_name.clone(),
                audio_muted: r.audio_muted,
                video_enabled: r.video_enabled,
                is_speaking: speaking,
                is_self: false,
            });
        }

        let any_video = local_video_enabled || remote_map.values().any(|r| r.video_enabled);
        args.mgr.set_snapshot(Some(WireCallState {
            call_id: args.call_id,
            conversation_id: args.group.conversation_id.clone(),
            peer_name: args.group.group_name.clone(),
            peer_id: hex::encode(&args.group.group_id_bytes),
            phase,
            is_outgoing: true,
            is_group_call: true,
            is_video_call: args.start_with_video || any_video,
            muted,
            remote_muted: false,
            local_video_enabled,
            remote_video_enabled: remote_map.values().any(|r| r.video_enabled),
            camera_available,
            screen_sharing: screen_sharing_snap.load(std::sync::atomic::Ordering::Relaxed),
            connected_at_ms,
            local_level,
            remote_level,
            status_detail: detail,
            era_id: era_id.map(ToOwned::to_owned),
            participants,
        }));
    };

    let call_epoch = args.net.current_account_epoch();
    let mut live_group = args.group.clone();
    let mut remotes: HashMap<u32, RemoteParticipantState> = HashMap::new();
    let mut last_remote_roster_refresh = Instant::now() - Duration::from_secs(60);

    emit_snapshot(
        CallPhase::Connecting,
        false,
        false,
        true,
        None,
        0,
        0,
        None,
        0,
        &remotes,
        Some("Authorizing group call membership…".into()),
    );

    // 1. Obtain zkgroup membership proof token from Signal Storage Service, racing against
    //    `args.cmd_rx` so a Leave/hangup during authorization cancels BEFORE SFU join, broadcasts,
    //    or camera startup! Non-Leave commands are buffered and replayed once setup finishes.
    let mut pre_cmds: Vec<GroupCallCmd> = Vec::new();
    let token = {
        let mut auth_fut = Box::pin(fetch_group_membership_proof(
            &args.net,
            &args.creds,
            &args.group.master_key,
        ));
        loop {
            tokio::select! {
                res = &mut auth_fut => break match res {
                    Ok(t) => t,
                    Err(e) => {
                        emit_error(format!("Group call authorization failed: {e}"));
                        args.mgr.clear_if_matches(args.call_id);
                        return;
                    }
                },
                cmd = args.cmd_rx.recv() => match cmd {
                    Some(GroupCallCmd::Leave) | None => {
                        args.mgr.clear_if_matches(args.call_id);
                        return;
                    }
                    Some(other) => pre_cmds.push(other),
                },
            }
        }
    };
    let Some(sfu_auth) = sfu_auth_header_from_token(&token) else {
        emit_error("Malformed SFU membership token".into());
        args.mgr.clear_if_matches(args.call_id);
        return;
    };

    // 2. Join Signal SFU (`PUT https://sfu.voip.signal.org/v2/conference/participants`).
    let local_ufrag = random_ice_ufrag();
    let local_pwd = random_ice_pwd();
    let keypair = CallKeyPair::generate();
    let mut hkdf_extra = [0u8; 32];
    rand::rng().fill_bytes(&mut hkdf_extra);

    emit_snapshot(
        CallPhase::Connecting,
        false,
        false,
        true,
        None,
        0,
        0,
        None,
        0,
        &remotes,
        Some("Joining Signal group call SFU…".into()),
    );

    let join_req = SfuJoinRequest {
        ice_ufrag: &local_ufrag,
        ice_pwd: &local_pwd,
        dhe_public_key: hex::encode(keypair.public_key_bytes()),
        hkdf_extra_info: hex::encode(hkdf_extra),
        requires_svc: false,
    };
    let join_body = match serde_json::to_vec(&join_req) {
        Ok(b) => b,
        Err(e) => {
            emit_error(format!("Serialize SFU join request: {e}"));
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let sfu_resp_bytes = {
        let sfu_url = format!("{SIGNAL_SFU_URL}/v2/conference/participants");
        let mut join_fut = Box::pin(args.net.http_put_sfu_json(&sfu_url, &sfu_auth, join_body));
        loop {
            tokio::select! {
                res = &mut join_fut => break match res {
                    Ok(b) => b,
                    Err(e) => {
                        emit_error(format!("SFU join failed: {e}"));
                        args.mgr.clear_if_matches(args.call_id);
                        return;
                    }
                },
                cmd = args.cmd_rx.recv() => match cmd {
                    Some(GroupCallCmd::Leave) | None => {
                        args.mgr.clear_if_matches(args.call_id);
                        return;
                    }
                    Some(other) => pre_cmds.push(other),
                },
            }
        }
    };
    // Final synchronous drain before broadcasting or starting capture hardware so a Leave
    // queued right as the SFU PUT completed still prevents broadcasts and camera startup.
    loop {
        match args.cmd_rx.try_recv() {
            Ok(GroupCallCmd::Leave) | Err(mpsc::error::TryRecvError::Disconnected) => {
                args.mgr.clear_if_matches(args.call_id);
                return;
            }
            Ok(other) => pre_cmds.push(other),
            Err(mpsc::error::TryRecvError::Empty) => break,
        }
    }
    let joined: SfuJoinResponse = match serde_json::from_slice(&sfu_resp_bytes) {
        Ok(j) => j,
        Err(e) => {
            emit_error(format!("Invalid SFU join response: {e}"));
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };

    let server_pub_vec = match hex::decode(&joined.dhe_public_key) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            emit_error("SFU returned invalid DHE public key".into());
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let mut server_pub_32 = [0u8; 32];
    server_pub_32.copy_from_slice(&server_pub_vec);

    let srtp_keys = match keypair.negotiate_group_sfu_srtp_keys(&server_pub_32, &hkdf_extra) {
        Ok(k) => k,
        Err(e) => {
            emit_error(format!("SFU SRTP key negotiation failed: {e}"));
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let mut srtp = SrtpSession::new_group_sfu(&srtp_keys);
    let local_demux_id = joined.demux_id;
    let era_id = joined.era_id.clone();

    // 3. Bind dual-stack IPv4 + IPv6 UDP sockets for SFU ICE + SRTP transport.
    let sock4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(e) => {
            emit_error(format!("Bind IPv4 UDP socket: {e}"));
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let sock6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();

    let mut frame_crypto = FrameCryptoContext::random();
    let (init_ratchet, init_secret) = frame_crypto.current_send_key();
    let (key_fail_tx, mut key_fail_rx) = mpsc::unbounded_channel::<(u8, String)>();
    let (roster_done_tx, mut roster_done_rx) =
        mpsc::unbounded_channel::<Result<GroupCallContext, ()>>();
    let (db_snap_tx, mut db_snap_rx) =
        mpsc::unbounded_channel::<Result<GroupCallContext, ()>>();
    let mut roster_refresh_in_flight = false;
    let mut db_poll_in_flight = false;

    // Refresh live group roster from SQLCipher right before initial media-key fanout;
    // exit immediately if the local account was removed while authorizing.
    let mut opaque_map = if let Ok(fresh) = {
        let net_init = Arc::clone(&args.net);
        let gcid = live_group.conversation_id.clone();
        tokio::task::spawn_blocking(move || net_init.resolve_group_call_context(&gcid))
            .await
            .unwrap_or_else(|_| Err(core_err("join error".into())))
    } {
        live_group.members = fresh.members;
        live_group.blocked_members = fresh.blocked_members;
        live_group.revision = fresh.revision;
        build_opaque_member_map(&live_group.master_key, &live_group.members)
    } else {
        args.mgr.clear_if_matches(args.call_id);
        return;
    };
    if !live_group
        .members
        .iter()
        .any(|(s, _)| s.eq_ignore_ascii_case(&args.creds.aci))
    {
        args.mgr.clear_if_matches(args.call_id);
        return;
    }

    // Track every non-self normalized SID to whom we have distributed our CURRENT send key so
    // removing (or blocking) ANY previously keyed member — even one who never joined the call —
    // triggers immediate fresh key rotation!
    let mut keyed_member_sids: HashSet<String> = HashSet::new();

    // Distribute our initial E2EE media key & broadcast GroupCallUpdate asynchronously
    // (excluding blocked contacts!) so member fanout never stalls the UDP/media session loop!
    spawn_broadcast_media_key(
        &args.net,
        &args.creds,
        &live_group,
        local_demux_id,
        init_ratchet,
        init_secret,
        &mut keyed_member_sids,
        Some(key_fail_tx.clone()),
    );
    spawn_broadcast_group_call_update(&args.net, &args.creds, &live_group, &era_id);

    // Local audio + optional camera / Wayland screencast capture
    let mut selected_devices = args.mgr.selected_devices();
    let mut muted = false;
    let mut want_initial_video = args.start_with_video;
    let mut want_initial_screen_share = false;
    let mut known_key_targets: HashSet<u32> = HashSet::new();
    for cmd in pre_cmds {
        match cmd {
            GroupCallCmd::SetMuted(m) => muted = m,
            GroupCallCmd::SetVideoEnabled(v) => {
                want_initial_video = v;
                want_initial_screen_share = false;
            }
            GroupCallCmd::SetScreenSharing(s) => want_initial_screen_share = s,
            GroupCallCmd::SwitchDevices(devs) => selected_devices = devs,
            GroupCallCmd::RemoteMediaKey {
                sender_sid,
                demux_id,
                ratchet_counter,
                secret,
            } => {
                apply_remote_media_key(
                    &mut remotes,
                    &mut frame_crypto,
                    &live_group.members,
                    &live_group.blocked_members,
                    &args.creds.aci,
                    &sender_sid,
                    demux_id,
                    ratchet_counter,
                    secret,
                );
            }
            GroupCallCmd::RemoteLeaving {
                sender_sid,
                demux_id,
            } => {
                apply_remote_leaving(
                    &mut remotes,
                    &mut frame_crypto,
                    &mut known_key_targets,
                    &live_group.members,
                    &args.creds.aci,
                    &sender_sid,
                    demux_id,
                );
            }
            GroupCallCmd::Leave => {
                args.mgr.clear_if_matches(args.call_id);
                return;
            }
        }
    }
    let mut local_video_enabled = false;
    let mut camera_available = true;
    let mut camera: Option<CameraCapture> = None;
    let mut screencast: Option<ScreenCastCapture> = None;
    let mut vp8_enc: Option<Vp8Encoder> = None;
    if want_initial_video {
        if let Some(cam) = CameraCapture::start_device(
            selected_devices.video_input.as_deref(),
            DEFAULT_VIDEO_WIDTH,
            DEFAULT_VIDEO_HEIGHT,
            DEFAULT_VIDEO_FPS,
        ) {
            vp8_enc = Vp8Encoder::new(cam.width, cam.height, DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_BITRATE_KBPS).ok();
            camera = Some(cam);
            local_video_enabled = true;
        } else {
            camera_available = false;
        }
    }

    let mut audio_io: Option<PipeWireCallAudio> = None;
    let mut opus_enc = OpusVoiceEncoder::new().ok();

    let mut sfu_addr: Option<SocketAddr> = None;
    let mut phase = CallPhase::Connecting;
    let mut connected_at_ms: Option<u64> = None;
    let mut pending_ice_txs: VecDeque<[u8; 12]> = VecDeque::with_capacity(256);
    let sfu_connect_started = Instant::now();
    let expected_user_prefix = format!("{local_ufrag}:");
    let tie_breaker = {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        u64::from_be_bytes(b)
    };

    let mut audio_seq: u16 = 1;
    let mut audio_ts: u32 = 0;
    let mut video_seq: u16 = 1;
    let mut video_ts: u32 = 0;
    let mut video_pic_id: u16 = 1;
    let mut video_pts: i64 = 0;
    let mut force_keyframe = true;
    let mut sfu_data_seq: u16 = 1;
    let mut sfu_mrp_seq: u64 = 1;
    let mut last_sfu_mrp_seq: Option<u64> = None;
    let mut d2d_data_seq: u16 = 1;

    let mut ice_tick = tokio::time::interval(Duration::from_millis(120));
    let mut media_tick = tokio::time::interval(Duration::from_millis(20));
    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(1));
    let mut buf4 = vec![0u8; 4096];
    let mut buf6 = vec![0u8; 4096];
    let mut pending_sc_picker: Option<(
        tokio::sync::oneshot::Receiver<Result<ScreenCastCapture, String>>,
        ScreenCastPickerHandle,
    )> = want_initial_screen_share.then(|| {
        ScreenCastCapture::spawn_picker(DEFAULT_VIDEO_WIDTH, DEFAULT_VIDEO_HEIGHT, DEFAULT_VIDEO_FPS)
    });

    loop {
        let mut incoming_pkt: Option<(usize, SocketAddr, bool)> = None;
        tokio::select! {
            sc_res = async {
                match pending_sc_picker.as_mut() {
                    Some((rx, _)) => rx.await.unwrap_or_else(|_| Err("Screen sharing cancelled".into())),
                    None => std::future::pending().await,
                }
            } => {
                pending_sc_picker = None;
                let detail = match sc_res {
                    Ok(mut sc) => {
                        // Initialize the VP8 encoder BEFORE stopping any working camera so an
                        // encoder failure never kills live video or claims "Sharing screen"!
                        let new_enc = if vp8_enc
                            .as_ref()
                            .is_none_or(|e| e.dimensions() != (sc.width, sc.height))
                        {
                            match Vp8Encoder::new(
                                sc.width,
                                sc.height,
                                DEFAULT_VIDEO_FPS,
                                DEFAULT_VIDEO_BITRATE_KBPS,
                            ) {
                                Ok(enc) => Some(enc),
                                Err(e) => {
                                    sc.stop();
                                    screen_sharing_flag.store(
                                        screencast.is_some(),
                                        std::sync::atomic::Ordering::Relaxed,
                                    );
                                    local_video_enabled = camera.is_some() || screencast.is_some();
                                    let msg = format!("Screen share video encoder unavailable: {e}");
                                    if let Some(addr) = sfu_addr {
                                        send_d2d_heartbeat(
                                            &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                                            local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                                            screen_sharing_flag.load(std::sync::atomic::Ordering::Relaxed),
                                        ).await;
                                    }
                                    emit_snapshot(
                                        phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                                        Some(&era_id), local_demux_id, &remotes, Some(msg),
                                    );
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        if let Some(mut cam) = camera.take() {
                            cam.stop();
                        }
                        if let Some(mut old) = screencast.take() {
                            old.stop();
                        }
                        if let Some(enc) = new_enc {
                            vp8_enc = Some(enc);
                        }
                        screencast = Some(sc);
                        screen_sharing_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        local_video_enabled = true;
                        force_keyframe = true;
                        Some("Sharing screen".into())
                    }
                    Err(e) => {
                        // Keep any running camera/screencast intact on cancel/error and reconcile
                        // local_video_enabled strictly to live capture state.
                        screen_sharing_flag.store(
                            screencast.is_some(),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        local_video_enabled = camera.is_some() || screencast.is_some();
                        Some(e)
                    }
                };
                if let Some(addr) = sfu_addr {
                    send_d2d_heartbeat(
                        &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                        local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                        screen_sharing_flag.load(std::sync::atomic::Ordering::Relaxed),
                    ).await;
                }
                emit_snapshot(
                    phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                    Some(&era_id), local_demux_id, &remotes, detail,
                );
            }
            r4 = sock4.recv_from(&mut buf4) => {
                if let Ok((n, from)) = r4 {
                    incoming_pkt = Some((n, from, false));
                }
            }
            r6 = recv_opt_udp(&sock6, &mut buf6) => {
                if let Ok((n, from)) = r6 {
                    incoming_pkt = Some((n, from, true));
                }
            }
            Some((failed_ratchet, failed_sid)) = key_fail_rx.recv() => {
                // Transient signaling failure delivering our current send key to `failed_sid`:
                // unmark ONLY their active demux IDs from `known_key_targets` so the next heartbeat
                // retries delivery — NEVER remove `norm_failed` from `keyed_member_sids`! A prior
                // send for this same `ratchet_counter` may already have succeeded, so keeping them
                // in `keyed_member_sids` guarantees revocation ALWAYS rotates to a fresh secret!
                if frame_crypto.current_send_key().0 == failed_ratchet {
                    let norm_failed = crate::db::normalize_service_id(&failed_sid);
                    for (&demux, r) in &remotes {
                        if r.service_id
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&norm_failed))
                        {
                            known_key_targets.remove(&demux);
                        }
                    }
                }
            }
            Some(snap_res) = db_snap_rx.recv() => {
                db_poll_in_flight = false;
                let rec = apply_membership_snapshot(
                    &args.net,
                    &args.creds,
                    snap_res,
                    &mut live_group,
                    &mut opaque_map,
                    &mut remotes,
                    &mut frame_crypto,
                    &mut known_key_targets,
                    &mut keyed_member_sids,
                    local_demux_id,
                    &key_fail_tx,
                    true,
                );
                if rec.self_removed {
                    log::info!("Local account removed from group during call; leaving group call");
                    break;
                }
                if phase == CallPhase::Connected {
                    deliver_current_key_to_unkeyed_remotes(
                        &args.net,
                        &args.creds,
                        &live_group,
                        &remotes,
                        &mut frame_crypto,
                        &mut known_key_targets,
                        &mut keyed_member_sids,
                        local_demux_id,
                        &key_fail_tx,
                    );
                }
                if rec.roster_changed || !rec.evicted_sids.is_empty() || rec.rotated {
                    emit_snapshot(
                        phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                        Some(&era_id), local_demux_id, &remotes, None,
                    );
                }
            }
            Some(snap_res) = roster_done_rx.recv() => {
                roster_refresh_in_flight = false;
                let rec = apply_membership_snapshot(
                    &args.net,
                    &args.creds,
                    snap_res,
                    &mut live_group,
                    &mut opaque_map,
                    &mut remotes,
                    &mut frame_crypto,
                    &mut known_key_targets,
                    &mut keyed_member_sids,
                    local_demux_id,
                    &key_fail_tx,
                    true,
                );
                if rec.self_removed {
                    log::info!("Local account removed from group during call; leaving group call");
                    break;
                }
                deliver_current_key_to_unkeyed_remotes(
                    &args.net,
                    &args.creds,
                    &live_group,
                    &remotes,
                    &mut frame_crypto,
                    &mut known_key_targets,
                    &mut keyed_member_sids,
                    local_demux_id,
                    &key_fail_tx,
                );
                if rec.roster_changed || !rec.evicted_sids.is_empty() || rec.rotated {
                    emit_snapshot(
                        phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                        Some(&era_id), local_demux_id, &remotes, None,
                    );
                }
            }
            cmd = args.cmd_rx.recv() => match cmd {
                Some(GroupCallCmd::SetMuted(m)) => {
                    muted = m;
                    if let Some(io) = audio_io.as_ref() {
                        io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                    }
                    if let Some(addr) = sfu_addr {
                        send_d2d_heartbeat(
                            &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                            local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                            screen_sharing_flag.load(std::sync::atomic::Ordering::Relaxed),
                        ).await;
                    }
                    emit_snapshot(phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0, Some(&era_id), local_demux_id, &remotes, None);
                }
                Some(GroupCallCmd::SetVideoEnabled(enabled)) => {
                    if let Some((_, h)) = pending_sc_picker.take() {
                        h.cancel();
                    }
                    if let Some(mut sc) = screencast.take() {
                        sc.stop();
                    }
                    screen_sharing_flag.store(false, std::sync::atomic::Ordering::Relaxed);
                    if enabled {
                        if camera.is_none() {
                            if let Some(cam) = CameraCapture::start_device(
                                selected_devices.video_input.as_deref(),
                                DEFAULT_VIDEO_WIDTH,
                                DEFAULT_VIDEO_HEIGHT,
                                DEFAULT_VIDEO_FPS,
                            ) {
                                camera_available = true;
                                if vp8_enc.as_ref().is_none_or(|e| e.dimensions() != (cam.width, cam.height)) {
                                    vp8_enc = Vp8Encoder::new(cam.width, cam.height, DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_BITRATE_KBPS).ok();
                                }
                                camera = Some(cam);
                                local_video_enabled = true;
                                force_keyframe = true;
                            } else {
                                camera_available = false;
                                local_video_enabled = false;
                            }
                        } else {
                            local_video_enabled = true;
                            force_keyframe = true;
                        }
                    } else {
                        local_video_enabled = false;
                        if let Some(mut cam) = camera.take() {
                            cam.stop();
                        }
                    }
                    if let Some(addr) = sfu_addr {
                        send_d2d_heartbeat(
                            &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                            local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                            false,
                        ).await;
                    }
                    emit_snapshot(
                        phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                        Some(&era_id), local_demux_id, &remotes,
                        if enabled && !camera_available { Some("No camera detected".into()) } else { None },
                    );
                }
                Some(GroupCallCmd::SetScreenSharing(enabled)) => {
                    if let Some((_, h)) = pending_sc_picker.take() {
                        h.cancel();
                    }
                    if enabled {
                        // Keep active camera / existing screen share running until the user
                        // selects a new source, and run the portal picker on a detached OS thread
                        // (never spawn_blocking) so window close / Leave never stalls for 120s.
                        let (rx, h) = ScreenCastCapture::spawn_picker(
                            DEFAULT_VIDEO_WIDTH,
                            DEFAULT_VIDEO_HEIGHT,
                            DEFAULT_VIDEO_FPS,
                        );
                        pending_sc_picker = Some((rx, h));
                    } else {
                        if let Some(mut sc) = screencast.take() {
                            sc.stop();
                        }
                        screen_sharing_flag.store(false, std::sync::atomic::Ordering::Relaxed);
                        if camera.is_none() {
                            local_video_enabled = false;
                        }
                        if let Some(addr) = sfu_addr {
                            send_d2d_heartbeat(
                                &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                                local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                                false,
                            ).await;
                        }
                        emit_snapshot(
                            phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                            Some(&era_id), local_demux_id, &remotes, None,
                        );
                    }
                }
                Some(GroupCallCmd::SwitchDevices(devs)) => {
                    let audio_changed = devs.audio_input != selected_devices.audio_input
                        || devs.audio_output != selected_devices.audio_output;
                    let cam_changed = devs.video_input != selected_devices.video_input;
                    selected_devices = devs;
                    if audio_changed && audio_io.is_some() {
                        if let Some(mut old) = audio_io.take() {
                            old.stop();
                        }
                        let io = PipeWireCallAudio::start_with_devices(
                            &args.group.group_name,
                            selected_devices.audio_input.as_deref(),
                            selected_devices.audio_output.as_deref(),
                        );
                        io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                        audio_io = Some(io);
                    }
                    if cam_changed && camera.is_some() && screencast.is_none() {
                        if let Some(mut old) = camera.take() {
                            old.stop();
                        }
                        if let Some(cam) = CameraCapture::start_device(
                            selected_devices.video_input.as_deref(),
                            DEFAULT_VIDEO_WIDTH,
                            DEFAULT_VIDEO_HEIGHT,
                            DEFAULT_VIDEO_FPS,
                        ) {
                            if vp8_enc.as_ref().is_none_or(|e| e.dimensions() != (cam.width, cam.height)) {
                                vp8_enc = Vp8Encoder::new(cam.width, cam.height, DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_BITRATE_KBPS).ok();
                            }
                            camera = Some(cam);
                            force_keyframe = true;
                        }
                    }
                }
                Some(GroupCallCmd::RemoteMediaKey { sender_sid, demux_id, ratchet_counter, secret }) => {
                    // Schedule a non-blocking SQLCipher membership refresh off the 20 ms media loop
                    // AND check current live membership immediately.
                    spawn_db_membership_poll(
                        &args.net,
                        &live_group.conversation_id,
                        &mut db_poll_in_flight,
                        &db_snap_tx,
                    );
                    let applied = apply_remote_media_key(
                        &mut remotes,
                        &mut frame_crypto,
                        &live_group.members,
                        &live_group.blocked_members,
                        &args.creds.aci,
                        &sender_sid,
                        demux_id,
                        ratchet_counter,
                        secret,
                    );
                    if applied {
                        // A newly admitted member whose `RemoteMediaKey` arrives before SFU
                        // `peek_info` still needs our current send key!
                        deliver_current_key_to_unkeyed_remotes(
                            &args.net,
                            &args.creds,
                            &live_group,
                            &remotes,
                            &mut frame_crypto,
                            &mut known_key_targets,
                            &mut keyed_member_sids,
                            local_demux_id,
                            &key_fail_tx,
                        );
                        emit_snapshot(phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0, Some(&era_id), local_demux_id, &remotes, None);
                    }
                }
                Some(GroupCallCmd::RemoteLeaving { sender_sid, demux_id }) => {
                    spawn_db_membership_poll(
                        &args.net,
                        &live_group.conversation_id,
                        &mut db_poll_in_flight,
                        &db_snap_tx,
                    );
                    let mut departed_sids = evict_removed_members(
                        &mut remotes,
                        &mut frame_crypto,
                        &mut known_key_targets,
                        &live_group.members,
                        &args.creds.aci,
                    );
                    if apply_remote_leaving(
                        &mut remotes,
                        &mut frame_crypto,
                        &mut known_key_targets,
                        &live_group.members,
                        &args.creds.aci,
                        &sender_sid,
                        demux_id,
                    ) || !departed_sids.is_empty()
                    {
                        if !departed_sids.iter().any(|s| s.eq_ignore_ascii_case(&sender_sid)) {
                            departed_sids.push(sender_sid);
                        }
                        rotate_and_broadcast_fresh_key(
                            &args.net,
                            &args.creds,
                            &live_group,
                            &remotes,
                            &mut frame_crypto,
                            &mut known_key_targets,
                            &mut keyed_member_sids,
                            local_demux_id,
                            &departed_sids,
                            &key_fail_tx,
                        );
                        emit_snapshot(phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0, Some(&era_id), local_demux_id, &remotes, None);
                    }
                }
                Some(GroupCallCmd::Leave) | None => {
                    // Cancel any open screen picker and stop mic + camera BEFORE screencast/network
                    // awaits so hardware capture never outlives hangup, shutdown, or relinking!
                    if let Some((_, h)) = pending_sc_picker.take() {
                        h.cancel();
                    }
                    if let Some(mut io) = audio_io.take() {
                        io.stop();
                    }
                    if let Some(mut cam) = camera.take() {
                        cam.stop();
                    }
                    if let Some(mut sc) = screencast.take() {
                        sc.stop();
                    }
                    if let Some(addr) = sfu_addr {
                        // Notify SFU & remote participants cleanly.
                        let leave_sfu = DeviceToSfu {
                            leave: Some(LeaveMessage {}),
                            ..Default::default()
                        };
                        let _ = tokio::time::timeout(
                            Duration::from_millis(120),
                            send_sfu_control(
                                &sock4, sock6.as_ref(), addr, &mut srtp, &mut sfu_data_seq,
                                &mut sfu_mrp_seq, last_sfu_mrp_seq, leave_sfu,
                            ),
                        )
                        .await;
                        let leave_d2d = DeviceToDevice {
                            leaving: Some(Leaving { demux_id: Some(local_demux_id) }),
                            ..Default::default()
                        };
                        let _ = tokio::time::timeout(
                            Duration::from_millis(120),
                            send_d2d_rtp(&sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto, local_demux_id, &mut d2d_data_seq, &leave_d2d),
                        )
                        .await;
                    }
                    break;
                }
            },
            _ = ice_tick.tick() => {
                if sfu_addr.is_none() {
                    if sfu_connect_started.elapsed() > Duration::from_secs(30) {
                        emit_error("Timed out connecting to Signal group call SFU".into());
                        break;
                    }
                    for &cand_addr in &joined.udp_addresses {
                        let tx = random_tx_id();
                        if pending_ice_txs.len() >= 256 {
                            pending_ice_txs.pop_front();
                        }
                        pending_ice_txs.push_back(tx);
                        let req = build_ice_binding_request(
                            tx,
                            &joined.ice_ufrag,
                            &local_ufrag,
                            &joined.ice_pwd,
                            compute_priority(&CandidateKind::Host, 65535),
                            true,
                            tie_breaker,
                            true,
                        );
                        let _ = send_udp(&sock4, sock6.as_ref(), cand_addr, &req).await;
                    }
                }
            }
            _ = media_tick.tick() => {
                // 1. Mix all decoded remote participants' PCM frames into PipeWire playback!
                if let Some(io) = audio_io.as_ref() {
                    let mut batch: Vec<Vec<f32>> = Vec::new();
                    for r in remotes.values_mut() {
                        if let Some(pcm) = r.pending_pcm.pop_front() {
                            batch.push(pcm);
                        }
                    }
                    if !batch.is_empty() {
                        let mixed = mix_pcm_frames(&batch);
                        io.buffers.push_playback(&mixed);
                    }
                }

                // 2. Encode & send local mic audio (E2EE frame cipher -> SRTP -> SFU).
                if phase == CallPhase::Connected
                    && !muted
                    && let (Some(addr), Some(io), Some(enc)) = (sfu_addr, audio_io.as_ref(), opus_enc.as_mut())
                {
                    while let Some(pcm) = io.buffers.take_capture_frame() {
                        if let Ok(opus_bytes) = enc.encode(&pcm) {
                            let e2ee = frame_crypto.encrypt_frame(&opus_bytes);
                            let rtp = build_rtp_packet(
                                OPUS_PT,
                                false,
                                audio_seq,
                                audio_ts,
                                local_demux_id | LAYER_AUDIO,
                                &e2ee,
                            );
                            audio_seq = audio_seq.wrapping_add(1);
                            audio_ts = audio_ts.wrapping_add(OPUS_FRAME_SAMPLES as u32);
                            if let Ok(protected) = srtp.send.protect_rtp(&rtp) {
                                let _ = send_udp(&sock4, sock6.as_ref(), addr, &protected).await;
                            }
                        }
                    }
                }

                // 3. Local self-view camera / Wayland screencast + E2EE VP8 video publish to SFU.
                if screencast.as_ref().is_some_and(|sc| !sc.is_alive()) {
                    if let Some(mut sc) = screencast.take() {
                        sc.stop();
                    }
                    screen_sharing_flag.store(false, std::sync::atomic::Ordering::Relaxed);
                    local_video_enabled = camera.is_some();
                    emit_snapshot(
                        phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0,
                        Some(&era_id), local_demux_id, &remotes, Some("Screen sharing ended".into()),
                    );
                }
                let captured_opt = if let Some(sc) = screencast.as_ref() {
                    sc.take_latest()
                } else {
                    camera.as_ref().and_then(CameraCapture::take_latest)
                };
                if local_video_enabled
                    && let Some(captured) = captured_opt
                {
                    args.mgr.emit_video_frame(WireVideoFrame {
                        call_id: args.call_id,
                        is_local: true,
                        participant_id: 0,
                        width: captured.preview_rgba.width,
                        height: captured.preview_rgba.height,
                        rgba: captured.preview_rgba.rgba,
                    });

                    if phase == CallPhase::Connected
                        && let (Some(addr), Some(enc)) = (sfu_addr, vp8_enc.as_mut())
                    {
                        let fk = std::mem::take(&mut force_keyframe);
                        if let Ok(Some((vp8_bytes, _is_kf))) = enc.encode(&captured.i420, video_pts, fk) {
                            video_pts += 1;
                            let hdr_len = vp8_unencrypted_header_len(&vp8_bytes);
                            let e2ee_frame = frame_crypto.encrypt_frame_with_header(&vp8_bytes, hdr_len);
                            let pic_id = video_pic_id;
                            video_pic_id = (video_pic_id + 1) & 0x7FFF;
                            let packets = packetize_vp8(&e2ee_frame, pic_id, MAX_VP8_RTP_PAYLOAD);
                            let ts = video_ts;
                            video_ts = video_ts.wrapping_add(VIDEO_CLOCK_HZ / DEFAULT_VIDEO_FPS);

                            for (payload, marker) in packets {
                                let rtp = build_rtp_packet(
                                    VP8_PT,
                                    marker,
                                    video_seq,
                                    ts,
                                    local_demux_id | LAYER_VIDEO0,
                                    &payload,
                                );
                                video_seq = video_seq.wrapping_add(1);
                                if let Ok(protected) = srtp.send.protect_rtp(&rtp) {
                                    let _ = send_udp(&sock4, sock6.as_ref(), addr, &protected).await;
                                }
                            }
                        }
                    }
                }
            }
            _ = heartbeat_tick.tick() => {
                // Poll SQLCipher Group v2 membership off-thread (`spawn_blocking`) so DB lock
                // contention can NEVER stall the 20 ms UDP/audio loop, while `db_snap_rx`
                // unconditionally evicts removed/blocked members and rotates keys!
                spawn_db_membership_poll(
                    &args.net,
                    &live_group.conversation_id,
                    &mut db_poll_in_flight,
                    &db_snap_tx,
                );
                // Retry or deliver our current send key to any live remote participant still
                // missing from `known_key_targets` (e.g., new joiner or transient send failure).
                if phase == CallPhase::Connected {
                    deliver_current_key_to_unkeyed_remotes(
                        &args.net,
                        &args.creds,
                        &live_group,
                        &remotes,
                        &mut frame_crypto,
                        &mut known_key_targets,
                        &mut keyed_member_sids,
                        local_demux_id,
                        &key_fail_tx,
                    );
                }
                if let Some(addr) = sfu_addr {
                    // ICE keepalive to SFU
                    let tx = random_tx_id();
                    if pending_ice_txs.len() >= 256 {
                        pending_ice_txs.pop_front();
                    }
                    pending_ice_txs.push_back(tx);
                    let ka = build_ice_binding_request(
                        tx,
                        &joined.ice_ufrag,
                        &local_ufrag,
                        &joined.ice_pwd,
                        compute_priority(&CandidateKind::Host, 65535),
                        true,
                        tie_breaker,
                        false,
                    );
                    let _ = send_udp(&sock4, sock6.as_ref(), addr, &ka).await;

                    // 1Hz E2EE DeviceToDevice heartbeat
                    send_d2d_heartbeat(
                        &sock4, sock6.as_ref(), addr, &mut srtp, &mut frame_crypto,
                        local_demux_id, &mut d2d_data_seq, muted, !local_video_enabled,
                        screen_sharing_flag.load(std::sync::atomic::Ordering::Relaxed),
                    ).await;

                    // Request video streams for up to 6 remote participants at 360p (720p active speaker).
                    let video_reqs: Vec<VideoRequest> = remotes
                        .keys()
                        .take(6)
                        .map(|&demux_id| VideoRequest {
                            height: Some(360),
                            demux_id: Some(demux_id),
                        })
                        .collect();
                    let sfu_req = DeviceToSfu {
                        video_request: Some(VideoRequestMessage {
                            requests: video_reqs,
                            max_kbps: Some(1500),
                            active_speaker_height: Some(720),
                        }),
                        ..Default::default()
                    };
                    send_sfu_control(
                        &sock4, sock6.as_ref(), addr, &mut srtp, &mut sfu_data_seq,
                        &mut sfu_mrp_seq, last_sfu_mrp_seq, sfu_req,
                    ).await;
                }

                let (ll, rl) = audio_io.as_ref().map_or((0, 0), |io| {
                    (
                        io.buffers.local_level.load(std::sync::atomic::Ordering::Relaxed),
                        io.buffers.remote_level.load(std::sync::atomic::Ordering::Relaxed),
                    )
                });
                emit_snapshot(phase, muted, local_video_enabled, camera_available, connected_at_ms, ll, rl, Some(&era_id), local_demux_id, &remotes, None);
            }
        }

        // Process incoming UDP packet from SFU
        if let Some((n, from, is_v6)) = incoming_pkt {
            let pkt = if is_v6 { &buf6[..n] } else { &buf4[..n] };
            if is_stun_packet(pkt) {
                if let Some(stun) = parse_stun_message(pkt) {
                    match stun.msg_type {
                        STUN_BINDING_RESPONSE => {
                            if let Some(pos) = pending_ice_txs.iter().position(|t| *t == stun.tx_id)
                                && verify_stun_integrity(pkt, joined.ice_pwd.as_bytes())
                            {
                                pending_ice_txs.remove(pos);
                                if sfu_addr.is_none() {
                                    sfu_addr = Some(from);
                                    phase = CallPhase::Connected;
                                    connected_at_ms.get_or_insert_with(now_ms);
                                    if audio_io.is_none() {
                                        let io = PipeWireCallAudio::start_with_devices(
                                            &args.group.group_name,
                                            selected_devices.audio_input.as_deref(),
                                            selected_devices.audio_output.as_deref(),
                                        );
                                        io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                                        audio_io = Some(io);
                                    }
                                    log::info!(
                                        "Signal group call {} connected to SFU {from} (demux_id={local_demux_id}, era={era_id})",
                                        args.call_id
                                    );
                                    emit_snapshot(
                                        phase, muted, local_video_enabled, camera_available,
                                        connected_at_ms, 0, 0, Some(&era_id), local_demux_id,
                                        &remotes, Some("Connected to Signal SFU".into()),
                                    );
                                }
                            }
                        }
                        STUN_BINDING_REQUEST => {
                            if stun.username.as_deref().is_some_and(|u| u.starts_with(&expected_user_prefix))
                                && verify_stun_integrity(pkt, local_pwd.as_bytes())
                            {
                                let resp = build_ice_binding_response(stun.tx_id, from, &local_pwd);
                                let _ = send_udp(&sock4, sock6.as_ref(), from, &resp).await;
                            }
                        }
                        _ => {}
                    }
                }
            } else if !pkt.is_empty() && (pkt[0] & 0xC0) == 0x80 {
                if is_rtcp_packet(pkt) {
                    if let Ok(plain_rtcp) = srtp.recv.unprotect_rtcp(pkt)
                        && rtcp_contains_keyframe_request(&plain_rtcp, local_demux_id | LAYER_VIDEO0)
                    {
                        force_keyframe = true;
                    }
                    continue;
                }
                let Ok(plain_rtp) = srtp.recv.unprotect_rtp(pkt) else { continue };
                let Some(payload) = rtp_payload_slice(&plain_rtp) else { continue };
                if payload.is_empty() {
                    // RFC 3550 padding-only bandwidth probing packet.
                    continue;
                }
                let pt = plain_rtp[1] & 0x7F;
                let marker = (plain_rtp[1] & 0x80) != 0;
                let seq = u16::from_be_bytes([plain_rtp[2], plain_rtp[3]]);
                let ts = u32::from_be_bytes([plain_rtp[4], plain_rtp[5], plain_rtp[6], plain_rtp[7]]);
                let ssrc = u32::from_be_bytes([plain_rtp[8], plain_rtp[9], plain_rtp[10], plain_rtp[11]]);

                if pt == RTP_DATA_PT && ssrc == SFU_CONTROL_SSRC {
                    // SFU -> Device control message
                    if let Ok(sfu_msg) = SfuToDevice::decode(payload) {
                        if let Some(seqnum) = sfu_msg.mrp_header.as_ref().and_then(|h| h.seqnum) {
                            last_sfu_mrp_seq = Some(last_sfu_mrp_seq.map_or(seqnum, |prev| prev.max(seqnum)));
                        }
                        if sfu_msg.removed.is_some() {
                            log::info!("Removed from Signal group call {}", args.call_id);
                            break;
                        }
                        if let Some(spk) = sfu_msg.speaker
                            && let Some(demux) = spk.demux_id
                            && let Some(r) = remotes.get_mut(&demux)
                        {
                            r.last_speaking_at = Some(Instant::now());
                        }
                        if let Some(joined_left) = sfu_msg.device_joined_or_left
                            && let Some(peek) = joined_left.peek_info
                        {
                            let peek_devices: Vec<(u32, Option<&str>)> = peek
                                .devices
                                .iter()
                                .filter_map(|d| d.demux_id.map(|id| (id, d.opaque_user_id.as_deref())))
                                .collect();
                            // Schedule a non-blocking SQLCipher membership refresh off the 20 ms
                            // media loop; if an unknown joiner's `opaque_user_id` isn't in
                            // `opaque_map` yet, ALSO spawn `refresh_full_group_v2_state` in the
                            // background (5s cooldown) and resolve via `roster_done_rx`!
                            spawn_db_membership_poll(
                                &args.net,
                                &live_group.conversation_id,
                                &mut db_poll_in_flight,
                                &db_snap_tx,
                            );
                            let has_unknown_opaque = peek_devices.iter().any(|&(demux, op)| {
                                demux != local_demux_id
                                    && op.is_some_and(|o| !opaque_map.contains_key(o))
                            });
                            if has_unknown_opaque
                                && !roster_refresh_in_flight
                                && last_remote_roster_refresh.elapsed() >= Duration::from_secs(5)
                            {
                                roster_refresh_in_flight = true;
                                last_remote_roster_refresh = Instant::now();
                                let net_bg = Arc::clone(&args.net);
                                let creds_bg = args.creds.clone();
                                let gcid_bg = live_group.conversation_id.clone();
                                let mk_bg = live_group.master_key;
                                let done_tx = roster_done_tx.clone();
                                tokio::spawn(async move {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(3),
                                        net_bg.refresh_full_group_v2_state(
                                            &creds_bg,
                                            call_epoch,
                                            &gcid_bg,
                                            &mk_bg,
                                        ),
                                    )
                                    .await;
                                    let snap = tokio::task::spawn_blocking(move || {
                                        net_bg.resolve_group_call_context(&gcid_bg).map_err(|_| ())
                                    })
                                    .await
                                    .unwrap_or(Err(()));
                                    let _ = done_tx.send(snap);
                                });
                            }
                            let (_new_joiner, peek_left, mut departed_sids) = apply_sfu_peek_info(
                                &mut remotes,
                                &mut frame_crypto,
                                &mut known_key_targets,
                                &opaque_map,
                                local_demux_id,
                                &peek_devices,
                            );
                            // Also evict any participant whose SFU-resolved SID was removed from the group.
                            let mut evicted_removed = evict_removed_members(
                                &mut remotes,
                                &mut frame_crypto,
                                &mut known_key_targets,
                                &live_group.members,
                                &args.creds.aci,
                            );
                            let someone_left = peek_left || !evicted_removed.is_empty();
                            departed_sids.append(&mut evicted_removed);
                            if someone_left {
                                rotate_and_broadcast_fresh_key(
                                    &args.net,
                                    &args.creds,
                                    &live_group,
                                    &remotes,
                                    &mut frame_crypto,
                                    &mut known_key_targets,
                                    &mut keyed_member_sids,
                                    local_demux_id,
                                    &departed_sids,
                                    &key_fail_tx,
                                );
                            } else {
                                // Send our current media key to ANY resolved remote participant not
                                // yet in `known_key_targets` — without prematurely marking
                                // unresolved devices as keyed!
                                deliver_current_key_to_unkeyed_remotes(
                                    &args.net,
                                    &args.creds,
                                    &live_group,
                                    &remotes,
                                    &mut frame_crypto,
                                    &mut known_key_targets,
                                    &mut keyed_member_sids,
                                    local_demux_id,
                                    &key_fail_tx,
                                );
                            }
                            emit_snapshot(phase, muted, local_video_enabled, camera_available, connected_at_ms, 0, 0, Some(&era_id), local_demux_id, &remotes, None);
                        }
                    }
                    continue;
                }

                let remote_demux = ssrc & !0xF;
                let layer = ssrc & 0xF;
                if remote_demux == 0 || remote_demux == local_demux_id {
                    continue;
                }

                match layer {
                    LAYER_RTP_DATA if pt == RTP_DATA_PT => {
                        if let Some(plain) = frame_crypto.decrypt_frame(remote_demux, payload)
                            && let Ok(d2d) = DeviceToDevice::decode(plain.as_slice())
                        {
                            if let Some(hb) = d2d.heartbeat {
                                let r = remotes.entry(remote_demux).or_insert_with(|| {
                                    RemoteParticipantState::new(remote_demux, None, format!("Participant #{remote_demux}"))
                                });
                                if let Some(am) = hb.audio_muted {
                                    r.audio_muted = am;
                                }
                                if let Some(vm) = hb.video_muted {
                                    r.video_enabled = !vm;
                                }
                            }
                            if d2d.leaving.is_some()
                                && let Some(departed) = remotes.remove(&remote_demux)
                            {
                                frame_crypto.remove_receive_secret(remote_demux);
                                known_key_targets.remove(&remote_demux);
                                spawn_db_membership_poll(
                                    &args.net,
                                    &live_group.conversation_id,
                                    &mut db_poll_in_flight,
                                    &db_snap_tx,
                                );
                                let mut departed_sids: Vec<String> = departed.service_id.into_iter().collect();
                                departed_sids.extend(evict_removed_members(
                                    &mut remotes,
                                    &mut frame_crypto,
                                    &mut known_key_targets,
                                    &live_group.members,
                                    &args.creds.aci,
                                ));
                                rotate_and_broadcast_fresh_key(
                                    &args.net,
                                    &args.creds,
                                    &live_group,
                                    &remotes,
                                    &mut frame_crypto,
                                    &mut known_key_targets,
                                    &mut keyed_member_sids,
                                    local_demux_id,
                                    &departed_sids,
                                    &key_fail_tx,
                                );
                                emit_snapshot(
                                    phase, muted, local_video_enabled, camera_available,
                                    connected_at_ms, 0, 0, Some(&era_id), local_demux_id,
                                    &remotes, None,
                                );
                            }
                        }
                    }
                    LAYER_AUDIO if pt == OPUS_PT => {
                        let is_blocked_sender = remotes
                            .get(&remote_demux)
                            .and_then(|r| r.service_id.as_deref())
                            .is_some_and(|s| live_group.blocked_members.contains(&crate::db::normalize_service_id(s)));
                        if !is_blocked_sender
                            && let Some(plain_opus) = frame_crypto.decrypt_frame(remote_demux, payload)
                        {
                            let r = remotes.entry(remote_demux).or_insert_with(|| {
                                RemoteParticipantState::new(remote_demux, None, format!("Participant #{remote_demux}"))
                            });
                            if let Some(dec) = r.opus_dec.as_mut()
                                && let Ok(pcm) = dec.decode(&plain_opus)
                            {
                                // Track live speaking energy per participant.
                                let peak = pcm.iter().map(|s| s.abs()).fold(0.0f32, f32::max);
                                if peak > 0.04 {
                                    r.last_speaking_at = Some(Instant::now());
                                }
                                if r.pending_pcm.len() >= 6 {
                                    r.pending_pcm.pop_front();
                                }
                                r.pending_pcm.push_back(pcm);
                            }
                        }
                    }
                    LAYER_VIDEO0 if pt == VP8_PT || pt == RED_PT => {
                        let is_blocked_sender = remotes
                            .get(&remote_demux)
                            .and_then(|r| r.service_id.as_deref())
                            .is_some_and(|s| live_group.blocked_members.contains(&crate::db::normalize_service_id(s)));
                        if is_blocked_sender {
                            continue;
                        }
                        let vp8_payload = if pt == RED_PT {
                            match unwrap_red_primary(payload) {
                                Some((VP8_PT, d)) => d,
                                _ => continue,
                            }
                        } else {
                            payload
                        };
                        let r = remotes.entry(remote_demux).or_insert_with(|| {
                            RemoteParticipantState::new(remote_demux, None, format!("Participant #{remote_demux}"))
                        });
                        let out = r.depack.push(seq, ts, marker, vp8_payload);
                        if out.request_keyframe {
                            r.needs_pli = true;
                        }
                        if let Some(e2ee_vp8) = out.frame
                            && let Some(plain_vp8) = frame_crypto.decrypt_frame_with_header(
                                remote_demux,
                                &e2ee_vp8,
                                vp8_unencrypted_header_len(&e2ee_vp8),
                            )
                            && let Some(dec) = r.vp8_dec.as_mut()
                        {
                            match dec.decode_rgba(&plain_vp8) {
                                Ok(Some(frame)) => {
                                    r.video_enabled = true;
                                    args.mgr.emit_video_frame(WireVideoFrame {
                                        call_id: args.call_id,
                                        is_local: false,
                                        participant_id: remote_demux,
                                        width: frame.width,
                                        height: frame.height,
                                        rgba: frame.rgba,
                                    });
                                }
                                Ok(None) => {}
                                Err(_) => r.needs_pli = true,
                            }
                        }
                        if r.needs_pli
                            && r.last_pli.elapsed() >= Duration::from_millis(1200)
                            && let Some(addr) = sfu_addr
                        {
                            r.needs_pli = false;
                            r.last_pli = Instant::now();
                            let pli = build_rtcp_pli(local_demux_id | LAYER_VIDEO0, remote_demux | LAYER_VIDEO0);
                            if let Ok(enc) = srtp.send.protect_rtcp(&pli) {
                                let _ = send_udp(&sock4, sock6.as_ref(), addr, &enc).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some((_, h)) = pending_sc_picker.take() {
        h.cancel();
    }
    if let Some(mut io) = audio_io {
        io.stop();
    }
    if let Some(mut cam) = camera {
        cam.stop();
    }
    if let Some(mut sc) = screencast {
        sc.stop();
    }
    args.mgr.clear_if_matches(args.call_id);
}

async fn recv_opt_udp(sock: &Option<UdpSocket>, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn send_udp(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    dest: SocketAddr,
    payload: &[u8],
) -> std::io::Result<usize> {
    if dest.is_ipv6() {
        if let Some(s6) = sock6 {
            s6.send_to(payload, dest).await
        } else {
            Ok(0)
        }
    } else {
        sock4.send_to(payload, dest).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_sfu_control(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    sfu_addr: SocketAddr,
    srtp: &mut SrtpSession,
    seq: &mut u16,
    mrp_seq: &mut u64,
    last_ack: Option<u64>,
    mut msg: DeviceToSfu,
) {
    let this_mrp = *mrp_seq;
    *mrp_seq = mrp_seq.wrapping_add(1).max(1);
    msg.mrp_header = Some(MrpHeader {
        seqnum: Some(this_mrp),
        ack_num: last_ack,
        num_packets: Some(1),
    });
    let payload = msg.encode_to_vec();
    *seq = seq.wrapping_add(1);
    let rtp = build_rtp_packet(RTP_DATA_PT, false, *seq, u32::from(*seq), SFU_CONTROL_SSRC, &payload);
    if let Ok(protected) = srtp.send.protect_rtp(&rtp) {
        let _ = send_udp(sock4, sock6, sfu_addr, &protected).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_d2d_rtp(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    sfu_addr: SocketAddr,
    srtp: &mut SrtpSession,
    frame_crypto: &mut FrameCryptoContext,
    local_demux_id: u32,
    seq: &mut u16,
    msg: &DeviceToDevice,
) {
    let e2ee = frame_crypto.encrypt_frame(&msg.encode_to_vec());
    *seq = seq.wrapping_add(1);
    let rtp = build_rtp_packet(
        RTP_DATA_PT,
        false,
        *seq,
        u32::from(*seq),
        local_demux_id | LAYER_RTP_DATA,
        &e2ee,
    );
    if let Ok(protected) = srtp.send.protect_rtp(&rtp) {
        let _ = send_udp(sock4, sock6, sfu_addr, &protected).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_d2d_heartbeat(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    sfu_addr: SocketAddr,
    srtp: &mut SrtpSession,
    frame_crypto: &mut FrameCryptoContext,
    local_demux_id: u32,
    seq: &mut u16,
    audio_muted: bool,
    video_muted: bool,
    sharing_screen: bool,
) {
    let hb = DeviceToDevice {
        heartbeat: Some(Heartbeat {
            audio_muted: Some(audio_muted),
            video_muted: Some(video_muted),
            presenting: Some(sharing_screen),
            sharing_screen: Some(sharing_screen),
            muted_by_demux_id: None,
        }),
        ..Default::default()
    };
    send_d2d_rtp(sock4, sock6, sfu_addr, srtp, frame_crypto, local_demux_id, seq, &hb).await;
}

#[allow(clippy::too_many_arguments)]
fn apply_remote_media_key(
    remotes: &mut HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    members: &[(String, String)],
    blocked_members: &HashSet<String>,
    our_aci: &str,
    sender_sid: &str,
    demux_id: u32,
    ratchet_counter: u8,
    secret: [u8; 32],
) -> bool {
    let sender_norm = crate::db::normalize_service_id(sender_sid);
    if !sender_norm.eq_ignore_ascii_case(our_aci) && blocked_members.contains(&sender_norm) {
        log::debug!("ignoring group call MediaKey from blocked member");
        // NEVER evict `frame_crypto` receive secrets for an unverified `demux_id` here — a
        // blocked sender could spoof an unblocked participant's `demux_id` to silence them!
        // `apply_membership_snapshot` already evicts keys owned by blocked members.
        return false;
    }
    let member_name = members
        .iter()
        .find(|(s, _)| s.eq_ignore_ascii_case(sender_sid))
        .map(|(_, n)| n.clone());
    let is_authorized = member_name.is_some() || sender_sid.eq_ignore_ascii_case(our_aci);
    if !is_authorized {
        log::warn!("ignoring group call MediaKey from non-member sender");
        return false;
    }
    if let Some(existing) = remotes.get(&demux_id)
        && let Some(owner) = existing.service_id.as_deref()
        && !owner.eq_ignore_ascii_case(sender_sid)
    {
        log::warn!(
            "ignoring group call MediaKey for demux_id {demux_id} owned by another member"
        );
        return false;
    }
    frame_crypto.add_receive_secret(demux_id, ratchet_counter, secret);
    let display = member_name.unwrap_or_else(|| format!("Member #{demux_id}"));
    match remotes.get_mut(&demux_id) {
        Some(existing) => {
            if existing.service_id.is_none() {
                existing.service_id = Some(sender_sid.to_owned());
                existing.display_name = display;
            }
        }
        None => {
            remotes.insert(
                demux_id,
                RemoteParticipantState::new(demux_id, Some(sender_sid.to_owned()), display),
            );
        }
    }
    true
}

fn apply_remote_leaving(
    remotes: &mut HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    members: &[(String, String)],
    our_aci: &str,
    sender_sid: &str,
    demux_id: u32,
) -> bool {
    let is_member = members
        .iter()
        .any(|(s, _)| s.eq_ignore_ascii_case(sender_sid))
        || sender_sid.eq_ignore_ascii_case(our_aci);
    if !is_member {
        log::warn!("ignoring group call Leaving from non-member sender");
        return false;
    }
    if let Some(existing) = remotes.get(&demux_id)
        && let Some(owner) = existing.service_id.as_deref()
        && !owner.eq_ignore_ascii_case(sender_sid)
    {
        log::warn!(
            "ignoring group call Leaving for demux_id {demux_id} owned by another member"
        );
        return false;
    }
    if remotes.remove(&demux_id).is_some() {
        frame_crypto.remove_receive_secret(demux_id);
        known_key_targets.remove(&demux_id);
        true
    } else {
        false
    }
}

/// Apply an authoritative SFU `peek_info` participant snapshot.
/// Returns `(new_joiner, someone_left, departed_sids)`.
fn apply_sfu_peek_info(
    remotes: &mut HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    opaque_map: &HashMap<String, (String, String)>,
    local_demux_id: u32,
    devices: &[(u32, Option<&str>)],
) -> (bool, bool, Vec<String>) {
    let mut active_set = HashSet::new();
    let mut new_joiner = false;
    for &(demux, opaque_id) in devices {
        if demux == local_demux_id {
            continue;
        }
        active_set.insert(demux);
        let resolved = opaque_id.and_then(|op| opaque_map.get(op));
        let (sid, name) = match resolved {
            Some((s, n)) => (Some(s.clone()), n.clone()),
            None => (None, format!("Participant #{demux}")),
        };
        match remotes.get_mut(&demux) {
            Some(existing) => {
                if let Some(op) = opaque_id {
                    existing.opaque_user_id = Some(op.to_owned());
                }
                if let Some(auth_sid) = sid {
                    if existing
                        .service_id
                        .as_deref()
                        .is_some_and(|old| !old.eq_ignore_ascii_case(&auth_sid))
                    {
                        log::warn!(
                            "SFU peek_info overrode mismatched owner for demux_id {demux}; evicting stale receive key"
                        );
                        frame_crypto.remove_receive_secret(demux);
                    }
                    existing.service_id = Some(auth_sid);
                    existing.display_name = name;
                }
            }
            None => {
                new_joiner = true;
                let mut r = RemoteParticipantState::new(demux, sid, name);
                r.opaque_user_id = opaque_id.map(ToOwned::to_owned);
                remotes.insert(demux, r);
            }
        }
    }
    let departed: Vec<(u32, Option<String>)> = remotes
        .iter()
        .filter(|(id, _)| !active_set.contains(id))
        .map(|(&id, r)| (id, r.service_id.clone()))
        .collect();
    let someone_left = !departed.is_empty();
    let mut departed_sids = Vec::new();
    for (demux, sid) in departed {
        remotes.remove(&demux);
        frame_crypto.remove_receive_secret(demux);
        known_key_targets.remove(&demux);
        if let Some(s) = sid {
            departed_sids.push(s);
        }
    }
    (new_joiner, someone_left, departed_sids)
}

struct MembershipReconcile {
    self_removed: bool,
    evicted_sids: Vec<String>,
    roster_changed: bool,
    rotated: bool,
}

/// Spawn a non-blocking SQLCipher group-membership poll on Tokio's blocking pool so DB lock
/// contention NEVER stalls the 20 ms UDP/audio call loop!
fn spawn_db_membership_poll(
    net: &Arc<SignalNet>,
    conversation_id: &str,
    in_flight: &mut bool,
    tx: &mpsc::UnboundedSender<Result<GroupCallContext, ()>>,
) {
    if *in_flight {
        return;
    }
    *in_flight = true;
    let net_c = Arc::clone(net);
    let cid = conversation_id.to_owned();
    let tx_c = tx.clone();
    tokio::spawn(async move {
        let snap = tokio::task::spawn_blocking(move || {
            net_c.resolve_group_call_context(&cid).map_err(|_| ())
        })
        .await
        .unwrap_or(Err(()));
        let _ = tx_c.send(snap);
    });
}

/// Apply a freshly polled SQLCipher group-membership snapshot:
/// 1. Fails closed (`self_removed = true`) if lookup failed or local account left/was removed.
/// 2. Re-resolves any unresolved `remotes` whose `opaque_user_id` is now in `opaque_map`,
///    clearing `known_key_targets` for any newly resolved member not yet in `keyed_member_sids`!
/// 3. Evicts removed participants from `remotes` AND detects ANY previously keyed member (even
///    one who never joined the call!) who was removed from the group OR blocked by the local user!
/// 4. Immediately rotates our send key whenever ANY participant was evicted OR ANY previously
///    keyed member lost eligibility!
#[allow(clippy::too_many_arguments)]
fn apply_membership_snapshot(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    snap_res: Result<GroupCallContext, ()>,
    live_group: &mut GroupCallContext,
    opaque_map: &mut HashMap<String, (String, String)>,
    remotes: &mut HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    keyed_member_sids: &mut HashSet<String>,
    local_demux_id: u32,
    key_fail_tx: &mpsc::UnboundedSender<(u8, String)>,
    rotate_on_revocation: bool,
) -> MembershipReconcile {
    let Ok(fresh) = snap_res else {
        live_group.members.clear();
        live_group.blocked_members.clear();
        opaque_map.clear();
        return MembershipReconcile {
            self_removed: true,
            evicted_sids: Vec::new(),
            roster_changed: true,
            rotated: false,
        };
    };
    let roster_changed = fresh.members != live_group.members
        || fresh.blocked_members != live_group.blocked_members
        || fresh.revision != live_group.revision;
    if roster_changed {
        live_group.members = fresh.members;
        live_group.blocked_members = fresh.blocked_members;
        live_group.revision = fresh.revision;
        *opaque_map = build_opaque_member_map(&live_group.master_key, &live_group.members);
    }
    // Re-resolve any previously unresolved remote participant now that `opaque_map` is fresh,
    // and ensure newly resolved members who were NOT yet keyed are NOT skipped in `known_key_targets`!
    for r in remotes.values_mut() {
        if let Some(ref op) = r.opaque_user_id
            && let Some((sid, name)) = opaque_map.get(op)
        {
            let prev_sid = r.service_id.as_deref();
            let changed_identity = prev_sid.is_none_or(|old| !old.eq_ignore_ascii_case(sid));
            if prev_sid.is_some_and(|old| !old.eq_ignore_ascii_case(sid)) {
                frame_crypto.remove_receive_secret(r.demux_id);
            }
            r.service_id = Some(sid.clone());
            r.display_name = name.clone();
            let norm = crate::db::normalize_service_id(sid);
            if (changed_identity || (roster_changed && live_group.is_key_eligible(&norm, &creds.aci)))
                && !keyed_member_sids.contains(&norm)
            {
                known_key_targets.remove(&r.demux_id);
            }
        }
    }
    let we_still_member = live_group
        .members
        .iter()
        .any(|(s, _)| s.eq_ignore_ascii_case(&creds.aci));
    if !we_still_member {
        return MembershipReconcile {
            self_removed: true,
            evicted_sids: Vec::new(),
            roster_changed,
            rotated: false,
        };
    }
    let evicted_sids = evict_removed_members(
        remotes,
        frame_crypto,
        known_key_targets,
        &live_group.members,
        &creds.aci,
    );
    // Suppress blocked group members' incoming media immediately (matching Desktop
    // `GroupCallRemoteParticipant.dom.tsx:180`): drop receive secrets, video state, and buffered PCM!
    for r in remotes.values_mut() {
        if let Some(sid) = r.service_id.as_deref()
            && !sid.eq_ignore_ascii_case(&creds.aci)
            && live_group
                .blocked_members
                .contains(&crate::db::normalize_service_id(sid))
        {
            frame_crypto.remove_receive_secret(r.demux_id);
            r.video_enabled = false;
            r.pending_pcm.clear();
        }
    }
    // Also detect ANY member who previously received our active send key (e.g. via initial fanout
    // even if they never joined the call!) and has since been removed from the group OR blocked!
    let revoked_keyed_sids: Vec<String> = keyed_member_sids
        .iter()
        .filter(|sid| !live_group.is_key_eligible(sid, &creds.aci))
        .cloned()
        .collect();
    let mut all_revoked = evicted_sids.clone();
    for sid in revoked_keyed_sids {
        if !all_revoked.iter().any(|s| s.eq_ignore_ascii_case(&sid)) {
            all_revoked.push(sid);
        }
    }
    let rotated = if rotate_on_revocation && !all_revoked.is_empty() {
        rotate_and_broadcast_fresh_key(
            net,
            creds,
            live_group,
            remotes,
            frame_crypto,
            known_key_targets,
            keyed_member_sids,
            local_demux_id,
            &all_revoked,
            key_fail_tx,
        );
        true
    } else {
        false
    };
    MembershipReconcile {
        self_removed: false,
        evicted_sids,
        roster_changed,
        rotated,
    }
}

/// Rotate to a fresh random send key, reset `known_key_targets` and `keyed_member_sids` strictly
/// to the targeted live non-blocked recipients, and distribute ONLY to remaining eligible members.
#[allow(clippy::too_many_arguments)]
fn rotate_and_broadcast_fresh_key(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    live_group: &GroupCallContext,
    remotes: &HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    keyed_member_sids: &mut HashSet<String>,
    local_demux_id: u32,
    departed_sids: &[String],
    key_fail_tx: &mpsc::UnboundedSender<(u8, String)>,
) {
    let (next_r, next_s) = frame_crypto.rotate_to_fresh_send_key();
    known_key_targets.clear();
    keyed_member_sids.clear();
    let targets = collect_rotation_targets(remotes, live_group, &creds.aci, departed_sids);
    for sid in &targets {
        if !sid.eq_ignore_ascii_case(&creds.aci) {
            keyed_member_sids.insert(crate::db::normalize_service_id(sid));
        }
    }
    for (&demux, r) in remotes {
        if r.service_id.as_deref().is_some_and(|sid| {
            targets.iter().any(|t| t.eq_ignore_ascii_case(sid))
        }) {
            known_key_targets.insert(demux);
        }
    }
    spawn_broadcast_media_key_to_targets(
        net,
        creds,
        live_group,
        local_demux_id,
        next_r,
        next_s,
        targets,
        Some(key_fail_tx.clone()),
    );
}

/// Deliver our current send key to any live remote participant whose `demux_id` is not yet in
/// `known_key_targets`. NEVER marks an unresolved (`service_id = None`) device as keyed so that
/// once background roster refresh resolves its identity, it ALWAYS receives our current key!
#[allow(clippy::too_many_arguments)]
fn deliver_current_key_to_unkeyed_remotes(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    live_group: &GroupCallContext,
    remotes: &HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    keyed_member_sids: &mut HashSet<String>,
    local_demux_id: u32,
    key_fail_tx: &mpsc::UnboundedSender<(u8, String)>,
) {
    let mut resolved_targets: Vec<String> = Vec::new();
    let mut has_unresolved = false;
    for (&id, rm) in remotes {
        if known_key_targets.contains(&id) {
            continue;
        }
        match rm.service_id.as_deref() {
            Some(sid) => {
                known_key_targets.insert(id);
                if live_group.is_key_eligible(sid, &creds.aci)
                    && !resolved_targets.iter().any(|t| t.eq_ignore_ascii_case(sid))
                {
                    resolved_targets.push(sid.to_owned());
                }
            }
            None => {
                // Leave `id` OUT of `known_key_targets` until its SID resolves via roster refresh!
                has_unresolved = true;
            }
        }
    }
    if has_unresolved {
        // Send to any eligible live member not yet in `keyed_member_sids` (in case the device
        // belongs to a known member whose opaque ID hasn't matched yet), without marking the
        // unresolved demux ID as permanently keyed!
        for (sid, _) in &live_group.members {
            let norm = crate::db::normalize_service_id(sid);
            if !sid.eq_ignore_ascii_case(&creds.aci)
                && live_group.is_key_eligible(&norm, &creds.aci)
                && !keyed_member_sids.contains(&norm)
                && !resolved_targets.iter().any(|t| t.eq_ignore_ascii_case(&norm))
            {
                resolved_targets.push(norm);
            }
        }
    }
    if resolved_targets.is_empty() {
        return;
    }
    for sid in &resolved_targets {
        if !sid.eq_ignore_ascii_case(&creds.aci) {
            keyed_member_sids.insert(crate::db::normalize_service_id(sid));
        }
    }
    if !resolved_targets.iter().any(|t| t.eq_ignore_ascii_case(&creds.aci)) {
        resolved_targets.push(creds.aci.clone());
    }
    let (r, s) = frame_crypto.current_send_key();
    spawn_broadcast_media_key_to_targets(
        net,
        creds,
        live_group,
        local_demux_id,
        r,
        s,
        resolved_targets,
        Some(key_fail_tx.clone()),
    );
}

/// Remove any active call participant whose resolved `service_id` is no longer in `live_members`
/// (returning their SIDs so the caller immediately rotates the send key away from removed members).
fn evict_removed_members(
    remotes: &mut HashMap<u32, RemoteParticipantState>,
    frame_crypto: &mut FrameCryptoContext,
    known_key_targets: &mut HashSet<u32>,
    live_members: &[(String, String)],
    our_aci: &str,
) -> Vec<String> {
    let removed: Vec<(u32, String)> = remotes
        .iter()
        .filter_map(|(&demux, r)| {
            let sid = r.service_id.as_deref()?;
            let is_member = sid.eq_ignore_ascii_case(our_aci)
                || live_members.iter().any(|(m, _)| m.eq_ignore_ascii_case(sid));
            (!is_member).then(|| (demux, sid.to_owned()))
        })
        .collect();
    let mut sids = Vec::with_capacity(removed.len());
    for (demux, sid) in removed {
        remotes.remove(&demux);
        frame_crypto.remove_receive_secret(demux);
        known_key_targets.remove(&demux);
        sids.push(sid);
    }
    sids
}

/// Collect the recipient service IDs for a post-departure fresh media key rotation:
/// prefers currently active call participants (intersected with LIVE `group.members` and excluding
/// any departed/removed members) so departed or removed peers can NEVER receive the rotated secret!
fn collect_rotation_targets(
    remotes: &HashMap<u32, RemoteParticipantState>,
    group: &GroupCallContext,
    our_aci: &str,
    departed_sids: &[String],
) -> Vec<String> {
    if remotes.is_empty() {
        return Vec::new();
    }
    let all_resolved = remotes.values().all(|r| r.service_id.is_some());
    let mut targets: Vec<String> = Vec::new();
    let mut push_unique = |sid: &str| {
        if group.is_key_eligible(sid, our_aci)
            && !departed_sids.iter().any(|d| d.eq_ignore_ascii_case(sid))
            && !targets.iter().any(|t| t.eq_ignore_ascii_case(sid))
        {
            targets.push(sid.to_owned());
        }
    };
    if all_resolved {
        for r in remotes.values() {
            if let Some(sid) = r.service_id.as_deref() {
                push_unique(sid);
            }
        }
    } else {
        for (sid, _) in &group.members {
            push_unique(sid);
        }
    }
    push_unique(our_aci);
    targets
}

/// Spawn asynchronous distribution of our E2EE group call `MediaKey` (strictly excluding blocked
/// contacts!) so HTTP sends never block the 20 ms UDP media loop.
#[allow(clippy::too_many_arguments)]
fn spawn_broadcast_media_key(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    group: &GroupCallContext,
    local_demux_id: u32,
    ratchet_counter: u8,
    secret: [u8; 32],
    keyed_member_sids: &mut HashSet<String>,
    key_fail_tx: Option<mpsc::UnboundedSender<(u8, String)>>,
) {
    let mut targets: Vec<String> = group
        .members
        .iter()
        .map(|(sid, _)| sid.clone())
        .filter(|sid| group.is_key_eligible(sid, &creds.aci))
        .collect();
    for sid in &targets {
        if !sid.eq_ignore_ascii_case(&creds.aci) {
            keyed_member_sids.insert(crate::db::normalize_service_id(sid));
        }
    }
    if !targets.iter().any(|t| t.eq_ignore_ascii_case(&creds.aci)) {
        targets.push(creds.aci.clone());
    }
    spawn_broadcast_media_key_to_targets(
        net,
        creds,
        group,
        local_demux_id,
        ratchet_counter,
        secret,
        targets,
        key_fail_tx,
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_broadcast_media_key_to_targets(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    group: &GroupCallContext,
    local_demux_id: u32,
    ratchet_counter: u8,
    secret: [u8; 32],
    targets: Vec<String>,
    key_fail_tx: Option<mpsc::UnboundedSender<(u8, String)>>,
) {
    if targets.is_empty() {
        return;
    }
    let net = Arc::clone(net);
    let creds = creds.clone();
    let conversation_id = group.conversation_id.clone();
    let group_id_bytes = group.group_id_bytes.clone();
    tokio::spawn(async move {
        broadcast_media_key_to_targets(
            &net,
            &creds,
            &conversation_id,
            &group_id_bytes,
            local_demux_id,
            ratchet_counter,
            &secret,
            &targets,
            key_fail_tx.as_ref(),
        )
        .await;
    });
}

fn spawn_broadcast_group_call_update(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    group: &GroupCallContext,
    era_id: &str,
) {
    let net = Arc::clone(net);
    let creds = creds.clone();
    let group = group.clone();
    let era_id = era_id.to_owned();
    tokio::spawn(async move {
        broadcast_group_call_update(&net, &creds, &group, &era_id).await;
    });
}

/// Distribute our E2EE group call `MediaKey` to `targets` via Signal `CallMessage::Opaque`,
/// re-verifying EVERY non-self recipient against LIVE Group v2 membership in SQLCipher immediately
/// before EACH send (failing closed if lookup fails or self/recipient was removed mid-loop!).
#[allow(clippy::too_many_arguments)]
async fn broadcast_media_key_to_targets(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    conversation_id: &str,
    group_id_bytes: &[u8],
    local_demux_id: u32,
    ratchet_counter: u8,
    secret: &[u8; 32],
    targets: &[String],
    key_fail_tx: Option<&mpsc::UnboundedSender<(u8, String)>>,
) {
    let d2d = DeviceToDevice {
        group_id: Some(group_id_bytes.to_vec()),
        media_key: Some(MediaKey {
            ratchet_counter: Some(u32::from(ratchet_counter)),
            secret: Some(secret.to_vec()),
            demux_id: Some(local_demux_id),
        }),
        ..Default::default()
    };
    let wrapped = crate::proto::ringrtc_v4::SignalingCallMessage {
        group_call_message: Some(d2d.encode_to_vec()),
    };
    let call_msg = CallMessage {
        opaque: Some(CallOpaque {
            data: Some(wrapped.encode_to_vec()),
            urgency: Some(signalservice::call_message::opaque::Urgency::HandleImmediately as i32),
        }),
        ..Default::default()
    };
    for sid in targets {
        match net
            .send_group_call_media_key(creds, conversation_id, sid, call_msg.clone(), true)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                // Recipient was removed/blocked or local account left the group — do NOT retry!
                log::info!("Skipped group call media key send to ineligible/removed/blocked member");
            }
            Err(e) => {
                log::warn!("Group call media key send failed (will retry): {e}");
                if let Some(tx) = key_fail_tx {
                    let _ = tx.send((ratchet_counter, sid.clone()));
                }
            }
        }
    }
}

/// Broadcast a `DataMessage::GroupCallUpdate` so group members see the active call banner.
async fn broadcast_group_call_update(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    group: &GroupCallContext,
    era_id: &str,
) {
    let ts = now_ms();
    let content = Content {
        content: Some(signalservice::content::Content::DataMessage(DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(group.master_key.to_vec()),
                revision: Some(group.revision),
                ..Default::default()
            }),
            group_call_update: Some(GroupCallUpdate {
                era_id: Some(era_id.to_owned()),
            }),
            timestamp: Some(ts),
            ..Default::default()
        })),
        ..Default::default()
    };
    if let Err(e) = net
        .send_content_to_group_conversation(
            creds,
            &group.conversation_id,
            &content,
            ts,
            false,
            false,
            libsignal_protocol::ContentHint::Default,
        )
        .await
    {
        log::warn!("GroupCallUpdate broadcast failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_crypto_encrypt_decrypt_ratchet_and_tamper() {
        let mut sender = FrameCryptoContext::random();
        let mut receiver = FrameCryptoContext::random();
        let (r0, s0) = sender.current_send_key();
        receiver.add_receive_secret(0x100, r0, s0);

        let pt1 = b"opus-frame-one-hello-group-call";
        let ct1 = sender.encrypt_frame(pt1);
        assert_eq!(ct1.len(), pt1.len() + FRAME_FOOTER_LEN);
        assert_eq!(receiver.decrypt_frame(0x100, &ct1).as_deref(), Some(pt1.as_slice()));

        // Advance sender ratchet twice without notifying receiver -> receiver catches up automatically!
        sender.advance_send_ratchet();
        sender.advance_send_ratchet();
        let pt2 = b"vp8-keyframe-after-ratchet";
        let ct2 = sender.encrypt_frame(pt2);
        assert_eq!(receiver.decrypt_frame(0x100, &ct2).as_deref(), Some(pt2.as_slice()));

        // Tampered ciphertext byte must fail constant-time MAC check.
        let mut tampered = ct2.clone();
        tampered[3] ^= 0x80;
        assert!(receiver.decrypt_frame(0x100, &tampered).is_none());

        // Unknown sender demux_id must return None.
        assert!(receiver.decrypt_frame(0x200, &ct2).is_none());
    }

    #[test]
    fn frame_crypto_vp8_unencrypted_header_roundtrip_and_tamper() {
        let mut sender = FrameCryptoContext::random();
        let mut receiver = FrameCryptoContext::random();
        let (r0, s0) = sender.current_send_key();
        receiver.add_receive_secret(0x300, r0, s0);

        // VP8 keyframe (bit 0 == 0): 10-byte unencrypted header (frame tag + start code 9d 01 2a + dims).
        let mut keyframe = vec![0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0x68, 0x01];
        keyframe.extend_from_slice(b"secret-vp8-keyframe-macroblocks");
        assert_eq!(vp8_unencrypted_header_len(&keyframe), 10);
        let enc_kf = sender.encrypt_frame_with_header(&keyframe, 10);
        assert_eq!(&enc_kf[..10], &keyframe[..10]);
        assert_ne!(&enc_kf[10..keyframe.len()], &keyframe[10..]);
        assert_eq!(
            receiver.decrypt_frame_with_header(0x300, &enc_kf, vp8_unencrypted_header_len(&enc_kf)).as_deref(),
            Some(keyframe.as_slice()),
        );
        // Tampering with an unencrypted header byte MUST fail HMAC verification!
        let mut tampered_hdr = enc_kf.clone();
        tampered_hdr[6] ^= 0x01;
        assert!(receiver.decrypt_frame_with_header(0x300, &tampered_hdr, 10).is_none());

        // VP8 interframe (bit 0 == 1): 3-byte unencrypted header.
        let mut interframe = vec![0x11, 0x22, 0x33];
        interframe.extend_from_slice(b"secret-vp8-interframe-payload");
        assert_eq!(vp8_unencrypted_header_len(&interframe), 3);
        let enc_if = sender.encrypt_frame_with_header(&interframe, 3);
        assert_eq!(&enc_if[..3], &interframe[..3]);
        assert_eq!(
            receiver.decrypt_frame_with_header(0x300, &enc_if, vp8_unencrypted_header_len(&enc_if)).as_deref(),
            Some(interframe.as_slice()),
        );
    }

    #[test]
    fn group_sfu_aes128_gcm_srtp_roundtrip() {
        let client_kp = CallKeyPair::generate();
        let server_kp = CallKeyPair::generate();
        let server_pub: [u8; 32] = server_kp.public_key_bytes().try_into().unwrap();
        let client_pub: [u8; 32] = client_kp.public_key_bytes().try_into().unwrap();
        let extra = b"extra-hkdf-info-for-sfu";

        let c_keys = client_kp.negotiate_group_sfu_srtp_keys(&server_pub, extra).expect("client keys");
        let s_keys = server_kp.negotiate_group_sfu_srtp_keys(&client_pub, extra).expect("server keys");
        assert_eq!(c_keys, s_keys);

        let mut client_srtp = SrtpSession::new_group_sfu(&c_keys);
        let mut server_recv = crate::call::srtp::SrtpDirection::from_master_aes128(&s_keys.client);

        let rtp = build_rtp_packet(OPUS_PT, false, 10, 4800, 0x120, b"encrypted-opus-frame");
        let protected = client_srtp.send.protect_rtp(&rtp).expect("protect aes128");
        let unprotected = server_recv.unprotect_rtp(&protected).expect("unprotect aes128");
        assert_eq!(unprotected, rtp);
    }

    #[test]
    fn mix_pcm_frames_sums_and_clamps_multiple_speakers() {
        let a = vec![0.25f32; OPUS_FRAME_SAMPLES];
        let b = vec![0.50f32; OPUS_FRAME_SAMPLES];
        let c = vec![0.80f32; OPUS_FRAME_SAMPLES];
        let mixed = mix_pcm_frames(&[a, b]);
        assert!((mixed[0] - 0.75).abs() < 1e-6);
        let clipped = mix_pcm_frames(&[c.clone(), c]);
        assert_eq!(clipped[0], 1.0);
    }

    #[test]
    fn group_call_fresh_key_rotation_and_authoritative_peek_info_binding() {
        // 1. M4: rotate_to_fresh_send_key provides true post-compromise secrecy
        // (departed receiver holding the old secret cannot ratchet forward to decrypt).
        let mut sender = FrameCryptoContext::random();
        let mut departed_recv = FrameCryptoContext::random();
        let mut active_recv = FrameCryptoContext::random();
        let (r0, s0) = sender.current_send_key();
        departed_recv.add_receive_secret(0x100, r0, s0);
        active_recv.add_receive_secret(0x100, r0, s0);

        let before = sender.encrypt_frame(b"before-departure");
        assert_eq!(departed_recv.decrypt_frame(0x100, &before).as_deref(), Some(b"before-departure".as_slice()));

        let (r1, s1) = sender.rotate_to_fresh_send_key();
        assert_eq!(r1, r0.wrapping_add(1));
        assert_ne!(s1, s0);
        active_recv.add_receive_secret(0x100, r1, s1);

        let after = sender.encrypt_frame(b"after-departure");
        assert!(departed_recv.decrypt_frame(0x100, &after).is_none());
        assert_eq!(active_recv.decrypt_frame(0x100, &after).as_deref(), Some(b"after-departure".as_slice()));

        // 2. M4: Authorization, SFU peek_info override of spoofed MediaKey, and targeted rotation.
        let our_aci = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let alice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let bob = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let mallory = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        let members = vec![
            (our_aci.to_owned(), "You".into()),
            (alice.to_owned(), "Alice".into()),
            (bob.to_owned(), "Bob".into()),
        ];
        let mut remotes: HashMap<u32, RemoteParticipantState> = HashMap::new();
        let mut known_targets: HashSet<u32> = HashSet::new();
        let mut crypto = FrameCryptoContext::random();

        let empty_blocked: HashSet<String> = HashSet::new();
        // Non-member MediaKey and Leaving must be rejected.
        assert!(!apply_remote_media_key(&mut remotes, &mut crypto, &members, &empty_blocked, our_aci, mallory, 0x200, 0, [0x99; 32]));
        assert!(!apply_remote_leaving(&mut remotes, &mut crypto, &mut known_targets, &members, our_aci, mallory, 0x200));

        // Suppose Bob sends a spoofed MediaKey claiming Alice's demux_id (0x200) BEFORE SFU peek_info arrives.
        let mut bob_fake_sender = FrameCryptoContext::new([0x11; 32]);
        let fake_ct = bob_fake_sender.encrypt_frame(b"spoofed");
        assert!(apply_remote_media_key(&mut remotes, &mut crypto, &members, &empty_blocked, our_aci, bob, 0x200, 0, [0x11; 32]));
        assert!(crypto.decrypt_frame(0x200, &fake_ct).is_some());

        // Also seed an early-RTP nameless entry for Bob's real demux_id (0x300) with service_id=None.
        remotes.insert(0x300, RemoteParticipantState::new(0x300, None, "Participant #768".into()));

        // Authoritative SFU peek_info arrives binding 0x200 -> Alice and 0x300 -> Bob.
        let mut opaque_map = HashMap::new();
        opaque_map.insert("op_alice".to_owned(), (alice.to_owned(), "Alice".to_owned()));
        opaque_map.insert("op_bob".to_owned(), (bob.to_owned(), "Bob".to_owned()));
        let (new_joiner, someone_left, _) = apply_sfu_peek_info(
            &mut remotes,
            &mut crypto,
            &mut known_targets,
            &opaque_map,
            0x100,
            &[(0x200, Some("op_alice")), (0x300, Some("op_bob"))],
        );
        assert!(!new_joiner);
        assert!(!someone_left);
        // SFU MUST override spoofed owner on 0x200, evict Bob's spoofed receive key, and populate 0x300!
        assert_eq!(remotes.get(&0x200).unwrap().service_id.as_deref(), Some(alice));
        assert_eq!(remotes.get(&0x200).unwrap().display_name, "Alice");
        assert!(crypto.decrypt_frame(0x200, &fake_ct).is_none());
        assert_eq!(remotes.get(&0x300).unwrap().service_id.as_deref(), Some(bob));
        assert_eq!(remotes.get(&0x300).unwrap().display_name, "Bob");

        // Now Bob cannot overwrite Alice's MediaKey or forge Alice's Leaving, while Alice's real MediaKey succeeds.
        assert!(!apply_remote_media_key(&mut remotes, &mut crypto, &members, &empty_blocked, our_aci, bob, 0x200, 0, [0x22; 32]));
        assert!(!apply_remote_leaving(&mut remotes, &mut crypto, &mut known_targets, &members, our_aci, bob, 0x200));
        assert!(apply_remote_media_key(&mut remotes, &mut crypto, &members, &empty_blocked, our_aci, alice, 0x200, 0, [0x33; 32]));

        // When Alice leaves via peek_info, rotation targets include Bob + our_aci and EXCLUDE Alice!
        let (_, left_now, departed_sids) = apply_sfu_peek_info(
            &mut remotes,
            &mut crypto,
            &mut known_targets,
            &opaque_map,
            0x100,
            &[(0x300, Some("op_bob"))],
        );
        assert!(left_now);
        assert_eq!(departed_sids, vec![alice.to_owned()]);
        let group_ctx = GroupCallContext {
            conversation_id: "g1".into(),
            group_name: "Test".into(),
            group_id_bytes: vec![1, 2, 3],
            master_key: [7u8; 32],
            revision: 1,
            members,
            blocked_members: HashSet::new(),
        };
        let targets = collect_rotation_targets(&remotes, &group_ctx, our_aci, &departed_sids);
        assert!(targets.iter().any(|s| s == bob));
        assert!(targets.iter().any(|s| s == our_aci));
        assert!(!targets.iter().any(|s| s == alice));

        // 3. Round 11 GPT C1: Mid-call group removal MUST evict the removed member and NEVER
        //    send them a rotated key even when an unresolved participant joins simultaneously!
        let mut live_members_after_kick = vec![
            (our_aci.to_owned(), "You".into()),
            (alice.to_owned(), "Alice".into()),
        ];
        // Bob is still connected on demux 0x300, plus an unresolved participant joins on 0x400.
        remotes.insert(0x400, RemoteParticipantState::new(0x400, None, "Participant #1024".into()));
        let evicted = evict_removed_members(
            &mut remotes,
            &mut crypto,
            &mut known_targets,
            &live_members_after_kick,
            our_aci,
        );
        assert_eq!(evicted, vec![bob.to_owned()]);
        assert!(!remotes.contains_key(&0x300));
        let updated_group = GroupCallContext {
            conversation_id: "g1".into(),
            group_name: "Test".into(),
            group_id_bytes: vec![1, 2, 3],
            master_key: [7u8; 32],
            revision: 2,
            members: std::mem::take(&mut live_members_after_kick),
            blocked_members: HashSet::new(),
        };
        let post_kick_targets = collect_rotation_targets(&remotes, &updated_group, our_aci, &evicted);
        assert!(post_kick_targets.iter().any(|s| s == alice));
        assert!(post_kick_targets.iter().any(|s| s == our_aci));
        assert!(
            !post_kick_targets.iter().any(|s| s == bob),
            "removed group member must NEVER receive fresh media key on unresolved-joiner fallback"
        );

        // 4. Round 13 H3: Blocked members are excluded from `is_key_eligible` and `collect_rotation_targets`.
        let mut blocked_set = HashSet::new();
        blocked_set.insert(alice.to_owned());
        let blocked_group = GroupCallContext {
            conversation_id: "g1".into(),
            group_name: "Test".into(),
            group_id_bytes: vec![1, 2, 3],
            master_key: [7u8; 32],
            revision: 3,
            members: vec![
                (our_aci.to_owned(), "You".into()),
                (alice.to_owned(), "Alice".into()),
                (bob.to_owned(), "Bob".into()),
            ],
            blocked_members: blocked_set,
        };
        assert!(!blocked_group.is_key_eligible(alice, our_aci));
        assert!(blocked_group.is_key_eligible(bob, our_aci));
        assert!(blocked_group.is_key_eligible(our_aci, our_aci));
        let targets_with_blocked = collect_rotation_targets(&remotes, &blocked_group, our_aci, &[]);
        assert!(
            !targets_with_blocked.iter().any(|s| s == alice),
            "blocked contact must NEVER be included in group-call media-key rotation targets"
        );
        assert!(targets_with_blocked.iter().any(|s| s == bob));

        // 5. Round 13 H1: Non-joining member who received the initial key (`keyed_member_sids`)
        //    is detected as revoked upon removal OR block even without an entry in `remotes`.
        let mut keyed_sids: HashSet<String> = HashSet::new();
        keyed_sids.insert(alice.to_owned());
        keyed_sids.insert(bob.to_owned());
        let revoked_non_joiners: Vec<String> = keyed_sids
            .iter()
            .filter(|sid| !blocked_group.is_key_eligible(sid, our_aci))
            .cloned()
            .collect();
        assert_eq!(revoked_non_joiners, vec![alice.to_owned()]);

        // 6. Round 14 H2 + Round 15 H2: `apply_remote_media_key` MUST reject MediaKeys from blocked
        //    group members AND must NEVER evict an unblocked participant's receive secret if the
        //    blocked sender spoofs that participant's `demux_id`!
        let bob_demux = 0x555u32;
        let bob_secret = [0x77u8; 32];
        assert!(apply_remote_media_key(
            &mut remotes,
            &mut crypto,
            &blocked_group.members,
            &blocked_group.blocked_members,
            our_aci,
            bob,
            bob_demux,
            0,
            bob_secret,
        ));
        let mut bob_sender_crypto = FrameCryptoContext::new(bob_secret);
        let encrypted_bob_frame = bob_sender_crypto.encrypt_frame(b"hello from bob");

        assert!(
            !apply_remote_media_key(
                &mut remotes,
                &mut crypto,
                &blocked_group.members,
                &blocked_group.blocked_members,
                our_aci,
                alice, // blocked!
                bob_demux, // spoofing Bob's demux_id!
                2,
                [0x44; 32],
            ),
            "blocked group member MediaKey must be rejected"
        );
        assert_eq!(
            crypto.decrypt_frame(bob_demux, &encrypted_bob_frame).as_deref(),
            Some(b"hello from bob".as_slice()),
            "blocked sender spoofing Bob's demux_id must NEVER evict Bob's receive secret"
        );
    }
}
