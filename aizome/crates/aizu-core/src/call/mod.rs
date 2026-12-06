//! Pure-Rust Signal 1:1 Voice & Video Call engine (RingRTC V4 wire-compatible).
//!
//! Orchestrates:
//! - Signaling (`CallMessage::{Offer, Answer, IceUpdate, Hangup, Busy}` over `SignalNet`)
//! - Ephemeral X25519 + HKDF-SHA256 -> RFC 7714 `AEAD_AES_256_GCM` SRTP/SRTCP (`srtp.rs`)
//! - UDP ICE + STUN + TURN relay via `GET /v2/calling/relays` (`ice.rs`)
//! - In-band RTP Data Channel (PT=101, SSRC=0xD: `Accepted`, `Hangup`, `SenderStatus`, `ReceiverStatus`)
//! - Native PipeWire full-duplex audio + `libopus` VOIP 48 kHz mono 60 ms (`audio.rs`)
//! - Native V4L2 camera capture + `libvpx` VP8 real-time encode/decode + RFC 7741 RTP + PLI/FIR (`video.rs`)

pub mod audio;
pub mod ice;
pub mod srtp;
pub mod video;

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aizu_protocol::{CallPhase, CoreError, CoreEvent, NotificationEvent, WireCallState, WireVideoFrame};
use prost::Message as _;
use rand::RngCore;
use serde::Deserialize;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::call::audio::{OPUS_FRAME_SAMPLES, OpusVoiceDecoder, OpusVoiceEncoder, PipeWireCallAudio};
use crate::call::ice::{
    CandidateKind, ParsedCandidate, STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE,
    TURN_ALLOCATE_ERROR, TURN_ALLOCATE_RESPONSE, TURN_CREATE_PERMISSION_ERROR,
    TURN_DATA_INDICATION, TURN_REFRESH_ERROR, build_ice_binding_request,
    build_ice_binding_response, build_stun_binding_request, build_turn_allocate_auth,
    build_turn_allocate_request, build_turn_create_permission, build_turn_refresh,
    build_turn_send_indication, compute_priority, discover_local_ipv4, is_stun_packet,
    parse_stun_message, random_ice_pwd, random_ice_ufrag, random_tx_id, verify_stun_integrity,
};
use crate::call::srtp::{
    CallKeyPair, SrtpSession, build_rtcp_fir, build_rtcp_pli, build_rtp_packet, is_rtcp_packet,
    rtcp_contains_keyframe_request, rtp_header_len,
};
use crate::call::video::{
    CALLEE_VIDEO_SSRC, CALLER_VIDEO_SSRC, CameraCapture, DEFAULT_VIDEO_BITRATE_KBPS,
    DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_HEIGHT, DEFAULT_VIDEO_WIDTH, MAX_VP8_RTP_PAYLOAD, RED_PT,
    VIDEO_CLOCK_HZ, VP8_PT, Vp8Decoder, Vp8Depacketizer, Vp8Encoder, packetize_vp8,
    unwrap_red_primary,
};
use crate::db::{AccountCredentials, core_err, now_ms};
use crate::net::{EventCallback, SignalNet};
use crate::proto::ringrtc_v4::{
    self, ConnectionParametersV4, IceCandidate, IceCandidateV3, RtpAccepted, RtpDataMessage,
    RtpHangup, RtpReceiverStatus, RtpSenderStatus, VideoCodec, VideoCodecType,
};
use crate::proto::signalservice::{self, CallMessage};

/// RingRTC V4 fixed RTP parameters (from `signalapp/webrtc` `constants.h` & `peer_connection.cc`).
const RTP_DATA_PT: u8 = 101;
const RTP_DATA_SSRC: u32 = 0xD;
const OPUS_PT: u8 = 102;
const CALLER_AUDIO_SSRC: u32 = 1002;
const CALLEE_AUDIO_SSRC: u32 = 2002;

/// Relay entry returned by Signal's `GET /v2/calling/relays`.
#[derive(Clone, Debug, Deserialize)]
pub struct IceRelay {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default, rename = "urlsWithIps")]
    pub urls_with_ips: Vec<String>,
    #[serde(default)]
    pub hostname: Option<String>,
}

enum CallCmd {
    RemoteAnswer {
        remote_device_id: u32,
        v4: ConnectionParametersV4,
    },
    RemoteIce {
        source_device_id: u32,
        cands: Vec<ParsedCandidate>,
    },
    LocalAccept {
        with_video: bool,
    },
    SetMuted(bool),
    SetVideoEnabled(bool),
    LocalHangup {
        hangup_type: i32,
        send_signaling: bool,
    },
    RemoteEnded(String),
}

enum ActiveCallSlot {
    /// Reserved atomically before async relay fetch / offer send so concurrent calls cannot race.
    Reserving { call_id: u64 },
    Running {
        call_id: u64,
        peer_sid: String,
        cmd_tx: mpsc::UnboundedSender<CallCmd>,
    },
}

impl ActiveCallSlot {
    fn call_id(&self) -> u64 {
        match self {
            Self::Reserving { call_id } | Self::Running { call_id, .. } => *call_id,
        }
    }
}

/// Manages active 1:1 Signal voice & video call state on behalf of `SignalNet`.
pub struct CallManager {
    active: Mutex<Option<ActiveCallSlot>>,
    snapshot: Mutex<Option<WireCallState>>,
    latest_local_video: Mutex<Option<WireVideoFrame>>,
    latest_remote_video: Mutex<Option<WireVideoFrame>>,
    local_video_notified: AtomicBool,
    remote_video_notified: AtomicBool,
    on_event: EventCallback,
}

impl CallManager {
    pub fn new(on_event: EventCallback) -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(None),
            snapshot: Mutex::new(None),
            latest_local_video: Mutex::new(None),
            latest_remote_video: Mutex::new(None),
            local_video_notified: AtomicBool::new(false),
            remote_video_notified: AtomicBool::new(false),
            on_event,
        })
    }

    pub fn current_state(&self) -> Option<WireCallState> {
        self.snapshot.lock().ok().and_then(|g| g.clone())
    }

    fn set_snapshot(&self, next: Option<WireCallState>) {
        if next.is_none() {
            if let Ok(mut g) = self.latest_local_video.lock() {
                *g = None;
            }
            if let Ok(mut g) = self.latest_remote_video.lock() {
                *g = None;
            }
            self.local_video_notified.store(false, Ordering::Release);
            self.remote_video_notified.store(false, Ordering::Release);
        }
        if let Ok(mut g) = self.snapshot.lock() {
            *g = next.clone();
        }
        (self.on_event)(CoreEvent::CallStateChanged(next));
    }

    fn clear_if_matches(&self, call_id: u64) {
        let mut removed = false;
        if let Ok(mut g) = self.active.lock()
            && g.as_ref().is_some_and(|a| a.call_id() == call_id)
        {
            *g = None;
            removed = true;
        }
        if removed {
            self.set_snapshot(None);
        }
    }

    /// Store the latest video frame in an overwrite-latest slot and send a coalesced UI wakeup
    /// (prevents unbounded RAM growth if the window is occluded or behind on rendering).
    fn emit_video_frame(&self, frame: WireVideoFrame) {
        let call_id = frame.call_id;
        let is_local = frame.is_local;
        let (slot, flag) = if is_local {
            (&self.latest_local_video, &self.local_video_notified)
        } else {
            (&self.latest_remote_video, &self.remote_video_notified)
        };
        if let Ok(mut g) = slot.lock() {
            *g = Some(frame);
        }
        if !flag.swap(true, Ordering::AcqRel) {
            (self.on_event)(CoreEvent::CallVideoFrameReady { call_id, is_local });
        }
    }

    /// Pop the latest overwrite-latest video frame for the UI and re-arm the coalesced wakeup.
    pub fn take_video_frame(&self, is_local: bool) -> Option<WireVideoFrame> {
        let (slot, flag) = if is_local {
            (&self.latest_local_video, &self.local_video_notified)
        } else {
            (&self.latest_remote_video, &self.remote_video_notified)
        };
        flag.store(false, Ordering::Release);
        slot.lock().ok().and_then(|mut g| g.take())
    }

    /// Initiate an outgoing 1:1 Signal voice or video call to `conversation_id`.
    pub async fn start_outgoing_call(
        self: &Arc<Self>,
        net: &Arc<SignalNet>,
        conversation_id: &str,
        with_video: bool,
    ) -> Result<WireCallState, CoreError> {
        // Generate positive non-zero 63-bit call ID and atomically reserve the active slot
        // BEFORE any network `.await` so double-clicks or concurrent offers cannot race.
        let mut id_bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut id_bytes);
        let call_id = (u64::from_be_bytes(id_bytes) & 0x7FFF_FFFF_FFFF_FFFF).max(1);
        {
            let mut g = self.active.lock().map_err(|_| core_err("call lock poisoned".into()))?;
            if g.is_some() {
                return Err(core_err("Already in an active call".into()));
            }
            *g = Some(ActiveCallSlot::Reserving { call_id });
        }

        let creds = match net.credentials().await {
            Some(c) => c,
            None => {
                self.clear_if_matches(call_id);
                return Err(core_err("Not linked to Signal".into()));
            }
        };
        let (peer_sid, peer_name, remote_identity_key) = match net.resolve_call_peer(conversation_id) {
            Ok(v) => v,
            Err(e) => {
                self.clear_if_matches(call_id);
                return Err(e);
            }
        };

        let keypair = CallKeyPair::generate();
        let local_ufrag = random_ice_ufrag();
        let local_pwd = random_ice_pwd();

        let v4 = build_v4_params(keypair.public_key_bytes(), &local_ufrag, &local_pwd);
        let offer_opaque = ringrtc_v4::Offer { v4: Some(v4) }.encode_to_vec();

        let call_msg = CallMessage {
            offer: Some(signalservice::call_message::Offer {
                id: Some(call_id),
                r#type: Some(if with_video { 1 } else { 0 }), // 0 = AUDIO_CALL, 1 = VIDEO_CALL
                opaque: Some(offer_opaque),
            }),
            ..Default::default()
        };

        let relays = net.fetch_ice_relays().await;

        let init_state = WireCallState {
            call_id,
            conversation_id: conversation_id.to_owned(),
            peer_name: peer_name.clone(),
            peer_id: peer_sid.clone(),
            phase: CallPhase::OutgoingRinging,
            is_outgoing: true,
            is_video_call: with_video,
            muted: false,
            remote_muted: false,
            local_video_enabled: with_video,
            remote_video_enabled: false,
            camera_available: true,
            connected_at_ms: None,
            local_level: 0,
            remote_level: 0,
            status_detail: Some(if with_video { "Calling (video)…" } else { "Ringing…" }.into()),
        };

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        {
            let mut g = self.active.lock().map_err(|_| core_err("call lock poisoned".into()))?;
            if g.as_ref().map(ActiveCallSlot::call_id) != Some(call_id) {
                return Err(core_err("Call cancelled while starting".into()));
            }
            *g = Some(ActiveCallSlot::Running {
                call_id,
                peer_sid: peer_sid.clone(),
                cmd_tx,
            });
        }
        self.set_snapshot(Some(init_state.clone()));

        // Send encrypted CallMessage::Offer to peer.
        if let Err(e) = net.send_call_message(&creds, &peer_sid, call_msg, true).await {
            self.clear_if_matches(call_id);
            return Err(e);
        }

        // Spawn the UDP/ICE/TURN/SRTP/PipeWire/VP8 session loop.
        let mgr = Arc::clone(self);
        let net_c = Arc::clone(net);
        let cid = conversation_id.to_owned();
        tokio::spawn(async move {
            run_call_session(CallSessionArgs {
                mgr,
                net: net_c,
                creds,
                call_id,
                conversation_id: cid,
                peer_sid,
                peer_name,
                is_caller: true,
                is_video_call: with_video,
                keypair,
                local_ufrag,
                local_pwd,
                remote_identity_key,
                initial_remote_v4: None,
                initial_remote_device: None,
                relays,
                cmd_rx,
            })
            .await;
        });

        Ok(init_state)
    }

    /// Handle an incoming `SignalService.CallMessage` decrypted by `SignalNet`.
    pub async fn handle_incoming_call_message(
        self: &Arc<Self>,
        net: &Arc<SignalNet>,
        creds: &AccountCredentials,
        source_sid: &str,
        source_device: u32,
        call_msg: CallMessage,
        env_ts: u64,
    ) {
        // 1. Incoming Offer
        if let Some(offer) = call_msg.offer {
            let Some(call_id) = offer.id else { return };
            // Drop stale offers older than 60s.
            let now = now_ms();
            if now > env_ts && (now - env_ts) > 60_000 {
                log::info!("ignoring stale incoming call offer {call_id}");
                return;
            }
            // Atomically reserve the active slot before any `.await`; if already busy, send Busy.
            let reserved = {
                if let Ok(mut g) = self.active.lock() {
                    if g.is_some() {
                        false
                    } else {
                        *g = Some(ActiveCallSlot::Reserving { call_id });
                        true
                    }
                } else {
                    false
                }
            };
            if !reserved {
                let busy = CallMessage {
                    busy: Some(signalservice::call_message::Busy { id: Some(call_id) }),
                    destination_device_id: Some(source_device),
                    ..Default::default()
                };
                let _ = net.send_call_message(creds, source_sid, busy, true).await;
                return;
            }

            let Some(opaque) = offer.opaque.as_deref() else {
                self.clear_if_matches(call_id);
                return;
            };
            let Ok(parsed_offer) = ringrtc_v4::Offer::decode(opaque) else {
                log::warn!("failed to decode RingRTC V4 Offer protobuf");
                self.clear_if_matches(call_id);
                return;
            };
            let Some(remote_v4) = parsed_offer.v4 else {
                log::warn!("incoming call offer missing v4 parameters");
                self.clear_if_matches(call_id);
                return;
            };

            let Ok((conversation_id, peer_name, remote_identity_key)) =
                net.resolve_call_peer_by_sid(source_sid)
            else {
                log::warn!("cannot resolve peer identity key for incoming call from {source_sid}");
                self.clear_if_matches(call_id);
                return;
            };

            let keypair = CallKeyPair::generate();
            let local_ufrag = random_ice_ufrag();
            let local_pwd = random_ice_pwd();
            let local_v4 = build_v4_params(keypair.public_key_bytes(), &local_ufrag, &local_pwd);
            let answer_opaque = ringrtc_v4::Answer { v4: Some(local_v4) }.encode_to_vec();

            // Pre-send Answer immediately (per RingRTC) so ICE establishes while ringing!
            let answer_msg = CallMessage {
                answer: Some(signalservice::call_message::Answer {
                    id: Some(call_id),
                    opaque: Some(answer_opaque),
                }),
                destination_device_id: Some(source_device),
                ..Default::default()
            };
            if let Err(e) = net.send_call_message(creds, source_sid, answer_msg, true).await {
                log::warn!("failed to send CallMessage::Answer: {e}");
                self.clear_if_matches(call_id);
                return;
            }

            let is_video_call = offer.r#type == Some(1); // OFFER_VIDEO_CALL
            let relays = net.fetch_ice_relays().await;

            let init_state = WireCallState {
                call_id,
                conversation_id: conversation_id.clone(),
                peer_name: peer_name.clone(),
                peer_id: source_sid.to_owned(),
                phase: CallPhase::IncomingRinging,
                is_outgoing: false,
                is_video_call,
                muted: false,
                remote_muted: false,
                local_video_enabled: false,
                remote_video_enabled: is_video_call,
                camera_available: true,
                connected_at_ms: None,
                local_level: 0,
                remote_level: 0,
                status_detail: Some(
                    if is_video_call { "Incoming video call…" } else { "Incoming audio call…" }.into(),
                ),
            };

            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            if let Ok(mut g) = self.active.lock() {
                if g.as_ref().map(ActiveCallSlot::call_id) != Some(call_id) {
                    return;
                }
                *g = Some(ActiveCallSlot::Running {
                    call_id,
                    peer_sid: source_sid.to_owned(),
                    cmd_tx,
                });
            }
            self.set_snapshot(Some(init_state));

            (self.on_event)(CoreEvent::Notification(NotificationEvent {
                title: format!(
                    "Incoming Signal {} — {peer_name}",
                    if is_video_call { "Video Call" } else { "Call" }
                ),
                body: Some("Click to answer in Aizu".into()),
                tag: Some(format!("call-{call_id}")),
                silent: false,
            }));

            let mgr = Arc::clone(self);
            let net_c = Arc::clone(net);
            let creds_c = creds.clone();
            let peer_sid = source_sid.to_owned();
            tokio::spawn(async move {
                run_call_session(CallSessionArgs {
                    mgr,
                    net: net_c,
                    creds: creds_c,
                    call_id,
                    conversation_id,
                    peer_sid,
                    peer_name,
                    is_caller: false,
                    is_video_call,
                    keypair,
                    local_ufrag,
                    local_pwd,
                    remote_identity_key,
                    initial_remote_v4: Some(remote_v4),
                    initial_remote_device: Some(source_device),
                    relays,
                    cmd_rx,
                })
                .await;
            });
            return;
        }

        // 2. Incoming Answer (to our outgoing Offer — must come from our call's peer_sid!)
        if let Some(answer) = call_msg.answer
            && let Some(call_id) = answer.id
            && let Some(opaque) = answer.opaque.as_deref()
            && let Ok(parsed) = ringrtc_v4::Answer::decode(opaque)
            && let Some(v4) = parsed.v4
        {
            self.send_cmd_from_peer(
                call_id,
                source_sid,
                false,
                &creds.aci,
                CallCmd::RemoteAnswer { remote_device_id: source_device, v4 },
            );
            return;
        }

        // 3. Incoming ICE candidate updates (must come from our call's peer_sid!)
        if !call_msg.ice_update.is_empty() {
            let mut by_call: std::collections::HashMap<u64, Vec<ParsedCandidate>> =
                std::collections::HashMap::new();
            for upd in &call_msg.ice_update {
                if let Some(cid) = upd.id
                    && let Some(opaque) = upd.opaque.as_deref()
                    && let Ok(ic) = IceCandidate::decode(opaque)
                    && let Some(v3) = ic.added_v3
                    && let Some(sdp) = v3.sdp.as_deref()
                    && let Some(parsed) = ParsedCandidate::parse_sdp_line(sdp)
                {
                    by_call.entry(cid).or_default().push(parsed);
                }
            }
            for (cid, cands) in by_call {
                self.send_cmd_from_peer(
                    cid,
                    source_sid,
                    false,
                    &creds.aci,
                    CallCmd::RemoteIce { source_device_id: source_device, cands },
                );
            }
        }

        // 4. Incoming Hangup (valid from either peer_sid OR our own linked device sync!)
        if let Some(hangup) = call_msg.hangup
            && let Some(call_id) = hangup.id
        {
            self.send_cmd_from_peer(
                call_id,
                source_sid,
                true,
                &creds.aci,
                CallCmd::RemoteEnded("Call ended".into()),
            );
            return;
        }

        // 5. Incoming Busy (valid from peer_sid)
        if let Some(busy) = call_msg.busy
            && let Some(call_id) = busy.id
        {
            self.send_cmd_from_peer(
                call_id,
                source_sid,
                false,
                &creds.aci,
                CallCmd::RemoteEnded("Recipient busy".into()),
            );
        }
    }

    pub fn accept_call(&self, call_id: u64, with_video: bool) -> Result<(), CoreError> {
        if self.send_cmd(call_id, CallCmd::LocalAccept { with_video }) {
            Ok(())
        } else {
            Err(core_err("No matching incoming call".into()))
        }
    }

    pub fn decline_call(&self, call_id: u64) -> Result<(), CoreError> {
        let _ = self.send_cmd(
            call_id,
            CallCmd::LocalHangup { hangup_type: 2, send_signaling: true },
        );
        Ok(())
    }

    pub fn hangup_call(&self, call_id: u64) -> Result<(), CoreError> {
        let target = if call_id == 0 {
            self.active.lock().ok().and_then(|g| g.as_ref().map(ActiveCallSlot::call_id))
        } else {
            Some(call_id)
        };
        if let Some(cid) = target {
            self.send_cmd(cid, CallCmd::LocalHangup { hangup_type: 0, send_signaling: true });
        }
        Ok(())
    }

    pub fn set_muted(&self, muted: bool) -> Result<(), CoreError> {
        let active_id = self
            .active
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(ActiveCallSlot::call_id));
        if let Some(cid) = active_id {
            self.send_cmd(cid, CallCmd::SetMuted(muted));
        }
        Ok(())
    }

    pub fn set_video_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        let active_id = self
            .active
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(ActiveCallSlot::call_id));
        if let Some(cid) = active_id {
            self.send_cmd(cid, CallCmd::SetVideoEnabled(enabled));
        }
        Ok(())
    }

    /// Terminate any active call and return `true` if a running call was signaled to hang up.
    pub fn stop_all(&self) -> bool {
        let mut had_running = false;
        if let Ok(mut g) = self.active.lock()
            && let Some(slot) = g.take()
            && let ActiveCallSlot::Running { cmd_tx, .. } = slot
        {
            had_running = cmd_tx
                .send(CallCmd::LocalHangup {
                    hangup_type: 0,
                    send_signaling: true,
                })
                .is_ok();
        }
        self.set_snapshot(None);
        had_running
    }

    fn send_cmd(&self, call_id: u64, cmd: CallCmd) -> bool {
        if let Ok(g) = self.active.lock()
            && let Some(ActiveCallSlot::Running { call_id: id, cmd_tx, .. }) = g.as_ref()
            && *id == call_id
        {
            return cmd_tx.send(cmd).is_ok();
        }
        false
    }

    fn send_cmd_from_peer(
        &self,
        call_id: u64,
        source_sid: &str,
        allow_self_sync: bool,
        our_aci: &str,
        cmd: CallCmd,
    ) -> bool {
        if let Ok(g) = self.active.lock()
            && let Some(ActiveCallSlot::Running { call_id: id, peer_sid, cmd_tx }) = g.as_ref()
            && *id == call_id
        {
            let ok = peer_sid.eq_ignore_ascii_case(source_sid)
                || (allow_self_sync && our_aci.eq_ignore_ascii_case(source_sid));
            if ok {
                return cmd_tx.send(cmd).is_ok();
            }
            log::warn!("ignoring call {call_id} signal from unauthorized sender {source_sid}");
        }
        false
    }
}

fn build_v4_params(public_key: Vec<u8>, ufrag: &str, pwd: &str) -> ConnectionParametersV4 {
    // Official Signal RingRTC rejects V4 offers/answers with empty video codec lists
    // (see `signalapp/webrtc` `peer_connection.cc`: `encode_only_video_codecs_size == 0`),
    // so we include VP8 even for audio-only calls.
    let vp8 = vec![VideoCodec { r#type: Some(VideoCodecType::Vp8 as i32) }];
    ConnectionParametersV4 {
        public_key: Some(public_key),
        ice_ufrag: Some(ufrag.to_owned()),
        ice_pwd: Some(pwd.to_owned()),
        max_bitrate_bps: Some(1_000_000),
        encode_only_video_codecs: vp8.clone(),
        decode_only_video_codecs: vp8,
    }
}

struct CallSessionArgs {
    mgr: Arc<CallManager>,
    net: Arc<SignalNet>,
    creds: AccountCredentials,
    call_id: u64,
    conversation_id: String,
    peer_sid: String,
    peer_name: String,
    is_caller: bool,
    is_video_call: bool,
    keypair: CallKeyPair,
    local_ufrag: String,
    local_pwd: String,
    remote_identity_key: Vec<u8>,
    initial_remote_v4: Option<ConnectionParametersV4>,
    initial_remote_device: Option<u32>,
    relays: Vec<IceRelay>,
    cmd_rx: mpsc::UnboundedReceiver<CallCmd>,
}

struct VideoSessionState {
    is_video_call: bool,
    local_video_enabled: bool,
    remote_video_enabled: bool,
    camera_available: bool,
    camera: Option<CameraCapture>,
    vp8_enc: Option<Vp8Encoder>,
    vp8_dec: Option<Vp8Decoder>,
    depack: Vp8Depacketizer,
    our_video_ssrc: u32,
    peer_video_ssrc: u32,
    video_seq: u16,
    video_ts: u32,
    video_pic_id: u16,
    video_pts: i64,
    force_keyframe: bool,
    needs_remote_pli: bool,
    last_pli_sent: Instant,
    fir_seq: u8,
}

impl VideoSessionState {
    fn new(is_caller: bool, is_video_call: bool) -> Self {
        let mut st = Self {
            is_video_call,
            local_video_enabled: false,
            remote_video_enabled: !is_caller && is_video_call,
            camera_available: true,
            camera: None,
            vp8_enc: None,
            vp8_dec: Vp8Decoder::new().ok(),
            depack: Vp8Depacketizer::new(),
            our_video_ssrc: if is_caller { CALLER_VIDEO_SSRC } else { CALLEE_VIDEO_SSRC },
            peer_video_ssrc: if is_caller { CALLEE_VIDEO_SSRC } else { CALLER_VIDEO_SSRC },
            video_seq: 1,
            video_ts: 0,
            video_pic_id: 1,
            video_pts: 0,
            force_keyframe: true,
            needs_remote_pli: false,
            last_pli_sent: Instant::now() - Duration::from_secs(5),
            fir_seq: 1,
        };
        if is_caller && is_video_call {
            st.enable_local_camera();
        }
        st
    }

    fn enable_local_camera(&mut self) {
        self.is_video_call = true;
        if self.camera.is_none() {
            match CameraCapture::start(DEFAULT_VIDEO_WIDTH, DEFAULT_VIDEO_HEIGHT, DEFAULT_VIDEO_FPS) {
                Some(cam) => {
                    self.camera_available = true;
                    if self.vp8_enc.is_none() {
                        self.vp8_enc = Vp8Encoder::new(
                            cam.width,
                            cam.height,
                            DEFAULT_VIDEO_FPS,
                            DEFAULT_VIDEO_BITRATE_KBPS,
                        )
                        .ok();
                    }
                    self.camera = Some(cam);
                    self.local_video_enabled = true;
                    self.force_keyframe = true;
                }
                None => {
                    log::info!("no V4L2 camera device available; video call will be receive-only");
                    self.camera_available = false;
                    self.local_video_enabled = false;
                }
            }
        } else {
            self.local_video_enabled = true;
            self.force_keyframe = true;
        }
    }

    fn disable_local_camera(&mut self) {
        self.local_video_enabled = false;
        if let Some(mut cam) = self.camera.take() {
            cam.stop();
        }
    }

    fn stop(&mut self) {
        self.disable_local_camera();
    }
}

struct TurnState {
    server: SocketAddr,
    username: String,
    password: String,
    realm: Option<String>,
    nonce: Option<String>,
    relayed_addr: Option<SocketAddr>,
    permitted_ips: HashSet<IpAddr>,
    last_refresh: Instant,
}

async fn run_call_session(mut args: CallSessionArgs) {
    let sock = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("failed to bind call UDP socket: {e}");
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let tie_breaker = {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        u64::from_be_bytes(b)
    };

    // State variables
    let mut phase = if args.is_caller {
        CallPhase::OutgoingRinging
    } else {
        CallPhase::IncomingRinging
    };
    let mut remote_device_id = args.initial_remote_device;
    let mut remote_ufrag: Option<String> = None;
    let mut remote_pwd: Option<String> = None;
    let mut srtp: Option<SrtpSession> = None;

    // If callee, derive SRTP keys immediately from the incoming Offer's V4 params!
    if let Some(rv4) = args.initial_remote_v4.take() {
        remote_ufrag = rv4.ice_ufrag.clone();
        remote_pwd = rv4.ice_pwd.clone();
        if let Some(rpk) = rv4.public_key.as_deref() {
            let (caller_id, callee_id) = (&args.remote_identity_key, &args.creds.aci_identity_pub);
            match args.keypair.negotiate_srtp_keys(rpk, caller_id, callee_id) {
                Ok(keys) => srtp = Some(SrtpSession::new(&keys, false)),
                Err(e) => log::warn!("callee SRTP key negotiation failed: {e}"),
            }
        }
    }

    // Gather initial host candidate and send it immediately.
    let mut local_cands_sent: HashSet<SocketAddr> = HashSet::new();
    let local_host_addr = discover_local_ipv4().map(|ip| SocketAddr::new(IpAddr::V4(ip), local_port));
    if let Some(host_addr) = local_host_addr {
        local_cands_sent.insert(host_addr);
        let cand = ParsedCandidate {
            foundation: "1".into(),
            component: 1,
            addr: host_addr,
            priority: compute_priority(&CandidateKind::Host, 65535),
            kind: CandidateKind::Host,
        };
        send_local_ice_candidate(&args.net, &args.creds, &args.peer_sid, args.call_id, remote_device_id, &cand, None).await;
    }

    // Start STUN reflexive discovery + TURN relay allocation against Signal's relays.
    let mut turn_state: Option<TurnState> = None;
    let stun_tx_id = random_tx_id();
    let turn_alloc_tx_id = random_tx_id();
    if let Some((relay_addr, relay_ref)) = resolve_first_udp_relay(&args.relays).await {
        let stun_req = build_stun_binding_request(stun_tx_id);
        let _ = sock.send_to(&stun_req, relay_addr).await;

        let alloc_req = build_turn_allocate_request(turn_alloc_tx_id);
        let _ = sock.send_to(&alloc_req, relay_addr).await;

        turn_state = Some(TurnState {
            server: relay_addr,
            username: relay_ref.username.clone(),
            password: relay_ref.password.clone(),
            realm: None,
            nonce: None,
            relayed_addr: None,
            permitted_ips: HashSet::new(),
            last_refresh: Instant::now(),
        });
    }

    // Peer transport & media state
    let mut remote_candidates: Vec<SocketAddr> = Vec::new();
    let mut selected_peer: Option<(SocketAddr, bool)> = None; // (peer_addr, via_turn)
    let mut ice_connected = false;
    let mut local_accepted = args.is_caller;
    let mut remote_accepted = !args.is_caller;
    let mut connected_at_ms: Option<u64> = None;
    let mut muted = false;
    let mut remote_muted = false;

    let mut audio_io: Option<PipeWireCallAudio> = None;
    let mut opus_enc = OpusVoiceEncoder::new().ok();
    let mut opus_dec = OpusVoiceDecoder::new().ok();
    let mut video = VideoSessionState::new(args.is_caller, args.is_video_call);

    let our_audio_ssrc = if args.is_caller { CALLER_AUDIO_SSRC } else { CALLEE_AUDIO_SSRC };
    let mut audio_seq: u16 = 1;
    let mut audio_ts: u32 = 0;
    let mut rtp_data_seq: u32 = 0;
    let mut last_remote_rtp_data_ts: Option<u32> = None;
    let mut pending_ice_txs: VecDeque<[u8; 12]> = VecDeque::with_capacity(64);
    let expected_stun_user_prefix = format!("{}:", args.local_ufrag);

    let mut ice_tick = tokio::time::interval(Duration::from_millis(120));
    let mut media_tick = tokio::time::interval(Duration::from_millis(20));
    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(1));
    let mut udp_buf = vec![0u8; 4096];
    let started_at = Instant::now();

    let emit_state = |phase: CallPhase,
                      muted: bool,
                      remote_muted: bool,
                      video: &VideoSessionState,
                      connected_at_ms: Option<u64>,
                      local_level: u8,
                      remote_level: u8,
                      detail: Option<String>| {
        args.mgr.set_snapshot(Some(WireCallState {
            call_id: args.call_id,
            conversation_id: args.conversation_id.clone(),
            peer_name: args.peer_name.clone(),
            peer_id: args.peer_sid.clone(),
            phase,
            is_outgoing: args.is_caller,
            is_video_call: video.is_video_call,
            muted,
            remote_muted,
            local_video_enabled: video.local_video_enabled,
            remote_video_enabled: video.remote_video_enabled,
            camera_available: video.camera_available,
            connected_at_ms,
            local_level,
            remote_level,
            status_detail: detail,
        }));
    };

    // Emit initial state if camera probe changed `camera_available` or `local_video_enabled`.
    if args.is_caller && args.is_video_call {
        emit_state(
            phase,
            muted,
            remote_muted,
            &video,
            connected_at_ms,
            0,
            0,
            Some(if video.camera_available { "Calling (video)…" } else { "Calling (no camera)…" }.into()),
        );
    }

    loop {
        let mut just_connected_ice = false;

        tokio::select! {
            // 1. Incoming UDP packet (STUN / TURN / SRTP)
            recv_res = sock.recv_from(&mut udp_buf) => {
                let Ok((n, from_addr)) = recv_res else { continue };
                let pkt = &udp_buf[..n];

                if is_stun_packet(pkt) {
                    let Some(stun) = parse_stun_message(pkt) else { continue };
                    match stun.msg_type {
                        STUN_BINDING_RESPONSE => {
                            // 1a. Server-reflexive address from our STUN/TURN relay?
                            if stun.tx_id == stun_tx_id
                                && turn_state.as_ref().is_some_and(|ts| ts.server == from_addr)
                                && let Some(mapped) = stun.xor_mapped_address
                                && local_cands_sent.insert(mapped)
                            {
                                let cand = ParsedCandidate {
                                    foundation: "2".into(),
                                    component: 1,
                                    addr: mapped,
                                    priority: compute_priority(&CandidateKind::Srflx, 65534),
                                    kind: CandidateKind::Srflx,
                                };
                                send_local_ice_candidate(
                                    &args.net, &args.creds, &args.peer_sid,
                                    args.call_id, remote_device_id, &cand, local_host_addr,
                                ).await;
                            } else if let Some(rp) = remote_pwd.as_deref()
                                && take_pending_tx(&mut pending_ice_txs, &stun.tx_id)
                                && verify_stun_integrity(pkt, rp.as_bytes())
                            {
                                // Authenticated direct ICE connectivity check succeeded!
                                selected_peer = Some((from_addr, false));
                                if !ice_connected {
                                    ice_connected = true;
                                    just_connected_ice = true;
                                    log::info!("Signal call {} ICE connected directly via {from_addr}", args.call_id);
                                }
                            }
                        }
                        STUN_BINDING_REQUEST => {
                            // Authenticate incoming ICE check (USERNAME + MESSAGE-INTEGRITY with local_pwd).
                            let user_ok = stun
                                .username
                                .as_deref()
                                .is_some_and(|u| u.starts_with(&expected_stun_user_prefix));
                            if !user_ok || !verify_stun_integrity(pkt, args.local_pwd.as_bytes()) {
                                continue;
                            }
                            let resp = build_ice_binding_response(stun.tx_id, from_addr, &args.local_pwd);
                            let _ = sock.send_to(&resp, from_addr).await;
                            if !remote_candidates.contains(&from_addr) {
                                remote_candidates.push(from_addr);
                            }
                            if stun.use_candidate || selected_peer.is_none() {
                                selected_peer = Some((from_addr, false));
                                if !ice_connected {
                                    ice_connected = true;
                                    just_connected_ice = true;
                                    log::info!("Signal call {} ICE nominated by peer {from_addr}", args.call_id);
                                }
                            }
                        }
                        TURN_ALLOCATE_ERROR => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && matches!(stun.error_code, Some(401 | 438))
                                && let (Some(realm), Some(nonce)) = (stun.realm, stun.nonce)
                            {
                                ts.realm = Some(realm.clone());
                                ts.nonce = Some(nonce.clone());
                                let auth_req = build_turn_allocate_auth(
                                    random_tx_id(), &ts.username, &realm, &nonce, &ts.password,
                                );
                                let _ = sock.send_to(&auth_req, ts.server).await;
                            }
                        }
                        TURN_REFRESH_ERROR | TURN_CREATE_PERMISSION_ERROR => {
                            // RFC 5766: coturn rotates nonces -> retry Refresh + CreatePermission on 438 Stale Nonce.
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && matches!(stun.error_code, Some(401 | 438))
                                && let Some(nonce) = stun.nonce
                            {
                                if let Some(realm) = stun.realm {
                                    ts.realm = Some(realm);
                                }
                                ts.nonce = Some(nonce.clone());
                                if let Some(realm) = ts.realm.clone() {
                                    let ref_pkt = build_turn_refresh(
                                        random_tx_id(), &ts.username, &realm, &nonce, &ts.password,
                                    );
                                    let _ = sock.send_to(&ref_pkt, ts.server).await;
                                    for &rc in &remote_candidates {
                                        let perm = build_turn_create_permission(
                                            random_tx_id(), rc, &ts.username, &realm, &nonce, &ts.password,
                                        );
                                        let _ = sock.send_to(&perm, ts.server).await;
                                    }
                                }
                            }
                        }
                        TURN_ALLOCATE_RESPONSE => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && let Some(relayed) = stun.xor_relayed_address
                            {
                                ts.relayed_addr = Some(relayed);
                                log::info!("Signal call {} TURN relay allocated: {relayed}", args.call_id);
                                if local_cands_sent.insert(relayed) {
                                    let cand = ParsedCandidate {
                                        foundation: "3".into(),
                                        component: 1,
                                        addr: relayed,
                                        priority: compute_priority(&CandidateKind::Relay, 65533),
                                        kind: CandidateKind::Relay,
                                    };
                                    send_local_ice_candidate(
                                        &args.net, &args.creds, &args.peer_sid,
                                        args.call_id, remote_device_id, &cand, local_host_addr,
                                    ).await;
                                }
                                // Create TURN permissions for any remote candidates already known.
                                if let (Some(realm), Some(nonce)) = (ts.realm.clone(), ts.nonce.clone()) {
                                    for &rc in &remote_candidates {
                                        if ts.permitted_ips.insert(rc.ip()) {
                                            let perm = build_turn_create_permission(
                                                random_tx_id(), rc, &ts.username, &realm, &nonce, &ts.password,
                                            );
                                            let _ = sock.send_to(&perm, ts.server).await;
                                        }
                                    }
                                }
                            }
                        }
                        TURN_DATA_INDICATION => {
                            if turn_state.as_ref().is_none_or(|ts| ts.server != from_addr) {
                                continue;
                            }
                            if let (Some(peer), Some(inner)) = (stun.xor_peer_address, stun.data) {
                                if is_stun_packet(&inner) {
                                    if let Some(inner_stun) = parse_stun_message(&inner) {
                                        match inner_stun.msg_type {
                                            STUN_BINDING_REQUEST => {
                                                let user_ok = inner_stun
                                                    .username
                                                    .as_deref()
                                                    .is_some_and(|u| u.starts_with(&expected_stun_user_prefix));
                                                if !user_ok || !verify_stun_integrity(&inner, args.local_pwd.as_bytes()) {
                                                    continue;
                                                }
                                                if let Some(ts) = turn_state.as_ref() {
                                                    let resp = build_ice_binding_response(
                                                        inner_stun.tx_id, peer, &args.local_pwd,
                                                    );
                                                    let ind = build_turn_send_indication(peer, &resp);
                                                    let _ = sock.send_to(&ind, ts.server).await;
                                                }
                                                if selected_peer.is_none() || inner_stun.use_candidate {
                                                    selected_peer = Some((peer, true));
                                                    if !ice_connected {
                                                        ice_connected = true;
                                                        just_connected_ice = true;
                                                        log::info!("Signal call {} ICE nominated via TURN from {peer}", args.call_id);
                                                    }
                                                }
                                            }
                                            STUN_BINDING_RESPONSE => {
                                                if let Some(rp) = remote_pwd.as_deref()
                                                    && take_pending_tx(&mut pending_ice_txs, &inner_stun.tx_id)
                                                    && verify_stun_integrity(&inner, rp.as_bytes())
                                                    && selected_peer.is_none()
                                                {
                                                    selected_peer = Some((peer, true));
                                                    if !ice_connected {
                                                        ice_connected = true;
                                                        just_connected_ice = true;
                                                        log::info!("Signal call {} ICE connected via TURN to {peer}", args.call_id);
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                } else {
                                    // Unwrapped SRTP/SRTCP packet delivered via TURN relay:
                                    // only accept transport nomination AFTER AEAD decryption succeeds!
                                    let authed = handle_srtp_packet(
                                        &inner,
                                        &mut srtp,
                                        &mut opus_dec,
                                        &mut audio_io,
                                        &mut video,
                                        &args.mgr,
                                        args.call_id,
                                        &args.peer_name,
                                        &mut phase,
                                        &mut remote_accepted,
                                        &mut remote_muted,
                                        &mut connected_at_ms,
                                        muted,
                                        &mut last_remote_rtp_data_ts,
                                        &emit_state,
                                    );
                                    if authed && selected_peer.is_none() {
                                        selected_peer = Some((peer, true));
                                        if !ice_connected {
                                            ice_connected = true;
                                            just_connected_ice = true;
                                        }
                                    }
                                    if video.needs_remote_pli && video.last_pli_sent.elapsed() >= Duration::from_millis(1200) {
                                        video.needs_remote_pli = false;
                                        video.last_pli_sent = Instant::now();
                                        send_rtcp_keyframe_request(&sock, selected_peer, turn_state.as_ref(), srtp.as_mut(), &mut video).await;
                                    }
                                    if phase == CallPhase::Ended {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                } else if !pkt.is_empty() && (pkt[0] & 0xC0) == 0x80 {
                    // Direct SRTP / SRTCP packet — only nominate peer AFTER AEAD verification succeeds!
                    let authed = handle_srtp_packet(
                        pkt,
                        &mut srtp,
                        &mut opus_dec,
                        &mut audio_io,
                        &mut video,
                        &args.mgr,
                        args.call_id,
                        &args.peer_name,
                        &mut phase,
                        &mut remote_accepted,
                        &mut remote_muted,
                        &mut connected_at_ms,
                        muted,
                        &mut last_remote_rtp_data_ts,
                        &emit_state,
                    );
                    if authed && selected_peer.is_none() {
                        selected_peer = Some((from_addr, false));
                        if !ice_connected {
                            ice_connected = true;
                            just_connected_ice = true;
                        }
                    }
                    if video.needs_remote_pli && video.last_pli_sent.elapsed() >= Duration::from_millis(1200) {
                        video.needs_remote_pli = false;
                        video.last_pli_sent = Instant::now();
                        send_rtcp_keyframe_request(&sock, selected_peer, turn_state.as_ref(), srtp.as_mut(), &mut video).await;
                    }
                    if phase == CallPhase::Ended {
                        break;
                    }
                }
            }

            // 2. Commands from CallManager (UI actions or incoming Signal CallMessages)
            cmd = args.cmd_rx.recv() => {
                match cmd {
                    Some(CallCmd::RemoteAnswer { remote_device_id: dev, v4 }) => {
                        // Do not let a second callee device's pre-answer clobber SRTP keys once
                        // ICE is connected or the call is already active with the first device.
                        if ice_connected || phase == CallPhase::Connected {
                            if remote_device_id != Some(dev) {
                                log::info!(
                                    "ignoring secondary RemoteAnswer from device {dev} (already locked to {:?})",
                                    remote_device_id
                                );
                                continue;
                            }
                        }
                        remote_device_id = Some(dev);
                        remote_ufrag = v4.ice_ufrag.clone();
                        remote_pwd = v4.ice_pwd.clone();
                        if let Some(rpk) = v4.public_key.as_deref() {
                            let (caller_id, callee_id) = (&args.creds.aci_identity_pub, &args.remote_identity_key);
                            match args.keypair.negotiate_srtp_keys(rpk, caller_id, callee_id) {
                                Ok(keys) => srtp = Some(SrtpSession::new(&keys, true)),
                                Err(e) => log::warn!("caller SRTP key negotiation failed: {e}"),
                            }
                        }
                        // Re-send local candidates targeted at the answering device.
                        for &addr in &local_cands_sent {
                            let kind = if Some(addr) == local_host_addr {
                                CandidateKind::Host
                            } else if turn_state.as_ref().and_then(|t| t.relayed_addr) == Some(addr) {
                                CandidateKind::Relay
                            } else {
                                CandidateKind::Srflx
                            };
                            let related = if kind == CandidateKind::Host { None } else { local_host_addr };
                            let cand = ParsedCandidate {
                                foundation: "1".into(),
                                component: 1,
                                addr,
                                priority: compute_priority(&kind, 65530),
                                kind,
                            };
                            send_local_ice_candidate(
                                &args.net, &args.creds, &args.peer_sid,
                                args.call_id, remote_device_id, &cand, related,
                            ).await;
                        }
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, Some("Ringing…".into()));
                    }
                    Some(CallCmd::RemoteIce { source_device_id, cands }) => {
                        if let Some(locked_dev) = remote_device_id
                            && locked_dev != source_device_id
                        {
                            continue;
                        }
                        for c in cands {
                            if !remote_candidates.contains(&c.addr) {
                                remote_candidates.push(c.addr);
                                if let Some(ts) = turn_state.as_mut()
                                    && ts.relayed_addr.is_some()
                                    && let (Some(realm), Some(nonce)) = (ts.realm.clone(), ts.nonce.clone())
                                    && ts.permitted_ips.insert(c.addr.ip())
                                {
                                    let perm = build_turn_create_permission(
                                        random_tx_id(), c.addr, &ts.username, &realm, &nonce, &ts.password,
                                    );
                                    let _ = sock.send_to(&perm, ts.server).await;
                                }
                            }
                        }
                    }
                    Some(CallCmd::LocalAccept { with_video }) => {
                        local_accepted = true;
                        phase = if ice_connected { CallPhase::Connected } else { CallPhase::Connecting };
                        if with_video {
                            video.enable_local_camera();
                        } else {
                            video.disable_local_camera();
                        }
                        if audio_io.is_none() {
                            connected_at_ms.get_or_insert_with(now_ms);
                            let io = PipeWireCallAudio::start(&args.peer_name);
                            io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                            audio_io = Some(io);
                        }
                        // Send in-band RTP Data `Accepted` immediately if transport is ready.
                        send_rtp_data(
                            &sock,
                            selected_peer,
                            turn_state.as_ref(),
                            srtp.as_mut(),
                            &mut rtp_data_seq,
                            RtpDataMessage {
                                accepted: Some(RtpAccepted { id: Some(args.call_id) }),
                                sender_status: Some(RtpSenderStatus {
                                    id: Some(args.call_id),
                                    video_enabled: Some(video.local_video_enabled),
                                    sharing_screen: Some(false),
                                    audio_enabled: Some(!muted),
                                }),
                                receiver_status: Some(RtpReceiverStatus {
                                    id: Some(args.call_id),
                                    max_bitrate_bps: Some(1_000_000),
                                }),
                                ..Default::default()
                            },
                        )
                        .await;
                        if video.remote_video_enabled {
                            send_rtcp_keyframe_request(&sock, selected_peer, turn_state.as_ref(), srtp.as_mut(), &mut video).await;
                        }
                        // Notify our other linked devices that we accepted so phone stops ringing.
                        let accepted_sync = CallMessage {
                            hangup: Some(signalservice::call_message::Hangup {
                                id: Some(args.call_id),
                                r#type: Some(1), // HANGUP_ACCEPTED
                                device_id: Some(args.creds.device_id),
                            }),
                            ..Default::default()
                        };
                        let _ = args.net.send_call_message(&args.creds, &args.creds.aci, accepted_sync, true).await;
                        emit_state(
                            phase,
                            muted,
                            remote_muted,
                            &video,
                            connected_at_ms,
                            0,
                            0,
                            Some(if phase == CallPhase::Connected { "Connected" } else { "Connecting…" }.into()),
                        );
                    }
                    Some(CallCmd::SetMuted(m)) => {
                        muted = m;
                        if let Some(io) = audio_io.as_ref() {
                            io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                        }
                        send_rtp_data(
                            &sock,
                            selected_peer,
                            turn_state.as_ref(),
                            srtp.as_mut(),
                            &mut rtp_data_seq,
                            RtpDataMessage {
                                sender_status: Some(RtpSenderStatus {
                                    id: Some(args.call_id),
                                    video_enabled: Some(video.local_video_enabled),
                                    sharing_screen: Some(false),
                                    audio_enabled: Some(!muted),
                                }),
                                ..Default::default()
                            },
                        )
                        .await;
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, None);
                    }
                    Some(CallCmd::SetVideoEnabled(enabled)) => {
                        if enabled {
                            video.enable_local_camera();
                        } else {
                            video.disable_local_camera();
                        }
                        send_rtp_data(
                            &sock,
                            selected_peer,
                            turn_state.as_ref(),
                            srtp.as_mut(),
                            &mut rtp_data_seq,
                            RtpDataMessage {
                                sender_status: Some(RtpSenderStatus {
                                    id: Some(args.call_id),
                                    video_enabled: Some(video.local_video_enabled),
                                    sharing_screen: Some(false),
                                    audio_enabled: Some(!muted),
                                }),
                                ..Default::default()
                            },
                        )
                        .await;
                        let detail = if enabled && !video.camera_available {
                            Some("No camera detected".into())
                        } else {
                            None
                        };
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, detail);
                    }
                    Some(CallCmd::LocalHangup { hangup_type, send_signaling }) => {
                        // Send in-band RTP Data Hangup first for instant peer teardown.
                        send_rtp_data(
                            &sock,
                            selected_peer,
                            turn_state.as_ref(),
                            srtp.as_mut(),
                            &mut rtp_data_seq,
                            RtpDataMessage {
                                hangup: Some(RtpHangup {
                                    id: Some(args.call_id),
                                    r#type: Some(hangup_type),
                                    device_id: Some(args.creds.device_id),
                                }),
                                ..Default::default()
                            },
                        )
                        .await;
                        if send_signaling {
                            let h = CallMessage {
                                hangup: Some(signalservice::call_message::Hangup {
                                    id: Some(args.call_id),
                                    r#type: Some(hangup_type),
                                    device_id: Some(args.creds.device_id),
                                }),
                                                    ..Default::default()
                            };
                            let _ = args.net.send_call_message(&args.creds, &args.peer_sid, h.clone(), true).await;
                            let _ = args.net.send_call_message(&args.creds, &args.creds.aci, h, true).await;
                        }
                        break;
                    }
                    Some(CallCmd::RemoteEnded(reason)) => {
                        log::info!("Signal call {} ended by peer: {reason}", args.call_id);
                        break;
                    }
                    None => break,
                }
            }

            // 3. Periodic ICE connectivity checks (every 120ms until connected)
            _ = ice_tick.tick() => {
                if let (Some(ru), Some(rp)) = (remote_ufrag.as_deref(), remote_pwd.as_deref()) {
                    if !ice_connected {
                        for &rc in &remote_candidates {
                            let tx = random_tx_id();
                            record_pending_tx(&mut pending_ice_txs, tx);
                            let req = build_ice_binding_request(
                                tx,
                                ru,
                                &args.local_ufrag,
                                rp,
                                compute_priority(&CandidateKind::Host, 65535),
                                args.is_caller,
                                tie_breaker,
                                args.is_caller, // Caller nominates
                            );
                            let _ = sock.send_to(&req, rc).await;
                            if let Some(ts) = turn_state.as_ref()
                                && ts.relayed_addr.is_some()
                            {
                                let ind = build_turn_send_indication(rc, &req);
                                let _ = sock.send_to(&ind, ts.server).await;
                            }
                        }
                    }
                }
                // Ring timeout (60s if never connected)
                if connected_at_ms.is_none() && started_at.elapsed() > Duration::from_secs(60) {
                    let h = CallMessage {
                        hangup: Some(signalservice::call_message::Hangup {
                            id: Some(args.call_id),
                            r#type: Some(0),
                            device_id: Some(args.creds.device_id),
                        }),
                                    ..Default::default()
                    };
                    let _ = args.net.send_call_message(&args.creds, &args.peer_sid, h, true).await;
                    break;
                }
            }

            // 4. 20ms media loop: PipeWire mic -> Opus SRTP AND V4L2 camera -> VP8 SRTP
            _ = media_tick.tick() => {
                if phase == CallPhase::Connected
                    && !muted
                    && let (Some(io), Some(enc), Some(s), Some((peer, via_turn))) =
                        (audio_io.as_ref(), opus_enc.as_mut(), srtp.as_mut(), selected_peer)
                {
                    while let Some(pcm) = io.buffers.take_capture_frame() {
                        if let Ok(opus_bytes) = enc.encode(&pcm) {
                            let rtp = build_rtp_packet(
                                OPUS_PT,
                                false,
                                audio_seq,
                                audio_ts,
                                our_audio_ssrc,
                                &opus_bytes,
                            );
                            audio_seq = audio_seq.wrapping_add(1);
                            audio_ts = audio_ts.wrapping_add(OPUS_FRAME_SAMPLES as u32);
                            if let Ok(protected) = s.send.protect_rtp(&rtp) {
                                send_udp_or_turn(&sock, peer, via_turn, turn_state.as_ref(), &protected).await;
                            }
                        }
                    }
                }

                // Local camera frame: always show self-view preview, and send VP8 SRTP when connected.
                if video.local_video_enabled
                    && let Some(captured) = video.camera.as_ref().and_then(CameraCapture::take_latest)
                {
                    args.mgr.emit_video_frame(WireVideoFrame {
                        call_id: args.call_id,
                        is_local: true,
                        width: captured.preview_rgba.width,
                        height: captured.preview_rgba.height,
                        rgba: captured.preview_rgba.rgba,
                    });

                    if phase == CallPhase::Connected
                        && let (Some(enc), Some(s), Some((peer, via_turn))) =
                            (video.vp8_enc.as_mut(), srtp.as_mut(), selected_peer)
                    {
                        let force_kf = std::mem::take(&mut video.force_keyframe);
                        if let Ok(Some((vp8_bytes, _is_kf))) = enc.encode(&captured.i420, video.video_pts, force_kf) {
                            video.video_pts += 1;
                            let pic_id = video.video_pic_id;
                            video.video_pic_id = (video.video_pic_id + 1) & 0x7FFF;
                            let packets = packetize_vp8(&vp8_bytes, pic_id, MAX_VP8_RTP_PAYLOAD);
                            let ts = video.video_ts;
                            video.video_ts = video.video_ts.wrapping_add(VIDEO_CLOCK_HZ / DEFAULT_VIDEO_FPS);

                            for (payload, marker) in packets {
                                let rtp = build_rtp_packet(
                                    VP8_PT,
                                    marker,
                                    video.video_seq,
                                    ts,
                                    video.our_video_ssrc,
                                    &payload,
                                );
                                video.video_seq = video.video_seq.wrapping_add(1);
                                if let Ok(protected) = s.send.protect_rtp(&rtp) {
                                    send_udp_or_turn(&sock, peer, via_turn, turn_state.as_ref(), &protected).await;
                                }
                            }
                        }
                    }
                }
            }

            // 5. 1Hz heartbeat: RTP Data status/Accepted resend, ICE keepalive, TURN refresh, UI levels
            _ = heartbeat_tick.tick() => {
                // Keepalive STUN binding to selected peer
                if let (Some((peer, via_turn)), Some(ru), Some(rp)) =
                    (selected_peer, remote_ufrag.as_deref(), remote_pwd.as_deref())
                {
                    let tx = random_tx_id();
                    record_pending_tx(&mut pending_ice_txs, tx);
                    let ka = build_ice_binding_request(
                        tx,
                        ru,
                        &args.local_ufrag,
                        rp,
                        compute_priority(&CandidateKind::Host, 65535),
                        args.is_caller,
                        tie_breaker,
                        false,
                    );
                    send_udp_or_turn(&sock, peer, via_turn, turn_state.as_ref(), &ka).await;
                }

                // RingRTC 1Hz RTP Data heartbeat (re-sends Accepted for callee + SenderStatus)
                if ice_connected && srtp.is_some() {
                    let msg = RtpDataMessage {
                        accepted: (!args.is_caller && local_accepted)
                            .then_some(RtpAccepted { id: Some(args.call_id) }),
                        sender_status: Some(RtpSenderStatus {
                            id: Some(args.call_id),
                            video_enabled: Some(video.local_video_enabled),
                            sharing_screen: Some(false),
                            audio_enabled: Some(!muted),
                        }),
                        receiver_status: Some(RtpReceiverStatus {
                            id: Some(args.call_id),
                            max_bitrate_bps: Some(1_000_000),
                        }),
                        seqnum: Some(u64::from(rtp_data_seq + 1)),
                        ..Default::default()
                    };
                    send_rtp_data(&sock, selected_peer, turn_state.as_ref(), srtp.as_mut(), &mut rtp_data_seq, msg).await;
                }

                // Refresh TURN allocation AND CreatePermission (300s RFC 5766 expiry) every 4 minutes
                if let Some(ts) = turn_state.as_mut()
                    && ts.relayed_addr.is_some()
                    && ts.last_refresh.elapsed() > Duration::from_secs(240)
                    && let (Some(realm), Some(nonce)) = (ts.realm.clone(), ts.nonce.clone())
                {
                    ts.last_refresh = Instant::now();
                    let ref_pkt = build_turn_refresh(random_tx_id(), &ts.username, &realm, &nonce, &ts.password);
                    let _ = sock.send_to(&ref_pkt, ts.server).await;
                    let mut refreshed_ips = HashSet::new();
                    if let Some((peer, _)) = selected_peer
                        && refreshed_ips.insert(peer.ip())
                    {
                        let perm = build_turn_create_permission(
                            random_tx_id(), peer, &ts.username, &realm, &nonce, &ts.password,
                        );
                        let _ = sock.send_to(&perm, ts.server).await;
                    }
                    for &rc in &remote_candidates {
                        if refreshed_ips.insert(rc.ip()) {
                            let perm = build_turn_create_permission(
                                random_tx_id(), rc, &ts.username, &realm, &nonce, &ts.password,
                            );
                            let _ = sock.send_to(&perm, ts.server).await;
                        }
                    }
                }

                // Push live speaking levels & connected timer tick to UI
                let (ll, rl) = audio_io.as_ref().map_or((0, 0), |io| {
                    (
                        io.buffers.local_level.load(std::sync::atomic::Ordering::Relaxed),
                        io.buffers.remote_level.load(std::sync::atomic::Ordering::Relaxed),
                    )
                });
                emit_state(phase, muted, remote_muted, &video, connected_at_ms, ll, rl, None);
            }
        }

        // Unified post-ICE-connect transition (covers direct, peer-nominated, TURN, and SRTP paths
        // so a callee that accepted before ICE completed never stays stuck in `Connecting`).
        if just_connected_ice && local_accepted && remote_accepted && phase != CallPhase::Connected {
            phase = CallPhase::Connected;
            connected_at_ms.get_or_insert_with(now_ms);
            video.force_keyframe = true;
            if audio_io.is_none() {
                let io = PipeWireCallAudio::start(&args.peer_name);
                io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                audio_io = Some(io);
            }
            if !args.is_caller {
                send_rtp_data(
                    &sock,
                    selected_peer,
                    turn_state.as_ref(),
                    srtp.as_mut(),
                    &mut rtp_data_seq,
                    RtpDataMessage {
                        accepted: Some(RtpAccepted { id: Some(args.call_id) }),
                        sender_status: Some(RtpSenderStatus {
                            id: Some(args.call_id),
                            video_enabled: Some(video.local_video_enabled),
                            sharing_screen: Some(false),
                            audio_enabled: Some(!muted),
                        }),
                        receiver_status: Some(RtpReceiverStatus {
                            id: Some(args.call_id),
                            max_bitrate_bps: Some(1_000_000),
                        }),
                        ..Default::default()
                    },
                )
                .await;
            }
            if video.remote_video_enabled {
                send_rtcp_keyframe_request(&sock, selected_peer, turn_state.as_ref(), srtp.as_mut(), &mut video).await;
            }
            emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, Some("Connected".into()));
        }
    }

    video.stop();
    if let Some(mut io) = audio_io {
        io.stop();
    }
    args.mgr.clear_if_matches(args.call_id);
}

fn record_pending_tx(pending: &mut VecDeque<[u8; 12]>, tx: [u8; 12]) {
    if pending.len() >= 64 {
        pending.pop_front();
    }
    pending.push_back(tx);
}

fn take_pending_tx(pending: &mut VecDeque<[u8; 12]>, tx: &[u8; 12]) -> bool {
    if let Some(pos) = pending.iter().position(|t| t == tx) {
        pending.remove(pos);
        true
    } else {
        false
    }
}

/// Returns `true` iff the incoming packet passed SRTP/SRTCP AEAD authentication.
#[allow(clippy::too_many_arguments)]
fn handle_srtp_packet(
    pkt: &[u8],
    srtp: &mut Option<SrtpSession>,
    opus_dec: &mut Option<OpusVoiceDecoder>,
    audio_io: &mut Option<PipeWireCallAudio>,
    video: &mut VideoSessionState,
    mgr: &Arc<CallManager>,
    call_id: u64,
    peer_name: &str,
    phase: &mut CallPhase,
    remote_accepted: &mut bool,
    remote_muted: &mut bool,
    connected_at_ms: &mut Option<u64>,
    muted: bool,
    last_remote_rtp_data_ts: &mut Option<u32>,
    emit_state: &impl Fn(CallPhase, bool, bool, &VideoSessionState, Option<u64>, u8, u8, Option<String>),
) -> bool {
    let Some(s) = srtp.as_mut() else { return false };

    // Handle SRTCP feedback packets (PLI / FIR keyframe requests from remote peer).
    if is_rtcp_packet(pkt) {
        if let Ok(plain_rtcp) = s.recv.unprotect_rtcp(pkt) {
            if rtcp_contains_keyframe_request(&plain_rtcp, video.our_video_ssrc) {
                video.force_keyframe = true;
            }
            return true;
        }
        return false;
    }

    if pkt.len() < 12 {
        return false;
    }
    let pt = pkt[1] & 0x7F;
    let marker = (pkt[1] & 0x80) != 0;
    let Ok(plain_rtp) = s.recv.unprotect_rtp(pkt) else {
        return false;
    };
    let Ok(hdr_len) = rtp_header_len(&plain_rtp) else {
        return false;
    };
    let seq = u16::from_be_bytes([plain_rtp[2], plain_rtp[3]]);
    let ts = u32::from_be_bytes([plain_rtp[4], plain_rtp[5], plain_rtp[6], plain_rtp[7]]);
    let ssrc = u32::from_be_bytes([plain_rtp[8], plain_rtp[9], plain_rtp[10], plain_rtp[11]]);
    let payload = &plain_rtp[hdr_len..];

    if pt == RTP_DATA_PT && ssrc == RTP_DATA_SSRC {
        // RFC 1982 serial-number arithmetic handles u32 timestamp wraparound safely.
        if let Some(last) = *last_remote_rtp_data_ts
            && ts != last
            && ts.wrapping_sub(last) > 0x8000_0000
        {
            return true;
        }
        *last_remote_rtp_data_ts = Some(ts);
        let Ok(msg) = RtpDataMessage::decode(payload) else {
            return true;
        };
        if let Some(acc) = msg.accepted
            && acc.id == Some(call_id)
            && !*remote_accepted
        {
            *remote_accepted = true;
            *phase = CallPhase::Connected;
            connected_at_ms.get_or_insert_with(now_ms);
            video.force_keyframe = true;
            if audio_io.is_none() {
                let io = PipeWireCallAudio::start(peer_name);
                io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                *audio_io = Some(io);
            }
            emit_state(*phase, muted, *remote_muted, video, *connected_at_ms, 0, 0, Some("Connected".into()));
        }
        if let Some(st) = msg.sender_status
            && st.id == Some(call_id)
        {
            let mut changed = false;
            if let Some(ae) = st.audio_enabled {
                let next = !ae;
                if *remote_muted != next {
                    *remote_muted = next;
                    changed = true;
                }
            }
            if let Some(ve) = st.video_enabled {
                if video.remote_video_enabled != ve {
                    video.remote_video_enabled = ve;
                    if ve {
                        video.is_video_call = true;
                        video.needs_remote_pli = true;
                    }
                    changed = true;
                }
            }
            if changed {
                emit_state(*phase, muted, *remote_muted, video, *connected_at_ms, 0, 0, None);
            }
        }
        if let Some(rs) = msg.receiver_status
            && rs.id == Some(call_id)
            && let Some(bps) = rs.max_bitrate_bps
            && let Some(enc) = video.vp8_enc.as_mut()
        {
            let kbps = ((bps / 1000) as u32).clamp(150, 1500);
            enc.set_bitrate_kbps(kbps);
        }
        if let Some(h) = msg.hangup
            && h.id == Some(call_id)
        {
            *phase = CallPhase::Ended;
        }
    } else if pt == OPUS_PT {
        if *phase == CallPhase::Connected
            && let (Some(dec), Some(io)) = (opus_dec.as_mut(), audio_io.as_ref())
            && let Ok(pcm) = dec.decode(payload)
        {
            io.buffers.push_playback(&pcm);
        }
    } else if pt == VP8_PT || pt == RED_PT {
        let vp8_payload = if pt == RED_PT {
            match unwrap_red_primary(payload) {
                Some((VP8_PT, data)) => data,
                _ => return true,
            }
        } else {
            payload
        };

        let out = video.depack.push(seq, ts, marker, vp8_payload);
        if out.request_keyframe {
            video.needs_remote_pli = true;
        }
        if let Some(vp8_frame) = out.frame
            && let Some(dec) = video.vp8_dec.as_mut()
        {
            match dec.decode_rgba(&vp8_frame) {
                Ok(Some(frame)) => {
                    if !video.remote_video_enabled {
                        video.remote_video_enabled = true;
                        video.is_video_call = true;
                        emit_state(*phase, muted, *remote_muted, video, *connected_at_ms, 0, 0, None);
                    }
                    mgr.emit_video_frame(WireVideoFrame {
                        call_id,
                        is_local: false,
                        width: frame.width,
                        height: frame.height,
                        rgba: frame.rgba,
                    });
                }
                Ok(None) => {}
                Err(_) => {
                    video.needs_remote_pli = true;
                }
            }
        }
    }
    true
}

async fn send_rtcp_keyframe_request(
    sock: &UdpSocket,
    selected_peer: Option<(SocketAddr, bool)>,
    turn_state: Option<&TurnState>,
    srtp: Option<&mut SrtpSession>,
    video: &mut VideoSessionState,
) {
    let (Some((peer, via_turn)), Some(s)) = (selected_peer, srtp) else {
        return;
    };
    let pli = build_rtcp_pli(video.our_video_ssrc, video.peer_video_ssrc);
    if let Ok(enc) = s.send.protect_rtcp(&pli) {
        send_udp_or_turn(sock, peer, via_turn, turn_state, &enc).await;
    }
    let fir = build_rtcp_fir(video.our_video_ssrc, video.peer_video_ssrc, video.fir_seq);
    video.fir_seq = video.fir_seq.wrapping_add(1);
    if let Ok(enc) = s.send.protect_rtcp(&fir) {
        send_udp_or_turn(sock, peer, via_turn, turn_state, &enc).await;
    }
}

async fn send_rtp_data(
    sock: &UdpSocket,
    selected_peer: Option<(SocketAddr, bool)>,
    turn_state: Option<&TurnState>,
    srtp: Option<&mut SrtpSession>,
    seq: &mut u32,
    mut msg: RtpDataMessage,
) {
    let (Some((peer, via_turn)), Some(s)) = (selected_peer, srtp) else {
        return;
    };
    *seq = seq.wrapping_add(1);
    msg.seqnum = Some(u64::from(*seq));
    let payload = msg.encode_to_vec();
    let rtp = build_rtp_packet(RTP_DATA_PT, false, *seq as u16, *seq, RTP_DATA_SSRC, &payload);
    if let Ok(protected) = s.send.protect_rtp(&rtp) {
        send_udp_or_turn(sock, peer, via_turn, turn_state, &protected).await;
    }
}

async fn send_udp_or_turn(
    sock: &UdpSocket,
    peer: SocketAddr,
    via_turn: bool,
    turn_state: Option<&TurnState>,
    payload: &[u8],
) {
    if via_turn {
        if let Some(ts) = turn_state {
            let ind = build_turn_send_indication(peer, payload);
            let _ = sock.send_to(&ind, ts.server).await;
        }
    } else {
        let _ = sock.send_to(payload, peer).await;
    }
}

async fn send_local_ice_candidate(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    peer_sid: &str,
    call_id: u64,
    dest_device: Option<u32>,
    cand: &ParsedCandidate,
    related: Option<SocketAddr>,
) {
    let sdp = cand.to_sdp_line(related);
    let opaque = IceCandidate {
        added_v3: Some(IceCandidateV3 { sdp: Some(sdp) }),
        removed: None,
    }
    .encode_to_vec();
    let msg = CallMessage {
        ice_update: vec![signalservice::call_message::IceUpdate {
            id: Some(call_id),
            opaque: Some(opaque),
        }],
        destination_device_id: dest_device,
        ..Default::default()
    };
    let _ = net.send_call_message(creds, peer_sid, msg, false).await;
}

async fn resolve_first_udp_relay(relays: &[IceRelay]) -> Option<(SocketAddr, &IceRelay)> {
    for r in relays {
        for url in r.urls_with_ips.iter().chain(r.urls.iter()) {
            let rest = url
                .strip_prefix("turn:")
                .or_else(|| url.strip_prefix("stun:"))
                .unwrap_or(url);
            if rest.contains("transport=tcp") || url.starts_with("turns:") {
                continue;
            }
            let host_port = rest.split('?').next().unwrap_or(rest);
            let with_port = if host_port.contains(':') {
                host_port.to_owned()
            } else {
                format!("{host_port}:3478")
            };
            if let Ok(addr) = with_port.parse::<SocketAddr>() {
                if addr.is_ipv4() {
                    return Some((addr, r));
                }
            } else if let Ok(mut resolved) = tokio::net::lookup_host(&with_port).await {
                if let Some(addr) = resolved.find(SocketAddr::is_ipv4) {
                    return Some((addr, r));
                }
            }
        }
        if let Some(host) = r.hostname.as_deref()
            && !host.is_empty()
            && let Ok(mut resolved) = tokio::net::lookup_host(format!("{host}:3478")).await
            && let Some(addr) = resolved.find(SocketAddr::is_ipv4)
        {
            return Some((addr, r));
        }
    }
    None
}
