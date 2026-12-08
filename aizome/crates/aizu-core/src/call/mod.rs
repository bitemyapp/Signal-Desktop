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
pub mod devices;
pub mod group;
pub mod ice;
pub mod screencast;
pub mod srtp;
pub mod video;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aizu_protocol::{
    CallPhase, CoreError, CoreEvent, MediaDeviceKind, MediaDevicesSnapshot, NotificationEvent,
    WireCallState, WireVideoFrame,
};
use prost::Message as _;
use rand::RngCore;
use serde::Deserialize;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::call::audio::{OPUS_FRAME_SAMPLES, OpusVoiceDecoder, OpusVoiceEncoder, PipeWireCallAudio};
use crate::call::devices::{SelectedMediaDevices, enumerate_media_devices};
use crate::call::screencast::{ScreenCastCapture, ScreenCastPickerHandle};
use crate::call::ice::{
    CandidateKind, ParsedCandidate, STUN_BINDING_ERROR, STUN_BINDING_REQUEST,
    STUN_BINDING_RESPONSE, TURN_ALLOCATE_ERROR, TURN_ALLOCATE_RESPONSE,
    TURN_CREATE_PERMISSION_ERROR, TURN_CREATE_PERMISSION_RESPONSE, TURN_DATA_INDICATION,
    TURN_REFRESH_ERROR, TurnTcpClient, TurnTcpInbound, build_ice_binding_request,
    build_ice_binding_response, build_ice_role_conflict_response, build_stun_binding_request,
    build_turn_allocate_auth, build_turn_allocate_request, build_turn_create_permission,
    build_turn_refresh, build_turn_send_indication, compute_priority, discover_local_ipv4,
    discover_local_ipv6, is_stun_packet, parse_stun_message, parse_tcp_turn_relays,
    random_ice_pwd, random_ice_ufrag, random_tx_id, verify_stun_integrity,
};
use crate::call::srtp::{
    CallKeyPair, SrtpSession, build_rtcp_fir, build_rtcp_pli, build_rtp_packet, is_rtcp_packet,
    rtcp_contains_keyframe_request, rtp_payload_slice,
};
use crate::call::video::{
    CALLEE_VIDEO_SSRC, CALLER_VIDEO_SSRC, CameraCapture, DEFAULT_VIDEO_BITRATE_KBPS,
    DEFAULT_VIDEO_FPS, DEFAULT_VIDEO_HEIGHT, DEFAULT_VIDEO_WIDTH, MAX_VP8_RTP_PAYLOAD, RED_PT,
    VIDEO_CLOCK_HZ, VP8_PT, Vp8Decoder, Vp8Depacketizer, Vp8Encoder, packetize_vp8,
    unwrap_red_primary,
};
use crate::db::{AccountCredentials, IncomingCallPolicy, core_err, normalize_service_id, now_ms};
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
    RemoteHangup {
        source_device_id: u32,
        is_self_sync: bool,
        hangup_type: i32,
        hangup_device_id: Option<u32>,
    },
    RemoteBusy {
        source_device_id: u32,
    },
    LocalAccept {
        with_video: bool,
    },
    SetMuted(bool),
    SetVideoEnabled(bool),
    SetScreenSharing(bool),
    SwitchDevices(SelectedMediaDevices),
    LocalHangup {
        peer_hangup_type: i32,
        sync_hangup_type: i32,
        send_signaling: bool,
        bounded_shutdown: bool,
    },
}

struct PendingCallEntry {
    received_at: Instant,
    cmds: Vec<CallCmd>,
    hide_ip: bool,
}

const PENDING_EARLY_TTL: Duration = Duration::from_secs(15);
const PENDING_EARLY_MAX_ENTRIES: usize = 32;

/// RingRTC Hangup filtering rules (matches `ringrtc/src/rust/src/core/call_fsm.rs`):
/// 1. When we are the callee (`!is_caller`), ignore `HANGUP_ACCEPTED` (type 1) echoing our own
///    `local_device_id` (when we answer, the caller broadcasts `Hangup(HANGUP_ACCEPTED, device_id=our_dev)`
///    to all of our linked devices so our phone stops ringing). Other hangup types (e.g. caller's
///    `HANGUP_NORMAL`, even if the caller's device happens to have the same numeric ID) are NEVER ignored.
/// 2. Once locked to a specific peer device (`locked_device_id == Some(locked)`), ignore Hangups
///    from any secondary peer device (`source_device_id != locked`) unless it is an authenticated
///    self-sync Hangup from our own account.
pub(crate) fn should_ignore_remote_hangup(
    is_caller: bool,
    local_device_id: u32,
    locked_device_id: Option<u32>,
    source_device_id: u32,
    is_self_sync: bool,
    hangup_type: i32,
    hangup_device_id: Option<u32>,
) -> bool {
    if !is_caller && hangup_type == 1 && hangup_device_id == Some(local_device_id) {
        return true;
    }
    if !is_self_sync
        && let Some(locked) = locked_device_id
        && source_device_id != locked
    {
        return true;
    }
    false
}

enum ActiveCallSlot {
    /// Reserved atomically before async relay fetch / offer send so concurrent calls cannot race.
    Reserving { call_id: u64 },
    Running {
        call_id: u64,
        peer_sid: String,
        cmd_tx: mpsc::UnboundedSender<CallCmd>,
        task: Option<tokio::task::JoinHandle<()>>,
    },
    GroupRunning {
        call_id: u64,
        group_id_bytes: Vec<u8>,
        cmd_tx: mpsc::UnboundedSender<group::GroupCallCmd>,
        task: Option<tokio::task::JoinHandle<()>>,
    },
}

impl ActiveCallSlot {
    fn call_id(&self) -> u64 {
        match self {
            Self::Reserving { call_id }
            | Self::Running { call_id, .. }
            | Self::GroupRunning { call_id, .. } => *call_id,
        }
    }
}

/// Manages active 1:1 & group Signal voice & video call state on behalf of `SignalNet`.
pub struct CallManager {
    active: Mutex<Option<ActiveCallSlot>>,
    /// Short-TTL buffer for server-reordered `IceUpdate`/`Hangup` arriving shortly before `Offer`.
    pending_early: Mutex<HashMap<(u64, String), PendingCallEntry>>,
    snapshot: Mutex<Option<WireCallState>>,
    latest_local_video: Mutex<Option<WireVideoFrame>>,
    latest_remote_videos: Mutex<HashMap<u32, WireVideoFrame>>,
    local_video_notified: AtomicBool,
    remote_video_notified: Mutex<HashSet<u32>>,
    selected_devices: Mutex<SelectedMediaDevices>,
    on_event: EventCallback,
}

impl CallManager {
    pub fn new(on_event: EventCallback) -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(None),
            pending_early: Mutex::new(HashMap::new()),
            snapshot: Mutex::new(None),
            latest_local_video: Mutex::new(None),
            latest_remote_videos: Mutex::new(HashMap::new()),
            local_video_notified: AtomicBool::new(false),
            remote_video_notified: Mutex::new(HashSet::new()),
            selected_devices: Mutex::new(SelectedMediaDevices::default()),
            on_event,
        })
    }

    pub fn selected_devices(&self) -> SelectedMediaDevices {
        self.selected_devices
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn list_media_devices(&self) -> MediaDevicesSnapshot {
        let sel = self.selected_devices();
        enumerate_media_devices(&sel)
    }

    pub fn select_media_device(
        &self,
        kind: MediaDeviceKind,
        device_id: Option<String>,
    ) -> MediaDevicesSnapshot {
        let clean = device_id.filter(|s| !s.trim().is_empty());
        let sel = {
            let mut g = self.selected_devices.lock().unwrap_or_else(|e| e.into_inner());
            match kind {
                MediaDeviceKind::AudioInput => g.audio_input = clean,
                MediaDeviceKind::AudioOutput => g.audio_output = clean,
                MediaDeviceKind::VideoInput => g.video_input = clean,
            }
            g.clone()
        };
        if let Ok(g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(CallCmd::SwitchDevices(sel.clone()));
                }
                Some(ActiveCallSlot::GroupRunning { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(group::GroupCallCmd::SwitchDevices(sel.clone()));
                }
                _ => {}
            }
        }
        enumerate_media_devices(&sel)
    }

    pub fn current_state(&self) -> Option<WireCallState> {
        self.snapshot.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn emit_core_error(&self, msg: String) {
        (self.on_event)(CoreEvent::CoreError(msg));
    }

    pub(crate) fn set_snapshot(&self, next: Option<WireCallState>) {
        if next.is_none() {
            if let Ok(mut g) = self.latest_local_video.lock() {
                *g = None;
            }
            if let Ok(mut g) = self.latest_remote_videos.lock() {
                g.clear();
            }
            self.local_video_notified.store(false, Ordering::Release);
            if let Ok(mut g) = self.remote_video_notified.lock() {
                g.clear();
            }
        }
        if let Ok(mut g) = self.snapshot.lock() {
            *g = next.clone();
        }
        (self.on_event)(CoreEvent::CallStateChanged(next));
    }

    pub(crate) fn clear_if_matches(&self, call_id: u64) {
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
    pub(crate) fn emit_video_frame(&self, frame: WireVideoFrame) {
        let call_id = frame.call_id;
        let is_local = frame.is_local;
        let participant_id = frame.participant_id;
        if is_local {
            if let Ok(mut g) = self.latest_local_video.lock() {
                *g = Some(frame);
            }
            if !self.local_video_notified.swap(true, Ordering::AcqRel) {
                (self.on_event)(CoreEvent::CallVideoFrameReady {
                    call_id,
                    is_local: true,
                    participant_id: 0,
                });
            }
        } else {
            if let Ok(mut g) = self.latest_remote_videos.lock() {
                g.insert(participant_id, frame);
            }
            let should_notify = self
                .remote_video_notified
                .lock()
                .ok()
                .is_some_and(|mut set| set.insert(participant_id));
            if should_notify {
                (self.on_event)(CoreEvent::CallVideoFrameReady {
                    call_id,
                    is_local: false,
                    participant_id,
                });
            }
        }
    }

    /// Pop the latest overwrite-latest video frame for the UI and re-arm the coalesced wakeup.
    pub fn take_video_frame(&self, is_local: bool, participant_id: u32) -> Option<WireVideoFrame> {
        if is_local {
            self.local_video_notified.store(false, Ordering::Release);
            self.latest_local_video.lock().ok().and_then(|mut g| g.take())
        } else {
            if let Ok(mut set) = self.remote_video_notified.lock() {
                set.remove(&participant_id);
            }
            self.latest_remote_videos
                .lock()
                .ok()
                .and_then(|mut g| g.remove(&participant_id))
        }
    }

    /// Join or start a Signal SFU Group Call on a Group v2 conversation.
    pub async fn start_or_join_group_call(
        self: &Arc<Self>,
        net: &Arc<SignalNet>,
        conversation_id: &str,
        with_video: bool,
    ) -> Result<WireCallState, CoreError> {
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
        let group_ctx = match net.resolve_group_call_context(conversation_id) {
            Ok(g) => g,
            Err(e) => {
                self.clear_if_matches(call_id);
                return Err(e);
            }
        };

        let init_state = WireCallState {
            call_id,
            conversation_id: conversation_id.to_owned(),
            peer_name: group_ctx.group_name.clone(),
            peer_id: hex::encode(&group_ctx.group_id_bytes),
            phase: CallPhase::Connecting,
            is_outgoing: true,
            is_group_call: true,
            is_video_call: with_video,
            muted: false,
            remote_muted: false,
            local_video_enabled: with_video,
            remote_video_enabled: false,
            camera_available: true,
            screen_sharing: false,
            connected_at_ms: None,
            local_level: 0,
            remote_level: 0,
            status_detail: Some("Joining group call…".into()),
            era_id: None,
            participants: vec![aizu_protocol::WireCallParticipant {
                demux_id: 0,
                service_id: Some(creds.aci.clone()),
                display_name: "You".into(),
                audio_muted: false,
                video_enabled: with_video,
                is_speaking: false,
                is_self: true,
            }],
        };

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        {
            let mut g = self.active.lock().map_err(|_| core_err("call lock poisoned".into()))?;
            if g.as_ref().map(ActiveCallSlot::call_id) != Some(call_id) {
                return Err(core_err("Group call cancelled while starting".into()));
            }
            *g = Some(ActiveCallSlot::GroupRunning {
                call_id,
                group_id_bytes: group_ctx.group_id_bytes.clone(),
                cmd_tx,
                task: None,
            });
        }
        self.set_snapshot(Some(init_state.clone()));

        let mgr = Arc::clone(self);
        let net_c = Arc::clone(net);
        let handle = tokio::spawn(async move {
            group::run_group_call_session(group::GroupCallSessionArgs {
                mgr,
                net: net_c,
                creds,
                call_id,
                group: group_ctx,
                start_with_video: with_video,
                cmd_rx,
            })
            .await;
        });
        self.attach_task_handle(call_id, handle);

        Ok(init_state)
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
        let (peer_sid, peer_name, remote_identity_key) =
            match net.resolve_call_peer_or_fetch(&creds, conversation_id).await {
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

        let relays = net.fetch_ice_relays(Some(&creds)).await;

        let init_state = WireCallState {
            call_id,
            conversation_id: conversation_id.to_owned(),
            peer_name: peer_name.clone(),
            peer_id: peer_sid.clone(),
            phase: CallPhase::OutgoingRinging,
            is_outgoing: true,
            is_group_call: false,
            is_video_call: with_video,
            muted: false,
            remote_muted: false,
            local_video_enabled: with_video,
            remote_video_enabled: false,
            camera_available: true,
            screen_sharing: false,
            connected_at_ms: None,
            local_level: 0,
            remote_level: 0,
            status_detail: Some(if with_video { "Calling (video)…" } else { "Ringing…" }.into()),
            era_id: None,
            participants: Vec::new(),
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
                task: None,
            });
        }
        self.set_snapshot(Some(init_state.clone()));

        // Evaluate IP-hiding policy BEFORE sending CallMessage::Offer because a successful Offer
        // delivery clears `discoveredUnregisteredAt` on a re-registered contact (matching Desktop
        // `calling.preload.ts:4433` + `isConversationEverUnregistered.std.ts:13`)!
        let hide_ip = net.should_hide_call_ip(&peer_sid);

        // Send encrypted CallMessage::Offer to peer.
        if let Err(e) = net.send_call_message(&creds, &peer_sid, call_msg, true).await {
            self.clear_if_matches(call_id);
            return Err(e);
        }

        // Verify the call was not cancelled / stopped (e.g. account relink) while awaiting offer send.
        // If cancelled after the Offer was accepted by the server, send a best-effort Hangup so the
        // callee doesn't keep ringing a dead call!
        let still_active = self
            .active
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().map(ActiveCallSlot::call_id) == Some(call_id));
        if !still_active {
            let cancel_hangup = CallMessage {
                hangup: Some(signalservice::call_message::Hangup {
                    id: Some(call_id),
                    r#type: Some(0),
                    device_id: None,
                }),
                ..Default::default()
            };
            let _ = tokio::time::timeout(
                Duration::from_millis(120),
                net.send_call_message(&creds, &peer_sid, cancel_hangup, true),
            )
            .await;
            return Err(core_err("Call cancelled while sending offer".into()));
        }

        // Spawn the UDP/ICE/TURN/SRTP/PipeWire/VP8 session loop.
        let mgr = Arc::clone(self);
        let net_c = Arc::clone(net);
        let cid = conversation_id.to_owned();
        let handle = tokio::spawn(async move {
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
                hide_ip,
                keypair,
                local_ufrag,
                local_pwd,
                remote_identity_key,
                initial_remote_v4: None,
                initial_remote_device: None,
                relays,
                pre_cmds: VecDeque::new(),
                cmd_rx,
            })
            .await;
        });
        self.attach_task_handle(call_id, handle);

        Ok(init_state)
    }

    /// Synchronously enqueue an incoming `SignalService.CallMessage` directly on the
    /// WebSocket receive loop in strict arrival order (preventing burst `IceUpdate`/`Hangup`
    /// messages from racing ahead of `Offer`). Only async network setup is spawned after
    /// the call slot has been atomically mutated.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_incoming_call_message(
        self: &Arc<Self>,
        net: Arc<SignalNet>,
        creds: AccountCredentials,
        source_sid: String,
        source_e164: Option<String>,
        source_device: u32,
        call_msg: CallMessage,
        message_age_ms: u64,
        is_pni_dest: bool,
        pre_call_hide_ip: bool,
    ) {
        // Respect RingRTC multi-device targeting: messages addressed to another one of
        // our devices (e.g. our phone) must not interfere with this desktop device.
        if let Some(dest_dev) = call_msg.destination_device_id
            && dest_dev != 0
            && dest_dev != creds.device_id
        {
            log::debug!(
                "ignoring CallMessage addressed to device {dest_dev} (local device_id={})",
                creds.device_id
            );
            return;
        }

        let source_norm = normalize_service_id(&source_sid);
        let our_aci_norm = normalize_service_id(&creds.aci);

        // Match Signal-Desktop `MessageReceiver.preload.ts:2840-2848`: drop ALL incoming calling
        // messages (Offer, Answer, IceUpdate, Hangup, Busy, Opaque group MediaKey/Leaving) from
        // blocked senders (by ACI OR sealed-sender certificate E.164) before dispatch!
        if !source_norm.eq_ignore_ascii_case(&our_aci_norm)
            && matches!(
                net.incoming_call_policy_with_e164(&source_norm, source_e164.as_deref()),
                IncomingCallPolicy::Blocked
            )
        {
            log::debug!("dropping incoming CallMessage from blocked sender");
            return;
        }

        // 1. Incoming Offer
        if let Some(offer) = call_msg.offer {
            let Some(call_id) = offer.id else { return };
            // Drop stale offers older than 120s (matches RingRTC MAX_MESSAGE_AGE_SEC = 120).
            if message_age_ms > 120_000 {
                log::warn!("ignoring stale incoming call offer {call_id} (age={message_age_ms}ms)");
                return;
            }
            let Some(opaque) = offer.opaque.as_deref() else {
                log::warn!("incoming call offer {call_id} missing opaque bytes");
                return;
            };
            let Ok(parsed_offer) = ringrtc_v4::Offer::decode(opaque) else {
                log::warn!("failed to decode RingRTC V4 Offer protobuf for call {call_id}");
                return;
            };
            let Some(remote_v4) = parsed_offer.v4 else {
                log::warn!("incoming call offer {call_id} missing v4 parameters");
                return;
            };

            // Privacy/Security (matching Signal-Desktop): never pre-answer or leak IP/ICE
            // candidates to blocked contacts or unaccepted message requests.
            match net.incoming_call_policy(&source_norm) {
                IncomingCallPolicy::Blocked => {
                    log::debug!("ignoring incoming call offer {call_id} from blocked sender");
                    return;
                }
                IncomingCallPolicy::Ignore => {
                    log::debug!(
                        "ignoring incoming call offer {call_id} (unknown conversation or unverified identity)"
                    );
                    return;
                }
                IncomingCallPolicy::NeedsPermission => {
                    log::info!("rejecting incoming call offer {call_id} from unaccepted sender");
                    if !is_pni_dest {
                        let hangup = CallMessage {
                            hangup: Some(signalservice::call_message::Hangup {
                                id: Some(call_id),
                                r#type: Some(4), // HANGUP_NEED_PERMISSION
                                device_id: Some(source_device),
                            }),
                            ..Default::default()
                        };
                        tokio::spawn(async move {
                            let _ = net.send_call_message(&creds, &source_norm, hangup, false).await;
                        });
                    }
                    return;
                }
                IncomingCallPolicy::Allow => {}
            }

            // Atomically install `ActiveCallSlot::Running` with a live `cmd_tx` synchronously
            // BEFORE returning to the WebSocket loop or spawning any async work!
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let reserved = {
                if let Ok(mut g) = self.active.lock() {
                    if g.is_some() {
                        false
                    } else {
                        *g = Some(ActiveCallSlot::Running {
                            call_id,
                            peer_sid: source_norm.clone(),
                            cmd_tx: cmd_tx.clone(),
                            task: None,
                        });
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
                tokio::spawn(async move {
                    let _ = net.send_call_message(&creds, &source_norm, busy, true).await;
                });
                return;
            }

            // Replay any early IceUpdate / Hangup messages (and any early `hide_ip` privacy
            // decision captured before this Offer arrived).
            let (early_cmds, early_hide_ip) =
                self.take_pending_early(call_id, &source_norm, &our_aci_norm);
            for early_cmd in early_cmds {
                let _ = cmd_tx.send(early_cmd);
            }
            let effective_pre_call_hide_ip = pre_call_hide_ip || early_hide_ip;

            let is_video_call = offer.r#type == Some(1); // OFFER_VIDEO_CALL
            let mgr = Arc::clone(self);
            let handle = tokio::spawn(async move {
                mgr.complete_incoming_offer(
                    net,
                    creds,
                    call_id,
                    source_norm,
                    source_device,
                    is_video_call,
                    effective_pre_call_hide_ip,
                    remote_v4,
                    cmd_rx,
                )
                .await;
            });
            self.attach_task_handle(call_id, handle);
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
                &source_norm,
                false,
                &our_aci_norm,
                CallCmd::RemoteAnswer { remote_device_id: source_device, v4 },
            );
            return;
        }

        // 3. Incoming ICE candidate updates (must come from our call's peer_sid; buffer if before Offer)
        if !call_msg.ice_update.is_empty() {
            let mut by_call: HashMap<u64, Vec<ParsedCandidate>> = HashMap::new();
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
                let cmd = CallCmd::RemoteIce { source_device_id: source_device, cands };
                if let Some(early) = self.send_or_return_early(cid, &source_norm, false, &our_aci_norm, cmd) {
                    self.buffer_pending_early(cid, &source_norm, early, pre_call_hide_ip);
                }
            }
        }

        // 4. Incoming Hangup (valid from either peer_sid OR our own linked device sync; buffer if before Offer)
        if let Some(hangup) = call_msg.hangup
            && let Some(call_id) = hangup.id
        {
            let is_self_sync = our_aci_norm.eq_ignore_ascii_case(&source_norm);
            let cmd = CallCmd::RemoteHangup {
                source_device_id: source_device,
                is_self_sync,
                hangup_type: hangup.r#type.unwrap_or(0),
                hangup_device_id: hangup.device_id.filter(|&d| d != 0),
            };
            if let Some(early) = self.send_or_return_early(call_id, &source_norm, true, &our_aci_norm, cmd) {
                self.buffer_pending_early(call_id, &source_norm, early, pre_call_hide_ip);
            }
            return;
        }

        // 5. Incoming Busy (valid from peer_sid)
        if let Some(busy) = call_msg.busy
            && let Some(call_id) = busy.id
        {
            self.send_cmd_from_peer(
                call_id,
                &source_norm,
                false,
                &our_aci_norm,
                CallCmd::RemoteBusy { source_device_id: source_device },
            );
            return;
        }

        // 6. Incoming Opaque message (Group Call DeviceToDevice MediaKey / Leaving,
        // wrapped in RingRTC `signaling::CallMessage.group_call_message` or bare `DeviceToDevice`).
        if let Some(opaque) = call_msg.opaque
            && let Some(data) = opaque.data.as_deref()
        {
            let d2d_opt = ringrtc_v4::SignalingCallMessage::decode(data)
                .ok()
                .and_then(|wrap| wrap.group_call_message)
                .and_then(|inner| crate::proto::group_call::DeviceToDevice::decode(inner.as_slice()).ok())
                .filter(|d| d.group_id.is_some() && (d.media_key.is_some() || d.leaving.is_some()))
                .or_else(|| {
                    crate::proto::group_call::DeviceToDevice::decode(data)
                        .ok()
                        .filter(|d| d.group_id.is_some() && (d.media_key.is_some() || d.leaving.is_some()))
                });
            if let Some(d2d) = d2d_opt
                && let Some(gid) = d2d.group_id.as_deref()
                && let Ok(g) = self.active.lock()
                && let Some(ActiveCallSlot::GroupRunning { group_id_bytes, cmd_tx, .. }) = g.as_ref()
                && group_id_bytes.as_slice() == gid
            {
                if let Some(mk) = d2d.media_key
                    && let (Some(demux_id), Some(rc), Some(sec)) =
                        (mk.demux_id, mk.ratchet_counter, mk.secret.as_deref())
                    && rc <= u32::from(u8::MAX)
                    && sec.len() == 32
                {
                    let mut secret = [0u8; 32];
                    secret.copy_from_slice(sec);
                    let _ = cmd_tx.send(group::GroupCallCmd::RemoteMediaKey {
                        sender_sid: source_norm.clone(),
                        demux_id,
                        ratchet_counter: rc as u8,
                        secret,
                    });
                }
                if let Some(leaving) = d2d.leaving
                    && let Some(demux_id) = leaving.demux_id
                {
                    let _ = cmd_tx.send(group::GroupCallCmd::RemoteLeaving {
                        sender_sid: source_norm,
                        demux_id,
                    });
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_incoming_offer(
        self: Arc<Self>,
        net: Arc<SignalNet>,
        creds: AccountCredentials,
        call_id: u64,
        source_sid: String,
        source_device: u32,
        is_video_call: bool,
        pre_call_hide_ip: bool,
        remote_v4: ConnectionParametersV4,
        mut cmd_rx: mpsc::UnboundedReceiver<CallCmd>,
    ) {
        enum PreSessionEnd {
            Remote,
            Local {
                peer_hangup_type: i32,
                sync_hangup_type: i32,
                send_signaling: bool,
            },
        }
        let mut pre_cmds = VecDeque::new();
        let drain_and_check_ended = |rx: &mut mpsc::UnboundedReceiver<CallCmd>,
                                     buf: &mut VecDeque<CallCmd>|
         -> Option<PreSessionEnd> {
            while let Ok(cmd) = rx.try_recv() {
                match &cmd {
                    CallCmd::LocalHangup {
                        peer_hangup_type,
                        sync_hangup_type,
                        send_signaling,
                        ..
                    } => {
                        return Some(PreSessionEnd::Local {
                            peer_hangup_type: *peer_hangup_type,
                            sync_hangup_type: *sync_hangup_type,
                            send_signaling: *send_signaling,
                        });
                    }
                    CallCmd::RemoteHangup {
                        source_device_id,
                        is_self_sync,
                        hangup_type,
                        hangup_device_id,
                    } => {
                        if !should_ignore_remote_hangup(
                            false,
                            creds.device_id,
                            Some(source_device),
                            *source_device_id,
                            *is_self_sync,
                            *hangup_type,
                            *hangup_device_id,
                        ) {
                            return Some(PreSessionEnd::Remote);
                        }
                    }
                    _ => buf.push_back(cmd),
                }
            }
            None
        };

        // Check immediately if an early Hangup was already replayed before Answer.
        if drain_and_check_ended(&mut cmd_rx, &mut pre_cmds).is_some() {
            self.clear_if_matches(call_id);
            return;
        }

        let Ok((conversation_id, peer_name, remote_identity_key)) =
            net.resolve_call_peer_by_sid_or_fetch(&creds, &source_sid).await
        else {
            log::warn!("cannot resolve peer identity key for incoming call {call_id} from {source_sid}");
            self.clear_if_matches(call_id);
            return;
        };

        if drain_and_check_ended(&mut cmd_rx, &mut pre_cmds).is_some() {
            self.clear_if_matches(call_id);
            return;
        }

        let keypair = CallKeyPair::generate();
        let local_ufrag = random_ice_ufrag();
        let local_pwd = random_ice_pwd();
        let local_v4 = build_v4_params(keypair.public_key_bytes(), &local_ufrag, &local_pwd);
        let answer_opaque = ringrtc_v4::Answer { v4: Some(local_v4) }.encode_to_vec();

        // Compute `hide_ip` BEFORE transmitting `CallMessage::Answer` (which clears
        // `discoveredUnregisteredAt` on send), AND honor `pre_call_hide_ip` captured BEFORE the
        // incoming Offer envelope cleared `discoveredUnregisteredAt`!
        let hide_ip = pre_call_hide_ip || net.should_hide_call_ip(&source_sid);

        // Pre-send Answer immediately (per RingRTC) so ICE establishes while ringing!
        let answer_msg = CallMessage {
            answer: Some(signalservice::call_message::Answer {
                id: Some(call_id),
                opaque: Some(answer_opaque),
            }),
            destination_device_id: Some(source_device),
            ..Default::default()
        };
        if let Err(e) = net.send_call_message(&creds, &source_sid, answer_msg, true).await {
            log::warn!("failed to send CallMessage::Answer: {e}");
            self.clear_if_matches(call_id);
            return;
        }

        let relays = net.fetch_ice_relays(Some(&creds)).await;

        // Check that the call wasn't cancelled locally or hung up remotely while awaiting Answer / relays.
        // Because Answer has already been delivered, any local cancellation must send Hangup signaling
        // so the remote caller does not stay stuck ringing or open.
        let ended = drain_and_check_ended(&mut cmd_rx, &mut pre_cmds);
        let still_active = self
            .active
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().map(ActiveCallSlot::call_id) == Some(call_id));
        if let Some(end_reason) = ended {
            if let PreSessionEnd::Local {
                peer_hangup_type,
                sync_hangup_type,
                send_signaling: true,
            } = end_reason
            {
                let h_peer = CallMessage {
                    hangup: Some(signalservice::call_message::Hangup {
                        id: Some(call_id),
                        r#type: Some(peer_hangup_type),
                        device_id: (peer_hangup_type != 0).then_some(creds.device_id),
                    }),
                    ..Default::default()
                };
                let h_sync = CallMessage {
                    hangup: Some(signalservice::call_message::Hangup {
                        id: Some(call_id),
                        r#type: Some(sync_hangup_type),
                        device_id: Some(creds.device_id),
                    }),
                    ..Default::default()
                };
                let _ = net.send_call_message(&creds, &source_sid, h_peer, true).await;
                let _ = net.send_call_message(&creds, &creds.aci, h_sync, true).await;
            }
            self.clear_if_matches(call_id);
            return;
        }
        if !still_active {
            let h_peer = CallMessage {
                hangup: Some(signalservice::call_message::Hangup {
                    id: Some(call_id),
                    r#type: Some(0),
                    device_id: None,
                }),
                ..Default::default()
            };
            let _ = net.send_call_message(&creds, &source_sid, h_peer, true).await;
            self.clear_if_matches(call_id);
            return;
        }

        let init_state = WireCallState {
            call_id,
            conversation_id: conversation_id.clone(),
            peer_name: peer_name.clone(),
            peer_id: source_sid.clone(),
            phase: CallPhase::IncomingRinging,
            is_outgoing: false,
            is_group_call: false,
            is_video_call,
            muted: false,
            remote_muted: false,
            local_video_enabled: false,
            remote_video_enabled: is_video_call,
            camera_available: true,
            screen_sharing: false,
            connected_at_ms: None,
            local_level: 0,
            remote_level: 0,
            status_detail: Some(
                if is_video_call { "Incoming video call…" } else { "Incoming audio call…" }.into(),
            ),
            era_id: None,
            participants: Vec::new(),
        };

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

        let hide_ip = hide_ip || net.should_hide_call_ip(&source_sid);
        run_call_session(CallSessionArgs {
            mgr: self,
            net,
            creds,
            call_id,
            conversation_id,
            peer_sid: source_sid,
            peer_name,
            is_caller: false,
            is_video_call,
            hide_ip,
            keypair,
            local_ufrag,
            local_pwd,
            remote_identity_key,
            initial_remote_v4: Some(remote_v4),
            initial_remote_device: Some(source_device),
            relays,
            pre_cmds,
            cmd_rx,
        })
        .await;
    }

    fn buffer_pending_early(&self, call_id: u64, source_sid: &str, cmd: CallCmd, hide_ip: bool) {
        let Ok(mut map) = self.pending_early.lock() else { return };
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.received_at) <= PENDING_EARLY_TTL);
        let key = (call_id, normalize_service_id(source_sid));
        if !map.contains_key(&key) && map.len() >= PENDING_EARLY_MAX_ENTRIES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.received_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        let entry = map.entry(key).or_insert_with(|| PendingCallEntry {
            received_at: now,
            cmds: Vec::new(),
            hide_ip: false,
        });
        entry.received_at = now;
        entry.hide_ip |= hide_ip;
        if entry.cmds.len() < 32 {
            entry.cmds.push(cmd);
        }
    }

    fn take_pending_early(
        &self,
        call_id: u64,
        peer_sid: &str,
        our_aci: &str,
    ) -> (Vec<CallCmd>, bool) {
        let Ok(mut map) = self.pending_early.lock() else {
            return (Vec::new(), false);
        };
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.received_at) <= PENDING_EARLY_TTL);
        let mut out = Vec::new();
        let mut hide_ip = false;
        if let Some(e) = map.remove(&(call_id, normalize_service_id(peer_sid))) {
            hide_ip |= e.hide_ip;
            out.extend(e.cmds);
        }
        if !peer_sid.eq_ignore_ascii_case(our_aci)
            && let Some(e) = map.remove(&(call_id, normalize_service_id(our_aci)))
        {
            out.extend(e.cmds);
        }
        (out, hide_ip)
    }

    pub fn accept_call(&self, call_id: u64, with_video: bool) -> Result<(), CoreError> {
        if self.send_cmd(call_id, CallCmd::LocalAccept { with_video }) {
            Ok(())
        } else {
            Err(core_err("No matching incoming call".into()))
        }
    }

    pub fn decline_call(&self, call_id: u64) -> Result<(), CoreError> {
        // Per RingRTC call_fsm.rs:669-684, declining callee sends HANGUP_NORMAL (0) to caller
        // (so caller notifies callee's other devices with DeclinedOnAnotherDevice) and
        // HANGUP_DECLINED (2) on self-sync to our own linked devices.
        let mut cleared_reserving = false;
        if let Ok(mut g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { call_id: id, cmd_tx, .. }) if *id == call_id => {
                    let _ = cmd_tx.send(CallCmd::LocalHangup {
                        peer_hangup_type: 0,
                        sync_hangup_type: 2,
                        send_signaling: true,
                        bounded_shutdown: false,
                    });
                }
                Some(ActiveCallSlot::Reserving { call_id: id }) if *id == call_id => {
                    *g = None;
                    cleared_reserving = true;
                }
                _ => {}
            }
        }
        if cleared_reserving {
            self.set_snapshot(None);
        }
        Ok(())
    }

    pub fn hangup_call(&self, call_id: u64) -> Result<(), CoreError> {
        let mut cleared_reserving = false;
        if let Ok(mut g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { call_id: id, cmd_tx, .. })
                    if call_id == 0 || *id == call_id =>
                {
                    let _ = cmd_tx.send(CallCmd::LocalHangup {
                        peer_hangup_type: 0,
                        sync_hangup_type: 0,
                        send_signaling: true,
                        bounded_shutdown: false,
                    });
                }
                Some(ActiveCallSlot::GroupRunning { call_id: id, cmd_tx, .. })
                    if call_id == 0 || *id == call_id =>
                {
                    let _ = cmd_tx.send(group::GroupCallCmd::Leave);
                }
                Some(ActiveCallSlot::Reserving { call_id: id })
                    if call_id == 0 || *id == call_id =>
                {
                    *g = None;
                    cleared_reserving = true;
                }
                _ => {}
            }
        }
        if cleared_reserving {
            self.set_snapshot(None);
        }
        Ok(())
    }

    pub fn set_muted(&self, muted: bool) -> Result<(), CoreError> {
        if let Ok(g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(CallCmd::SetMuted(muted));
                }
                Some(ActiveCallSlot::GroupRunning { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(group::GroupCallCmd::SetMuted(muted));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn set_video_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        if let Ok(g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(CallCmd::SetVideoEnabled(enabled));
                }
                Some(ActiveCallSlot::GroupRunning { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(group::GroupCallCmd::SetVideoEnabled(enabled));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn set_screen_sharing(&self, enabled: bool) -> Result<(), CoreError> {
        if let Ok(g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(CallCmd::SetScreenSharing(enabled));
                }
                Some(ActiveCallSlot::GroupRunning { cmd_tx, .. }) => {
                    let _ = cmd_tx.send(group::GroupCallCmd::SetScreenSharing(enabled));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn attach_task_handle(&self, call_id: u64, handle: tokio::task::JoinHandle<()>) {
        if let Ok(mut g) = self.active.lock() {
            match g.as_mut() {
                Some(ActiveCallSlot::Running { call_id: id, task, .. })
                | Some(ActiveCallSlot::GroupRunning { call_id: id, task, .. })
                    if *id == call_id =>
                {
                    *task = Some(handle);
                    return;
                }
                _ => {}
            }
        }
        handle.abort();
    }

    /// Terminate any active call and WAIT for its capture/media worker to finish (aborting if
    /// stalled so mic/camera/screencast hardware NEVER outlives shutdown or account relinking!).
    pub async fn stop_all_and_wait(&self) {
        let task_handle = if let Ok(mut g) = self.active.lock()
            && let Some(slot) = g.take()
        {
            match slot {
                ActiveCallSlot::Running { cmd_tx, task, .. } => {
                    let _ = cmd_tx.send(CallCmd::LocalHangup {
                        peer_hangup_type: 0,
                        sync_hangup_type: 0,
                        send_signaling: true,
                        bounded_shutdown: true,
                    });
                    task
                }
                ActiveCallSlot::GroupRunning { cmd_tx, task, .. } => {
                    let _ = cmd_tx.send(group::GroupCallCmd::Leave);
                    task
                }
                ActiveCallSlot::Reserving { .. } => None,
            }
        } else {
            None
        };
        self.set_snapshot(None);
        if let Some(mut handle) = task_handle {
            // `LocalHangup`/`Leave` stops PipeWire/camera synchronously before sending bounded
            // hangup packets; if the task is blocked elsewhere (e.g. relay setup or stalled send),
            // abort it so `Drop` on capture handles still completes BEFORE this returns!
            if tokio::time::timeout(Duration::from_millis(350), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = tokio::time::timeout(Duration::from_millis(150), handle).await;
            }
        }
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
        self.send_or_return_early(call_id, source_sid, allow_self_sync, our_aci, cmd)
            .is_none()
    }

    /// Deliver `cmd` to an active matching call. Returns `Some(cmd)` ONLY if no active call
    /// slot exists yet (so caller may buffer it in `pending_early` in case Offer arrives next).
    fn send_or_return_early(
        &self,
        call_id: u64,
        source_sid: &str,
        allow_self_sync: bool,
        our_aci: &str,
        cmd: CallCmd,
    ) -> Option<CallCmd> {
        if let Ok(g) = self.active.lock() {
            match g.as_ref() {
                Some(ActiveCallSlot::Running { call_id: id, peer_sid, cmd_tx, .. }) if *id == call_id => {
                    let ok = peer_sid.eq_ignore_ascii_case(source_sid)
                        || (allow_self_sync && our_aci.eq_ignore_ascii_case(source_sid));
                    if ok {
                        let _ = cmd_tx.send(cmd);
                    } else {
                        log::warn!("ignoring call {call_id} signal from unauthorized sender {source_sid}");
                    }
                    return None;
                }
                None => return Some(cmd),
                _ => return None,
            }
        }
        None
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
    hide_ip: bool,
    keypair: CallKeyPair,
    local_ufrag: String,
    local_pwd: String,
    remote_identity_key: Vec<u8>,
    initial_remote_v4: Option<ConnectionParametersV4>,
    initial_remote_device: Option<u32>,
    relays: Vec<IceRelay>,
    pre_cmds: VecDeque<CallCmd>,
    cmd_rx: mpsc::UnboundedReceiver<CallCmd>,
}

struct VideoSessionState {
    is_video_call: bool,
    local_video_enabled: bool,
    remote_video_enabled: bool,
    camera_available: bool,
    screen_sharing: bool,
    preferred_camera: Option<String>,
    camera: Option<CameraCapture>,
    screencast: Option<ScreenCastCapture>,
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
    fn new(is_caller: bool, is_video_call: bool, preferred_camera: Option<String>) -> Self {
        let mut st = Self {
            is_video_call,
            local_video_enabled: false,
            remote_video_enabled: !is_caller && is_video_call,
            camera_available: true,
            screen_sharing: false,
            preferred_camera,
            camera: None,
            screencast: None,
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
        self.stop_screen_share();
        self.is_video_call = true;
        if self.camera.is_none() {
            match CameraCapture::start_device(
                self.preferred_camera.as_deref(),
                DEFAULT_VIDEO_WIDTH,
                DEFAULT_VIDEO_HEIGHT,
                DEFAULT_VIDEO_FPS,
            ) {
                Some(cam) => {
                    self.camera_available = true;
                    if self
                        .vp8_enc
                        .as_ref()
                        .is_none_or(|e| e.dimensions() != (cam.width, cam.height))
                    {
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
        self.stop_screen_share();
    }

    fn install_screen_share(&mut self, mut sc: ScreenCastCapture) -> Result<(), String> {
        // Initialize the VP8 encoder BEFORE stopping any working camera so an encoder failure
        // never tears down live camera capture or claims "Sharing screen" while sending no frames!
        let new_enc = if self
            .vp8_enc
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
                    return Err(format!("Screen share video encoder unavailable: {e}"));
                }
            }
        } else {
            None
        };
        if let Some(mut cam) = self.camera.take() {
            cam.stop();
        }
        self.stop_screen_share();
        self.is_video_call = true;
        if let Some(enc) = new_enc {
            self.vp8_enc = Some(enc);
        }
        self.screencast = Some(sc);
        self.screen_sharing = true;
        self.local_video_enabled = true;
        self.force_keyframe = true;
        Ok(())
    }

    fn stop_screen_share(&mut self) {
        if let Some(mut sc) = self.screencast.take() {
            sc.stop();
        }
        if self.screen_sharing {
            self.screen_sharing = false;
            if self.camera.is_none() {
                self.local_video_enabled = false;
            }
        }
    }

    fn reconcile_dead_screencast(&mut self) -> bool {
        if self.screencast.as_ref().is_some_and(|sc| !sc.is_alive()) {
            if let Some(mut sc) = self.screencast.take() {
                sc.stop();
            }
            self.screen_sharing = false;
            self.local_video_enabled = self.camera.is_some();
            return true;
        }
        false
    }

    fn take_latest_local_frame(&self) -> Option<crate::call::video::CapturedFrame> {
        if let Some(sc) = self.screencast.as_ref() {
            sc.take_latest()
        } else {
            self.camera.as_ref().and_then(CameraCapture::take_latest)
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
    /// Peer IPv4s confirmed by a `TURN_CREATE_PERMISSION_RESPONSE (0x0108)`.
    confirmed_perm_ips: HashSet<IpAddr>,
    /// Peer IPv4s awaiting `0x0108` confirmation: `ip -> (sample_addr, retry_count)`.
    pending_perm_addrs: HashMap<IpAddr, (SocketAddr, u8)>,
    /// Active `CreatePermission` transaction IDs mapped to their target peer IP.
    perm_tx_to_ip: HashMap<[u8; 12], IpAddr>,
    last_refresh: Instant,
    alloc_tx_id: [u8; 12],
    last_alloc_sent: Instant,
    alloc_unauth_retries: u8,
    alloc_auth_retries: u8,
    refresh_auth_retries: u8,
}

impl TurnState {
    fn family_matches(&self, addr: SocketAddr) -> bool {
        match self.relayed_addr {
            Some(r) => r.is_ipv4() == addr.is_ipv4(),
            None => self.server.is_ipv4() == addr.is_ipv4(),
        }
    }

    async fn ensure_permission(
        &mut self,
        sock4: &UdpSocket,
        sock6: Option<&UdpSocket>,
        peer: SocketAddr,
    ) {
        if self.relayed_addr.is_none() || !self.family_matches(peer) {
            return;
        }
        let ip = peer.ip();
        if self.confirmed_perm_ips.contains(&ip) || self.pending_perm_addrs.contains_key(&ip) {
            return;
        }
        let (Some(realm), Some(nonce)) = (self.realm.clone(), self.nonce.clone()) else {
            return;
        };
        let tx = random_tx_id();
        self.pending_perm_addrs.insert(ip, (peer, 1));
        self.perm_tx_to_ip.insert(tx, ip);
        let perm = build_turn_create_permission(tx, peer, &self.username, &realm, &nonce, &self.password);
        let _ = send_direct(sock4, sock6, self.server, &perm).await;
    }

    async fn force_send_permission(
        &mut self,
        sock4: &UdpSocket,
        sock6: Option<&UdpSocket>,
        peer: SocketAddr,
    ) {
        if !self.family_matches(peer) {
            return;
        }
        let (Some(realm), Some(nonce)) = (self.realm.clone(), self.nonce.clone()) else {
            return;
        };
        let tx = random_tx_id();
        let ip = peer.ip();
        self.confirmed_perm_ips.remove(&ip);
        self.pending_perm_addrs.insert(ip, (peer, 1));
        self.perm_tx_to_ip.insert(tx, ip);
        let perm = build_turn_create_permission(tx, peer, &self.username, &realm, &nonce, &self.password);
        let _ = send_direct(sock4, sock6, self.server, &perm).await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportPath {
    Direct,
    TurnUdp,
    TurnTcp,
}

/// Decide whether an ICE-CONTROLLING agent should send a triggered check with
/// `USE-CANDIDATE=true` in response to an incoming STUN Binding Request.
///
/// Prevents ICE pair thrashing (e.g., nominating a backup TURN relay or secondary
/// NIC once Direct connectivity or active SRTP media is already established), while
/// still nominating before connect and allowing Relay -> Direct upgrades.
pub(crate) fn should_nominate_triggered_check(
    is_controlling: bool,
    ice_connected: bool,
    received_srtp: bool,
    selected_peer: Option<(SocketAddr, TransportPath)>,
    incoming_addr: SocketAddr,
    incoming_path: TransportPath,
) -> bool {
    if !is_controlling {
        return false;
    }
    let Some((sel_addr, sel_path)) = selected_peer else {
        return true;
    };
    if !ice_connected {
        return true;
    }
    if sel_path == TransportPath::Direct && incoming_path != TransportPath::Direct {
        return false;
    }
    if incoming_path == TransportPath::Direct && sel_path != TransportPath::Direct {
        return true;
    }
    if received_srtp {
        return false;
    }
    sel_addr == incoming_addr && sel_path == incoming_path
}

enum RoleConflictAction {
    None,
    Send487,
    SwitchedRole,
}

/// RFC 8445 §7.3.1.1 ICE role conflict detection and tie-breaker resolution.
fn check_ice_role_conflict(
    is_controlling: &mut bool,
    local_tie_breaker: u64,
    peer_controlling: Option<u64>,
    peer_controlled: Option<u64>,
) -> RoleConflictAction {
    if *is_controlling {
        if let Some(peer_tb) = peer_controlling {
            if local_tie_breaker >= peer_tb {
                return RoleConflictAction::Send487;
            }
            *is_controlling = false;
            return RoleConflictAction::SwitchedRole;
        }
    } else if let Some(peer_tb) = peer_controlled {
        if local_tie_breaker < peer_tb {
            return RoleConflictAction::Send487;
        }
        *is_controlling = true;
        return RoleConflictAction::SwitchedRole;
    }
    RoleConflictAction::None
}

async fn next_call_cmd(
    pre_cmds: &mut VecDeque<CallCmd>,
    rx: &mut mpsc::UnboundedReceiver<CallCmd>,
) -> Option<CallCmd> {
    if let Some(cmd) = pre_cmds.pop_front() {
        return Some(cmd);
    }
    rx.recv().await
}

#[allow(clippy::too_many_arguments)]
async fn send_ice_checks_all_paths(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    turn_state: Option<&TurnState>,
    turn_tcp: Option<&TurnTcpClient>,
    peer_ctx: &mut PeerDeviceCtx,
    rc: SocketAddr,
    local_ufrag: &str,
    is_controlling: bool,
    tie_breaker: u64,
    use_candidate: bool,
    hide_ip: bool,
) {
    // Allocate a distinct STUN transaction ID per transport path so Direct, UDP TURN,
    // and TCP/TLS TURN responses never consume each other's pending transaction entry.
    // When `hide_ip` is active ("Always relay calls" or untrusted peer), NEVER send a direct
    // UDP connectivity check to the peer's IP (Desktop `calling.preload.ts:4430-4437`)!
    if !hide_ip {
        let tx_direct = random_tx_id();
        record_pending_tx(&mut peer_ctx.pending_ice_txs, tx_direct);
        let req_direct = build_ice_binding_request(
            tx_direct,
            &peer_ctx.remote_ufrag,
            local_ufrag,
            &peer_ctx.remote_pwd,
            compute_priority(&CandidateKind::Host, 65535),
            is_controlling,
            tie_breaker,
            use_candidate,
        );
        let _ = send_direct(sock4, sock6, rc, &req_direct).await;
    }

    if let Some(ts) = turn_state
        && ts.relayed_addr.is_some()
        && ts.family_matches(rc)
    {
        let tx_udp = random_tx_id();
        record_pending_tx(&mut peer_ctx.pending_ice_txs, tx_udp);
        let req_udp = build_ice_binding_request(
            tx_udp,
            &peer_ctx.remote_ufrag,
            local_ufrag,
            &peer_ctx.remote_pwd,
            compute_priority(&CandidateKind::Relay, 65534),
            is_controlling,
            tie_breaker,
            use_candidate,
        );
        let ind = build_turn_send_indication(rc, &req_udp);
        let _ = send_direct(sock4, sock6, ts.server, &ind).await;
    }

    if let Some(tt) = turn_tcp
        && tt.relayed_addr.is_some()
        && tt.family_matches(rc)
    {
        let tx_tcp = random_tx_id();
        record_pending_tx(&mut peer_ctx.pending_ice_txs, tx_tcp);
        let req_tcp = build_ice_binding_request(
            tx_tcp,
            &peer_ctx.remote_ufrag,
            local_ufrag,
            &peer_ctx.remote_pwd,
            compute_priority(&CandidateKind::Relay, 65533),
            is_controlling,
            tie_breaker,
            use_candidate,
        );
        tt.send_packet(rc, &req_tcp);
    }
}

/// Independent per-device ICE + SRTP context so an outgoing 1:1 call can ring
/// and establish ICE with multiple callee devices (e.g. phone + desktop) in
/// parallel, then lock onto whichever device sends `RtpAccepted` first.
struct PeerDeviceCtx {
    device_id: u32,
    remote_ufrag: String,
    remote_pwd: String,
    srtp: Option<SrtpSession>,
    candidates: Vec<SocketAddr>,
    selected_peer: Option<(SocketAddr, TransportPath)>,
    ice_connected: bool,
    received_srtp: bool,
    pending_ice_txs: VecDeque<[u8; 12]>,
    last_remote_rtp_data_ts: Option<u32>,
}

fn active_peer_id(peers: &std::collections::HashMap<u32, PeerDeviceCtx>, locked: Option<u32>) -> Option<u32> {
    if let Some(id) = locked {
        return peers.contains_key(&id).then_some(id);
    }
    peers.values().find(|p| p.ice_connected && p.selected_peer.is_some()).map(|p| p.device_id)
}

fn all_remote_candidates(
    peers: &std::collections::HashMap<u32, PeerDeviceCtx>,
    early: &std::collections::HashMap<u32, Vec<SocketAddr>>,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for p in peers.values() {
        for &c in &p.candidates {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    for v in early.values() {
        for &c in v {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

async fn recv_opt_udp(sock: &Option<UdpSocket>, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn recv_opt_turn_tcp(client: &mut Option<TurnTcpClient>) -> Option<TurnTcpInbound> {
    match client {
        Some(c) => c.rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn run_call_session(mut args: CallSessionArgs) {
    let sock4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("failed to bind call IPv4 UDP socket: {e}");
            args.mgr.clear_if_matches(args.call_id);
            return;
        }
    };
    let sock6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
    let local_port4 = sock4.local_addr().map(|a| a.port()).unwrap_or(0);
    let local_port6 = sock6.as_ref().and_then(|s| s.local_addr().ok()).map(|a| a.port()).unwrap_or(0);
    let tie_breaker = {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        u64::from_be_bytes(b)
    };

    // State variables
    let mut is_controlling = args.is_caller;
    let mut phase = if args.is_caller {
        CallPhase::OutgoingRinging
    } else {
        CallPhase::IncomingRinging
    };
    let mut peers: std::collections::HashMap<u32, PeerDeviceCtx> = std::collections::HashMap::new();
    let mut early_ice_cands: std::collections::HashMap<u32, Vec<SocketAddr>> = std::collections::HashMap::new();
    let mut locked_device_id: Option<u32> = None;

    // If callee, derive SRTP keys immediately from the incoming Offer's V4 params
    // and lock to the single calling device.
    if let Some(rv4) = args.initial_remote_v4.take() {
        let caller_dev = args.initial_remote_device.unwrap_or(1);
        let mut srtp = None;
        if let Some(rpk) = rv4.public_key.as_deref() {
            let (caller_id, callee_id) = (&args.remote_identity_key, &args.creds.aci_identity_pub);
            match args.keypair.negotiate_srtp_keys(rpk, caller_id, callee_id) {
                Ok(keys) => srtp = Some(SrtpSession::new(&keys, false)),
                Err(e) => log::warn!("callee SRTP key negotiation failed: {e}"),
            }
        }
        peers.insert(
            caller_dev,
            PeerDeviceCtx {
                device_id: caller_dev,
                remote_ufrag: rv4.ice_ufrag.unwrap_or_default(),
                remote_pwd: rv4.ice_pwd.unwrap_or_default(),
                srtp,
                candidates: Vec::new(),
                selected_peer: None,
                ice_connected: false,
                received_srtp: false,
                pending_ice_txs: VecDeque::with_capacity(256),
                last_remote_rtp_data_ts: None,
            },
        );
        locked_device_id = Some(caller_dev);
    }

    // Gather initial IPv4 and IPv6 host candidates ONLY when `hide_ip` is false ("Always relay
    // calls" and untrusted contacts must never advertise host or srflx IPs!).
    let mut local_cands_sent: HashSet<SocketAddr> = HashSet::new();
    let mut local_cands: Vec<(ParsedCandidate, Option<SocketAddr>)> = Vec::new();
    let mut initial_batch: Vec<(ParsedCandidate, Option<SocketAddr>)> = Vec::new();
    let local_host_addr4 = if !args.hide_ip {
        discover_local_ipv4().map(|ip| SocketAddr::new(IpAddr::V4(ip), local_port4))
    } else {
        None
    };
    if let Some(host_addr) = local_host_addr4 {
        local_cands_sent.insert(host_addr);
        let cand = ParsedCandidate {
            foundation: "1".into(),
            component: 1,
            addr: host_addr,
            priority: compute_priority(&CandidateKind::Host, 65535),
            kind: CandidateKind::Host,
        };
        local_cands.push((cand.clone(), None));
        initial_batch.push((cand, None));
    }
    let local_host_addr6 = if !args.hide_ip && sock6.is_some() && local_port6 != 0 {
        discover_local_ipv6().map(|ip| SocketAddr::new(IpAddr::V6(ip), local_port6))
    } else {
        None
    };
    if let Some(host_addr6) = local_host_addr6 {
        local_cands_sent.insert(host_addr6);
        let cand = ParsedCandidate {
            foundation: "4".into(),
            component: 1,
            addr: host_addr6,
            priority: compute_priority(&CandidateKind::Host, 65534),
            kind: CandidateKind::Host,
        };
        local_cands.push((cand.clone(), None));
        initial_batch.push((cand, None));
    }
    if !initial_batch.is_empty() {
        spawn_local_ice_candidates(
            &args.net, &args.creds, &args.peer_sid, args.call_id, locked_device_id, initial_batch,
        );
    }

    // Start IPv4 STUN reflexive discovery (when !hide_ip) + UDP TURN relay allocation,
    // IPv6 STUN reflexive discovery (if IPv6 available and !hide_ip), AND TCP/TLS (`turns:`) TURN fallback!
    let mut turn_state: Option<TurnState> = None;
    let stun_tx_id = random_tx_id();
    let stun6_tx_id = random_tx_id();
    let turn_alloc_tx_id = random_tx_id();
    let mut srflx4_done = args.hide_ip;
    let mut srflx4_retries: u8 = 0;
    let mut srflx6_done = args.hide_ip;
    let mut srflx6_retries: u8 = 0;
    if let Some((relay_addr, relay_ref)) = resolve_first_udp_relay(&args.relays, false).await {
        if !args.hide_ip {
            let stun_req = build_stun_binding_request(stun_tx_id);
            let _ = sock4.send_to(&stun_req, relay_addr).await;
        }

        let alloc_req = build_turn_allocate_request(turn_alloc_tx_id);
        let _ = sock4.send_to(&alloc_req, relay_addr).await;

        turn_state = Some(TurnState {
            server: relay_addr,
            username: relay_ref.username.clone(),
            password: relay_ref.password.clone(),
            realm: None,
            nonce: None,
            relayed_addr: None,
            confirmed_perm_ips: HashSet::new(),
            pending_perm_addrs: HashMap::new(),
            perm_tx_to_ip: HashMap::new(),
            last_refresh: Instant::now(),
            alloc_tx_id: turn_alloc_tx_id,
            last_alloc_sent: Instant::now(),
            alloc_unauth_retries: 0,
            alloc_auth_retries: 0,
            refresh_auth_retries: 0,
        });
    } else {
        srflx4_done = true;
    }
    let mut stun6_server: Option<SocketAddr> = None;
    if !args.hide_ip
        && let Some(s6) = sock6.as_ref()
        && let Some((relay6, _)) = resolve_first_udp_relay(&args.relays, true).await
    {
        stun6_server = Some(relay6);
        let stun_req = build_stun_binding_request(stun6_tx_id);
        let _ = s6.send_to(&stun_req, relay6).await;
    } else {
        srflx6_done = true;
    }

    let mut tcp_specs = parse_tcp_turn_relays(&args.relays);
    let mut tcp_reconnects: u8 = 0;
    let mut turn_tcp: Option<TurnTcpClient> = if !tcp_specs.is_empty() {
        Some(TurnTcpClient::spawn(tcp_specs.clone()))
    } else {
        None
    };

    // Peer transport & media state
    let mut local_accepted = args.is_caller;
    let mut remote_accepted = !args.is_caller;
    let mut connected_at_ms: Option<u64> = None;
    let mut muted = false;
    let mut remote_muted = false;

    let mut selected_devices = args.mgr.selected_devices();
    let mut audio_io: Option<PipeWireCallAudio> = None;
    let mut opus_enc = OpusVoiceEncoder::new().ok();
    let mut opus_dec = OpusVoiceDecoder::new().ok();
    let mut video = VideoSessionState::new(
        args.is_caller,
        args.is_video_call,
        selected_devices.video_input.clone(),
    );

    let our_audio_ssrc = if args.is_caller { CALLER_AUDIO_SSRC } else { CALLEE_AUDIO_SSRC };
    let mut audio_seq: u16 = 1;
    let mut audio_ts: u32 = 0;
    let mut rtp_data_seq: u32 = 0;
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
            is_group_call: false,
            is_video_call: video.is_video_call,
            muted,
            remote_muted,
            local_video_enabled: video.local_video_enabled,
            remote_video_enabled: video.remote_video_enabled,
            camera_available: video.camera_available,
            screen_sharing: video.screen_sharing,
            connected_at_ms,
            local_level,
            remote_level,
            status_detail: detail,
            era_id: None,
            participants: Vec::new(),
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

    let mut udp_buf6 = vec![0u8; 4096];
    let mut pending_sc_picker: Option<(
        tokio::sync::oneshot::Receiver<Result<ScreenCastCapture, String>>,
        ScreenCastPickerHandle,
    )> = None;

    loop {
        let mut just_connected_ice = false;
        let mut incoming_udp: Option<(usize, SocketAddr, bool)> = None; // (len, from, is_v6)
        let mut incoming_relayed: Option<(SocketAddr, Vec<u8>, TransportPath)> = None;

        tokio::select! {
            // 0. Non-blocking compositor screen-share picker completion
            sc_res = async {
                match pending_sc_picker.as_mut() {
                    Some((rx, _)) => rx.await.unwrap_or_else(|_| Err("Screen sharing cancelled".into())),
                    None => std::future::pending().await,
                }
            } => {
                pending_sc_picker = None;
                let detail = match sc_res {
                    Ok(sc) => match video.install_screen_share(sc) {
                        Ok(()) => Some("Sharing screen".into()),
                        Err(e) => {
                            video.screen_sharing = video.screencast.is_some();
                            video.local_video_enabled =
                                video.camera.is_some() || video.screencast.is_some();
                            Some(e)
                        }
                    },
                    Err(e) => {
                        // Keep active camera / existing screen share untouched on cancel or error,
                        // and reconcile flags strictly to live capture state so peers never see
                        // stale video_enabled=true with dead capture.
                        video.screen_sharing = video.screencast.is_some();
                        video.local_video_enabled =
                            video.camera.is_some() || video.screencast.is_some();
                        Some(e)
                    }
                };
                for p in peers.values_mut().filter(|p| p.ice_connected) {
                    send_rtp_data(
                        &sock4,
                        sock6.as_ref(),
                        p.selected_peer,
                        turn_state.as_ref(),
                        turn_tcp.as_ref(),
                        p.srtp.as_mut(),
                        &mut rtp_data_seq,
                        RtpDataMessage {
                            sender_status: Some(RtpSenderStatus {
                                id: Some(args.call_id),
                                video_enabled: Some(video.local_video_enabled),
                                sharing_screen: Some(video.screen_sharing),
                                audio_enabled: Some(!muted),
                            }),
                            ..Default::default()
                        },
                    )
                    .await;
                }
                emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, detail);
            }

            // 1a. Incoming IPv4 UDP packet (STUN / TURN / SRTP)
            recv_res = sock4.recv_from(&mut udp_buf) => {
                if let Ok((n, from_addr)) = recv_res {
                    incoming_udp = Some((n, from_addr, false));
                }
            }

            // 1b. Incoming IPv6 UDP packet (STUN / SRTP)
            recv_res6 = recv_opt_udp(&sock6, &mut udp_buf6) => {
                if let Ok((n, from_addr)) = recv_res6 {
                    incoming_udp = Some((n, from_addr, true));
                }
            }

            // 1c. Incoming TCP/TLS TURN relay events (Allocated / Data / Closed)
            tcp_ev = recv_opt_turn_tcp(&mut turn_tcp) => {
                match tcp_ev {
                    Some(TurnTcpInbound::Allocated(relayed)) => {
                        log::info!("Signal call {} TCP/TLS TURN relay allocated: {relayed}", args.call_id);
                        if let Some(tt) = turn_tcp.as_mut() {
                            tt.relayed_addr = Some(relayed);
                            for rc in all_remote_candidates(&peers, &early_ice_cands) {
                                tt.create_permission(rc);
                            }
                        }
                        if local_cands_sent.insert(relayed) {
                            let cand = ParsedCandidate {
                                foundation: "6".into(),
                                component: 1,
                                addr: relayed,
                                priority: compute_priority(&CandidateKind::Relay, 65532),
                                kind: CandidateKind::Relay,
                            };
                            let rel = if relayed.is_ipv6() { local_host_addr6 } else { local_host_addr4 };
                            local_cands.push((cand.clone(), rel));
                            let targets: Vec<Option<u32>> = if let Some(dev) = locked_device_id {
                                vec![Some(dev)]
                            } else if peers.is_empty() {
                                vec![None]
                            } else {
                                peers.keys().copied().map(Some).collect()
                            };
                            for dest in targets {
                                spawn_local_ice_candidates(
                                    &args.net, &args.creds, &args.peer_sid,
                                    args.call_id, dest, vec![(cand.clone(), rel)],
                                );
                            }
                        }
                    }
                    Some(TurnTcpInbound::Data { peer, payload }) => {
                        incoming_relayed = Some((peer, payload, TransportPath::TurnTcp));
                    }
                    Some(TurnTcpInbound::Closed) | None => {
                        log::warn!("Signal call {} TCP/TLS TURN connection closed; falling back", args.call_id);
                        turn_tcp = None;
                        // Clear any peer locked onto the dead TurnTcp path so ice_tick re-establishes
                        // over Direct / TurnUdp (or a respawned TCP TURN relay).
                        for p in peers.values_mut() {
                            if p.selected_peer.is_some_and(|(_, path)| path == TransportPath::TurnTcp) {
                                p.selected_peer = None;
                                p.ice_connected = false;
                            }
                        }
                        if tcp_reconnects < 2 && !tcp_specs.is_empty() {
                            tcp_reconnects += 1;
                            if tcp_specs.len() > 1 {
                                tcp_specs.rotate_left(1);
                            }
                            turn_tcp = Some(TurnTcpClient::spawn(tcp_specs.clone()));
                        }
                    }
                }
            }

            // 2. Commands from CallManager (replaying pre_cmds first in strict FIFO order)
            cmd = next_call_cmd(&mut args.pre_cmds, &mut args.cmd_rx) => {
                match cmd {
                    Some(CallCmd::RemoteAnswer { remote_device_id: dev, v4 }) => {
                        if let Some(locked) = locked_device_id
                            && locked != dev
                        {
                            log::info!(
                                "ignoring secondary RemoteAnswer from device {dev} (locked to {locked})"
                            );
                            continue;
                        }
                        let mut srtp = None;
                        if let Some(rpk) = v4.public_key.as_deref() {
                            let (caller_id, callee_id) = (&args.creds.aci_identity_pub, &args.remote_identity_key);
                            match args.keypair.negotiate_srtp_keys(rpk, caller_id, callee_id) {
                                Ok(keys) => srtp = Some(SrtpSession::new(&keys, true)),
                                Err(e) => log::warn!("caller SRTP key negotiation failed for device {dev}: {e}"),
                            }
                        }
                        let early = early_ice_cands.remove(&dev).unwrap_or_default();
                        let entry = peers.entry(dev).or_insert_with(|| PeerDeviceCtx {
                            device_id: dev,
                            remote_ufrag: String::new(),
                            remote_pwd: String::new(),
                            srtp: None,
                            candidates: Vec::new(),
                            selected_peer: None,
                            ice_connected: false,
                            received_srtp: false,
                            pending_ice_txs: VecDeque::with_capacity(256),
                            last_remote_rtp_data_ts: None,
                        });
                        entry.remote_ufrag = v4.ice_ufrag.unwrap_or_default();
                        entry.remote_pwd = v4.ice_pwd.unwrap_or_default();
                        if srtp.is_some() {
                            entry.srtp = srtp;
                        }
                        for c in early {
                            if !entry.candidates.contains(&c) {
                                entry.candidates.push(c);
                            }
                        }
                        if !entry.ice_connected && !entry.remote_ufrag.is_empty() && !entry.remote_pwd.is_empty() {
                            let cands_now = entry.candidates.clone();
                            for rc in cands_now {
                                send_ice_checks_all_paths(
                                    &sock4,
                                    sock6.as_ref(),
                                    turn_state.as_ref(),
                                    turn_tcp.as_ref(),
                                    entry,
                                    rc,
                                    &args.local_ufrag,
                                    is_controlling,
                                    tie_breaker,
                                    is_controlling,
                                    args.hide_ip,
                                )
                                .await;
                            }
                        }
                        // Batch all gathered local candidates (preserving distinct foundations) in one
                        // non-blocking signaling send so the UDP/ICE/media loop never stalls.
                        if !local_cands.is_empty() {
                            spawn_local_ice_candidates(
                                &args.net,
                                &args.creds,
                                &args.peer_sid,
                                args.call_id,
                                Some(dev),
                                local_cands.clone(),
                            );
                        }
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, Some("Ringing…".into()));
                    }
                    Some(CallCmd::RemoteIce { source_device_id, cands }) => {
                        if let Some(locked_dev) = locked_device_id
                            && locked_dev != source_device_id
                        {
                            continue;
                        }
                        for c in cands {
                            let added = if let Some(peer_ctx) = peers.get_mut(&source_device_id) {
                                if !peer_ctx.candidates.contains(&c.addr) {
                                    peer_ctx.candidates.push(c.addr);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                let buf = early_ice_cands.entry(source_device_id).or_default();
                                if !buf.contains(&c.addr) {
                                    buf.push(c.addr);
                                    true
                                } else {
                                    false
                                }
                            };
                            if added {
                                if let Some(ts) = turn_state.as_mut() {
                                    ts.ensure_permission(&sock4, sock6.as_ref(), c.addr).await;
                                }
                                if let Some(tt) = turn_tcp.as_mut() {
                                    tt.create_permission(c.addr);
                                }
                                if let Some(p) = peers.get_mut(&source_device_id)
                                    && !p.remote_ufrag.is_empty()
                                    && !p.remote_pwd.is_empty()
                                {
                                    if !p.ice_connected {
                                        send_ice_checks_all_paths(
                                            &sock4,
                                            sock6.as_ref(),
                                            turn_state.as_ref(),
                                            turn_tcp.as_ref(),
                                            p,
                                            c.addr,
                                            &args.local_ufrag,
                                            is_controlling,
                                            tie_breaker,
                                            is_controlling,
                                            args.hide_ip,
                                        )
                                        .await;
                                    } else if !args.hide_ip
                                        && p.selected_peer
                                            .is_some_and(|(_, path)| path != TransportPath::Direct)
                                    {
                                        // Connected via relay: probe newly trickled candidate directly
                                        // to allow upgrading Relay -> Direct.
                                        let tx = random_tx_id();
                                        record_pending_tx(&mut p.pending_ice_txs, tx);
                                        let req = build_ice_binding_request(
                                            tx,
                                            &p.remote_ufrag,
                                            &args.local_ufrag,
                                            &p.remote_pwd,
                                            compute_priority(&CandidateKind::Host, 65535),
                                            is_controlling,
                                            tie_breaker,
                                            is_controlling,
                                        );
                                        let _ = send_direct(&sock4, sock6.as_ref(), c.addr, &req).await;
                                    }
                                }
                            }
                        }
                    }
                    Some(CallCmd::LocalAccept { with_video }) => {
                        local_accepted = true;
                        let any_ice = active_peer_id(&peers, locked_device_id).is_some();
                        phase = if any_ice { CallPhase::Connected } else { CallPhase::Connecting };
                        if with_video {
                            video.enable_local_camera();
                        } else {
                            video.disable_local_camera();
                        }
                        if phase == CallPhase::Connected {
                            connected_at_ms.get_or_insert_with(now_ms);
                        }
                        if audio_io.is_none() {
                            let io = PipeWireCallAudio::start_with_devices(
                                &args.peer_name,
                                selected_devices.audio_input.as_deref(),
                                selected_devices.audio_output.as_deref(),
                            );
                            io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                            audio_io = Some(io);
                        }
                        if let Some(dev) = active_peer_id(&peers, locked_device_id)
                            && let Some(p) = peers.get_mut(&dev)
                        {
                            send_rtp_data(
                                &sock4,
                                sock6.as_ref(),
                                p.selected_peer,
                                turn_state.as_ref(),
                                turn_tcp.as_ref(),
                                p.srtp.as_mut(),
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
                                send_rtcp_keyframe_request(
                                    &sock4, sock6.as_ref(), p.selected_peer, turn_state.as_ref(), turn_tcp.as_ref(), p.srtp.as_mut(), &mut video,
                                ).await;
                            }
                        }
                        let accepted_sync = CallMessage {
                            hangup: Some(signalservice::call_message::Hangup {
                                id: Some(args.call_id),
                                r#type: Some(1), // HANGUP_ACCEPTED
                                device_id: Some(args.creds.device_id),
                            }),
                            ..Default::default()
                        };
                        let net_c = Arc::clone(&args.net);
                        let creds_c = args.creds.clone();
                        tokio::spawn(async move {
                            let _ = net_c.send_call_message(&creds_c, &creds_c.aci, accepted_sync, true).await;
                        });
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
                        for p in peers.values_mut().filter(|p| p.ice_connected) {
                            send_rtp_data(
                                &sock4,
                                sock6.as_ref(),
                                p.selected_peer,
                                turn_state.as_ref(),
                                turn_tcp.as_ref(),
                                p.srtp.as_mut(),
                                &mut rtp_data_seq,
                                RtpDataMessage {
                                    sender_status: Some(RtpSenderStatus {
                                        id: Some(args.call_id),
                                        video_enabled: Some(video.local_video_enabled),
                                        sharing_screen: Some(video.screen_sharing),
                                        audio_enabled: Some(!muted),
                                    }),
                                    ..Default::default()
                                },
                            )
                            .await;
                        }
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, None);
                    }
                    Some(CallCmd::SetVideoEnabled(enabled)) => {
                        if let Some((_, h)) = pending_sc_picker.take() {
                            h.cancel();
                        }
                        if enabled {
                            video.enable_local_camera();
                        } else {
                            video.disable_local_camera();
                        }
                        for p in peers.values_mut().filter(|p| p.ice_connected) {
                            send_rtp_data(
                                &sock4,
                                sock6.as_ref(),
                                p.selected_peer,
                                turn_state.as_ref(),
                                turn_tcp.as_ref(),
                                p.srtp.as_mut(),
                                &mut rtp_data_seq,
                                RtpDataMessage {
                                    sender_status: Some(RtpSenderStatus {
                                        id: Some(args.call_id),
                                        video_enabled: Some(video.local_video_enabled),
                                        sharing_screen: Some(video.screen_sharing),
                                        audio_enabled: Some(!muted),
                                    }),
                                    ..Default::default()
                                },
                            )
                            .await;
                        }
                        let detail = if enabled && !video.camera_available {
                            Some("No camera detected".into())
                        } else {
                            None
                        };
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, detail);
                    }
                    Some(CallCmd::SetScreenSharing(enabled)) => {
                        if let Some((_, h)) = pending_sc_picker.take() {
                            h.cancel();
                        }
                        if enabled {
                            // Keep any active camera/screencast running until the user actually
                            // selects a source so cancelling or failing the picker never kills the
                            // camera or leaves video_enabled out of sync with live capture.
                            // Spawn on a detached OS thread (never spawn_blocking!) so closing the
                            // app with an open picker never blocks Tokio runtime drop for 120s.
                            let (rx, h) = ScreenCastCapture::spawn_picker(
                                DEFAULT_VIDEO_WIDTH,
                                DEFAULT_VIDEO_HEIGHT,
                                DEFAULT_VIDEO_FPS,
                            );
                            pending_sc_picker = Some((rx, h));
                        } else {
                            video.stop_screen_share();
                            for p in peers.values_mut().filter(|p| p.ice_connected) {
                                send_rtp_data(
                                    &sock4,
                                    sock6.as_ref(),
                                    p.selected_peer,
                                    turn_state.as_ref(),
                                    turn_tcp.as_ref(),
                                    p.srtp.as_mut(),
                                    &mut rtp_data_seq,
                                    RtpDataMessage {
                                        sender_status: Some(RtpSenderStatus {
                                            id: Some(args.call_id),
                                            video_enabled: Some(video.local_video_enabled),
                                            sharing_screen: Some(video.screen_sharing),
                                            audio_enabled: Some(!muted),
                                        }),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            }
                            emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, None);
                        }
                    }
                    Some(CallCmd::SwitchDevices(devs)) => {
                        let audio_changed = devs.audio_input != selected_devices.audio_input
                            || devs.audio_output != selected_devices.audio_output;
                        let cam_changed = devs.video_input != selected_devices.video_input;
                        selected_devices = devs;
                        video.preferred_camera = selected_devices.video_input.clone();
                        if audio_changed && audio_io.is_some() {
                            if let Some(mut old) = audio_io.take() {
                                old.stop();
                            }
                            let io = PipeWireCallAudio::start_with_devices(
                                &args.peer_name,
                                selected_devices.audio_input.as_deref(),
                                selected_devices.audio_output.as_deref(),
                            );
                            io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                            audio_io = Some(io);
                        }
                        if cam_changed && video.camera.is_some() && !video.screen_sharing {
                            video.disable_local_camera();
                            video.enable_local_camera();
                        }
                        emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, None);
                    }
                    Some(CallCmd::LocalHangup {
                        peer_hangup_type,
                        sync_hangup_type,
                        send_signaling,
                        bounded_shutdown,
                    }) => {
                        // Cancel any open screen picker and stop mic BEFORE video/screencast and
                        // network awaits so hardware capture never outlives hangup or relinking!
                        if let Some((_, h)) = pending_sc_picker.take() {
                            h.cancel();
                        }
                        if let Some(mut io) = audio_io.take() {
                            io.stop();
                        }
                        video.stop();
                        let peer_hangup_device_id = (peer_hangup_type != 0).then_some(args.creds.device_id);
                        for p in peers.values_mut().filter(|p| p.ice_connected) {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(80),
                                send_rtp_data(
                                    &sock4,
                                    sock6.as_ref(),
                                    p.selected_peer,
                                    turn_state.as_ref(),
                                    turn_tcp.as_ref(),
                                    p.srtp.as_mut(),
                                    &mut rtp_data_seq,
                                    RtpDataMessage {
                                        hangup: Some(RtpHangup {
                                            id: Some(args.call_id),
                                            r#type: Some(peer_hangup_type),
                                            device_id: peer_hangup_device_id,
                                        }),
                                        ..Default::default()
                                    },
                                ),
                            )
                            .await;
                        }
                        if send_signaling {
                            let h_peer = CallMessage {
                                hangup: Some(signalservice::call_message::Hangup {
                                    id: Some(args.call_id),
                                    r#type: Some(peer_hangup_type),
                                    device_id: peer_hangup_device_id,
                                }),
                                ..Default::default()
                            };
                            let h_sync = CallMessage {
                                hangup: Some(signalservice::call_message::Hangup {
                                    id: Some(args.call_id),
                                    r#type: Some(sync_hangup_type),
                                    device_id: Some(args.creds.device_id),
                                }),
                                ..Default::default()
                            };
                            if bounded_shutdown {
                                // Shutdown / account relink: bounded best-effort send before socket teardown.
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(120),
                                    args.net.send_call_message(&args.creds, &args.peer_sid, h_peer, true),
                                )
                                .await;
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(120),
                                    args.net.send_call_message(&args.creds, &args.creds.aci, h_sync, true),
                                )
                                .await;
                            } else {
                                // User hangup / decline: detach reliable signaling delivery so an
                                // in-flight ICE candidate batch on `peer_send_lock` never causes a
                                // 120ms timeout to drop Hangup while still exiting capture immediately!
                                let net_c = Arc::clone(&args.net);
                                let creds_c = args.creds.clone();
                                let peer_c = args.peer_sid.clone();
                                tokio::spawn(async move {
                                    let _ = net_c.send_call_message(&creds_c, &peer_c, h_peer, true).await;
                                    let _ = net_c.send_call_message(&creds_c, &creds_c.aci, h_sync, true).await;
                                });
                            }
                        }
                        break;
                    }
                    Some(CallCmd::RemoteHangup {
                        source_device_id,
                        is_self_sync,
                        hangup_type,
                        hangup_device_id,
                    }) => {
                        if should_ignore_remote_hangup(
                            args.is_caller,
                            args.creds.device_id,
                            locked_device_id,
                            source_device_id,
                            is_self_sync,
                            hangup_type,
                            hangup_device_id,
                        ) {
                            log::debug!(
                                "ignoring Hangup (type={hangup_type}, device_id={hangup_device_id:?}, from={source_device_id}, self_sync={is_self_sync}) for call {}",
                                args.call_id
                            );
                            continue;
                        }
                        log::info!(
                            "Signal call {} ended by remote Hangup (type={hangup_type}, from={source_device_id}, self_sync={is_self_sync})",
                            args.call_id
                        );
                        break;
                    }
                    Some(CallCmd::RemoteBusy { source_device_id }) => {
                        if let Some(locked) = locked_device_id
                            && locked != source_device_id
                        {
                            log::debug!(
                                "ignoring secondary Busy from device {source_device_id} (locked to {locked})"
                            );
                            continue;
                        }
                        if args.is_caller && peers.len() > 1 {
                            peers.remove(&source_device_id);
                            continue;
                        }
                        log::info!("Signal call {} ended: recipient busy", args.call_id);
                        break;
                    }
                    None => break,
                }
            }

            // 3. Periodic ICE connectivity checks (direct IPv4/IPv6 + UDP TURN + TCP/TLS TURN)
            _ = ice_tick.tick() => {
                for p in peers.values_mut() {
                    if p.ice_connected || p.remote_ufrag.is_empty() || p.remote_pwd.is_empty() {
                        continue;
                    }
                    let cands_now = p.candidates.clone();
                    for rc in cands_now {
                        send_ice_checks_all_paths(
                            &sock4,
                            sock6.as_ref(),
                            turn_state.as_ref(),
                            turn_tcp.as_ref(),
                            p,
                            rc,
                            &args.local_ufrag,
                            is_controlling,
                            tie_breaker,
                            is_controlling,
                            args.hide_ip,
                        )
                        .await;
                    }
                }
                if phase != CallPhase::Connected
                    && connected_at_ms.is_none()
                    && started_at.elapsed() > Duration::from_secs(60)
                {
                    // Per RingRTC call.rs:779-789, an unaccepted incoming call MUST NOT send
                    // Hangup to the caller on timeout (or our other linked devices stop ringing).
                    if args.is_caller || local_accepted {
                        let h = CallMessage {
                            hangup: Some(signalservice::call_message::Hangup {
                                id: Some(args.call_id),
                                r#type: Some(0),
                                device_id: None,
                            }),
                            ..Default::default()
                        };
                        let _ = args.net.send_call_message(&args.creds, &args.peer_sid, h, true).await;
                    }
                    break;
                }
            }

            // 4. 20ms media loop: PipeWire mic -> Opus SRTP AND V4L2 camera -> VP8 SRTP
            _ = media_tick.tick() => {
                if phase == CallPhase::Connected
                    && !muted
                    && let Some(dev) = active_peer_id(&peers, locked_device_id)
                    && let Some(p) = peers.get_mut(&dev)
                    && let (Some(io), Some(enc), Some(s), Some((peer, path))) =
                        (audio_io.as_ref(), opus_enc.as_mut(), p.srtp.as_mut(), p.selected_peer)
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
                                send_via_path(&sock4, sock6.as_ref(), peer, path, turn_state.as_ref(), turn_tcp.as_ref(), &protected).await;
                            }
                        }
                    }
                }

                if video.reconcile_dead_screencast() {
                    emit_state(
                        phase,
                        muted,
                        remote_muted,
                        &video,
                        connected_at_ms,
                        0,
                        0,
                        Some("Screen sharing ended".into()),
                    );
                }

                if video.local_video_enabled
                    && let Some(captured) = video.take_latest_local_frame()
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
                        && let Some(dev) = active_peer_id(&peers, locked_device_id)
                        && let Some(p) = peers.get_mut(&dev)
                        && let (Some(enc), Some(s), Some((peer, path))) =
                            (video.vp8_enc.as_mut(), p.srtp.as_mut(), p.selected_peer)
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
                                    send_via_path(&sock4, sock6.as_ref(), peer, path, turn_state.as_ref(), turn_tcp.as_ref(), &protected).await;
                                }
                            }
                        }
                    }
                }
            }

            // 5. 1Hz heartbeat: RTP Data status/Accepted resend, ICE keepalive, STUN/TURN retries, refresh, UI levels
            _ = heartbeat_tick.tick() => {
                for p in peers.values_mut() {
                    if let Some((peer, path)) = p.selected_peer
                        && !p.remote_ufrag.is_empty()
                        && !p.remote_pwd.is_empty()
                    {
                        let tx = random_tx_id();
                        record_pending_tx(&mut p.pending_ice_txs, tx);
                        // As ICE-CONTROLLING agent, keep setting USE-CANDIDATE on keepalives until
                        // authenticated SRTP flows so WebRTC ICE-CONTROLLED always completes nomination.
                        let nominate = is_controlling && !p.received_srtp;
                        let ka = build_ice_binding_request(
                            tx,
                            &p.remote_ufrag,
                            &args.local_ufrag,
                            &p.remote_pwd,
                            compute_priority(&CandidateKind::Host, 65535),
                            is_controlling,
                            tie_breaker,
                            nominate,
                        );
                        send_via_path(&sock4, sock6.as_ref(), peer, path, turn_state.as_ref(), turn_tcp.as_ref(), &ka).await;
                    }
                    if p.ice_connected && p.srtp.is_some() {
                        let msg = RtpDataMessage {
                            accepted: (!args.is_caller && local_accepted)
                                .then_some(RtpAccepted { id: Some(args.call_id) }),
                            sender_status: Some(RtpSenderStatus {
                                id: Some(args.call_id),
                                video_enabled: Some(video.local_video_enabled),
                                sharing_screen: Some(video.screen_sharing),
                                audio_enabled: Some(!muted),
                            }),
                            receiver_status: Some(RtpReceiverStatus {
                                id: Some(args.call_id),
                                max_bitrate_bps: Some(1_000_000),
                            }),
                            ..Default::default()
                        };
                        send_rtp_data(
                            &sock4, sock6.as_ref(), p.selected_peer, turn_state.as_ref(), turn_tcp.as_ref(), p.srtp.as_mut(), &mut rtp_data_seq, msg,
                        ).await;
                    }
                }

                // Retransmit unacknowledged UDP STUN discovery, UDP TURN Allocate, and CreatePermission
                // so a single lost UDP datagram never breaks reflexive or TURN relay transport.
                if !srflx4_done
                    && srflx4_retries < 4
                    && let Some(ts) = turn_state.as_ref()
                {
                    srflx4_retries += 1;
                    let stun_req = build_stun_binding_request(stun_tx_id);
                    let _ = sock4.send_to(&stun_req, ts.server).await;
                }
                if !srflx6_done
                    && srflx6_retries < 4
                    && let (Some(s6), Some(relay6)) = (sock6.as_ref(), stun6_server)
                {
                    srflx6_retries += 1;
                    let stun_req = build_stun_binding_request(stun6_tx_id);
                    let _ = s6.send_to(&stun_req, relay6).await;
                }
                if let Some(ts) = turn_state.as_mut() {
                    if ts.relayed_addr.is_none()
                        && ts.alloc_unauth_retries < 4
                        && ts.last_alloc_sent.elapsed() >= Duration::from_millis(800)
                    {
                        ts.alloc_unauth_retries += 1;
                        ts.last_alloc_sent = Instant::now();
                        let pkt = if let (Some(realm), Some(nonce)) = (ts.realm.as_deref(), ts.nonce.as_deref()) {
                            build_turn_allocate_auth(
                                ts.alloc_tx_id, &ts.username, realm, nonce, &ts.password,
                            )
                        } else {
                            build_turn_allocate_request(ts.alloc_tx_id)
                        };
                        let _ = send_direct(&sock4, sock6.as_ref(), ts.server, &pkt).await;
                    } else if ts.relayed_addr.is_some()
                        && !ts.pending_perm_addrs.is_empty()
                        && let (Some(realm), Some(nonce)) = (ts.realm.clone(), ts.nonce.clone())
                    {
                        let retry_list: Vec<(IpAddr, SocketAddr)> = ts
                            .pending_perm_addrs
                            .iter_mut()
                            .filter_map(|(ip, (addr, cnt))| {
                                if *cnt < 4 {
                                    *cnt += 1;
                                    Some((*ip, *addr))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for (ip, addr) in retry_list {
                            let tx = random_tx_id();
                            ts.perm_tx_to_ip.insert(tx, ip);
                            let perm = build_turn_create_permission(
                                tx, addr, &ts.username, &realm, &nonce, &ts.password,
                            );
                            let _ = send_direct(&sock4, sock6.as_ref(), ts.server, &perm).await;
                        }
                    }
                }

                // Refresh UDP TURN allocation AND CreatePermission (300s RFC 5766 expiry) every 4 minutes
                if let Some(ts) = turn_state.as_mut()
                    && ts.relayed_addr.is_some()
                    && ts.last_refresh.elapsed() > Duration::from_secs(240)
                    && let (Some(realm), Some(nonce)) = (ts.realm.clone(), ts.nonce.clone())
                {
                    ts.last_refresh = Instant::now();
                    ts.refresh_auth_retries = 0;
                    let ref_pkt = build_turn_refresh(random_tx_id(), &ts.username, &realm, &nonce, &ts.password);
                    let _ = send_direct(&sock4, sock6.as_ref(), ts.server, &ref_pkt).await;
                    let mut refreshed_ips = HashSet::new();
                    for p in peers.values() {
                        if let Some((peer, _)) = p.selected_peer
                            && ts.family_matches(peer)
                            && refreshed_ips.insert(peer.ip())
                        {
                            ts.force_send_permission(&sock4, sock6.as_ref(), peer).await;
                        }
                    }
                    for rc in all_remote_candidates(&peers, &early_ice_cands) {
                        if ts.family_matches(rc) && refreshed_ips.insert(rc.ip()) {
                            ts.force_send_permission(&sock4, sock6.as_ref(), rc).await;
                        }
                    }
                }

                let (ll, rl) = audio_io.as_ref().map_or((0, 0), |io| {
                    (
                        io.buffers.local_level.load(std::sync::atomic::Ordering::Relaxed),
                        io.buffers.remote_level.load(std::sync::atomic::Ordering::Relaxed),
                    )
                });
                emit_state(phase, muted, remote_muted, &video, connected_at_ms, ll, rl, None);
            }
        }

        // Process incoming direct IPv4 / IPv6 UDP packet
        if let Some((n, from_addr, is_v6)) = incoming_udp {
            let pkt = if is_v6 { &udp_buf6[..n] } else { &udp_buf[..n] };
            if is_stun_packet(pkt) {
                if let Some(stun) = parse_stun_message(pkt) {
                    match stun.msg_type {
                        STUN_BINDING_RESPONSE => {
                            let is_v4_srflx = !is_v6
                                && stun.tx_id == stun_tx_id
                                && turn_state.as_ref().is_some_and(|ts| ts.server == from_addr);
                            let is_v6_srflx = is_v6
                                && stun.tx_id == stun6_tx_id
                                && stun6_server == Some(from_addr);
                            if is_v4_srflx {
                                srflx4_done = true;
                            }
                            if is_v6_srflx {
                                srflx6_done = true;
                            }
                            if !args.hide_ip
                                && (is_v4_srflx || is_v6_srflx)
                                && let Some(mapped) = stun.xor_mapped_address
                                && local_cands_sent.insert(mapped)
                            {
                                let cand = ParsedCandidate {
                                    foundation: if is_v6 { "5".into() } else { "2".into() },
                                    component: 1,
                                    addr: mapped,
                                    priority: compute_priority(&CandidateKind::Srflx, if is_v6 { 65533 } else { 65534 }),
                                    kind: CandidateKind::Srflx,
                                };
                                let rel = if is_v6 { local_host_addr6 } else { local_host_addr4 };
                                local_cands.push((cand.clone(), rel));
                                let targets: Vec<Option<u32>> = if let Some(dev) = locked_device_id {
                                    vec![Some(dev)]
                                } else if peers.is_empty() {
                                    vec![None]
                                } else {
                                    peers.keys().copied().map(Some).collect()
                                };
                                for dest in targets {
                                    spawn_local_ice_candidates(
                                        &args.net, &args.creds, &args.peer_sid,
                                        args.call_id, dest, vec![(cand.clone(), rel)],
                                    );
                                }
                            } else if !args.hide_ip
                                && let Some(peer_ctx) = peers.values_mut().find(|p| {
                                    p.pending_ice_txs.contains(&stun.tx_id)
                                        && verify_stun_integrity(pkt, p.remote_pwd.as_bytes())
                                })
                            {
                                take_pending_tx(&mut peer_ctx.pending_ice_txs, &stun.tx_id);
                                let allow_select = match peer_ctx.selected_peer {
                                    None => true,
                                    Some((sel_addr, TransportPath::Direct)) => {
                                        !peer_ctx.ice_connected || sel_addr == from_addr
                                    }
                                    Some((_, _)) => true, // Upgrade Relay -> Direct
                                };
                                if allow_select {
                                    peer_ctx.selected_peer = Some((from_addr, TransportPath::Direct));
                                }
                                if !peer_ctx.ice_connected {
                                    peer_ctx.ice_connected = true;
                                    just_connected_ice = true;
                                    log::info!(
                                        "Signal call {} ICE connected directly to device {} via {from_addr}",
                                        args.call_id, peer_ctx.device_id
                                    );
                                }
                            }
                        }
                        STUN_BINDING_ERROR => {
                            if stun.error_code == Some(487)
                                && let Some(peer_ctx) = peers.values_mut().find(|p| {
                                    p.pending_ice_txs.contains(&stun.tx_id)
                                        && verify_stun_integrity(pkt, p.remote_pwd.as_bytes())
                                })
                            {
                                take_pending_tx(&mut peer_ctx.pending_ice_txs, &stun.tx_id);
                                is_controlling = !is_controlling;
                                log::info!(
                                    "Signal call {} resolved direct STUN 487 Role Conflict: is_controlling={is_controlling}",
                                    args.call_id
                                );
                            }
                        }
                        STUN_BINDING_REQUEST => {
                            if !args.hide_ip
                                && let Some(peer_ufrag) = stun
                                    .username
                                    .as_deref()
                                    .and_then(|u| u.strip_prefix(&expected_stun_user_prefix))
                                && verify_stun_integrity(pkt, args.local_pwd.as_bytes())
                            {
                                match check_ice_role_conflict(
                                    &mut is_controlling,
                                    tie_breaker,
                                    stun.ice_controlling,
                                    stun.ice_controlled,
                                ) {
                                    RoleConflictAction::Send487 => {
                                        let err = build_ice_role_conflict_response(stun.tx_id, &args.local_pwd);
                                        let _ = send_direct(&sock4, sock6.as_ref(), from_addr, &err).await;
                                        continue;
                                    }
                                    RoleConflictAction::SwitchedRole => {
                                        log::info!(
                                            "Signal call {} switched ICE role on direct request: is_controlling={is_controlling}",
                                            args.call_id
                                        );
                                    }
                                    RoleConflictAction::None => {}
                                }
                                let resp = build_ice_binding_response(stun.tx_id, from_addr, &args.local_pwd);
                                let _ = send_direct(&sock4, sock6.as_ref(), from_addr, &resp).await;
                                let target_dev = peers
                                    .values()
                                    .find(|p| !p.remote_ufrag.is_empty() && p.remote_ufrag == peer_ufrag)
                                    .map(|p| p.device_id)
                                    .or_else(|| {
                                        if peers.len() == 1
                                            && peers.values().next().is_some_and(|p| p.remote_ufrag.is_empty())
                                        {
                                            peers.keys().next().copied()
                                        } else {
                                            None
                                        }
                                    });
                                if let Some(dev) = target_dev
                                    && let Some(peer_ctx) = peers.get_mut(&dev)
                                {
                                    if !peer_ctx.candidates.contains(&from_addr) {
                                        peer_ctx.candidates.push(from_addr);
                                    }
                                    if is_controlling {
                                        let nominate = should_nominate_triggered_check(
                                            is_controlling,
                                            peer_ctx.ice_connected,
                                            peer_ctx.received_srtp,
                                            peer_ctx.selected_peer,
                                            from_addr,
                                            TransportPath::Direct,
                                        );
                                        if (nominate || !peer_ctx.ice_connected)
                                            && !peer_ctx.remote_ufrag.is_empty()
                                            && !peer_ctx.remote_pwd.is_empty()
                                        {
                                            let tx = random_tx_id();
                                            record_pending_tx(&mut peer_ctx.pending_ice_txs, tx);
                                            let trig = build_ice_binding_request(
                                                tx,
                                                &peer_ctx.remote_ufrag,
                                                &args.local_ufrag,
                                                &peer_ctx.remote_pwd,
                                                compute_priority(&CandidateKind::Prflx, 65535),
                                                true,
                                                tie_breaker,
                                                nominate,
                                            );
                                            let _ = send_direct(&sock4, sock6.as_ref(), from_addr, &trig).await;
                                        }
                                    } else if stun.use_candidate {
                                        peer_ctx.selected_peer = Some((from_addr, TransportPath::Direct));
                                        if !peer_ctx.ice_connected {
                                            peer_ctx.ice_connected = true;
                                            just_connected_ice = true;
                                            log::info!(
                                                "Signal call {} ICE nominated by device {} at {from_addr}",
                                                args.call_id, dev
                                            );
                                        }
                                    } else if !peer_ctx.ice_connected
                                        && !peer_ctx.remote_ufrag.is_empty()
                                        && !peer_ctx.remote_pwd.is_empty()
                                    {
                                        // Triggered check back to caller's prflx address while awaiting USE-CANDIDATE.
                                        let tx = random_tx_id();
                                        record_pending_tx(&mut peer_ctx.pending_ice_txs, tx);
                                        let trig = build_ice_binding_request(
                                            tx,
                                            &peer_ctx.remote_ufrag,
                                            &args.local_ufrag,
                                            &peer_ctx.remote_pwd,
                                            compute_priority(&CandidateKind::Prflx, 65535),
                                            false,
                                            tie_breaker,
                                            false,
                                        );
                                        let _ = send_direct(&sock4, sock6.as_ref(), from_addr, &trig).await;
                                    }
                                }
                            }
                        }
                        TURN_ALLOCATE_ERROR => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && stun.tx_id == ts.alloc_tx_id
                                && matches!(stun.error_code, Some(401 | 438))
                                && ts.alloc_auth_retries < 3
                                && let (Some(realm), Some(nonce)) = (stun.realm, stun.nonce)
                            {
                                ts.alloc_auth_retries += 1;
                                ts.realm = Some(realm.clone());
                                ts.nonce = Some(nonce.clone());
                                ts.alloc_tx_id = random_tx_id();
                                ts.last_alloc_sent = Instant::now();
                                let auth_req = build_turn_allocate_auth(
                                    ts.alloc_tx_id, &ts.username, &realm, &nonce, &ts.password,
                                );
                                let _ = send_direct(&sock4, sock6.as_ref(), ts.server, &auth_req).await;
                            }
                        }
                        TURN_REFRESH_ERROR | TURN_CREATE_PERMISSION_ERROR => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && matches!(stun.error_code, Some(401 | 438))
                                && ts.refresh_auth_retries < 3
                                && let Some(nonce) = stun.nonce
                            {
                                ts.refresh_auth_retries += 1;
                                if let Some(realm) = stun.realm {
                                    ts.realm = Some(realm);
                                }
                                ts.nonce = Some(nonce.clone());
                                if let Some(realm) = ts.realm.clone() {
                                    let ref_pkt = build_turn_refresh(
                                        random_tx_id(), &ts.username, &realm, &nonce, &ts.password,
                                    );
                                    let _ = send_direct(&sock4, sock6.as_ref(), ts.server, &ref_pkt).await;
                                    for rc in all_remote_candidates(&peers, &early_ice_cands) {
                                        if ts.family_matches(rc) {
                                            ts.force_send_permission(&sock4, sock6.as_ref(), rc).await;
                                        }
                                    }
                                }
                            }
                        }
                        0x0104 => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                            {
                                ts.refresh_auth_retries = 0;
                            }
                        }
                        TURN_CREATE_PERMISSION_RESPONSE => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && let Some(ip) = ts.perm_tx_to_ip.remove(&stun.tx_id)
                            {
                                ts.pending_perm_addrs.remove(&ip);
                                ts.confirmed_perm_ips.insert(ip);
                            }
                        }
                        TURN_ALLOCATE_RESPONSE => {
                            if let Some(ts) = turn_state.as_mut()
                                && from_addr == ts.server
                                && stun.tx_id == ts.alloc_tx_id
                                && let Some(relayed) = stun.xor_relayed_address
                            {
                                ts.relayed_addr = Some(relayed);
                                ts.alloc_auth_retries = 0;
                                ts.refresh_auth_retries = 0;
                                log::info!("Signal call {} UDP TURN relay allocated: {relayed}", args.call_id);
                                if local_cands_sent.insert(relayed) {
                                    let cand = ParsedCandidate {
                                        foundation: "3".into(),
                                        component: 1,
                                        addr: relayed,
                                        priority: compute_priority(&CandidateKind::Relay, 65533),
                                        kind: CandidateKind::Relay,
                                    };
                                    local_cands.push((cand.clone(), local_host_addr4));
                                    let targets: Vec<Option<u32>> = if let Some(dev) = locked_device_id {
                                        vec![Some(dev)]
                                    } else if peers.is_empty() {
                                        vec![None]
                                    } else {
                                        peers.keys().copied().map(Some).collect()
                                    };
                                    for dest in targets {
                                        spawn_local_ice_candidates(
                                            &args.net, &args.creds, &args.peer_sid,
                                            args.call_id, dest, vec![(cand.clone(), local_host_addr4)],
                                        );
                                    }
                                }
                                for rc in all_remote_candidates(&peers, &early_ice_cands) {
                                    ts.ensure_permission(&sock4, sock6.as_ref(), rc).await;
                                }
                            }
                        }
                        TURN_DATA_INDICATION => {
                            if turn_state.as_ref().is_some_and(|ts| ts.server == from_addr)
                                && let (Some(peer), Some(inner)) = (stun.xor_peer_address, stun.data)
                            {
                                incoming_relayed = Some((peer, inner, TransportPath::TurnUdp));
                            }
                        }
                        _ => {}
                    }
                }
            } else if !args.hide_ip && !pkt.is_empty() && (pkt[0] & 0xC0) == 0x80 {
                let was_accepted = remote_accepted;
                if let Some(authed_dev) = dispatch_srtp_to_peers(
                    pkt,
                    from_addr,
                    TransportPath::Direct,
                    &mut peers,
                    locked_device_id,
                    &mut opus_dec,
                    &mut audio_io,
                    &selected_devices,
                    &mut video,
                    &args.mgr,
                    args.call_id,
                    &args.peer_name,
                    &mut phase,
                    &mut remote_accepted,
                    &mut remote_muted,
                    &mut connected_at_ms,
                    muted,
                    &emit_state,
                ) {
                    if let Some(p) = peers.get_mut(&authed_dev) {
                        p.received_srtp = true;
                        if p.selected_peer.is_none() {
                            p.selected_peer = Some((from_addr, TransportPath::Direct));
                        }
                        if !p.ice_connected {
                            p.ice_connected = true;
                            just_connected_ice = true;
                        }
                    }
                    if !was_accepted && remote_accepted && locked_device_id.is_none() {
                        lock_onto_answering_device(
                            authed_dev,
                            args.call_id,
                            &args.net,
                            &args.creds,
                            &args.peer_sid,
                            &sock4,
                            sock6.as_ref(),
                            turn_state.as_ref(),
                            turn_tcp.as_ref(),
                            &mut rtp_data_seq,
                            &mut peers,
                            &mut early_ice_cands,
                            &mut locked_device_id,
                        )
                        .await;
                    }
                }
                if video.needs_remote_pli && video.last_pli_sent.elapsed() >= Duration::from_millis(1200) {
                    video.needs_remote_pli = false;
                    video.last_pli_sent = Instant::now();
                    if let Some(dev) = active_peer_id(&peers, locked_device_id)
                        && let Some(p) = peers.get_mut(&dev)
                    {
                        send_rtcp_keyframe_request(
                            &sock4, sock6.as_ref(), p.selected_peer, turn_state.as_ref(), turn_tcp.as_ref(), p.srtp.as_mut(), &mut video,
                        ).await;
                    }
                }
                if phase == CallPhase::Ended {
                    break;
                }
            }
        }

        // Unified handler for relayed data arriving via EITHER UDP TURN OR TCP/TLS TURN!
        if let Some((peer, inner, relay_path)) = incoming_relayed {
            if is_stun_packet(&inner) {
                if let Some(inner_stun) = parse_stun_message(&inner) {
                    match inner_stun.msg_type {
                        STUN_BINDING_ERROR => {
                            if inner_stun.error_code == Some(487)
                                && let Some(peer_ctx) = peers.values_mut().find(|p| {
                                    p.pending_ice_txs.contains(&inner_stun.tx_id)
                                        && verify_stun_integrity(&inner, p.remote_pwd.as_bytes())
                                })
                            {
                                take_pending_tx(&mut peer_ctx.pending_ice_txs, &inner_stun.tx_id);
                                is_controlling = !is_controlling;
                                log::info!(
                                    "Signal call {} resolved relayed STUN 487 Role Conflict: is_controlling={is_controlling}",
                                    args.call_id
                                );
                            }
                        }
                        STUN_BINDING_REQUEST => {
                            if let Some(peer_ufrag) = inner_stun
                                .username
                                .as_deref()
                                .and_then(|u| u.strip_prefix(&expected_stun_user_prefix))
                                && verify_stun_integrity(&inner, args.local_pwd.as_bytes())
                            {
                                match check_ice_role_conflict(
                                    &mut is_controlling,
                                    tie_breaker,
                                    inner_stun.ice_controlling,
                                    inner_stun.ice_controlled,
                                ) {
                                    RoleConflictAction::Send487 => {
                                        let err = build_ice_role_conflict_response(inner_stun.tx_id, &args.local_pwd);
                                        send_via_path(
                                            &sock4, sock6.as_ref(), peer, relay_path, turn_state.as_ref(), turn_tcp.as_ref(), &err,
                                        ).await;
                                        continue;
                                    }
                                    RoleConflictAction::SwitchedRole => {
                                        log::info!(
                                            "Signal call {} switched ICE role on relayed request: is_controlling={is_controlling}",
                                            args.call_id
                                        );
                                    }
                                    RoleConflictAction::None => {}
                                }
                                let resp = build_ice_binding_response(inner_stun.tx_id, peer, &args.local_pwd);
                                send_via_path(
                                    &sock4, sock6.as_ref(), peer, relay_path, turn_state.as_ref(), turn_tcp.as_ref(), &resp,
                                ).await;
                                let target_dev = peers
                                    .values()
                                    .find(|p| !p.remote_ufrag.is_empty() && p.remote_ufrag == peer_ufrag)
                                    .map(|p| p.device_id)
                                    .or_else(|| {
                                        if peers.len() == 1
                                            && peers.values().next().is_some_and(|p| p.remote_ufrag.is_empty())
                                        {
                                            peers.keys().next().copied()
                                        } else {
                                            None
                                        }
                                    });
                                if let Some(dev) = target_dev
                                    && let Some(peer_ctx) = peers.get_mut(&dev)
                                {
                                    if !peer_ctx.candidates.contains(&peer) {
                                        peer_ctx.candidates.push(peer);
                                    }
                                    if is_controlling {
                                        let nominate = should_nominate_triggered_check(
                                            is_controlling,
                                            peer_ctx.ice_connected,
                                            peer_ctx.received_srtp,
                                            peer_ctx.selected_peer,
                                            peer,
                                            relay_path,
                                        );
                                        if (nominate || !peer_ctx.ice_connected)
                                            && !peer_ctx.remote_ufrag.is_empty()
                                            && !peer_ctx.remote_pwd.is_empty()
                                        {
                                            let tx = random_tx_id();
                                            record_pending_tx(&mut peer_ctx.pending_ice_txs, tx);
                                            let trig = build_ice_binding_request(
                                                tx,
                                                &peer_ctx.remote_ufrag,
                                                &args.local_ufrag,
                                                &peer_ctx.remote_pwd,
                                                compute_priority(&CandidateKind::Relay, 65535),
                                                true,
                                                tie_breaker,
                                                nominate,
                                            );
                                            send_via_path(
                                                &sock4, sock6.as_ref(), peer, relay_path, turn_state.as_ref(), turn_tcp.as_ref(), &trig,
                                            ).await;
                                        }
                                    } else if inner_stun.use_candidate {
                                        peer_ctx.selected_peer = Some((peer, relay_path));
                                        if !peer_ctx.ice_connected {
                                            peer_ctx.ice_connected = true;
                                            just_connected_ice = true;
                                            log::info!(
                                                "Signal call {} ICE nominated via {relay_path:?} from device {} at {peer}",
                                                args.call_id, dev
                                            );
                                        }
                                    } else if !peer_ctx.ice_connected
                                        && !peer_ctx.remote_ufrag.is_empty()
                                        && !peer_ctx.remote_pwd.is_empty()
                                    {
                                        let tx = random_tx_id();
                                        record_pending_tx(&mut peer_ctx.pending_ice_txs, tx);
                                        let trig = build_ice_binding_request(
                                            tx,
                                            &peer_ctx.remote_ufrag,
                                            &args.local_ufrag,
                                            &peer_ctx.remote_pwd,
                                            compute_priority(&CandidateKind::Relay, 65535),
                                            false,
                                            tie_breaker,
                                            false,
                                        );
                                        send_via_path(
                                            &sock4, sock6.as_ref(), peer, relay_path, turn_state.as_ref(), turn_tcp.as_ref(), &trig,
                                        ).await;
                                    }
                                }
                            }
                        }
                        STUN_BINDING_RESPONSE => {
                            if let Some(peer_ctx) = peers.values_mut().find(|p| {
                                p.pending_ice_txs.contains(&inner_stun.tx_id)
                                    && verify_stun_integrity(&inner, p.remote_pwd.as_bytes())
                            }) {
                                take_pending_tx(&mut peer_ctx.pending_ice_txs, &inner_stun.tx_id);
                                if peer_ctx.selected_peer.is_none() {
                                    peer_ctx.selected_peer = Some((peer, relay_path));
                                    if !peer_ctx.ice_connected {
                                        peer_ctx.ice_connected = true;
                                        just_connected_ice = true;
                                        log::info!(
                                            "Signal call {} ICE connected via {relay_path:?} to device {} at {peer}",
                                            args.call_id, peer_ctx.device_id
                                        );
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                let was_accepted = remote_accepted;
                if let Some(authed_dev) = dispatch_srtp_to_peers(
                    &inner,
                    peer,
                    relay_path,
                    &mut peers,
                    locked_device_id,
                    &mut opus_dec,
                    &mut audio_io,
                    &selected_devices,
                    &mut video,
                    &args.mgr,
                    args.call_id,
                    &args.peer_name,
                    &mut phase,
                    &mut remote_accepted,
                    &mut remote_muted,
                    &mut connected_at_ms,
                    muted,
                    &emit_state,
                ) {
                    if let Some(p) = peers.get_mut(&authed_dev) {
                        p.received_srtp = true;
                        if p.selected_peer.is_none() {
                            p.selected_peer = Some((peer, relay_path));
                        }
                        if !p.ice_connected {
                            p.ice_connected = true;
                            just_connected_ice = true;
                        }
                    }
                    if !was_accepted && remote_accepted && locked_device_id.is_none() {
                        lock_onto_answering_device(
                            authed_dev,
                            args.call_id,
                            &args.net,
                            &args.creds,
                            &args.peer_sid,
                            &sock4,
                            sock6.as_ref(),
                            turn_state.as_ref(),
                            turn_tcp.as_ref(),
                            &mut rtp_data_seq,
                            &mut peers,
                            &mut early_ice_cands,
                            &mut locked_device_id,
                        )
                        .await;
                    }
                }
                if video.needs_remote_pli && video.last_pli_sent.elapsed() >= Duration::from_millis(1200) {
                    video.needs_remote_pli = false;
                    video.last_pli_sent = Instant::now();
                    if let Some(dev) = active_peer_id(&peers, locked_device_id)
                        && let Some(p) = peers.get_mut(&dev)
                    {
                        send_rtcp_keyframe_request(
                            &sock4, sock6.as_ref(), p.selected_peer, turn_state.as_ref(), turn_tcp.as_ref(), p.srtp.as_mut(), &mut video,
                        ).await;
                    }
                }
                if phase == CallPhase::Ended {
                    break;
                }
            }
        }

        // Unified post-ICE-connect transition (covers direct IPv4/IPv6, UDP TURN, TCP/TLS TURN, and SRTP paths).
        if just_connected_ice && local_accepted && remote_accepted && phase != CallPhase::Connected {
            phase = CallPhase::Connected;
            connected_at_ms.get_or_insert_with(now_ms);
            video.force_keyframe = true;
            if audio_io.is_none() {
                let io = PipeWireCallAudio::start_with_devices(
                    &args.peer_name,
                    selected_devices.audio_input.as_deref(),
                    selected_devices.audio_output.as_deref(),
                );
                io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                audio_io = Some(io);
            }
            if let Some(dev) = active_peer_id(&peers, locked_device_id)
                && let Some(p) = peers.get_mut(&dev)
            {
                if !args.is_caller {
                    send_rtp_data(
                        &sock4,
                        sock6.as_ref(),
                        p.selected_peer,
                        turn_state.as_ref(),
                        turn_tcp.as_ref(),
                        p.srtp.as_mut(),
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
                    send_rtcp_keyframe_request(
                        &sock4, sock6.as_ref(), p.selected_peer, turn_state.as_ref(), turn_tcp.as_ref(), p.srtp.as_mut(), &mut video,
                    ).await;
                }
            }
            emit_state(phase, muted, remote_muted, &video, connected_at_ms, 0, 0, Some("Connected".into()));
        }
    }

    if let Some((_, h)) = pending_sc_picker.take() {
        h.cancel();
    }
    if let Some(mut io) = audio_io {
        io.stop();
    }
    video.stop();
    args.mgr.clear_if_matches(args.call_id);
}

fn record_pending_tx(pending: &mut VecDeque<[u8; 12]>, tx: [u8; 12]) {
    if pending.len() >= 256 {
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

/// Try authenticating an incoming SRTP/SRTCP packet against the locked device
/// (if locked) or all pre-answering callee devices in parallel (matching address
/// first, then remaining devices). Returns the authenticating `device_id`.
#[allow(clippy::too_many_arguments)]
fn dispatch_srtp_to_peers(
    pkt: &[u8],
    from_addr: SocketAddr,
    path: TransportPath,
    peers: &mut std::collections::HashMap<u32, PeerDeviceCtx>,
    locked_device_id: Option<u32>,
    opus_dec: &mut Option<OpusVoiceDecoder>,
    audio_io: &mut Option<PipeWireCallAudio>,
    selected_devices: &crate::call::devices::SelectedMediaDevices,
    video: &mut VideoSessionState,
    mgr: &Arc<CallManager>,
    call_id: u64,
    peer_name: &str,
    phase: &mut CallPhase,
    remote_accepted: &mut bool,
    remote_muted: &mut bool,
    connected_at_ms: &mut Option<u64>,
    muted: bool,
    emit_state: &impl Fn(CallPhase, bool, bool, &VideoSessionState, Option<u64>, u8, u8, Option<String>),
) -> Option<u32> {
    let order: Vec<u32> = if let Some(dev) = locked_device_id {
        vec![dev]
    } else {
        let mut ids: Vec<u32> = peers.keys().copied().collect();
        ids.sort_by_key(|id| {
            let matched = peers.get(id).is_some_and(|p| p.selected_peer == Some((from_addr, path)));
            (!matched, *id)
        });
        ids
    };

    for dev in order {
        let Some(p) = peers.get_mut(&dev) else { continue };
        if handle_srtp_packet(
            pkt,
            &mut p.srtp,
            opus_dec,
            audio_io,
            selected_devices,
            video,
            mgr,
            call_id,
            peer_name,
            phase,
            remote_accepted,
            remote_muted,
            connected_at_ms,
            muted,
            &mut p.last_remote_rtp_data_ts,
            emit_state,
        ) {
            return Some(dev);
        }
    }
    None
}

/// Returns `true` iff the incoming packet passed SRTP/SRTCP AEAD authentication.
#[allow(clippy::too_many_arguments)]
fn handle_srtp_packet(
    pkt: &[u8],
    srtp: &mut Option<SrtpSession>,
    opus_dec: &mut Option<OpusVoiceDecoder>,
    audio_io: &mut Option<PipeWireCallAudio>,
    selected_devices: &crate::call::devices::SelectedMediaDevices,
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
    let Some(payload) = rtp_payload_slice(&plain_rtp) else {
        return false;
    };
    if payload.is_empty() {
        // RFC 3550 padding-only bandwidth probing packet (valid SRTP, no media payload).
        return true;
    }
    let seq = u16::from_be_bytes([plain_rtp[2], plain_rtp[3]]);
    let ts = u32::from_be_bytes([plain_rtp[4], plain_rtp[5], plain_rtp[6], plain_rtp[7]]);
    let ssrc = u32::from_be_bytes([plain_rtp[8], plain_rtp[9], plain_rtp[10], plain_rtp[11]]);

    if pt == RTP_DATA_PT && ssrc == RTP_DATA_SSRC {
        let Ok(msg) = RtpDataMessage::decode(payload) else {
            return true;
        };
        // Always process lifecycle transitions (Accepted / Hangup) even if reordered
        // behind a newer SenderStatus heartbeat.
        if let Some(acc) = msg.accepted
            && acc.id == Some(call_id)
            && !*remote_accepted
        {
            *remote_accepted = true;
            *phase = CallPhase::Connected;
            connected_at_ms.get_or_insert_with(now_ms);
            video.force_keyframe = true;
            if audio_io.is_none() {
                let io = PipeWireCallAudio::start_with_devices(
                    peer_name,
                    selected_devices.audio_input.as_deref(),
                    selected_devices.audio_output.as_deref(),
                );
                io.buffers.muted.store(muted, std::sync::atomic::Ordering::Relaxed);
                *audio_io = Some(io);
            }
            emit_state(*phase, muted, *remote_muted, video, *connected_at_ms, 0, 0, Some("Connected".into()));
        }
        if let Some(h) = msg.hangup
            && h.id == Some(call_id)
        {
            *phase = CallPhase::Ended;
        }
        // RFC 1982 serial-number arithmetic handles u32 timestamp wraparound safely and
        // gates only mutable state snapshots (sender_status / receiver_status).
        let is_stale_status = last_remote_rtp_data_ts
            .is_some_and(|last| ts != last && ts.wrapping_sub(last) > 0x8000_0000);
        if !is_stale_status {
            if msg.sender_status.is_some() || msg.receiver_status.is_some() {
                *last_remote_rtp_data_ts = Some(ts);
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
        }
    } else if pt == OPUS_PT {
        if *phase == CallPhase::Connected
            && let (Some(dec), Some(io)) = (opus_dec.as_mut(), audio_io.as_ref())
            && let Ok(pcm) = dec.decode(payload)
        {
            io.buffers.push_playback(&pcm);
        }
    } else if pt == VP8_PT || pt == RED_PT {
        if *phase != CallPhase::Connected {
            return true;
        }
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
                        participant_id: 0,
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
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    selected_peer: Option<(SocketAddr, TransportPath)>,
    turn_state: Option<&TurnState>,
    turn_tcp: Option<&TurnTcpClient>,
    srtp: Option<&mut SrtpSession>,
    video: &mut VideoSessionState,
) {
    let (Some((peer, path)), Some(s)) = (selected_peer, srtp) else {
        return;
    };
    let pli = build_rtcp_pli(video.our_video_ssrc, video.peer_video_ssrc);
    if let Ok(enc) = s.send.protect_rtcp(&pli) {
        send_via_path(sock4, sock6, peer, path, turn_state, turn_tcp, &enc).await;
    }
    let fir = build_rtcp_fir(video.our_video_ssrc, video.peer_video_ssrc, video.fir_seq);
    video.fir_seq = video.fir_seq.wrapping_add(1);
    if let Ok(enc) = s.send.protect_rtcp(&fir) {
        send_via_path(sock4, sock6, peer, path, turn_state, turn_tcp, &enc).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_rtp_data(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    selected_peer: Option<(SocketAddr, TransportPath)>,
    turn_state: Option<&TurnState>,
    turn_tcp: Option<&TurnTcpClient>,
    srtp: Option<&mut SrtpSession>,
    seq: &mut u32,
    mut msg: RtpDataMessage,
) {
    let (Some((peer, path)), Some(s)) = (selected_peer, srtp) else {
        return;
    };
    *seq = seq.wrapping_add(1);
    msg.seqnum = Some(u64::from(*seq));
    let payload = msg.encode_to_vec();
    let rtp = build_rtp_packet(RTP_DATA_PT, false, *seq as u16, *seq, RTP_DATA_SSRC, &payload);
    if let Ok(protected) = s.send.protect_rtp(&rtp) {
        send_via_path(sock4, sock6, peer, path, turn_state, turn_tcp, &protected).await;
    }
}

async fn send_direct(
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

async fn send_via_path(
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    peer: SocketAddr,
    path: TransportPath,
    turn_state: Option<&TurnState>,
    turn_tcp: Option<&TurnTcpClient>,
    payload: &[u8],
) {
    match path {
        TransportPath::Direct => {
            let _ = send_direct(sock4, sock6, peer, payload).await;
        }
        TransportPath::TurnUdp => {
            if let Some(ts) = turn_state
                && ts.family_matches(peer)
            {
                let ind = build_turn_send_indication(peer, payload);
                let _ = send_direct(sock4, sock6, ts.server, &ind).await;
            }
        }
        TransportPath::TurnTcp => {
            if let Some(tt) = turn_tcp {
                tt.send_packet(peer, payload);
            }
        }
    }
}

/// Lock an outgoing multi-device call onto the first answering peer device:
/// 1. Send `RtpHangup(HANGUP_ACCEPTED, authed_dev)` over SRTP to all other connected peer devices.
/// 2. Spawn `CallMessage::Hangup(HANGUP_ACCEPTED, authed_dev)` via signaling so the callee's other
///    linked devices stop ringing immediately (matching RingRTC `handle_remotely_accepted_connection`).
#[allow(clippy::too_many_arguments)]
async fn lock_onto_answering_device(
    authed_dev: u32,
    call_id: u64,
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    peer_sid: &str,
    sock4: &UdpSocket,
    sock6: Option<&UdpSocket>,
    turn_state: Option<&TurnState>,
    turn_tcp: Option<&TurnTcpClient>,
    rtp_data_seq: &mut u32,
    peers: &mut HashMap<u32, PeerDeviceCtx>,
    early_ice_cands: &mut HashMap<u32, Vec<SocketAddr>>,
    locked_device_id: &mut Option<u32>,
) {
    for (&dev_id, p) in peers.iter_mut() {
        if dev_id != authed_dev && p.ice_connected {
            send_rtp_data(
                sock4,
                sock6,
                p.selected_peer,
                turn_state,
                turn_tcp,
                p.srtp.as_mut(),
                rtp_data_seq,
                RtpDataMessage {
                    hangup: Some(RtpHangup {
                        id: Some(call_id),
                        r#type: Some(1), // HANGUP_ACCEPTED
                        device_id: Some(authed_dev),
                    }),
                    ..Default::default()
                },
            )
            .await;
        }
    }
    *locked_device_id = Some(authed_dev);
    peers.retain(|&id, _| id == authed_dev);
    early_ice_cands.clear();
    log::info!("Signal call {call_id} locked to answering device {authed_dev}");

    let accepted_hangup = CallMessage {
        hangup: Some(signalservice::call_message::Hangup {
            id: Some(call_id),
            r#type: Some(1), // HANGUP_ACCEPTED
            device_id: Some(authed_dev),
        }),
        ..Default::default()
    };
    let net_c = Arc::clone(net);
    let creds_c = creds.clone();
    let peer_owned = peer_sid.to_owned();
    tokio::spawn(async move {
        if let Err(e) = net_c.send_call_message(&creds_c, &peer_owned, accepted_hangup, false).await {
            log::warn!("failed to send Hangup(HANGUP_ACCEPTED) for call {call_id}: {e}");
        }
    });
}

fn spawn_local_ice_candidates(
    net: &Arc<SignalNet>,
    creds: &AccountCredentials,
    peer_sid: &str,
    call_id: u64,
    dest_device: Option<u32>,
    cands: Vec<(ParsedCandidate, Option<SocketAddr>)>,
) {
    if cands.is_empty() {
        return;
    }
    let ice_update: Vec<signalservice::call_message::IceUpdate> = cands
        .into_iter()
        .map(|(cand, related)| {
            let sdp = cand.to_sdp_line(related);
            let opaque = IceCandidate {
                added_v3: Some(IceCandidateV3 { sdp: Some(sdp) }),
                removed: None,
            }
            .encode_to_vec();
            signalservice::call_message::IceUpdate {
                id: Some(call_id),
                opaque: Some(opaque),
            }
        })
        .collect();
    let msg = CallMessage {
        ice_update,
        destination_device_id: dest_device,
        ..Default::default()
    };
    let net_c = Arc::clone(net);
    let creds_c = creds.clone();
    let peer_owned = peer_sid.to_owned();
    tokio::spawn(async move {
        if let Err(e) = net_c.send_call_message(&creds_c, &peer_owned, msg, false).await {
            log::warn!("failed to send local ICE candidates for call {call_id}: {e}");
        }
    });
}

async fn resolve_first_udp_relay(relays: &[IceRelay], want_ipv6: bool) -> Option<(SocketAddr, &IceRelay)> {
    let matches_family = |a: &SocketAddr| if want_ipv6 { a.is_ipv6() } else { a.is_ipv4() };
    // Pass 0: strictly prefer explicit UDP `turn:` URLs over `stun:`-only URLs so
    // TURN allocation does not stall against a STUN-only endpoint listed first.
    for turn_only in [true, false] {
        for r in relays {
            for url in r.urls_with_ips.iter().chain(r.urls.iter()) {
                if url.starts_with("turns:") {
                    continue;
                }
                let rest = if let Some(s) = url.strip_prefix("turn:") {
                    s
                } else if turn_only {
                    continue;
                } else {
                    url.strip_prefix("stun:").unwrap_or(url)
                };
                if rest.contains("transport=tcp") {
                    continue;
                }
                let host_port = rest.split('?').next().unwrap_or(rest);
                let (host, port) = ice::split_host_port(host_port, 3478);
                if host.is_empty() {
                    continue;
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    let addr = SocketAddr::new(ip, port);
                    if matches_family(&addr) {
                        return Some((addr, r));
                    }
                } else if let Ok(mut resolved) = tokio::net::lookup_host((host.as_str(), port)).await {
                    if let Some(addr) = resolved.find(matches_family) {
                        return Some((addr, r));
                    }
                }
            }
            if !turn_only
                && let Some(host) = r.hostname.as_deref()
                && !host.is_empty()
                && let Ok(mut resolved) = tokio::net::lookup_host((host, 3478)).await
                && let Some(addr) = resolved.find(matches_family)
            {
                return Some((addr, r));
            }
        }
    }
    None
}

/// Non-invasive live calling transport probe (read-only; sends zero Signal messages).
/// Fetches `/v2/calling/relays` and tests STUN reflexive discovery, UDP TURN allocation,
/// and TCP/TLS (`turns:`) TURN allocation against Signal's production calling relays.
pub async fn probe_calling_relays(net: &Arc<SignalNet>) -> String {
    let creds = net.credentials().await;
    let relays = net.fetch_ice_relays(creds.as_ref()).await;
    if relays.is_empty() {
        return "relays=0 srflx=skip udp_turn=skip tcp_turn=skip".into();
    }
    let mut srflx_ok = false;
    let mut udp_turn_ok = false;
    let mut udp_turn_err: Option<u16> = None;

    if let Ok(sock4) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
        && let Some((relay_addr, relay_ref)) = resolve_first_udp_relay(&relays, false).await
    {
        let stun_tx = random_tx_id();
        let mut alloc_tx = random_tx_id();
        let _ = sock4.send_to(&build_stun_binding_request(stun_tx), relay_addr).await;
        let _ = sock4.send_to(&build_turn_allocate_request(alloc_tx), relay_addr).await;

        let mut buf = vec![0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let mut retries = 0u8;
        let mut udp_turn_done = false;
        while tokio::time::Instant::now() < deadline && (!srflx_ok || !udp_turn_done) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok((n, from))) = tokio::time::timeout(rem, sock4.recv_from(&mut buf)).await else {
                break;
            };
            if from != relay_addr {
                continue;
            }
            let Some(stun) = parse_stun_message(&buf[..n]) else { continue };
            match stun.msg_type {
                STUN_BINDING_RESPONSE if stun.tx_id == stun_tx && stun.xor_mapped_address.is_some() => {
                    srflx_ok = true;
                }
                TURN_ALLOCATE_ERROR if stun.tx_id == alloc_tx => {
                    udp_turn_err = stun.error_code;
                    if matches!(stun.error_code, Some(401 | 438))
                        && retries < 2
                        && let (Some(r), Some(nc)) = (stun.realm, stun.nonce)
                    {
                        retries += 1;
                        alloc_tx = random_tx_id();
                        let auth = build_turn_allocate_auth(
                            alloc_tx,
                            &relay_ref.username,
                            &r,
                            &nc,
                            &relay_ref.password,
                        );
                        let _ = sock4.send_to(&auth, relay_addr).await;
                    } else {
                        udp_turn_done = true;
                    }
                }
                TURN_ALLOCATE_RESPONSE if stun.tx_id == alloc_tx && stun.xor_relayed_address.is_some() => {
                    udp_turn_ok = true;
                    udp_turn_done = true;
                    udp_turn_err = None;
                }
                _ => {}
            }
        }
    }

    let tcp_specs = parse_tcp_turn_relays(&relays);
    let mut tcp_turn_ok = false;
    if !tcp_specs.is_empty() {
        let mut client = TurnTcpClient::spawn(tcp_specs.clone());
        if let Ok(Some(TurnTcpInbound::Allocated(_))) =
            tokio::time::timeout(Duration::from_secs(5), client.rx.recv()).await
        {
            tcp_turn_ok = true;
        }
    }

    let udp_str = if udp_turn_ok {
        "ok".to_owned()
    } else if let Some(code) = udp_turn_err {
        format!("err({code})")
    } else {
        "timeout".to_owned()
    };
    format!(
        "relays={} tcp_specs={} srflx={} udp_turn={} tcp_turn={}",
        relays.len(),
        tcp_specs.len(),
        if srflx_ok { "ok" } else { "fail" },
        udp_str,
        if tcp_turn_ok { "ok" } else { "fail" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hangup_filter_ignores_self_accepted_echo_and_secondary_peer_devices() {
        // C1: Callee (device 2) accepts -> caller broadcasts Hangup(HANGUP_ACCEPTED, device_id=2)
        // to all callee devices. Callee MUST ignore the echo targeting its own local_device_id.
        assert!(should_ignore_remote_hangup(false, 2, Some(1), 1, false, 1, Some(2)));

        // Callee MUST honor Hangup(HANGUP_ACCEPTED, device_id=1) (our phone answered elsewhere).
        assert!(!should_ignore_remote_hangup(false, 2, Some(1), 1, false, 1, Some(1)));
        // Callee MUST honor caller normal hangup (device_id=None or caller's device — INCLUDING
        // when caller happens to have the same numeric device_id as local_device_id, H1!).
        assert!(!should_ignore_remote_hangup(false, 2, Some(1), 1, false, 0, None));
        assert!(!should_ignore_remote_hangup(false, 2, Some(1), 1, false, 0, Some(1)));
        assert!(!should_ignore_remote_hangup(false, 2, Some(2), 2, false, 0, Some(2)));
        assert!(!should_ignore_remote_hangup(false, 2, Some(2), 2, false, 2, Some(2)));

        // C4: Outgoing caller locked to peer device 1 MUST ignore Hangup from peer device 2.
        assert!(should_ignore_remote_hangup(true, 2, Some(1), 2, false, 0, Some(2)));
        // Outgoing caller MUST honor Hangup from locked peer device 1.
        assert!(!should_ignore_remote_hangup(true, 2, Some(1), 1, false, 0, Some(1)));
        // Outgoing caller MUST honor self-sync Hangup from our own other device.
        assert!(!should_ignore_remote_hangup(true, 2, Some(1), 3, true, 0, Some(3)));
    }

    #[test]
    fn selective_ice_nomination_and_role_conflict_resolution() {
        let direct1: SocketAddr = "198.51.100.10:50000".parse().unwrap();
        let direct2: SocketAddr = "198.51.100.11:50001".parse().unwrap();
        let relay1: SocketAddr = "203.0.113.20:40000".parse().unwrap();
        let relay2: SocketAddr = "203.0.113.21:40001".parse().unwrap();

        // H4: Controlled peer never nominates.
        assert!(!should_nominate_triggered_check(false, false, false, None, direct1, TransportPath::Direct));
        // Controlling peer nominates before ICE connects.
        assert!(should_nominate_triggered_check(true, false, false, None, relay1, TransportPath::TurnUdp));
        // Controlling peer connected on Relay upgrades to Direct.
        assert!(should_nominate_triggered_check(
            true,
            true,
            true,
            Some((relay1, TransportPath::TurnUdp)),
            direct1,
            TransportPath::Direct,
        ));
        // Controlling peer connected on Direct MUST NOT nominate backup TURN relay!
        assert!(!should_nominate_triggered_check(
            true,
            true,
            false,
            Some((direct1, TransportPath::Direct)),
            relay1,
            TransportPath::TurnUdp,
        ));
        assert!(!should_nominate_triggered_check(
            true,
            true,
            true,
            Some((direct1, TransportPath::Direct)),
            relay2,
            TransportPath::TurnTcp,
        ));
        // Once SRTP flows on Direct, do not re-nominate secondary Direct or keepalive probes.
        assert!(!should_nominate_triggered_check(
            true,
            true,
            true,
            Some((direct1, TransportPath::Direct)),
            direct2,
            TransportPath::Direct,
        ));
        assert!(!should_nominate_triggered_check(
            true,
            true,
            true,
            Some((direct1, TransportPath::Direct)),
            direct1,
            TransportPath::Direct,
        ));
        // Before SRTP flows, re-nominating the selected pair is still allowed.
        assert!(should_nominate_triggered_check(
            true,
            true,
            false,
            Some((direct1, TransportPath::Direct)),
            direct1,
            TransportPath::Direct,
        ));

        // L3: RFC 8445 §7.3.1.1 tie-breaker role conflict resolution.
        let mut controlling = true;
        assert!(matches!(
            check_ice_role_conflict(&mut controlling, 100, Some(50), None),
            RoleConflictAction::Send487
        ));
        assert!(controlling);
        assert!(matches!(
            check_ice_role_conflict(&mut controlling, 100, Some(200), None),
            RoleConflictAction::SwitchedRole
        ));
        assert!(!controlling);
        assert!(matches!(
            check_ice_role_conflict(&mut controlling, 100, None, Some(200)),
            RoleConflictAction::Send487
        ));
        assert!(!controlling);
        assert!(matches!(
            check_ice_role_conflict(&mut controlling, 100, None, Some(50)),
            RoleConflictAction::SwitchedRole
        ));
        assert!(controlling);
    }

    #[test]
    fn early_call_messages_buffer_and_reserving_cancels_cleanly() {
        let mgr = CallManager::new(Arc::new(|_| {}));
        let peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let our = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let call_id = 42u64;

        // C3: Early IceUpdate + self-sync Hangup arriving before Offer are buffered and replayed.
        let cand = ParsedCandidate {
            foundation: "1".into(),
            component: 1,
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5000),
            priority: compute_priority(&CandidateKind::Host, 65535),
            kind: CandidateKind::Host,
        };
        let early_ice = mgr.send_or_return_early(
            call_id,
            peer,
            false,
            our,
            CallCmd::RemoteIce { source_device_id: 1, cands: vec![cand] },
        );
        assert!(early_ice.is_some());
        mgr.buffer_pending_early(call_id, peer, early_ice.unwrap(), true);

        let early_sync = mgr.send_or_return_early(
            call_id,
            our,
            true,
            our,
            CallCmd::RemoteHangup {
                source_device_id: 1,
                is_self_sync: true,
                hangup_type: 1,
                hangup_device_id: Some(1),
            },
        );
        assert!(early_sync.is_some());
        mgr.buffer_pending_early(call_id, our, early_sync.unwrap(), false);

        let (replayed, early_hide_ip) = mgr.take_pending_early(call_id, peer, our);
        assert!(early_hide_ip, "early peer IceUpdate hide_ip decision must survive until Offer");
        assert_eq!(replayed.len(), 2);
        assert!(matches!(replayed[0], CallCmd::RemoteIce { .. }));
        assert!(matches!(replayed[1], CallCmd::RemoteHangup { is_self_sync: true, .. }));
        let (empty, hide_after) = mgr.take_pending_early(call_id, peer, our);
        assert!(empty.is_empty());
        assert!(!hide_after);

        // M5: hangup_call and decline_call must clear ActiveCallSlot::Reserving.
        *mgr.active.lock().unwrap() = Some(ActiveCallSlot::Reserving { call_id: 99 });
        mgr.hangup_call(99).expect("hangup reserving");
        assert!(mgr.active.lock().unwrap().is_none());

        *mgr.active.lock().unwrap() = Some(ActiveCallSlot::Reserving { call_id: 100 });
        mgr.decline_call(100).expect("decline reserving");
        assert!(mgr.active.lock().unwrap().is_none());
    }
}
