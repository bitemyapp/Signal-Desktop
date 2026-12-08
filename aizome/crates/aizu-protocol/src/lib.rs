//! Typed Signal UI models, events, and error types shared between `aizu-core` and `aizu-app`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error in Signal core: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database key rejected ({code}): {message}")]
    BadDatabaseKey { code: String, message: String },
    #[error("Signal core error ({code}): {message}")]
    Rpc { code: String, message: String },
    #[error("Signal core timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("Signal core is not initialized")]
    Disconnected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConversationKind {
    Private,
    Group,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGroupMember {
    pub id: String,
    pub name: String,
    pub role: String,
    #[serde(default)]
    pub aci: Option<String>,
    #[serde(default)]
    pub e164: Option<String>,
    #[serde(default = "default_color")]
    pub color: String,
    #[serde(default)]
    pub avatar_path: Option<String>,
}

fn default_color() -> String {
    "ultramarine".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireConversation {
    pub id: String,
    pub kind: ConversationKind,
    pub title: String,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub e164: Option<String>,
    #[serde(default)]
    pub aci: Option<String>,
    #[serde(default = "default_color")]
    pub color: String,
    #[serde(default)]
    pub avatar_path: Option<String>,
    #[serde(default)]
    pub avatar_key: Option<String>,
    #[serde(default)]
    pub avatar_size: Option<u64>,
    #[serde(default)]
    pub avatar_version: Option<u32>,
    #[serde(default)]
    pub unread_count: u32,
    #[serde(default)]
    pub marked_unread: bool,
    #[serde(default)]
    pub is_pinned: bool,
    #[serde(default)]
    pub is_archived: bool,
    #[serde(default)]
    pub is_muted: bool,
    #[serde(default)]
    pub mute_expires_at: Option<u64>,
    #[serde(default)]
    pub is_blocked: bool,
    #[serde(default)]
    pub is_verified: bool,
    #[serde(default)]
    pub is_note_to_self: bool,
    #[serde(default)]
    pub is_message_request: bool,
    #[serde(default)]
    pub expire_timer: u64,
    #[serde(default)]
    pub last_message: Option<String>,
    #[serde(default)]
    pub last_message_timestamp: Option<u64>,
    #[serde(default)]
    pub last_message_status: Option<String>,
    #[serde(default)]
    pub last_message_author: Option<String>,
    #[serde(default)]
    pub draft: Option<String>,
    #[serde(default)]
    pub draft_timestamp: Option<u64>,
    #[serde(default)]
    pub draft_mentions: Vec<(String, String)>,
    #[serde(default)]
    pub active_at: Option<u64>,
    #[serde(default)]
    pub member_count: u32,
    #[serde(default)]
    pub about: Option<String>,
    #[serde(default)]
    pub about_emoji: Option<String>,
    #[serde(default)]
    pub members: Option<Vec<WireGroupMember>>,
    #[serde(default)]
    pub typing_users: Vec<String>,
}

impl WireConversation {
    pub fn sort_timestamp(&self) -> u64 {
        self.active_at.or(self.last_message_timestamp).unwrap_or(0)
    }

    pub fn has_unread(&self) -> bool {
        self.unread_count > 0 || self.marked_unread
    }

    pub fn initials(&self) -> String {
        let mut out = String::new();
        for part in self.title.split_whitespace().take(2) {
            if let Some(ch) = part.chars().next() {
                for up in ch.to_uppercase() {
                    out.push(up);
                }
            }
        }
        if out.is_empty() { "?".to_owned() } else { out }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireAttachment {
    pub index: usize,
    pub content_type: String,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub caption: Option<String>,
    #[serde(default)]
    pub is_voice_note: bool,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub thumbnail_path: Option<String>,
    #[serde(default)]
    pub local_key: Option<String>,
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub pending: bool,
    #[serde(default)]
    pub blur_hash: Option<String>,
}

impl WireAttachment {
    pub fn is_image(&self) -> bool {
        self.content_type.starts_with("image/")
    }

    pub fn is_video(&self) -> bool {
        self.content_type.starts_with("video/")
    }

    pub fn is_audio(&self) -> bool {
        self.is_voice_note || self.content_type.starts_with("audio/")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireReaction {
    pub emoji: String,
    pub from_id: String,
    pub from_name: String,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub is_me: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireQuote {
    pub id: u64,
    pub author_id: String,
    pub author_name: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub has_attachment: bool,
    #[serde(default)]
    pub referenced_message_not_found: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyRangeKind {
    Bold,
    Italic,
    Strikethrough,
    Monospace,
    Spoiler,
    Mention,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireBodyRange {
    /// Start offset in UTF-16 code units (matching Signal's `BodyRange` wire format).
    pub start: u32,
    /// Length in UTF-16 code units.
    pub length: u32,
    pub kind: BodyRangeKind,
    #[serde(default)]
    pub mention_aci: Option<String>,
    #[serde(default)]
    pub mention_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireLinkPreview {
    pub url: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub has_image: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MessageKind {
    Incoming,
    Outgoing,
    GroupV2Change,
    CallHistory,
    ProfileChange,
    Keychange,
    VerifiedChange,
    TimerNotification,
    System,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MessageStatus {
    Sending,
    Sent,
    Delivered,
    Read,
    Viewed,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireMessage {
    pub id: String,
    pub conversation_id: String,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub received_at: u64,
    #[serde(default)]
    pub server_timestamp: Option<u64>,
    pub kind: MessageKind,
    pub author_id: String,
    pub author_name: String,
    #[serde(default = "default_color")]
    pub author_color: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub body_incomplete: bool,
    #[serde(default)]
    pub body_ranges: Vec<WireBodyRange>,
    #[serde(default)]
    pub is_edited: bool,
    #[serde(default)]
    pub edit_timestamp: Option<u64>,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub is_view_once: bool,
    #[serde(default)]
    pub expire_timer: u64,
    #[serde(default)]
    pub expiration_start_timestamp: Option<u64>,
    #[serde(default)]
    pub status: Option<MessageStatus>,
    #[serde(default)]
    pub error_text: Option<String>,
    #[serde(default)]
    pub quote: Option<WireQuote>,
    #[serde(default)]
    pub reactions: Vec<WireReaction>,
    #[serde(default)]
    pub attachments: Vec<WireAttachment>,
    #[serde(default)]
    pub link_previews: Vec<WireLinkPreview>,
    #[serde(default)]
    pub sticker_emoji: Option<String>,
    #[serde(default)]
    pub is_sticker: bool,
    #[serde(default)]
    pub has_story_reply: bool,
}

impl WireMessage {
    pub fn is_system(&self) -> bool {
        !matches!(self.kind, MessageKind::Incoming | MessageKind::Outgoing)
    }

    pub fn is_outgoing(&self) -> bool {
        matches!(self.kind, MessageKind::Outgoing)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireSearchResult {
    pub message: WireMessage,
    pub conversation_title: String,
    #[serde(default)]
    pub snippet: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireSafetyNumber {
    pub conversation_id: String,
    pub number: String,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireLinkingState {
    pub step: String,
    #[serde(default)]
    pub qr_code_uri: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketInfo {
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketStatusSnapshot {
    #[serde(default)]
    pub authenticated: SocketInfo,
    #[serde(default)]
    pub unauthenticated: SocketInfo,
}

impl SocketStatusSnapshot {
    pub fn is_connected(&self) -> bool {
        self.authenticated.status.eq_ignore_ascii_case("OPEN")
            || self.authenticated.status.eq_ignore_ascii_case("CONNECTED")
    }

    pub fn display_label(&self) -> &'static str {
        match self.authenticated.status.to_ascii_uppercase().as_str() {
            "OPEN" | "CONNECTED" => "Connected",
            "CONNECTING" => "Connecting…",
            "CLOSING" => "Reconnecting…",
            "CLOSED" | "" => "Offline",
            _ => "Syncing…",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitResult {
    pub status: String,
    pub signal_version: String,
    #[serde(default)]
    pub self_id: Option<String>,
    #[serde(default)]
    pub self_aci: Option<String>,
    #[serde(default)]
    pub self_title: Option<String>,
    #[serde(default)]
    pub conversation_count: usize,
    #[serde(default)]
    pub socket_status: SocketStatusSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedMedia {
    #[serde(default)]
    pub pending: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaGalleryItem {
    pub message_id: String,
    pub timestamp: u64,
    pub author_name: String,
    #[serde(default)]
    pub attachment: Option<WireAttachment>,
    #[serde(default)]
    pub link: Option<WireLinkPreview>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationEvent {
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub silent: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreMetrics {
    pub pid: u32,
    pub rss_bytes: u64,
    pub heap_used_bytes: u64,
    pub uptime_secs: f64,
}

/// Lifecycle state of a 1:1 Signal voice call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallPhase {
    OutgoingRinging,
    IncomingRinging,
    Connecting,
    Connected,
    Reconnecting,
    Ended,
}

/// Participant state in a Signal SFU group call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireCallParticipant {
    pub demux_id: u32,
    #[serde(default)]
    pub service_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub audio_muted: bool,
    #[serde(default)]
    pub video_enabled: bool,
    #[serde(default)]
    pub is_speaking: bool,
    #[serde(default)]
    pub is_self: bool,
}

/// Snapshot of the active 1:1 or group Signal voice/video call surfaced to the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireCallState {
    pub call_id: u64,
    pub conversation_id: String,
    pub peer_name: String,
    pub peer_id: String,
    pub phase: CallPhase,
    pub is_outgoing: bool,
    #[serde(default)]
    pub is_group_call: bool,
    #[serde(default)]
    pub is_video_call: bool,
    pub muted: bool,
    pub remote_muted: bool,
    #[serde(default)]
    pub local_video_enabled: bool,
    #[serde(default)]
    pub remote_video_enabled: bool,
    #[serde(default)]
    pub camera_available: bool,
    #[serde(default)]
    pub screen_sharing: bool,
    #[serde(default)]
    pub connected_at_ms: Option<u64>,
    #[serde(default)]
    pub local_level: u8,
    #[serde(default)]
    pub remote_level: u8,
    #[serde(default)]
    pub status_detail: Option<String>,
    #[serde(default)]
    pub era_id: Option<String>,
    #[serde(default)]
    pub participants: Vec<WireCallParticipant>,
}

/// Decoded or captured video frame ready for zero-copy `aizome-kit` blitting.
/// Pixels are opaque premultiplied RGBA (`alpha == 255`), `width * height * 4` bytes.
#[derive(Clone)]
pub struct WireVideoFrame {
    pub call_id: u64,
    pub is_local: bool,
    /// `0` for 1:1 remote peer or local self-view; remote participant `demux_id` for group calls.
    pub participant_id: u32,
    pub width: u32,
    pub height: u32,
    pub rgba: std::sync::Arc<[u8]>,
}

impl std::fmt::Debug for WireVideoFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireVideoFrame")
            .field("call_id", &self.call_id)
            .field("is_local", &self.is_local)
            .field("participant_id", &self.participant_id)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes", &self.rgba.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaDeviceKind {
    AudioInput,
    AudioOutput,
    VideoInput,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaDeviceInfo {
    pub id: String,
    pub name: String,
    pub kind: MediaDeviceKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaDevicesSnapshot {
    pub audio_inputs: Vec<MediaDeviceInfo>,
    pub audio_outputs: Vec<MediaDeviceInfo>,
    pub video_inputs: Vec<MediaDeviceInfo>,
    pub selected_audio_input: Option<String>,
    pub selected_audio_output: Option<String>,
    pub selected_video_input: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireDraftVoiceNote {
    pub id: String,
    pub conversation_id: String,
    pub duration_ms: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireDraftAttachment {
    pub id: String,
    pub conversation_id: String,
    pub file_name: String,
    pub content_type: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceRecordingState {
    #[serde(default)]
    pub recording_id: u64,
    pub active: bool,
    pub duration_ms: u64,
    pub levels: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoicePlaybackState {
    pub message_id: String,
    pub attachment_index: usize,
    pub playing: bool,
    pub position_ms: u64,
    pub duration_ms: u64,
}

/// Real-time push events emitted by the Signal core to the UI.
#[derive(Clone, Debug)]
pub enum CoreEvent {
    SocketStatus(SocketStatusSnapshot),
    ConversationsUpdated(Vec<WireConversation>),
    MessageAdded(WireMessage),
    MessageUpdated(WireMessage),
    MessageRemoved { id: String, conversation_id: String },
    Notification(NotificationEvent),
    BadgeCount(u32),
    LinkingState(WireLinkingState),
    /// Emitted synchronously on QR relink BEFORE Account B's conversations arrive so the UI
    /// immediately clears Account A's cached conversations, open chat, drafts, and media!
    AccountSwitched,
    CallStateChanged(Option<WireCallState>),
    /// Coalesced notification that a fresh overwrite-latest video frame is ready
    /// to fetch via `NativeCore::take_call_video_frame(is_local, participant_id)`.
    CallVideoFrameReady { call_id: u64, is_local: bool, participant_id: u32 },
    /// Signals that a Group v2 conversation has an active (or ended) group call.
    GroupCallActive { conversation_id: String, era_id: Option<String> },
    VoiceRecordingState(VoiceRecordingState),
    /// Emitted when a mid-recording PipeWire failure occurs after capturing audio; the captured
    /// audio has already been encoded and saved durably in SQLCipher (`aizu_draft_voice_notes`).
    VoiceRecordingRecovered { recording_id: u64, draft: WireDraftVoiceNote, error: String },
    VoicePlaybackState(Option<VoicePlaybackState>),
    CoreError(String),
    Exited(Option<i32>),
}
