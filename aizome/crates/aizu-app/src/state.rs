//! Elm state model and message definitions for Aizu (native Signal client for Aizome).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use aizome_kit::prelude::*;
use aizu_core::NativeCore;
use aizu_keyring::{DiscoveryReport, KeyCandidate, SignalProfile};
use aizu_protocol::{
    CoreEvent, CoreMetrics, InitResult, MediaDeviceKind, MediaDevicesSnapshot, MediaGalleryItem,
    SocketStatusSnapshot, VoicePlaybackState, VoiceRecordingState, WireCallState,
    WireConversation, WireLinkingState, WireMessage, WireSafetyNumber, WireSearchResult,
};

use crate::media::MediaCache;

/// CLI and test launch options.
#[derive(Clone, Debug, Default)]
pub struct LaunchOptions {
    pub demo: bool,
    pub profile: Option<PathBuf>,
    pub choose_keyring: bool,
    pub core_dir: Option<PathBuf>,
    pub offline_only: bool,
    pub open_uri: Option<String>,
    pub isolated_instance: bool,
}

#[derive(Clone, Debug)]
pub enum Phase {
    Discovering,
    ChooseKeyring { error: Option<String> },
    Unlocking { profile_label: String, source_label: String },
    Linking { state: WireLinkingState },
    Ready,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChatFilter {
    #[default]
    All,
    Unread,
    Groups,
    Archived,
}

impl ChatFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Unread, Self::Groups, Self::Archived];

    pub fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::Unread => 1,
            Self::Groups => 2,
            Self::Archived => 3,
        }
    }

    pub fn from_index(i: usize) -> Self {
        match i {
            1 => Self::Unread,
            2 => Self::Groups,
            3 => Self::Archived,
            _ => Self::All,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InspectorTab {
    #[default]
    Info,
    Media,
    Files,
    Links,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsTab {
    #[default]
    Keyring,
    Appearance,
    Shortcuts,
    Diagnostics,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ComposerMode {
    #[default]
    Normal,
    Reply {
        message_id: String,
        author_name: String,
        preview: String,
    },
    Edit {
        message_id: String,
        original_body: String,
        base_revision_ts: u64,
    },
}

#[derive(Clone, Debug)]
pub struct StagedAttachment {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub is_image: bool,
    pub is_temp: bool,
    pub is_voice_note: bool,
    pub duration_ms: Option<u64>,
    pub draft_voice_note_id: Option<String>,
    pub draft_attachment_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SavedDraft {
    pub text: String,
    /// `true` once the user actually viewed/edited this conversation's text composer (or restored
    /// a failed text send). `false` for attachment-only recovery entries (e.g. voice-note drafts
    /// hydrated on boot before conversations load), so clean exit NEVER overwrites an existing
    /// SQLCipher text draft with `""`!
    pub text_touched: bool,
    pub attachments: Vec<StagedAttachment>,
    pub mode: ComposerMode,
    pub mentions: Vec<(String, String)>,
}

impl SavedDraft {
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && self.attachments.is_empty()
            && matches!(self.mode, ComposerMode::Normal)
    }
}

#[derive(Clone, Debug)]
pub enum Overlay {
    None,
    QuickSwitcher { query: String, selected: usize },
    GlobalSearch { query: String, results: Vec<WireSearchResult>, searching: bool },
    Settings { tab: SettingsTab },
    Lightbox {
        message_id: String,
        attachment_index: usize,
        title: String,
        subtitle: String,
        image_key: String,
        file_path: Option<PathBuf>,
    },
    ReactionPicker { message_id: String },
    ConfirmDelete { message_id: String, can_delete_for_everyone: bool },
    NewChat {
        tab: usize,
        dm_query: String,
        group_name: String,
        selected_member_ids: Vec<String>,
        creating: bool,
        error: Option<String>,
    },
    ForwardMessage { message_id: String, query: String },
    CallDevices { devices: MediaDevicesSnapshot },
}

/// Active unlocked session provenance (no raw secret bytes stored in UI state!).
#[derive(Clone, Debug, Default)]
pub struct SessionProvenance {
    pub profile_id: String,
    pub profile_label: String,
    pub profile_path: Option<PathBuf>,
    pub key_source_label: String,
    pub key_source_detail: String,
    pub backup_note: Option<String>,
    pub native_binding_saved: bool,
    pub signal_version: String,
    pub self_id: Option<String>,
    pub self_title: Option<String>,
}

/// All messages driving `AizuApp::update`.
#[derive(Clone, Debug)]
pub enum Msg {
    // Discovery, Keyring & Core lifecycle
    DiscoveryFinished(DiscoveryReport),
    RescanKeyrings,
    SelectProfileCandidate {
        profile_idx: usize,
        candidate_idx: usize,
    },
    UnlockCollection(String),
    UnlockCollectionFinished {
        path: String,
        result: Result<bool, String>,
    },
    BrowseCustomProfile,
    CustomProfilePicked(Vec<PathBuf>),
    StartFreshStandaloneProfile,
    SaveNativeKeyringBinding,
    NativeKeyringSaved(Result<(), String>),
    CoreBootFinished {
        core_gen: u64,
        profile: SignalProfile,
        candidate: KeyCandidate,
        backup_note: Option<String>,
        result: Result<(NativeCore, InitResult), String>,
    },
    CoreEvent {
        core_gen: u64,
        event: CoreEvent,
    },
    CancelLinking,
    StartLinkingNewDevice,
    LinkingStarted(Result<WireLinkingState, String>),
    RefreshMetrics,
    MetricsLoaded(Result<CoreMetrics, String>),

    // Navigation & Sidebar
    SetFilter(ChatFilter),
    SidebarQueryChanged(String),
    SelectConversation(String),
    SelectNextConversation(i32),
    SelectPinnedIndex(usize),
    ConversationsLoaded {
        account_gen: u64,
        result: Result<Vec<WireConversation>, String>,
    },
    ConversationDetailLoaded {
        account_gen: u64,
        result: Result<WireConversation, String>,
    },

    // Timeline & Messages
    MessagesLoaded {
        account_gen: u64,
        conversation_id: String,
        prepend: bool,
        result: Result<(Vec<WireMessage>, bool), String>,
    },
    LoadOlderMessages,
    TimelineEdgesChanged(ScrollEdges),
    JumpToBottom,
    ClearHighlight,
    InChatSearchToggle,
    InChatSearchChanged(String),
    InChatSearchLoaded {
        account_gen: u64,
        conversation_id: String,
        query: String,
        result: Result<Vec<WireSearchResult>, String>,
    },
    JumpToMessage {
        conversation_id: String,
        message_id: String,
    },

    // Composer & Message Actions
    ComposerEdit(EditorAction),
    ComposerSubmit,
    ComposerEscape,
    ComposerUpWhenEmpty,
    ComposerPasteNonText,
    ClipboardImageReady(Option<(u64, String, PathBuf, String, u64)>),
    MessageSent {
        account_gen: u64,
        conversation_id: String,
        submission_id: Option<String>,
        failed_submit_id: Option<u64>,
        failed_draft: Option<SavedDraft>,
        result: Result<Option<WireMessage>, String>,
    },
    EditCompleted {
        account_gen: u64,
        conversation_id: String,
        message_id: String,
        original_body: String,
        base_revision_ts: u64,
        attempted_body: String,
        attempted_mentions: Vec<(String, String)>,
        result: Result<Option<String>, String>,
    },
    StartReply(String),
    StartEdit(String),
    CancelComposerMode,
    ToggleEmojiPopover,
    InsertEmoji(String),
    PickAttachments,
    AttachmentsPicked(Vec<PathBuf>),
    RemoveStagedAttachment(usize),
    DropFiles(Vec<PathBuf>),
    CopyMessageText(String),
    CopyLink(String),
    ToggleReaction {
        message_id: String,
        emoji: String,
        remove: bool,
    },
    OpenReactionPicker(String),
    RequestDeleteMessage {
        message_id: String,
        can_delete_for_everyone: bool,
    },
    ConfirmDeleteMessage {
        message_id: String,
        for_everyone: bool,
    },
    RetryMessage(String),
    ActionCompleted(Result<(), String>),

    // Conversation Settings & Inspector
    ToggleInspector,
    SetInspectorTab(InspectorTab),
    TogglePin(String),
    ToggleArchive(String),
    ToggleMarkUnread(String),
    SetMute {
        conversation_id: String,
        mute_until: u64,
    },
    SetExpireTimer {
        conversation_id: String,
        secs: u64,
    },
    LoadSafetyNumber(String),
    SafetyNumberLoaded {
        account_gen: u64,
        conversation_id: String,
        result: Result<WireSafetyNumber, String>,
    },
    SetVerified {
        conversation_id: String,
        expected_safety_number: String,
        verified: bool,
    },
    VerifiedToggled {
        account_gen: u64,
        conversation_id: String,
        result: Result<bool, String>,
    },
    GalleryLoaded {
        account_gen: u64,
        conversation_id: String,
        tab: InspectorTab,
        result: Result<Vec<MediaGalleryItem>, String>,
    },

    // Media & Attachments
    MediaDecoded {
        account_gen: u64,
        key: String,
        result: Result<Image, String>,
    },
    OpenAttachment {
        message_id: String,
        attachment_index: usize,
    },
    SaveAttachment {
        message_id: String,
        attachment_index: usize,
        suggested_name: String,
    },
    SaveAttachmentPathPicked {
        message_id: String,
        attachment_index: usize,
        dest: Option<PathBuf>,
    },
    AttachmentResolvedForOpen {
        account_gen: u64,
        message_id: String,
        attachment_index: usize,
        title: String,
        subtitle: String,
        is_image: bool,
        result: Result<PathBuf, String>,
    },
    OpenExternalUrl(String),
    OpenLocalFile(PathBuf),

    // 1:1 & Group Voice & Video Calls
    StartAudioCall(String),
    StartVideoCall(String),
    CallStarted {
        account_gen: u64,
        result: Result<WireCallState, String>,
    },
    AcceptCall {
        call_id: u64,
        with_video: bool,
    },
    DeclineCall(u64),
    HangupCall(u64),
    ToggleCallMute,
    ToggleCallVideo,
    ToggleCallScreenShare,
    OpenCallDevices,
    MediaDevicesLoaded(Result<MediaDevicesSnapshot, String>),
    SelectMediaDevice {
        kind: MediaDeviceKind,
        device_id: Option<String>,
    },
    ToggleVideoCallExpanded,
    DemoCallConnected(u64),

    // New Chat, Group Management, Mentions, Spoilers, Forwarding, Message Requests, Voice Notes
    OpenNewChat,
    NewChatTab(usize),
    NewChatDmQueryChanged(String),
    NewChatGroupNameChanged(String),
    NewChatToggleMember(String),
    NewChatSubmit,
    NewChatCreated {
        account_gen: u64,
        result: Result<WireConversation, String>,
    },
    OpenForwardMessage(String),
    ForwardQueryChanged(String),
    ConfirmForwardMessage {
        message_id: String,
        target_conversation_id: String,
    },
    InsertMention {
        display_name: String,
        aci: String,
    },
    RevealSpoiler(String),
    RespondMessageRequest {
        conversation_id: String,
        action: String,
    },
    StartGroupRename,
    GroupRenameChanged(String),
    CommitGroupRename(String),
    CancelGroupRename,
    LeaveGroup(String),
    StartVoiceRecording,
    VoiceRecordingStarted {
        recording_id: u64,
        result: Result<(), String>,
    },
    FinishVoiceRecording,
    CancelVoiceRecording,
    ToggleVoicePlayback {
        message_id: String,
        attachment_index: usize,
    },
    StopVoicePlayback,

    // Overlays, Menus & Desktop Integration
    OpenQuickSwitcher,
    QuickSwitcherQuery(String),
    QuickSwitcherMove(i32),
    QuickSwitcherConfirm,
    OpenGlobalSearch,
    GlobalSearchQuery(String),
    GlobalSearchLoaded {
        account_gen: u64,
        query: String,
        result: Result<Vec<WireSearchResult>, String>,
    },
    OpenSettings(SettingsTab),
    OpenKeyringChooser,
    CloseOverlay,
    ToggleTheme,
    DismissBanner,
    ExternalActivation(String),
    QuitRequested,
}

/// Complete client state.
pub struct AizuState {
    pub options: LaunchOptions,
    pub main_window: Option<WindowKey>,
    pub phase: Phase,
    pub discovery: Option<DiscoveryReport>,
    pub selected_profile_idx: usize,
    pub active_key_for_save: Option<aizu_keyring::os_crypt::SecretHexKey>,
    pub provenance: SessionProvenance,

    pub core: Option<NativeCore>,
    pub core_gen: u64,
    pub account_gen: u64,
    pub socket_status: SocketStatusSnapshot,
    pub core_metrics: Option<CoreMetrics>,
    pub active_call: Option<WireCallState>,
    pub call_starting: bool,
    pub ended_call_ids: HashSet<u64>,
    pub remote_video_frame: Option<Image>,
    pub local_video_frame: Option<Image>,
    pub participant_video_frames: HashMap<u32, Image>,
    pub active_group_calls: HashMap<String, String>,
    pub video_call_expanded: bool,

    pub conversations: Vec<WireConversation>,
    pub filter: ChatFilter,
    pub sidebar_query: String,
    pub active_conversation_id: Option<String>,
    pub messages: HashMap<String, Vec<WireMessage>>,
    pub has_more_older: HashMap<String, bool>,
    pub loading_older: bool,

    pub snap_bottom_token: u64,
    pub prepend_token: u64,
    pub scroll_edges: ScrollEdges,
    pub unseen_while_scrolled_up: u32,
    pub highlighted_message_id: Option<String>,

    pub in_chat_search_open: bool,
    pub in_chat_query: String,
    pub in_chat_results: Vec<WireSearchResult>,

    pub composer: EditorContent,
    pub drafts: HashMap<String, SavedDraft>,
    /// Superseded `aizu_pending_submissions.id` rows whose atomic restore-to-draft failed (e.g.
    /// disk full), cleared inside the next successful draft write or resubmit savepoint so a
    /// resend can NEVER resurrect an older caption!
    pub stale_submission_ids: HashMap<String, Vec<String>>,
    /// Failed edit buffers preserved per conversation
    /// (`(message_id, original_body, attempted_body, attempted_mentions)`)
    /// so an offline or transient edit error never discards the user's replacement text or mentions!
    pub pending_failed_edits:
        HashMap<String, (String, String, u64, String, Vec<(String, String)>)>,
    pub active_mentions: Vec<(String, String)>,
    pub revealed_spoilers: HashSet<String>,
    pub voice_recording: VoiceRecordingState,
    pub voice_recording_conversation_id: Option<String>,
    pub voice_recording_id: Option<u64>,
    pub voice_playback: Option<VoicePlaybackState>,
    pub media_devices: Option<MediaDevicesSnapshot>,
    pub group_rename_draft: Option<String>,
    pub composer_mode: ComposerMode,
    pub staged_attachments: Vec<StagedAttachment>,
    /// Number of in-flight asynchronous clipboard image reads (`Msg::ComposerPasteNonText`)
    /// so linking cannot drop an image whose paste read is still completing (Round 20 M7).
    pub pending_clipboard_pastes: usize,
    pub emoji_popover_open: bool,
    pub last_typing_sent: Option<Instant>,

    pub inspector_open: bool,
    pub inspector_tab: InspectorTab,
    pub safety_number: Option<WireSafetyNumber>,
    pub gallery_items: Vec<MediaGalleryItem>,

    pub overlay: Overlay,
    pub status_banner: Option<(String, bool)>,
    pub media_cache: MediaCache,
    pub window_focused: bool,
    pub sidebar_width: f64,
    pub demo_next_msg_id: u64,
}

impl AizuState {
    pub fn new(options: LaunchOptions) -> Self {
        Self {
            options,
            main_window: None,
            phase: Phase::Discovering,
            discovery: None,
            selected_profile_idx: 0,
            active_key_for_save: None,
            provenance: SessionProvenance::default(),
            core: None,
            core_gen: 0,
            account_gen: 0,
            socket_status: SocketStatusSnapshot::default(),
            core_metrics: None,
            active_call: None,
            call_starting: false,
            ended_call_ids: HashSet::new(),
            remote_video_frame: None,
            local_video_frame: None,
            participant_video_frames: HashMap::new(),
            active_group_calls: HashMap::new(),
            video_call_expanded: false,
            conversations: Vec::new(),
            filter: ChatFilter::All,
            sidebar_query: String::new(),
            active_conversation_id: None,
            messages: HashMap::new(),
            has_more_older: HashMap::new(),
            loading_older: false,
            snap_bottom_token: 1,
            prepend_token: 0,
            scroll_edges: ScrollEdges { at_bottom: true, near_top: false, overflow_y: false },
            unseen_while_scrolled_up: 0,
            highlighted_message_id: None,
            in_chat_search_open: false,
            in_chat_query: String::new(),
            in_chat_results: Vec::new(),
            composer: EditorContent::new(""),
            drafts: HashMap::new(),
            stale_submission_ids: HashMap::new(),
            pending_failed_edits: HashMap::new(),
            active_mentions: Vec::new(),
            revealed_spoilers: HashSet::new(),
            voice_recording: VoiceRecordingState::default(),
            voice_recording_conversation_id: None,
            voice_recording_id: None,
            voice_playback: None,
            media_devices: None,
            group_rename_draft: None,
            composer_mode: ComposerMode::Normal,
            staged_attachments: Vec::new(),
            pending_clipboard_pastes: 0,
            emoji_popover_open: false,
            last_typing_sent: None,
            inspector_open: false,
            inspector_tab: InspectorTab::Info,
            safety_number: None,
            gallery_items: Vec::new(),
            overlay: Overlay::None,
            status_banner: None,
            media_cache: MediaCache::new(192),
            window_focused: true,
            sidebar_width: 284.0,
            demo_next_msg_id: 1000,
        }
    }

    pub fn active_conversation(&self) -> Option<&WireConversation> {
        let id = self.active_conversation_id.as_deref()?;
        self.conversations.iter().find(|c| c.id == id)
    }

    pub fn active_messages(&self) -> &[WireMessage] {
        self.active_conversation_id.as_deref().and_then(|id| self.messages.get(id)).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn total_unread(&self) -> u32 {
        self.conversations
            .iter()
            .filter(|c| !c.is_archived && !c.is_muted)
            .map(|c| if c.unread_count > 0 { c.unread_count } else { u32::from(c.marked_unread) })
            .sum()
    }

    /// Filtered and sorted conversations matching the active tab and search query.
    pub fn visible_conversations(&self) -> Vec<&WireConversation> {
        let q = self.sidebar_query.trim().to_ascii_lowercase();
        let mut out: Vec<&WireConversation> = self
            .conversations
            .iter()
            .filter(|c| {
                let filter_ok = match self.filter {
                    ChatFilter::All => !c.is_archived,
                    ChatFilter::Unread => !c.is_archived && c.has_unread(),
                    ChatFilter::Groups => !c.is_archived && c.kind == aizu_protocol::ConversationKind::Group,
                    ChatFilter::Archived => c.is_archived,
                };
                if !filter_ok {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                c.title.to_ascii_lowercase().contains(&q)
                    || c.username.as_deref().is_some_and(|u| u.to_ascii_lowercase().contains(&q))
                    || c.e164.as_deref().is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                    || c.last_message.as_deref().is_some_and(|m| m.to_ascii_lowercase().contains(&q))
            })
            .collect();

        out.sort_by(|a, b| {
            b.is_pinned
                .cmp(&a.is_pinned)
                .then_with(|| b.sort_timestamp().cmp(&a.sort_timestamp()))
                .then_with(|| a.title.cmp(&b.title))
        });
        out
    }

    /// Fuzzy/substring matches for the `❖K` Quick Switcher.
    pub fn quick_switcher_matches(&self, query: &str) -> Vec<&WireConversation> {
        let q = query.trim().to_ascii_lowercase();
        let mut list: Vec<&WireConversation> = self
            .conversations
            .iter()
            .filter(|c| {
                if q.is_empty() {
                    return !c.is_archived;
                }
                c.title.to_ascii_lowercase().contains(&q)
                    || c.username.as_deref().is_some_and(|u| u.to_ascii_lowercase().contains(&q))
                    || c.e164.as_deref().is_some_and(|e| e.to_ascii_lowercase().contains(&q))
            })
            .collect();
        list.sort_by(|a, b| {
            let a_prefix = !q.is_empty() && a.title.to_ascii_lowercase().starts_with(&q);
            let b_prefix = !q.is_empty() && b.title.to_ascii_lowercase().starts_with(&q);
            b_prefix
                .cmp(&a_prefix)
                .then_with(|| b.has_unread().cmp(&a.has_unread()))
                .then_with(|| b.is_pinned.cmp(&a.is_pinned))
                .then_with(|| b.sort_timestamp().cmp(&a.sort_timestamp()))
        });
        list.truncate(12);
        list
    }
}
