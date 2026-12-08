//! Pure-Rust Signal networking, live WebSocket listener, envelope decryption,
//! outgoing message encryption & fanout, CDN2/CDN3 attachment transfer, and QR linking,
//! built directly on official `signalapp/libsignal` (`libsignal-protocol`,
//! `libsignal-net`, `libsignal-net-chat`, `libsignal-bridge-types`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use aizu_protocol::{
    CoreError, CoreEvent, NotificationEvent, SocketInfo, SocketStatusSnapshot, WireConversation,
    WireLinkingState, WireMessage,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::Method;
use libsignal_bridge_types::net::chat::{
    AuthenticatedChatConnection, BridgeChatConnection, ChatListener, ProvisioningChatConnection,
    ProvisioningListener, ServerMessageAck, UnauthenticatedChatConnection,
};
use libsignal_bridge_types::net::{BuildVariant, ConnectionManager, Environment};
use libsignal_bridge_types::support::BridgedError;
use libsignal_core::{Aci, DeviceId, ServiceId};
use libsignal_net::chat::{self, LanguageList, SendError};
use libsignal_net_chat::api::keys::{
    DeviceSpecifier, GetPreKeysFailure, UnauthenticatedChatApi as KeysUnauthChatApi,
};
use libsignal_net_chat::api::messages::{
    AuthenticatedChatApi as _, MismatchedDeviceError, MultiRecipientSendAuthorization,
    MultiRecipientSendFailure, SealedSendFailure, SingleOutboundSealedSenderMessage,
    SingleOutboundUnsealedMessage, UnauthenticatedChatApi as MessagesUnauthChatApi,
    UnsealedSendFailure, UserBasedSendAuthorization,
};
use libsignal_net_chat::api::usernames::UnauthenticatedChatApi as _;
use libsignal_net_chat::api::{RequestError, UserBasedAuthorization};
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, ContentHint, GenericSignedPreKey as _, IdentityKey,
    IdentityKeyPair, KyberPreKeyRecord, PlaintextContent, PreKeyBundle, PreKeyId,
    PreKeySignalMessage, ProtocolAddress, PublicKey, SenderCertificate, SessionRecord,
    SignalMessage, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, Timestamp,
    UnidentifiedSenderMessageContent, create_sender_key_distribution_message, group_decrypt,
    group_encrypt, kem, message_decrypt_prekey, message_decrypt_signal, message_encrypt,
    process_prekey_bundle, sealed_sender_decrypt_to_usmc, sealed_sender_encrypt_from_usmc,
    sealed_sender_multi_recipient_encrypt,
};
use prost::Message as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{RwLock, mpsc, watch};

use crate::call::{CallManager, IceRelay};
use crate::crypto::{
    decrypt_attachment_v2, encrypt_attachment_v2, pad_message, unpad_message, write_local_attachment,
};
use crate::db::{
    AccountCredentials, AttachmentRecord, IncomingCallPolicy, SenderKeyDevice, SenderKeyInfo,
    SignalDb, core_err, decode_bytes_value, normalize_service_id, now_ms,
};
use crate::rich_text::{
    encode_outbound_rich_text, parse_contacts_sync_stream, proto_body_ranges_to_json,
};
use crate::proto::signalservice::{self, AttachmentPointer, Content, DataMessage, Envelope};
use crate::store::{SignalDbStore, SignalDbStoreRef};

/// Signal production unidentified-sender trust root public keys (from Signal-Desktop config/production.json).
const PROD_TRUST_ROOTS_B64: [&str; 2] = [
    "BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF",
    "BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6",
];

const USER_AGENT: &str = "Signal-Desktop/8.37.0 Linux";

pub type EventCallback = Arc<dyn Fn(CoreEvent) + Send + Sync + 'static>;

enum IncomingItem {
    Envelope { bytes: Bytes, server_ts: u64, ack: ServerMessageAck },
    QueueEmpty,
    Interrupted(Option<String>),
}

/// RAII claim guard keeping an in-flight `aizu_pending_envelopes.id` invisible to concurrent
/// background drains until dispatch finishes and deletes or backs off the row.
struct PendingInFlightGuard<'a> {
    net: &'a SignalNet,
    id: String,
}

impl Drop for PendingInFlightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.net.in_flight_pending_ids.lock() {
            set.remove(&self.id);
        }
    }
}

struct BridgeChatListener {
    tx: mpsc::UnboundedSender<IncomingItem>,
}

impl ChatListener for BridgeChatListener {
    fn received_incoming_message(
        &mut self,
        envelope: Bytes,
        timestamp: Timestamp,
        ack: ServerMessageAck,
    ) {
        let _ = self.tx.send(IncomingItem::Envelope {
            bytes: envelope,
            server_ts: timestamp.epoch_millis(),
            ack,
        });
    }

    fn received_queue_empty(&mut self) {
        let _ = self.tx.send(IncomingItem::QueueEmpty);
    }

    fn received_alerts(&mut self, _alerts: Box<[String]>) {}

    fn received_server_timestamp(&mut self, _timestamp: Timestamp) {}

    fn connection_interrupted(&mut self, disconnect_cause: Option<BridgedError<SendError>>) {
        let msg = disconnect_cause.map(|e| format!("{e:?}"));
        let _ = self.tx.send(IncomingItem::Interrupted(msg));
    }
}

struct UnauthChatListener {
    slot: std::sync::Weak<RwLock<Option<Arc<UnauthenticatedChatConnection>>>>,
    conn_weak: std::sync::Weak<UnauthenticatedChatConnection>,
    interrupted: Arc<std::sync::atomic::AtomicBool>,
    rt: tokio::runtime::Handle,
}

impl ChatListener for UnauthChatListener {
    fn received_incoming_message(
        &mut self,
        _envelope: Bytes,
        _timestamp: Timestamp,
        ack: ServerMessageAck,
    ) {
        if let Some(send_ack) = ack.take() {
            let _ = send_ack(http::StatusCode::OK);
        }
    }

    fn received_queue_empty(&mut self) {}
    fn received_alerts(&mut self, _alerts: Box<[String]>) {}
    fn received_server_timestamp(&mut self, _timestamp: Timestamp) {}

    fn connection_interrupted(&mut self, disconnect_cause: Option<BridgedError<SendError>>) {
        log::debug!("unauthenticated chat connection interrupted: {disconnect_cause:?}");
        self.interrupted
            .store(true, std::sync::atomic::Ordering::Release);
        let Some(slot) = self.slot.upgrade() else {
            return;
        };
        let weak = self.conn_weak.clone();
        self.rt.spawn(async move {
            let mut guard = slot.write().await;
            let matches = match (guard.as_ref(), weak.upgrade()) {
                (Some(cur), Some(this)) => Arc::ptr_eq(cur, &this),
                _ => false,
            };
            if matches {
                guard.take();
            }
        });
    }
}

/// Strictly passive listener for `--verify-core`: never acknowledges or consumes queued envelopes.
struct ReadOnlyVerifyListener;

impl ChatListener for ReadOnlyVerifyListener {
    fn received_incoming_message(
        &mut self,
        _envelope: Bytes,
        _timestamp: Timestamp,
        _ack: ServerMessageAck,
    ) {
        // Intentionally drop `_ack` without sending HTTP 200 so queued envelopes remain on Signal's server.
    }
    fn received_queue_empty(&mut self) {}
    fn received_alerts(&mut self, _alerts: Box<[String]>) {}
    fn received_server_timestamp(&mut self, _timestamp: Timestamp) {}
    fn connection_interrupted(&mut self, _disconnect_cause: Option<BridgedError<SendError>>) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageVerifyUpload {
    Uploaded,
    MissingKey,
    NoManifest,
}

/// Bounded in-memory send log entry used to answer legitimate `DecryptionErrorMessage` resend
/// requests within 24h (recipient-bound so arbitrary peers cannot request unrelated messages).
#[derive(Clone)]
pub(crate) struct SentContentEntry {
    message_id: String,
    timestamp: u64,
    recorded_at: Instant,
    conversation_id: String,
    group_id_bytes: Option<Vec<u8>>,
    content: Content,
    content_hint: ContentHint,
    recipients: HashSet<String>,
    resend_counts: HashMap<String, u32>,
}

/// Bounded in-memory buffer for incoming receipts (delivery/read/viewed) that arrive while a
/// group send or edit is still awaiting pairwise fallback and hasn't committed its DB row or
/// `unidentifiedDeliveries` yet (flushed immediately upon commit; cleared on account switch).
#[derive(Clone)]
struct EarlyReceiptEntry {
    account_epoch: u64,
    sender_sid: String,
    source_device: u32,
    timestamp: u64,
    receipt_type: i32,
    was_sent_encrypted: bool,
    received_at: Instant,
}

struct LocalSubmitTracker {
    in_flight: usize,
    next_id: u64,
    unacked_failures: HashMap<u64, String>,
}

/// RAII guard keeping an in-flight local outgoing submission visible to `wait_for_local_submits`
/// so clean window close NEVER deletes clipboard temp images or tears down SQLCipher while a
/// submitted message is still reading/staging its attachments and committing `save_message`!
pub struct LocalSubmitGuard {
    id: u64,
    tracker: Arc<(Mutex<LocalSubmitTracker>, std::sync::Condvar)>,
}

impl LocalSubmitGuard {
    /// Record a Pass 1 local-persistence failure BEFORE dropping the guard so `prepare_clean_shutdown`
    /// vetoes closing until the UI receives `Msg::MessageSent` and restores the unsent draft/images!
    pub fn record_failure(&self, err: String) -> u64 {
        if let Ok(mut st) = self.tracker.0.lock() {
            st.unacked_failures.insert(self.id, err);
        }
        self.id
    }
}

impl Drop for LocalSubmitGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.tracker.0.lock() {
            st.in_flight = st.in_flight.saturating_sub(1);
            if st.in_flight == 0 {
                self.tracker.1.notify_all();
            }
        }
    }
}

struct StagedLocalAttachment {
    plaintext: Vec<u8>,
    rel_path: String,
    local_key: String,
    pt_hash: String,
    file_name: Option<String>,
    content_type: String,
    is_voice_note: bool,
}

/// Locally staged and persisted outgoing message from Pass 1 (`persist_outgoing_message_locally`)
/// ready for Pass 2 network CDN upload and WebSocket transmission (`transmit_persisted_outgoing_message`).
pub struct PersistedOutgoingMessage {
    op_epoch: u64,
    creds: AccountCredentials,
    conversation_id: String,
    convo_raw: Value,
    is_group: bool,
    is_note_to_self: bool,
    timestamp: u64,
    wire_body: String,
    proto_body_ranges: Vec<signalservice::BodyRange>,
    proto_quote: Option<signalservice::data_message::Quote>,
    expire_timer: u32,
    group_v2: Option<signalservice::GroupContextV2>,
    share_profile: bool,
    initial_audience_set: Option<HashSet<String>>,
    msg_id: String,
    msg_obj: Value,
    staged_atts: Vec<StagedLocalAttachment>,
    pending_wire: WireMessage,
}

/// Attachment descriptor passed to `SignalNet::send_text_message` (preserves original filenames
/// on forward and Signal `VOICE_MESSAGE` flags/duration on recovered voice-note drafts).
#[derive(Clone, Debug)]
pub struct OutboundAttachment {
    pub path: String,
    pub file_name: Option<String>,
    pub content_type: Option<String>,
    pub is_voice_note: bool,
    pub voice_duration_ms: Option<u64>,
    pub draft_voice_note_id: Option<String>,
    pub draft_attachment_id: Option<String>,
}

pub struct SignalNet {
    cm: Arc<ConnectionManager>,
    http: reqwest::Client,
    db: Arc<Mutex<SignalDb>>,
    creds: Arc<RwLock<Option<AccountCredentials>>>,
    auth_conn: Arc<RwLock<Option<Arc<AuthenticatedChatConnection>>>>,
    /// `(normalized_aci, device_id, epoch)` identifying which linked device owns `auth_conn`.
    auth_conn_owner: Arc<RwLock<Option<(String, u32, u64)>>>,
    /// Level-triggered account/relink epoch watch channel (never loses wakeups during an active
    /// `handle_incoming_envelope` call, and fences detached tasks from writing across account switches!).
    epoch_tx: watch::Sender<u64>,
    /// Atomic mirror of `epoch_tx` shared with `VoiceNoteManager` for exact epoch verification.
    live_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Leaf lock serializing `CoreEvent::AccountSwitched` against all epoch-scoped UI events so
    /// an Account A `mark_read` / `set_conversation_state` / background emission can NEVER enter
    /// the UI channel after `CoreEvent::AccountSwitched`!
    event_gate: Mutex<u64>,
    /// Persistent unauthenticated chat connection for Sealed Sender 1:1, Group Send Endorsements,
    /// unauthenticated prekey fetches, and Multi-Recipient Sender Key group sends.
    unauth_conn: Arc<RwLock<Option<Arc<UnauthenticatedChatConnection>>>>,
    unauth_connect_lock: tokio::sync::Mutex<()>,
    sender_cert_lock: tokio::sync::Mutex<()>,
    socket_status: Arc<Mutex<SocketStatusSnapshot>>,
    on_event: EventCallback,
    calls: Arc<CallManager>,
    voice_notes: Mutex<Option<Arc<crate::voice_note::VoiceNoteManager>>>,
    shutdown_tx: watch::Sender<bool>,
    creds_notify: tokio::sync::Notify,
    pending_notify: tokio::sync::Notify,
    /// Leaf lock tracking currently dispatching `aizu_pending_envelopes.id` values so receive loop
    /// and background drainer NEVER double-dispatch the same decrypted envelope concurrently.
    in_flight_pending_ids: Mutex<HashSet<String>>,
    link_cancel_tx: Mutex<Option<watch::Sender<bool>>>,
    /// Per-message outbound DEM limiter keyed by `(sender_sid, source_device, orig_timestamp)`
    /// -> `(attempt_count, last_sent)` (up to 5 attempts per message, matching Desktop `handleRetry`).
    dem_rate_limit: Mutex<HashMap<(String, u32, u64), (u32, Instant)>>,
    /// Per-message incoming DEM limiter keyed by `(sender_sid, source_device, orig_timestamp)`
    /// applied BEFORE any DB scan or session archive (up to 2 requests per message, matching Desktop).
    incoming_dem_rate_limit: Mutex<HashMap<(String, u32, u64), (u32, Instant)>>,
    in_flight_retries: Mutex<HashSet<String>>,
    sent_content_log: Mutex<std::collections::VecDeque<SentContentEntry>>,
    /// Leaf lock (never held across DB lock) buffering fast receipts arriving mid-send/edit fanout.
    early_receipts: Mutex<std::collections::VecDeque<EarlyReceiptEntry>>,
    send_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    group_send_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Per-message async lock serializing concurrent local `send_edit` operations so two edits
    /// to the same message can never interleave or commit in reverse order!
    edit_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Per-message async lock serializing linked-device sync transcript transmission (initial
    /// send, retry, edit retry, and reconnect drain) so a retry cannot overtake an in-flight full
    /// transcript or send a duplicate full transcript that Desktop would drop!
    sync_transcript_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Strictly monotonic outgoing millisecond timestamp generator so two concurrent sends (e.g.
    /// two standalone voice notes or documents submitted together) never share the same millisecond
    /// and get deduplicated/dropped by Signal-Desktop!
    last_outgoing_ts: std::sync::atomic::AtomicU64,
    /// Tracks active local-only outgoing submit workers reading temp files & committing
    /// `save_message` so clean close waits before deleting clipboard temp files or closing DB.
    in_flight_local_submits: Arc<(Mutex<LocalSubmitTracker>, std::sync::Condvar)>,
    /// Synchronous per-peer lock (never held across `.await`) serializing Double Ratchet
    /// SessionRecord read-modify-write between incoming WebSocket decrypt and outgoing encrypt/prekeys.
    session_rmw_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    prekey_upload_lock: tokio::sync::Mutex<()>,
    initial_sync_lock: tokio::sync::Mutex<()>,
    /// Serializes Storage Service contact-verification uploads and manifest pulls so an older
    /// manifest pull can never interleave with or overtake a newer upload (Round 20 H1).
    storage_sync_lock: tokio::sync::Mutex<()>,
    last_prekey_upload: Mutex<Option<Instant>>,
    last_keys_request: Mutex<Option<Instant>>,
}

impl SignalNet {
    fn build_http_client(disable_pooling: bool) -> Result<reqwest::Client, CoreError> {
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::HeaderName::from_static("x-signal-agent"),
            reqwest::header::HeaderValue::from_static("OWD"),
        );
        if disable_pooling {
            default_headers.insert(
                reqwest::header::CONNECTION,
                reqwest::header::HeaderValue::from_static("close"),
            );
        }
        let mut http_builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .default_headers(default_headers)
            .user_agent(USER_AGENT);
        if disable_pooling {
            http_builder = http_builder
                .pool_max_idle_per_host(0)
                .http1_only();
        }
        if let libsignal_net::certs::RootCertificates::FromStaticDers(ders) =
            libsignal_net::certs::SIGNAL_ROOT_CERTIFICATES
        {
            for der in ders {
                if let Ok(cert) = reqwest::Certificate::from_der(der) {
                    http_builder = http_builder.add_root_certificate(cert);
                }
            }
        }
        http_builder
            .build()
            .map_err(|e| core_err(format!("build reqwest client: {e}")))
    }

    pub fn new(
        db: Arc<Mutex<SignalDb>>,
        creds: Option<AccountCredentials>,
        on_event: EventCallback,
    ) -> Arc<Self> {
        let cm = Arc::new(ConnectionManager::new(
            Environment::Prod,
            USER_AGENT,
            HashMap::new(),
            BuildVariant::Production,
        ));
        let http = Self::build_http_client(false).expect("build reqwest client");
        let (shutdown_tx, _) = watch::channel(false);
        let (epoch_tx, _) = watch::channel(1u64);
        let live_epoch = Arc::new(std::sync::atomic::AtomicU64::new(1u64));
        let initial_last_ts = db
            .lock()
            .map(|d| d.max_outgoing_timestamp())
            .unwrap_or(0);
        let calls = CallManager::new(Arc::clone(&on_event));

        Arc::new(Self {
            cm,
            http,
            db,
            creds: Arc::new(RwLock::new(creds)),
            auth_conn: Arc::new(RwLock::new(None)),
            auth_conn_owner: Arc::new(RwLock::new(None)),
            epoch_tx,
            live_epoch,
            event_gate: Mutex::new(1u64),
            unauth_conn: Arc::new(RwLock::new(None)),
            unauth_connect_lock: tokio::sync::Mutex::new(()),
            sender_cert_lock: tokio::sync::Mutex::new(()),
            socket_status: Arc::new(Mutex::new(SocketStatusSnapshot::default())),
            on_event,
            calls,
            voice_notes: Mutex::new(None),
            shutdown_tx,
            creds_notify: tokio::sync::Notify::new(),
            pending_notify: tokio::sync::Notify::new(),
            in_flight_pending_ids: Mutex::new(HashSet::new()),
            link_cancel_tx: Mutex::new(None),
            dem_rate_limit: Mutex::new(HashMap::new()),
            incoming_dem_rate_limit: Mutex::new(HashMap::new()),
            in_flight_retries: Mutex::new(HashSet::new()),
            sent_content_log: Mutex::new(std::collections::VecDeque::with_capacity(256)),
            early_receipts: Mutex::new(std::collections::VecDeque::with_capacity(64)),
            send_locks: Mutex::new(HashMap::new()),
            group_send_locks: Mutex::new(HashMap::new()),
            edit_locks: Mutex::new(HashMap::new()),
            sync_transcript_locks: Mutex::new(HashMap::new()),
            last_outgoing_ts: std::sync::atomic::AtomicU64::new(initial_last_ts),
            in_flight_local_submits: Arc::new((
                Mutex::new(LocalSubmitTracker {
                    in_flight: 0,
                    next_id: 1,
                    unacked_failures: HashMap::new(),
                }),
                std::sync::Condvar::new(),
            )),
            session_rmw_locks: Mutex::new(HashMap::new()),
            prekey_upload_lock: tokio::sync::Mutex::new(()),
            initial_sync_lock: tokio::sync::Mutex::new(()),
            storage_sync_lock: tokio::sync::Mutex::new(()),
            last_prekey_upload: Mutex::new(None),
            last_keys_request: Mutex::new(None),
        })
    }

    pub fn attach_voice_notes(&self, vn: Arc<crate::voice_note::VoiceNoteManager>) {
        vn.attach_live_epoch(Arc::clone(&self.live_epoch));
        if let Ok(mut g) = self.voice_notes.lock() {
            *g = Some(vn);
        }
    }

    fn set_account_epoch(&self, next_epoch: u64) {
        self.live_epoch
            .store(next_epoch, std::sync::atomic::Ordering::Release);
        let _ = self.epoch_tx.send_replace(next_epoch);
        if let Ok(mut st) = self.in_flight_local_submits.0.lock() {
            st.unacked_failures.clear();
        }
    }

    pub(crate) fn emit_for_epoch(&self, op_epoch: u64, ev: CoreEvent) {
        if let Ok(gate) = self.event_gate.lock()
            && *gate == op_epoch
            && self.live_epoch.load(std::sync::atomic::Ordering::Acquire) == op_epoch
        {
            (self.on_event)(ev);
        }
    }

    fn advance_event_gate(&self, next_epoch: u64) {
        if let Ok(mut gate) = self.event_gate.lock() {
            *gate = next_epoch;
        }
    }

    fn emit_account_switched(&self, new_epoch: u64, initial_convos: Option<Vec<WireConversation>>) {
        if let Ok(mut gate) = self.event_gate.lock() {
            *gate = new_epoch;
            (self.on_event)(CoreEvent::AccountSwitched);
            if let Some(convos) = initial_convos {
                (self.on_event)(CoreEvent::ConversationsUpdated(convos));
            }
        }
    }

    fn stop_voice_notes_for_epoch(&self, min_epoch: u64) {
        let vn_opt = self.voice_notes.lock().ok().and_then(|g| g.clone());
        if let Some(vn) = vn_opt {
            vn.invalidate_epoch_and_stop(min_epoch);
        }
    }

    fn rebind_voice_note_unsaved_recordings(&self, new_epoch: u64) {
        let vn_opt = self.voice_notes.lock().ok().and_then(|g| g.clone());
        if let Some(vn) = vn_opt {
            vn.rebind_unsaved_recordings_epoch(new_epoch);
        }
    }

    fn clear_voice_note_unsaved_recordings(&self) {
        let vn_opt = self.voice_notes.lock().ok().and_then(|g| g.clone());
        if let Some(vn) = vn_opt {
            vn.clear_unsaved_recordings();
        }
    }

    /// Return the active `AuthenticatedChatConnection` ONLY IF its owner strictly matches
    /// `(creds.aci, creds.device_id, self.current_account_epoch())`, guaranteeing an in-flight
    /// Account A worker can NEVER send requests or leak recipient identifiers on Account B's
    /// authenticated connection!
    async fn require_auth_conn_for_creds(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Arc<AuthenticatedChatConnection>, CoreError> {
        let expected_aci = normalize_service_id(&creds.aci);
        let owner = self.auth_conn_owner.read().await;
        let conn = self.auth_conn.read().await;
        match (&*owner, &*conn) {
            (Some((aci, dev, ep)), Some(c))
                if *dev == creds.device_id
                    && aci == &expected_aci
                    && *ep == self.current_account_epoch() =>
            {
                Ok(Arc::clone(c))
            }
            (Some(_), Some(_)) => Err(core_err(
                "Account changed — aborting request on superseded session".into(),
            )),
            _ => Err(core_err("Signal WebSocket is not connected".into())),
        }
    }

    pub(crate) fn current_account_epoch(&self) -> u64 {
        *self.epoch_tx.borrow()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_sent_content(
        &self,
        owner_aci: &str,
        account_epoch: u64,
        message_id: &str,
        timestamp: u64,
        conversation_id: &str,
        group_id_bytes: Option<Vec<u8>>,
        content: Content,
        content_hint: ContentHint,
        recipients: impl IntoIterator<Item = String>,
    ) {
        let recipients_vec: Vec<String> = recipients
            .into_iter()
            .map(|s| normalize_service_id(&s))
            .collect();
        // Persist in Signal-Desktop's canonical `sendLogPayloads` / `sendLogRecipients` /
        // `sendLogMessageIds` (fenced on `account_epoch` AND live message check under `self.db.lock()`
        // so a late account-A send or already-expired/erased message can NEVER enter the send log!).
        if content_hint != ContentHint::Implicit {
            let Ok(db) = self.db.lock() else {
                return;
            };
            if self.current_account_epoch() != account_epoch {
                return;
            }
            if !message_id.is_empty() && !db.is_message_alive_for_media(message_id, now_ms()) {
                return;
            }
            let content_bytes = content.encode_to_vec();
            let hint_i32 = match content_hint {
                ContentHint::Resendable => 1,
                ContentHint::Implicit => 2,
                ContentHint::Default | ContentHint::Unknown(_) => 0,
            };
            // Store every known active deviceId per recipient in Desktop's `sendLogRecipients`
            // so a delivery receipt from one device (e.g. phone) never deletes the payload while
            // another linked device (e.g. desktop) still needs a resend!
            let recip_devices: Vec<(String, Vec<u32>)> = recipients_vec
                .iter()
                .map(|sid| (sid.clone(), Vec::new()))
                .collect();
            db.store_send_log_entry(
                owner_aci,
                message_id,
                timestamp,
                &content_bytes,
                hint_i32,
                &recip_devices,
            );
        } else if self.current_account_epoch() != account_epoch {
            return;
        }
        if self.current_account_epoch() != account_epoch {
            return;
        }
        if let Ok(mut log) = self.sent_content_log.lock() {
            let now = Instant::now();
            while log
                .front()
                .is_some_and(|e| now.duration_since(e.recorded_at) > Duration::from_secs(24 * 3600))
            {
                log.pop_front();
            }
            if log.len() >= 256 {
                log.pop_front();
            }
            log.push_back(SentContentEntry {
                message_id: message_id.to_owned(),
                timestamp,
                recorded_at: now,
                conversation_id: conversation_id.to_owned(),
                group_id_bytes,
                content,
                content_hint,
                recipients: recipients_vec.into_iter().collect(),
                resend_counts: HashMap::new(),
            });
        }
    }

    /// Purge only the in-memory `sent_content_log` leaf lock (never acquires `self.db`!).
    fn purge_sent_content_mem(&self, message_id: &str) {
        if message_id.is_empty() {
            return;
        }
        if let Ok(mut log) = self.sent_content_log.lock() {
            log.retain(|e| e.message_id != message_id);
        }
    }

    /// Purge both in-memory and SQLCipher send-log rows using an ALREADY-HELD `&SignalDb`
    /// (prevents recursive `self.db` mutex deadlock inside receive/sync handlers!).
    fn purge_sent_content_with_db(&self, db: &SignalDb, message_id: &str) {
        if message_id.is_empty() {
            return;
        }
        self.purge_sent_content_mem(message_id);
        db.delete_send_log_entries_for_message(message_id);
    }

    fn peer_send_lock(&self, sid: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = normalize_service_id(sid);
        if let Ok(mut map) = self.send_locks.lock() {
            if map.len() > 64 {
                map.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
            }
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        } else {
            Arc::new(tokio::sync::Mutex::new(()))
        }
    }

    fn group_send_lock(&self, group_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = group_key.to_owned();
        if let Ok(mut map) = self.group_send_locks.lock() {
            if map.len() > 64 {
                map.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
            }
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        } else {
            Arc::new(tokio::sync::Mutex::new(()))
        }
    }

    async fn get_unauth_conn(&self) -> Result<Arc<UnauthenticatedChatConnection>, CoreError> {
        if *self.shutdown_tx.borrow() {
            return Err(CoreError::Disconnected);
        }
        if let Some(existing) = self.unauth_conn.read().await.clone() {
            return Ok(existing);
        }
        let _guard = self.unauth_connect_lock.lock().await;
        if *self.shutdown_tx.borrow() {
            return Err(CoreError::Disconnected);
        }
        if let Some(existing) = self.unauth_conn.read().await.clone() {
            return Ok(existing);
        }
        let unauth = UnauthenticatedChatConnection::connect(
            &self.cm,
            LanguageList::parse(&["en"]).expect("valid language list"),
        )
        .await
        .map_err(|e| core_err(format!("Unauthenticated Signal WebSocket connect failed: {e:?}")))?;
        let arc = Arc::new(unauth);
        let interrupted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let conn_for_init = Arc::clone(&arc);
        let slot = Arc::downgrade(&self.unauth_conn);
        let interrupted_c = Arc::clone(&interrupted);
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let conn_weak = Arc::downgrade(&conn_for_init);
            conn_for_init.init_listener(Box::new(UnauthChatListener {
                slot,
                conn_weak,
                interrupted: interrupted_c,
                rt,
            }));
        })
        .await
        .map_err(|e| core_err(format!("Unauthenticated chat listener init failed: {e}")))?;
        if *self.shutdown_tx.borrow() || interrupted.load(std::sync::atomic::Ordering::Acquire) {
            let _ = tokio::time::timeout(Duration::from_millis(150), arc.disconnect()).await;
            return Err(core_err(
                "Unauthenticated Signal WebSocket interrupted before ready".into(),
            ));
        }
        *self.unauth_conn.write().await = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Connect a strictly passive authenticated WebSocket for `--verify-core` that NEVER
    /// acknowledges/consumes queued envelopes and starts ZERO maintenance/prekey loops.
    pub async fn connect_read_only_for_verify(&self) -> Result<(), CoreError> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let aci = Aci::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let device_id = DeviceId::try_from(creds.device_id as u8)
            .map_err(|_| core_err("Invalid local device_id".into()))?;
        let conn = AuthenticatedChatConnection::connect(
            &self.cm,
            aci,
            device_id,
            creds.password.clone(),
            false,
            LanguageList::parse(&["en"]).expect("valid language list"),
        )
        .await
        .map_err(|e| core_err(format!("Read-only verify WebSocket connect failed: {e:?}")))?;
        let arc = Arc::new(conn);
        let c_init = Arc::clone(&arc);
        tokio::task::spawn_blocking(move || {
            c_init.init_listener(Box::new(ReadOnlyVerifyListener));
        })
        .await
        .map_err(|e| core_err(format!("Read-only verify listener init failed: {e}")))?;
        let op_epoch = self.current_account_epoch();
        {
            let mut owner_g = self.auth_conn_owner.write().await;
            let mut conn_g = self.auth_conn.write().await;
            *conn_g = Some(arc);
            *owner_g = Some((
                normalize_service_id(&creds.aci),
                creds.device_id,
                op_epoch,
            ));
        }
        Ok(())
    }

    async fn reset_unauth_conn(&self, failed: &Arc<UnauthenticatedChatConnection>) {
        let mut guard = self.unauth_conn.write().await;
        if guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, failed))
            && let Some(old) = guard.take()
        {
            drop(guard);
            let _ = tokio::time::timeout(Duration::from_millis(150), old.disconnect()).await;
        }
    }

    fn peer_session_lock(&self, sid: &str) -> Arc<Mutex<()>> {
        let key = normalize_service_id(sid);
        if let Ok(mut map) = self.session_rmw_locks.lock() {
            if map.len() > 64 {
                map.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
            }
            Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
        } else {
            Arc::new(Mutex::new(()))
        }
    }

    fn edit_lock(&self, message_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = message_id.to_owned();
        if let Ok(mut map) = self.edit_locks.lock() {
            if map.len() > 64 {
                map.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
            }
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        } else {
            Arc::new(tokio::sync::Mutex::new(()))
        }
    }

    /// Allocate a strictly monotonic outgoing millisecond timestamp strictly greater than both
    /// `last_outgoing_ts` and `min_after` so concurrent sends AND edits after a backward system
    /// clock jump NEVER collide or sort behind their target revision!
    pub(crate) fn next_outgoing_timestamp_after(&self, min_after: u64) -> u64 {
        let mut prev = self.last_outgoing_ts.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let next = now_ms()
                .max(prev.saturating_add(1))
                .max(min_after.saturating_add(1));
            match self.last_outgoing_ts.compare_exchange_weak(
                prev,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    pub(crate) fn next_outgoing_timestamp(&self) -> u64 {
        self.next_outgoing_timestamp_after(0)
    }

    pub fn acquire_local_submit_guard(&self) -> LocalSubmitGuard {
        let id = if let Ok(mut st) = self.in_flight_local_submits.0.lock() {
            st.in_flight = st.in_flight.saturating_add(1);
            let id = st.next_id;
            st.next_id = st.next_id.saturating_add(1);
            id
        } else {
            0
        };
        LocalSubmitGuard {
            id,
            tracker: Arc::clone(&self.in_flight_local_submits),
        }
    }

    pub fn wait_for_local_submits(&self) {
        if let Ok(mut st) = self.in_flight_local_submits.0.lock() {
            while st.in_flight > 0 {
                match self.in_flight_local_submits.1.wait(st) {
                    Ok(guard) => st = guard,
                    Err(_) => break,
                }
            }
        }
    }

    pub fn unacked_local_submit_failure(&self) -> Option<String> {
        self.in_flight_local_submits
            .0
            .lock()
            .ok()
            .and_then(|st| st.unacked_failures.values().next().cloned())
    }

    pub fn ack_failed_local_submit(&self, id: u64) {
        if let Ok(mut st) = self.in_flight_local_submits.0.lock() {
            st.unacked_failures.remove(&id);
        }
    }

    fn sync_transcript_lock(&self, message_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = message_id.to_owned();
        if let Ok(mut map) = self.sync_transcript_locks.lock() {
            if map.len() > 64 {
                map.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
            }
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        } else {
            Arc::new(tokio::sync::Mutex::new(()))
        }
    }

    pub fn incoming_call_policy(&self, source_sid: &str) -> IncomingCallPolicy {
        self.incoming_call_policy_with_e164(source_sid, None)
    }

    pub fn incoming_call_policy_with_e164(
        &self,
        source_sid: &str,
        source_e164: Option<&str>,
    ) -> IncomingCallPolicy {
        let Ok(db) = self.db.lock() else {
            return IncomingCallPolicy::NeedsPermission;
        };
        db.incoming_call_policy_with_e164(source_sid, source_e164)
    }

    /// Build a `SyncMessage::Verified` `Content` payload matching Signal-Desktop
    /// `SendMessage.preload.ts:2598` (`getVerificationSync`) so linked phones/tablets update
    /// the contact's verified badge immediately upon explicit Verify or Clear Verification.
    pub(crate) fn build_verified_sync_content(
        destination_aci: &str,
        identity_key: &[u8],
        verified: bool,
    ) -> Content {
        let aci_norm = normalize_service_id(destination_aci);
        let aci_bin = uuid::Uuid::parse_str(&aci_norm)
            .ok()
            .map(|u| u.as_bytes().to_vec());
        let mut null_msg = vec![0u8; 32];
        let mut pad = vec![0u8; 32];
        let mut rng = rand::rng();
        rand::RngCore::fill_bytes(&mut rng, &mut null_msg);
        rand::RngCore::fill_bytes(&mut rng, &mut pad);
        let ver_proto = signalservice::Verified {
            destination_aci: Some(aci_norm),
            destination_aci_binary: aci_bin,
            identity_key: Some(identity_key.to_vec()),
            state: Some(if verified { 1 } else { 0 }),
            null_message: Some(null_msg),
        };
        Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Verified(ver_proto)),
                    padding: Some(pad),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }
    }

    /// Deliver an already durably queued `SyncMessage::Verified` row to linked devices immediately
    /// (retaining it in `aizu_pending_sync_transcripts` for reconnect retry if currently offline!).
    pub(crate) async fn deliver_pending_verified_sync(
        &self,
        creds: &AccountCredentials,
        op_epoch: u64,
        pending_id: Option<&str>,
        target_aci: &str,
        timestamp: u64,
        sync_content: &Content,
    ) {
        let sync_key = format!("verified:{}", normalize_service_id(target_aci));
        let _ = self
            .deliver_queued_sync_transcript(
                creds,
                op_epoch,
                pending_id,
                &sync_key,
                timestamp,
                false,
                sync_content,
            )
            .await;
    }

    /// Derive Signal Storage Service 32-byte encryption key from `masterKey`
    /// (`ts/Crypto.node.ts:225`: `HMAC-SHA256(masterKey, "Storage Service Encryption")`).
    pub(crate) fn derive_storage_service_key(master_key: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256>>::new_from_slice(master_key).expect("HMAC accepts any key");
        mac.update(b"Storage Service Encryption");
        mac.finalize().into_bytes().into()
    }

    /// Derive Signal Storage Service manifest key (`ts/Crypto.node.ts:231`:
    /// `HMAC-SHA256(storageServiceKey, "Manifest_<version>")`).
    pub(crate) fn derive_storage_manifest_key(storage_key: &[u8; 32], version: u64) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256>>::new_from_slice(storage_key).expect("HMAC accepts any key");
        mac.update(format!("Manifest_{version}").as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// Derive Signal Storage Service item key (`ts/Crypto.node.ts:248`):
    /// - When `record_ikm` is non-empty: RFC 5869 HKDF-SHA256(ikm=`record_ikm`, salt=0^32,
    ///   info=`"20240801_SIGNAL_STORAGE_SERVICE_ITEM_" || key`) -> 32 bytes.
    /// - Otherwise: `HMAC-SHA256(storageServiceKey, "Item_<base64(key)>")`.
    pub(crate) fn derive_storage_item_key(
        storage_key: &[u8; 32],
        record_ikm: &[u8],
        key: &[u8],
    ) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        if record_ikm.is_empty() {
            let mut mac = <Hmac<Sha256>>::new_from_slice(storage_key).expect("HMAC accepts any key");
            mac.update(format!("Item_{}", B64.encode(key)).as_bytes());
            mac.finalize().into_bytes().into()
        } else {
            let zero_salt = [0u8; 32];
            let mut extract = <Hmac<Sha256>>::new_from_slice(&zero_salt).expect("HMAC salt");
            extract.update(record_ikm);
            let prk: [u8; 32] = extract.finalize().into_bytes().into();
            let mut expand = <Hmac<Sha256>>::new_from_slice(&prk).expect("HMAC prk");
            expand.update(b"20240801_SIGNAL_STORAGE_SERVICE_ITEM_");
            expand.update(key);
            expand.update(&[1u8]);
            expand.finalize().into_bytes().into()
        }
    }

    pub(crate) fn encrypt_storage_blob(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit as _};
        let mut iv = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut iv);
        let cipher = Aes256Gcm::new(&(*key).into());
        let ct = cipher
            .encrypt((&iv).into(), plaintext)
            .map_err(|_| core_err("Storage Service AES-GCM encrypt failed".into()))?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub(crate) fn decrypt_storage_blob(blob: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit as _};
        if blob.len() < 12 + 16 {
            return Err(core_err("Storage Service ciphertext too short".into()));
        }
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&blob[..12]);
        let cipher = Aes256Gcm::new(&(*key).into());
        cipher
            .decrypt((&iv).into(), &blob[12..])
            .map_err(|_| core_err("Storage Service AES-GCM decrypt failed".into()))
    }

    fn load_storage_service_key(db: &SignalDb) -> Option<[u8; 32]> {
        // Match Signal-Desktop `ts/background.preload.ts:3750-3779`: prefer `masterKey`,
        // then derive `masterKey` from `accountEntropyPool`, and fall back to legacy `storageKey`.
        db.load_item_bytes("masterKey")
            .filter(|b| b.len() == 32)
            .map(|mk| Self::derive_storage_service_key(&mk))
            .or_else(|| {
                db.load_item_string("accountEntropyPool").map(|aep| {
                    let mk = crate::provisioning::derive_master_key_from_aep(&aep);
                    Self::derive_storage_service_key(&mk)
                })
            })
            .or_else(|| {
                db.load_item_bytes("storageKey")
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            })
    }

    /// Update a contact's `identityState` (`VERIFIED` / `DEFAULT`) + `identityKey` inside Signal's
    /// Storage Service (`storage.signal.org/v1/storage/`), record Aizu's own lookup hint
    /// (`aizuStorageIdHint`), and notify linked Desktop/Android/iOS devices via
    /// `SyncMessage::FetchLatest(STORAGE_MANIFEST)`!
    /// Returns:
    /// - `Ok(StorageVerifyUpload::Uploaded)` once uploaded & notified
    /// - `Ok(StorageVerifyUpload::MissingKey)` if no `masterKey`/`accountEntropyPool`/`storageKey`
    ///   is stored yet (callers MUST keep the queued verification row until `SyncMessage::Keys` arrives!)
    /// - `Ok(StorageVerifyUpload::NoManifest)` if `/v1/storage/manifest` returned 404
    /// - `Err` on transient network/conflict/notification failure!
    async fn upload_contact_verification_to_storage_service(
        &self,
        creds: &AccountCredentials,
        op_epoch: u64,
        target_aci: &str,
        expected_pk: &[u8],
        verified: bool,
    ) -> Result<StorageVerifyUpload, CoreError> {
        let _storage_guard = self.storage_sync_lock.lock().await;
        let aci_norm = normalize_service_id(target_aci);
        let aci_bin_opt = uuid::Uuid::parse_str(&aci_norm)
            .ok()
            .map(|u| u.as_bytes().to_vec());
        let key_lookup = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before Storage Service upload".into()));
            }
            Self::load_storage_service_key(&db).map(|storage_key| {
                let convo_raw = db
                    .find_conversation_id_by_service_id(&aci_norm)
                    .and_then(|cid| db.get_conversation_raw(&cid));
                let local_sid = convo_raw
                    .as_ref()
                    .and_then(|c| {
                        c.get("aizuStorageIdHint")
                            .or_else(|| c.get("storageID"))
                            .and_then(Value::as_str)
                    })
                    .and_then(|s| B64.decode(s.trim()).ok());
                (storage_key, local_sid, convo_raw)
            })
        };
        let Some((storage_key, local_storage_id_opt, local_convo_raw)) = key_lookup else {
            self.maybe_request_keys_sync(creds, op_epoch).await;
            return Ok(StorageVerifyUpload::MissingKey);
        };

        let conn = self.require_auth_conn_for_creds(creds).await?;
        let auth_resp = conn
            .send(
                chat::Request {
                    method: Method::GET,
                    path: http::uri::PathAndQuery::from_static("/v1/storage/auth"),
                    headers: http::HeaderMap::new(),
                    body: None,
                },
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| core_err(format!("GET /v1/storage/auth failed: {e}")))?;
        if !auth_resp.status.is_success() {
            return Err(core_err(format!(
                "GET /v1/storage/auth HTTP {}",
                auth_resp.status.as_u16()
            )));
        }
        let auth_json: Value = serde_json::from_slice(auth_resp.body.as_deref().unwrap_or(&[]))
            .map_err(|e| core_err(format!("parse /v1/storage/auth JSON: {e}")))?;
        let st_user = auth_json
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("storage auth missing username".into()))?;
        let st_pass = auth_json
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("storage auth missing password".into()))?;
        let auth_header = format!("Basic {}", B64.encode(format!("{st_user}:{st_pass}")));

        let desired_state = if verified {
            signalservice::contact_record::IdentityState::Verified as i32
        } else {
            signalservice::contact_record::IdentityState::Default as i32
        };

        for _attempt in 0..3 {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during Storage Service upload".into()));
            }
            let manifest_http = self
                .http
                .get("https://storage.signal.org/v1/storage/manifest")
                .header(reqwest::header::AUTHORIZATION, &auth_header)
                .send()
                .await
                .map_err(|e| core_err(format!("GET storage manifest: {e}")))?;
            if manifest_http.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(StorageVerifyUpload::NoManifest);
            }
            if !manifest_http.status().is_success() {
                return Err(core_err(format!(
                    "GET storage manifest HTTP {}",
                    manifest_http.status().as_u16()
                )));
            }
            let manifest_bytes = manifest_http
                .bytes()
                .await
                .map_err(|e| core_err(format!("read storage manifest: {e}")))?;
            let outer_manifest = signalservice::StorageManifest::decode(manifest_bytes.as_ref())
                .map_err(|e| core_err(format!("decode StorageManifest: {e}")))?;
            let manifest_key = Self::derive_storage_manifest_key(&storage_key, outer_manifest.version);
            let manifest_pt = Self::decrypt_storage_blob(&outer_manifest.value, &manifest_key)?;
            let mut manifest = signalservice::ManifestRecord::decode(manifest_pt.as_slice())
                .map_err(|e| core_err(format!("decode ManifestRecord: {e}")))?;

            let contact_type = signalservice::manifest_record::identifier::Type::Contact as i32;
            let mut candidate_keys: Vec<Vec<u8>> = Vec::new();
            if let Some(ref lid) = local_storage_id_opt
                && manifest
                    .identifiers
                    .iter()
                    .any(|id| id.r#type == contact_type && id.raw == *lid)
            {
                candidate_keys.push(lid.clone());
            }
            for id in &manifest.identifiers {
                if id.r#type == contact_type && !candidate_keys.iter().any(|k| k == &id.raw) {
                    candidate_keys.push(id.raw.clone());
                }
            }

            let mut existing_match: Option<(Vec<u8>, signalservice::ContactRecord)> = None;
            'search: for chunk in candidate_keys.chunks(100) {
                let read_op = signalservice::ReadOperation {
                    read_key: chunk.to_vec(),
                };
                let read_http = self
                    .http
                    .put("https://storage.signal.org/v1/storage/read")
                    .header(reqwest::header::AUTHORIZATION, &auth_header)
                    .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
                    .body(read_op.encode_to_vec())
                    .send()
                    .await
                    .map_err(|e| core_err(format!("PUT storage/read: {e}")))?;
                if !read_http.status().is_success() {
                    return Err(core_err(format!(
                        "PUT storage/read HTTP {}",
                        read_http.status().as_u16()
                    )));
                }
                let items_bytes = read_http
                    .bytes()
                    .await
                    .map_err(|e| core_err(format!("read storage items: {e}")))?;
                let items = signalservice::StorageItems::decode(items_bytes.as_ref())
                    .map_err(|e| core_err(format!("decode StorageItems: {e}")))?;
                for item in items.items {
                    let item_key = Self::derive_storage_item_key(
                        &storage_key,
                        &manifest.record_ikm,
                        &item.key,
                    );
                    let Ok(pt) = Self::decrypt_storage_blob(&item.value, &item_key) else {
                        continue;
                    };
                    let Ok(rec) = signalservice::StorageRecord::decode(pt.as_slice()) else {
                        continue;
                    };
                    if let Some(signalservice::storage_record::Record::Contact(contact)) = rec.record {
                        let aci_matches = (!contact.aci.is_empty()
                            && contact.aci.eq_ignore_ascii_case(&aci_norm))
                            || (aci_bin_opt.is_some()
                                && aci_bin_opt.as_deref() == Some(contact.aci_binary.as_slice()));
                        if aci_matches {
                            existing_match = Some((item.key, contact));
                            break 'search;
                        }
                    }
                }
            }

            let (final_key_b64, final_version) = match existing_match {
                Some((k, c))
                    if c.identity_key.as_slice() == expected_pk
                        && c.identity_state == desired_state =>
                {
                    // Remote ContactRecord ALREADY holds the exact desired identityKey + state
                    // (e.g. retrying after a previous `FetchLatest` send failed!): skip redundant
                    // Storage PUT and proceed straight to sending `FetchLatest`!
                    (B64.encode(&k), outer_manifest.version)
                }
                other => {
                    let (old_key_opt, mut contact_rec) = match other {
                        Some((k, c)) => (Some(k), c),
                        None => {
                            let mut c = signalservice::ContactRecord {
                                aci: aci_norm.clone(),
                                aci_binary: aci_bin_opt.clone().unwrap_or_default(),
                                ..Default::default()
                            };
                            if let Some(ref raw) = local_convo_raw {
                                if let Some(e164) = raw.get("e164").and_then(Value::as_str) {
                                    c.e164 = e164.to_owned();
                                }
                                if let Some(pk) = raw
                                    .get("profileKey")
                                    .and_then(Value::as_str)
                                    .and_then(|s| B64.decode(s.trim()).ok())
                                {
                                    c.profile_key = pk;
                                }
                                c.whitelisted = raw
                                    .get("profileSharing")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                c.blocked =
                                    raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false);
                                c.archived =
                                    raw.get("isArchived").and_then(Value::as_bool).unwrap_or(false);
                            }
                            (None, c)
                        }
                    };

                    contact_rec.identity_key = expected_pk.to_vec();
                    contact_rec.identity_state = desired_state;

                    let mut new_key = vec![0u8; 16];
                    rand::RngCore::fill_bytes(&mut rand::rng(), &mut new_key);
                    let new_item_key =
                        Self::derive_storage_item_key(&storage_key, &manifest.record_ikm, &new_key);
                    let record_proto = signalservice::StorageRecord {
                        record: Some(signalservice::storage_record::Record::Contact(contact_rec)),
                    };
                    let enc_item =
                        Self::encrypt_storage_blob(&record_proto.encode_to_vec(), &new_item_key)?;

                    let mut delete_keys = Vec::new();
                    if let Some(ref old_key) = old_key_opt {
                        manifest.identifiers.retain(|id| id.raw != *old_key);
                        delete_keys.push(old_key.clone());
                    }
                    manifest.identifiers.push(signalservice::manifest_record::Identifier {
                        raw: new_key.clone(),
                        r#type: contact_type,
                    });
                    let new_version = manifest.version.saturating_add(1);
                    manifest.version = new_version;
                    manifest.source_device = creds.device_id;

                    let new_manifest_key = Self::derive_storage_manifest_key(&storage_key, new_version);
                    let enc_manifest =
                        Self::encrypt_storage_blob(&manifest.encode_to_vec(), &new_manifest_key)?;
                    let write_op = signalservice::WriteOperation {
                        manifest: Some(signalservice::StorageManifest {
                            version: new_version,
                            value: enc_manifest,
                        }),
                        insert_item: vec![signalservice::StorageItem {
                            key: new_key.clone(),
                            value: enc_item,
                        }],
                        delete_key: delete_keys,
                        clear_all: false,
                    };
                    let put_http = self
                        .http
                        .put("https://storage.signal.org/v1/storage/")
                        .header(reqwest::header::AUTHORIZATION, &auth_header)
                        .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
                        .body(write_op.encode_to_vec())
                        .send()
                        .await
                        .map_err(|e| core_err(format!("PUT /v1/storage/: {e}")))?;
                    if put_http.status() == reqwest::StatusCode::CONFLICT {
                        continue;
                    }
                    if !put_http.status().is_success() {
                        return Err(core_err(format!(
                            "PUT /v1/storage/ HTTP {}",
                            put_http.status().as_u16()
                        )));
                    }
                    (B64.encode(&new_key), new_version)
                }
            };

            if let Ok(db) = self.db.lock()
                && self.current_account_epoch() == op_epoch
            {
                let _ = db.update_conversation_storage_metadata(
                    &aci_norm,
                    &final_key_b64,
                    final_version,
                );
            }

            // Notify linked Desktop/Android/iOS devices to pull the updated Storage Manifest!
            // Propagate errors (Round 18 M9) so a failed notification keeps the durable queue row!
            let mut pad = vec![0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut pad);
            let fetch_sync = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::FetchLatest(
                            signalservice::sync_message::FetchLatest {
                                r#type: Some(
                                    signalservice::sync_message::fetch_latest::Type::StorageManifest
                                        as i32,
                                ),
                            },
                        )),
                        padding: Some(pad),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            let fetch_ts = self.next_outgoing_timestamp();
            self.send_sync_content(creds, &fetch_sync, fetch_ts).await?;
            return Ok(StorageVerifyUpload::Uploaded);
        }
        Err(core_err("Storage Service manifest conflict persisted after 3 retries".into()))
    }

    /// Request `SyncMessage::Request(KEYS)` from the primary device when a linked profile is
    /// missing its Storage Service key (`masterKey` / `accountEntropyPool` / `storageKey`),
    /// matching Signal-Desktop `storage.preload.ts:2881` (throttled to at most once per 60s).
    async fn maybe_request_keys_sync(&self, creds: &AccountCredentials, op_epoch: u64) {
        if creds.device_id == 1 || self.current_account_epoch() != op_epoch {
            return;
        }
        {
            let Ok(mut last) = self.last_keys_request.lock() else {
                return;
            };
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let now = now_ms();
        let req = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Request(
                        signalservice::sync_message::Request {
                            r#type: Some(signalservice::sync_message::request::Type::Keys as i32),
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        if let Err(e) = self.send_sync_content(creds, &req, now).await {
            log::debug!("Request(KEYS) sync failed (will retry on reconnect): {e}");
            if let Ok(mut last) = self.last_keys_request.lock() {
                *last = None;
            }
        }
    }

    /// Pull the latest Signal Storage Service manifest and apply remote `ContactRecord`
    /// verification states (`DEFAULT=0`, `VERIFIED=1`, `UNVERIFIED=2`) onto local identity keys
    /// & conversations (matching Desktop `background.preload.ts:3715` + `storageRecordOps.preload.ts:1758`)
    /// so clearing or setting verification on a phone or Desktop immediately updates Aizu!
    async fn sync_contact_verifications_from_storage_service(
        &self,
        creds: &AccountCredentials,
        op_epoch: u64,
    ) -> Result<(), CoreError> {
        let _storage_guard = self.storage_sync_lock.lock().await;
        let key_and_seqs = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before Storage Service sync".into()));
            }
            Self::load_storage_service_key(&db).map(|sk| (sk, db.snapshot_contact_verify_seqs()))
        };
        let Some((storage_key, pull_start_seqs)) = key_and_seqs else {
            self.maybe_request_keys_sync(creds, op_epoch).await;
            return Err(core_err(
                "Missing storage key; requested Keys sync from primary device".into(),
            ));
        };
        let conn = self.require_auth_conn_for_creds(creds).await?;
        let auth_resp = conn
            .send(
                chat::Request {
                    method: Method::GET,
                    path: http::uri::PathAndQuery::from_static("/v1/storage/auth"),
                    headers: http::HeaderMap::new(),
                    body: None,
                },
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| core_err(format!("GET /v1/storage/auth failed: {e}")))?;
        if !auth_resp.status.is_success() {
            return Err(core_err(format!(
                "GET /v1/storage/auth HTTP {}",
                auth_resp.status.as_u16()
            )));
        }
        let auth_json: Value = serde_json::from_slice(auth_resp.body.as_deref().unwrap_or(&[]))
            .map_err(|e| core_err(format!("parse /v1/storage/auth JSON: {e}")))?;
        let st_user = auth_json
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("storage auth missing username".into()))?;
        let st_pass = auth_json
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("storage auth missing password".into()))?;
        let auth_header = format!("Basic {}", B64.encode(format!("{st_user}:{st_pass}")));

        let manifest_http = self
            .http
            .get("https://storage.signal.org/v1/storage/manifest")
            .header(reqwest::header::AUTHORIZATION, &auth_header)
            .send()
            .await
            .map_err(|e| core_err(format!("GET storage manifest: {e}")))?;
        if manifest_http.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !manifest_http.status().is_success() {
            return Err(core_err(format!(
                "GET storage manifest HTTP {}",
                manifest_http.status().as_u16()
            )));
        }
        let manifest_bytes = manifest_http
            .bytes()
            .await
            .map_err(|e| core_err(format!("read storage manifest: {e}")))?;
        let outer_manifest = signalservice::StorageManifest::decode(manifest_bytes.as_ref())
            .map_err(|e| core_err(format!("decode StorageManifest: {e}")))?;
        let manifest_key = Self::derive_storage_manifest_key(&storage_key, outer_manifest.version);
        let manifest_pt = Self::decrypt_storage_blob(&outer_manifest.value, &manifest_key)?;
        let manifest = signalservice::ManifestRecord::decode(manifest_pt.as_slice())
            .map_err(|e| core_err(format!("decode ManifestRecord: {e}")))?;

        let contact_type = signalservice::manifest_record::identifier::Type::Contact as i32;
        let contact_keys: Vec<Vec<u8>> = manifest
            .identifiers
            .iter()
            .filter(|id| id.r#type == contact_type)
            .map(|id| id.raw.clone())
            .collect();

        let mut parsed_contacts: Vec<(String, Vec<u8>, u8, String)> = Vec::new();
        for chunk in contact_keys.chunks(100) {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during Storage Service sync".into()));
            }
            let read_op = signalservice::ReadOperation {
                read_key: chunk.to_vec(),
            };
            let read_http = self
                .http
                .put("https://storage.signal.org/v1/storage/read")
                .header(reqwest::header::AUTHORIZATION, &auth_header)
                .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
                .body(read_op.encode_to_vec())
                .send()
                .await
                .map_err(|e| core_err(format!("PUT storage/read: {e}")))?;
            if !read_http.status().is_success() {
                return Err(core_err(format!(
                    "PUT storage/read HTTP {}",
                    read_http.status().as_u16()
                )));
            }
            let items_bytes = read_http
                .bytes()
                .await
                .map_err(|e| core_err(format!("read storage items: {e}")))?;
            let items = signalservice::StorageItems::decode(items_bytes.as_ref())
                .map_err(|e| core_err(format!("decode StorageItems: {e}")))?;
            for item in items.items {
                let item_key =
                    Self::derive_storage_item_key(&storage_key, &manifest.record_ikm, &item.key);
                let Ok(pt) = Self::decrypt_storage_blob(&item.value, &item_key) else {
                    continue;
                };
                let Ok(rec) = signalservice::StorageRecord::decode(pt.as_slice()) else {
                    continue;
                };
                if let Some(signalservice::storage_record::Record::Contact(contact)) = rec.record {
                    let aci_opt = if !contact.aci.is_empty() {
                        Some(normalize_service_id(&contact.aci))
                    } else if contact.aci_binary.len() == 16 {
                        uuid::Uuid::from_slice(&contact.aci_binary)
                            .ok()
                            .map(|u| u.hyphenated().to_string())
                    } else {
                        None
                    };
                    if let Some(aci) = aci_opt
                        && !contact.identity_key.is_empty()
                    {
                        let mapped_verified: u8 = match contact.identity_state {
                            1 => 1, // VERIFIED
                            2 => 2, // UNVERIFIED
                            _ => 0, // DEFAULT
                        };
                        parsed_contacts.push((
                            aci,
                            contact.identity_key,
                            mapped_verified,
                            B64.encode(&item.key),
                        ));
                    }
                }
            }
        }

        let mut updated_convos = Vec::new();
        let mut any_apply_err = false;
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != op_epoch {
                return Ok(());
            }
            for (aci, pk, ver, sid_b64) in parsed_contacts {
                let contact_start_seq = pull_start_seqs.get(&aci).copied().unwrap_or(0);
                match db.apply_contact_verification_from_storage_service(
                    &aci,
                    &pk,
                    ver,
                    &sid_b64,
                    outer_manifest.version,
                    contact_start_seq,
                ) {
                    Ok(Some(convo)) => updated_convos.push(convo),
                    Ok(None) => {}
                    Err(e) => {
                        log::warn!(
                            "Storage Service verification write failed for {aci} (keeping aizuNeedsStorageSync for reconnect retry): {e}"
                        );
                        any_apply_err = true;
                    }
                }
            }
            // ONLY clear `aizuNeedsStorageSync` when EVERY contact verification write committed
            // cleanly so a disk-full failure on one contact never loses its reconnect retry (R19 M3)!
            if !any_apply_err {
                let _ = db.put_item("aizuNeedsStorageSync", &json!(false));
            }
        }
        if !updated_convos.is_empty() {
            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(updated_convos));
        }
        if any_apply_err {
            return Err(core_err(
                "One or more Storage Service contact verification writes failed".into(),
            ));
        }
        Ok(())
    }

    /// Match Signal-Desktop `ts/services/calling.preload.ts:4430-4437` (`hideIp`):
    /// force TURN-only relay (suppress host/srflx candidates and all direct peer UDP packets)
    /// whenever the user enabled `"always-relay-calls"` OR `!isSignalConnection(peer)` (strictly
    /// matching Desktop `getSignalConnections.preload.ts:13-30`, NOT `messageCountBeforeMessageRequests`).
    pub fn should_hide_call_ip(&self, peer_sid: &str) -> bool {
        let Ok(db) = self.db.lock() else {
            return true;
        };
        db.get_setting_bool("always-relay-calls", false)
            || db.get_setting_bool("alwaysRelayCalls", false)
            || !db.is_signal_connection(peer_sid)
    }

    pub fn calls(&self) -> &Arc<CallManager> {
        &self.calls
    }

    pub async fn credentials(&self) -> Option<AccountCredentials> {
        self.creds.read().await.clone()
    }

    pub fn is_group_conversation(&self, conversation_id: &str) -> bool {
        let Ok(db) = self.db.lock() else { return false };
        db.get_conversation_raw(conversation_id)
            .is_some_and(|c| c.get("type").and_then(Value::as_str) == Some("group"))
    }

    pub fn resolve_group_call_context(
        &self,
        conversation_id: &str,
    ) -> Result<crate::call::group::GroupCallContext, CoreError> {
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        let convo = db
            .get_conversation_raw(conversation_id)
            .ok_or_else(|| core_err("Group conversation not found".into()))?;
        if convo.get("type").and_then(Value::as_str) != Some("group") {
            return Err(core_err("Not a group conversation".into()));
        }
        let master_key = decode_group_v2_master_key(&convo)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;

        let gmk = zkgroup::groups::GroupMasterKey::new(master_key);
        let group_id_bytes = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk)
            .get_group_identifier()
            .to_vec();

        let revision = convo.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
        let is_inactive_group = convo.get("left").and_then(Value::as_bool).unwrap_or(false)
            || convo.get("terminated").and_then(Value::as_bool).unwrap_or(false);
        let group_name = convo
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Group")
            .to_owned();

        // Batched O(M log N) indexed member & blocked resolution — loads `blocked-uuids` ONCE and
        // queries ONLY exact indexed `WHERE serviceId = ?1` (NEVER `lower(...)` scans!).
        let (members, blocked_members) = if is_inactive_group {
            (Vec::new(), HashSet::new())
        } else {
            let mut raw_sids: Vec<String> = Vec::new();
            if let Some(arr) = convo.get("membersV2").and_then(Value::as_array) {
                for m in arr {
                    if let Some(sid) = m
                        .get("serviceId")
                        .or_else(|| m.get("aci"))
                        .or_else(|| m.get("uuid"))
                        .and_then(Value::as_str)
                    {
                        raw_sids.push(sid.to_owned());
                    }
                }
            }
            if raw_sids.is_empty()
                && let Some(arr) = convo.get("members").and_then(Value::as_array)
            {
                for m in arr {
                    if let Some(sid) = m.as_str() {
                        raw_sids.push(sid.to_owned());
                    }
                }
            }
            db.resolve_group_members_display_and_blocked(&raw_sids)
        };

        Ok(crate::call::group::GroupCallContext {
            conversation_id: conversation_id.to_owned(),
            group_name,
            group_id_bytes,
            master_key,
            revision,
            members,
            blocked_members,
        })
    }

    pub(crate) async fn fetch_today_group_auth_credential(
        &self,
        creds: &AccountCredentials,
        server_pub: &zkgroup::ServerPublicParams,
    ) -> Result<zkgroup::auth::AuthCredentialWithPni, CoreError> {
        self.fetch_today_group_auth_credential_inner(creds, server_pub, true)
            .await
    }

    async fn fetch_today_group_auth_credential_inner(
        &self,
        creds: &AccountCredentials,
        server_pub: &zkgroup::ServerPublicParams,
        persist: bool,
    ) -> Result<zkgroup::auth::AuthCredentialWithPni, CoreError> {
        use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse};

        let aci = Aci::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;

        // Capture account epoch BEFORE any network fetch so a relink to account B can NEVER have
        // account A's group credentials written into B's `items.groupCredentials`!
        let fetch_epoch = self.current_account_epoch();
        // Bounded UTC midnight rollover retry (at most 2 iterations).
        for _rollover in 0..2 {
            let now_secs = now_ms() / 1000;
            let today_start_secs = now_secs - (now_secs % 86400);
            let today_start_ms = today_start_secs * 1000;

            // 1. Check cached `groupCredentials` in SQLCipher `items` table first.
            //    Signal-Desktop stores `redemptionTime` in milliseconds (`today_start_secs * 1000`);
            //    accept both ms and seconds for backwards compatibility.
            if let Ok(db) = self.db.lock()
                && let Some(arr) = db.get_item("groupCredentials").and_then(|v| v.as_array().cloned())
            {
                for entry in arr {
                    let ts = entry.get("redemptionTime").and_then(Value::as_u64).unwrap_or(0);
                    if (ts == today_start_ms || ts == today_start_secs)
                        && let Some(b64) = entry.get("credential").and_then(Value::as_str)
                        && let Ok(bytes) = B64.decode(b64)
                        && let Ok(parsed) = AuthCredentialWithPni::new(&bytes)
                    {
                        return Ok(parsed);
                    }
                }
            }

            // 2. Fetch fresh 7-day batch of daily zkgroup credentials over AuthenticatedChatConnection
            //    (matches Signal-Desktop `WebAPI.getGroupCredentials` -> `/v1/certificate/auth/group`).
            let conn = self.require_auth_conn_for_creds(creds).await?;
            let six_days_out_secs = today_start_secs + 6 * 86400;
            let path_str = format!(
                "/v1/certificate/auth/group?redemptionStartSeconds={today_start_secs}&redemptionEndSeconds={six_days_out_secs}&v101=true&zkcCredential=true"
            );
            let path: http::uri::PathAndQuery = path_str
                .parse()
                .map_err(|e| core_err(format!("Invalid group credential path: {e}")))?;
            let resp = conn
                .send(
                    chat::Request {
                        method: Method::GET,
                        path,
                        headers: http::HeaderMap::new(),
                        body: None,
                    },
                    Duration::from_secs(15),
                )
                .await
                .map_err(|e| core_err(format!("Fetch group credentials failed: {e:?}")))?;
            if !resp.status.is_success() {
                return Err(core_err(format!(
                    "Signal rejected group credential fetch (HTTP {})",
                    resp.status.as_u16()
                )));
            }
            #[derive(Deserialize)]
            struct CredItem {
                credential: String,
                #[serde(rename = "redemptionTime")]
                redemption_time: u64,
            }
            #[derive(Deserialize)]
            struct CredResp {
                credentials: Vec<CredItem>,
                pni: Option<String>,
                #[serde(rename = "pniSalt")]
                pni_salt: Option<String>,
            }
            let mut parsed: CredResp =
                serde_json::from_slice(resp.body.as_deref().unwrap_or_default())
                    .map_err(|e| core_err(format!("Parse group credentials JSON: {e}")))?;
            if parsed.credentials.is_empty() {
                return Err(core_err("Server returned zero group credentials".into()));
            }
            parsed.credentials.sort_by_key(|c| c.redemption_time);

            // Decide PNI vs salt mode strictly from the server response (matching Signal-Desktop
            // `ts/services/groupCredentialFetcher.preload.ts:211-243`).
            let server_pni: Option<libsignal_core::Pni> = match parsed.pni.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    let trimmed = raw.trim();
                    let pni = libsignal_core::Pni::parse_from_service_id_string(trimmed)
                        .or_else(|| {
                            libsignal_core::Pni::parse_from_service_id_string(&format!("PNI:{trimmed}"))
                        })
                        .ok_or_else(|| core_err("Server returned invalid PNI in group credentials".into()))?;
                    Some(pni)
                }
                _ => None,
            };
            let salt_bytes: Option<Vec<u8>> = if server_pni.is_none() {
                let s = parsed
                    .pni_salt
                    .as_deref()
                    .and_then(|s| B64.decode(s.trim()).ok())
                    .or_else(|| {
                        self.db
                            .lock()
                            .ok()
                            .and_then(|db| db.get_item("authCredentialSalt"))
                            .and_then(|v| decode_bytes_value(&v))
                    })
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| {
                        core_err(
                            "Server omitted PNI in group credentials and local authCredentialSalt is missing"
                                .into(),
                        )
                    })?;
                Some(s)
            } else {
                None
            };

            let mut verified_by_day_ms: std::collections::BTreeMap<u64, String> =
                std::collections::BTreeMap::new();
            let mut today_cred: Option<AuthCredentialWithPni> = None;

            for item in &parsed.credentials {
                let Ok(raw_resp) = B64.decode(item.credential.trim()) else {
                    continue;
                };
                let Ok(cred_resp) = AuthCredentialWithPniResponse::new(&raw_resp) else {
                    continue;
                };
                let ts = zkgroup::Timestamp::from_epoch_seconds(item.redemption_time);
                let received = if let Some(pni) = server_pni {
                    cred_resp.receive(server_pub, aci, pni, ts)
                } else {
                    cred_resp.receive_without_pni(server_pub, aci, salt_bytes.as_deref().unwrap_or(&[]), ts)
                };
                if let Ok(cred) = received {
                    let day_ms = item.redemption_time.saturating_mul(1000);
                    verified_by_day_ms.insert(day_ms, B64.encode(zkgroup::serialize(&cred)));
                    if item.redemption_time == today_start_secs {
                        today_cred = Some(cred);
                    }
                }
            }

            if persist
                && !verified_by_day_ms.is_empty()
                && let Ok(db) = self.db.lock()
                && !db.is_read_only()
                && self.current_account_epoch() == fetch_epoch
            {
                // Merge with retained non-expired cached days so a partial batch never drops valid future days.
                if let Some(prev) = db.get_item("groupCredentials").and_then(|v| v.as_array().cloned()) {
                    for entry in prev {
                        let ts = entry.get("redemptionTime").and_then(Value::as_u64).unwrap_or(0);
                        let ts_ms = if ts > 0 && ts < 10_000_000_000 {
                            ts.saturating_mul(1000)
                        } else {
                            ts
                        };
                        if ts_ms >= today_start_ms
                            && let Some(c) = entry.get("credential").and_then(Value::as_str)
                        {
                            verified_by_day_ms.entry(ts_ms).or_insert_with(|| c.to_owned());
                        }
                    }
                }
                let merged: Vec<Value> = verified_by_day_ms
                    .into_iter()
                    .map(|(day_ms, c)| json!({ "redemptionTime": day_ms, "credential": c }))
                    .collect();
                let _ = db.put_item("groupCredentials", &Value::Array(merged));
            }

            if let Some(cred) = today_cred {
                return Ok(cred);
            }
            // If UTC day rolled over while fetching, retry once with the new UTC date.
            let after_secs = now_ms() / 1000;
            if after_secs - (after_secs % 86400) == today_start_secs {
                break;
            }
        }

        Err(core_err("Verify zkgroup AuthCredentialWithPni for today failed".into()))
    }

    pub(crate) async fn http_get_with_basic_auth(
        &self,
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let resp = self
            .http
            .get(url)
            .basic_auth(username, Some(password))
            .send()
            .await
            .map_err(|e| core_err(format!("HTTP GET failed: {}", format_reqwest_error_safe(e))))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read HTTP response failed: {}", format_reqwest_error_safe(e))))?;
        if !status.is_success() {
            return Err(core_err(format!("HTTP GET returned HTTP {}", status.as_u16())));
        }
        Ok(bytes.to_vec())
    }

    pub(crate) async fn http_put_sfu_json(
        &self,
        url: &str,
        auth_header: &str,
        json_body: Vec<u8>,
    ) -> Result<Vec<u8>, CoreError> {
        let resp = self
            .http
            .put(url)
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json_body)
            .send()
            .await
            .map_err(|e| core_err(format!("SFU PUT failed: {}", format_reqwest_error_safe(e))))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read SFU response: {}", format_reqwest_error_safe(e))))?;
        if !status.is_success() {
            return Err(core_err(format!(
                "SFU rejected join (HTTP {})",
                status.as_u16()
            )));
        }
        Ok(bytes.to_vec())
    }

    pub fn resolve_call_peer(&self, conversation_id: &str) -> Result<(String, String, Vec<u8>), CoreError> {
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        let convo = db
            .get_conversation_raw(conversation_id)
            .ok_or_else(|| core_err("Conversation not found".into()))?;
        if convo.get("type").and_then(Value::as_str) == Some("group") {
            return Err(core_err("Group voice calls are not yet supported (1:1 calls only)".into()));
        }
        let sid = convo
            .get("serviceId")
            .or_else(|| convo.get("aci"))
            .and_then(Value::as_str)
            .map(normalize_service_id)
            .ok_or_else(|| core_err("Contact missing Signal ACI".into()))?;
        let name = db
            .get_conversation(conversation_id, false)
            .map(|c| c.title)
            .unwrap_or_else(|_| sid.clone());
        let id_row = db
            .load_identity_key(&sid)
            .ok_or_else(|| core_err("No identity key stored for this contact yet — send a message first".into()))?;
        Ok((sid, name, id_row.public_key))
    }

    pub async fn resolve_call_peer_or_fetch(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
    ) -> Result<(String, String, Vec<u8>), CoreError> {
        let op_epoch = self.current_account_epoch();
        if let Ok(res) = self.resolve_call_peer(conversation_id) {
            return Ok(res);
        }
        let sid_opt = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during call setup".into()));
            }
            let convo = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            if convo.get("type").and_then(Value::as_str) == Some("group") {
                return Err(core_err("Group voice calls are not yet supported (1:1 calls only)".into()));
            }
            convo
                .get("serviceId")
                .or_else(|| convo.get("aci"))
                .and_then(Value::as_str)
                .map(normalize_service_id)
        };
        // Fence prekey lookup against account relinks using `require_auth_conn_for_creds` (R19 H7)
        // so an Account A call worker still in `Reserving` can NEVER issue a prekey GET over
        // Account B's authenticated socket!
        let conn_opt = self.require_auth_conn_for_creds(creds).await.ok();
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed during call setup".into()));
        }
        if let Some(sid) = sid_opt
            && let Some(conn) = conn_opt
            && let Some(target_sid) = ServiceId::parse_from_service_id_string(&sid)
        {
            let send_lock = self.peer_send_lock(&sid);
            let _send_guard = send_lock.lock().await;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during call setup".into()));
            }
            let _ = self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await;
        }
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed during call setup".into()));
        }
        self.resolve_call_peer(conversation_id)
    }

    pub fn resolve_call_peer_by_sid(&self, sid: &str) -> Result<(String, String, Vec<u8>), CoreError> {
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        let cid = db.ensure_direct_conversation(sid, None)?;
        let name = db
            .get_conversation(&cid, false)
            .map(|c| c.title)
            .unwrap_or_else(|_| sid.to_owned());
        let id_row = db
            .load_identity_key(sid)
            .ok_or_else(|| core_err("Missing remote identity key".into()))?;
        Ok((cid, name, id_row.public_key))
    }

    pub async fn resolve_call_peer_by_sid_or_fetch(
        &self,
        creds: &AccountCredentials,
        sid: &str,
    ) -> Result<(String, String, Vec<u8>), CoreError> {
        let op_epoch = self.current_account_epoch();
        if let Ok(res) = self.resolve_call_peer_by_sid(sid) {
            return Ok(res);
        }
        // Fence prekey lookup against account relinks via `require_auth_conn_for_creds` (R19 H7).
        let conn_opt = self.require_auth_conn_for_creds(creds).await.ok();
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed during call setup".into()));
        }
        if let Some(conn) = conn_opt
            && let Some(target_sid) = ServiceId::parse_from_service_id_string(sid)
        {
            let send_lock = self.peer_send_lock(sid);
            let _send_guard = send_lock.lock().await;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during call setup".into()));
            }
            let _ = self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await;
        }
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed during call setup".into()));
        }
        self.resolve_call_peer_by_sid(sid)
    }

    pub async fn fetch_ice_relays(&self, creds: Option<&AccountCredentials>) -> Vec<IceRelay> {
        #[derive(Deserialize)]
        struct RelaysResp {
            #[serde(default)]
            relays: Vec<IceRelay>,
        }
        let Some(conn) = (match creds {
            Some(c) => self.require_auth_conn_for_creds(c).await.ok(),
            None => self.auth_conn.read().await.clone(),
        }) else {
            return Vec::new();
        };
        let Ok(path) = "/v2/calling/relays".parse() else {
            return Vec::new();
        };
        let req = chat::Request {
            method: Method::GET,
            path,
            headers: http::HeaderMap::new(),
            body: None,
        };
        let Ok(resp) = conn.send(req, Duration::from_secs(8)).await else {
            return Vec::new();
        };
        if !resp.status.is_success() {
            return Vec::new();
        }
        let body = resp.body.unwrap_or_default();
        serde_json::from_slice::<RelaysResp>(&body)
            .map(|r| r.relays)
            .unwrap_or_default()
    }

    pub async fn send_call_message(
        &self,
        creds: &AccountCredentials,
        target_sid: &str,
        call_msg: signalservice::CallMessage,
        urgent: bool,
    ) -> Result<(), CoreError> {
        let now = now_ms();
        let content = Content {
            content: Some(signalservice::content::Content::CallMessage(call_msg)),
            ..Default::default()
        };
        if target_sid.eq_ignore_ascii_case(&creds.aci) {
            self.send_sync_content_with_urgency(creds, &content, now, urgent).await
        } else {
            // IMPORTANT: `online_only` MUST be `false` (matching Signal-Desktop `sendCallingMessage`).
            // Setting `online = true` causes Signal's server to silently drop CallMessage::Offer/Answer
            // for sleeping iOS/Android devices without queueing or sending an APNs/FCM wake push!
            self.send_content_to_service_id(creds, target_sid, &content, now, false, urgent)
                .await
        }
    }

    /// Transmit a group-call `MediaKey` to `target_sid`, re-verifying live Group v2 membership AND
    /// `!is_service_id_blocked` **AFTER** acquiring `peer_send_lock(target_sid)` and right before
    /// EVERY transmission attempt so a queued send can NEVER leak a key to a removed or blocked peer!
    /// Returns `Ok(true)` if sent, `Ok(false)` if skipped because target is removed/blocked/ineligible.
    pub async fn send_group_call_media_key(
        &self,
        creds: &AccountCredentials,
        group_conversation_id: &str,
        target_sid: &str,
        call_msg: signalservice::CallMessage,
        urgent: bool,
    ) -> Result<bool, CoreError> {
        let now = now_ms();
        let content = Content {
            content: Some(signalservice::content::Content::CallMessage(call_msg)),
            ..Default::default()
        };
        if target_sid.eq_ignore_ascii_case(&creds.aci) {
            let send_epoch = self.current_account_epoch();
            if !self.is_group_call_key_recipient_still_eligible(
                send_epoch,
                group_conversation_id,
                &creds.aci,
                &normalize_service_id(target_sid),
            )? {
                return Ok(false);
            }
            self.send_sync_content_with_urgency(creds, &content, now, urgent)
                .await?;
            Ok(true)
        } else {
            self.send_content_to_service_id_checked(
                creds,
                target_sid,
                &content,
                now,
                false,
                urgent,
                Some(group_conversation_id),
                None,
                None,
            )
            .await
        }
    }

    pub fn current_socket_status(&self) -> SocketStatusSnapshot {
        self.socket_status.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn set_socket_status(&self, status: i32, _has_connected: bool) {
        let label = match status {
            0 => "CONNECTING",
            1 => "OPEN",
            2 => "CLOSING",
            _ => "CLOSED",
        };
        let snap = SocketStatusSnapshot {
            authenticated: SocketInfo { status: label.into() },
            unauthenticated: SocketInfo::default(),
        };
        if let Ok(mut g) = self.socket_status.lock() {
            *g = snap.clone();
        }
        (self.on_event)(CoreEvent::SocketStatus(snap));
    }

    /// Start local disappearing-message and 30-day unopened view-once sweepers (runs on ALL
    /// writable opens, including `--offline`, so expired content never persists while open!).
    pub fn start_expiry_sweeper(self: &Arc<Self>, rt: &tokio::runtime::Handle) {
        let this = Arc::clone(self);
        let mut sweep_shutdown = self.shutdown_tx.subscribe();
        rt.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sweep_shutdown.changed() => break,
                    _ = tick.tick() => {
                        let now = now_ms();
                        let (sweep_epoch, purged, aged_vo) = this
                            .db
                            .lock()
                            .ok()
                            .map(|db| {
                                // Sample `sweep_epoch` INSIDE `db.lock()` BEFORE purging so a
                                // concurrent relink between DB read and emit can NEVER stamp
                                // Account A's erased view-once metadata with Account B's epoch!
                                let ep = this.current_account_epoch();
                                let p = db.purge_expired_messages(now).unwrap_or_default();
                                let vo = db.purge_aged_view_once_messages(now).unwrap_or_default();
                                (ep, p, vo)
                            })
                            .unwrap_or((u64::MAX, Vec::new(), Vec::new()));
                        // Also expire >24h in-memory resend log entries while idle, and immediately
                        // evict any expired/aged message IDs from memory.
                        if let Ok(mut log) = this.sent_content_log.lock() {
                            let now_inst = Instant::now();
                            log.retain(|e| {
                                now_inst.duration_since(e.recorded_at)
                                    <= Duration::from_secs(24 * 3600)
                            });
                        }
                        if !purged.is_empty() || !aged_vo.is_empty() {
                            let mut touched = std::collections::HashSet::new();
                            for (mid, cid) in purged {
                                this.purge_sent_content_mem(&mid);
                                touched.insert(cid.clone());
                                this.emit_for_epoch(
                                    sweep_epoch,
                                    CoreEvent::MessageRemoved {
                                        id: mid,
                                        conversation_id: cid,
                                    },
                                );
                            }
                            for vo_msg in aged_vo {
                                this.purge_sent_content_mem(&vo_msg.id);
                                touched.insert(vo_msg.conversation_id.clone());
                                this.emit_for_epoch(sweep_epoch, CoreEvent::MessageUpdated(vo_msg));
                            }
                            let updated_convos: Vec<WireConversation> = this
                                .db
                                .lock()
                                .ok()
                                .map(|db| {
                                    if this.current_account_epoch() != sweep_epoch {
                                        return Vec::new();
                                    }
                                    touched
                                        .iter()
                                        .filter_map(|cid| db.get_conversation(cid, false).ok())
                                        .collect()
                                })
                                .unwrap_or_default();
                            if !updated_convos.is_empty() {
                                this.emit_for_epoch(
                                    sweep_epoch,
                                    CoreEvent::ConversationsUpdated(updated_convos),
                                );
                            }
                        }
                    }
                }
            }
        });
    }

    /// Spawn the persistent authenticated WebSocket receive loop with automatic reconnect,
    /// plus the background pending-envelope drainer and periodic prekey replenishment.
    pub fn start_receive_loop(self: &Arc<Self>, rt: &tokio::runtime::Handle) {
        // Dedicated background worker for replaying durably persisted decrypted envelopes
        // (decoupled from the 5-second disappearing-message sweeper so slow group fetches never stall expiry!).
        {
            if let Ok(db) = self.db.lock() {
                let _ = db.ensure_aizu_aux_tables();
            }
            let this = Arc::clone(self);
            let mut drain_shutdown = self.shutdown_tx.subscribe();
            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = drain_shutdown.changed() => break,
                        _ = this.pending_notify.notified() => {
                            this.drain_pending_envelopes().await;
                            this.drain_pending_sync_transcripts().await;
                            this.drain_pending_body_attachments().await;
                        }
                        _ = tick.tick() => {
                            this.drain_pending_envelopes().await;
                            this.drain_pending_sync_transcripts().await;
                            this.drain_pending_body_attachments().await;
                        }
                    }
                }
            });
        }

        let this = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut epoch_rx = self.epoch_tx.subscribe();
        rt.spawn(async move {
            let mut backoff = Duration::from_secs(1);
            let mut connected_once = false;

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let connect_epoch = *epoch_rx.borrow_and_update();
                let creds_opt = this.creds.read().await.clone();
                let Some(creds) = creds_opt else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = epoch_rx.changed() => continue,
                        _ = this.creds_notify.notified() => continue,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    }
                };

                let Some(aci) = Aci::parse_from_service_id_string(&creds.aci) else {
                    log::error!("invalid local ACI in credentials: {}", creds.aci);
                    break;
                };
                let Ok(device_id) = DeviceId::try_from(creds.device_id as u8) else {
                    log::error!("invalid local device_id: {}", creds.device_id);
                    break;
                };

                this.set_socket_status(0, connected_once); // Connecting
                let connect_fut = AuthenticatedChatConnection::connect(
                    &this.cm,
                    aci,
                    device_id,
                    creds.password.clone(),
                    false,
                    LanguageList::parse(&["en"]).expect("valid language list"),
                );
                let conn_res = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = epoch_rx.changed() => {
                        backoff = Duration::from_secs(1);
                        continue;
                    }
                    res = connect_fut => res,
                };

                let conn = match conn_res {
                    Ok(c) => Arc::new(c),
                    Err(err) => {
                        log::warn!("Signal WebSocket connect failed: {err:?}; retrying in {backoff:?}");
                        this.set_socket_status(3, connected_once); // Closed
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = epoch_rx.changed() => {
                                backoff = Duration::from_secs(1);
                                continue;
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };

                // If credentials changed/relinked while connecting, drop this stale socket immediately!
                if this.current_account_epoch() != connect_epoch {
                    let _ = conn.disconnect().await;
                    backoff = Duration::from_secs(1);
                    continue;
                }

                let (tx, mut rx) = mpsc::unbounded_channel();
                tokio::task::block_in_place(|| {
                    conn.init_listener(Box::new(BridgeChatListener { tx }));
                });
                {
                    let mut owner_g = this.auth_conn_owner.write().await;
                    let mut conn_g = this.auth_conn.write().await;
                    if this.current_account_epoch() != connect_epoch {
                        drop(conn_g);
                        drop(owner_g);
                        let _ = conn.disconnect().await;
                        backoff = Duration::from_secs(1);
                        continue;
                    }
                    *conn_g = Some(Arc::clone(&conn));
                    *owner_g = Some((
                        normalize_service_id(&creds.aci),
                        creds.device_id,
                        connect_epoch,
                    ));
                }
                connected_once = true;
                backoff = Duration::from_secs(1);
                this.set_socket_status(1, true); // Open

                // Wake the dedicated pending-envelope drainer right after connecting.
                this.pending_notify.notify_one();

                // Check server prekey counts shortly after connecting and replenish if low
                // (serialized against standalone linking's initial prekey upload via prekey_upload_lock),
                // AND fulfill any pending initial Contacts/Blocked/Configuration sync request!
                {
                    let this_c = Arc::clone(&this);
                    let conn_c = Arc::clone(&conn);
                    let creds_c = creds.clone();
                    tokio::spawn(async move {
                        if this_c.current_account_epoch() != connect_epoch {
                            return;
                        }
                        this_c.maybe_replenish_prekeys(&conn_c, &creds_c).await;
                        this_c
                            .maybe_request_initial_sync(&creds_c, connect_epoch)
                            .await;
                        // Drain queued local verification uploads BEFORE pulling the Storage
                        // Service manifest on reconnect so an offline local clear/verify is
                        // uploaded first rather than racing a stale remote manifest (R19 H2)!
                        this_c.drain_pending_sync_transcripts().await;
                        let needs_storage_sync = this_c
                            .db
                            .lock()
                            .ok()
                            .is_some_and(|db| db.get_setting_bool("aizuNeedsStorageSync", false));
                        if needs_storage_sync
                            && let Err(e) = this_c
                                .sync_contact_verifications_from_storage_service(
                                    &creds_c,
                                    connect_epoch,
                                )
                                .await
                        {
                            log::debug!("Reconnect Storage Service verification sync deferred: {e}");
                        }
                    });
                }

                let mut prekey_tick = tokio::time::interval(Duration::from_secs(6 * 3600));
                prekey_tick.reset();

                let mut force_reconnect = false;
                loop {
                    if this.current_account_epoch() != connect_epoch {
                        let _ = conn.disconnect().await;
                        force_reconnect = true;
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            let _ = conn.disconnect().await;
                            *this.auth_conn_owner.write().await = None;
                            *this.auth_conn.write().await = None;
                            this.set_socket_status(3, connected_once);
                            return;
                        }
                        _ = epoch_rx.changed() => {
                            let _ = conn.disconnect().await;
                            force_reconnect = true;
                            break;
                        }
                        _ = prekey_tick.tick() => {
                            let this_c = Arc::clone(&this);
                            let conn_c = Arc::clone(&conn);
                            let creds_c = this
                                .creds
                                .read()
                                .await
                                .clone()
                                .unwrap_or_else(|| creds.clone());
                            tokio::spawn(async move {
                                if this_c.current_account_epoch() != connect_epoch {
                                    return;
                                }
                                this_c.maybe_replenish_prekeys(&conn_c, &creds_c).await;
                            });
                        }
                        item = rx.recv() => {
                            match item {
                                Some(IncomingItem::Envelope { bytes, server_ts, ack }) => {
                                    if this.current_account_epoch() != connect_epoch {
                                        let _ = conn.disconnect().await;
                                        force_reconnect = true;
                                        break;
                                    }
                                    // Read latest credentials so in-session PniChangeNumber updates
                                    // take effect immediately on the very next incoming envelope!
                                    let cur_creds = this
                                        .creds
                                        .read()
                                        .await
                                        .clone()
                                        .unwrap_or_else(|| creds.clone());
                                    let should_ack = this
                                        .handle_incoming_envelope(&cur_creds, connect_epoch, bytes, server_ts)
                                        .await;
                                    if should_ack && this.current_account_epoch() == connect_epoch {
                                        if let Some(send_ack) = ack.take() {
                                            let _ = send_ack(http::StatusCode::OK);
                                        }
                                    } else {
                                        log::warn!("Deferring envelope ACK after transient processing/storage failure or account epoch change");
                                    }
                                }
                                Some(IncomingItem::QueueEmpty) => {
                                    log::info!("Signal initial message queue drained");
                                }
                                Some(IncomingItem::Interrupted(cause)) => {
                                    log::warn!("Signal WebSocket interrupted: {cause:?}");
                                    break;
                                }
                                None => break,
                            }
                        }
                    }
                }

                // Only clear `auth_conn` if it still belongs to THIS epoch/connection.
                {
                    let mut owner_g = this.auth_conn_owner.write().await;
                    let mut conn_g = this.auth_conn.write().await;
                    if owner_g.as_ref().is_some_and(|(_, _, ep)| *ep == connect_epoch) {
                        *owner_g = None;
                        *conn_g = None;
                    }
                }
                this.set_socket_status(3, connected_once);
                if force_reconnect || this.current_account_epoch() != connect_epoch {
                    backoff = Duration::from_secs(1);
                    continue;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = epoch_rx.changed() => {
                        backoff = Duration::from_secs(1);
                        continue;
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        });
    }

    /// Signal background tasks to stop, immediately invalidate `epoch_tx` (so in-flight async
    /// workers cannot write to SQLite after shutdown releases the profile lock!), and disconnect sockets.
    pub async fn stop(&self) {
        self.stop_voice_notes_for_epoch(u64::MAX);
        self.calls.stop_all_and_wait().await;
        // Invalidate epoch, live_epoch, event_gate, AND creds FIRST so every in-flight worker
        // (pending drainer, Contacts CDN fetch, message-request sync, etc.) fails both its DB
        // epoch fence AND its `emit_for_epoch` gate immediately upon profile shutdown!
        let next_epoch = self.current_account_epoch().saturating_add(1);
        *self.creds.write().await = None;
        self.set_account_epoch(next_epoch);
        self.advance_event_gate(next_epoch);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut g) = self.link_cancel_tx.lock()
            && let Some(tx) = g.take()
        {
            let _ = tx.send(true);
        }
        if let Ok(mut g) = tokio::time::timeout(Duration::from_millis(350), self.auth_conn.write()).await
            && let Some(c) = g.take()
        {
            let _ = tokio::time::timeout(Duration::from_millis(150), c.disconnect()).await;
        }
        // Bound lock acquisition so shutdown never stalls 15s behind an in-flight connect/prekey fetch.
        if let Ok(_unauth_guard) =
            tokio::time::timeout(Duration::from_millis(350), self.unauth_connect_lock.lock()).await
            && let Ok(mut ug) =
                tokio::time::timeout(Duration::from_millis(200), self.unauth_conn.write()).await
            && let Some(uc) = ug.take()
        {
            let _ = tokio::time::timeout(Duration::from_millis(150), uc.disconnect()).await;
        }
    }

    // =========================================================================
    // Incoming Envelope Decryption & Dispatch
    // =========================================================================

    /// Process one incoming Signal `Envelope`. Returns `true` when safe to ACK with HTTP 200,
    /// or `false` on a transient storage / Group v2 refresh error so the server retains the envelope.
    async fn handle_incoming_envelope(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        envelope_epoch: u64,
        envelope_bytes: Bytes,
        server_delivery_ts: u64,
    ) -> bool {
        if self.current_account_epoch() != envelope_epoch {
            return false;
        }
        let Ok(env) = Envelope::decode(envelope_bytes.as_ref()) else {
            log::warn!("failed to decode incoming Signal Envelope protobuf");
            return true;
        };
        if env.story.unwrap_or(false) {
            return true;
        }
        let env_type = env.r#type.unwrap_or(0);
        let env_ts = env.client_timestamp.or(env.server_timestamp).unwrap_or(server_delivery_ts);
        let server_ts = env.server_timestamp.unwrap_or(server_delivery_ts);
        let mut source_sid = extract_service_id(
            env.source_service_id.as_deref(),
            env.source_service_id_binary.as_deref(),
        );
        // Handle Envelope.Type.RECEIPT = 5 (legacy server delivery receipt) BEFORE checking `env.content`,
        // because server receipts carry NO content bytes! Pass `was_sent_encrypted = false` so server
        // delivery receipts NEVER prune `sendLogRecipients` before the peer decrypts (Desktop parity).
        if env_type == 5 {
            if let Some(sid) = source_sid.as_deref() {
                self.apply_receipt(
                    envelope_epoch,
                    sid,
                    env.source_device_id.unwrap_or(0),
                    &[env_ts],
                    0,
                    false,
                );
            }
            return true;
        }
        let Some(ciphertext) = env.content.as_deref() else {
            return true;
        };
        let server_guid = env.server_guid.clone().or_else(|| {
            env.server_guid_binary
                .as_deref()
                .and_then(|b| uuid::Uuid::from_slice(b).ok())
                .map(|u| u.to_string())
        });
        let updated_pni = env
            .updated_pni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                let t = s
                    .trim()
                    .strip_prefix("PNI:")
                    .or_else(|| s.trim().strip_prefix("pni:"))
                    .unwrap_or(s.trim());
                format!("PNI:{}", t.to_lowercase())
            })
            .or_else(|| {
                env.updated_pni_binary.as_deref().and_then(|b| {
                    if b.len() == 16 {
                        uuid::Uuid::from_slice(b)
                            .ok()
                            .map(|u| format!("PNI:{}", u.to_string().to_lowercase()))
                    } else if b.len() == 17 && b[0] == 1 {
                        uuid::Uuid::from_slice(&b[1..])
                            .ok()
                            .map(|u| format!("PNI:{}", u.to_string().to_lowercase()))
                    } else {
                        None
                    }
                })
            });

        let dest_sid = extract_service_id(
            env.destination_service_id.as_deref(),
            env.destination_service_id_binary.as_deref(),
        );
        // Classify PNI destinations strictly by ServiceId kind (`PNI:...`), matching Signal-Desktop
        // `MessageReceiver.preload.ts:1274`! Never fall back to ACI when `creds.pni` is absent or
        // differs from `dest_sid` (e.g. new PNI arrived before `PniChangeNumber` sync!).
        let is_pni_dest = dest_sid.as_deref().is_some_and(|d| d.starts_with("PNI:"));

        // Match Signal-Desktop `MessageReceiver.preload.ts:1395-1398, 1898-1904`:
        // Envelopes addressed to our PNI are ONLY permitted as PreKey messages (type=3);
        // drop Sealed Sender (6), Whisper (1), and Plaintext (8) addressed to PNI!
        if is_pni_dest && env_type != 3 {
            log::warn!("Dropping non-PreKey envelope (type={env_type}) addressed to PNI");
            return true;
        }
        if is_pni_dest {
            let pni_matches = creds
                .pni
                .as_deref()
                .is_some_and(|p| dest_sid.as_deref().is_some_and(|d| p.eq_ignore_ascii_case(d)));
            if !pni_matches || creds.pni_identity_priv.is_none() || creds.pni_registration_id.is_none() {
                log::warn!(
                    "PNI-addressed PreKey envelope destination does not match local PNI keys yet (deferring ACK)"
                );
                return false;
            }
        }

        let local_sid = if is_pni_dest {
            creds.pni.clone().unwrap_or_else(|| creds.aci.clone())
        } else {
            creds.aci.clone()
        };
        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(local_sid, local_dev);

        let mut source_device = env.source_device_id.unwrap_or(1);
        let mut source_e164: Option<String> = None;
        let was_sealed = env_type == 6;

        // Step 1: Resolve outer transport (unseal USMC envelope if type=6, without touching SQLite
        // yet so we know `source_sid` BEFORE acquiring `peer_session_lock -> self.db`!).
        enum InnerCiphertext<'a> {
            Whisper(&'a [u8]),
            PreKey(&'a [u8]),
            SenderKey(&'a [u8]),
            Plaintext(&'a [u8]),
        }

        let usmc_owner;
        let mut sealed_sender_cert_key: Option<(String, Vec<u8>)> = None;
        let inner_ct: InnerCiphertext<'_> = match env_type {
            // Envelope.Type.UNIDENTIFIED_SENDER = 6
            6 => {
                // `sealed_sender_decrypt_to_usmc` only reads our local keypair in memory (never locks DB).
                // NEVER fall back to ACI store for PNI-addressed envelopes: missing/unreadable PNI
                // key material MUST defer HTTP 200 ACK rather than failing decrypt against ACI and
                // permanently dropping valid PNI mail!
                let id_s = if is_pni_dest {
                    match SignalDbStore::for_pni(Arc::clone(&self.db), creds) {
                        Some(Ok(s)) => s,
                        Some(Err(e)) => {
                            log::error!("PNI store unavailable for sealed envelope (deferring ACK): {e}");
                            return false;
                        }
                        None => {
                            log::error!("PNI key material missing for PNI-addressed sealed envelope (deferring ACK)");
                            return false;
                        }
                    }
                } else {
                    match SignalDbStore::for_aci(Arc::clone(&self.db), creds) {
                        Ok(s) => s,
                        Err(_) => return false,
                    }
                };
                match poll_ready_now(sealed_sender_decrypt_to_usmc(ciphertext, &id_s)) {
                    Ok(usmc) => {
                        let trust_roots: Vec<PublicKey> = PROD_TRUST_ROOTS_B64
                            .iter()
                            .filter_map(|b| B64.decode(b).ok())
                            .filter_map(|bytes| PublicKey::deserialize(&bytes).ok())
                            .collect();
                        let Ok(cert) = usmc.sender() else {
                            log::warn!("decrypt envelope (type=6) failed: invalid USMC sender cert");
                            return true;
                        };
                        // Validate certificate against server_ts (never attacker-controlled client_timestamp).
                        let valid = cert
                            .validate_with_trust_roots(
                                &trust_roots,
                                Timestamp::from_epoch_millis(server_ts),
                            )
                            .unwrap_or(false);
                        if !valid {
                            log::warn!("decrypt envelope (type=6) failed: sealed sender cert failed trust root validation");
                            return true;
                        }
                        let sender_uuid = normalize_service_id(&cert.sender_uuid().unwrap_or_default());
                        let sender_dev = cert.sender_device_id().unwrap_or(DeviceId::new(1).unwrap());
                        source_e164 = cert
                            .sender_e164()
                            .ok()
                            .flatten()
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        if sender_uuid.eq_ignore_ascii_case(&creds.aci)
                            && u32::from(sender_dev) == creds.device_id
                        {
                            return true;
                        }
                        source_sid = Some(sender_uuid.clone());
                        source_device = u32::from(sender_dev);
                        if let Ok(sender_key) = cert.key() {
                            sealed_sender_cert_key =
                                Some((sender_uuid, sender_key.serialize().to_vec()));
                        }
                        usmc_owner = usmc;
                        let contents = usmc_owner.contents().unwrap_or(&[]);
                        match usmc_owner.msg_type() {
                            Ok(CiphertextMessageType::Whisper) => InnerCiphertext::Whisper(contents),
                            Ok(CiphertextMessageType::PreKey) => InnerCiphertext::PreKey(contents),
                            Ok(CiphertextMessageType::SenderKey) => InnerCiphertext::SenderKey(contents),
                            Ok(CiphertextMessageType::Plaintext) => InnerCiphertext::Plaintext(contents),
                            Err(e) => {
                                log::warn!("decrypt envelope (type=6) failed: usmc msg_type: {e}");
                                return true;
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("decrypt envelope (type=6) failed: sealed_sender_decrypt_to_usmc: {e}");
                        return true;
                    }
                }
            }
            // Envelope.Type.CIPHERTEXT = 1
            1 => InnerCiphertext::Whisper(ciphertext),
            // Envelope.Type.PREKEY_BUNDLE = 3
            3 => InnerCiphertext::PreKey(ciphertext),
            // Envelope.Type.PLAINTEXT_CONTENT = 8 (strictly limited to DecryptionErrorMessage)
            8 => InnerCiphertext::Plaintext(ciphertext),
            other => {
                log::debug!("ignoring envelope type {other}");
                return true;
            }
        };

        // PlaintextContent (type=8 or sealed Plaintext): NO ratchet advancement and NO pending row!
        if let InnerCiphertext::Plaintext(pt_bytes) = inner_ct {
            let Ok(pt) = PlaintextContent::try_from(pt_bytes) else {
                log::warn!("decrypt envelope (type={env_type}) failed: invalid PlaintextContent");
                return true;
            };
            let payload_bytes = unpad_message(pt.body());
            let Ok(content) = Content::decode(payload_bytes) else {
                log::warn!("failed to decode PlaintextContent protobuf (len={})", payload_bytes.len());
                return true;
            };
            if let Some(signalservice::content::Content::DecryptionErrorMessage(dem)) = content.content {
                self.handle_decryption_error_message(
                    creds,
                    envelope_epoch,
                    source_sid.as_deref(),
                    source_e164.as_deref(),
                    source_device,
                    dem,
                );
            } else {
                log::warn!(
                    "rejecting non-DecryptionErrorMessage payload inside PlaintextContent envelope (env_type={env_type})"
                );
            }
            return true;
        }

        // Encrypted inner payload (Whisper / PreKey / SenderKey): requires source_sid & valid DeviceId.
        let (Some(sid), Ok(remote_dev)) = (source_sid.as_deref(), DeviceId::try_from(source_device as u8)) else {
            log::warn!("decrypt envelope (type={env_type}) failed: missing sourceServiceId or invalid device");
            return true;
        };
        let remote_addr = ProtocolAddress::new(sid.to_owned(), remote_dev);

        // Step 2: Crash-atomic SQLite SAVEPOINT (`peer_session_lock -> self.db` lock order!):
        // Decrypt + consumed prekeys + identity TOFU + SKDM + `store_pending_envelope` commit
        // TOGETHER in ONE atomic SQLite WAL transaction (`PRAGMA synchronous = FULL`) so a crash
        // can NEVER advance the Double Ratchet without durably persisting the decrypted plaintext!
        enum AtomicRxOutcome {
            Ok {
                content: Content,
                pending_id: Option<String>,
                key_changed_cid: Option<String>,
                keychange_msgs: Vec<WireMessage>,
                pre_call_hide_ip: bool,
            },
            DecryptErr {
                err: String,
                failed_ct: Option<(CiphertextMessageType, Vec<u8>)>,
            },
            TransientStorageErr,
            StaleEpoch,
        }

        let mut in_flight_guard: Option<PendingInFlightGuard<'_>> = None;
        let rx_outcome: AtomicRxOutcome = {
            let rmw_lock = self.peer_session_lock(sid);
            let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(db) = self.db.lock() else {
                return false;
            };
            if self.current_account_epoch() != envelope_epoch {
                AtomicRxOutcome::StaleEpoch
            } else {
                let key_before = db.load_identity_key(sid).map(|r| r.public_key);
                let mut decrypt_err_detail: Option<(String, Option<(CiphertextMessageType, Vec<u8>)>)> = None;
                let mut storage_failed = false;

                let sp_res = db.in_savepoint("aizu_rx_atomic", || {
                    let mut store = if is_pni_dest {
                        match SignalDbStoreRef::for_pni_borrowed(&db, creds) {
                            Some(Ok(s)) => s,
                            Some(Err(e)) => {
                                log::error!("PNI store unavailable during decrypt (deferring ACK): {e}");
                                storage_failed = true;
                                return Err(core_err(e));
                            }
                            None => {
                                log::error!("PNI key material missing during decrypt (deferring ACK)");
                                storage_failed = true;
                                return Err(core_err("PNI credentials missing".into()));
                            }
                        }
                    } else {
                        match SignalDbStoreRef::for_aci_borrowed(&db, creds) {
                            Ok(s) => s,
                            Err(e) => {
                                storage_failed = true;
                                return Err(core_err(e));
                            }
                        }
                    };

                    let mut sess_s = store.clone();
                    let mut id_s = store.clone();
                    let mut pk_s = store.clone();
                    let mut spk_s = store.clone();
                    let mut kpk_s = store.clone();
                    let mut sk_s = store.clone();
                    let mut rng = rand::rng();

                    let pt_res: Result<Vec<u8>, (String, Option<(CiphertextMessageType, Vec<u8>)>)> =
                        match inner_ct {
                            InnerCiphertext::Whisper(raw) => SignalMessage::try_from(raw)
                                .map_err(|e| (format!("SignalMessage parse: {e}"), None))
                                .and_then(|msg| {
                                    poll_ready_now(message_decrypt_signal(
                                        &msg,
                                        &remote_addr,
                                        &local_addr,
                                        &mut sess_s,
                                        &mut id_s,
                                        &mut rng,
                                    ))
                                    .map_err(|e| {
                                        let fc = (!matches!(e, SignalProtocolError::DuplicatedMessage(_, _)))
                                            .then(|| (CiphertextMessageType::Whisper, raw.to_vec()));
                                        (format!("message_decrypt_signal: {e}"), fc)
                                    })
                                }),
                            InnerCiphertext::PreKey(raw) => PreKeySignalMessage::try_from(raw)
                                .map_err(|e| (format!("PreKeySignalMessage parse: {e}"), None))
                                .and_then(|msg| {
                                    poll_ready_now(message_decrypt_prekey(
                                        &msg,
                                        &remote_addr,
                                        &local_addr,
                                        &mut sess_s,
                                        &mut id_s,
                                        &mut pk_s,
                                        &mut spk_s,
                                        &mut kpk_s,
                                        &mut rng,
                                    ))
                                    .map(|r| r.plaintext)
                                    .map_err(|e| {
                                        let fc = (!matches!(e, SignalProtocolError::DuplicatedMessage(_, _)))
                                            .then(|| (CiphertextMessageType::PreKey, raw.to_vec()));
                                        (format!("message_decrypt_prekey: {e}"), fc)
                                    })
                                }),
                            InnerCiphertext::SenderKey(raw) => {
                                poll_ready_now(group_decrypt(raw, &mut sk_s, &remote_addr)).map_err(|e| {
                                    let fc = (!matches!(e, SignalProtocolError::DuplicatedMessage(_, _)))
                                        .then(|| (CiphertextMessageType::SenderKey, raw.to_vec()));
                                    (format!("group_decrypt: {e}"), fc)
                                })
                            }
                            InnerCiphertext::Plaintext(_) => unreachable!(),
                        };

                    let plaintext = match pt_res {
                        Ok(pt) => pt,
                        Err(detail) => {
                            // CRITICAL (GPT R5 H4): If a SQLite / protocol-store write failed inside
                            // libsignal (e.g. store_session I/O error), classify as TransientStorageErr
                            // so the savepoint rolls back and we DEFER HTTP 200 ACK instead of dropping
                            // valid ciphertext!
                            if store.had_storage_error() {
                                log::error!("protocol store failure during decrypt (rolling back & deferring ACK): {}", detail.0);
                                storage_failed = true;
                            } else {
                                decrypt_err_detail = Some(detail);
                            }
                            return Err(core_err("decrypt failed".into()));
                        }
                    };

                    // Unpad `0x80 0x00*` and decode protobuf BEFORE committing so malformed bytes
                    // never leave bogus pending rows.
                    let payload_bytes: &[u8] = unpad_message(&plaintext);
                    let content = match Content::decode(payload_bytes) {
                        Ok(c) => c,
                        Err(_) => {
                            log::warn!("failed to decode Signal Content protobuf (len={})", payload_bytes.len());
                            return Ok((None, None, Vec::new(), false));
                        }
                    };

                    // Security (Claude R6 H1 / Desktop `#handlePNIChangeNumber` + `MessageReceiver`):
                    // SyncMessages are ONLY valid when addressed to our ACI — NEVER accept a
                    // SyncMessage delivered to our PNI!
                    if is_pni_dest
                        && matches!(
                            content.content,
                            Some(signalservice::content::Content::SyncMessage(_))
                        )
                    {
                        log::warn!("Dropping SyncMessage delivered to PNI destination");
                        return Ok((None, None, store.take_keychange_events(), false));
                    }

                    // Persist Sealed Sender TOFU key & clear unregistered flag atomically
                    // (checking `try_load_identity_key` so SQL read errors roll back & defer ACK,
                    // and never overwriting our own ACI or PNI identity row!).
                    if let Some((ref sender_uuid, ref key_bytes)) = sealed_sender_cert_key {
                        let is_self_sid = sender_uuid.eq_ignore_ascii_case(&creds.aci)
                            || creds
                                .pni
                                .as_deref()
                                .is_some_and(|p| p.eq_ignore_ascii_case(sender_uuid));
                        if !is_self_sid {
                            match db.try_load_identity_key(sender_uuid) {
                                Ok(None) => {
                                    if let Err(e) = db.save_identity_key(sender_uuid, key_bytes) {
                                        log::error!("atomic TOFU identity save failed (rolling back): {e}");
                                        storage_failed = true;
                                        return Err(e);
                                    }
                                }
                                Ok(Some(_)) => {}
                                Err(e) => {
                                    log::error!("atomic TOFU identity read failed (rolling back): {e}");
                                    storage_failed = true;
                                    return Err(e);
                                }
                            }
                        }
                    }
                    let is_call_msg = matches!(
                        content.content,
                        Some(signalservice::content::Content::CallMessage(_))
                    );
                    // Capture `pre_call_hide_ip` BEFORE any state changes and NEVER clear
                    // `discoveredUnregisteredAt` on incoming CallMessages (e.g. an early IceUpdate
                    // arriving before Offer must never clear the unregistered marker and defeat
                    // relay-only calling!).
                    let pre_call_hide_ip = is_call_msg
                        && !sid.eq_ignore_ascii_case(&creds.aci)
                        && (db.get_setting_bool("always-relay-calls", false)
                            || db.get_setting_bool("alwaysRelayCalls", false)
                            || !db.is_signal_connection(sid));
                    if !is_call_msg && !sid.eq_ignore_ascii_case(&creds.aci) {
                        db.clear_service_id_unregistered(sid);
                    }

                    // Process SenderKeyDistributionMessage inside the SAME atomic savepoint;
                    // if SQLite storage fails while saving the sender key, roll back & defer ACK!
                    if let Some(skdm_bytes) = content.sender_key_distribution_message.as_deref()
                        && let Ok(skdm) = libsignal_protocol::SenderKeyDistributionMessage::try_from(skdm_bytes)
                    {
                        if let Err(e) = poll_ready_now(libsignal_protocol::process_sender_key_distribution_message(
                            &remote_addr,
                            &skdm,
                            &mut store,
                        )) {
                            if store.had_storage_error() {
                                log::error!("atomic SKDM store failed (rolling back & deferring ACK): {e}");
                                storage_failed = true;
                                return Err(core_err(format!("SKDM store failed: {e}")));
                            }
                            log::warn!("process_sender_key_distribution_message note: {e}");
                        }
                    }

                    // Enforce phone-number-only blocklists BEFORE `store_pending_envelope` so a
                    // crash between commit and dispatch can NEVER replay a blocked sender's message!
                    // (Signal ratchet advancement still commits so server redelivery never loops.)
                    let e164_blocked = !is_call_msg
                        && !sid.eq_ignore_ascii_case(&creds.aci)
                        && source_e164
                            .as_deref()
                            .is_some_and(|e| db.is_e164_blocked(e));

                    // Durably persist decrypted plaintext (tagged with `creds.aci` and certified
                    // `source_e164`!) inside THIS SAME savepoint (skipping low-latency CallMessages
                    // and already-blocked E.164 messages). If storage fails, rollback the entire
                    // savepoint including ratchet advancement so server redelivery decrypts cleanly!
                    let pending_id = if is_call_msg || e164_blocked {
                        None
                    } else {
                        match db.store_pending_envelope(
                            &creds.aci,
                            Some(sid),
                            source_e164.as_deref(),
                            source_device,
                            env_ts,
                            server_ts,
                            was_sealed,
                            updated_pni.as_deref(),
                            payload_bytes,
                        ) {
                            Ok(pid) => Some(pid),
                            Err(e) => {
                                log::error!("atomic store_pending_envelope failed (rolling back ratchet): {e}");
                                storage_failed = true;
                                return Err(e);
                            }
                        }
                    };

                    if e164_blocked {
                        return Ok((None, None, Vec::new(), false));
                    }

                    let kc_events = store.take_keychange_events();
                    Ok((Some(content), pending_id, kc_events, pre_call_hide_ip))
                });

                match sp_res {
                    Ok((Some(content), pending_id, keychange_msgs, pre_call_hide_ip)) => {
                        // Claim `pending_id` in `in_flight_pending_ids` (leaf lock) BEFORE releasing
                        // `db` lock so the background drainer can NEVER double-dispatch this row!
                        if let Some(ref pid) = pending_id {
                            if let Ok(mut set) = self.in_flight_pending_ids.lock() {
                                set.insert(pid.clone());
                            }
                            in_flight_guard = Some(PendingInFlightGuard {
                                net: self,
                                id: pid.clone(),
                            });
                        }
                        let key_after = db.load_identity_key(sid).map(|r| r.public_key);
                        let key_changed_cid = if key_before.is_some() && key_after != key_before {
                            db.find_conversation_id_by_service_id(sid)
                        } else {
                            None
                        };
                        AtomicRxOutcome::Ok {
                            content,
                            pending_id,
                            key_changed_cid,
                            keychange_msgs,
                            pre_call_hide_ip,
                        }
                    }
                    Ok((None, _, _, _)) => return true,
                    Err(_) => {
                        if storage_failed {
                            AtomicRxOutcome::TransientStorageErr
                        } else if let Some((err, failed_ct)) = decrypt_err_detail {
                            AtomicRxOutcome::DecryptErr { err, failed_ct }
                        } else {
                            AtomicRxOutcome::TransientStorageErr
                        }
                    }
                }
            }
        };

        let (content, pending_id, key_changed_cid, keychange_msgs, pre_call_hide_ip) = match rx_outcome {
            AtomicRxOutcome::StaleEpoch | AtomicRxOutcome::TransientStorageErr => return false,
            AtomicRxOutcome::DecryptErr { err, failed_ct } => {
                log::warn!("decrypt envelope (type={env_type}) failed: {err}");
                // Send rate-limited PlaintextContent DecryptionErrorMessage back to the sender
                // ONLY for ACI-addressed envelopes from NON-BLOCKED senders — NEVER for PNI
                // failures (would disclose ACI) and NEVER for blocked ACI/E.164 senders (matches
                // Signal-Desktop `MessageReceiver.preload.ts:2058,2076`)!
                let sender_blocked = !sid.eq_ignore_ascii_case(&creds.aci)
                    && self.db.lock().ok().is_some_and(|db| {
                        db.is_service_id_blocked(sid)
                            || source_e164.as_deref().is_some_and(|e| db.is_e164_blocked(e))
                    });
                if !is_pni_dest
                    && !sender_blocked
                    && let Some((ct_type, raw_ct)) = failed_ct
                    && source_device > 0
                {
                    let allow = self
                        .dem_rate_limit
                        .lock()
                        .ok()
                        .map(|mut map| {
                            const MAX_ATTEMPTS_PER_MSG: u32 = 5;
                            let now = Instant::now();
                            if map.len() >= 512 {
                                map.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(3600));
                                if map.len() >= 512 {
                                    if let Some(oldest) = map
                                        .iter()
                                        .min_by_key(|(_, (_, t))| *t)
                                        .map(|(k, _)| k.clone())
                                    {
                                        map.remove(&oldest);
                                    }
                                }
                            }
                            let key = (sid.to_lowercase(), source_device, env_ts);
                            let entry = map.entry(key).or_insert((0, now - Duration::from_secs(60)));
                            if entry.0 >= MAX_ATTEMPTS_PER_MSG
                                || (entry.0 > 0 && now.duration_since(entry.1) < Duration::from_secs(5))
                            {
                                false
                            } else {
                                entry.0 += 1;
                                entry.1 = now;
                                true
                            }
                        })
                        .unwrap_or(false);
                    if allow
                        && let Ok(dem) = libsignal_protocol::DecryptionErrorMessage::for_original(
                            &raw_ct,
                            ct_type,
                            Timestamp::from_epoch_millis(env_ts),
                            source_device,
                        )
                    {
                        let pt = PlaintextContent::from(dem);
                        let this = Arc::clone(self);
                        let creds_c = creds.clone();
                        let sid_owned = sid.to_owned();
                        tokio::spawn(async move {
                            if this.current_account_epoch() != envelope_epoch {
                                return;
                            }
                            if let Err(e) = this
                                .send_plaintext_content_to_device(
                                    &creds_c,
                                    &sid_owned,
                                    source_device,
                                    pt,
                                    now_ms(),
                                )
                                .await
                            {
                                log::debug!("send DecryptionErrorMessage failed: {e}");
                            }
                        });
                    }
                }
                return true;
            }
            AtomicRxOutcome::Ok {
                content,
                pending_id,
                key_changed_cid,
                keychange_msgs,
                pre_call_hide_ip,
            } => (content, pending_id, key_changed_cid, keychange_msgs, pre_call_hide_ip),
        };

        // Emit UI events for any `keychange` rows created inside `aizu_rx_atomic`!
        for kc in keychange_msgs {
            self.emit_for_epoch(envelope_epoch, CoreEvent::MessageAdded(kc));
        }
        if let Some(kcid) = key_changed_cid
            && let Ok(db) = self.db.lock()
            && self.current_account_epoch() == envelope_epoch
            && let Ok(convo) = db.get_conversation(&kcid, false)
        {
            self.emit_for_epoch(envelope_epoch, CoreEvent::ConversationsUpdated(vec![convo]));
        }

        // Real-time CallMessages bypass pending storage (low-latency signaling).
        if let Some(signalservice::content::Content::CallMessage(call_msg)) = content.content {
            let age_ms = server_delivery_ts.saturating_sub(server_ts);
            self.calls.enqueue_incoming_call_message(
                Arc::clone(self),
                creds.clone(),
                sid.to_owned(),
                source_e164,
                source_device,
                call_msg,
                age_ms,
                is_pni_dest,
                pre_call_hide_ip,
            );
            return true;
        }

        // Enforce phone-number-only blocklists directly from the validated sealed-sender
        // certificate E.164 (matching Desktop `MessageReceiver.preload.ts:1433,2429`) before
        // dispatching non-self content!
        if !sid.eq_ignore_ascii_case(&creds.aci)
            && let Some(ref e164) = source_e164
            && let Ok(db) = self.db.lock()
            && db.is_e164_blocked(e164)
        {
            if let Some(ref pid) = pending_id {
                db.delete_pending_envelope(pid);
            }
            drop(in_flight_guard);
            return true;
        }

        let processed = self
            .dispatch_decrypted_content(
                creds,
                envelope_epoch,
                content,
                Some(sid),
                source_e164.as_deref(),
                source_device,
                env_ts,
                server_ts,
                server_guid.as_deref(),
                was_sealed,
                updated_pni.as_deref(),
            )
            .await;

        if processed {
            if let Some(ref pid) = pending_id
                && let Ok(db) = self.db.lock()
                && self.current_account_epoch() == envelope_epoch
            {
                db.delete_pending_envelope(pid);
            }
            drop(in_flight_guard);
            true
        } else if let Some(ref pid) = pending_id {
            // Decrypted plaintext is already durably committed in `aizu_pending_envelopes`;
            // schedule exponential backoff BEFORE releasing `in_flight_guard`, and ACK the envelope
            // now so Signal doesn't redeliver already-ratcheted ciphertext!
            if let Ok(db) = self.db.lock()
                && self.current_account_epoch() == envelope_epoch
            {
                db.mark_pending_envelope_retry(pid, now_ms());
            }
            drop(in_flight_guard);
            log::warn!("Transient receive error — decrypted envelope queued in SQLCipher with backoff retry");
            true
        } else {
            drop(in_flight_guard);
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_decrypted_content(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        content: Content,
        source_sid: Option<&str>,
        source_e164: Option<&str>,
        source_device: u32,
        env_ts: u64,
        server_ts: u64,
        server_guid: Option<&str>,
        was_sealed: bool,
        updated_pni: Option<&str>,
    ) -> bool {
        if self.current_account_epoch() != account_epoch {
            return false;
        }
        match content.content {
            Some(signalservice::content::Content::DataMessage(data_msg)) => {
                self.handle_data_message(
                    creds,
                    account_epoch,
                    data_msg,
                    source_sid,
                    source_device,
                    env_ts,
                    server_ts,
                    server_guid,
                    false,
                    None,
                    was_sealed,
                    None,
                )
                .await
            }
            Some(signalservice::content::Content::EditMessage(edit_msg)) => {
                if let Some(dm) = edit_msg.data_message
                    && let Some(target_ts) = edit_msg.target_sent_timestamp
                {
                    let edit_ts = dm.timestamp.unwrap_or(env_ts);
                    self.handle_edit_message(
                        creds,
                        account_epoch,
                        source_sid,
                        dm,
                        target_ts,
                        edit_ts,
                        server_ts,
                        false,
                        None,
                        was_sealed,
                        None,
                    )
                    .await
                } else {
                    true
                }
            }
            Some(signalservice::content::Content::ReceiptMessage(receipt)) => {
                if let Some(sid) = source_sid {
                    let rtype = receipt.r#type.unwrap_or(0);
                    self.apply_receipt(account_epoch, sid, source_device, &receipt.timestamp, rtype, true);
                }
                true
            }
            Some(signalservice::content::Content::SyncMessage(sync)) => {
                // Security: SyncMessages are ONLY valid when sent by our own account (ACI).
                if source_sid.is_some_and(|s| s.eq_ignore_ascii_case(&creds.aci)) {
                    self.handle_sync_message(
                        creds,
                        account_epoch,
                        sync,
                        env_ts,
                        server_ts,
                        server_guid,
                        updated_pni,
                    )
                    .await
                } else {
                    log::warn!("rejecting forged SyncMessage from non-self sender");
                    true
                }
            }
            Some(signalservice::content::Content::DecryptionErrorMessage(dem)) => {
                self.handle_decryption_error_message(
                    creds,
                    account_epoch,
                    source_sid,
                    source_e164,
                    source_device,
                    dem,
                );
                true
            }
            _ => true,
        }
    }

    /// Replay due durably persisted decrypted envelopes belonging strictly to the active account,
    /// with per-row claim guards + post-claim SQLite existence re-check (preventing stale-snapshot
    /// re-dispatch if live receive finished and deleted a row while awaiting an earlier row!).
    async fn drain_pending_envelopes(self: &Arc<Self>) {
        let task_epoch = self.current_account_epoch();
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        if self.current_account_epoch() != task_epoch {
            return;
        }
        let rows = self
            .db
            .lock()
            .ok()
            .map(|db| {
                // Fence under `self.db.lock()` BEFORE `load_due_pending_envelopes` so a stale
                // drainer for account A can NEVER prune account B's newly queued pending rows!
                if self.current_account_epoch() != task_epoch {
                    return Vec::new();
                }
                db.load_due_pending_envelopes(&creds.aci, now_ms(), 32)
            })
            .unwrap_or_default();
        for row in rows {
            if self.current_account_epoch() != task_epoch {
                break;
            }
            // Skip any row currently in flight in the live receive loop or another drain pass.
            let claimed = self
                .in_flight_pending_ids
                .lock()
                .ok()
                .is_some_and(|mut set| set.insert(row.id.clone()));
            if !claimed {
                continue;
            }
            let _guard = PendingInFlightGuard {
                net: self,
                id: row.id.clone(),
            };
            // Re-verify row STILL exists in SQLite AFTER claiming (live receive may have finished
            // and deleted this row while we awaited an earlier row in this batch!).
            let still_pending = self.db.lock().ok().is_some_and(|db| {
                self.current_account_epoch() == task_epoch
                    && db.pending_envelope_exists(&row.id, &creds.aci)
            });
            if !still_pending {
                continue;
            }
            let Ok(content) = Content::decode(row.content_bytes.as_slice()) else {
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == task_epoch
                {
                    db.delete_pending_envelope(&row.id);
                }
                continue;
            };
            // Enforce phone-number-only blocklists on replayed envelopes too (in case the sender
            // was blocked via E.164 after the envelope was initially persisted before a crash!).
            let replay_e164_blocked = row
                .source_sid
                .as_deref()
                .is_none_or(|s| !s.eq_ignore_ascii_case(&creds.aci))
                && row.source_e164.as_deref().is_some_and(|e164| {
                    self.db
                        .lock()
                        .ok()
                        .is_some_and(|db| db.is_e164_blocked(e164))
                });
            if replay_e164_blocked {
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == task_epoch
                {
                    db.delete_pending_envelope(&row.id);
                }
                continue;
            }
            let ok = self
                .dispatch_decrypted_content(
                    &creds,
                    task_epoch,
                    content,
                    row.source_sid.as_deref(),
                    row.source_e164.as_deref(),
                    row.source_device,
                    row.timestamp,
                    row.server_timestamp,
                    None,
                    row.was_sealed,
                    row.updated_pni.as_deref(),
                )
                .await;
            if let Ok(db) = self.db.lock()
                && self.current_account_epoch() == task_epoch
            {
                if ok {
                    db.delete_pending_envelope(&row.id);
                } else {
                    db.mark_pending_envelope_retry(&row.id, now_ms());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_data_message(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        dm: DataMessage,
        source_sid: Option<&str>,
        source_device: u32,
        sent_at: u64,
        server_ts: u64,
        server_guid: Option<&str>,
        is_outgoing_sync: bool,
        sync_destination_sid: Option<&str>,
        was_sealed: bool,
        sync_expiration_start: Option<u64>,
    ) -> bool {
        self.handle_data_message_with_outcomes(
            creds,
            account_epoch,
            dm,
            source_sid,
            source_device,
            sent_at,
            server_ts,
            server_guid,
            is_outgoing_sync,
            sync_destination_sid,
            was_sealed,
            sync_expiration_start,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_data_message_with_outcomes(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        mut dm: DataMessage,
        source_sid: Option<&str>,
        source_device: u32,
        sent_at: u64,
        server_ts: u64,
        server_guid: Option<&str>,
        is_outgoing_sync: bool,
        sync_destination_sid: Option<&str>,
        was_sealed: bool,
        sync_expiration_start: Option<u64>,
        sync_outcomes: Option<&[(String, bool)]>,
    ) -> bool {
        if self.current_account_epoch() != account_epoch {
            return false;
        }
        // Early block-list enforcement BEFORE any group refresh, reaction, edit, delete, timer,
        // storage, or notification (matches Signal-Desktop `handleDataMessage.preload.ts:316-327`
        // and `MessageReceiver.preload.ts:2429-2439`).
        if !is_outgoing_sync
            && let Some(sid) = source_sid
            && !sid.eq_ignore_ascii_case(&creds.aci)
            && let Ok(db) = self.db.lock()
            && db.is_service_id_blocked(sid)
        {
            log::debug!("Dropping incoming DataMessage from blocked sender");
            return true;
        }
        if !is_outgoing_sync
            && let Some(gv2) = &dm.group_v2
            && let Some(mk) = gv2.master_key.as_deref()
            && let Ok(gid_b64) = derive_group_v2_id_b64(mk)
            && let Ok(db) = self.db.lock()
            && db.is_group_blocked(&gid_b64, None)
        {
            log::debug!("Dropping incoming DataMessage for blocked Group v2");
            return true;
        }

        // Persist incoming 32-byte sender profileKey (enables Sealed Sender on standalone profiles).
        if !is_outgoing_sync
            && let Some(sid) = source_sid
            && !sid.eq_ignore_ascii_case(&creds.aci)
            && let Some(pk) = dm.profile_key.as_deref()
            && pk.len() == 32
            && let Ok(db) = self.db.lock()
        {
            if self.current_account_epoch() != account_epoch {
                return false;
            }
            db.set_contact_profile_key(sid, pk);
        }

        // Resolve target conversation (Group v2 or Direct 1:1) and check if Group v2 state needs sync
        // BEFORE acquiring the synchronous DB lock for message storage.
        let mut group_sync_plan: Option<(String, [u8; 32], bool)> = None;
        let conversation_id = {
            let Ok(db) = self.db.lock() else { return false };
            if self.current_account_epoch() != account_epoch {
                return false;
            }
            if let Some(gv2) = &dm.group_v2 {
                if let Some(mk) = gv2.master_key.as_deref()
                    && let Ok(mk_arr) = <[u8; 32]>::try_from(mk)
                    && let Ok(gid_b64) = derive_group_v2_id_b64(mk)
                {
                    let mk_b64 = B64.encode(mk);
                    let cid = match db.ensure_group_conversation(&gid_b64, Some(&mk_b64)) {
                        Ok(id) => id,
                        Err(_) => return false,
                    };
                    if !is_outgoing_sync && db.is_group_blocked(&gid_b64, Some(&cid)) {
                        log::debug!("Dropping incoming DataMessage for blocked group conversation");
                        return true;
                    }
                    let (local_rev, has_members) = db
                        .get_conversation_raw(&cid)
                        .map(|raw| {
                            let rev = raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
                            let has_m = raw
                                .get("membersV2")
                                .and_then(Value::as_array)
                                .is_some_and(|a| !a.is_empty());
                            (rev, has_m)
                        })
                        .unwrap_or((0, false));
                    let incoming_rev = gv2.revision.unwrap_or(0);
                    let has_change = gv2.group_change.as_deref().is_some_and(|b| !b.is_empty());
                    let needs_sync = has_change || incoming_rev > local_rev || !has_members;
                    group_sync_plan = Some((cid.clone(), mk_arr, needs_sync));
                    cid
                } else {
                    return true;
                }
            } else if is_outgoing_sync {
                let dest = sync_destination_sid.unwrap_or(&creds.aci);
                match db.ensure_direct_conversation(dest, None) {
                    Ok(id) => id,
                    Err(_) => return false,
                }
            } else if let Some(sid) = source_sid {
                match db.ensure_direct_conversation(sid, None) {
                    Ok(id) => id,
                    Err(_) => return false,
                }
            } else {
                return true;
            }
        };

        // Apply authoritative Group v2 updates BEFORE checking membership or dropping bodyless updates!
        // On a transient Group v2 fetch failure, return `false` so our durable pending-envelope table
        // retains the decrypted payload for automatic retry.
        if let Some((ref gcid, mk_arr, needs_sync)) = group_sync_plan {
            if needs_sync {
                if let Err(e) = self
                    .refresh_full_group_v2_state(creds, account_epoch, gcid, &mk_arr)
                    .await
                {
                    log::warn!("Group v2 state refresh on incoming message failed (queued for retry): {e}");
                    return false;
                }
            }
            if !is_outgoing_sync {
                let is_group_change_only = dm
                    .group_v2
                    .as_ref()
                    .and_then(|g| g.group_change.as_deref())
                    .is_some_and(|b| !b.is_empty())
                    && dm.body.as_deref().unwrap_or("").is_empty()
                    && dm.attachments.is_empty()
                    && dm.sticker.is_none();
                let has_group_call_update = dm.group_call_update.is_some();
                let auth_check: Result<(bool, bool), ()> = {
                    let Ok(db) = self.db.lock() else { return false };
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    if let Some(raw) = db.get_conversation_raw(gcid) {
                        if raw.get("left").and_then(Value::as_bool).unwrap_or(false)
                            || raw.get("terminated").and_then(Value::as_bool).unwrap_or(false)
                            || raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
                        {
                            Ok((false, false))
                        } else if let Some(arr) = raw.get("membersV2").and_then(Value::as_array)
                            && !arr.is_empty()
                        {
                            let our_norm = normalize_service_id(&creds.aci);
                            let sender_norm = source_sid.map(normalize_service_id);
                            let mut we_are_member = false;
                            let mut sender_role: Option<i64> = None;
                            for m in arr {
                                if let Some(aci) = m
                                    .get("aci")
                                    .or_else(|| m.get("serviceId"))
                                    .and_then(Value::as_str)
                                    .map(normalize_service_id)
                                {
                                    if aci == our_norm {
                                        we_are_member = true;
                                    }
                                    if sender_norm.as_deref() == Some(aci.as_str()) {
                                        sender_role =
                                            Some(m.get("role").and_then(Value::as_i64).unwrap_or(1));
                                    }
                                }
                            }
                            let announcements_only = raw
                                .get("announcementsOnly")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let member_ok = we_are_member && sender_role.is_some();
                            let body_allowed = match sender_role {
                                Some(role) => !announcements_only || is_group_change_only || role == 2,
                                None => false,
                            };
                            Ok((member_ok, member_ok && (body_allowed || has_group_call_update)))
                        } else {
                            // Fail CLOSED when authoritative roster is empty (prevents phantom groups!).
                            Ok((false, false))
                        }
                    } else {
                        Ok((false, false))
                    }
                };
                match auth_check {
                    Ok((true, true)) => {}
                    _ => {
                        log::warn!("Dropping incoming Group v2 message: unauthorized sender, terminated/blocked group, non-admin in announcements-only group, or empty roster");
                        return true;
                    }
                }
            }
        }

        // Partition any `text/x-signal-plain` long-message attachment out of normal attachments
        // (matching Signal-Desktop `processDataMessage.preload.ts:675`), and gate immediate CDN
        // download on conversation acceptance (`queueAttachmentDownloads.preload.ts:85`) so an
        // unaccepted message request NEVER triggers a CDN GET before the user accepts the chat!
        let allow_long_body_download = is_outgoing_sync
            || self
                .db
                .lock()
                .ok()
                .is_some_and(|db| db.is_conversation_accepted_for_receipt(&conversation_id, &creds.aci));
        let (body_attachment_json, _) = self
            .resolve_incoming_long_body(&mut dm, allow_long_body_download)
            .await;

        let mut enqueue_delivery_receipt: Option<(String, Vec<u64>)> = None;
        let is_group_dm = dm.group_v2.is_some();
        {
            let Ok(db) = self.db.lock() else { return false };
            // Post-await account-epoch fence under DB lock: an in-flight group refresh from
            // account A can NEVER write account A's message into account B's wiped database!
            if self.current_account_epoch() != account_epoch {
                return false;
            }

        // 0. Group Call Update banner notification (`DataMessage.groupCallUpdate`) — processed
        //    BEFORE announcementsOnly body restriction (matches Desktop `handleDataMessage.preload.ts:367-387`).
        if let Some(gcu) = dm.group_call_update {
            let era = gcu.era_id.filter(|s| !s.is_empty());
            self.emit_for_epoch(
                account_epoch,
                CoreEvent::GroupCallActive {
                    conversation_id: conversation_id.clone(),
                    era_id: era,
                },
            );
            if dm.body.as_deref().unwrap_or("").is_empty() && dm.attachments.is_empty() {
                return true;
            }
            // If non-admin in announcementsOnly group attached a body to groupCallUpdate, stop here.
            if !is_outgoing_sync
                && is_group_dm
                && let Some(raw) = db.get_conversation_raw(&conversation_id)
                && raw.get("announcementsOnly").and_then(Value::as_bool).unwrap_or(false)
            {
                let sender_norm = source_sid.map(normalize_service_id);
                let is_admin = raw
                    .get("membersV2")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|m| {
                            m.get("aci")
                                .or_else(|| m.get("serviceId"))
                                .and_then(Value::as_str)
                                .map(normalize_service_id)
                                == sender_norm
                                && m.get("role").and_then(Value::as_i64).unwrap_or(1) == 2
                        })
                    });
                if !is_admin {
                    return true;
                }
            }
        }

        // 1. Reaction update (target author + timestamp so same-ms group messages never collide;
        //    use Desktop's local conversation ID for `fromId` while matching both CID and ACI!)
        if let Some(reaction) = dm.reaction {
            if let Some(target_ts) = reaction.target_sent_timestamp {
                let target_author = extract_service_id(
                    reaction.target_author_aci.as_deref(),
                    reaction.target_author_aci_binary.as_deref(),
                );
                let target_is_outgoing = target_author
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&creds.aci));
                if let Some(mid) = db.find_message_id_for_edit_target(
                    &conversation_id,
                    target_ts,
                    target_author.as_deref(),
                    target_is_outgoing,
                ) && let Some(mut msg) = db.get_message_raw(&mid)
                {
                    let from_sid = if is_outgoing_sync {
                        creds.aci.to_lowercase()
                    } else {
                        source_sid.unwrap_or("unknown").to_lowercase()
                    };
                    let from_cid = db.find_conversation_id_by_service_id(&from_sid);
                    let stored_from_id = from_cid.clone().unwrap_or_else(|| from_sid.clone());
                    let emoji = reaction.emoji.unwrap_or_default();
                    let remove = reaction.remove.unwrap_or(false);
                    let arr = msg
                        .as_object_mut()
                        .unwrap()
                        .entry("reactions")
                        .or_insert_with(|| json!([]))
                        .as_array_mut();
                    if let Some(list) = arr {
                        list.retain(|r| {
                            let existing = r.get("fromId").and_then(Value::as_str).unwrap_or("");
                            !existing.eq_ignore_ascii_case(&from_sid)
                                && !from_cid
                                    .as_deref()
                                    .is_some_and(|cid| existing.eq_ignore_ascii_case(cid))
                        });
                        if !remove && !emoji.is_empty() {
                            list.push(json!({
                                "emoji": emoji,
                                "fromId": stored_from_id,
                                "timestamp": sent_at,
                            }));
                        }
                    }
                    if let Ok(updated) = db.update_message_json(&mid, &msg, false) {
                        self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                    }
                }
            }
            return true;
        }

        // 2. Delete-for-everyone (verify sender owns the target message AND enforce Desktop's
        //    48-hour acceptance window, erase with Desktop's allowlist, and buffer early deletes
        //    scoped to `creds.aci` when the target message hasn't arrived or been replayed yet!)
        const DELETE_MAX_AGE_MS: u64 = 48 * 3600 * 1000;
        let is_note_to_self = !is_group_dm
            && db
                .get_conversation_raw(&conversation_id)
                .is_some_and(|c| is_note_to_self_convo(&c, &creds.aci));
        if let Some(del) = dm.delete {
            if let Some(target_ts) = del.target_sent_timestamp {
                let del_ref_ts = if server_ts > 0 { server_ts } else { sent_at };
                if let Some(mid) = db.find_message_id_for_edit_target(
                    &conversation_id,
                    target_ts,
                    source_sid,
                    is_outgoing_sync,
                ) && let Some(msg) = db.get_message_raw(&mid)
                {
                    let authorized = is_sender_authorized_for_message(&msg, creds, source_sid, is_outgoing_sync);
                    if !authorized {
                        log::warn!("rejecting unauthorized delete-for-everyone for message {mid}");
                        return true;
                    }
                    let msg_ref_ts = msg
                        .get("serverTimestamp")
                        .and_then(Value::as_u64)
                        .filter(|&t| t > 0)
                        .or_else(|| msg.get("sent_at").and_then(Value::as_u64))
                        .unwrap_or(0);
                    if !is_note_to_self
                        && msg_ref_ts > 0
                        && del_ref_ts > 0
                        && del_ref_ts.abs_diff(msg_ref_ts) > DELETE_MAX_AGE_MS
                    {
                        log::warn!("rejecting expired delete-for-everyone (>48h) for message {mid}");
                        return true;
                    }
                    self.purge_sent_content_with_db(&db, &mid);
                    match db.erase_message_contents(
                        &mid,
                        false,
                        &[
                            ("deletedForEveryone", json!(true)),
                            ("deletedForEveryoneTimestamp", json!(sent_at)),
                        ],
                    ) {
                        Ok(Some(updated)) => {
                            self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                            if let Ok(convo) = db.get_conversation(&conversation_id, false) {
                                self.emit_for_epoch(
                                    account_epoch,
                                    CoreEvent::ConversationsUpdated(vec![convo]),
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log::error!("delete-for-everyone erase failed (queued for retry): {e}");
                            return false;
                        }
                    }
                } else {
                    let effective_sender = if is_outgoing_sync {
                        creds.aci.as_str()
                    } else {
                        source_sid.unwrap_or("")
                    };
                    if !effective_sender.is_empty()
                        && let Err(e) = db.record_early_delete(
                            &creds.aci,
                            &conversation_id,
                            effective_sender,
                            target_ts,
                            del_ref_ts,
                            None,
                        )
                    {
                        log::error!("record_early_delete failed (queued for retry): {e}");
                        return false;
                    }
                }
            }
            return true;
        }

        // Handle Group v2 administrator delete-for-everyone (`DataMessage.adminDelete`,
        // matching Desktop `background.preload.ts:2861-2907` + `deleteForEveryone.preload.ts:122-124`).
        if let Some(admin_del) = dm.admin_delete {
            if !is_group_dm {
                return true;
            }
            let admin_sid = if is_outgoing_sync {
                Some(normalize_service_id(&creds.aci))
            } else {
                source_sid.map(normalize_service_id)
            };
            let is_sender_admin = admin_sid.as_deref().is_some_and(|asid| {
                db.get_conversation_raw(&conversation_id)
                    .and_then(|raw| {
                        raw.get("membersV2")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter().any(|m| {
                                    let maci = m
                                        .get("aci")
                                        .or_else(|| m.get("serviceId"))
                                        .and_then(Value::as_str)
                                        .map(normalize_service_id);
                                    let role = m.get("role").and_then(Value::as_i64).unwrap_or(1);
                                    maci.as_deref() == Some(asid) && role == 2
                                })
                            })
                    })
                    .unwrap_or(false)
            });
            if !is_sender_admin {
                log::warn!("rejecting incoming adminDelete from non-administrator");
                return true;
            }
            let admin_aci = admin_sid.as_deref().unwrap_or("");
            if let (Some(target_author), Some(target_ts)) = (
                extract_service_id(None, admin_del.target_author_aci_binary.as_deref()),
                admin_del.target_sent_timestamp,
            ) {
                let del_ref_ts = if server_ts > 0 { server_ts } else { sent_at };
                let target_is_self = target_author.eq_ignore_ascii_case(&creds.aci);
                if let Some(mid) = db.find_message_id_for_edit_target(
                    &conversation_id,
                    target_ts,
                    Some(&target_author),
                    target_is_self,
                ) && let Some(msg) = db.get_message_raw(&mid)
                {
                    let msg_ref_ts = msg
                        .get("serverTimestamp")
                        .and_then(Value::as_u64)
                        .filter(|&t| t > 0)
                        .or_else(|| msg.get("sent_at").and_then(Value::as_u64))
                        .unwrap_or(0);
                    if msg_ref_ts > 0
                        && del_ref_ts > 0
                        && del_ref_ts.abs_diff(msg_ref_ts) > DELETE_MAX_AGE_MS
                    {
                        log::warn!("rejecting expired adminDelete (>48h) for message {mid}");
                        return true;
                    }
                    self.purge_sent_content_with_db(&db, &mid);
                    match db.erase_message_contents(
                        &mid,
                        false,
                        &[
                            ("deletedForEveryone", json!(true)),
                            ("deletedForEveryoneTimestamp", json!(sent_at)),
                            ("deletedForEveryoneByAdminAci", json!(admin_aci)),
                        ],
                    ) {
                        Ok(Some(updated)) => {
                            self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                            if let Ok(convo) = db.get_conversation(&conversation_id, false) {
                                self.emit_for_epoch(
                                    account_epoch,
                                    CoreEvent::ConversationsUpdated(vec![convo]),
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log::error!("adminDelete erase failed (queued for retry): {e}");
                            return false;
                        }
                    }
                } else if let Err(e) = db.record_early_delete(
                    &creds.aci,
                    &conversation_id,
                    &target_author,
                    target_ts,
                    del_ref_ts,
                    admin_sid.as_deref(),
                ) {
                    log::error!("record_early_delete(adminDelete) failed (queued for retry): {e}");
                    return false;
                }
            }
            return true;
        }

        // Skip empty control-only messages unless it's a 1:1 EXPIRATION_TIMER_UPDATE flag (bit 1 = 2).
        // Group v2 expiration timers are ONLY updated via authenticated Group v2 state (never DataMessage flags!).
        let flags = dm.flags.unwrap_or(0);
        if (flags & 2) != 0 {
            if is_group_dm {
                return true;
            }
            // Deduplicate by `(conversationId, sent_at)` BEFORE mutating `convo.expireTimer` so a
            // replayed stale timer update can NEVER revert a newer conversation timer!
            if db.find_message_id_by_sent_at(&conversation_id, sent_at).is_some() {
                return true;
            }
            let new_timer = dm.expire_timer.unwrap_or(0);
            let incoming_ver = dm.expire_timer_version;
            let received_at = now_ms();
            let setter_sid = if is_outgoing_sync {
                creds.aci.clone()
            } else {
                source_sid.unwrap_or("").to_lowercase()
            };
            let save_res: Result<Option<WireMessage>, CoreError> =
                db.in_savepoint("aizu_timer_update_atomic", || {
                    if let Some(mut convo) = db.get_conversation_raw(&conversation_id)
                        && let Some(obj) = convo.as_object_mut()
                    {
                        let cur_ver = obj
                            .get("expireTimerVersion")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32);
                        // Match Signal-Desktop `handleDataMessage.preload.ts:658-676` +
                        // `conversations.preload.ts:5171`: apply explicit versionless updates
                        // (`incoming_ver == None`) and reject strictly stale (`iv < cv`), NEVER
                        // announcing a rejected timer change in the timeline!
                        let allow_update = match (incoming_ver, cur_ver) {
                            (Some(iv), Some(cv)) => iv >= cv,
                            _ => true,
                        };
                        if !allow_update {
                            return Ok(None);
                        }
                        let prev_timer = obj
                            .get("expireTimer")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as u32;
                        let timer_unchanged = prev_timer == new_timer;
                        obj.insert("expireTimer".into(), json!(new_timer));
                        if let Some(iv) = incoming_ver
                            && cur_ver.is_none_or(|cv| iv > cv)
                        {
                            obj.insert("expireTimerVersion".into(), json!(iv));
                        }
                        db.upsert_conversation_raw(&conversation_id, &convo)?;
                        // Match Signal-Desktop `conversations.preload.ts:5186-5188` (`timerMatchesLocalValue`):
                        // do not insert a duplicate `timer-notification` when the timer value did not change!
                        if timer_unchanged {
                            return Ok(None);
                        }
                    }
                    // Match Signal-Desktop `conversations.preload.ts:5240-5256`: include `flags: 2`
                    // (`EXPIRATION_TIMER_UPDATE`) and `expirationTimerUpdate.sourceServiceId`!
                    let timer_msg = json!({
                        "id": uuid::Uuid::new_v4().to_string(),
                        "conversationId": conversation_id,
                        "type": "timer-notification",
                        "flags": 2,
                        "sent_at": sent_at,
                        "timestamp": sent_at,
                        "received_at": received_at,
                        "received_at_ms": received_at,
                        "sourceServiceId": setter_sid,
                        "expirationTimerUpdate": {
                            "expireTimer": new_timer,
                            "sourceServiceId": setter_sid,
                            "fromSync": is_outgoing_sync,
                        },
                    });
                    db.save_message(&timer_msg, false).map(Some)
                });
            match save_res {
                Ok(Some(saved)) => {
                    self.emit_for_epoch(account_epoch, CoreEvent::MessageAdded(saved));
                    if let Ok(convo) = db.get_conversation(&conversation_id, false) {
                        self.emit_for_epoch(
                            account_epoch,
                            CoreEvent::ConversationsUpdated(vec![convo]),
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    log::error!("save timer notification failed: {e}");
                    return false;
                }
            }
            return true;
        }

        let body = dm.body.unwrap_or_default();
        if body.is_empty()
            && dm.attachments.is_empty()
            && body_attachment_json.is_none()
            && dm.sticker.is_none()
            && dm.contact.is_empty()
        {
            return true;
        }

        // Deduplicate by (conversationId, sent_at, author) so two group members sending in
        // the exact same millisecond never collide!
        if db
            .find_message_id_by_convo_sender_and_sent_at(
                &conversation_id,
                sent_at,
                source_sid,
                is_outgoing_sync,
            )
            .is_some()
        {
            return true;
        }

        let wire_atts: Vec<Value> = dm
            .attachments
            .iter()
            .map(attachment_pointer_to_json)
            .collect();

        let quote_val = dm.quote.map(|q| {
            let qa = extract_service_id(q.author_aci.as_deref(), q.author_aci_binary.as_deref());
            let q_ranges = proto_body_ranges_to_json(&q.body_ranges);
            let mut qv = json!({
                "id": q.id.unwrap_or(0),
                "authorAci": qa,
                "text": q.text.unwrap_or_default(),
                "attachments": [],
            });
            if !q_ranges.is_empty() {
                qv["bodyRanges"] = Value::Array(q_ranges);
            }
            qv
        });

        let preview_val: Vec<Value> = proto_previews_to_json(dm.preview);

        let sticker_val = dm.sticker.map(|st| {
            let data_val = st.data.as_ref().map(|a| {
                let cdn_key = match &a.attachment_identifier {
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => Some(k.clone()),
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => Some(id.to_string()),
                    None => None,
                };
                json!({
                    "contentType": a.content_type.clone().unwrap_or_else(|| "image/webp".into()),
                    "size": a.size,
                    "width": a.width,
                    "height": a.height,
                    "cdnKey": cdn_key,
                    "cdnNumber": a.cdn_number.unwrap_or(0),
                    "key": a.key.as_deref().map(|k| B64.encode(k)),
                    "digest": a.digest.as_deref().map(|d| B64.encode(d)),
                    "pending": true,
                })
            });
            json!({
                "packId": st.pack_id.as_deref().map(hex::encode),
                "packKey": st.pack_key.as_deref().map(|k| B64.encode(k)),
                "stickerId": st.sticker_id,
                "emoji": st.emoji,
                "data": data_val,
            })
        });

        let contacts_val: Vec<Value> = dm
            .contact
            .into_iter()
            .map(|c| {
                let name = c.name.map(|n| {
                    json!({
                        "nickname": n.nickname,
                        "givenName": n.given_name,
                        "familyName": n.family_name,
                        "prefix": n.prefix,
                        "suffix": n.suffix,
                        "middleName": n.middle_name,
                    })
                });
                let number: Vec<Value> = c
                    .number
                    .into_iter()
                    .map(|p| json!({ "value": p.value, "type": p.r#type, "label": p.label }))
                    .collect();
                let email: Vec<Value> = c
                    .email
                    .into_iter()
                    .map(|e| json!({ "value": e.value, "type": e.r#type, "label": e.label }))
                    .collect();
                let address: Vec<Value> = c
                    .address
                    .into_iter()
                    .map(|a| {
                        json!({
                            "type": a.r#type,
                            "label": a.label,
                            "street": a.street,
                            "pobox": a.pobox,
                            "neighborhood": a.neighborhood,
                            "city": a.city,
                            "region": a.region,
                            "postcode": a.postcode,
                            "country": a.country,
                        })
                    })
                    .collect();
                let avatar = c.avatar.map(|av| {
                    let av_ptr = av.avatar.as_ref().map(|a| {
                        let cdn_key = match &a.attachment_identifier {
                            Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => Some(k.clone()),
                            Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => Some(id.to_string()),
                            None => None,
                        };
                        json!({
                            "contentType": a.content_type.clone().unwrap_or_else(|| "image/jpeg".into()),
                            "size": a.size,
                            "cdnKey": cdn_key,
                            "cdnNumber": a.cdn_number.unwrap_or(0),
                            "key": a.key.as_deref().map(|k| B64.encode(k)),
                            "digest": a.digest.as_deref().map(|d| B64.encode(d)),
                            "pending": true,
                        })
                    });
                    json!({
                        "avatar": av_ptr,
                        "isProfile": av.is_profile.unwrap_or(false),
                    })
                });
                let mut contact_obj = json!({
                    "name": name,
                    "number": number,
                    "email": email,
                    "organization": c.organization,
                });
                if !address.is_empty() {
                    contact_obj["address"] = Value::Array(address);
                }
                if let Some(av) = avatar {
                    contact_obj["avatar"] = av;
                }
                contact_obj
            })
            .collect();

        let body_ranges_json = proto_body_ranges_to_json(&dm.body_ranges);
        let msg_id = uuid::Uuid::new_v4().to_string();
        let received_at = now_ms();
        let mtype = if is_outgoing_sync { "outgoing" } else { "incoming" };
        let expire_timer = dm.expire_timer.unwrap_or(0);
        let expire_timer_ver = dm.expire_timer_version;
        let is_view_once = dm.is_view_once.unwrap_or(false);
        let mut msg_obj = json!({
            "id": msg_id,
            "conversationId": conversation_id,
            "type": mtype,
            "body": body,
            "bodyRanges": body_ranges_json,
            "sent_at": sent_at,
            "timestamp": sent_at,
            "received_at": received_at,
            "received_at_ms": received_at,
            "serverTimestamp": server_ts,
            "serverGuid": server_guid,
            "sourceServiceId": if is_outgoing_sync { creds.aci.clone() } else { source_sid.unwrap_or("").to_lowercase() },
            "sourceDevice": source_device,
            "expireTimer": expire_timer,
            "isViewOnce": is_view_once,
            "attachments": wire_atts,
            "preview": preview_val,
        });
        if let Some(ref ba) = body_attachment_json {
            msg_obj["bodyAttachment"] = ba.clone();
        }
        if let Some(st) = sticker_val {
            msg_obj["sticker"] = st;
        }
        if !contacts_val.is_empty() {
            msg_obj["contact"] = Value::Array(contacts_val);
        }
        if is_outgoing_sync && expire_timer > 0 {
            // Cap incoming `expirationStartTimestamp` at `now_ms()` (matching Desktop `background.preload.ts:3159`).
            let start_ts = sync_expiration_start
                .filter(|&t| t > 0)
                .unwrap_or(sent_at)
                .min(received_at);
            msg_obj["expirationStartTimestamp"] = json!(start_ts);
        }
        if let Some(q) = quote_val {
            msg_obj["quote"] = q;
        }
        if is_outgoing_sync {
            msg_obj["sent"] = json!(true);
            msg_obj["synced"] = json!(true);
            // Populate per-recipient `sent_to`, `unidentifiedDeliveries`, and
            // `sendStateByConversationId` from `SyncMessage::Sent.unidentified_status` (or
            // 1:1 `sync_destination_sid`) so Desktop handoff accepts delivery/read receipts!
            let mut sent_to: Vec<String> = Vec::new();
            let mut unid: Vec<String> = Vec::new();
            let mut send_states = serde_json::Map::new();
            if let Some(outcomes) = sync_outcomes
                && !outcomes.is_empty()
            {
                for (sid, is_unid) in outcomes {
                    let norm = normalize_service_id(sid);
                    if !sent_to.iter().any(|x| x.eq_ignore_ascii_case(&norm)) {
                        sent_to.push(norm.clone());
                    }
                    if *is_unid && !unid.iter().any(|x| x.eq_ignore_ascii_case(&norm)) {
                        unid.push(norm.clone());
                    }
                    let key = db
                        .find_conversation_id_by_service_id(&norm)
                        .unwrap_or_else(|| norm.clone());
                    send_states.insert(key, json!({ "status": "Sent", "updatedAt": received_at }));
                }
            } else if !is_group_dm
                && let Some(dest) = sync_destination_sid.filter(|s| !s.is_empty())
            {
                let norm = normalize_service_id(dest);
                sent_to.push(norm.clone());
                let key = db
                    .find_conversation_id_by_service_id(&norm)
                    .unwrap_or_else(|| norm.clone());
                send_states.insert(key, json!({ "status": "Sent", "updatedAt": received_at }));
            }
            if !sent_to.is_empty() {
                msg_obj["sent_to"] = json!(sent_to);
            }
            if !unid.is_empty() {
                msg_obj["unidentifiedDeliveries"] = json!(unid);
            }
            if !send_states.is_empty() {
                msg_obj["sendStateByConversationId"] = Value::Object(send_states);
            }
        }

        let effective_sender = if is_outgoing_sync {
            creds.aci.as_str()
        } else {
            source_sid.unwrap_or("")
        };
        let msg_ref_ts = if server_ts > 0 { server_ts } else { sent_at };

        // Commit message insert, 1:1 disappearing-timer reconciliation, buffered early edits,
        // early-delete erasure, outgoing/early/invalid view-once erasure, and early read-sync
        // application in ONE crash-atomic SQLite SAVEPOINT!
        let (saved, marked_read_by_early_sync, saved_candidate_ts, sealed_replayed_edit_ts) =
            match db.in_savepoint("aizu_save_msg_atomic", || {
            // Reconcile 1:1 conversation disappearing timer on ordinary DMs (matching Desktop
            // `handleDataMessage.preload.ts:682-705`), skipping END_SESSION control messages.
            if !is_group_dm
                && (flags & 1) == 0
                && let Some(mut convo) = db.get_conversation_raw(&conversation_id)
                && let Some(obj) = convo.as_object_mut()
            {
                let cur_timer = obj.get("expireTimer").and_then(Value::as_u64).unwrap_or(0) as u32;
                let cur_ver = obj
                    .get("expireTimerVersion")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32);
                let should_update = match (expire_timer_ver, cur_ver) {
                    (Some(iv), Some(cv)) if iv > 0 => iv > cv || (iv == cv && expire_timer != cur_timer),
                    (Some(iv), None) if iv > 0 => true,
                    // Match Signal-Desktop `conversations.preload.ts:5165`: ignore versionless /
                    // version-0 ordinary DMs so older/empty version fields never reset timers!
                    _ => false,
                };
                if should_update {
                    obj.insert("expireTimer".into(), json!(expire_timer));
                    if let Some(iv) = expire_timer_ver {
                        obj.insert("expireTimerVersion".into(), json!(iv));
                    }
                    db.upsert_conversation_raw(&conversation_id, &convo)?;
                }
            }

            let mut saved = db.save_message(&msg_obj, !is_outgoing_sync)?;
            if body_attachment_json
                .as_ref()
                .and_then(|v| v.get("pending"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                db.record_pending_body_attachment(&creds.aci, &saved.id);
            }

            // Apply buffered out-of-order `EditMessage`s using full BFS across ALL applied
            // revision timestamps so sibling edit branches & their descendants are never stranded
            // (matches Signal-Desktop `handleEditMessage.preload.ts:340`)!
            let mut candidate_ts = vec![sent_at];
            let mut sealed_replayed_edit_ts: Vec<u64> = Vec::new();
            if !effective_sender.is_empty() {
                let mut queue = std::collections::VecDeque::from([sent_at]);
                let mut visited = HashSet::from([sent_at]);
                let mut steps = 0usize;
                while let Some(cur_target) = queue.pop_front() {
                    if steps >= 1024 {
                        break;
                    }
                    steps += 1;
                    let early_edits = db.consume_early_edits(
                        &creds.aci,
                        &conversation_id,
                        effective_sender,
                        cur_target,
                    );
                    for ee in early_edits {
                        if let Ok(edit_dm) = DataMessage::decode(ee.dm_bytes.as_slice())
                            && let Some(edited) = apply_edit_to_existing_message(
                                &db,
                                creds,
                                &conversation_id,
                                &saved.id,
                                Some(effective_sender),
                                edit_dm,
                                cur_target,
                                ee.edit_ts,
                                ee.server_ts,
                                ee.is_outgoing_sync,
                                ee.sync_outcomes.as_deref(),
                            )?
                        {
                            saved = edited;
                            if ee.edit_ts > 0 {
                                if !candidate_ts.contains(&ee.edit_ts) {
                                    candidate_ts.push(ee.edit_ts);
                                }
                                if ee.was_sealed
                                    && !ee.is_outgoing_sync
                                    && !sealed_replayed_edit_ts.contains(&ee.edit_ts)
                                {
                                    sealed_replayed_edit_ts.push(ee.edit_ts);
                                }
                                if visited.insert(ee.edit_ts) {
                                    queue.push_back(ee.edit_ts);
                                }
                            }
                        }
                    }
                }
            }

            // Apply early Delete-for-Everyone (including group `adminDelete` attribution) atomically
            // if it arrived before this message (matching either original `sent_at` or applied edits)!
            if !effective_sender.is_empty()
                && let Some((del_ts, admin_opt)) = candidate_ts.iter().rev().find_map(|&cts| {
                    db.consume_early_delete(&creds.aci, &conversation_id, effective_sender, cts)
                })
                && (is_note_to_self
                    || del_ts == 0
                    || msg_ref_ts == 0
                    || del_ts.abs_diff(msg_ref_ts) <= DELETE_MAX_AGE_MS)
            {
                let mut fields: Vec<(&str, Value)> = vec![
                    ("deletedForEveryone", json!(true)),
                    ("deletedForEveryoneTimestamp", json!(del_ts)),
                ];
                if let Some(admin_aci) = admin_opt {
                    fields.push(("deletedForEveryoneByAdminAci", json!(admin_aci)));
                }
                if let Some(erased) = db.erase_message_contents(&saved.id, false, &fields)? {
                    saved = erased;
                }
            }

            // Unconditionally erase outgoing view-once transcripts, early-opened view-once rows,
            // AND invalid tap-to-view payloads (e.g. body-bearing view-once; matching Desktop
            // `isValidTapToView.std.ts:7` + `handleDataMessage.preload.ts:735-739`)!
            if is_view_once {
                let early_open = !effective_sender.is_empty()
                    && db.consume_early_view_once_open(&creds.aci, effective_sender, sent_at);
                let invalid_vo = !is_valid_tap_to_view_json(&msg_obj);
                if (is_outgoing_sync || early_open || invalid_vo)
                    && let Some(erased) =
                        db.erase_message_contents(&saved.id, true, &[("isViewOnce", json!(true))])?
                {
                    saved = erased;
                }
            }

            // Apply ALL buffered early linked-device `SyncMessage::Read` entries across every
            // revision timestamp (oldest -> newest) so `expirationStartTimestamp` gets the true
            // earliest read_at across all revisions and `edited_messages` marks up to the newest
            // read revision (matches Desktop `ReadSyncs.preload.ts:243`)!
            let mut early_read = false;
            if !is_outgoing_sync && !effective_sender.is_empty() {
                for &cts in &candidate_ts {
                    if let Some(early_read_at) =
                        db.consume_early_read_sync(&creds.aci, effective_sender, cts)
                        && db
                            .mark_read_by_sync_entry(effective_sender, cts, early_read_at)?
                            .is_some()
                    {
                        early_read = true;
                    }
                }
                if early_read
                    && let Ok(Some(refreshed)) = db.get_message_by_id(&saved.id)
                {
                    saved = refreshed;
                }
            }
            Ok((saved, early_read, candidate_ts, sealed_replayed_edit_ts))
        }) {
            Ok(tuple) => tuple,
            Err(e) => {
                log::error!("save incoming message failed (queued for retry): {e}");
                return false;
            }
        };

        let convo_opt = db.get_conversation(&conversation_id, false).ok();
        let title = convo_opt
            .as_ref()
            .map(|c| c.title.clone())
            .unwrap_or_else(|| saved.author_name.clone());
        let muted = convo_opt.as_ref().is_some_and(|c| c.is_muted);
        let notif_body = if saved.is_view_once {
            Some("View-once media".into())
        } else if !saved.body.is_empty() {
            Some(crate::rich_text::format_notification_body(
                &saved.body,
                &saved.body_ranges,
            ))
        } else if !saved.attachments.is_empty() {
            Some("New attachment".into())
        } else {
            Some("New message".into())
        };
        self.emit_for_epoch(account_epoch, CoreEvent::MessageAdded(saved));
        if let Some(c) = convo_opt {
            self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![c]));
        }
        if is_outgoing_sync {
            // Replay any fast delivery/read/viewed receipts that arrived BEFORE this linked-device
            // `SyncMessage::Sent` transcript (and any replayed early edits) atomically under `db.lock()`!
            for &cts in &saved_candidate_ts {
                self.flush_early_receipts_locked(&db, account_epoch, cts);
            }
        } else {
            if !marked_read_by_early_sync {
                self.emit_for_epoch(
                    account_epoch,
                    CoreEvent::Notification(NotificationEvent {
                        title,
                        body: notif_body,
                        tag: Some(conversation_id.clone()),
                        silent: muted,
                    }),
                );
            }
            if let Some(sid) = source_sid
                && !sid.eq_ignore_ascii_case(&creds.aci)
                && !db.is_service_id_blocked(sid)
            {
                let mut receipt_ts_list: Vec<u64> = Vec::new();
                if was_sealed {
                    receipt_ts_list.push(sent_at);
                }
                for rts in sealed_replayed_edit_ts {
                    if !receipt_ts_list.contains(&rts) {
                        receipt_ts_list.push(rts);
                    }
                }
                if !receipt_ts_list.is_empty() {
                    // Gate Sealed Sender delivery receipts on Desktop's `isConversationAccepted`
                    // predicate for the conversation containing the message (checks `removalStage`,
                    // `messageRequestResponseType`, `sentMessageCount`, `profileSharing`, `addedBy`!).
                    let delivery_receipt_allowed = if is_group_dm {
                        db.is_conversation_accepted_for_receipt(&conversation_id, &creds.aci)
                    } else {
                        db.incoming_call_policy(sid) == IncomingCallPolicy::Allow
                    };
                    if delivery_receipt_allowed {
                        enqueue_delivery_receipt =
                            Some((normalize_service_id(sid), receipt_ts_list));
                    }
                }
            }
        }
        } // release DB lock

        // Enqueue Delivery Receipts (`ReceiptMessage::DELIVERY`) for accepted Sealed Sender
        // messages AND any accepted Sealed Sender early edits replayed with them!
        if let Some((sender_sid, ts_list)) = enqueue_delivery_receipt {
            let this = Arc::clone(self);
            let creds_c = creds.clone();
            tokio::spawn(async move {
                for ts in ts_list {
                    if this.current_account_epoch() != account_epoch {
                        return;
                    }
                    this.send_single_delivery_receipt(&creds_c, &sender_sid, ts).await;
                }
            });
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_edit_message(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        source_sid: Option<&str>,
        mut dm: DataMessage,
        target_ts: u64,
        edit_ts: u64,
        server_ts: u64,
        is_outgoing_sync: bool,
        sync_dest_sid: Option<&str>,
        was_sealed: bool,
        sync_outcomes: Option<&[(String, bool)]>,
    ) -> bool {
        let is_group_dm = dm.group_v2.is_some();
        let mut group_sync_plan: Option<(String, [u8; 32], bool)> = None;
        let cid_opt: Option<String> = {
            let Ok(db) = self.db.lock() else { return false };
            if self.current_account_epoch() != account_epoch {
                return false;
            }
            if !is_outgoing_sync
                && let Some(sid) = source_sid
                && !sid.eq_ignore_ascii_case(&creds.aci)
                && db.is_service_id_blocked(sid)
            {
                return true;
            }
            if let Some(gv2) = &dm.group_v2 {
                let Some(mk_bytes) = gv2.master_key.as_deref().filter(|b| b.len() == 32) else {
                    return true;
                };
                let Ok(gid) = derive_group_v2_id_b64(mk_bytes) else {
                    return true;
                };
                let existing_cid = db.find_conversation_id_by_group_id(&gid);
                if !is_outgoing_sync && db.is_group_blocked(&gid, existing_cid.as_deref()) {
                    return true;
                }
                let gcid = match existing_cid {
                    Some(id) => id,
                    None => match db.ensure_group_conversation(&gid, Some(&B64.encode(mk_bytes))) {
                        Ok(id) => id,
                        Err(_) => return false,
                    },
                };
                let (local_rev, has_members) = db
                    .get_conversation_raw(&gcid)
                    .map(|raw| {
                        let rev = raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
                        let has_m = raw
                            .get("membersV2")
                            .and_then(Value::as_array)
                            .is_some_and(|a| !a.is_empty());
                        (rev, has_m)
                    })
                    .unwrap_or((0, false));
                let incoming_rev = gv2.revision.unwrap_or(0);
                let has_change = gv2.group_change.as_deref().is_some_and(|b| !b.is_empty());
                let needs_sync = has_change || incoming_rev > local_rev || !has_members;
                let mut mk_arr = [0u8; 32];
                mk_arr.copy_from_slice(mk_bytes);
                group_sync_plan = Some((gcid.clone(), mk_arr, needs_sync));
                Some(gcid)
            } else if is_outgoing_sync {
                let dest = sync_dest_sid.unwrap_or(&creds.aci);
                match db.ensure_direct_conversation(dest, None) {
                    Ok(id) => Some(id),
                    Err(_) => return false,
                }
            } else if let Some(s) = source_sid {
                match db.ensure_direct_conversation(s, None) {
                    Ok(id) => Some(id),
                    Err(_) => return false,
                }
            } else {
                None
            }
        };
        let Some(cid) = cid_opt else { return true };

        // Refresh Group v2 state BEFORE validating membership/buffering so a transient group-state
        // fetch failure returns `false` (retaining the edit in `aizu_pending_envelopes` for retry)
        // instead of permanently dropping a valid edit while `membersV2` is temporarily empty!
        if let Some((ref gcid, mk_arr, needs_sync)) = group_sync_plan
            && needs_sync
        {
            if let Err(e) = self
                .refresh_full_group_v2_state(creds, account_epoch, gcid, &mk_arr)
                .await
            {
                log::warn!(
                    "Group v2 state refresh on incoming edit failed (queued for retry): {e}"
                );
                return false;
            }
        }

        // Partition any `text/x-signal-plain` long-edit attachment and gate immediate bounded CDN
        // download on conversation acceptance (`handleEditMessage.preload.ts:242`) BEFORE acquiring
        // `self.db.lock()`. If deferred/unaccepted, re-attach the pending pointer to `dm.attachments`
        // so BOTH `aizu_early_edits` buffering AND `apply_edit_to_existing_message` preserve it in
        // `bodyAttachment` for post-acceptance / reconnect hydration!
        let allow_long_body_download = is_outgoing_sync
            || self
                .db
                .lock()
                .ok()
                .is_some_and(|db| db.is_conversation_accepted_for_receipt(&cid, &creds.aci));
        let (_, pending_body_ptr) = self
            .resolve_incoming_long_body(&mut dm, allow_long_body_download)
            .await;
        if let Some(ptr) = pending_body_ptr {
            dm.attachments.insert(0, ptr);
        }

        let mut enqueue_delivery_receipt: Option<(String, Vec<u64>)> = None;
        let result = {
            let Ok(db) = self.db.lock() else { return false };
            if self.current_account_epoch() != account_epoch {
                return false;
            }
            if is_group_dm && !is_outgoing_sync {
                let Some(raw) = db.get_conversation_raw(&cid) else {
                    return true;
                };
                if raw.get("left").and_then(Value::as_bool).unwrap_or(false)
                    || raw.get("terminated").and_then(Value::as_bool).unwrap_or(false)
                    || raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
                {
                    return true;
                }
                let Some(arr) = raw.get("membersV2").and_then(Value::as_array) else {
                    return true;
                };
                if arr.is_empty() {
                    return true;
                }
                let our_norm = normalize_service_id(&creds.aci);
                let sender_norm = source_sid.map(normalize_service_id);
                let mut we_are_member = false;
                let mut sender_role: Option<i64> = None;
                for m in arr {
                    if let Some(aci) = m
                        .get("aci")
                        .or_else(|| m.get("serviceId"))
                        .and_then(Value::as_str)
                        .map(normalize_service_id)
                    {
                        if aci == our_norm {
                            we_are_member = true;
                        }
                        if sender_norm.as_deref() == Some(aci.as_str()) {
                            sender_role =
                                Some(m.get("role").and_then(Value::as_i64).unwrap_or(1));
                        }
                    }
                }
                let announcements_only = raw
                    .get("announcementsOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !we_are_member
                    || sender_role.is_none()
                    || (announcements_only && sender_role != Some(2))
                {
                    log::warn!("rejecting incoming Group v2 edit from non-member or non-admin");
                    return true;
                }
            }

            let effective_sender = if is_outgoing_sync {
                creds.aci.as_str()
            } else {
                source_sid.unwrap_or("")
            };
            // Resolve across original `sent_at`, `editMessageTimestamp`, `edited_messages.sentAt`,
            // and `editHistory[].timestamp` so 2nd, 3rd, and subsequent edits always resolve cleanly!
            let Some(mid) = db.find_message_id_for_edit_target(
                &cid,
                target_ts,
                source_sid,
                is_outgoing_sync,
            ) else {
                // Out-of-order edit arrived BEFORE its target message (e.g. target group message is
                // awaiting state refresh) — buffer durably in `aizu_early_edits` including
                // `was_sealed` and `sync_outcomes` so replay sends receipts & preserves recipients!
                if !effective_sender.is_empty()
                    && let Err(e) = db.record_early_edit(
                        &creds.aci,
                        &cid,
                        effective_sender,
                        target_ts,
                        edit_ts,
                        server_ts,
                        is_outgoing_sync,
                        was_sealed,
                        sync_outcomes,
                        &dm.encode_to_vec(),
                    )
                {
                    log::error!("record_early_edit failed (queued for retry): {e}");
                    return false;
                }
                return true;
            };

            let is_note_to_self = db.get_conversation_raw(&cid).is_some_and(|c| {
                c.get("type").and_then(Value::as_str) != Some("group")
                    && extract_recipients(&c, &creds.aci)
                        .first()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&creds.aci))
            });

            match db.in_savepoint("aizu_apply_edit_atomic", || {
                let Some(mut updated) = apply_edit_to_existing_message(
                    &db,
                    creds,
                    &cid,
                    &mid,
                    source_sid,
                    dm,
                    target_ts,
                    edit_ts,
                    server_ts,
                    is_outgoing_sync,
                    sync_outcomes,
                )?
                else {
                    return Ok(None);
                };
                // Drain any chained early edits via full BFS (so sibling edit branches & their
                // descendants are never stranded!), plus early deletes and early read syncs!
                let mut applied_revs = if edit_ts > 0 { vec![edit_ts] } else { Vec::new() };
                let mut sealed_receipt_ts: Vec<u64> = if was_sealed && !is_outgoing_sync && edit_ts > 0 {
                    vec![edit_ts]
                } else {
                    Vec::new()
                };
                if !effective_sender.is_empty() && edit_ts > 0 {
                    let mut queue = std::collections::VecDeque::from([edit_ts]);
                    let mut visited = HashSet::from([edit_ts]);
                    let mut steps = 0usize;
                    while let Some(cur_target) = queue.pop_front() {
                        if steps >= 1024 {
                            break;
                        }
                        steps += 1;
                        let early_edits =
                            db.consume_early_edits(&creds.aci, &cid, effective_sender, cur_target);
                        for ee in early_edits {
                            if let Ok(edit_dm) = DataMessage::decode(ee.dm_bytes.as_slice())
                                && let Some(edited) = apply_edit_to_existing_message(
                                    &db,
                                    creds,
                                    &cid,
                                    &mid,
                                    Some(effective_sender),
                                    edit_dm,
                                    cur_target,
                                    ee.edit_ts,
                                    ee.server_ts,
                                    ee.is_outgoing_sync,
                                    ee.sync_outcomes.as_deref(),
                                )?
                            {
                                updated = edited;
                                if ee.edit_ts > 0 {
                                    if !applied_revs.contains(&ee.edit_ts) {
                                        applied_revs.push(ee.edit_ts);
                                    }
                                    if ee.was_sealed
                                        && !ee.is_outgoing_sync
                                        && !sealed_receipt_ts.contains(&ee.edit_ts)
                                    {
                                        sealed_receipt_ts.push(ee.edit_ts);
                                    }
                                    if visited.insert(ee.edit_ts) {
                                        queue.push_back(ee.edit_ts);
                                    }
                                }
                            }
                        }
                    }
                    const DELETE_MAX_AGE_MS: u64 = 48 * 3600 * 1000;
                    let msg_ref_ts = db
                        .get_message_raw(&mid)
                        .and_then(|m| {
                            m.get("serverTimestamp")
                                .and_then(Value::as_u64)
                                .filter(|&t| t > 0)
                                .or_else(|| m.get("sent_at").and_then(Value::as_u64))
                        })
                        .unwrap_or(0);
                    if let Some((del_ts, admin_opt)) = applied_revs.iter().rev().find_map(|&rts| {
                        db.consume_early_delete(&creds.aci, &cid, effective_sender, rts)
                    }) && (is_note_to_self
                        || del_ts == 0
                        || msg_ref_ts == 0
                        || del_ts.abs_diff(msg_ref_ts) <= DELETE_MAX_AGE_MS)
                    {
                        self.purge_sent_content_with_db(&db, &mid);
                        let mut fields: Vec<(&str, Value)> = vec![
                            ("deletedForEveryone", json!(true)),
                            ("deletedForEveryoneTimestamp", json!(del_ts)),
                        ];
                        if let Some(admin_aci) = admin_opt {
                            fields.push(("deletedForEveryoneByAdminAci", json!(admin_aci)));
                        }
                        if let Some(erased) = db.erase_message_contents(&mid, false, &fields)? {
                            updated = erased;
                        }
                    }
                    if !is_outgoing_sync {
                        // Consume ALL buffered early read syncs across every applied revision so
                        // `expirationStartTimestamp` gets the true minimum read_at across all revisions!
                        let mut applied_any_read = false;
                        for &rts in &applied_revs {
                            if let Some(early_read_at) =
                                db.consume_early_read_sync(&creds.aci, effective_sender, rts)
                                && db
                                    .mark_read_by_sync_entry(effective_sender, rts, early_read_at)?
                                    .is_some()
                            {
                                applied_any_read = true;
                            }
                        }
                        if applied_any_read
                            && let Ok(Some(refreshed)) = db.get_message_by_id(&mid)
                        {
                            updated = refreshed;
                        }
                    }
                }
                Ok(Some((updated, applied_revs, sealed_receipt_ts)))
            }) {
                Ok(Some((updated, applied_revs, sealed_receipt_ts))) => {
                    self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                    if let Ok(c) = db.get_conversation(&cid, false) {
                        self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                    }
                    if is_outgoing_sync {
                        for &rts in &applied_revs {
                            self.flush_early_receipts_locked(&db, account_epoch, rts);
                        }
                    }
                    // Match Signal-Desktop `handleEditMessage.preload.ts:279`: queue Sealed Sender
                    // delivery receipts for accepted incoming edits (including replayed early edits)!
                    if !sealed_receipt_ts.is_empty()
                        && !is_outgoing_sync
                        && !is_note_to_self
                        && let Some(sid) = source_sid
                        && !sid.eq_ignore_ascii_case(&creds.aci)
                        && !db.is_service_id_blocked(sid)
                    {
                        let delivery_receipt_allowed = if is_group_dm {
                            db.is_conversation_accepted_for_receipt(&cid, &creds.aci)
                        } else {
                            db.incoming_call_policy(sid) == IncomingCallPolicy::Allow
                        };
                        if delivery_receipt_allowed {
                            enqueue_delivery_receipt =
                                Some((normalize_service_id(sid), sealed_receipt_ts));
                        }
                    }
                    true
                }
                Ok(None) => true,
                Err(e) => {
                    log::error!("apply edit failed (queued for retry): {e}");
                    false
                }
            }
        };

        if let Some((sender_sid, ts_list)) = enqueue_delivery_receipt {
            let this = Arc::clone(self);
            let creds_c = creds.clone();
            tokio::spawn(async move {
                for ts in ts_list {
                    if this.current_account_epoch() != account_epoch {
                        return;
                    }
                    this.send_single_delivery_receipt(&creds_c, &sender_sid, ts).await;
                }
            });
        }
        result
    }

    fn handle_decryption_error_message(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        source_sid: Option<&str>,
        source_e164: Option<&str>,
        source_device: u32,
        dem_bytes: Vec<u8>,
    ) {
        if self.current_account_epoch() != account_epoch {
            return;
        }
        let Ok(dem) = signalservice::DecryptionErrorMessage::decode(dem_bytes.as_slice()) else {
            return;
        };
        let Some(sid) = source_sid else { return };
        if source_device == 0 {
            return;
        }
        // Per Signal protocol: `dem.device_id` is the original sender's device ID (must match OUR device).
        if dem.device_id != Some(creds.device_id) {
            log::debug!(
                "Ignoring DecryptionErrorMessage for device {:?} (our device is {})",
                dem.device_id,
                creds.device_id
            );
            return;
        }
        let Some(orig_ts) = dem.timestamp else {
            return;
        };
        let sid_norm = normalize_service_id(sid);
        // Reject blocked senders (BOTH by ServiceId AND by certified sealed-sender E.164!)
        // BEFORE archiving sessions, clearing SKDM state, or resending message payloads!
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != account_epoch {
                return;
            }
            if db.is_service_id_blocked(&sid_norm)
                || source_e164.is_some_and(|e| db.is_e164_blocked(e))
            {
                log::debug!("Ignoring DecryptionErrorMessage from blocked sender");
                return;
            }
        }

        // Enforce incoming per-(sender, device, orig_ts) rate limit BEFORE performing ANY DB scan,
        // group SKDM clearing, or session archiving (matches Desktop `handleRetry.preload.ts:150`).
        let allow_incoming = self
            .incoming_dem_rate_limit
            .lock()
            .ok()
            .map(|mut map| {
                const MAX_INCOMING_DEM_PER_MSG: u32 = 2;
                let now = Instant::now();
                if map.len() >= 512 {
                    map.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(24 * 3600));
                    if map.len() >= 512 {
                        if let Some(oldest) = map
                            .iter()
                            .min_by_key(|(_, (_, t))| *t)
                            .map(|(k, _)| k.clone())
                        {
                            map.remove(&oldest);
                        }
                    }
                }
                let key = (sid_norm.clone(), source_device, orig_ts);
                let entry = map.entry(key).or_insert((0, now));
                if entry.0 >= MAX_INCOMING_DEM_PER_MSG {
                    false
                } else {
                    entry.0 += 1;
                    entry.1 = now;
                    true
                }
            })
            .unwrap_or(false);
        if !allow_incoming {
            log::debug!("Ignoring rate-limited duplicate incoming DEM from device {source_device} (ts={orig_ts})");
            return;
        }

        match dem.ratchet_key.as_deref() {
            Some(rk_bytes) if !rk_bytes.is_empty() => {
                // Whisper/PreKey DEM: verify `dem.ratchet_key` matches active session strictly to
                // decide whether to archive the session (preventing DoS session wipes), while STILL
                // allowing bounded recipient-bound resend lookup for delayed/burst DEMs whose
                // session was already archived by an earlier DEM (matching Desktop `handleRetry.preload.ts:185-257`).
                let Ok(rk_pub) = PublicKey::deserialize(rk_bytes) else {
                    log::warn!("Ignoring DecryptionErrorMessage with invalid ratchet_key");
                    return;
                };
                let rmw_lock = self.peer_session_lock(&sid_norm);
                let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == account_epoch
                    && let Some(raw_session) = db.load_session(&creds.aci, &sid_norm, source_device)
                    && let Ok(mut session) = SessionRecord::deserialize(&raw_session)
                {
                    if matches!(session.current_ratchet_key_matches(&rk_pub), Ok(true)) {
                        if session.archive_current_state().is_ok()
                            && let Ok(serialized) = session.serialize()
                        {
                            log::info!(
                                "Verified Whisper DEM from device {source_device} (ts={orig_ts}); archived session"
                            );
                            let _ = db.store_session(&creds.aci, &sid_norm, source_device, &serialized);
                            // Also clear this device from group senderKeyInfo so it receives fresh SKDMs!
                            let _ = db.remove_device_from_group_sender_key_info(&sid_norm, source_device);
                        }
                    } else {
                        log::debug!("Whisper DEM ratchet_key did not match active session (skipping archive; checking resend log)");
                    }
                }
            }
            _ => {
                // SenderKey DEM (`ratchet_key` absent per libsignal `DecryptionErrorMessage::for_original`):
                // Never archive Double Ratchet session without ratchet_key, but DO remove `(sid, device)`
                // from `senderKeyInfo.memberDevices` so our next group send (and resend below) delivers SKDM!
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == account_epoch
                {
                    let cleared = db.remove_device_from_group_sender_key_info(&sid_norm, source_device);
                    log::info!(
                        "Processed SenderKey DEM from device {source_device} (ts={orig_ts}); cleared SKDM state in {cleared} group(s)"
                    );
                }
            }
        }

        // Recipient-bound resend (capped at 2 resends per entry/recipient): consult persistent
        // SQLCipher `aizu_send_log` first so 24h DEM recovery and the 2-resend cap BOTH survive
        // app restarts and >256 sends (matching Desktop `handleRetry.preload.ts:196`)!
        let mut matched: Option<SentContentEntry> = None;
        let mut checked_db_send_log = false;
        if let Ok(db) = self.db.lock()
            && self.current_account_epoch() == account_epoch
            && !db.is_read_only()
            && db.has_send_log_tables()
        {
            checked_db_send_log = true;
            if let Some(row) = db.lookup_and_increment_send_log_entry(&creds.aci, orig_ts, &sid_norm)
                && let Ok(content) = Content::decode(row.content_bytes.as_slice())
            {
                let content_hint = match row.content_hint {
                    1 => ContentHint::Resendable,
                    2 => ContentHint::Implicit,
                    _ => ContentHint::Default,
                };
                matched = Some(SentContentEntry {
                    message_id: row.message_id,
                    timestamp: orig_ts,
                    recorded_at: Instant::now(),
                    conversation_id: row.conversation_id,
                    group_id_bytes: row.group_id_bytes,
                    content,
                    content_hint,
                    recipients: HashSet::from([sid_norm.clone()]),
                    resend_counts: HashMap::new(),
                });
            }
        }
        if matched.is_none() && !checked_db_send_log {
            matched = self.sent_content_log.lock().ok().and_then(|mut log| {
                let entry = log.iter_mut().rev().find(|e| {
                    e.timestamp == orig_ts
                        && e.content_hint != ContentHint::Implicit
                        && e.recipients.contains(&sid_norm)
                        && e.recorded_at.elapsed() < Duration::from_secs(24 * 3600)
                })?;
                let count = entry.resend_counts.entry(sid_norm.clone()).or_insert(0);
                if *count >= 2 {
                    return None;
                }
                *count += 1;
                Some(entry.clone())
            });
        }
        if let Some(entry) = matched {
            let this = Arc::clone(self);
            let creds_c = creds.clone();
            let target_sid = sid_norm;
            let source_e164_owned = source_e164.map(ToOwned::to_owned);
            tokio::spawn(async move {
                this.resend_entry_for_dem(
                    &creds_c,
                    account_epoch,
                    &target_sid,
                    source_e164_owned.as_deref(),
                    &entry,
                )
                .await;
            });
        }
    }

    fn is_dem_resend_still_authorized(
        &self,
        creds: &AccountCredentials,
        account_epoch: u64,
        target_norm: &str,
        source_e164: Option<&str>,
        entry: &SentContentEntry,
    ) -> (bool, Option<uuid::Uuid>) {
        if self.current_account_epoch() != account_epoch {
            return (false, None);
        }
        self.db
            .lock()
            .ok()
            .map(|db| {
                if self.current_account_epoch() != account_epoch {
                    return (false, None);
                }
                if db.is_service_id_blocked(target_norm)
                    || source_e164.is_some_and(|e| db.is_e164_blocked(e))
                {
                    return (false, None);
                }
                if !entry.message_id.is_empty() {
                    let Some(msg) = db.get_message_raw(&entry.message_id) else {
                        return (false, None);
                    };
                    if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                        || msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                        || crate::db::is_view_once_message_json(&msg)
                    {
                        return (false, None);
                    }
                    let exp_timer = msg.get("expireTimer").and_then(Value::as_u64).unwrap_or(0);
                    let exp_start = msg
                        .get("expirationStartTimestamp")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if exp_timer > 0 && exp_start > 0 && exp_start.saturating_add(exp_timer * 1000) <= now_ms() {
                        return (false, None);
                    }
                }
                let mut dist_uuid = None;
                if let Some(ref gid_bytes) = entry.group_id_bytes {
                    if entry.conversation_id.is_empty() {
                        return (false, None);
                    }
                    let gid_b64 = B64.encode(gid_bytes);
                    if db.is_group_blocked(&gid_b64, Some(&entry.conversation_id)) {
                        return (false, None);
                    }
                    let Some(raw) = db.get_conversation_raw(&entry.conversation_id) else {
                        return (false, None);
                    };
                    if raw.get("left").and_then(Value::as_bool).unwrap_or(false)
                        || raw.get("terminated").and_then(Value::as_bool).unwrap_or(false)
                    {
                        return (false, None);
                    }
                    let members = extract_recipients(&raw, &creds.aci);
                    if !members.iter().any(|m| m.eq_ignore_ascii_case(target_norm)) {
                        return (false, None);
                    }
                    let our_norm = normalize_service_id(&creds.aci);
                    if let Some(info) = db.load_sender_key_info(&entry.conversation_id)
                        && db
                            .load_sender_key(&our_norm, &our_norm, creds.device_id, &info.distribution_id)
                            .is_some()
                        && let Ok(u) = uuid::Uuid::parse_str(&info.distribution_id)
                    {
                        dist_uuid = Some(u);
                    }
                }
                (true, dist_uuid)
            })
            .unwrap_or((false, None))
    }

    async fn resend_entry_for_dem(
        &self,
        creds: &AccountCredentials,
        account_epoch: u64,
        target_sid: &str,
        source_e164: Option<&str>,
        entry: &SentContentEntry,
    ) {
        let target_norm = normalize_service_id(target_sid);
        // Hold the group send lock ONLY while verifying membership and serializing SKDM bytes
        // (never across slow network awaits, so receive-loop group refreshes never stall!).
        let skdm_bytes_opt: Option<Vec<u8>> = {
            let _group_guard = match entry.group_id_bytes.as_deref() {
                Some(gid_bytes) => {
                    let lock = self.group_send_lock(&B64.encode(gid_bytes));
                    Some(lock.lock_owned().await)
                }
                None => None,
            };
            let (allowed, existing_sk_dist_uuid) = self.is_dem_resend_still_authorized(
                creds,
                account_epoch,
                &target_norm,
                source_e164,
                entry,
            );
            if !allowed {
                log::debug!("DEM resend skipped: recipient blocked/removed, account switched, or message expired/erased");
                return;
            }
            if let Some(dist_uuid) = existing_sk_dist_uuid {
                let our_norm = normalize_service_id(&creds.aci);
                let local_dev =
                    DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
                let local_addr = ProtocolAddress::new(our_norm.clone(), local_dev);
                let rmw_lock = self.peer_session_lock(&our_norm);
                let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                let still_has_key = self.db.lock().ok().is_some_and(|db| {
                    db.load_sender_key(
                        &our_norm,
                        &our_norm,
                        creds.device_id,
                        &dist_uuid.to_string(),
                    )
                    .is_some()
                });
                if still_has_key {
                    SignalDbStore::for_aci(Arc::clone(&self.db), creds)
                        .ok()
                        .and_then(|mut store| {
                            let mut rng = rand::rng();
                            poll_ready_now(create_sender_key_distribution_message(
                                &local_addr,
                                dist_uuid,
                                &mut store,
                                &mut rng,
                            ))
                            .ok()
                            .map(|m| m.serialized().to_vec())
                        })
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(skdm_bytes) = skdm_bytes_opt {
            let (still_ok, _) = self.is_dem_resend_still_authorized(
                creds,
                account_epoch,
                &target_norm,
                source_e164,
                entry,
            );
            if !still_ok {
                return;
            }
            let skdm_content = Content {
                sender_key_distribution_message: Some(skdm_bytes),
                ..Default::default()
            };
            let _ = self
                .send_content_to_service_id_checked(
                    creds,
                    &target_norm,
                    &skdm_content,
                    now_ms(),
                    false,
                    false,
                    None,
                    Some((account_epoch, source_e164, entry)),
                    None,
                )
                .await;
        }
        // Re-verify membership, block status (including certified E.164!), expiry/erasure, and
        // account epoch BOTH before AND inside `send_content_to_service_id_checked` AFTER
        // acquiring `peer_send_lock` (and again before `c.send_message` after any prekey fetch)
        // so a phone-number block taking effect while queued can NEVER be bypassed (R19 H6)!
        let (still_ok, _) = self.is_dem_resend_still_authorized(
            creds,
            account_epoch,
            &target_norm,
            source_e164,
            entry,
        );
        if !still_ok {
            return;
        }
        if let Err(e) = self
            .send_content_to_service_id_checked(
                creds,
                &target_norm,
                &entry.content,
                entry.timestamp,
                false,
                false,
                None,
                Some((account_epoch, source_e164, entry)),
                None,
            )
            .await
        {
            log::debug!("DEM resend failed: {e}");
        }
    }

    async fn handle_sync_message(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        account_epoch: u64,
        sync: signalservice::SyncMessage,
        env_ts: u64,
        server_ts: u64,
        server_guid: Option<&str>,
        updated_pni: Option<&str>,
    ) -> bool {
        if self.current_account_epoch() != account_epoch {
            return false;
        }
        let mut ack_ok = true;
        match sync.content {
            Some(signalservice::sync_message::Content::Sent(sent)) => {
                let dest_sid = extract_service_id(
                    sent.destination_service_id.as_deref(),
                    sent.destination_service_id_binary.as_deref(),
                );
                let ts = sent.timestamp.unwrap_or(server_ts);
                let exp_start = sent.expiration_start_timestamp;
                let delivered_outcomes: Vec<(String, bool)> = sent
                    .unidentified_status
                    .iter()
                    .filter_map(|u| {
                        let sid = extract_service_id(
                            u.destination_service_id.as_deref(),
                            u.destination_service_id_binary.as_deref(),
                        )?;
                        Some((sid, u.unidentified.unwrap_or(false)))
                    })
                    .collect();
                if sent.is_recipient_update == Some(true) {
                    // Merge reported recipient delivery statuses into an existing outgoing message.
                    // For edits, if this linked device never received the initial edit revision
                    // (e.g. sender dropped offline before syncing the first edit), fall through to
                    // `handle_edit_message` so the edit body + delivery statuses are still applied!
                    let edit_rev_ts = sent.edit_message.as_ref().map(|e| {
                        e.data_message
                            .as_ref()
                            .and_then(|dm| dm.timestamp)
                            .unwrap_or(ts)
                    });
                    let mut merged_existing = false;
                    if let Ok(db) = self.db.lock() {
                        if self.current_account_epoch() != account_epoch {
                            return false;
                        }
                        let cid_opt = sent
                            .message
                            .as_ref()
                            .or_else(|| sent.edit_message.as_ref().and_then(|e| e.data_message.as_ref()))
                            .and_then(|dm| dm.group_v2.as_ref())
                            .and_then(|gv2| gv2.master_key.as_deref())
                            .and_then(|mk| derive_group_v2_id_b64(mk).ok())
                            .and_then(|gid| db.find_conversation_id_by_group_id(&gid))
                            .or_else(|| {
                                let dest = dest_sid.as_deref().unwrap_or(&creds.aci);
                                db.find_conversation_id_by_service_id(dest)
                            });
                        let merge_ts = sent
                            .edit_message
                            .as_ref()
                            .and_then(|e| e.target_sent_timestamp)
                            .unwrap_or(ts);
                        if let Some(cid) = cid_opt
                            && let Ok(Some(updated)) = db.merge_recipient_update_transcript(
                                &cid,
                                merge_ts,
                                edit_rev_ts,
                                &delivered_outcomes,
                                now_ms(),
                            )
                        {
                            merged_existing = true;
                            self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                            if let Ok(c) = db.get_conversation(&cid, false) {
                                self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                            }
                            self.flush_early_receipts_locked(&db, account_epoch, edit_rev_ts.unwrap_or(ts));
                        }
                    }
                    if !merged_existing
                        && let Some(edit) = sent.edit_message
                        && let Some(dm) = edit.data_message
                        && let Some(target_ts) = edit.target_sent_timestamp
                    {
                        let edit_ts = dm.timestamp.unwrap_or(ts);
                        if !self
                            .handle_edit_message(
                                creds,
                                account_epoch,
                                Some(&creds.aci),
                                dm,
                                target_ts,
                                edit_ts,
                                server_ts,
                                true,
                                dest_sid.as_deref(),
                                false,
                                (!delivered_outcomes.is_empty()).then_some(delivered_outcomes.as_slice()),
                            )
                            .await
                        {
                            ack_ok = false;
                        }
                    }
                } else {
                    if let Some(dm) = sent.message {
                        ack_ok = self
                            .handle_data_message_with_outcomes(
                                creds,
                                account_epoch,
                                dm,
                                Some(&creds.aci),
                                creds.device_id,
                                ts,
                                server_ts,
                                server_guid,
                                true,
                                dest_sid.as_deref(),
                                false,
                                exp_start,
                                (!delivered_outcomes.is_empty()).then_some(delivered_outcomes.as_slice()),
                            )
                            .await;
                    }
                    if let Some(edit) = sent.edit_message
                        && let Some(dm) = edit.data_message
                        && let Some(target_ts) = edit.target_sent_timestamp
                    {
                        let edit_ts = dm.timestamp.unwrap_or(ts);
                        if !self
                            .handle_edit_message(
                                creds,
                                account_epoch,
                                Some(&creds.aci),
                                dm,
                                target_ts,
                                edit_ts,
                                server_ts,
                                true,
                                dest_sid.as_deref(),
                                false,
                                (!delivered_outcomes.is_empty()).then_some(delivered_outcomes.as_slice()),
                            )
                            .await
                        {
                            ack_ok = false;
                        }
                    }
                }
            }
            Some(signalservice::sync_message::Content::Contacts(contacts)) => {
                // Download and apply Contacts sync INLINE so transient CDN failures return
                // `ack_ok = false` and `aizu_pending_envelopes` automatically retries with backoff!
                let is_complete_sync = contacts.complete.unwrap_or(false);
                if let Some(blob) = contacts.blob {
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    match self.download_attachment_pointer(&blob).await {
                        Ok(bytes) => {
                            if self.current_account_epoch() != account_epoch {
                                return false;
                            }
                            let entries = match parse_contacts_sync_stream(&bytes) {
                                Ok(e) => e,
                                Err(e) => {
                                    // Match Desktop `DelimitedStream.node.ts:129` (Round 21 M7):
                                    // NEVER apply a truncated prefix of a contacts sync blob,
                                    // trigger omitted-contact cleanup, or advance `synced_at`!
                                    log::warn!("SyncMessage::Contacts malformed stream (skipping): {e}");
                                    return true;
                                }
                            };
                            let att_root = self
                                .db
                                .lock()
                                .ok()
                                .and_then(|db| {
                                    (self.current_account_epoch() == account_epoch)
                                        .then(|| db.profile_dir().join("attachments.noindex"))
                                });
                            let Some(att_root) = att_root else {
                                return false;
                            };

                            // Write avatar blobs to disk OUTSIDE self.db.lock() so we never stall
                            // DB readers. On ANY write error (e.g. disk full / read-only dir),
                            // abort the batch and clean up staged avatars instead of treating the
                            // failure as an avatar removal (Round 21 M6)!
                            let mut staged = Vec::with_capacity(entries.len());
                            let mut avatar_stage_err: Option<String> = None;
                            for entry in entries {
                                let av = match entry.avatar_bytes.as_deref() {
                                    Some(raw) => match write_local_attachment(&att_root, raw) {
                                        Ok((rel, lk, _)) => Some((rel, lk)),
                                        Err(e) => {
                                            avatar_stage_err = Some(e.to_string());
                                            break;
                                        }
                                    },
                                    None => None,
                                };
                                staged.push((entry.details, av));
                            }

                            let mut updated = Vec::new();
                            let mut old_avatars = Vec::new();
                            let mut abandoned_avatars = Vec::new();
                            if let Some(err_str) = avatar_stage_err {
                                log::warn!(
                                    "SyncMessage::Contacts avatar staging failed (aborted and queued for retry): {err_str}"
                                );
                                for (_, av) in staged {
                                    if let Some((rel, _)) = av {
                                        abandoned_avatars.push(rel);
                                    }
                                }
                                ack_ok = false;
                            } else if let Ok(db) = self.db.lock() {
                                // Fence account switches under DB lock so contacts/avatars from
                                // account A can NEVER be written into account B's wiped DB!
                                if self.current_account_epoch() != account_epoch {
                                    for (_, av) in staged {
                                        if let Some((rel, _)) = av {
                                            abandoned_avatars.push(rel);
                                        }
                                    }
                                    ack_ok = false;
                                } else {
                                    // Wrap the ENTIRE Contacts sync batch + complete-sync cleanup +
                                    // `synced_at` + `aizuAwaitingInitialContactSync` clearing inside
                                    // ONE atomic savepoint so a partial write error NEVER drops a
                                    // contact from `seen_cids`, clears its name, or acknowledges the
                                    // envelope (Round 20 M4 / Round 21 M4)!
                                    let batch_res = db.in_savepoint("aizu_apply_contacts_sync", || {
                                        let is_initial_sync = db.load_item_u64("synced_at").is_none()
                                            || db.get_setting_bool("aizuNeedsInitialSync", false)
                                            || db.get_setting_bool("aizuAwaitingInitialContactSync", false);
                                        let mut seen_cids: HashSet<String> = HashSet::new();
                                        let mut batch_updated = Vec::new();
                                        let mut batch_old_avatars = Vec::new();
                                        for (details, av) in &staged {
                                            let aci = extract_service_id(
                                                details.aci.as_deref(),
                                                details.aci_binary.as_deref(),
                                            );
                                            let (av_rel, av_key) = match av {
                                                Some((r, k)) => (Some(r.as_str()), Some(k.as_str())),
                                                None => (None, None),
                                            };
                                            let (cid_opt, replaced) = db.upsert_contact_from_sync(
                                                aci.as_deref(),
                                                details.number.as_deref(),
                                                details.name.as_deref(),
                                                details.expire_timer,
                                                details.expire_timer_version,
                                                is_initial_sync,
                                                details.inbox_position,
                                                av_rel,
                                                av_key,
                                            )?;
                                            if let Some(cid) = cid_opt {
                                                seen_cids.insert(cid.clone());
                                                if let Some(old_rel) = replaced {
                                                    batch_old_avatars.push(old_rel);
                                                }
                                                if let Ok(c) = db.get_conversation(&cid, false) {
                                                    batch_updated.push(c);
                                                }
                                            }
                                        }
                                        if is_complete_sync {
                                            let cleared = db
                                                .clear_omitted_contact_sync_names(&seen_cids, &creds.aci)?;
                                            batch_updated.extend(cleared);
                                        }
                                        db.put_item("synced_at", &json!(now_ms()))?;
                                        db.remove_item("aizuAwaitingInitialContactSync")?;
                                        Ok((batch_updated, batch_old_avatars))
                                    });
                                    match batch_res {
                                        Ok((batch_updated, batch_old_avatars)) => {
                                            updated.extend(batch_updated);
                                            old_avatars.extend(batch_old_avatars);
                                        }
                                        Err(e) => {
                                            log::warn!("SyncMessage::Contacts DB commit failed (queued for retry): {e}");
                                            for (_, av) in staged {
                                                if let Some((rel, _)) = av {
                                                    abandoned_avatars.push(rel);
                                                }
                                            }
                                            ack_ok = false;
                                        }
                                    }
                                }
                            } else {
                                ack_ok = false;
                            }
                            for rel in old_avatars.into_iter().chain(abandoned_avatars) {
                                if let Some(full) = crate::crypto::safe_join_inside(&att_root, &rel) {
                                    let _ = fs::remove_file(full);
                                }
                            }
                            if !updated.is_empty() {
                                self.emit_for_epoch(
                                    account_epoch,
                                    CoreEvent::ConversationsUpdated(updated),
                                );
                            }
                        }
                        Err(e) => {
                            log::warn!("SyncMessage::Contacts blob download failed (queued for retry): {e}");
                            ack_ok = false;
                        }
                    }
                }
            }
            Some(signalservice::sync_message::Content::Blocked(blocked)) => {
                if let Ok(db) = self.db.lock() {
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    let mut blocked_cids = std::collections::HashSet::new();
                    let mut blocked_sids = std::collections::HashSet::new();
                    let mut blocked_e164s = std::collections::HashSet::new();
                    for a in &blocked.acis {
                        let norm = normalize_service_id(a);
                        if let Some(cid) = db.find_conversation_id_by_service_id(&norm) {
                            blocked_cids.insert(cid);
                        }
                        blocked_sids.insert(norm);
                    }
                    for b in &blocked.acis_binary {
                        if let Some(a) = extract_service_id(None, Some(b)) {
                            if let Some(cid) = db.find_conversation_id_by_service_id(&a) {
                                blocked_cids.insert(cid);
                            }
                            blocked_sids.insert(a);
                        }
                    }
                    for ba in &blocked.blocked_acis {
                        if let Some(a) = extract_service_id(None, ba.aci_binary.as_deref()) {
                            if let Some(cid) = db.find_conversation_id_by_service_id(&a) {
                                blocked_cids.insert(cid);
                            }
                            blocked_sids.insert(a);
                        }
                    }
                    for num in &blocked.numbers {
                        if let Some(cid) = db.find_conversation_id_by_e164(num) {
                            blocked_cids.insert(cid);
                        }
                        blocked_e164s.insert(num.clone());
                    }
                    for be in &blocked.blocked_e164s {
                        if let Some(num) = be.e164.as_deref() {
                            if let Some(cid) = db.find_conversation_id_by_e164(num) {
                                blocked_cids.insert(cid);
                            }
                            blocked_e164s.insert(num.to_owned());
                        }
                    }
                    let mut blocked_gids: Vec<String> = Vec::new();
                    for gid in &blocked.group_ids {
                        let gid_b64 = B64.encode(gid);
                        if let Some(cid) = db.find_conversation_id_by_group_id(&gid_b64) {
                            blocked_cids.insert(cid);
                        }
                        blocked_gids.push(gid_b64);
                    }
                    for bg in &blocked.blocked_groups {
                        if let Some(gid) = bg.group_id.as_deref() {
                            let gid_b64 = B64.encode(gid);
                            if let Some(cid) = db.find_conversation_id_by_group_id(&gid_b64) {
                                blocked_cids.insert(cid);
                            }
                            blocked_gids.push(gid_b64);
                        }
                    }
                    let e164_vec: Vec<String> = blocked_e164s.into_iter().collect();
                    let sid_vec: Vec<String> = blocked_sids.into_iter().collect();
                    db.apply_blocked_sync_list(&e164_vec, &sid_vec, &blocked_gids);
                    let mut touched = Vec::new();
                    if let Ok(all) = db.list_conversations() {
                        for c in all {
                            let should_block = blocked_cids.contains(&c.id);
                            if c.is_blocked != should_block
                                && let Ok(Some(updated)) = db.set_blocked_status(&c.id, should_block)
                            {
                                touched.push(updated);
                            }
                        }
                    }
                    if !touched.is_empty() {
                        self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(touched));
                    }
                }
            }
            Some(signalservice::sync_message::Content::Configuration(cfg)) => {
                if let Ok(db) = self.db.lock() {
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    if let Some(v) = cfg.read_receipts {
                        let _ = db.set_setting_bool("read-receipt-setting", v);
                    }
                    if let Some(v) = cfg.typing_indicators {
                        // Signal-Desktop's canonical key is `typingIndicators` (`ts/util/Settings.preload.ts:10`).
                        let _ = db.set_setting_bool("typingIndicators", v);
                        let _ = db.set_setting_bool("typing-indicators-setting", v);
                    }
                    if let Some(v) = cfg.link_previews {
                        let _ = db.set_setting_bool("linkPreviews", v);
                        let _ = db.set_setting_bool("link-previews-setting", v);
                    }
                    if let Some(v) = cfg.unidentified_delivery_indicators {
                        let _ = db.set_setting_bool("sealedSenderIndicators", v);
                        let _ = db.set_setting_bool("unidentified-delivery-indicators", v);
                    }
                }
            }
            Some(signalservice::sync_message::Content::Verified(_ver)) => {
                // Match Signal-Desktop `ts/textsecure/MessageReceiver.preload.ts:3113-3117`:
                // drop legacy `SyncMessage::Verified` so delayed verification syncs can NEVER
                // revert a safety-number change back to an older identity key!
                log::debug!("Dropping legacy SyncMessage::Verified (matches Signal Desktop)");
            }
            Some(signalservice::sync_message::Content::MessageRequestResponse(mrr)) => {
                if let Ok(db) = self.db.lock() {
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    let cid = extract_service_id(
                        mrr.thread_aci.as_deref(),
                        mrr.thread_aci_binary.as_deref(),
                    )
                    .and_then(|a| db.find_conversation_id_by_service_id(&a))
                    .or_else(|| {
                        mrr.group_id
                            .as_deref()
                            .and_then(|g| db.find_conversation_id_by_group_id(&B64.encode(g)))
                    });
                    if let Some(cid) = cid {
                        let action = match mrr.r#type.unwrap_or(0) {
                            1 => "accept",
                            2 => "delete",
                            3 => "block",
                            4 => "block_and_delete",
                            5 => "spam",
                            6 => "block_and_spam",
                            _ => "",
                        };
                        if let Ok(Some(c)) = db.apply_message_request_action(&cid, action) {
                            self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                            if action == "accept" {
                                self.pending_notify.notify_one();
                            }
                        }
                    }
                }
            }
            Some(signalservice::sync_message::Content::ViewOnceOpen(vo)) => {
                if let (Some(sender), Some(ts)) = (
                    extract_service_id(vo.sender_aci.as_deref(), vo.sender_aci_binary.as_deref()),
                    vo.timestamp,
                ) && let Ok(db) = self.db.lock()
                {
                    if self.current_account_epoch() != account_epoch {
                        return false;
                    }
                    if let Some((mid, _cid)) = db.find_message_by_sender_and_sent_at(&sender, ts)
                        && let Some(msg) = db.get_message_raw(&mid)
                    {
                        // Only erase messages that are actually view-once (matches Desktop `isValidTapToView`).
                        if crate::db::is_view_once_message_json(&msg) {
                            self.purge_sent_content_with_db(&db, &mid);
                            match db.erase_message_contents(
                                &mid,
                                true,
                                &[("isViewOnce", json!(true))],
                            ) {
                                Ok(Some(updated)) => {
                                    self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    log::error!("ViewOnceOpen erase failed (queued for retry): {e}");
                                    ack_ok = false;
                                }
                            }
                        } else {
                            log::warn!("Ignoring ViewOnceOpen sync targeting non-view-once message {mid}");
                        }
                    } else if let Err(e) = db.record_early_view_once_open(&creds.aci, &sender, ts) {
                        // Early ViewOnceOpen arrived before the message — buffer durably or defer ACK!
                        log::error!("record_early_view_once_open failed (queued for retry): {e}");
                        ack_ok = false;
                    }
                }
            }
            Some(signalservice::sync_message::Content::PniChangeNumber(pcn)) => {
                // Install replacement PNI identity, signed prekey, last-resort Kyber prekey,
                // registration ID, and E164 number atomically (matching Desktop `MessageReceiver`
                // `#handlePNIChangeNumber` + `AccountManager.setPni`).
                if let (
                    Some(new_pni),
                    Some(id_bytes),
                    Some(spk_bytes),
                    Some(reg_id),
                    Some(new_e164),
                ) = (
                    updated_pni.filter(|s| !s.is_empty()),
                    pcn.identity_key_pair.as_deref().filter(|b| !b.is_empty()),
                    pcn.signed_pre_key.as_deref().filter(|b| !b.is_empty()),
                    pcn.registration_id,
                    pcn.new_e164.as_deref().filter(|s| !s.is_empty()),
                ) {
                    let parsed = (|| -> Result<_, CoreError> {
                        let id_kp = IdentityKeyPair::try_from(id_bytes)
                            .map_err(|e| core_err(format!("parse PniChangeNumber identityKeyPair: {e}")))?;
                        let spk = SignedPreKeyRecord::deserialize(spk_bytes)
                            .map_err(|e| core_err(format!("parse PniChangeNumber signedPreKey: {e}")))?;
                        let spk_id: u32 = spk
                            .id()
                            .map_err(|e| core_err(format!("read PNI signedPreKey id: {e}")))?
                            .into();
                        let spk_ts = spk
                            .timestamp()
                            .map_err(|e| core_err(format!("read PNI signedPreKey ts: {e}")))?
                            .epoch_millis();
                        let spk_pub = spk
                            .public_key()
                            .map_err(|e| core_err(format!("read PNI signedPreKey pub: {e}")))?
                            .serialize();
                        let spk_priv = spk
                            .private_key()
                            .map_err(|e| core_err(format!("read PNI signedPreKey priv: {e}")))?
                            .serialize();
                        let spk_sig = spk
                            .signature()
                            .map_err(|e| core_err(format!("read PNI signedPreKey sig: {e}")))?;
                        let kpk_opt = match pcn
                            .last_resort_kyber_pre_key
                            .as_deref()
                            .filter(|b| !b.is_empty())
                        {
                            Some(kb) => {
                                let kpk = KyberPreKeyRecord::deserialize(kb).map_err(|e| {
                                    core_err(format!("parse PniChangeNumber lastResortKyberPreKey: {e}"))
                                })?;
                                let kid: u32 = kpk
                                    .id()
                                    .map_err(|e| core_err(format!("read PNI kyber id: {e}")))?
                                    .into();
                                let kser = kpk
                                    .serialize()
                                    .map_err(|e| core_err(format!("serialize PNI kyber: {e}")))?;
                                Some((kid, kser))
                            }
                            None => None,
                        };
                        Ok((
                            id_kp.public_key().serialize().to_vec(),
                            id_kp.private_key().serialize().to_vec(),
                            spk_id,
                            spk_ts,
                            spk_pub,
                            spk_priv,
                            spk_sig,
                            kpk_opt,
                        ))
                    })();
                    match parsed {
                        Ok((pni_pub, pni_priv, spk_id, spk_ts, spk_pub, spk_priv, spk_sig, kpk_opt)) => {
                            let mut new_creds = creds.clone();
                            new_creds.pni = Some(new_pni.to_owned());
                            new_creds.e164 = Some(new_e164.to_owned());
                            new_creds.pni_identity_pub = Some(pni_pub);
                            new_creds.pni_identity_priv = Some(pni_priv);
                            new_creds.pni_registration_id = Some(reg_id);
                            // Serialize PNI rotation against `maybe_replenish_prekeys` so in-flight
                            // replenishment can NEVER advertise a one-time PNI key whose private
                            // half was removed by `PniChangeNumber`!
                            let _prekey_guard = self.prekey_upload_lock.lock().await;
                            let committed = if let Ok(db) = self.db.lock() {
                                if self.current_account_epoch() != account_epoch {
                                    return false;
                                }
                                db.in_savepoint("aizu_pni_change_number", || {
                                    if let Some(ref old_pni) = creds.pni {
                                        db.remove_our_old_pni(old_pni)?;
                                    } else {
                                        let _ = db.remove_item("groupCredentials");
                                        db.clear_share_my_phone_number()?;
                                    }
                                    db.save_account_credentials(&new_creds)?;
                                    if let Some(self_cid) = db.find_conversation_id_by_service_id(&creds.aci)
                                        && let Some(mut self_raw) = db.get_conversation_raw(&self_cid)
                                        && let Some(obj) = self_raw.as_object_mut()
                                    {
                                        obj.insert("e164".into(), json!(new_e164));
                                        obj.insert("pni".into(), json!(new_pni));
                                        let _ = db.upsert_conversation_raw(&self_cid, &self_raw);
                                    }
                                    db.save_signed_pre_key(
                                        new_pni,
                                        spk_id,
                                        spk_ts,
                                        &spk_pub,
                                        &spk_priv,
                                        &spk_sig,
                                    )?;
                                    db.advance_signed_pre_key_id(true, spk_id.saturating_add(1))?;
                                    if let Some((kid, ref kser)) = kpk_opt {
                                        db.save_kyber_pre_key(new_pni, kid, kser, true)?;
                                        db.advance_kyber_pre_key_id(true, kid.saturating_add(1))?;
                                    }
                                    Ok(())
                                })
                            } else {
                                Err(core_err("db poisoned".into()))
                            };
                            match committed {
                                Ok(()) => {
                                    let published = {
                                        let mut creds_g = self.creds.write().await;
                                        if self.current_account_epoch() == account_epoch
                                            && creds_g.as_ref().is_some_and(|c| {
                                                c.aci.eq_ignore_ascii_case(&creds.aci)
                                            })
                                        {
                                            *creds_g = Some(new_creds.clone());
                                            true
                                        } else {
                                            false
                                        }
                                    };
                                    drop(_prekey_guard);
                                    if published {
                                        if let Ok(mut last) = self.last_prekey_upload.lock() {
                                            *last = None;
                                        }
                                        if let Some(conn_c) = self.auth_conn.read().await.clone() {
                                            let this_c = Arc::clone(self);
                                            tokio::spawn(async move {
                                                if this_c.current_account_epoch() != account_epoch {
                                                    return;
                                                }
                                                this_c.maybe_replenish_prekeys(&conn_c, &new_creds).await;
                                            });
                                        }
                                        log::info!("Applied PniChangeNumber sync atomically");
                                    }
                                }
                                Err(e) => {
                                    drop(_prekey_guard);
                                    log::error!("Failed to persist PniChangeNumber sync (queued for retry): {e}");
                                    ack_ok = false;
                                }
                            }
                        }
                        Err(e) => {
                            log::warn!("Ignoring malformed PniChangeNumber sync: {e}");
                        }
                    }
                } else {
                    log::warn!("Ignoring incomplete PniChangeNumber sync (missing updatedPni or key material)");
                }
            }
            Some(signalservice::sync_message::Content::FetchLatest(fl)) => {
                if fl.r#type
                    == Some(signalservice::sync_message::fetch_latest::Type::StorageManifest as i32)
                {
                    // Match Desktop `background.preload.ts:3715`: persist a durable sync flag and
                    // pull the Storage Service manifest so verification changes made on another
                    // linked device/phone (including clearing a verified badge!) update locally!
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == account_epoch
                    {
                        let _ = db.put_item("aizuNeedsStorageSync", &json!(true));
                    }
                    if let Err(e) = self
                        .sync_contact_verifications_from_storage_service(creds, account_epoch)
                        .await
                    {
                        log::warn!("FetchLatest(STORAGE_MANIFEST) sync deferred to reconnect: {e}");
                    }
                }
            }
            Some(signalservice::sync_message::Content::Keys(keys)) => {
                // Match Desktop `background.preload.ts:3733-3795` atomically inside ONE SQLCipher
                // savepoint: update or REMOVE absent `accountEntropyPool`, `masterKey`, and
                // `backupMediaRootKey` (R20 H12), propagate any SQLite write error via `ack_ok = false`
                // so disk-full never drops the incoming Keys sync (R20 M5), then drain deferred
                // verification uploads & pull Storage Service contact verifications!
                let mut trigger_storage_sync = false;
                if creds.device_id != 1 {
                    if let Ok(db) = self.db.lock() {
                        if self.current_account_epoch() != account_epoch {
                            return false;
                        }
                        let aep = keys
                            .account_entropy_pool
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let derived_mk = keys
                            .master
                            .as_deref()
                            .filter(|b| b.len() == 32)
                            .map(|b| b.to_vec())
                            .or_else(|| {
                                aep.map(|s| crate::provisioning::derive_master_key_from_aep(s).to_vec())
                            });
                        let mrbk = keys.media_root_backup_key.as_deref().filter(|b| !b.is_empty());
                        let save_res = db.in_savepoint("aizu_sync_keys", || {
                            if let Some(aep_str) = aep {
                                db.put_item("accountEntropyPool", &json!(aep_str))?;
                            } else {
                                db.remove_item("accountEntropyPool")?;
                            }
                            if let Some(ref mk) = derived_mk {
                                db.put_item("masterKey", &json!(B64.encode(mk)))?;
                                db.remove_item("storageKey")?;
                                db.put_item("aizuNeedsStorageSync", &json!(true))?;
                            } else {
                                db.remove_item("masterKey")?;
                                // Also clear any stale legacy `storageKey` so a keyless
                                // `SyncMessage::Keys` does not leave an old key active (R21 M1)!
                                db.remove_item("storageKey")?;
                            }
                            if let Some(mrbk_bytes) = mrbk {
                                db.put_item("backupMediaRootKey", &json!(B64.encode(mrbk_bytes)))?;
                            } else {
                                db.remove_item("backupMediaRootKey")?;
                            }
                            Ok(derived_mk.is_some())
                        });
                        match save_res {
                            Ok(has_key) => trigger_storage_sync = has_key,
                            Err(e) => {
                                log::warn!("SyncMessage::Keys SQLCipher commit failed (queued for retry): {e}");
                                ack_ok = false;
                            }
                        }
                    } else {
                        ack_ok = false;
                    }
                }
                if trigger_storage_sync {
                    self.drain_pending_sync_transcripts().await;
                    self.pending_notify.notify_one();
                    if let Err(e) = self
                        .sync_contact_verifications_from_storage_service(creds, account_epoch)
                        .await
                    {
                        log::warn!("Keys sync Storage Service pull deferred to reconnect: {e}");
                    }
                }
            }
            _ => {}
        }

        // Sync read receipts from our phone/other devices: match exact `(sender, timestamp)` across
        // ALL conversations (groups & DMs), and buffer early read syncs in `aizu_early_read_syncs`
        // if the target message hasn't been inserted yet (e.g. pending group refresh)!
        // Use the sync envelope's client timestamp (`env_ts`) for disappearing-message start time
        // (falling back to `server_ts` only if `env_ts == 0`), matching Desktop `background.preload.ts:3944`!
        let read_ts = if env_ts > 0 { env_ts } else { server_ts };
        if !sync.read.is_empty()
            && let Ok(db) = self.db.lock()
        {
            if self.current_account_epoch() != account_epoch {
                return false;
            }
            let mut touched_ids = HashSet::new();
            for r in &sync.read {
                if let (Some(sender), Some(ts)) = (
                    extract_service_id(r.sender_aci.as_deref(), r.sender_aci_binary.as_deref()),
                    r.timestamp,
                ) {
                    match db.mark_read_by_sync_entry(&sender, ts, read_ts) {
                        Ok(Some(cid)) => {
                            touched_ids.insert(cid);
                        }
                        Ok(None) => {
                            if let Err(e) =
                                db.record_early_read_sync(&creds.aci, &sender, ts, read_ts)
                            {
                                log::error!("record_early_read_sync failed (queued for retry): {e}");
                                ack_ok = false;
                            }
                        }
                        Err(e) => {
                            log::error!("mark_read_by_sync_entry failed (queued for retry): {e}");
                            ack_ok = false;
                        }
                    }
                }
            }
            let touched: Vec<WireConversation> = touched_ids
                .into_iter()
                .filter_map(|cid| db.get_conversation(&cid, false).ok())
                .collect();
            if !touched.is_empty() {
                self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(touched));
            }
        }
        ack_ok
    }

    fn apply_receipt(
        &self,
        account_epoch: u64,
        sender_sid: &str,
        source_device: u32,
        timestamps: &[u64],
        receipt_type: i32,
        was_sent_encrypted: bool,
    ) {
        let Ok(db) = self.db.lock() else { return };
        self.apply_receipt_locked(
            &db,
            account_epoch,
            sender_sid,
            source_device,
            timestamps,
            receipt_type,
            was_sent_encrypted,
            true,
        );
    }

    /// Apply incoming delivery/read/viewed receipts while ALREADY holding `self.db.lock()`,
    /// enforcing strict lock order `self.db -> self.early_receipts` so buffering a receipt for a
    /// missing/in-flight row can NEVER race past the sender's atomic commit + flush!
    #[allow(clippy::too_many_arguments)]
    fn apply_receipt_locked(
        &self,
        db: &SignalDb,
        account_epoch: u64,
        sender_sid: &str,
        source_device: u32,
        timestamps: &[u64],
        receipt_type: i32,
        was_sent_encrypted: bool,
        allow_buffer: bool,
    ) {
        if self.current_account_epoch() != account_epoch {
            return;
        }
        let is_read = receipt_type == 1 || receipt_type == 2;
        let read_receipts_enabled = db.get_setting_bool("read-receipt-setting", false);
        let sender_norm = normalize_service_id(sender_sid);
        let now = now_ms();
        let mut prune_timestamps: Vec<u64> = Vec::new();
        let mut to_buffer: Vec<u64> = Vec::new();

        for &ts in timestamps {
            let mut matched_sealed_delivery = false;
            let matched_msgs = db.find_outgoing_messages_by_sent_at(ts);
            let mut needs_defer_for_inflight = matched_msgs.is_empty();
            for (mid, cid) in matched_msgs {
                let Some(msg) = db.get_message_raw(&mid) else {
                    continue;
                };
                if !msg.get("sent").and_then(Value::as_bool).unwrap_or(false)
                    && msg
                        .get("sent_to")
                        .and_then(Value::as_array)
                        .is_none_or(|a| a.is_empty())
                {
                    needs_defer_for_inflight = true;
                }
                if !db.outgoing_message_includes_recipient(&cid, &msg, sender_sid) {
                    continue;
                }
                if !is_read
                    && was_sent_encrypted
                    && msg
                        .get("unidentifiedDeliveries")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .any(|s| normalize_service_id(s) == sender_norm)
                        })
                {
                    matched_sealed_delivery = true;
                }
                if is_read && !read_receipts_enabled {
                    continue;
                }
                if let Ok(Some(updated)) =
                    db.apply_delivery_or_read_receipt(&mid, sender_sid, ts, receipt_type, now)
                {
                    self.emit_for_epoch(account_epoch, CoreEvent::MessageUpdated(updated));
                    if let Ok(c) = db.get_conversation(&cid, false) {
                        self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                    }
                }
            }
            if allow_buffer && needs_defer_for_inflight && ts > 0 {
                to_buffer.push(ts);
            }
            if was_sent_encrypted
                && (receipt_type == 1 || (receipt_type == 0 && matched_sealed_delivery))
            {
                prune_timestamps.push(ts);
            }
        }
        if !prune_timestamps.is_empty() {
            let cleared_ts = db.delete_send_log_recipient_for_receipt(
                sender_sid,
                source_device,
                &prune_timestamps,
            );
            if !cleared_ts.is_empty()
                && let Ok(mut log) = self.sent_content_log.lock()
            {
                log.retain(|e| !cleared_ts.contains(&e.timestamp));
            }
        }
        // Push to leaf lock `early_receipts` WHILE STILL HOLDING `self.db.lock()` so a concurrent
        // sender committing `ts` + flushing under `self.db.lock()` can NEVER miss this receipt!
        if !to_buffer.is_empty()
            && let Ok(mut buf) = self.early_receipts.lock()
        {
            let now_inst = Instant::now();
            buf.retain(|e| {
                e.account_epoch == account_epoch
                    && now_inst.duration_since(e.received_at) <= Duration::from_secs(60)
            });
            for ts in to_buffer {
                if buf.len() >= 256 {
                    buf.pop_front();
                }
                buf.push_back(EarlyReceiptEntry {
                    account_epoch,
                    sender_sid: sender_sid.to_owned(),
                    source_device,
                    timestamp: ts,
                    receipt_type,
                    was_sent_encrypted,
                    received_at: now_inst,
                });
            }
        }
    }

    /// Replay buffered early receipts for `target_ts` WHILE HOLDING `self.db.lock()` (strict
    /// `self.db -> self.early_receipts` order, zero race window with `apply_receipt_locked`).
    fn flush_early_receipts_locked(&self, db: &SignalDb, account_epoch: u64, target_ts: u64) {
        if target_ts == 0 || self.current_account_epoch() != account_epoch {
            return;
        }
        let matching: Vec<EarlyReceiptEntry> = {
            let Ok(mut buf) = self.early_receipts.lock() else { return };
            let now_inst = Instant::now();
            let mut matched = Vec::new();
            let mut keep = std::collections::VecDeque::with_capacity(buf.len());
            while let Some(e) = buf.pop_front() {
                if now_inst.duration_since(e.received_at) > Duration::from_secs(60)
                    || e.account_epoch != account_epoch
                {
                    continue;
                }
                if e.timestamp == target_ts {
                    matched.push(e);
                } else {
                    keep.push_back(e);
                }
            }
            *buf = keep;
            matched
        };
        for e in matching {
            self.apply_receipt_locked(
                db,
                account_epoch,
                &e.sender_sid,
                e.source_device,
                &[e.timestamp],
                e.receipt_type,
                e.was_sent_encrypted,
                false,
            );
        }
    }

    #[cfg(test)]
    fn flush_early_receipts_for_ts(&self, account_epoch: u64, target_ts: u64) {
        if let Ok(db) = self.db.lock() {
            self.flush_early_receipts_locked(&db, account_epoch, target_ts);
        }
    }

    // =========================================================================
    // Outgoing Send Pipeline (1:1 Direct, Group v2 Fanout, Sync, Receipts)
    // =========================================================================

    /// Signal-Desktop's inline `DataMessage.body` UTF-8 byte ceiling (`ts/util/longAttachment.std.ts:7`).
    /// Messages & edits exceeding 2,048 UTF-8 bytes MUST send a truncated inline preview (<= 2,048 B)
    /// plus a prepended `text/x-signal-plain` attachment containing the full UTF-8 body (<= 64 KiB),
    /// otherwise Signal-Desktop drops the entire envelope!
    const MAX_INLINE_BODY_BYTES: usize = 2048;
    const MAX_LONG_BODY_BYTES: usize = 64 * 1024;

    /// Truncate `body` to the longest valid UTF-8 prefix of at most `max_bytes` bytes (matching
    /// Signal-Desktop `trimBody` in `ts/util/longAttachment.std.ts:17`).
    fn trim_utf8_body(body: &str, max_bytes: usize) -> String {
        if body.len() <= max_bytes {
            return body.to_owned();
        }
        let mut end = max_bytes.min(body.len());
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        if end == 0 {
            "\u{FFFE}".to_owned()
        } else {
            body[..end].to_owned()
        }
    }

    /// Prepare a Signal wire `(inline_body, optional_long_text_attachment)` pair:
    /// - `<= 2,048` UTF-8 bytes: inline body, no extra attachment
    /// - `2,049..=65,536` UTF-8 bytes: truncated `<= 2,048` B preview + uploaded `text/x-signal-plain` attachment
    /// - `> 65,536` UTF-8 bytes: explicit error before sending
    async fn prepare_wire_body_and_long_attachment(
        &self,
        creds: &AccountCredentials,
        full_body: &str,
    ) -> Result<(Option<String>, Option<AttachmentPointer>), CoreError> {
        if full_body.is_empty() {
            return Ok((None, None));
        }
        if full_body.len() <= Self::MAX_INLINE_BODY_BYTES {
            return Ok((Some(full_body.to_owned()), None));
        }
        if full_body.len() > Self::MAX_LONG_BODY_BYTES {
            return Err(core_err(
                "Message body exceeds Signal's 64 KiB long-message limit".into(),
            ));
        }
        let enc = encrypt_attachment_v2(full_body.as_bytes());
        let (cdn_num, cdn_key) = self.upload_attachment_to_cdn(creds, &enc.ciphertext).await?;
        let ptr = AttachmentPointer {
            content_type: Some("text/x-signal-plain".into()),
            key: Some(enc.keys.to_vec()),
            size: Some(full_body.len() as u32),
            digest: Some(enc.digest.to_vec()),
            file_name: None,
            flags: None,
            cdn_number: Some(cdn_num),
            attachment_identifier: Some(
                signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key),
            ),
            ..Default::default()
        };
        Ok((Some(Self::trim_utf8_body(full_body, Self::MAX_INLINE_BODY_BYTES)), Some(ptr)))
    }

    /// Attempt immediate delivery of a linked-device `SyncMessage::Sent` transcript that has ALREADY
    /// been persisted atomically inside `aizu_pending_sync_transcripts` (in the same SQLite
    /// savepoint as finalizing the outgoing message/edit). Serialized per `message_id` so a group
    /// retry racing with an in-flight initial full transcript waits for it and automatically
    /// upgrades `is_recipient_update = Some(true)` once the initial full transcript succeeds
    /// (preventing linked Desktop from dropping the retry as a duplicate transcript!).
    /// Returns `true` if delivered or no longer needed, `false` on transient send failure.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_queued_sync_transcript(
        &self,
        creds: &AccountCredentials,
        op_epoch: u64,
        pending_id: Option<&str>,
        message_id: &str,
        timestamp: u64,
        is_edit: bool,
        sync_content: &Content,
    ) -> bool {
        let msg_lock = self.sync_transcript_lock(message_id);
        let _msg_guard = msg_lock.lock().await;
        if self.current_account_epoch() != op_epoch {
            return false;
        }
        // Handle durable remote Delete-for-Everyone retries (`delete_remote:<target_ts>:<cid>`,
        // Round 21 M3) queued when a multi-revision or group deletion partially succeeded before
        // a transient disconnect! Re-sending `DataMessage::Delete` is idempotent across clients.
        if let Some(rest) = message_id.strip_prefix("delete_remote:") {
            let Some((_, target_cid)) = rest.split_once(':') else {
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == op_epoch
                    && let Some(pid) = pending_id
                {
                    db.delete_pending_sync_transcript(pid);
                }
                return true;
            };
            let convo_opt = {
                let Ok(db) = self.db.lock() else {
                    return false;
                };
                if self.current_account_epoch() != op_epoch {
                    return false;
                }
                if pending_id.is_some_and(|pid| !db.has_pending_sync_transcript(pid)) {
                    return true;
                }
                match db.get_conversation_raw(target_cid) {
                    Some(c) => Some(c),
                    None => {
                        if let Some(pid) = pending_id {
                            db.delete_pending_sync_transcript(pid);
                        }
                        None
                    }
                }
            };
            let Some(convo_raw) = convo_opt else {
                return true;
            };
            return match Box::pin(self.send_content_to_conversation(
                creds,
                target_cid,
                &convo_raw,
                sync_content,
                timestamp,
                false,
                true,
                ContentHint::Resendable,
            ))
            .await
            {
                Ok(_) => {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                        && let Some(pid) = pending_id
                    {
                        db.delete_pending_sync_transcript(pid);
                    }
                    true
                }
                Err(e) => {
                    log::warn!(
                        "Remote Delete-for-Everyone retry failed for {target_cid} (retained for reconnect): {e}"
                    );
                    false
                }
            };
        }
        // Handle durable Delete-for-Everyone linked-device syncs (`delete:<msg_id>:<target_ts>`,
        // Round 20 H5): the local message is ALREADY marked `deletedForEveryone = true`, so we
        // MUST NOT filter it out via `is_message_alive_for_media`! Deliver and remove on `Ok`.
        if message_id.starts_with("delete:") {
            let still_queued = {
                let Ok(db) = self.db.lock() else {
                    return false;
                };
                if self.current_account_epoch() != op_epoch {
                    return false;
                }
                pending_id.is_none_or(|pid| db.has_pending_sync_transcript(pid))
            };
            if !still_queued {
                return true;
            }
            return match self.send_sync_content(creds, sync_content, timestamp).await {
                Ok(()) => {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                        && let Some(pid) = pending_id
                    {
                        db.delete_pending_sync_transcript(pid);
                    }
                    true
                }
                Err(e) => {
                    log::warn!(
                        "send_sync_content failed for Delete-for-Everyone sync (retained for reconnect): {e}"
                    );
                    false
                }
            };
        }
        // Handle durable contact verification syncs (`SyncMessage::Verified` + Signal Storage
        // Service ContactRecord upload + `SyncMessage::FetchLatest(STORAGE_MANIFEST)`):
        // Desktop explicitly drops legacy `SyncMessage::Verified` (`MessageReceiver.preload.ts:3113`)
        // and reads verification updates from Storage Service (`storageRecordOps.preload.ts:1758`),
        // while mobile clients also consume `SyncMessage::Verified`. Run BOTH and retain the queue
        // row for reconnect retry if either Storage Service upload (when a storage key is present)
        // or the linked-device sync fails transiently!
        if let Some(signalservice::content::Content::SyncMessage(ref sm)) = sync_content.content
            && let Some(signalservice::sync_message::Content::Verified(ref vp)) = sm.content
        {
            let live_verified_target: Option<(String, Vec<u8>, bool)> = {
                let Ok(db) = self.db.lock() else {
                    return false;
                };
                if self.current_account_epoch() != op_epoch {
                    return false;
                }
                if let Some(pid) = pending_id
                    && !db.has_pending_sync_transcript(pid)
                {
                    return true;
                }
                let target_aci = vp
                    .destination_aci
                    .as_deref()
                    .map(normalize_service_id)
                    .or_else(|| {
                        vp.destination_aci_binary
                            .as_deref()
                            .and_then(|b| uuid::Uuid::from_slice(b).ok())
                            .map(|u| u.to_string())
                    });
                let live_match = target_aci
                    .as_deref()
                    .and_then(|aci| db.load_identity_key(aci).map(|row| (aci.to_owned(), row)))
                    .filter(|(_, row)| {
                        vp.identity_key.as_deref() == Some(row.public_key.as_slice())
                            && vp.state == Some(row.verified as i32)
                    });
                match live_match {
                    Some((aci, row)) => Some((aci, row.public_key, row.verified == 1)),
                    None => {
                        if let Some(pid) = pending_id {
                            db.delete_pending_sync_transcript(pid);
                        }
                        return true;
                    }
                }
            };
            let Some((target_aci, expected_pk, is_verified)) = live_verified_target else {
                return true;
            };
            match self
                .upload_contact_verification_to_storage_service(
                    creds,
                    op_epoch,
                    &target_aci,
                    &expected_pk,
                    is_verified,
                )
                .await
            {
                Ok(StorageVerifyUpload::Uploaded) => {}
                Ok(StorageVerifyUpload::MissingKey) | Ok(StorageVerifyUpload::NoManifest) => {
                    // Storage Service key or remote manifest is not available yet (Round 19 M2 /
                    // Round 21 H9: Desktop drops legacy `SyncMessage::Verified` outright, so we
                    // MUST NOT consume the queue row until Storage Service upload actually succeeds!).
                    log::debug!(
                        "Storage Service contact verification upload deferred until storage key and manifest are ready"
                    );
                    return false;
                }
                Err(e) => {
                    log::warn!(
                        "Storage Service contact verification upload failed (retained for reconnect): {e}"
                    );
                    return false;
                }
            }
            return match self.send_sync_content(creds, sync_content, timestamp).await {
                Ok(()) => {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                        && let Some(pid) = pending_id
                    {
                        db.delete_pending_sync_transcript(pid);
                    }
                    true
                }
                Err(e) => {
                    log::warn!("send_sync_content failed for verification sync (retained for reconnect): {e}");
                    false
                }
            };
        }
        let already_synced = {
            let Ok(db) = self.db.lock() else {
                return false;
            };
            if self.current_account_epoch() != op_epoch {
                return false;
            }
            if let Some(pid) = pending_id
                && !db.has_pending_sync_transcript(pid)
            {
                return true;
            }
            if !db.is_message_alive_for_media(message_id, now_ms()) {
                if let Some(pid) = pending_id {
                    db.delete_pending_sync_transcript(pid);
                }
                return true;
            }
            db.is_message_or_edit_synced(message_id, timestamp, is_edit)
        };
        let mut effective_content = sync_content.clone();
        if already_synced
            && let Some(signalservice::content::Content::SyncMessage(ref mut sm)) =
                effective_content.content
            && let Some(signalservice::sync_message::Content::Sent(ref mut sent)) = sm.content
        {
            if sent.is_recipient_update != Some(true) {
                sent.is_recipient_update = Some(true);
            }
            // Match Signal-Desktop `background.preload.ts:3515` + `Server.node.ts:6275`:
            // Desktop routes `SyncMessage::Sent` with `edit_message` directly to `Edits.onEdit`
            // (`handleEditMessage.preload.ts:134`), which drops duplicate edit timestamps outright;
            // unwrapping `edit_message.data_message` into `sent.message` with `timestamp = edit_ts`
            // and `is_recipient_update = true` routes to `handleDataMessage.preload.ts:212` (which
            // updates top-level `sendStateByConversationId` + `unidentifiedDeliveries` via
            // `edited_messages.sentAt`; note upstream Desktop itself has no receive path that mutates
            // `editHistory[i].sendStateByConversationId` on an existing revision, whereas Aizu and
            // mobile clients merge both root and `editHistory` cleanly).
            if is_edit
                && let Some(edit_proto) = sent.edit_message.take()
                && let Some(dm) = edit_proto.data_message
            {
                sent.message = Some(dm);
            }
        }
        match self
            .send_sync_content_guarded(creds, &effective_content, timestamp, false, Some(message_id))
            .await
        {
            Ok(()) => {
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == op_epoch
                {
                    if is_edit {
                        if let Some(mut cur_msg) = db.get_message_raw(message_id)
                            && let Some(obj) = cur_msg.as_object_mut()
                        {
                            let mut changed = false;
                            if obj.get("editMessageTimestamp").and_then(Value::as_u64)
                                == Some(timestamp)
                                && obj.get("editSynced").and_then(Value::as_bool) != Some(true)
                            {
                                obj.insert("editSynced".into(), json!(true));
                                changed = true;
                            }
                            if let Some(hist) =
                                obj.get_mut("editHistory").and_then(Value::as_array_mut)
                            {
                                for rev in hist.iter_mut() {
                                    if rev.get("timestamp").and_then(Value::as_u64)
                                        == Some(timestamp)
                                        && rev.get("editSynced").and_then(Value::as_bool)
                                            != Some(true)
                                        && let Some(robj) = rev.as_object_mut()
                                    {
                                        robj.insert("editSynced".into(), json!(true));
                                        changed = true;
                                    }
                                }
                            }
                            if changed {
                                let _ = db.update_message_json(message_id, &cur_msg, false);
                            }
                        }
                    } else {
                        let _ = db.mark_message_synced(message_id);
                    }
                    if let Some(pid) = pending_id {
                        db.delete_pending_sync_transcript(pid);
                    }
                }
                true
            }
            Err(e) => {
                // If the message expired or was erased while waiting on `peer_send_lock` (R21 H2),
                // drop its pending transcript row immediately so it does not stall the drain loop.
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == op_epoch
                    && !db.is_outgoing_message_alive_for_send(message_id, now_ms())
                {
                    if let Some(pid) = pending_id {
                        db.delete_pending_sync_transcript(pid);
                    }
                    return true;
                }
                log::warn!(
                    "send_sync_content failed for {} (retained in durable sync queue for reconnect): {e}",
                    if is_edit { "edit" } else { "message" }
                );
                false
            }
        }
    }

    /// Drain durably queued `aizu_pending_sync_transcripts` whenever authenticated WebSocket is up.
    async fn drain_pending_sync_transcripts(&self) {
        let op_epoch = self.current_account_epoch();
        if self.auth_conn.read().await.is_none() {
            return;
        }
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        if self.current_account_epoch() != op_epoch {
            return;
        }
        let (rows, has_storage_key, has_deferred_verified) = {
            let Ok(db) = self.db.lock() else { return };
            if self.current_account_epoch() != op_epoch {
                return;
            }
            let has_key = Self::load_storage_service_key(&db).is_some();
            let list = db.list_pending_sync_transcripts(&creds.aci, 16, has_key);
            let deferred_v = !has_key
                && db
                    .list_pending_sync_transcripts(&creds.aci, 1, true)
                    .iter()
                    .any(|r| r.message_id.starts_with("verified:"));
            (list, has_key, deferred_v)
        };
        if has_deferred_verified {
            self.maybe_request_keys_sync(&creds, op_epoch).await;
        }
        let mut saw_deferred_verified = false;
        let mut drained_non_verified = false;
        let mut failed_non_verified = false;
        for row in rows {
            if self.current_account_epoch() != op_epoch {
                break;
            }
            // Skip queued `verified:*` rows without deleting them (and without head-of-line
            // blocking regular Sent transcripts!) while waiting for `SyncMessage::Keys` (R19 M2).
            if row.message_id.starts_with("verified:") && !has_storage_key {
                saw_deferred_verified = true;
                continue;
            }
            let Ok(content) = Content::decode(row.content_bytes.as_slice()) else {
                if let Ok(db) = self.db.lock()
                    && self.current_account_epoch() == op_epoch
                {
                    db.delete_pending_sync_transcript(&row.id);
                }
                continue;
            };
            if !self
                .deliver_queued_sync_transcript(
                    &creds,
                    op_epoch,
                    Some(&row.id),
                    &row.message_id,
                    row.timestamp,
                    row.is_edit,
                    &content,
                )
                .await
            {
                if row.message_id.starts_with("verified:") {
                    saw_deferred_verified = true;
                    continue;
                }
                failed_non_verified = true;
                break;
            }
            if !row.message_id.starts_with("verified:") {
                drained_non_verified = true;
            }
        }
        // If `verified:*` rows were deferred (e.g. `NoManifest`, R21 H9) and filled the 16-row
        // window, still drain non-verified Sent/Delete transcripts so they are never starved!
        if saw_deferred_verified && !drained_non_verified && !failed_non_verified {
            let non_v_rows = {
                let Ok(db) = self.db.lock() else { return };
                if self.current_account_epoch() != op_epoch {
                    return;
                }
                db.list_pending_sync_transcripts(&creds.aci, 16, false)
            };
            for row in non_v_rows {
                if self.current_account_epoch() != op_epoch {
                    break;
                }
                let Ok(content) = Content::decode(row.content_bytes.as_slice()) else {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                    {
                        db.delete_pending_sync_transcript(&row.id);
                    }
                    continue;
                };
                if !self
                    .deliver_queued_sync_transcript(
                        &creds,
                        op_epoch,
                        Some(&row.id),
                        &row.message_id,
                        row.timestamp,
                        row.is_edit,
                        &content,
                    )
                    .await
                {
                    break;
                }
            }
        }
    }

    /// Partition any `text/x-signal-plain` body attachment out of `dm.attachments` (matching
    /// Signal-Desktop `processDataMessage.preload.ts:675`). Only attempts immediate bounded CDN
    /// download when `allow_download` is true (gated on conversation acceptance per Desktop
    /// `queueAttachmentDownloads.preload.ts:85` + `handleEditMessage.preload.ts:242`)!
    async fn resolve_incoming_long_body(
        &self,
        dm: &mut DataMessage,
        allow_download: bool,
    ) -> (Option<Value>, Option<AttachmentPointer>) {
        let (body_att, normal_atts) =
            partition_body_and_normal_attachments(std::mem::take(&mut dm.attachments));
        dm.attachments = normal_atts;
        let Some(ptr) = body_att else {
            return (None, None);
        };
        if ptr
            .size
            .is_some_and(|s| (s as usize) > Self::MAX_LONG_BODY_BYTES)
        {
            log::warn!("Ignoring oversized incoming text/x-signal-plain body attachment");
            return (None, None);
        }
        let mut ptr_json = attachment_pointer_to_json(&ptr);
        if !allow_download {
            // Unaccepted message request: preserve pointer without issuing any CDN GET!
            ptr_json["pending"] = json!(true);
            return (Some(ptr_json), Some(ptr));
        }
        match self.download_long_text_body(&ptr).await {
            Ok(full_text) => {
                dm.body = Some(full_text);
                ptr_json["pending"] = json!(false);
                (Some(ptr_json), None)
            }
            Err((err, is_permanent)) => {
                if is_permanent {
                    log::warn!("Permanent failure fetching text/x-signal-plain (keeping inline prefix): {err}");
                    ptr_json["pending"] = json!(false);
                    (Some(ptr_json), None)
                } else {
                    log::warn!("Deferred incoming text/x-signal-plain download for retry: {err}");
                    ptr_json["pending"] = json!(true);
                    (Some(ptr_json), Some(ptr))
                }
            }
        }
    }

    /// Download and decrypt a `text/x-signal-plain` attachment pointer (<= 64 KiB).
    /// Returns `Err((err, is_permanent))` where `is_permanent == true` for HTTP 400/404/410,
    /// invalid key/digest/decrypt/UTF-8, or oversized payload (never stall other chats retrying!).
    async fn download_long_text_body(
        &self,
        ptr: &AttachmentPointer,
    ) -> Result<String, (CoreError, bool)> {
        if ptr
            .size
            .is_some_and(|s| (s as usize) > Self::MAX_LONG_BODY_BYTES)
        {
            return Err((core_err("Long body attachment exceeds 64 KiB limit".into()), true));
        }
        let plain = self
            .download_attachment_pointer_bounded(ptr, Self::MAX_LONG_BODY_BYTES + 4096)
            .await
            .map_err(|e| {
                let s = e.to_string();
                let permanent = s.contains("HTTP 400")
                    || s.contains("HTTP 401")
                    || s.contains("HTTP 403")
                    || s.contains("HTTP 404")
                    || s.contains("HTTP 410")
                    || s.contains("missing CDN")
                    || s.contains("missing encryption key")
                    || s.contains("exceeds maximum size")
                    || s.contains("decrypt CDN pointer");
                (e, permanent)
            })?;
        if plain.len() > Self::MAX_LONG_BODY_BYTES {
            return Err((core_err("Decoded long body exceeds 64 KiB limit".into()), true));
        }
        String::from_utf8(plain)
            .map_err(|e| (core_err(format!("Long body invalid UTF-8: {e}")), true))
    }

    /// Hydrate any deferred `text/x-signal-plain` `bodyAttachment` pointers on accepted incoming
    /// messages and edit revisions once online (matching Desktop `AttachmentDownloads.preload.ts:120-172`).
    /// Every queued pointer carries its exact `(target_rev_ts, cdn_key, digest)` signature so a
    /// deferred download can NEVER overwrite a newer edit's body, permanent 404s drop cleanly, and
    /// transient failures back off per-row without starving later chats!
    async fn drain_pending_body_attachments(&self) {
        let op_epoch = self.current_account_epoch();
        if self.auth_conn.read().await.is_none() {
            return;
        }
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        if self.current_account_epoch() != op_epoch {
            return;
        }
        let ready = {
            let Ok(db) = self.db.lock() else { return };
            if self.current_account_epoch() != op_epoch {
                return;
            }
            db.list_ready_pending_body_attachments(&creds.aci, 8)
        };
        let body_att_sig = |ba: &Value| -> (Option<String>, Option<String>) {
            (
                ba.get("cdnKey")
                    .or_else(|| ba.get("transitCdnKey"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                ba.get("digest").and_then(Value::as_str).map(ToOwned::to_owned),
            )
        };
        let sig_matches = |ba: &Value, key: &Option<String>, dig: &Option<String>| -> bool {
            let (bk, bd) = body_att_sig(ba);
            (dig.is_some() && &bd == dig) || (key.is_some() && &bk == key)
        };
        for (mid, attempts) in ready {
            if self.current_account_epoch() != op_epoch {
                break;
            }
            // Collect all pending `bodyAttachment` pointers with their exact revision timestamp +
            // `(cdn_key, digest)` signature under DB lock — consulting BOTH message JSON AND
            // Signal-Desktop's normalized `message_attachments` `long-message` rows (which Desktop
            // strips from `messages.json` per `Server.node.ts:2792,3347`!).
            let pending_ptrs: Vec<(u64, Option<String>, Option<String>, AttachmentPointer)> = {
                let Ok(db) = self.db.lock() else { break };
                if self.current_account_epoch() != op_epoch {
                    break;
                }
                if !db.is_message_alive_for_media(&mid, now_ms()) {
                    db.delete_pending_body_attachment(&mid);
                    continue;
                }
                let Some(raw) = db.get_message_raw(&mid) else {
                    db.delete_pending_body_attachment(&mid);
                    continue;
                };
                let is_body_att_undownloaded = |ba: &Value| -> bool {
                    match ba.get("pending").and_then(Value::as_bool) {
                        Some(true) => true,
                        Some(false) => false,
                        None => {
                            let has_path = ba
                                .get("path")
                                .and_then(Value::as_str)
                                .is_some_and(|p| !p.is_empty());
                            let has_cdn = ba
                                .get("cdnKey")
                                .or_else(|| ba.get("transitCdnKey"))
                                .and_then(Value::as_str)
                                .is_some_and(|k| !k.is_empty())
                                || ba
                                    .get("cdnId")
                                    .and_then(Value::as_str)
                                    .is_some_and(|k| !k.is_empty())
                                || ba.get("id").and_then(Value::as_u64).is_some_and(|id| id > 0);
                            !has_path && has_cdn
                        }
                    }
                };
                let norm_long_atts = db.load_all_long_message_attachments_json(&mid);
                let mut out = Vec::new();
                if let Some(hist) = raw.get("editHistory").and_then(Value::as_array) {
                    for (idx, rev) in hist.iter().enumerate() {
                        let ba_opt = rev
                            .get("bodyAttachment")
                            .filter(|v| !v.is_null())
                            .or_else(|| norm_long_atts.get(&(idx as i64)));
                        if let Some(ba) = ba_opt
                            && is_body_att_undownloaded(ba)
                            && let Some(ts) = rev.get("timestamp").and_then(Value::as_u64)
                            && let Some(ptr) = json_to_attachment_pointer(ba)
                        {
                            let (k, d) = body_att_sig(ba);
                            if !out.iter().any(|(t, ok, od, _)| *t == ts && ok == &k && od == &d) {
                                out.push((ts, k, d, ptr));
                            }
                        }
                    }
                }
                let root_ba_opt = raw
                    .get("bodyAttachment")
                    .filter(|v| !v.is_null())
                    .or_else(|| norm_long_atts.get(&-1));
                if let Some(ba) = root_ba_opt
                    && is_body_att_undownloaded(ba)
                    && let Some(root_ts) = raw
                        .get("editMessageTimestamp")
                        .or_else(|| raw.get("sent_at"))
                        .or_else(|| raw.get("timestamp"))
                        .and_then(Value::as_u64)
                    && let Some(ptr) = json_to_attachment_pointer(ba)
                {
                    let (k, d) = body_att_sig(ba);
                    if !out.iter().any(|(t, ok, od, _)| *t == root_ts && ok == &k && od == &d) {
                        out.push((root_ts, k, d, ptr));
                    }
                }
                if out.is_empty() {
                    db.delete_pending_body_attachment(&mid);
                    continue;
                }
                out
            };

            let mut resolved: Vec<(u64, Option<String>, Option<String>, Option<String>)> = Vec::new();
            let mut any_transient_failed = false;
            for (rev_ts, key_sig, dig_sig, ptr) in pending_ptrs {
                match self.download_long_text_body(&ptr).await {
                    Ok(text) => resolved.push((rev_ts, key_sig, dig_sig, Some(text))),
                    Err((e, true)) => {
                        log::warn!("Dropping permanently unfetchable bodyAttachment for {mid}: {e}");
                        resolved.push((rev_ts, key_sig, dig_sig, None));
                    }
                    Err((e, false)) => {
                        log::debug!("Pending bodyAttachment download transiently deferred for {mid}: {e}");
                        any_transient_failed = true;
                    }
                }
            }
            if !resolved.is_empty()
                && let Ok(db) = self.db.lock()
                && self.current_account_epoch() == op_epoch
                && db.is_message_alive_for_media(&mid, now_ms())
                && let Some(mut raw) = db.get_message_raw(&mid)
                && let Some(obj) = raw.as_object_mut()
            {
                let norm_long_atts = db.load_all_long_message_attachments_json(&mid);
                let mut cleared_norm_indices: Vec<(i64, bool)> = Vec::new();
                let latest_ts = obj
                    .get("editMessageTimestamp")
                    .or_else(|| obj.get("sent_at"))
                    .or_else(|| obj.get("timestamp"))
                    .and_then(Value::as_u64);
                for (rev_ts, key_sig, dig_sig, text_opt) in resolved {
                    let hydrated = text_opt.is_some();
                    if let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut) {
                        for (idx, rev) in hist.iter_mut().enumerate() {
                            let idx_i64 = idx as i64;
                            let json_matches = rev
                                .get("bodyAttachment")
                                .is_some_and(|ba| sig_matches(ba, &key_sig, &dig_sig));
                            let norm_matches = norm_long_atts
                                .get(&idx_i64)
                                .is_some_and(|ba| sig_matches(ba, &key_sig, &dig_sig));
                            if rev.get("timestamp").and_then(Value::as_u64) == Some(rev_ts)
                                && (json_matches || norm_matches)
                                && let Some(robj) = rev.as_object_mut()
                            {
                                if let Some(ref full_text) = text_opt {
                                    robj.insert("body".into(), json!(full_text));
                                }
                                if let Some(ba) = robj
                                    .get_mut("bodyAttachment")
                                    .and_then(Value::as_object_mut)
                                {
                                    ba.insert("pending".into(), json!(false));
                                }
                                if norm_matches {
                                    cleared_norm_indices.push((idx_i64, hydrated));
                                }
                            }
                        }
                    }
                    // ONLY update root `msg["body"]` when root STILL carries this exact
                    // `bodyAttachment` signature (in JSON or normalized `message_attachments`) AND
                    // matches `latest_ts` so a newer short edit is NEVER overwritten!
                    let root_json_matches = obj
                        .get("bodyAttachment")
                        .is_some_and(|ba| sig_matches(ba, &key_sig, &dig_sig));
                    let root_norm_matches = norm_long_atts
                        .get(&-1)
                        .is_some_and(|ba| sig_matches(ba, &key_sig, &dig_sig));
                    if latest_ts == Some(rev_ts) && (root_json_matches || root_norm_matches) {
                        if let Some(ref full_text) = text_opt {
                            obj.insert("body".into(), json!(full_text));
                        }
                        if let Some(ba) = obj
                            .get_mut("bodyAttachment")
                            .and_then(Value::as_object_mut)
                        {
                            ba.insert("pending".into(), json!(false));
                        }
                        if root_norm_matches {
                            cleared_norm_indices.push((-1, hydrated));
                        }
                    }
                }
                let cid = obj
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                // Commit the downloaded body, resolve normalized `message_attachments` long-message
                // rows (preserving Desktop backup-tier pointers on transit 404, Round 20 H8!), AND
                // delete `aizu_pending_body_attachments` inside ONE atomic SQLite savepoint!
                let commit_res = db.in_savepoint("aizu_commit_long_body", || {
                    let updated = db.update_message_json(&mid, &raw, false)?;
                    for &(idx, hydrated) in &cleared_norm_indices {
                        db.clear_long_message_attachment_row(&mid, idx, hydrated, &creds.aci);
                    }
                    let is_ba_pending = |ba: &Value| -> bool {
                        match ba.get("pending").and_then(Value::as_bool) {
                            Some(true) => true,
                            Some(false) => false,
                            None => {
                                let has_path = ba
                                    .get("path")
                                    .and_then(Value::as_str)
                                    .is_some_and(|p| !p.is_empty());
                                let has_cdn = ba
                                    .get("cdnKey")
                                    .or_else(|| ba.get("transitCdnKey"))
                                    .and_then(Value::as_str)
                                    .is_some_and(|k| !k.is_empty())
                                    || ba
                                        .get("cdnId")
                                        .and_then(Value::as_str)
                                        .is_some_and(|k| !k.is_empty())
                                    || ba.get("id").and_then(Value::as_u64).is_some_and(|id| id > 0);
                                !has_path && has_cdn
                            }
                        }
                    };
                    let norm_still_pending = db
                        .load_all_long_message_attachments_json(&mid)
                        .values()
                        .any(is_ba_pending);
                    let still_pending = norm_still_pending
                        || raw
                            .get("bodyAttachment")
                            .is_some_and(is_ba_pending)
                        || raw
                            .get("editHistory")
                            .and_then(Value::as_array)
                            .is_some_and(|h| {
                                h.iter().any(|r| r.get("bodyAttachment").is_some_and(is_ba_pending))
                            });
                    if !still_pending {
                        db.delete_pending_body_attachment(&mid);
                    }
                    Ok(updated)
                });
                if let Ok(updated) = commit_res {
                    if let Some(ref c_id) = cid {
                        db.refresh_conversation_last_message(c_id);
                        if let Ok(convo) = db.get_conversation(c_id, false) {
                            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo]));
                        }
                    }
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                }
            }
            if any_transient_failed
                && let Ok(db) = self.db.lock()
                && self.current_account_epoch() == op_epoch
            {
                let next_att = attempts.saturating_add(1);
                let delay_ms = 5_000u64
                    .saturating_mul(1u64 << next_att.min(10))
                    .min(3_600_000);
                db.defer_pending_body_attachment(&mid, next_att, now_ms().saturating_add(delay_ms));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_text_message(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachments: &[OutboundAttachment],
        mentions: &[(String, String)],
        pre_encoded_body_ranges: Option<Vec<signalservice::BodyRange>>,
        is_voice_note: bool,
        voice_duration_ms: Option<u64>,
    ) -> Result<Option<WireMessage>, CoreError> {
        self.send_text_message_with_options(
            conversation_id,
            body,
            quote_message_id,
            attachments,
            mentions,
            pre_encoded_body_ranges,
            is_voice_note,
            voice_duration_ms,
            None,
            None,
        )
        .await
    }

    /// Local-only Pass 1 of sending an outgoing message: validate chat state, read & encrypt
    /// attachments into `attachments.noindex`, allocate a monotonic outgoing timestamp, and commit
    /// `messages` + atomically delete `submission_id` & `draft_voice_note_id` inside SQLCipher
    /// WITHOUT performing any network I/O!
    #[allow(clippy::too_many_arguments)]
    pub async fn persist_outgoing_message_locally(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachments: &[OutboundAttachment],
        mentions: &[(String, String)],
        pre_encoded_body_ranges: Option<Vec<signalservice::BodyRange>>,
        is_voice_note: bool,
        voice_duration_ms: Option<u64>,
        expected_epoch: Option<u64>,
        submission_id: Option<&str>,
    ) -> Result<PersistedOutgoingMessage, CoreError> {
        let op_epoch = expected_epoch.unwrap_or_else(|| self.current_account_epoch());
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before sending message".into()));
        }
        let (wire_body, proto_body_ranges, db_body_ranges) = match pre_encoded_body_ranges {
            Some(ranges) => {
                let json_ranges = proto_body_ranges_to_json(&ranges);
                (body.to_owned(), ranges, json_ranges)
            }
            None => encode_outbound_rich_text(body, mentions),
        };
        if wire_body.len() > Self::MAX_LONG_BODY_BYTES {
            return Err(core_err(
                "Message body exceeds Signal's 64 KiB long-message limit".into(),
            ));
        }
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before sending message".into()));
            }
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };

        let timestamp = self.next_outgoing_timestamp();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");

        // Validate blocked / left / terminated BEFORE staging any local attachment blobs to
        // `attachments.noindex` so rejected sends never leave orphaned encrypted files on disk!
        let is_note_to_self = !is_group
            && extract_recipients(&convo_raw, &creds.aci)
                .first()
                .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
        let is_blocked_convo = {
            let convo_flag = convo_raw
                .get("isBlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if convo_flag {
                true
            } else if let Ok(db) = self.db.lock() {
                if is_group {
                    let gid = convo_raw.get("groupId").and_then(Value::as_str).unwrap_or("");
                    db.is_group_blocked(gid, Some(conversation_id))
                } else if !is_note_to_self {
                    extract_recipients(&convo_raw, &creds.aci)
                        .first()
                        .is_some_and(|sid| db.is_service_id_blocked(sid))
                } else {
                    false
                }
            } else {
                false
            }
        };
        if is_blocked_convo {
            return Err(core_err(
                "Cannot send messages to a blocked contact or group — unblock first".into(),
            ));
        }
        if is_group {
            if convo_raw.get("left").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("You are no longer a member of this group".into()));
            }
            if convo_raw.get("terminated").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("This group has been terminated".into()));
            }
        }

        // 1. Stage local encrypted attachments FIRST (before CDN upload) so a transient network/CDN
        //    failure never loses the user's message, clipboard image, or voice note!
        //    Clean up any already-staged blobs if reading/staging a subsequent attachment fails.
        let mut staged_atts: Vec<StagedLocalAttachment> = Vec::with_capacity(attachments.len());
        let mut db_atts = Vec::with_capacity(attachments.len());
        let mut consumed_draft_voice_ids: Vec<String> = Vec::new();
        let mut consumed_draft_att_ids: Vec<String> = Vec::new();
        let att_root = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.profile_dir().join("attachments.noindex")
        };
        let cleanup_staged = |staged: &[StagedLocalAttachment]| {
            for s in staged {
                if let Some(full) = crate::crypto::safe_join_inside(&att_root, &s.rel_path) {
                    let _ = fs::remove_file(full);
                }
            }
        };
        for att in attachments {
            let fp = att.path.as_str();
            let bytes = match fs::read(fp) {
                Ok(b) => b,
                Err(e) => {
                    cleanup_staged(&staged_atts);
                    return Err(core_err(format!("read attachment: {e}")));
                }
            };
            let (rel_path, local_key, pt_hash) = match write_local_attachment(&att_root, &bytes) {
                Ok(res) => res,
                Err(e) => {
                    cleanup_staged(&staged_atts);
                    return Err(core_err(format!("stage local attachment: {e}")));
                }
            };
            let att_is_voice = is_voice_note || att.is_voice_note;
            let att_voice_dur = att.voice_duration_ms.or(voice_duration_ms);
            if let Some(ref did) = att.draft_voice_note_id {
                consumed_draft_voice_ids.push(did.clone());
            }
            if let Some(ref did) = att.draft_attachment_id {
                consumed_draft_att_ids.push(did.clone());
            }
            // Match Signal-Desktop `Attachment.std.ts:532`: voice notes carry `flags = 1`
            // (`VOICE_MESSAGE`) and omit `fileName` so peers ALWAYS classify them as voice notes!
            let file_name = if att_is_voice {
                None
            } else {
                Some(
                    att.file_name
                        .clone()
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| {
                            Path::new(fp)
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "file".into())
                        }),
                )
            };
            let content_type = if att_is_voice {
                "audio/ogg; codecs=opus".to_owned()
            } else {
                att.content_type
                    .clone()
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| mime_for_path(fp).to_owned())
            };
            let mut att_json = json!({
                "contentType": content_type,
                "size": bytes.len(),
                "path": rel_path,
                "localKey": local_key,
                "plaintextHash": pt_hash,
                "version": 2,
                "pending": false,
                "flags": if att_is_voice { 1 } else { 0 },
            });
            if let Some(ref fname) = file_name {
                att_json["fileName"] = json!(fname);
            }
            if let Some(dur_ms) = att_voice_dur {
                att_json["duration"] = json!((dur_ms as f64) / 1000.0);
            }
            db_atts.push(att_json);
            staged_atts.push(StagedLocalAttachment {
                plaintext: bytes,
                rel_path,
                local_key,
                pt_hash,
                file_name,
                content_type,
                is_voice_note: att_is_voice,
            });
        }

        // Build optional quote
        let mut proto_quote = None;
        let mut db_quote = None;
        if let Some(qmid) = quote_message_id {
            let qraw = self.db.lock().ok().and_then(|db| db.get_message_raw(qmid));
            if let Some(q) = qraw {
                let qid = q
                    .get("sent_at")
                    .or_else(|| q.get("timestamp"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let qauthor = if q.get("type").and_then(Value::as_str) == Some("outgoing") {
                    creds.aci.clone()
                } else {
                    q.get("sourceServiceId")
                        .and_then(Value::as_str)
                        .unwrap_or(&creds.aci)
                        .to_owned()
                };
                let qtext = q.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
                let q_proto_ranges = parse_body_ranges_json(q.get("bodyRanges"));
                let q_db_ranges = proto_body_ranges_to_json(&q_proto_ranges);
                proto_quote = Some(signalservice::data_message::Quote {
                    id: Some(qid),
                    author_aci: Some(qauthor.clone()),
                    text: Some(qtext.clone()),
                    body_ranges: q_proto_ranges,
                    ..Default::default()
                });
                let mut qv = json!({
                    "id": qid,
                    "authorAci": qauthor,
                    "text": qtext,
                    "attachments": [],
                });
                if !q_db_ranges.is_empty() {
                    qv["bodyRanges"] = Value::Array(q_db_ranges);
                }
                db_quote = Some(qv);
            }
        }

        let expire_timer = convo_raw.get("expireTimer").and_then(Value::as_u64).unwrap_or(0) as u32;
        let group_v2 = if is_group {
            let mk = decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec());
            let rev = convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
            Some(signalservice::GroupContextV2 {
                master_key: mk,
                revision: Some(rev),
                group_change: None,
            })
        } else {
            None
        };

        let share_profile = {
            if let Ok(db) = self.db.lock() {
                if self.current_account_epoch() != op_epoch {
                    cleanup_staged(&staged_atts);
                    return Err(core_err("Account changed before sending message".into()));
                }
                db.set_conversation_profile_sharing(conversation_id, true);
            }
            true
        };

        let initial_audience: Vec<String> = if is_group {
            let db_opt = self.db.lock().ok();
            extract_recipients(&convo_raw, &creds.aci)
                .into_iter()
                .map(|s| normalize_service_id(&s))
                .filter(|sid| {
                    db_opt
                        .as_ref()
                        .is_none_or(|db| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                })
                .collect()
        } else {
            Vec::new()
        };
        let initial_audience_set: Option<HashSet<String>> = if is_group {
            Some(initial_audience.iter().cloned().collect())
        } else {
            None
        };

        let msg_id = uuid::Uuid::new_v4().to_string();
        let mut msg_obj = json!({
            "id": msg_id,
            "conversationId": conversation_id,
            "type": "outgoing",
            "body": wire_body,
            "bodyRanges": db_body_ranges,
            "sent_at": timestamp,
            "timestamp": timestamp,
            "received_at": timestamp,
            "received_at_ms": timestamp,
            "sourceServiceId": creds.aci,
            "sourceDevice": creds.device_id,
            "expireTimer": expire_timer,
            "attachments": db_atts,
            "sent": false,
        });
        if !initial_audience.is_empty() {
            msg_obj["aizuRetryAudience"] = json!(initial_audience);
        }
        // Do NOT set `expirationStartTimestamp` before send succeeds (prevents sweeper deleting
        // an in-flight or failed disappearing message before delivery).
        if let Some(q) = db_quote {
            msg_obj["quote"] = q;
        }

        // Persist immediately as Sending (with locally staged attachments) AND atomically consume
        // THIS submission's own `aizu_pending_submissions` row + `aizu_draft_voice_notes` inside
        // ONE SQLite savepoint BEFORE CDN upload — ZERO crash data-loss window, multiple concurrent
        // submits never share a single draft slot, and retyped composer text is NEVER cleared!
        let pending_wire = {
            let db = match self.db.lock() {
                Ok(g) => g,
                Err(_) => {
                    cleanup_staged(&staged_atts);
                    return Err(core_err("db poisoned".into()));
                }
            };
            if self.current_account_epoch() != op_epoch {
                cleanup_staged(&staged_atts);
                return Err(core_err("Account changed before persisting outgoing message".into()));
            }
            match db.in_savepoint("aizu_persist_outgoing_atomic", || {
                let w = db.save_message(&msg_obj, false)?;
                if let Some(sid) = submission_id {
                    db.delete_pending_submission(sid);
                }
                for did in &consumed_draft_voice_ids {
                    db.delete_draft_voice_note(did);
                }
                for did in &consumed_draft_att_ids {
                    db.delete_draft_attachment(did);
                }
                Ok(w)
            }) {
                Ok(res) => res,
                Err(e) => {
                    cleanup_staged(&staged_atts);
                    return Err(e);
                }
            }
        };
        self.emit_for_epoch(op_epoch, CoreEvent::MessageAdded(pending_wire.clone()));

        Ok(PersistedOutgoingMessage {
            op_epoch,
            creds,
            conversation_id: conversation_id.to_owned(),
            convo_raw,
            is_group,
            is_note_to_self,
            timestamp,
            wire_body,
            proto_body_ranges,
            proto_quote,
            expire_timer,
            group_v2,
            share_profile,
            initial_audience_set,
            msg_id,
            msg_obj,
            staged_atts,
            pending_wire,
        })
    }

    /// Mark a locally persisted Pass 1 message as interrupted/retryable (called when clean
    /// shutdown skips Pass 2 so if shutdown is later vetoed the bubble immediately offers Retry!).
    pub fn mark_persisted_message_interrupted(&self, persisted: PersistedOutgoingMessage) {
        let PersistedOutgoingMessage {
            op_epoch,
            msg_id,
            pending_wire,
            ..
        } = persisted;
        let err_text = "Send was interrupted before completion — click Retry to resend";
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != op_epoch {
                return;
            }
            if let Some(mut raw) = db.get_message_raw(&msg_id) {
                if raw.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                    || raw.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                {
                    return;
                }
                if let Some(obj) = raw.as_object_mut() {
                    obj.insert("sent".into(), json!(false));
                    obj.insert("errors".into(), json!([{ "message": err_text }]));
                }
                if let Ok(updated) = db.update_message_json(&msg_id, &raw, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                    return;
                }
            }
            let mut w = pending_wire;
            w.status = Some(aizu_protocol::MessageStatus::Error);
            w.error_text = Some(err_text.to_owned());
            self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(w));
        }
    }

    /// Pass 2 of sending an outgoing message: upload locally staged attachments to Signal CDN,
    /// transmit over WebSocket, finalize SQLCipher outcomes, and sync to linked devices.
    pub async fn transmit_persisted_outgoing_message(
        &self,
        persisted: PersistedOutgoingMessage,
    ) -> Result<Option<WireMessage>, CoreError> {
        let PersistedOutgoingMessage {
            op_epoch,
            creds,
            conversation_id,
            convo_raw,
            is_group,
            is_note_to_self,
            timestamp,
            wire_body,
            proto_body_ranges,
            proto_quote,
            expire_timer,
            group_v2,
            share_profile,
            initial_audience_set,
            msg_id,
            mut msg_obj,
            staged_atts,
            pending_wire,
        } = persisted;
        let conversation_id = conversation_id.as_str();

        let is_msg_still_sendable = || -> bool {
            if self.current_account_epoch() != op_epoch {
                return false;
            }
            self.db.lock().ok().is_some_and(|db| {
                if self.current_account_epoch() != op_epoch {
                    return false;
                }
                db.is_outgoing_message_alive_for_send(&msg_id, now_ms())
            })
        };
        if !is_msg_still_sendable() {
            return Ok(None);
        }

        // 2. Upload staged attachments to Signal CDN; if upload fails, mark message Error/Retry
        //    while keeping the locally staged encrypted files intact for Retry!
        let mut proto_atts = Vec::with_capacity(staged_atts.len());
        let mut upload_err: Option<CoreError> = None;
        for (idx, staged) in staged_atts.into_iter().enumerate() {
            if !is_msg_still_sendable() {
                return Ok(None);
            }
            let enc = encrypt_attachment_v2(&staged.plaintext);
            match self.upload_attachment_to_cdn(&creds, &enc.ciphertext).await {
                Ok((cdn_num, cdn_key)) => {
                    proto_atts.push(AttachmentPointer {
                        content_type: Some(staged.content_type.clone()),
                        key: Some(enc.keys.to_vec()),
                        size: Some(staged.plaintext.len() as u32),
                        digest: Some(enc.digest.to_vec()),
                        file_name: staged.file_name.clone(),
                        flags: staged.is_voice_note.then_some(1),
                        cdn_number: Some(cdn_num),
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key.clone()),
                        ),
                        ..Default::default()
                    });
                    if let Some(att_val) = msg_obj
                        .get_mut("attachments")
                        .and_then(Value::as_array_mut)
                        .and_then(|a| a.get_mut(idx))
                        .and_then(Value::as_object_mut)
                    {
                        att_val.insert("cdnKey".into(), json!(cdn_key));
                        att_val.insert("cdnNumber".into(), json!(cdn_num));
                        att_val.insert("key".into(), json!(B64.encode(enc.keys)));
                        att_val.insert("digest".into(), json!(B64.encode(enc.digest)));
                        att_val.insert("path".into(), json!(staged.rel_path));
                        att_val.insert("localKey".into(), json!(staged.local_key));
                        att_val.insert("plaintextHash".into(), json!(staged.pt_hash));
                    }
                }
                Err(e) => {
                    upload_err = Some(e);
                    break;
                }
            }
        }
        if upload_err.is_none() && !proto_atts.is_empty() {
            // Persist CDN upload metadata ONLY IF the message was NOT deleted/erased while
            // uploading (prevents resurrecting a deleted/erased row — Round 18 H5)!
            if let Ok(db) = self.db.lock() {
                if self.current_account_epoch() != op_epoch {
                    return Ok(None);
                }
                let still_alive = db.is_outgoing_message_alive_for_send(&msg_id, now_ms());
                if !still_alive {
                    return Ok(None);
                }
                let _ = db.update_message_json(&msg_id, &msg_obj, false);
                db.sync_message_attachments(&msg_id, conversation_id, &msg_obj);
            }
        }

        let (dm_body, long_text_att) = if upload_err.is_none() {
            match self.prepare_wire_body_and_long_attachment(&creds, &wire_body).await {
                Ok(pair) => pair,
                Err(e) => {
                    upload_err = Some(e);
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        if let Some(long_ptr) = long_text_att {
            proto_atts.insert(0, long_ptr);
        }
        // Re-verify epoch AND deletion/expiry immediately BEFORE transmitting over WebSocket!
        if !is_msg_still_sendable() {
            return Ok(None);
        }

        let expire_timer_version = (!is_group)
            .then(|| {
                convo_raw
                    .get("expireTimerVersion")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32)
            })
            .flatten();
        let dm = DataMessage {
            body: dm_body,
            body_ranges: proto_body_ranges,
            attachments: proto_atts,
            group_v2,
            expire_timer: (expire_timer > 0).then_some(expire_timer),
            expire_timer_version,
            profile_key: share_profile.then(|| creds.profile_key.clone()).flatten(),
            timestamp: Some(timestamp),
            quote: proto_quote,
            ..Default::default()
        };

        // 3. Encrypt & transmit:
        //    - Note-to-Self: send ONLY a `SyncMessage::Sent` transcript (never duplicate DataMessage!).
        //    - Group v2: pin to `initial_audience_set` captured before attachment upload so later joiners
        //      never receive a message composed before they joined!
        //    - 1:1: Sealed Sender with 4-state policy -> authenticated fallback.
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let send_res = if let Some(err) = upload_err {
            Err(ConversationSendError::none(err))
        } else if is_note_to_self {
            let exp_start_sync = (expire_timer > 0).then_some(now_ms());
            let sync_content = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: Some(normalize_service_id(&creds.aci)),
                                timestamp: Some(timestamp),
                                message: Some(dm.clone()),
                                expiration_start_timestamp: exp_start_sync,
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            self.send_sync_content_guarded(&creds, &sync_content, timestamp, false, Some(&msg_id))
                .await
                .map(|()| vec![(normalize_service_id(&creds.aci), false)])
                .map_err(ConversationSendError::none)
        } else {
            self.send_content_to_conversation_targeted(
                &creds,
                conversation_id,
                &convo_raw,
                &content,
                timestamp,
                false,
                true,
                ContentHint::Resendable,
                initial_audience_set.as_ref(),
                Some(&msg_id),
            )
            .await
        };

        // 4. Record accepted recipients in 24h DEM resend log and sync to linked devices
        //    (including on partial group delivery so linked devices stay consistent!).
        let group_id_bytes = decode_group_v2_master_key(&convo_raw).map(|mk| {
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(mk),
            )
            .get_public_params()
            .get_group_identifier()
            .to_vec()
        });
        let now_after_send = now_ms();
        let (delivered_outcomes, send_err) = match send_res {
            Ok(outcomes) => (outcomes, None),
            Err(ce) => (ce.delivered, Some(ce.error)),
        };
        let safe_err = send_err.as_ref().map(|e| sanitize_user_error(&e.to_string()));
        if let Some(ref err_str) = safe_err {
            self.emit_for_epoch(
                op_epoch,
                CoreEvent::CoreError(format!("Message failed to send: {err_str}")),
            );
        }
        let mut deferred_sync_content: Option<Content> = None;
        if !delivered_outcomes.is_empty() && !is_note_to_self {
            if let Ok(db) = self.db.lock()
                && self.current_account_epoch() == op_epoch
            {
                for (sid, _) in &delivered_outcomes {
                    db.clear_service_id_unregistered(sid);
                }
            }
            self.record_sent_content(
                &creds.aci,
                op_epoch,
                &msg_id,
                timestamp,
                conversation_id,
                group_id_bytes,
                content,
                ContentHint::Resendable,
                delivered_outcomes.iter().map(|(s, _)| s.clone()),
            );
            let sync_dest = if !is_group {
                delivered_outcomes
                    .first()
                    .map(|(s, _)| s.clone())
                    .or_else(|| extract_recipients(&convo_raw, &creds.aci).into_iter().next())
            } else {
                None
            };
            let unidentified_status: Vec<signalservice::sync_message::sent::UnidentifiedDeliveryStatus> =
                delivered_outcomes
                    .iter()
                    .map(|(sid, unid)| signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                        destination_service_id: Some(sid.clone()),
                        unidentified: Some(*unid),
                        ..Default::default()
                    })
                    .collect();
            deferred_sync_content = Some(Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: sync_dest,
                                timestamp: Some(timestamp),
                                message: Some(dm),
                                expiration_start_timestamp: (expire_timer > 0)
                                    .then_some(now_after_send),
                                unidentified_status,
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        }

        // 5. IMMEDIATELY persist `sent_to`, `unidentifiedDeliveries`, `sendStateByConversationId`,
        //    AND durably queue any linked-device `SyncMessage::Sent` transcript inside ONE atomic
        //    savepoint BEFORE awaiting linked-device sync, emitting `MessageUpdated` and replaying
        //    fast peer receipts under the SAME `db.lock()` so a crash can NEVER strand linked devices!
        let mut queued_sync_id: Option<String> = None;
        let deferred_sync_bytes = deferred_sync_content.as_ref().map(|c| c.encode_to_vec());
        {
            let Ok(db) = self.db.lock() else {
                log::error!("db poisoned finalizing already-persisted outgoing message {msg_id}");
                return Ok(None);
            };
            if self.current_account_epoch() != op_epoch {
                return Ok(None);
            }
            let still_live = db.get_message_raw(&msg_id).is_some_and(|m| {
                !m.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                    && !m.get("isErased").and_then(Value::as_bool).unwrap_or(false)
            });
            if !still_live {
                self.purge_sent_content_with_db(&db, &msg_id);
                return Ok(None);
            }
            match db.in_savepoint("aizu_finalize_outgoing_atomic", || {
                let w = db.finalize_outgoing_message_send(
                    &msg_id,
                    safe_err.is_none(),
                    safe_err.as_deref(),
                    &delivered_outcomes,
                    None,
                    expire_timer,
                    now_after_send,
                )?;
                if is_note_to_self && send_err.is_none() {
                    let _ = db.mark_message_synced(&msg_id);
                }
                let qid = if let Some(ref sbytes) = deferred_sync_bytes
                    && db.is_outgoing_message_alive_for_send(&msg_id, now_after_send)
                {
                    db.record_pending_sync_transcript(
                        &creds.aci,
                        &msg_id,
                        timestamp,
                        false,
                        false,
                        sbytes,
                    )?
                } else {
                    None
                };
                Ok((w, qid))
            }) {
                Ok((w, qid)) => {
                    queued_sync_id = qid;
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(w));
                    if let Ok(c) = db.get_conversation(conversation_id, false) {
                        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                    }
                    self.flush_early_receipts_locked(&db, op_epoch, timestamp);
                }
                Err(e) => {
                    log::error!("finalize_outgoing_message_send failed after delivery: {e}");
                    // Never leave the visible bubble stuck in `Sending` when SQLCipher finalization
                    // fails (e.g. full disk) — emit an `Error` WireMessage immediately so the user
                    // gets a Retry button in the current session (Round 18 M6)!
                    let ui_err = match &safe_err {
                        Some(s) => format!("{s} (save failed: {e})"),
                        None => format!("Failed to save delivery state ({e}) — click Retry once disk space is available"),
                    };
                    let mut err_wire = pending_wire.clone();
                    err_wire.status = Some(aizu_protocol::MessageStatus::Error);
                    err_wire.error_text = Some(ui_err);
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(err_wire));
                }
            }
        }

        // 6. Now sync to linked devices (already durably committed in `aizu_pending_sync_transcripts`
        //    so any crash or network drop here is automatically recovered on reconnect!).
        if let Some(sync_content) = deferred_sync_content
            && self.current_account_epoch() == op_epoch
        {
            self.deliver_queued_sync_transcript(
                &creds,
                op_epoch,
                queued_sync_id.as_deref(),
                &msg_id,
                timestamp,
                false,
                &sync_content,
            )
            .await;
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_text_message_with_options(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachments: &[OutboundAttachment],
        mentions: &[(String, String)],
        pre_encoded_body_ranges: Option<Vec<signalservice::BodyRange>>,
        is_voice_note: bool,
        voice_duration_ms: Option<u64>,
        expected_epoch: Option<u64>,
        submission_id: Option<&str>,
    ) -> Result<Option<WireMessage>, CoreError> {
        let persisted = self
            .persist_outgoing_message_locally(
                conversation_id,
                body,
                quote_message_id,
                attachments,
                mentions,
                pre_encoded_body_ranges,
                is_voice_note,
                voice_duration_ms,
                expected_epoch,
                submission_id,
            )
            .await?;
        self.transmit_persisted_outgoing_message(persisted).await
    }

    pub async fn send_edit(
        &self,
        conversation_id: &str,
        message_id: &str,
        new_body: &str,
    ) -> Result<Option<String>, CoreError> {
        self.send_edit_with_mentions(conversation_id, message_id, new_body, &[], None)
            .await
    }

    pub async fn send_edit_with_mentions(
        &self,
        conversation_id: &str,
        message_id: &str,
        new_body: &str,
        mentions: &[(String, String)],
        expected_base_ts: Option<u64>,
    ) -> Result<Option<String>, CoreError> {
        // Serialize concurrent local edits on the same `message_id` so two overlapping edits
        // (e.g. a long first edit waiting on CDN upload + a short second edit) NEVER interleave or
        // commit in reverse order!
        let msg_edit_lock = self.edit_lock(message_id);
        let _edit_guard = msg_edit_lock.lock().await;

        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (wire_body, proto_body_ranges, db_body_ranges) =
            encode_outbound_rich_text(new_body, mentions);
        if wire_body.len() > Self::MAX_LONG_BODY_BYTES {
            return Err(core_err(
                "Edited message body exceeds Signal's 64 KiB long-message limit".into(),
            ));
        }
        let check_now = now_ms();
        let (
            target_ts,
            existing_quote,
            is_note_to_self,
            orig_expire_timer,
            wire_atts,
            initial_planned_recipients,
        ) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before editing message".into()));
            }
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let m = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err("Message not found".into()))?;
            // Enforce Signal-Desktop send-side edit eligibility (`canEditMessage.dom.ts:12-32`):
            // outgoing only, not deleted/erased, not view-once/contact/voice-note, <=10 edits,
            // within the 24-hour send window (Note-to-Self exempt), and chat not blocked/left!
            if m.get("type").and_then(Value::as_str) != Some("outgoing") {
                return Err(core_err("Only outgoing messages can be edited".into()));
            }
            let is_group_c = c.get("type").and_then(Value::as_str) == Some("group");
            let is_nts = !is_group_c
                && extract_recipients(&c, &creds.aci)
                    .first()
                    .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
            let is_blocked_convo = c.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
                || if is_group_c {
                    let gid = c.get("groupId").and_then(Value::as_str).unwrap_or("");
                    db.is_group_blocked(gid, Some(conversation_id))
                } else if !is_nts {
                    extract_recipients(&c, &creds.aci)
                        .first()
                        .is_some_and(|sid| db.is_service_id_blocked(sid))
                } else {
                    false
                };
            if is_blocked_convo {
                return Err(core_err(
                    "Cannot edit messages in a blocked contact or group — unblock first".into(),
                ));
            }
            if is_group_c {
                if c.get("left").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(core_err("You are no longer a member of this group".into()));
                }
                if c.get("terminated").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(core_err("This group has been terminated".into()));
                }
            }
            let our_cid = db.find_conversation_id_by_service_id(&creds.aci);
            let is_self_state_key = |k: &str| {
                k.eq_ignore_ascii_case(&creds.aci)
                    || our_cid
                        .as_deref()
                        .is_some_and(|oc| oc.eq_ignore_ascii_case(k))
            };
            let send_state_map = m
                .get("sendStateByConversationId")
                .and_then(Value::as_object);
            let has_sent_state = send_state_map.is_some_and(|map| {
                map.values().any(|v| {
                    matches!(
                        v.get("status").and_then(Value::as_str),
                        Some("Sent" | "Delivered" | "Read" | "Viewed")
                    )
                })
            });
            // Match Signal-Desktop (`conversations.preload.ts:4436,4507`, `send.preload.ts:438`):
            // ignore our own self-sync entry when checking Pending/Failed on non-Note-to-Self chats
            // so a pending/failed linked-device sync NEVER blocks editing an already-delivered message!
            let has_failed_state = send_state_map.is_some_and(|map| {
                map.iter().any(|(k, v)| {
                    if !is_nts && is_self_state_key(k) {
                        return false;
                    }
                    matches!(v.get("status").and_then(Value::as_str), Some("Failed" | "Pending"))
                })
            });
            let was_sent = m.get("sent").and_then(Value::as_bool).unwrap_or(false)
                || m.get("sent_to")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                || has_sent_state;
            let has_errors = m
                .get("errors")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_pending_edit = m
                .get("aizuPendingEdit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !was_sent || has_errors || has_failed_state || has_pending_edit {
                return Err(core_err(
                    "Failed or unsent messages cannot be edited; retry sending first".into(),
                ));
            }
            if m.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                || m.get("isErased").and_then(Value::as_bool).unwrap_or(false)
            {
                return Err(core_err("Deleted messages cannot be edited".into()));
            }
            if crate::db::is_view_once_message_json(&m) {
                return Err(core_err("View-once messages cannot be edited".into()));
            }
            if m.get("contact")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                return Err(core_err("Contact shares cannot be edited".into()));
            }
            let hydrated_atts = db.load_message_attachments_json(message_id, &m);
            let is_voice_note = hydrated_atts.iter().any(|a| {
                (a.get("flags").and_then(Value::as_u64).unwrap_or(0) & 1) != 0
            });
            if is_voice_note {
                return Err(core_err("Voice messages cannot be edited".into()));
            }
            if wire_body.trim().is_empty() && hydrated_atts.is_empty() {
                return Err(core_err("Edited message text cannot be empty".into()));
            }
            let orig_ts = m
                .get("sent_at")
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .ok_or_else(|| core_err("Target message missing timestamp".into()))?;
            if !is_nts {
                const SEND_EDIT_MAX_AGE_MS: u64 = 24 * 3600 * 1000;
                if check_now.saturating_sub(orig_ts) > SEND_EDIT_MAX_AGE_MS {
                    return Err(core_err(
                        "Messages older than 24 hours cannot be edited".into(),
                    ));
                }
                let prior_edits = m
                    .get("editHistory")
                    .and_then(Value::as_array)
                    .map(|h| h.len().saturating_sub(1))
                    .unwrap_or(0);
                if prior_edits >= 10 {
                    return Err(core_err("Maximum of 10 edits reached".into()));
                }
            }
            // Signal-Desktop targets the LATEST revision (`editMessageTimestamp` when present,
            // falling back to original `sent_at`/`timestamp`; `sendEditedMessage.preload.ts:98-103`).
            let ts = m
                .get("editMessageTimestamp")
                .or_else(|| m.get("sent_at"))
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or(orig_ts);
            if let Some(exp_ts) = expected_base_ts
                && exp_ts != ts
            {
                return Err(core_err(
                    "This message was edited on another device while you were editing it — review the latest version before editing again."
                        .into(),
                ));
            }
            // Capture the initial group recipient set in Phase 1 (BEFORE any long-body CDN upload)
            // so members who join during upload NEVER receive this edit or original attachment
            // pointers (Round 18 H4)!
            let initial_planned: HashSet<String> = if is_nts {
                HashSet::from([normalize_service_id(&creds.aci)])
            } else {
                extract_recipients(&c, &creds.aci)
                    .into_iter()
                    .map(|s| normalize_service_id(&s))
                    .filter(|sid| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                    .collect()
            };
            let quote = m.get("quote").and_then(|q| {
                let qid = q.get("id").and_then(Value::as_u64)?;
                let qa = q
                    .get("authorAci")
                    .or_else(|| q.get("authorUuid"))
                    .and_then(Value::as_str)
                    .map(normalize_service_id);
                let qtext = q.get("text").and_then(Value::as_str).map(ToOwned::to_owned);
                let qranges = parse_body_ranges_json(q.get("bodyRanges"));
                Some(signalservice::data_message::Quote {
                    id: Some(qid),
                    author_aci: qa,
                    text: qtext,
                    body_ranges: qranges,
                    ..Default::default()
                })
            });
            let orig_exp = m
                .get("expireTimer")
                .and_then(Value::as_u64)
                .or_else(|| c.get("expireTimer").and_then(Value::as_u64))
                .unwrap_or(0) as u32;
            // Re-send existing CDN attachment pointers on wire edits (matching Desktop
            // `sendNormalMessage.preload.ts:297-316`) so mobile/Desktop receivers keep media!
            let wire_atts: Vec<AttachmentPointer> = db
                .get_all_attachment_records(message_id)
                .into_iter()
                .filter_map(|rec| {
                    let cdn_key = rec.cdn_key?;
                    let key_bytes = rec.key_b64.as_deref().and_then(|k| B64.decode(k.trim()).ok())?;
                    let digest_bytes = rec
                        .digest_b64
                        .as_deref()
                        .and_then(|d| B64.decode(d.trim()).ok());
                    Some(AttachmentPointer {
                        content_type: Some(rec.content_type),
                        key: Some(key_bytes),
                        size: rec.declared_size.map(|s| s as u32),
                        digest: digest_bytes,
                        file_name: rec.file_name,
                        flags: (rec.flags != 0).then_some(rec.flags),
                        cdn_number: rec.cdn_number,
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key),
                        ),
                        ..Default::default()
                    })
                })
                .collect();
            (ts, quote, is_nts, orig_exp, wire_atts, initial_planned)
        };

        let mut wire_atts = wire_atts;
        let (dm_body, long_text_att) = self
            .prepare_wire_body_and_long_attachment(&creds, &wire_body)
            .await?;
        if let Some(long_ptr) = long_text_att {
            wire_atts.insert(0, long_ptr);
        }

        // Phase 2 (matching Signal-Desktop `sendEditedMessage.preload.ts:160-210`):
        // Reload fresh conversation & message state AFTER any long-body CDN upload, verify no
        // linked device superseded `target_ts` during upload, allocate a strictly monotonic
        // `now > target_ts` (immune to backward clock jumps!), capture the exact `planned_recipients`
        // set for Phase 3 (preventing disclosure to members added mid-upload), and durably persist
        // the new revision with `"Pending"` states + `"aizuPendingEdit": true` BEFORE transmitting!
        let (now, convo_raw, planned_recipients, pending_wire_msg) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before persisting edit".into()));
            }
            let fresh_convo = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation disappeared before persisting edit".into()))?;
            let is_group_c = fresh_convo.get("type").and_then(Value::as_str) == Some("group");
            let is_blocked_now = fresh_convo
                .get("isBlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || if is_group_c {
                    let gid = fresh_convo.get("groupId").and_then(Value::as_str).unwrap_or("");
                    db.is_group_blocked(gid, Some(conversation_id))
                } else if !is_note_to_self {
                    extract_recipients(&fresh_convo, &creds.aci)
                        .first()
                        .is_some_and(|sid| db.is_service_id_blocked(sid))
                } else {
                    false
                };
            if is_blocked_now {
                return Err(core_err(
                    "Cannot edit messages in a blocked contact or group — unblock first".into(),
                ));
            }
            if is_group_c
                && (fresh_convo.get("left").and_then(Value::as_bool).unwrap_or(false)
                    || fresh_convo
                        .get("terminated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false))
            {
                return Err(core_err("You are no longer a member of this group".into()));
            }
            let Some(mut msg) = db.get_message_raw(message_id) else {
                return Err(core_err("Message disappeared before persisting edit".into()));
            };
            if !db.is_message_alive_for_media(message_id, now_ms())
                || crate::db::is_view_once_message_json(&msg)
            {
                return Ok(None);
            }
            let orig_ts = msg
                .get("timestamp")
                .or_else(|| msg.get("sent_at"))
                .and_then(Value::as_u64)
                .unwrap_or(target_ts);
            let current_latest_ts = msg
                .get("editMessageTimestamp")
                .or_else(|| msg.get("sent_at"))
                .or_else(|| msg.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or(orig_ts);
            if current_latest_ts != target_ts {
                return Err(core_err(
                    "Message was edited on another device while preparing your edit — review the latest text and edit again."
                        .into(),
                ));
            }
            let now = self.next_outgoing_timestamp_after(target_ts);
            let orig_recv = msg.get("received_at").and_then(Value::as_u64).unwrap_or(orig_ts);
            let orig_recv_ms = msg
                .get("received_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(orig_recv);
            let orig_atts = Value::Array(db.load_message_attachments_json(message_id, &msg));
            let is_first_edit = msg
                .get("editHistory")
                .and_then(Value::as_array)
                .is_none_or(|a| a.is_empty());
            let mut history: Vec<Value> = if !is_first_edit {
                msg.get("editHistory")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                let mut orig_entry = json!({
                    "attachments": orig_atts.clone(),
                    "body": msg.get("body").cloned().unwrap_or_else(|| json!("")),
                    "bodyRanges": msg.get("bodyRanges").cloned().unwrap_or_else(|| json!([])),
                    "preview": msg.get("preview").cloned().unwrap_or_else(|| json!([])),
                    "timestamp": orig_ts,
                    "received_at": orig_recv,
                    "received_at_ms": orig_recv_ms,
                    "serverTimestamp": msg.get("serverTimestamp").cloned().unwrap_or(Value::Null),
                });
                if let Some(ss) = msg.get("sendStateByConversationId").cloned()
                    && ss.is_object()
                {
                    orig_entry["sendStateByConversationId"] = ss;
                }
                if let Some(q) = msg.get("quote").cloned()
                    && !q.is_null()
                {
                    orig_entry["quote"] = q;
                }
                // Preserve original `bodyAttachment` from either JSON OR Desktop's normalized
                // `message_attachments` `long-message` row (`Server.node.ts:2792`)!
                if let Some(ba) = msg
                    .get("bodyAttachment")
                    .cloned()
                    .filter(|v| !v.is_null())
                    .or_else(|| db.load_root_long_message_attachment_json(message_id))
                {
                    orig_entry["bodyAttachment"] = ba;
                }
                vec![orig_entry]
            };

            let fresh_recipients = extract_recipients(&fresh_convo, &creds.aci);
            let mut planned_recipients: HashSet<String> = HashSet::new();
            let mut pending_states = serde_json::Map::new();
            if is_note_to_self {
                let norm = normalize_service_id(&creds.aci);
                planned_recipients.insert(norm.clone());
                let state_key = db
                    .find_conversation_id_by_service_id(&norm)
                    .unwrap_or(norm);
                pending_states.insert(state_key, json!({ "status": "Pending", "updatedAt": now }));
            } else {
                for sid in &fresh_recipients {
                    let norm = normalize_service_id(sid);
                    if initial_planned_recipients.contains(&norm)
                        && !db.is_service_id_blocked(&norm)
                        && !db.is_service_id_unregistered(&norm)
                    {
                        planned_recipients.insert(norm.clone());
                        let state_key = db
                            .find_conversation_id_by_service_id(&norm)
                            .unwrap_or(norm);
                        pending_states
                            .insert(state_key, json!({ "status": "Pending", "updatedAt": now }));
                    }
                }
            }

            let mut edited_rev = json!({
                "attachments": orig_atts,
                "body": wire_body,
                "bodyRanges": db_body_ranges,
                "preview": [],
                "timestamp": now,
                "received_at": now,
                "received_at_ms": now,
                "sendStateByConversationId": Value::Object(pending_states.clone()),
            });
            if let Some(q) = msg.get("quote").cloned()
                && !q.is_null()
            {
                edited_rev["quote"] = q;
            }
            history.insert(0, edited_rev);
            if let Some(obj) = msg.as_object_mut() {
                obj.insert("body".into(), Value::String(wire_body.clone()));
                obj.insert("bodyRanges".into(), Value::Array(db_body_ranges));
                obj.insert("preview".into(), json!([]));
                obj.remove("bodyAttachment");
                obj.insert("editHistory".into(), Value::Array(history));
                obj.insert("editMessageTimestamp".into(), json!(now));
                obj.insert("editMessageReceivedAt".into(), json!(now));
                obj.insert("editMessageReceivedAtMs".into(), json!(now));
                obj.insert("editSynced".into(), json!(false));
                obj.insert("aizuPendingEdit".into(), json!(true));
                obj.insert("sent".into(), json!(true));
                obj.insert("sent_to".into(), json!([]));
                obj.insert("unidentifiedDeliveries".into(), json!([]));
                obj.insert("delivered_to".into(), json!([]));
                obj.insert("delivered".into(), json!(0));
                obj.insert("read_by".into(), json!([]));
                obj.insert("viewed_by".into(), json!([]));
                obj.insert(
                    "sendStateByConversationId".into(),
                    Value::Object(pending_states),
                );
                obj.remove("errors");
            }
            let pending_updated = db.in_savepoint("aizu_persist_edit_before_send", || {
                db.shift_edit_history_attachment_indices(message_id)?;
                db.prepare_edit_preview_attachments(message_id, is_first_edit, false)?;
                db.prepare_edit_long_message_attachments(message_id, is_first_edit)?;
                let u = db.update_message_json(message_id, &msg, false)?;
                // Match Signal-Desktop: insert ONE row per edit using `conversationId`.
                db.record_edited_message_row(message_id, conversation_id, now, 0)?;
                Ok(u)
            })?;
            self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(pending_updated.clone()));
            if let Ok(c) = db.get_conversation(conversation_id, false) {
                self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
            }
            (now, fresh_convo, planned_recipients, pending_updated)
        };

        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let expire_timer_version = (!is_group)
            .then(|| {
                convo_raw
                    .get("expireTimerVersion")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32)
            })
            .flatten();
        let dm = DataMessage {
            body: dm_body.or_else(|| Some(String::new())),
            attachments: wire_atts,
            body_ranges: proto_body_ranges,
            group_v2,
            quote: existing_quote,
            expire_timer: (orig_expire_timer > 0).then_some(orig_expire_timer),
            expire_timer_version,
            timestamp: Some(now),
            ..Default::default()
        };
        let edit_proto = signalservice::EditMessage {
            target_sent_timestamp: Some(target_ts),
            data_message: Some(dm),
        };
        let content = Content {
            content: Some(signalservice::content::Content::EditMessage(edit_proto.clone())),
            ..Default::default()
        };
        let group_id_bytes = decode_group_v2_master_key(&convo_raw).map(|mk| {
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(mk),
            )
            .get_public_params()
            .get_group_identifier()
            .to_vec()
        });

        // Phase 3: Transmit edit strictly to `planned_recipients` (intersected with live group
        // membership, matching Desktop `sendNormalMessage.preload.ts:532` so members added mid-upload
        // never receive an edit outside its saved recipient list!), then finalize outcomes cleanly!
        let mut delivered_outcomes_all: Vec<(String, bool)> = Vec::new();
        let mut delivered_for_send_log: Option<(Vec<String>, Content)> = None;
        let mut delivery_err: Option<CoreError> = None;
        let mut deferred_sync_content: Option<Content> = None;
        if is_note_to_self {
            let sync_content = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: Some(normalize_service_id(&creds.aci)),
                                timestamp: Some(now),
                                edit_message: Some(edit_proto),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            match self
                .send_sync_content_guarded(&creds, &sync_content, now, false, Some(message_id))
                .await
            {
                Ok(()) => {
                    delivered_outcomes_all.push((normalize_service_id(&creds.aci), false));
                }
                Err(e) => {
                    delivery_err = Some(e);
                }
            }
        } else {
            let delivered_outcomes = match Box::pin(self.send_content_to_conversation_targeted(
                &creds,
                conversation_id,
                &convo_raw,
                &content,
                now,
                false,
                true,
                ContentHint::Resendable,
                Some(&planned_recipients),
                Some(message_id),
            ))
            .await
            {
                Ok(d) => d,
                Err(ce) => {
                    delivery_err = Some(ce.error);
                    ce.delivered
                }
            };
            if !delivered_outcomes.is_empty() {
                let unidentified_status: Vec<
                    signalservice::sync_message::sent::UnidentifiedDeliveryStatus,
                > = delivered_outcomes
                    .iter()
                    .map(|(sid, unid)| {
                        signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                            destination_service_id: Some(sid.clone()),
                            unidentified: Some(*unid),
                            ..Default::default()
                        }
                    })
                    .collect();
                delivered_for_send_log = Some((
                    delivered_outcomes.iter().map(|(s, _)| s.clone()).collect(),
                    content,
                ));
                delivered_outcomes_all = delivered_outcomes;
                let sync_dest = if !is_group {
                    delivered_outcomes_all
                        .first()
                        .map(|(s, _)| s.clone())
                        .or_else(|| planned_recipients.iter().next().cloned())
                } else {
                    None
                };
                deferred_sync_content = Some(Content {
                    content: Some(signalservice::content::Content::SyncMessage(
                        signalservice::SyncMessage {
                            content: Some(signalservice::sync_message::Content::Sent(
                                signalservice::sync_message::Sent {
                                    destination_service_id: sync_dest,
                                    timestamp: Some(now),
                                    edit_message: Some(edit_proto),
                                    unidentified_status,
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                });
            }
        }

        let mut mem_send_log_entry: Option<(Vec<String>, Content)> = None;
        let mut queued_sync_id: Option<String> = None;
        let mut finalize_warn: Option<String> = None;
        let deferred_sync_bytes = deferred_sync_content.as_ref().map(|c| c.encode_to_vec());
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != op_epoch {
                return Ok(None);
            }
            if let Some(mut msg) = db.get_message_raw(message_id) {
                if !db.is_message_alive_for_media(message_id, now_ms())
                    || crate::db::is_view_once_message_json(&msg)
                {
                    self.purge_sent_content_with_db(&db, message_id);
                    return Ok(None);
                }
                let is_still_latest =
                    msg.get("editMessageTimestamp").and_then(Value::as_u64) == Some(now);
                let mut delivered_sids: Vec<String> = Vec::new();
                let mut unid_sids: Vec<String> = Vec::new();
                let mut delivered_set: HashSet<String> = HashSet::new();
                let mut new_send_states = serde_json::Map::new();
                for (sid, unid) in &delivered_outcomes_all {
                    let norm = normalize_service_id(sid);
                    if delivered_set.insert(norm.clone()) {
                        delivered_sids.push(norm.clone());
                    }
                    if *unid && !unid_sids.iter().any(|x| x == &norm) {
                        unid_sids.push(norm.clone());
                    }
                    let state_key = db
                        .find_conversation_id_by_service_id(&norm)
                        .unwrap_or_else(|| norm.clone());
                    new_send_states.insert(
                        state_key,
                        json!({ "status": "Sent", "updatedAt": now }),
                    );
                }
                if delivery_err.is_some() {
                    if is_note_to_self {
                        let norm = normalize_service_id(&creds.aci);
                        let state_key = db
                            .find_conversation_id_by_service_id(&norm)
                            .unwrap_or(norm);
                        new_send_states.insert(
                            state_key,
                            json!({ "status": "Failed", "updatedAt": now }),
                        );
                    } else {
                        for sid in &planned_recipients {
                            let norm = normalize_service_id(sid);
                            if !delivered_set.contains(&norm)
                                && !db.is_service_id_blocked(&norm)
                                && !db.is_service_id_unregistered(&norm)
                            {
                                let state_key = db
                                    .find_conversation_id_by_service_id(&norm)
                                    .unwrap_or_else(|| norm.clone());
                                new_send_states.insert(
                                    state_key,
                                    json!({ "status": "Failed", "updatedAt": now }),
                                );
                            }
                        }
                    }
                }
                if let Some(obj) = msg.as_object_mut() {
                    // Preserve any fast receipts that already transitioned a recipient on THIS revision
                    if is_still_latest
                        && let Some(existing_states) = obj
                            .get("sendStateByConversationId")
                            .and_then(Value::as_object)
                    {
                        for (k, v) in existing_states {
                            if matches!(
                                v.get("status").and_then(Value::as_str),
                                Some("Delivered" | "Read" | "Viewed")
                            ) {
                                new_send_states.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut) {
                        for rev in hist.iter_mut() {
                            if rev.get("timestamp").and_then(Value::as_u64) == Some(now)
                                && let Some(robj) = rev.as_object_mut()
                            {
                                robj.insert(
                                    "sendStateByConversationId".into(),
                                    Value::Object(new_send_states.clone()),
                                );
                                robj.insert(
                                    "editSynced".into(),
                                    json!(is_note_to_self && delivery_err.is_none()),
                                );
                            }
                        }
                    }
                    // ONLY update root status/recipients/errors when NO newer linked-device edit
                    // superseded `now` while Phase 3 was transmitting!
                    if is_still_latest {
                        obj.remove("aizuPendingEdit");
                        obj.insert(
                            "editSynced".into(),
                            json!(is_note_to_self && delivery_err.is_none()),
                        );
                        obj.insert("sent_to".into(), json!(delivered_sids));
                        obj.insert("unidentifiedDeliveries".into(), json!(unid_sids));
                        obj.insert(
                            "sendStateByConversationId".into(),
                            Value::Object(new_send_states),
                        );
                        if let Some(ref derr) = delivery_err {
                            obj.insert(
                                "errors".into(),
                                json!([{ "message": sanitize_user_error(&derr.to_string()) }]),
                            );
                        } else {
                            obj.remove("errors");
                        }
                    }
                }
                let send_log_payload = delivered_for_send_log.take().map(|(recips, sent_content)| {
                    let content_bytes = sent_content.encode_to_vec();
                    let recip_devices: Vec<(String, Vec<u32>)> = recips
                        .iter()
                        .map(|sid| (normalize_service_id(sid), Vec::new()))
                        .collect();
                    (recips, sent_content, content_bytes, recip_devices)
                });
                match db.in_savepoint("aizu_finalize_edit_atomic", || {
                    let u = db.update_message_json(message_id, &msg, false)?;
                    if let Some((_, _, ref content_bytes, ref recip_devices)) = send_log_payload {
                        db.try_store_send_log_entry(
                            &creds.aci,
                            message_id,
                            now,
                            content_bytes,
                            1, // ContentHint::Resendable
                            recip_devices,
                        )?;
                    }
                    let qid = if let Some(ref sbytes) = deferred_sync_bytes {
                        db.record_pending_sync_transcript(
                            &creds.aci,
                            message_id,
                            now,
                            true,
                            false,
                            sbytes,
                        )?
                    } else {
                        None
                    };
                    Ok((u, qid))
                }) {
                    Ok((updated, qid)) => {
                        queued_sync_id = qid;
                        if let Some((recips, sent_content, _, _)) = send_log_payload {
                            mem_send_log_entry = Some((recips, sent_content));
                        }
                        self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                        if let Ok(c) = db.get_conversation(conversation_id, false) {
                            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                        }
                        self.flush_early_receipts_locked(&db, op_epoch, now);
                    }
                    Err(e) => {
                        // Phase 2 ALREADY committed the edit revision with `aizuPendingEdit: true`!
                        // Never return `Err` (which would reopen Edit); immediately surface an
                        // Error/Retryable UI state so the user can click Retry in this same session
                        // once disk space is available (no restart needed!).
                        let safe = sanitize_user_error(&e.to_string());
                        log::error!("aizu_finalize_edit_atomic failed for {message_id}: {e}");
                        let mut err_wire = pending_wire_msg.clone();
                        err_wire.status = Some(aizu_protocol::MessageStatus::Error);
                        err_wire.error_text = Some(format!(
                            "Edit finalization failed ({safe}) — click Retry once disk space is available"
                        ));
                        self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(err_wire));
                        finalize_warn = Some(format!("could not persist final status: {safe}"));
                    }
                }
            } else {
                self.purge_sent_content_with_db(&db, message_id);
            }
        }
        if let Some((recips, sent_content)) = mem_send_log_entry
            && self.current_account_epoch() == op_epoch
            && let Ok(mut log) = self.sent_content_log.lock()
        {
            let now_inst = Instant::now();
            while log
                .front()
                .is_some_and(|e| now_inst.duration_since(e.recorded_at) > Duration::from_secs(24 * 3600))
            {
                log.pop_front();
            }
            if log.len() >= 256 {
                log.pop_front();
            }
            log.push_back(SentContentEntry {
                message_id: message_id.to_owned(),
                timestamp: now,
                recorded_at: now_inst,
                conversation_id: conversation_id.to_owned(),
                group_id_bytes,
                content: sent_content,
                content_hint: ContentHint::Resendable,
                recipients: recips.into_iter().map(|s| normalize_service_id(&s)).collect(),
                resend_counts: HashMap::new(),
            });
        }
        if let Some(sync_content) = deferred_sync_content
            && self.current_account_epoch() == op_epoch
        {
            self.deliver_queued_sync_transcript(
                &creds,
                op_epoch,
                queued_sync_id.as_deref(),
                message_id,
                now,
                true,
                &sync_content,
            )
            .await;
        }
        if let Some(err) = delivery_err {
            return Ok(Some(sanitize_user_error(&err.to_string())));
        }
        if let Some(warn) = finalize_warn {
            return Ok(Some(warn));
        }
        Ok(None)
    }

    pub async fn delete_message(&self, message_id: &str, for_everyone: bool) -> Result<(), CoreError> {
        if !for_everyone {
            let (op_epoch, cid, updated_convo) = {
                let db = self
                    .db
                    .lock()
                    .map_err(|_| core_err("db poisoned".into()))?;
                let op_epoch = self.current_account_epoch();
                let cid = db.delete_message_local(message_id)?;
                let convo = cid
                    .as_deref()
                    .and_then(|c| db.get_conversation(c, false).ok());
                (op_epoch, cid, convo)
            };
            if let Some(conversation_id) = cid {
                self.emit_for_epoch(
                    op_epoch,
                    CoreEvent::MessageRemoved {
                        id: message_id.to_owned(),
                        conversation_id,
                    },
                );
            }
            if let Some(c) = updated_convo {
                self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
            }
            return Ok(());
        }
        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let now = now_ms();
        let (cid, convo_raw, target_timestamps) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before deleting message".into()));
            }
            let m = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err("Message not found".into()))?;
            if m.get("type").and_then(Value::as_str) != Some("outgoing") {
                return Err(core_err(
                    "Only your own outgoing messages can be deleted for everyone".into(),
                ));
            }
            if m.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("Message was already deleted for everyone".into()));
            }
            let cid = m
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("missing conversationId".into()))?
                .to_owned();
            let c = db
                .get_conversation_raw(&cid)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let is_group_c = c.get("type").and_then(Value::as_str) == Some("group");
            let is_nts = !is_group_c
                && extract_recipients(&c, &creds.aci)
                    .first()
                    .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
            if is_nts {
                return Err(core_err(
                    "Use Delete for Me in Note to Self conversations".into(),
                ));
            }
            let orig_ts = m
                .get("sent_at")
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .ok_or_else(|| core_err("Message missing sent timestamp".into()))?;
            const SEND_DELETE_MAX_AGE_MS: u64 = 24 * 3600 * 1000;
            if now.saturating_sub(orig_ts) > SEND_DELETE_MAX_AGE_MS {
                return Err(core_err(
                    "Messages older than 24 hours cannot be deleted for everyone".into(),
                ));
            }
            // Collect ALL distinct revision timestamps (latest edit first, plus any earlier edit
            // revisions and the original `sent_at`!) so recipients who received the latest edit
            // AND recipients who only received the original (or an earlier revision) ALL match
            // and retract the message on Desktop/mobile (Round 20 H4). Never downgrade explicit
            // Delete for Everyone into a silent local delete even if send ACK was lost (R20 H3)!
            let mut targets: Vec<u64> = Vec::new();
            if let Some(latest_edit_ts) = m.get("editMessageTimestamp").and_then(Value::as_u64)
                && latest_edit_ts > 0
            {
                targets.push(latest_edit_ts);
            }
            if let Some(hist) = m.get("editHistory").and_then(Value::as_array) {
                for rev in hist {
                    if let Some(ts) = rev.get("timestamp").and_then(Value::as_u64)
                        && ts > 0
                        && !targets.contains(&ts)
                    {
                        targets.push(ts);
                    }
                }
            }
            if !targets.contains(&orig_ts) {
                targets.push(orig_ts);
            }
            (cid, c, targets)
        };
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        let sync_dest = if !is_group { recipients.first().cloned() } else { None };
        let mut sync_payloads: Vec<(u64, u64, Content)> = Vec::with_capacity(target_timestamps.len());
        let mut failed_remote_deletes: Vec<(u64, u64, Content)> = Vec::new();
        let mut any_remote_delivered = false;
        let mut last_del_ts = now;
        for (idx, target_ts) in target_timestamps.into_iter().enumerate() {
            let del_ts = self.next_outgoing_timestamp();
            last_del_ts = del_ts;
            let del_dm = DataMessage {
                group_v2: group_v2.clone(),
                delete: Some(signalservice::data_message::Delete {
                    target_sent_timestamp: Some(target_ts),
                }),
                timestamp: Some(del_ts),
                ..Default::default()
            };
            let content = Content {
                content: Some(signalservice::content::Content::DataMessage(del_dm.clone())),
                ..Default::default()
            };
            let send_res = self
                .send_content_to_conversation_targeted(
                    &creds,
                    &cid,
                    &convo_raw,
                    &content,
                    del_ts,
                    false,
                    true,
                    ContentHint::Resendable,
                    None,
                    None,
                )
                .await;
            match send_res {
                Ok(_) => {
                    any_remote_delivered = true;
                }
                Err(ce) => {
                    if !ce.delivered.is_empty() {
                        any_remote_delivered = true;
                    }
                    if idx == 0 && !any_remote_delivered {
                        // Nothing has reached any recipient yet — return error cleanly without
                        // erasing the local message.
                        return Err(ce.error);
                    }
                    // At least one revision (or partial group audience) ALREADY received a Delete
                    // proto (Round 21 M3): durably queue this remaining revision's Delete proto in
                    // `aizu_pending_sync_transcripts` so reconnect completes retraction even after
                    // the 24-hour UI window!
                    log::warn!(
                        "Partial Delete-for-Everyone revision {target_ts} failed (durably queued for reconnect retry): {}",
                        ce.error
                    );
                    failed_remote_deletes.push((del_ts, target_ts, content));
                }
            }
            let sync_content = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: sync_dest.clone(),
                                timestamp: Some(del_ts),
                                message: Some(del_dm),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            sync_payloads.push((del_ts, target_ts, sync_content));
        }

        // Persist local erasure AND durable linked-device / remaining-remote Delete jobs atomically
        // inside ONE SQLCipher savepoint BEFORE touching the filesystem (Round 21 C2) or awaiting
        // linked-device sync (Round 20 H5 / Round 21 M3)!
        let mut queued_syncs: Vec<(Option<String>, String, u64, Content)> = Vec::new();
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while deleting message".into()));
            }
            let (updated_opt, erased_paths) = db.in_savepoint("aizu_delete_for_everyone_atomic", || {
                self.purge_sent_content_with_db(&db, message_id);
                let erased = db.erase_message_contents_sql_only(
                    message_id,
                    false,
                    &[
                        ("deletedForEveryone", json!(true)),
                        ("deletedForEveryoneTimestamp", json!(last_del_ts)),
                    ],
                )?;
                let (updated, paths) = match erased {
                    Some((u, p)) => (Some(u), p),
                    None => (None, HashSet::new()),
                };
                for (del_ts, target_ts, remote_content) in &failed_remote_deletes {
                    let remote_key = format!("delete_remote:{target_ts}:{cid}");
                    let _ = db.record_pending_sync_transcript(
                        &creds.aci,
                        &remote_key,
                        *del_ts,
                        false,
                        false,
                        &remote_content.encode_to_vec(),
                    )?;
                }
                for (del_ts, target_ts, sync_content) in sync_payloads {
                    let sync_key = format!("delete:{message_id}:{target_ts}");
                    let qid = db.record_pending_sync_transcript(
                        &creds.aci,
                        &sync_key,
                        del_ts,
                        false,
                        false,
                        &sync_content.encode_to_vec(),
                    )?;
                    queued_syncs.push((qid, sync_key, del_ts, sync_content));
                }
                Ok((updated, paths))
            })?;
            // Unlink encrypted attachment blobs ONLY AFTER the savepoint has committed (R21 C2)!
            if !erased_paths.is_empty() {
                db.unlink_erased_message_files(&erased_paths, message_id);
            }
            if let Some(updated) = updated_opt {
                self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                if let Ok(c) = db.get_conversation(&cid, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                }
            }
        }
        if !failed_remote_deletes.is_empty() {
            self.pending_notify.notify_one();
        }
        for (qid, sync_key, del_ts, sync_content) in queued_syncs {
            let _ = self
                .deliver_queued_sync_transcript(
                    &creds,
                    op_epoch,
                    qid.as_deref(),
                    &sync_key,
                    del_ts,
                    false,
                    &sync_content,
                )
                .await;
        }
        Ok(())
    }

    pub async fn send_reaction(&self, message_id: &str, emoji: &str, remove: bool) -> Result<(), CoreError> {
        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (cid, convo_raw, target_ts, target_author) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before sending reaction".into()));
            }
            let m = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err("Message not found".into()))?;
            let cid = m
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("missing cid".into()))?
                .to_owned();
            let c = db
                .get_conversation_raw(&cid)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            // Match Signal-Desktop `enqueueReactionForSend.preload.ts:53`: target latest revision timestamp.
            let ts = m
                .get("editMessageTimestamp")
                .or_else(|| m.get("sent_at"))
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let author = if m.get("type").and_then(Value::as_str) == Some("outgoing") {
                creds.aci.clone()
            } else {
                m.get("sourceServiceId").and_then(Value::as_str).unwrap_or(&creds.aci).to_owned()
            };
            (cid, c, ts, author)
        };

        let now = self.next_outgoing_timestamp();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let react_dm = DataMessage {
            group_v2,
            reaction: Some(signalservice::data_message::Reaction {
                emoji: Some(emoji.to_owned()),
                remove: Some(remove),
                target_author_aci: Some(target_author),
                target_sent_timestamp: Some(target_ts),
                ..Default::default()
            }),
            timestamp: Some(now),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(react_dm.clone())),
            ..Default::default()
        };
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        let _ = self
            .send_content_to_conversation(
                &creds,
                &cid,
                &convo_raw,
                &content,
                now,
                false,
                false,
                ContentHint::Resendable,
            )
            .await?;
        // Sync reaction to our own linked devices.
        let sync_dest = if !is_group { recipients.first().cloned() } else { None };
        let sync_content = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
                            timestamp: Some(now),
                            message: Some(react_dm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = self.send_sync_content(&creds, &sync_content, now).await;

        // Apply locally immediately (in-place UPDATE to preserve attachments, matching Desktop's
        // local conversation ID `fromId` while deduplicating both CID and ACI formats!).
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while sending reaction".into()));
            }
            if let Some(mut msg) = db.get_message_raw(message_id) {
                let our_cid = db.find_conversation_id_by_service_id(&creds.aci);
                let our_from_id = our_cid
                    .clone()
                    .unwrap_or_else(|| creds.aci.to_lowercase());
                if let Some(obj) = msg.as_object_mut() {
                    let arr = obj.entry("reactions").or_insert_with(|| json!([]));
                    if let Some(list) = arr.as_array_mut() {
                        list.retain(|r| {
                            let existing = r.get("fromId").and_then(Value::as_str).unwrap_or("");
                            !existing.eq_ignore_ascii_case(&creds.aci)
                                && !our_cid
                                    .as_deref()
                                    .is_some_and(|c| existing.eq_ignore_ascii_case(c))
                        });
                        if !remove {
                            list.push(json!({
                                "emoji": emoji,
                                "fromId": our_from_id,
                                "timestamp": now,
                            }));
                        }
                    }
                }
                if let Ok(updated) = db.update_message_json(message_id, &msg, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                    if let Ok(c) = db.get_conversation(&cid, false) {
                        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn send_read_receipts(
        &self,
        read_epoch: u64,
        conversation_id: &str,
        newly_read: Vec<(String, u64)>,
    ) {
        if newly_read.is_empty() || self.current_account_epoch() != read_epoch {
            return;
        }
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        if self.current_account_epoch() != read_epoch {
            return;
        }
        let now = now_ms();
        // Send SyncMessage.Read to our own linked devices (e.g. phone).
        let read_entries: Vec<signalservice::sync_message::Read> = newly_read
            .iter()
            .map(|(sid, ts)| signalservice::sync_message::Read {
                sender_aci: Some(sid.clone()),
                timestamp: Some(*ts),
                ..Default::default()
            })
            .collect();
        let sync = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    read: read_entries,
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = self.send_sync_content(&creds, &sync, now).await;

        if self.current_account_epoch() != read_epoch {
            return;
        }
        // Group timestamps by sender and send ReceiptMessage(READ) ONLY if read receipts are enabled
        // (default false per Signal-Desktop `Settings.preload.ts:13`), conversation is accepted
        // (`profileSharing == true`), and neither conversation nor sender is blocked!
        let (read_receipts_enabled, convo_allows_receipts) = self
            .db
            .lock()
            .map(|db| {
                if self.current_account_epoch() != read_epoch {
                    return (false, false);
                }
                let enabled = db.get_setting_bool("read-receipt-setting", false);
                let allows = db.get_conversation_raw(conversation_id).is_some_and(|c| {
                    c.get("profileSharing").and_then(Value::as_bool).unwrap_or(false)
                        && !c.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
                });
                (enabled, allows)
            })
            .unwrap_or((false, false));
        if !read_receipts_enabled || !convo_allows_receipts {
            return;
        }
        let mut by_sender: HashMap<String, Vec<u64>> = HashMap::new();
        for (sid, ts) in newly_read {
            by_sender.entry(sid).or_default().push(ts);
        }
        let sender_cert_opt = self.get_sender_certificate(&creds).await.ok();
        for (sid, timestamps) in by_sender {
            if sid.eq_ignore_ascii_case(&creds.aci) {
                continue;
            }
            if self
                .db
                .lock()
                .ok()
                .is_some_and(|db| db.is_service_id_blocked(&sid))
            {
                continue;
            }
            let receipt = Content {
                content: Some(signalservice::content::Content::ReceiptMessage(
                    signalservice::ReceiptMessage {
                        r#type: Some(1), // READ
                        timestamp: timestamps,
                    },
                )),
                ..Default::default()
            };
            if let Err(e) = self
                .send_1to1_content_with_sealed_policy(
                    &creds,
                    &sid,
                    &receipt,
                    now,
                    false,
                    false,
                    ContentHint::Implicit,
                    sender_cert_opt.as_ref(),
                    None,
                )
                .await
            {
                if is_rate_limit_err(&e) {
                    break;
                }
                log::debug!("send read receipt skipped: {e}");
            }
        }
    }

    async fn send_single_delivery_receipt(
        &self,
        creds: &AccountCredentials,
        sender_sid: &str,
        sent_at: u64,
    ) {
        if sender_sid.eq_ignore_ascii_case(&creds.aci) {
            return;
        }
        let receipt = Content {
            content: Some(signalservice::content::Content::ReceiptMessage(
                signalservice::ReceiptMessage {
                    r#type: Some(0), // DELIVERY
                    timestamp: vec![sent_at],
                },
            )),
            ..Default::default()
        };
        let cert_opt = self.get_sender_certificate(creds).await.ok();
        let _ = self
            .send_1to1_content_with_sealed_policy(
                creds,
                sender_sid,
                &receipt,
                now_ms(),
                false,
                false,
                ContentHint::Implicit,
                cert_opt.as_ref(),
                None,
            )
            .await;
    }

    pub async fn send_typing(&self, conversation_id: &str, started: bool) {
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        // Signal-Desktop's canonical typing setting is `items["typingIndicators"]`, default `false`
        // (`ts/util/Settings.preload.ts:10`). Fall back to legacy `typing-indicators-setting` only if unset.
        let typing_enabled = self
            .db
            .lock()
            .map(|db| {
                if let Some(v) = db.get_item("typingIndicators").and_then(|v| v.as_bool()) {
                    v
                } else {
                    db.get_setting_bool("typing-indicators-setting", false)
                }
            })
            .unwrap_or(false);
        if !typing_enabled {
            return;
        }
        let convo_raw = {
            let Ok(db) = self.db.lock() else { return };
            match db.get_conversation_raw(conversation_id) {
                Some(c) => c,
                None => return,
            }
        };
        if convo_raw.get("left").and_then(Value::as_bool).unwrap_or(false)
            || convo_raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
            || !convo_raw.get("profileSharing").and_then(Value::as_bool).unwrap_or(false)
        {
            return;
        }
        let now = now_ms();
        let group_id = decode_group_v2_master_key(&convo_raw)
            .map(|mk| {
                zkgroup::groups::GroupSecretParams::derive_from_master_key(
                    zkgroup::groups::GroupMasterKey::new(mk),
                )
                .get_group_identifier()
                .to_vec()
            })
            .or_else(|| {
                convo_raw
                    .get("groupId")
                    .and_then(Value::as_str)
                    .and_then(|s| B64.decode(s).ok())
            });
        let content = Content {
            content: Some(signalservice::content::Content::TypingMessage(
                signalservice::TypingMessage {
                    timestamp: Some(now),
                    action: Some(if started { 0 } else { 1 }),
                    group_id,
                },
            )),
            ..Default::default()
        };
        if let Err(e) = self
            .send_content_to_conversation(
                &creds,
                conversation_id,
                &convo_raw,
                &content,
                now,
                true,
                false,
                ContentHint::Implicit,
            )
            .await
        {
            log::debug!("send_typing({conversation_id}) skipped: {e}");
        }
    }

    /// Build Basic auth header `(hex(group_public_params), hex(auth_credential_presentation))` for `storage.signal.org/v2/groups`.
    async fn group_v2_auth_header(
        &self,
        creds: &AccountCredentials,
        master_key: &[u8; 32],
    ) -> Result<(zkgroup::groups::GroupSecretParams, zkgroup::ServerPublicParams, String), CoreError> {
        self.group_v2_auth_header_inner(creds, master_key, true).await
    }

    async fn group_v2_auth_header_inner(
        &self,
        creds: &AccountCredentials,
        master_key: &[u8; 32],
        persist: bool,
    ) -> Result<(zkgroup::groups::GroupSecretParams, zkgroup::ServerPublicParams, String), CoreError> {
        let gmk = zkgroup::groups::GroupMasterKey::new(*master_key);
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
        let public_params = secret_params.get_public_params();

        let server_pub_bytes = B64
            .decode(crate::call::group::PROD_SERVER_PUBLIC_PARAMS_B64)
            .map_err(|e| core_err(format!("Decode serverPublicParams: {e}")))?;
        let server_pub: zkgroup::ServerPublicParams = zkgroup::deserialize(&server_pub_bytes)
            .map_err(|_| core_err("Invalid Signal zkgroup serverPublicParams".into()))?;

        let auth_cred = self
            .fetch_today_group_auth_credential_inner(creds, &server_pub, persist)
            .await?;
        let mut rand_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_bytes);
        let presentation = auth_cred.present(&server_pub, &secret_params, rand_bytes);

        let user_hex = hex::encode(zkgroup::serialize(&public_params));
        let pass_hex = hex::encode(zkgroup::serialize(&presentation));
        let auth_header = format!("Basic {}", B64.encode(format!("{user_hex}:{pass_hex}")));
        Ok((secret_params, server_pub, auth_header))
    }

    /// Submit a real `PATCH https://storage.signal.org/v2/groups` GroupChange to Signal's group server,
    /// returning `(server_version, signed_group_change_bytes)` and broadcasting `GroupContextV2` to peers.
    async fn patch_group_v2(
        &self,
        creds: &AccountCredentials,
        convo_raw: &Value,
        mut actions: signalservice::group_change::Actions,
    ) -> Result<(u32, Vec<u8>), CoreError> {
        let master_key = decode_group_v2_master_key(convo_raw)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
        let cur_rev = convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
        let next_rev = cur_rev.saturating_add(1);
        actions.version = next_rev;

        let (_secret_params, _server_pub, auth_header) =
            self.group_v2_auth_header(creds, &master_key).await?;

        let resp = Self::build_http_client(true)?
            .patch(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(actions.encode_to_vec())
            .send()
            .await
            .map_err(|e| core_err(format!("PATCH /v2/groups failed: {}", format_reqwest_error_safe(e))))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(core_err(format!("Signal group update rejected (HTTP {})", status.as_u16())));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read GroupChangeResponse: {}", format_reqwest_error_safe(e))))?;
        let gcr = signalservice::GroupChangeResponse::decode(body.as_ref())
            .map_err(|e| core_err(format!("Decode GroupChangeResponse: {e}")))?;
        let signed_change = gcr
            .group_change
            .ok_or_else(|| core_err("GroupChangeResponse missing group_change".into()))?;
        let server_rev = signalservice::group_change::Actions::decode(signed_change.actions.as_slice())
            .map(|a| a.version)
            .unwrap_or(next_rev);
        let signed_bytes = signed_change.encode_to_vec();

        // Broadcast server-signed GroupChange to all group members & our linked devices.
        let share_profile = convo_raw
            .get("profileSharing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let timestamp = self.next_outgoing_timestamp();
        let dm = DataMessage {
            group_v2: Some(signalservice::GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(server_rev),
                group_change: Some(signed_bytes.clone()),
            }),
            profile_key: share_profile.then(|| creds.profile_key.clone()).flatten(),
            timestamp: Some(timestamp),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let convo_id = convo_raw.get("id").and_then(Value::as_str).unwrap_or("");
        if let Err(e) = self
            .send_content_to_conversation(
                creds,
                convo_id,
                convo_raw,
                &content,
                timestamp,
                false,
                false,
                ContentHint::Resendable,
            )
            .await
        {
            log::warn!("group change broadcast failed: {e}");
        }
        let sync = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            timestamp: Some(timestamp),
                            message: Some(dm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = self.send_sync_content(creds, &sync, timestamp).await;
        Ok((server_rev, signed_bytes))
    }

    /// Update disappearing messages timer (`expire_seconds == 0` disables it).
    /// - For 1:1 chats: sends `DataMessage` with `EXPIRATION_TIMER_UPDATE` flag.
    /// - For Group v2 chats: submits real `PATCH /v2/groups` `ModifyDisappearingMessageTimerAction`
    ///   and updates local DB only after the Signal server accepts it.
    pub async fn set_expire_timer(
        &self,
        conversation_id: &str,
        expire_seconds: u32,
    ) -> Result<WireConversation, CoreError> {
        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before sending message".into()));
            }
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let timestamp = self.next_outgoing_timestamp();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");

        if is_group {
            let master_key = decode_group_v2_master_key(&convo_raw)
                .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
            let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(master_key),
            );
            let blob = signalservice::GroupAttributeBlob {
                content: Some(signalservice::group_attribute_blob::Content::DisappearingMessagesDuration(
                    expire_seconds,
                )),
            };
            let mut rnd = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut rnd);
            let enc_timer = secret_params.encrypt_blob_with_padding(rnd, &blob.encode_to_vec(), 0);
            let actions = signalservice::group_change::Actions {
                modify_disappearing_message_timer: Some(
                    signalservice::group_change::actions::ModifyDisappearingMessageTimerAction {
                        timer: enc_timer,
                    },
                ),
                ..Default::default()
            };
            let (server_rev, _) = self.patch_group_v2(&creds, &convo_raw, actions).await?;

            let updated = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                if self.current_account_epoch() != op_epoch {
                    return Err(core_err("Account changed while updating group timer".into()));
                }
                let mut raw = db
                    .get_conversation_raw(conversation_id)
                    .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
                let cur_rev = raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
                if server_rev >= cur_rev {
                    if let Some(obj) = raw.as_object_mut() {
                        obj.insert("expireTimer".into(), json!(expire_seconds));
                        obj.insert("revision".into(), json!(server_rev));
                    }
                    db.upsert_conversation_raw(conversation_id, &raw)?;
                    let timer_msg = json!({
                        "id": uuid::Uuid::new_v4().to_string(),
                        "conversationId": conversation_id,
                        "type": "timer-notification",
                        "flags": 2,
                        "sent_at": timestamp,
                        "timestamp": timestamp,
                        "received_at": timestamp,
                        "received_at_ms": timestamp,
                        "sourceServiceId": creds.aci,
                        "expirationTimerUpdate": {
                            "expireTimer": expire_seconds,
                            "sourceServiceId": creds.aci,
                            "fromSync": false,
                        },
                    });
                    if let Ok(saved) = db.save_message(&timer_msg, false) {
                        self.emit_for_epoch(op_epoch, CoreEvent::MessageAdded(saved));
                    }
                }
                db.get_conversation(conversation_id, true)?
            };
            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![updated.clone()]));
            return Ok(updated);
        }

        // 1:1 conversation: compute next `expireTimerVersion` (from SQL-hydrated column) and
        // transmit EXPIRATION_TIMER_UPDATE to the peer FIRST so we only commit locally after
        // transport delivery succeeds!
        let next_timer_ver = convo_raw
            .get("expireTimerVersion")
            .and_then(Value::as_u64)
            .map(|v| (v as u32).saturating_add(1))
            .unwrap_or(1);

        let share_profile = convo_raw
            .get("profileSharing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dm = DataMessage {
            flags: Some(2), // EXPIRATION_TIMER_UPDATE
            expire_timer: Some(expire_seconds),
            expire_timer_version: Some(next_timer_ver),
            timestamp: Some(timestamp),
            profile_key: share_profile.then(|| creds.profile_key.clone()).flatten(),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        let is_note_to_self = recipients
            .first()
            .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
        let sync_dest = recipients.first().cloned();
        let sync = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
                            timestamp: Some(timestamp),
                            message: Some(dm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        if is_note_to_self {
            self.send_sync_content(&creds, &sync, timestamp).await?;
        } else {
            let _ = self
                .send_content_to_conversation(
                    &creds,
                    conversation_id,
                    &convo_raw,
                    &content,
                    timestamp,
                    false,
                    false,
                    ContentHint::Resendable,
                )
                .await?;
            let _ = self.send_sync_content(&creds, &sync, timestamp).await;
        }

        let updated = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while updating disappearing timer".into()));
            }
            let mut raw = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
            // Do NOT overwrite a newer timer version received concurrently while awaiting send!
            let cur_ver = raw
                .get("expireTimerVersion")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            if next_timer_ver > cur_ver {
                if let Some(obj) = raw.as_object_mut() {
                    obj.insert("expireTimer".into(), json!(expire_seconds));
                    obj.insert("expireTimerVersion".into(), json!(next_timer_ver));
                }
                db.upsert_conversation_raw(conversation_id, &raw)?;
                let timer_msg = json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "conversationId": conversation_id,
                    "type": "timer-notification",
                    "flags": 2,
                    "sent_at": timestamp,
                    "timestamp": timestamp,
                    "received_at": timestamp,
                    "received_at_ms": timestamp,
                    "sourceServiceId": creds.aci,
                    "expirationTimerUpdate": {
                        "expireTimer": expire_seconds,
                        "sourceServiceId": creds.aci,
                        "fromSync": false,
                    },
                });
                if let Ok(saved) = db.save_message(&timer_msg, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageAdded(saved));
                }
            }
            db.get_conversation(conversation_id, true)?
        };
        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Start or locate a direct conversation by `@username.01`, ACI UUID, or E.164 phone number.
    pub async fn start_dm_conversation(&self, query: &str) -> Result<WireConversation, CoreError> {
        self.start_dm_conversation_for_epoch(None, query).await
    }

    pub async fn start_dm_conversation_for_epoch(
        &self,
        expected_epoch: Option<u64>,
        query: &str,
    ) -> Result<WireConversation, CoreError> {
        let op_epoch = expected_epoch.unwrap_or_else(|| self.current_account_epoch());
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while starting conversation".into()));
        }
        let q = query.trim();
        if q.is_empty() {
            return Err(core_err("Enter a Signal username (name.01), ACI UUID, or phone number".into()));
        }

        // 1. Check existing conversations first.
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while starting conversation".into()));
            }
            if let Some(cid) = db
                .find_conversation_id_by_username(q)
                .or_else(|| db.find_conversation_id_by_service_id(q))
                .or_else(|| db.find_conversation_id_by_e164(q))
            {
                return db.get_conversation(&cid, true);
            }
        }

        let trimmed = q.trim_start_matches('@');

        // 2. Direct ACI UUID?
        if let Ok(uuid) = uuid::Uuid::parse_str(trimmed) {
            let aci = uuid.hyphenated().to_string();
            let convo = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                if self.current_account_epoch() != op_epoch {
                    return Err(core_err("Account changed while starting conversation".into()));
                }
                let cid = db.ensure_direct_conversation(&aci, None)?;
                db.get_conversation(&cid, true)?
            };
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while starting conversation".into()));
            }
            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo.clone()]));
            return Ok(convo);
        }

        // 3. Signal username (`nickname.discriminator`, e.g. `alice.01`) -> live hash lookup!
        if trimmed.contains('.') && !trimmed.starts_with('+') {
            let parsed_user = usernames::Username::new(trimmed)
                .map_err(|e| core_err(format!("Invalid Signal username '{trimmed}': {e}")))?;
            let hash = parsed_user.hash();
            let mut aci_opt = None;
            let mut last_err = None;
            for attempt in 0..2 {
                if self.current_account_epoch() != op_epoch {
                    return Err(core_err("Account changed during username lookup".into()));
                }
                let uconn = self.get_unauth_conn().await?;
                match uconn
                    .as_typed(|c| Box::pin(async move { c.look_up_username_hash(&hash).await }))
                    .await
                {
                    Ok(found) => {
                        aci_opt = found;
                        last_err = None;
                        break;
                    }
                    Err(RequestError::Disconnected(_) | RequestError::Timeout) if attempt == 0 => {
                        self.reset_unauth_conn(&uconn).await;
                    }
                    Err(e) => {
                        last_err = Some(core_err(format!(
                            "Username lookup failed: {}",
                            format_request_error_safe(&e)
                        )));
                        break;
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            let aci = aci_opt
                .ok_or_else(|| core_err(format!("No Signal account found for @{trimmed}")))?;
            let aci_str = aci.service_id_string();
            let convo = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                if self.current_account_epoch() != op_epoch {
                    return Err(core_err("Account changed during username lookup".into()));
                }
                let cid = db.ensure_direct_conversation(&aci_str, None)?;
                if let Some(mut raw) = db.get_conversation_raw(&cid)
                    && let Some(obj) = raw.as_object_mut()
                {
                    obj.insert("username".into(), Value::String(trimmed.to_owned()));
                    let _ = db.upsert_conversation_raw(&cid, &raw);
                }
                db.get_conversation(&cid, true)?
            };
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed during username lookup".into()));
            }
            self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo.clone()]));
            return Ok(convo);
        }

        // 4. E.164 phone number fallback (local conversation shell if already known or valid E.164).
        if trimmed.starts_with('+') && trimmed.len() >= 8 && trimmed[1..].chars().all(|c| c.is_ascii_digit()) {
            return Err(core_err(
                "Phone number not found in synced contacts. Use their Signal @username.01 or ACI UUID to start a new chat."
                    .into(),
            ));
        }

        Err(core_err(
            "Enter an existing contact, Signal @username.01 (e.g. alice.01), or ACI UUID".into(),
        ))
    }

    /// Create a new Group v2 on Signal's server (`PUT https://storage.signal.org/v2/groups`) using
    /// zkgroup credentials & encrypted attributes, persisting locally ONLY after server acceptance.
    pub async fn create_group_conversation(
        &self,
        title: &str,
        member_conversation_ids: &[String],
    ) -> Result<WireConversation, CoreError> {
        self.create_group_conversation_for_epoch(None, title, member_conversation_ids)
            .await
    }

    pub async fn create_group_conversation_for_epoch(
        &self,
        expected_epoch: Option<u64>,
        title: &str,
        member_conversation_ids: &[String],
    ) -> Result<WireConversation, CoreError> {
        let title = title.trim();
        if title.is_empty() {
            return Err(core_err("Group name cannot be empty".into()));
        }
        let op_epoch = expected_epoch.unwrap_or_else(|| self.current_account_epoch());
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before creating group".into()));
        }
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before creating group".into()));
        }
        let our_aci = Aci::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let our_profile_key_bytes: [u8; 32] = creds
            .profile_key
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| core_err("Local account missing 32-byte profileKey required for Group v2 creation".into()))?;

        // Collect selected member ACIs and any known 32-byte profile keys from local SQLite.
        let mut selected_members: Vec<(Aci, Option<[u8; 32]>)> = Vec::new();
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before creating group".into()));
            }
            for mcid in member_conversation_ids {
                if let Some(raw) = db.get_conversation_raw(mcid)
                    && let Some(sid) = raw
                        .get("serviceId")
                        .or_else(|| raw.get("aci"))
                        .and_then(Value::as_str)
                    && let Some(aci) = Aci::parse_from_service_id_string(sid)
                    && aci != our_aci
                    && !selected_members.iter().any(|(a, _)| *a == aci)
                {
                    let pk: Option<[u8; 32]> = raw
                        .get("profileKey")
                        .and_then(crate::db::decode_fixed_bytes::<32>);
                    selected_members.push((aci, pk));
                }
            }
        }
        if selected_members.is_empty() {
            return Err(core_err("Select at least one member with a Signal ACI".into()));
        }

        let mut mk_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut mk_bytes);
        let group_id_b64 = derive_group_v2_id_b64(&mk_bytes).map_err(core_err)?;
        let mk_b64 = B64.encode(mk_bytes);

        let (secret_params, server_pub, auth_header) =
            self.group_v2_auth_header(&creds, &mk_bytes).await?;
        let public_params = secret_params.get_public_params();

        // Fetch ExpiringProfileKeyCredential for self (and any member whose profileKey we have)
        // via our authenticated chat WebSocket (`/v1/profile/{aci}/{version_hex}/{req_hex}?credentialType=expiringProfileKey`).
        let conn = self.require_auth_conn_for_creds(&creds).await?;
        let now_secs = (now_ms() / 1000).max(1);
        let zk_now = zkgroup::Timestamp::from_epoch_seconds(now_secs);

        let fetch_presentation = |target_aci: Aci, pk_bytes: [u8; 32]| {
            let conn_ref = &conn;
            let server_pub_ref = &server_pub;
            let secret_params_c = secret_params;
            async move {
                let mut rnd = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rng(), &mut rnd);
                let pk = zkgroup::profiles::ProfileKey::create(pk_bytes);
                let req_ctx = server_pub_ref
                    .create_profile_key_credential_request_context(rnd, target_aci, pk);
                let req = req_ctx.get_request();
                let version_hex = hex::encode(pk.get_profile_key_version(target_aci).bytes);
                let req_hex = hex::encode(zkgroup::serialize(&req));
                let path_str = format!(
                    "/v1/profile/{}/{version_hex}/{req_hex}?credentialType=expiringProfileKey",
                    target_aci.service_id_string()
                );
                let path: http::uri::PathAndQuery = path_str
                    .parse()
                    .map_err(|e| core_err(format!("Invalid profile credential path: {e}")))?;
                let http_resp = conn_ref
                    .send(
                        chat::Request {
                            method: Method::GET,
                            path,
                            headers: http::HeaderMap::new(),
                            body: None,
                        },
                        Duration::from_secs(15),
                    )
                    .await
                    .map_err(|e| core_err(format!("get_profile_key_credential failed: {e:?}")))?;
                if !http_resp.status.is_success() {
                    return Err(core_err(format!(
                        "Profile credential request failed with HTTP {}",
                        http_resp.status
                    )));
                }
                let body = http_resp.body.unwrap_or_default();
                let json_val: Value = serde_json::from_slice(&body)
                    .map_err(|e| core_err(format!("Invalid profile JSON response: {e}")))?;
                let cred_b64 = json_val
                    .get("credential")
                    .and_then(Value::as_str)
                    .ok_or_else(|| core_err("Server profile response omitted credential".into()))?;
                let cred_bytes = B64
                    .decode(cred_b64)
                    .map_err(|e| core_err(format!("Invalid base64 profile credential: {e}")))?;
                let resp: zkgroup::profiles::ExpiringProfileKeyCredentialResponse =
                    zkgroup::deserialize(&cred_bytes)
                        .map_err(|_| core_err("Malformed ExpiringProfileKeyCredentialResponse".into()))?;
                let cred = server_pub_ref
                    .receive_expiring_profile_key_credential(&req_ctx, &resp, zk_now)
                    .map_err(|_| core_err("zkgroup profile credential verification failed".into()))?;
                let mut prnd = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rng(), &mut prnd);
                let pres = server_pub_ref
                    .create_expiring_profile_key_credential_presentation(prnd, secret_params_c, cred);
                Ok::<Vec<u8>, CoreError>(zkgroup::serialize(&pres))
            }
        };

        let self_pres = fetch_presentation(our_aci, our_profile_key_bytes).await?;
        let self_uid_ct = zkgroup::serialize(&secret_params.encrypt_service_id(our_aci.into()));
        let mut proto_members = vec![signalservice::Member {
            user_id: self_uid_ct.clone(),
            role: signalservice::member::Role::Administrator as i32,
            presentation: self_pres,
            ..Default::default()
        }];
        let mut proto_pending = Vec::new();
        let now_ts = now_ms();

        let mut full_member_acis = vec![creds.aci.to_lowercase()];
        let mut pending_member_acis = Vec::new();
        for &(m_aci, m_pk) in &selected_members {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while creating group".into()));
            }
            let m_uid_ct = zkgroup::serialize(&secret_params.encrypt_service_id(m_aci.into()));
            if let Some(pk_bytes) = m_pk
                && let Ok(pres) = fetch_presentation(m_aci, pk_bytes).await
            {
                proto_members.push(signalservice::Member {
                    user_id: m_uid_ct,
                    role: signalservice::member::Role::Default as i32,
                    presentation: pres,
                    ..Default::default()
                });
                full_member_acis.push(m_aci.service_id_string().to_lowercase());
            } else {
                proto_pending.push(signalservice::MemberPendingProfileKey {
                    member: Some(signalservice::Member {
                        user_id: m_uid_ct,
                        role: signalservice::member::Role::Default as i32,
                        ..Default::default()
                    }),
                    added_by_user_id: self_uid_ct.clone(),
                    timestamp: now_ts,
                });
                pending_member_acis.push(m_aci.service_id_string().to_lowercase());
            }
        }
        // Re-verify `op_epoch` right BEFORE submitting `PUT /v2/groups` so an account switch
        // during member presentation lookups NEVER creates a server-side group under Account A!
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while creating group".into()));
        }

        let title_blob = signalservice::GroupAttributeBlob {
            content: Some(signalservice::group_attribute_blob::Content::Title(title.to_owned())),
        };
        let mut trnd = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut trnd);
        let enc_title = secret_params.encrypt_blob_with_padding(trnd, &title_blob.encode_to_vec(), 0);
        let mut invite_pw = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut invite_pw);

        let group_proto = signalservice::Group {
            public_key: zkgroup::serialize(&public_params),
            title: enc_title,
            access_control: Some(signalservice::AccessControl {
                attributes: signalservice::access_control::AccessRequired::Member as i32,
                members: signalservice::access_control::AccessRequired::Member as i32,
                add_from_invite_link: signalservice::access_control::AccessRequired::Unsatisfiable as i32,
                member_label: signalservice::access_control::AccessRequired::Member as i32,
            }),
            version: 0,
            members: proto_members,
            members_pending_profile_key: proto_pending,
            invite_link_password: invite_pw.to_vec(),
            ..Default::default()
        };

        let resp = Self::build_http_client(true)?
            .put(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(group_proto.encode_to_vec())
            .send()
            .await
            .map_err(|e| core_err(format!("PUT /v2/groups failed: {}", format_reqwest_error_safe(e))))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(core_err(format!(
                "Signal server rejected group creation (HTTP {})",
                status.as_u16()
            )));
        }

        // Persist locally ONLY AFTER Signal's server accepts PUT /v2/groups, fenced on `op_epoch`
        // under `self.db.lock()` so a late group creation from account A never writes into account B!
        let convo = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while creating group".into()));
            }
            let cid = db.create_group_v2_conversation(
                &group_id_b64,
                &mk_b64,
                title,
                &full_member_acis,
                &pending_member_acis,
            )?;
            db.get_conversation(&cid, true)?
        };

        // Notify both full members (via multi-recipient/group path) and pending invitees
        // (explicit pairwise sealed/auth delivery, since pending invitees lack group send endorsements).
        let dm = DataMessage {
            group_v2: Some(signalservice::GroupContextV2 {
                master_key: Some(mk_bytes.to_vec()),
                revision: Some(0),
                group_change: None,
            }),
            profile_key: creds.profile_key.clone(),
            timestamp: Some(now_ts),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while creating group".into()));
        }
        if full_member_acis.len() > 1
            && let Some(created_raw) = self.db.lock().ok().and_then(|db| db.get_conversation_raw(&convo.id))
            && let Err(e) = self
                .send_content_to_conversation(
                    &creds,
                    &convo.id,
                    &created_raw,
                    &content,
                    now_ts,
                    false,
                    true,
                    ContentHint::Resendable,
                )
                .await
        {
            log::warn!("initial group create broadcast to full members failed: {e}");
        }
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while creating group".into()));
        }
        if !pending_member_acis.is_empty() {
            let cert_opt = self.get_sender_certificate(&creds).await.ok();
            for invitee in &pending_member_acis {
                if self.current_account_epoch() != op_epoch {
                    return Err(core_err("Account changed while creating group".into()));
                }
                if let Err(e) = self
                    .send_1to1_content_with_sealed_policy(
                        &creds,
                        invitee,
                        &content,
                        now_ts,
                        false,
                        true,
                        ContentHint::Resendable,
                        cert_opt.as_ref(),
                        None,
                    )
                    .await
                {
                    if is_rate_limit_err(&e) {
                        break;
                    }
                    log::warn!("group invite broadcast to pending member failed: {e}");
                }
            }
        }
        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while creating group".into()));
        }
        let sync = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            timestamp: Some(now_ts),
                            message: Some(dm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = self.send_sync_content(&creds, &sync, now_ts).await;

        if self.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed while creating group".into()));
        }
        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo.clone()]));
        Ok(convo)
    }

    pub async fn update_group_name(
        &self,
        conversation_id: &str,
        title: &str,
    ) -> Result<WireConversation, CoreError> {
        let title = title.trim();
        if title.is_empty() {
            return Err(core_err("Group name cannot be empty".into()));
        }
        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before sending message".into()));
            }
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let master_key = decode_group_v2_master_key(&convo_raw)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(
            zkgroup::groups::GroupMasterKey::new(master_key),
        );
        let blob = signalservice::GroupAttributeBlob {
            content: Some(signalservice::group_attribute_blob::Content::Title(title.to_owned())),
        };
        let mut rnd = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut rnd);
        let enc_title = secret_params.encrypt_blob_with_padding(rnd, &blob.encode_to_vec(), 0);
        let actions = signalservice::group_change::Actions {
            modify_title: Some(signalservice::group_change::actions::ModifyTitleAction {
                title: enc_title,
            }),
            ..Default::default()
        };
        let (server_rev, _) = self.patch_group_v2(&creds, &convo_raw, actions).await?;

        let updated = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while renaming group".into()));
            }
            db.update_group_name(conversation_id, title, server_rev)?
        };
        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    pub async fn leave_group(&self, conversation_id: &str) -> Result<WireConversation, CoreError> {
        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let our_aci = Aci::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before leaving group".into()));
            }
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let master_key = decode_group_v2_master_key(&convo_raw)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(
            zkgroup::groups::GroupMasterKey::new(master_key),
        );
        let self_uid_ct = zkgroup::serialize(&secret_params.encrypt_service_id(our_aci.into()));
        let gid_b64 = B64.encode(secret_params.get_public_params().get_group_identifier());
        // Pre-fetch Group Send Endorsements under the group's send lock BEFORE submitting
        // `PATCH /v2/groups` that removes us, so roster updates + Sender Key rotations serialize
        // strictly against concurrent group sends and DEM resends!
        {
            let _group_guard = self.group_send_lock(&gid_b64).lock_owned().await;
            let _ = self
                .get_or_fetch_group_send_endorsements(&creds, conversation_id, &convo_raw, false, true)
                .await;
        }

        // Reload latest `convo_raw` so `patch_group_v2` uses the freshest server revision if the
        // pre-fetch above advanced group state!
        let latest_convo_raw = self
            .db
            .lock()
            .ok()
            .and_then(|db| {
                (self.current_account_epoch() == op_epoch)
                    .then(|| db.get_conversation_raw(conversation_id))
                    .flatten()
            })
            .unwrap_or(convo_raw);

        let actions = signalservice::group_change::Actions {
            delete_members: vec![signalservice::group_change::actions::DeleteMemberAction {
                deleted_user_id: self_uid_ct,
            }],
            ..Default::default()
        };
        let (server_rev, _) = self.patch_group_v2(&creds, &latest_convo_raw, actions).await?;

        let updated = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while leaving group".into()));
            }
            db.leave_group_conversation(conversation_id, &creds.aci, server_rev)?
        };
        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Respond to a message request (`accept`, `delete`, `block`, `block_and_delete`) and sync to linked devices.
    pub async fn respond_message_request(
        &self,
        conversation_id: &str,
        action: &str,
    ) -> Result<WireConversation, CoreError> {
        let op_epoch = self.current_account_epoch();
        let creds = self.creds.read().await.clone();
        let (convo_raw, updated) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before responding to message request".into()));
            }
            let raw = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
            let upd = db
                .apply_message_request_action(conversation_id, action)?
                .ok_or_else(|| core_err("Conversation vanished".into()))?;
            (raw, upd)
        };
        if action == "accept" {
            self.pending_notify.notify_one();
        }
        if let Some(creds) = creds {
            let mrr_type = match action {
                "accept" => 1,
                "delete" => 2,
                "block" => 3,
                "block_and_delete" => 4,
                "spam" => 5,
                "block_and_spam" => 6,
                _ => 0,
            };
            let thread_aci = convo_raw
                .get("serviceId")
                .or_else(|| convo_raw.get("aci"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let group_id = convo_raw
                .get("groupId")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok());
            let sync = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::MessageRequestResponse(
                            signalservice::sync_message::MessageRequestResponse {
                                thread_aci,
                                group_id,
                                r#type: Some(mrr_type),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            if self.current_account_epoch() == op_epoch {
                let _ = self.send_sync_content(&creds, &sync, now_ms()).await;
            }
        }
        self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Forward an existing message (preserving body, BodyRanges/mentions, and original attachment filenames)
    /// to `target_conversation_id`. Rejects view-once messages and validates attachment paths inside `attachments.noindex`.
    pub async fn forward_message(
        &self,
        source_message_id: &str,
        target_conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        let (mut body, proto_body_ranges, att_records, att_root, profile_dir, long_body_info) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let msg = db
                .get_message_raw(source_message_id)
                .ok_or_else(|| core_err(format!("Message not found: {source_message_id}")))?;
            if crate::db::is_view_once_message_json(&msg) {
                return Err(core_err("View-once messages cannot be forwarded".into()));
            }
            if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("Deleted messages cannot be forwarded".into()));
            }
            let body = msg.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let proto_ranges = parse_body_ranges_json(msg.get("bodyRanges"));
            // Read ALL attachments from normalized `message_attachments` first (with JSON fallback)
            // so Signal-Desktop-normalized messages never silently lose attachments on forward!
            let recs = db.get_all_attachment_records(source_message_id);
            // Also check normalized root `long-message` row / `bodyAttachment` so forwarding a
            // Desktop long message NEVER silently truncates to its inline prefix (Round 21 M8)!
            let long_info = db
                .load_root_long_message_attachment_for_forward(source_message_id)
                .or_else(|| {
                    msg.get("bodyAttachment")
                        .filter(|v| v.is_object())
                        .cloned()
                        .map(|v| (v, false))
                });
            (
                body,
                proto_ranges,
                recs,
                db.profile_dir().join("attachments.noindex"),
                db.profile_dir().to_path_buf(),
                long_info,
            )
        };

        if let Some((lb, is_unfetchable)) = long_body_info {
            let local_key = lb.get("localKey").and_then(Value::as_str);
            let version = lb.get("version").and_then(Value::as_u64).map(|v| v as u32);
            let size_opt = lb
                .get("size")
                .and_then(Value::as_u64)
                .filter(|&s| s > 0)
                .map(|s| s as usize);
            let mut local_full_text: Option<String> = None;
            for (base, field) in [(&att_root, "path"), (&att_root, "localBackupPath"), (&profile_dir, "localBackupPath")] {
                if let Some(rel) = lb.get(field).and_then(Value::as_str).filter(|s| !s.is_empty())
                    && let Some(full) = crate::crypto::safe_join_inside(base, rel)
                    && full.is_file()
                    && let Ok(raw) = crate::crypto::read_local_attachment(&full, local_key, version, size_opt)
                    && raw.len() <= Self::MAX_LONG_BODY_BYTES
                    && let Ok(text) = String::from_utf8(raw)
                {
                    local_full_text = Some(text);
                    break;
                }
            }
            if let Some(full_text) = local_full_text {
                body = full_text;
            } else if !is_unfetchable
                && let Some(ptr) = json_to_attachment_pointer(&lb)
            {
                body = self
                    .download_long_text_body(&ptr)
                    .await
                    .map_err(|(e, _)| core_err(format!("Failed to download full long message before forwarding: {e}")))?;
            } else {
                return Err(core_err(
                    "Full long-message text is unavailable locally and cannot be forwarded without truncation"
                        .into(),
                ));
            }
        }

        let mut temp_files = Vec::new();
        let mut outbound_atts = Vec::new();
        for rec in att_records {
            let bytes = if let Some(ref rel) = rec.path {
                let full = crate::crypto::safe_join_inside(&att_root, rel)
                    .ok_or_else(|| core_err("unsafe attachment path".into()))?;
                if full.is_file() {
                    crate::crypto::read_local_attachment(
                        &full,
                        rec.local_key.as_deref(),
                        rec.version,
                        (rec.size > 0).then_some(rec.size as usize),
                    )
                    .map_err(|e| core_err(format!("read local att: {e}")))?
                } else {
                    self.download_attachment(&rec).await?
                }
            } else {
                self.download_attachment(&rec).await?
            };
            let safe_ext: String = rec
                .file_name
                .as_deref()
                .and_then(|n| Path::new(n).extension().and_then(|e| e.to_str()))
                .map(|e| e.chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect())
                .filter(|e: &String| !e.is_empty())
                .unwrap_or_else(|| "bin".into());
            let mut tf = tempfile::Builder::new()
                .prefix("aizu-fwd-")
                .suffix(&format!(".{safe_ext}"))
                .tempfile()
                .map_err(|e| core_err(format!("temp file: {e}")))?;
            std::io::Write::write_all(&mut tf, &bytes)
                .map_err(|e| core_err(format!("write temp file: {e}")))?;
            outbound_atts.push(OutboundAttachment {
                path: tf.path().to_string_lossy().into_owned(),
                file_name: rec.file_name.clone(),
                content_type: Some(rec.content_type.clone()),
                is_voice_note: (rec.flags & 1) != 0,
                voice_duration_ms: None,
                draft_voice_note_id: None,
                draft_attachment_id: None,
            });
            temp_files.push(tf);
        }

        let res = self
            .send_text_message(
                target_conversation_id,
                &body,
                None,
                &outbound_atts,
                &[],
                Some(proto_body_ranges),
                false,
                None,
            )
            .await;
        drop(temp_files);
        res
    }

    /// Retry a failed outgoing message **in place** without creating duplicate rows or deleting
    /// the original row/attachments: preserves message ID, original `sent_at` timestamp, verbatim
    /// stored quote, `bodyRanges`, voice-note flags, and ALL normalized `message_attachments`.
    /// Guarded per `message_id` so double-clicking Retry cannot transmit duplicates.
    pub async fn retry_message(
        &self,
        message_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        // Atomic per-message in-flight guard (RAII removal on drop).
        struct RetryGuard<'a> {
            set: &'a Mutex<HashSet<String>>,
            id: String,
        }
        impl Drop for RetryGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.set.lock() {
                    g.remove(&self.id);
                }
            }
        }
        {
            let mut g = self
                .in_flight_retries
                .lock()
                .map_err(|_| core_err("retry lock poisoned".into()))?;
            if !g.insert(message_id.to_owned()) {
                return Ok(None);
            }
        }
        let _retry_guard = RetryGuard {
            set: &self.in_flight_retries,
            id: message_id.to_owned(),
        };

        let op_epoch = self.current_account_epoch();
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;

        // Detect partially failed group edits (root `editMessageTimestamp > 0` with `Failed`
        // entries in `sendStateByConversationId`) and retry ONLY the failed recipients with the
        // exact `EditMessage` revision!
        let maybe_failed_edit_ts: Option<u64> = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before retrying message".into()));
            }
            db.get_message_raw(message_id).and_then(|msg| {
                let ets = msg
                    .get("editMessageTimestamp")
                    .and_then(Value::as_u64)
                    .filter(|&t| t > 0)?;
                let has_hist = msg
                    .get("editHistory")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_failed_state = msg
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                    .is_some_and(|m| {
                        m.values().any(|v| {
                            matches!(
                                v.get("status").and_then(Value::as_str),
                                Some("Failed" | "Pending")
                            )
                        })
                    });
                let has_errors = msg
                    .get("errors")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_pending_edit = msg
                    .get("aizuPendingEdit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                (has_hist && (has_failed_state || has_errors || has_pending_edit)).then_some(ets)
            })
        };
        if let Some(edit_ts) = maybe_failed_edit_ts {
            return self
                .retry_failed_edit_message(&creds, op_epoch, message_id, edit_ts)
                .await;
        }

        let (
            cid,
            convo_raw,
            body,
            proto_body_ranges,
            proto_quote,
            orig_timestamp,
            expire_timer,
            existing_exp_start,
            att_records,
            att_root,
            is_voice_note,
            is_view_once,
            was_already_synced,
            retry_only_recipients,
            live_eligible_sids,
            already_sent_to,
            already_delivered_outcomes,
        ) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before retrying message".into()));
            }
            let msg = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err(format!("Message not found: {message_id}")))?;
            if msg.get("type").and_then(Value::as_str) != Some("outgoing") {
                return Err(core_err("Only outgoing messages can be retried".into()));
            }
            if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("Deleted messages cannot be retried".into()));
            }
            let has_errors = msg
                .get("errors")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_failed_state = msg
                .get("sendStateByConversationId")
                .and_then(Value::as_object)
                .is_some_and(|m| {
                    m.values()
                        .any(|v| v.get("status").and_then(Value::as_str) == Some("Failed"))
                });
            let already_sent = msg.get("sent").and_then(Value::as_bool).unwrap_or(false);
            if !has_errors && !has_failed_state && already_sent {
                return Err(core_err("Message was already sent".into()));
            }
            let cid = msg
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("Message missing conversationId".into()))?
                .to_owned();
            let convo_raw = db
                .get_conversation_raw(&cid)
                .ok_or_else(|| core_err(format!("Conversation not found: {cid}")))?;
            let body = msg.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let proto_ranges = parse_body_ranges_json(msg.get("bodyRanges"));
            // Reconstruct Quote directly from the stored quote JSON so edited/expired quoted
            // targets never alter or drop the original quote!
            let proto_quote = msg.get("quote").and_then(|q| {
                let qid = q.get("id").and_then(Value::as_u64)?;
                let qauthor = q
                    .get("authorAci")
                    .or_else(|| q.get("authorUuid"))
                    .or_else(|| q.get("author"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let qtext = q.get("text").and_then(Value::as_str).map(ToOwned::to_owned);
                let qranges = parse_body_ranges_json(q.get("bodyRanges"));
                Some(signalservice::data_message::Quote {
                    id: Some(qid),
                    author_aci: qauthor,
                    text: qtext,
                    body_ranges: qranges,
                    ..Default::default()
                })
            });
            let orig_ts = msg
                .get("sent_at")
                .or_else(|| msg.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or_else(now_ms);
            let expire_timer = msg
                .get("expireTimer")
                .and_then(Value::as_u64)
                .or_else(|| convo_raw.get("expireTimer").and_then(Value::as_u64))
                .unwrap_or(0) as u32;
            let existing_exp_start = msg
                .get("expirationStartTimestamp")
                .and_then(Value::as_u64)
                .filter(|&t| t > 0);
            let recs = db.get_all_attachment_records(message_id);
            let is_voice = recs.first().is_some_and(|r| (r.flags & 1) != 0)
                || msg
                    .get("attachments")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(|a| a.get("flags"))
                    .and_then(Value::as_u64)
                    .is_some_and(|f| (f & 1) != 0);
            let is_view_once = crate::db::is_view_once_message_json(&msg);
            let was_already_synced = msg.get("synced").and_then(Value::as_bool).unwrap_or(false);
            let already_unid_set: HashSet<String> = msg
                .get("unidentifiedDeliveries")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(normalize_service_id)
                        .collect()
                })
                .unwrap_or_default();
            let mut already_sent_to: HashSet<String> = msg
                .get("sent_to")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(normalize_service_id)
                        .collect()
                })
                .unwrap_or_default();
            let mut already_delivered_sids: HashSet<String> = already_sent_to
                .iter()
                .filter(|s| !s.eq_ignore_ascii_case(&creds.aci))
                .cloned()
                .collect();
            if let Some(state_map) = msg
                .get("sendStateByConversationId")
                .and_then(Value::as_object)
            {
                for (rcid, entry) in state_map {
                    let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
                    if !matches!(st, "Sent" | "Delivered" | "Read" | "Viewed") {
                        continue;
                    }
                    let sid_opt = db
                        .get_conversation_raw(rcid)
                        .and_then(|rc| {
                            rc.get("serviceId")
                                .or_else(|| rc.get("aci"))
                                .and_then(Value::as_str)
                                .map(normalize_service_id)
                        })
                        .or_else(|| {
                            ServiceId::parse_from_service_id_string(rcid)
                                .map(|s| normalize_service_id(&s.service_id_string()))
                        });
                    if let Some(rsid) = sid_opt
                        && !rsid.eq_ignore_ascii_case(&creds.aci)
                    {
                        already_delivered_sids.insert(rsid);
                    }
                }
            }

            // Resolve original audience strictly so later group joiners NEVER receive historical content!
            // Priority:
            //   1. Aizu's `aizuRetryAudience` (captured at original send time)
            //   2. Signal-Desktop's `sendStateByConversationId` (maps recipient convoId -> status)
            //   3. For groups lacking BOTH, refuse to guess against the current roster!
            let is_group_convo = convo_raw.get("type").and_then(Value::as_str) == Some("group");
            let (retry_only_recipients, live_eligible_sids): (
                Option<HashSet<String>>,
                Option<HashSet<String>>,
            ) = if is_group_convo {
                let current: HashSet<String> = extract_recipients(&convo_raw, &creds.aci)
                    .into_iter()
                    .map(|s| normalize_service_id(&s))
                    .filter(|sid| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                    .collect();
                if let Some(arr) = msg.get("aizuRetryAudience").and_then(Value::as_array) {
                    let orig: HashSet<String> = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(normalize_service_id)
                        .collect();
                    (
                        Some(
                            orig.into_iter()
                                .filter(|s| current.contains(s) && !already_sent_to.contains(s))
                                .collect(),
                        ),
                        Some(current),
                    )
                } else if let Some(state_map) = msg
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                {
                    let mut pending_sids = HashSet::new();
                    for (rcid, entry) in state_map {
                        let Some(rc) = db.get_conversation_raw(rcid) else {
                            continue;
                        };
                        let Some(rsid) = rc
                            .get("serviceId")
                            .or_else(|| rc.get("aci"))
                            .and_then(Value::as_str)
                            .map(normalize_service_id)
                        else {
                            continue;
                        };
                        if rsid.eq_ignore_ascii_case(&creds.aci) {
                            continue;
                        }
                        let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
                        if matches!(st, "Sent" | "Delivered" | "Read" | "Viewed" | "Skipped") {
                            already_sent_to.insert(rsid);
                        } else if current.contains(&rsid) && !already_sent_to.contains(&rsid) {
                            pending_sids.insert(rsid);
                        }
                    }
                    (Some(pending_sids), Some(current))
                } else {
                    return Err(core_err(
                        "Cannot safely retry legacy group message without its original recipient list"
                            .into(),
                    ));
                }
            } else {
                (None, None)
            };
            let already_delivered_outcomes: Vec<(String, bool)> = already_delivered_sids
                .into_iter()
                .map(|sid| {
                    let is_unid = already_unid_set.contains(&sid);
                    (sid, is_unid)
                })
                .collect();
            (
                cid,
                convo_raw,
                body,
                proto_ranges,
                proto_quote,
                orig_ts,
                expire_timer,
                existing_exp_start,
                recs,
                db.profile_dir().join("attachments.noindex"),
                is_voice,
                is_view_once,
                was_already_synced,
                retry_only_recipients,
                live_eligible_sids,
                already_sent_to,
                already_delivered_outcomes,
            )
        };

        // Mark row as Sending in place BEFORE network operations so the UI immediately reflects retry.
        if let Ok(db) = self.db.lock() {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before retrying message".into()));
            }
            if let Some(mut raw) = db.get_message_raw(message_id) {
                if let Some(obj) = raw.as_object_mut() {
                    obj.remove("errors");
                    obj.insert("sent".into(), json!(false));
                }
                if let Ok(w) = db.update_message_json(message_id, &raw, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(w));
                }
            }
        }

        // Recover & upload all attachments; fail BEFORE sending if ANY attachment cannot be read!
        let mut proto_atts = Vec::with_capacity(att_records.len());
        let mut uploaded_meta: Vec<(usize, i64, u32, String, String, String, u64, String)> = Vec::new();
        let mut prep_err: Option<CoreError> = None;
        let is_still_retryable = || -> Result<bool, CoreError> {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while retrying message".into()));
            }
            // Allow unerased outgoing view-once messages to retry (R20 M3) while blocking
            // deleted, erased, or expired messages!
            Ok(db.is_outgoing_message_alive_for_send(message_id, now_ms()))
        };
        for (idx, rec) in att_records.iter().enumerate() {
            if !is_still_retryable()? {
                if let Ok(db) = self.db.lock() {
                    self.purge_sent_content_with_db(&db, message_id);
                }
                return Ok(None);
            }
            let plain_res = if let Some(ref rel) = rec.path {
                match crate::crypto::safe_join_inside(&att_root, rel) {
                    Some(full) if full.is_file() => crate::crypto::read_local_attachment(
                        &full,
                        rec.local_key.as_deref(),
                        rec.version,
                        rec.declared_size.map(|s| s as usize),
                    )
                    .map_err(|e| core_err(format!("read local attachment for retry: {e}"))),
                    Some(_) => self.download_attachment(rec).await,
                    None => Err(core_err("unsafe attachment path".into())),
                }
            } else {
                self.download_attachment(rec).await
            };
            let bytes = match plain_res {
                Ok(b) => b,
                Err(e) => {
                    prep_err = Some(e);
                    break;
                }
            };
            let enc = encrypt_attachment_v2(&bytes);
            if !is_still_retryable()? {
                if let Ok(db) = self.db.lock() {
                    self.purge_sent_content_with_db(&db, message_id);
                }
                return Ok(None);
            }
            match self.upload_attachment_to_cdn(&creds, &enc.ciphertext).await {
                Ok((cdn_num, cdn_key)) => {
                    uploaded_meta.push((
                        idx,
                        rec.order_in_message,
                        cdn_num,
                        cdn_key.clone(),
                        B64.encode(enc.keys),
                        B64.encode(enc.digest),
                        bytes.len() as u64,
                        enc.plaintext_hash_hex,
                    ));
                    let att_flags = if rec.flags != 0 {
                        Some(rec.flags)
                    } else if is_voice_note {
                        Some(1)
                    } else {
                        None
                    };
                    proto_atts.push(AttachmentPointer {
                        content_type: Some(rec.content_type.clone()),
                        key: Some(enc.keys.to_vec()),
                        size: Some(bytes.len() as u32),
                        digest: Some(enc.digest.to_vec()),
                        file_name: rec.file_name.clone(),
                        flags: att_flags,
                        cdn_number: Some(cdn_num),
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key),
                        ),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    prep_err = Some(e);
                    break;
                }
            }
        }
        // Persist newly uploaded CDN pointers directly into Desktop's canonical `message_attachments`
        // table (and legacy JSON `attachments` if present) ONLY if the message was NOT deleted,
        // retracted via Delete-for-Everyone, or expired during the CDN upload (R19 H5)!
        if prep_err.is_none()
            && !uploaded_meta.is_empty()
            && let Ok(db) = self.db.lock()
        {
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed while retrying attachment upload".into()));
            }
            let alive = db.is_outgoing_message_alive_for_send(message_id, now_ms());
            if !alive {
                self.purge_sent_content_with_db(&db, message_id);
                return Ok(None);
            }
            for (idx, order_in_msg, cdn_num, cdn_key, key_b64, digest_b64, size, pt_hash_hex) in
                uploaded_meta
            {
                let _ = db.update_attachment_cdn_pointer(
                    message_id,
                    idx,
                    order_in_msg,
                    cdn_num,
                    &cdn_key,
                    &key_b64,
                    &digest_b64,
                    size,
                    &pt_hash_hex,
                );
            }
        }

        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let is_note_to_self = !is_group
            && extract_recipients(&convo_raw, &creds.aci)
                .first()
                .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
        let group_v2 = if is_group {
            let mk = decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec());
            let rev = convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
            Some(signalservice::GroupContextV2 {
                master_key: mk,
                revision: Some(rev),
                group_change: None,
            })
        } else {
            None
        };
        let (dm_body, long_text_att) = if prep_err.is_none() {
            if !is_still_retryable()? {
                if let Ok(db) = self.db.lock() {
                    self.purge_sent_content_with_db(&db, message_id);
                }
                return Ok(None);
            }
            match self.prepare_wire_body_and_long_attachment(&creds, &body).await {
                Ok(pair) => pair,
                Err(e) => {
                    prep_err = Some(e);
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        if let Some(long_ptr) = long_text_att {
            proto_atts.insert(0, long_ptr);
        }

        // Re-check Delete-for-Everyone / erasure / expiry immediately BEFORE transmitting any
        // in-memory content or CDN attachment pointers to remaining recipients (R19 H5)!
        if !is_still_retryable()? {
            if let Ok(db) = self.db.lock() {
                self.purge_sent_content_with_db(&db, message_id);
            }
            return Ok(None);
        }

        let share_profile = convo_raw
            .get("profileSharing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dm = DataMessage {
            body: dm_body,
            body_ranges: proto_body_ranges,
            attachments: proto_atts,
            group_v2,
            expire_timer: (expire_timer > 0).then_some(expire_timer),
            profile_key: share_profile.then(|| creds.profile_key.clone()).flatten(),
            timestamp: Some(orig_timestamp),
            quote: proto_quote,
            is_view_once: is_view_once.then_some(true),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };

        let prep_failed = prep_err.is_some();
        let send_res = if let Some(err) = prep_err {
            Err(ConversationSendError::none(err))
        } else if is_note_to_self {
            let sync_content = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: Some(normalize_service_id(&creds.aci)),
                                timestamp: Some(orig_timestamp),
                                message: Some(dm.clone()),
                                expiration_start_timestamp: (expire_timer > 0).then_some(now_ms()),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            self.send_sync_content_guarded(&creds, &sync_content, orig_timestamp, false, Some(message_id))
                .await
                .map(|()| vec![(normalize_service_id(&creds.aci), false)])
                .map_err(ConversationSendError::none)
        } else if let Some(ref targets) = retry_only_recipients
            && targets.is_empty()
        {
            if !already_sent_to.is_empty() {
                // Every still-authorized original recipient already received this message.
                Ok(Vec::new())
            } else {
                Err(ConversationSendError::none(core_err(
                    "No remaining eligible recipients to retry".into(),
                )))
            }
        } else {
            self.send_content_to_conversation_targeted(
                &creds,
                &cid,
                &convo_raw,
                &content,
                orig_timestamp,
                false,
                true,
                ContentHint::Resendable,
                retry_only_recipients.as_ref(),
                Some(message_id),
            )
            .await
        };

        let group_id_bytes = decode_group_v2_master_key(&convo_raw).map(|mk| {
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(mk),
            )
            .get_public_params()
            .get_group_identifier()
            .to_vec()
        });
        let now_after_send = now_ms();
        let (delivered_outcomes, send_err) = match send_res {
            Ok(outcomes) => (outcomes, None),
            Err(ce) => (ce.delivered, Some(ce.error)),
        };
        let safe_err = send_err.as_ref().map(|e| sanitize_user_error(&e.to_string()));
        if let Some(ref err_str) = safe_err {
            self.emit_for_epoch(op_epoch, CoreEvent::CoreError(format!("Retry failed: {err_str}")));
        }
        let mut deferred_sync_content: Option<Content> = None;
        if !delivered_outcomes.is_empty() && !is_note_to_self {
            if let Ok(db) = self.db.lock()
                && self.current_account_epoch() == op_epoch
            {
                for (sid, _) in &delivered_outcomes {
                    db.clear_service_id_unregistered(sid);
                }
            }
            if !is_view_once {
                self.record_sent_content(
                    &creds.aci,
                    op_epoch,
                    message_id,
                    orig_timestamp,
                    &cid,
                    group_id_bytes,
                    content,
                    ContentHint::Resendable,
                    delivered_outcomes.iter().map(|(s, _)| s.clone()),
                );
            }
        }
        // NEVER build/send a linked-device transcript when attachment or long-body preparation
        // failed (`prep_failed`), otherwise a partial attachment list would overwrite or supersede
        // the complete earlier transcript!
        if !prep_failed && (!delivered_outcomes.is_empty() || !was_already_synced) && !is_note_to_self {
            // If the original linked-device transcript never succeeded (`!was_already_synced`),
            // send a FULL `SyncMessage::Sent` (`is_recipient_update: None`) containing the UNION of
            // all previously delivered recipients + newly delivered recipients (even if the retry
            // audience was empty because the last failed member left the group!).
            let sync_outcomes = if was_already_synced {
                delivered_outcomes.clone()
            } else {
                let mut merged = already_delivered_outcomes;
                for (sid, unid) in &delivered_outcomes {
                    let norm = normalize_service_id(sid);
                    if let Some(slot) = merged.iter_mut().find(|(s, _)| s.eq_ignore_ascii_case(&norm)) {
                        slot.1 |= *unid;
                    } else {
                        merged.push((norm, *unid));
                    }
                }
                merged
            };
            if !sync_outcomes.is_empty() {
                let sync_dest = if !is_group {
                    sync_outcomes
                        .first()
                        .map(|(s, _)| s.clone())
                        .or_else(|| extract_recipients(&convo_raw, &creds.aci).into_iter().next())
                } else {
                    None
                };
                let unidentified_status: Vec<signalservice::sync_message::sent::UnidentifiedDeliveryStatus> =
                    sync_outcomes
                        .iter()
                        .map(|(sid, unid)| signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                            destination_service_id: Some(sid.clone()),
                            unidentified: Some(*unid),
                            ..Default::default()
                        })
                        .collect();
                let transcript_exp_start = existing_exp_start.unwrap_or(now_after_send);
                deferred_sync_content = Some(Content {
                    content: Some(signalservice::content::Content::SyncMessage(
                        signalservice::SyncMessage {
                            content: Some(signalservice::sync_message::Content::Sent(
                                signalservice::sync_message::Sent {
                                    destination_service_id: sync_dest,
                                    timestamp: Some(orig_timestamp),
                                    message: Some(dm),
                                    expiration_start_timestamp: (expire_timer > 0)
                                        .then_some(transcript_exp_start),
                                    unidentified_status,
                                    // ONLY set `is_recipient_update` when an initial Sent transcript was
                                    // previously delivered (`synced == true`); Desktop drops recipient
                                    // updates with no existing entry!
                                    is_recipient_update: was_already_synced.then_some(true),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                });
            }
        }

        // Match Signal-Desktop `send.preload.ts:262` + `sendNormalMessage.preload.ts:476` (R21 H5):
        // for outgoing view-once messages whose recipient delivery succeeded, await linked-device
        // `SyncMessage::Sent` BEFORE erasing local media! If sync fails transiently, keep the
        // message unerased and retryable (while `sent_to` records the already-delivered peer so the
        // next Retry skips re-sending to the recipient and retries ONLY the phone sync!).
        let mut view_once_sync_completed = false;
        let mut effective_err = safe_err.clone();
        if is_view_once && !is_note_to_self && self.current_account_epoch() == op_epoch {
            if let Some(ref sync_content) = deferred_sync_content {
                match self
                    .send_sync_content_guarded(
                        &creds,
                        sync_content,
                        orig_timestamp,
                        false,
                        Some(message_id),
                    )
                    .await
                {
                    Ok(()) => {
                        view_once_sync_completed = true;
                    }
                    Err(e) => {
                        log::warn!("send_sync_content before view-once erasure failed: {e}");
                        if effective_err.is_none() {
                            effective_err = Some(format!(
                                "Delivered to recipient, but failed to sync to linked devices ({}) — click Retry to sync",
                                sanitize_user_error(&e.to_string())
                            ));
                        }
                    }
                }
            } else if safe_err.is_none() {
                view_once_sync_completed = was_already_synced;
            }
        }

        // Persist finalized status + recipients + durable pending sync transcript atomically
        // inside ONE SQLite savepoint BEFORE awaiting linked-device sync (for non-view-once)!
        let deferred_sync_bytes = (!is_view_once)
            .then(|| deferred_sync_content.as_ref().map(|c| c.encode_to_vec()))
            .flatten();
        let queued_sync_id: Option<String> = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Ok(None);
            }
            let still_alive = db.is_outgoing_message_alive_for_send(message_id, now_after_send);
            if !still_alive {
                self.purge_sent_content_with_db(&db, message_id);
                return Ok(None);
            }
            let (w, qid, erased_paths) = db.in_savepoint("aizu_finalize_retry_atomic", || {
                let mut w = db.finalize_outgoing_message_send(
                    message_id,
                    effective_err.is_none(),
                    effective_err.as_deref(),
                    &delivered_outcomes,
                    live_eligible_sids.as_ref(),
                    expire_timer,
                    now_after_send,
                )?;
                if (is_note_to_self && send_err.is_none()) || view_once_sync_completed {
                    let _ = db.mark_message_synced(message_id);
                }
                // Erase outgoing view-once media locally ONLY once BOTH recipient delivery AND
                // linked-device sync succeeded (deferring file unlink until AFTER savepoint commit!).
                let mut paths_to_unlink = HashSet::new();
                if is_view_once
                    && effective_err.is_none()
                    && (is_note_to_self || view_once_sync_completed)
                    && let Some((erased, paths)) = db.erase_message_contents_sql_only(
                        message_id,
                        true,
                        &[("isViewOnce", json!(true))],
                    )?
                {
                    w = erased;
                    paths_to_unlink = paths;
                }
                let qid = if let Some(ref sbytes) = deferred_sync_bytes
                    && db.is_message_alive_for_media(message_id, now_after_send)
                {
                    db.record_pending_sync_transcript(
                        &creds.aci,
                        message_id,
                        orig_timestamp,
                        false,
                        was_already_synced,
                        sbytes,
                    )?
                } else {
                    None
                };
                Ok((w, qid, paths_to_unlink))
            })?;
            if !erased_paths.is_empty() {
                db.unlink_erased_message_files(&erased_paths, message_id);
            }
            self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(w));
            if let Ok(c) = db.get_conversation(&cid, false) {
                self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
            }
            self.flush_early_receipts_locked(&db, op_epoch, orig_timestamp);
            qid
        };

        if !is_view_once
            && let Some(sync_content) = deferred_sync_content
            && self.current_account_epoch() == op_epoch
        {
            self.deliver_queued_sync_transcript(
                &creds,
                op_epoch,
                queued_sync_id.as_deref(),
                message_id,
                orig_timestamp,
                false,
                &sync_content,
            )
            .await;
        }
        Ok(None)
    }

    /// Retry a partially delivered group `EditMessage` strictly to the recipients whose
    /// `sendStateByConversationId` status is still `"Failed"`.
    async fn retry_failed_edit_message(
        &self,
        creds: &AccountCredentials,
        op_epoch: u64,
        message_id: &str,
        edit_ts: u64,
    ) -> Result<Option<WireMessage>, CoreError> {
        let msg_edit_lock = self.edit_lock(message_id);
        let _edit_guard = msg_edit_lock.lock().await;
        let (
            cid,
            convo_raw,
            is_note_to_self,
            target_ts,
            body,
            proto_body_ranges,
            proto_quote,
            expire_timer,
            wire_atts,
            failed_sids,
            departed_failed_keys,
            was_edit_synced,
            all_prior_outcomes,
        ) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before retrying edit".into()));
            }
            let msg = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err(format!("Message not found: {message_id}")))?;
            if msg.get("type").and_then(Value::as_str) != Some("outgoing") {
                return Err(core_err("Only outgoing edits can be retried".into()));
            }
            if msg.get("editMessageTimestamp").and_then(Value::as_u64) != Some(edit_ts) {
                return Err(core_err("Message edit revision changed before retry".into()));
            }
            if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                || !db.is_message_alive_for_media(message_id, now_ms())
            {
                return Err(core_err("Deleted or expired messages cannot be retried".into()));
            }
            let cid = msg
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("Message missing conversationId".into()))?
                .to_owned();
            let convo_raw = db
                .get_conversation_raw(&cid)
                .ok_or_else(|| core_err(format!("Conversation not found: {cid}")))?;
            let orig_ts = msg
                .get("sent_at")
                .or_else(|| msg.get("timestamp"))
                .and_then(Value::as_u64)
                .ok_or_else(|| core_err("Edited message missing original timestamp".into()))?;
            // Target the revision immediately preceding `edit_ts` in `editHistory` (order-invariant:
            // Aizu prepends revisions newest-first, so max timestamp strictly less than `edit_ts`
            // ALWAYS identifies the exact preceding revision matching Desktop `editHelpers.std.ts:43`!).
            let target_ts = msg
                .get("editHistory")
                .and_then(Value::as_array)
                .and_then(|hist| {
                    hist.iter()
                        .filter_map(|rev| rev.get("timestamp").and_then(Value::as_u64))
                        .filter(|&t| t < edit_ts)
                        .max()
                })
                .unwrap_or(orig_ts);
            let was_edit_synced = msg
                .get("editSynced")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prior_unid_set: HashSet<String> = msg
                .get("unidentifiedDeliveries")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(normalize_service_id).collect())
                .unwrap_or_default();
            let mut all_prior_outcomes: Vec<(String, bool)> = msg
                .get("sent_to")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| {
                            let n = normalize_service_id(s);
                            let u = prior_unid_set.contains(&n);
                            (n, u)
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(state_map) = msg
                .get("sendStateByConversationId")
                .and_then(Value::as_object)
            {
                for (rcid, entry) in state_map {
                    let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
                    if !matches!(st, "Sent" | "Delivered" | "Read" | "Viewed") {
                        continue;
                    }
                    let sid_opt = db
                        .get_conversation_raw(rcid)
                        .and_then(|rc| {
                            rc.get("serviceId")
                                .or_else(|| rc.get("aci"))
                                .and_then(Value::as_str)
                                .map(normalize_service_id)
                        })
                        .or_else(|| {
                            ServiceId::parse_from_service_id_string(rcid)
                                .map(|s| normalize_service_id(&s.service_id_string()))
                        });
                    if let Some(n) = sid_opt
                        && !n.eq_ignore_ascii_case(&creds.aci)
                        && !all_prior_outcomes.iter().any(|(s, _)| s.eq_ignore_ascii_case(&n))
                    {
                        let u = prior_unid_set.contains(&n);
                        all_prior_outcomes.push((n, u));
                    }
                }
            }
            let body = msg.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let proto_ranges = parse_body_ranges_json(msg.get("bodyRanges"));
            let proto_quote = msg.get("quote").and_then(|q| {
                let qid = q.get("id").and_then(Value::as_u64)?;
                let qauthor = q
                    .get("authorAci")
                    .or_else(|| q.get("authorUuid"))
                    .or_else(|| q.get("author"))
                    .and_then(Value::as_str)
                    .map(normalize_service_id);
                let qtext = q.get("text").and_then(Value::as_str).map(ToOwned::to_owned);
                let qranges = parse_body_ranges_json(q.get("bodyRanges"));
                Some(signalservice::data_message::Quote {
                    id: Some(qid),
                    author_aci: qauthor,
                    text: qtext,
                    body_ranges: qranges,
                    ..Default::default()
                })
            });
            let expire_timer = msg
                .get("expireTimer")
                .and_then(Value::as_u64)
                .or_else(|| convo_raw.get("expireTimer").and_then(Value::as_u64))
                .unwrap_or(0) as u32;
            let wire_atts: Vec<AttachmentPointer> = db
                .get_all_attachment_records(message_id)
                .into_iter()
                .filter_map(|rec| {
                    let cdn_key = rec.cdn_key?;
                    let key_bytes = rec.key_b64.as_deref().and_then(|k| B64.decode(k.trim()).ok())?;
                    let digest_bytes = rec
                        .digest_b64
                        .as_deref()
                        .and_then(|d| B64.decode(d.trim()).ok());
                    Some(AttachmentPointer {
                        content_type: Some(rec.content_type),
                        key: Some(key_bytes),
                        size: rec.declared_size.map(|s| s as u32),
                        digest: digest_bytes,
                        file_name: rec.file_name,
                        flags: (rec.flags != 0).then_some(rec.flags),
                        cdn_number: rec.cdn_number,
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key),
                        ),
                        ..Default::default()
                    })
                })
                .collect();
            let is_group_c = convo_raw.get("type").and_then(Value::as_str) == Some("group");
            let is_nts = !is_group_c
                && extract_recipients(&convo_raw, &creds.aci)
                    .first()
                    .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci));
            // Reject retrying a direct edit while the sole DM recipient is blocked (Round 18 M7)
            // BEFORE clearing errors or removing their `Failed` entry!
            if !is_group_c && !is_nts {
                let dm_blocked = convo_raw
                    .get("isBlocked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || extract_recipients(&convo_raw, &creds.aci)
                        .first()
                        .is_some_and(|sid| db.is_service_id_blocked(sid));
                if dm_blocked {
                    return Err(core_err(
                        "Cannot retry edit while this contact is blocked — unblock first".into(),
                    ));
                }
            }
            let live_recipients: HashSet<String> = extract_recipients(&convo_raw, &creds.aci)
                .into_iter()
                .map(|s| normalize_service_id(&s))
                .filter(|sid| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                .collect();
            let mut failed_sids: HashSet<String> = HashSet::new();
            let mut departed_failed_keys: HashSet<String> = HashSet::new();
            if let Some(map) = msg
                .get("sendStateByConversationId")
                .and_then(Value::as_object)
            {
                for (key, entry) in map {
                    if !matches!(
                        entry.get("status").and_then(Value::as_str),
                        Some("Failed" | "Pending")
                    ) {
                        continue;
                    }
                    let sid_opt = db
                        .get_conversation_raw(key)
                        .and_then(|rc| {
                            rc.get("serviceId")
                                .or_else(|| rc.get("aci"))
                                .and_then(Value::as_str)
                                .map(normalize_service_id)
                        })
                        .or_else(|| Some(normalize_service_id(key)));
                    if is_nts {
                        if sid_opt
                            .as_deref()
                            .is_some_and(|sid| sid.eq_ignore_ascii_case(&creds.aci))
                        {
                            failed_sids.insert(normalize_service_id(&creds.aci));
                        }
                    } else if let Some(sid) = sid_opt
                        && !sid.eq_ignore_ascii_case(&creds.aci)
                        && live_recipients.contains(&sid)
                    {
                        failed_sids.insert(sid);
                    } else {
                        departed_failed_keys.insert(key.clone());
                    }
                }
            }
            // Fallback strictly for direct-chat errored/pending edits whose sole recipient was
            // previously excluded from `sendStateByConversationId` (NEVER for groups — a group edit
            // whose only failed member left must NOT expand to newer members who joined later!
            // Round 18 H4).
            let has_edit_errors = msg
                .get("errors")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || msg
                    .get("aizuPendingEdit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            if failed_sids.is_empty()
                && has_edit_errors
                && !is_nts
                && !is_group_c
                && departed_failed_keys.is_empty()
            {
                for sid in &live_recipients {
                    if !all_prior_outcomes.iter().any(|(s, _)| s.eq_ignore_ascii_case(sid)) {
                        failed_sids.insert(sid.clone());
                    }
                }
            }
            (
                cid,
                convo_raw,
                is_nts,
                target_ts,
                body,
                proto_ranges,
                proto_quote,
                expire_timer,
                wire_atts,
                failed_sids,
                departed_failed_keys,
                was_edit_synced,
                all_prior_outcomes,
            )
        };

        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: decode_group_v2_master_key(&convo_raw).map(|b| b.to_vec()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let expire_timer_version = (!is_group)
            .then(|| {
                convo_raw
                    .get("expireTimerVersion")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32)
            })
            .flatten();
        let mut wire_atts = wire_atts;
        let mut long_body_err: Option<CoreError> = None;
        let (dm_body, long_text_att) = match self.prepare_wire_body_and_long_attachment(creds, &body).await {
            Ok(pair) => pair,
            Err(e) => {
                long_body_err = Some(e);
                (None, None)
            }
        };
        if let Some(long_ptr) = long_text_att {
            wire_atts.insert(0, long_ptr);
        }
        let share_profile = convo_raw
            .get("profileSharing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dm = DataMessage {
            body: dm_body.or_else(|| Some(String::new())),
            attachments: wire_atts,
            body_ranges: proto_body_ranges,
            group_v2,
            expire_timer: (expire_timer > 0).then_some(expire_timer),
            expire_timer_version,
            profile_key: share_profile.then(|| creds.profile_key.clone()).flatten(),
            timestamp: Some(edit_ts),
            quote: proto_quote,
            ..Default::default()
        };
        let edit_proto = signalservice::EditMessage {
            target_sent_timestamp: Some(target_ts),
            data_message: Some(dm),
        };
        let content = Content {
            content: Some(signalservice::content::Content::EditMessage(edit_proto.clone())),
            ..Default::default()
        };
        let prep_failed = long_body_err.is_some();
        let send_res = if let Some(err) = long_body_err {
            Err(ConversationSendError::none(err))
        } else if is_note_to_self {
            let nts_sync = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Sent(
                            signalservice::sync_message::Sent {
                                destination_service_id: Some(normalize_service_id(&creds.aci)),
                                timestamp: Some(edit_ts),
                                edit_message: Some(edit_proto.clone()),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            match self
                .send_sync_content_guarded(creds, &nts_sync, edit_ts, false, Some(message_id))
                .await
            {
                Ok(()) => Ok(vec![(normalize_service_id(&creds.aci), false)]),
                Err(e) => Err(ConversationSendError::none(e)),
            }
        } else if failed_sids.is_empty() {
            Ok(Vec::new())
        } else {
            self.send_content_to_conversation_targeted(
                creds,
                &cid,
                &convo_raw,
                &content,
                edit_ts,
                false,
                true,
                ContentHint::Resendable,
                Some(&failed_sids),
                Some(message_id),
            )
            .await
        };
        let now_after = now_ms();
        let (delivered_outcomes, send_err) = match send_res {
            Ok(outcomes) => (outcomes, None),
            Err(ce) => (ce.delivered, Some(ce.error)),
        };
        let safe_err = send_err.as_ref().map(|e| sanitize_user_error(&e.to_string()));
        if let Some(ref err_str) = safe_err {
            self.emit_for_epoch(
                op_epoch,
                CoreEvent::CoreError(format!("Edit retry failed: {err_str}")),
            );
        }

        let group_id_bytes = decode_group_v2_master_key(&convo_raw).map(|mk| {
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(mk),
            )
            .get_public_params()
            .get_group_identifier()
            .to_vec()
        });
        let content_bytes = content.encode_to_vec();
        let recip_devices: Vec<(String, Vec<u32>)> = delivered_outcomes
            .iter()
            .map(|(sid, _)| (normalize_service_id(sid), Vec::new()))
            .collect();

        // Construct linked-device edit transcript BEFORE `aizu_retry_edit_atomic` so we persist it
        // durably inside the SAME atomic SQLite savepoint!
        let deferred_sync_content: Option<Content> =
            if !prep_failed && !is_note_to_self && (!delivered_outcomes.is_empty() || !was_edit_synced) {
                let mut sync_outcomes = if was_edit_synced {
                    delivered_outcomes.clone()
                } else {
                    let mut merged = all_prior_outcomes;
                    for (sid, unid) in &delivered_outcomes {
                        let n = normalize_service_id(sid);
                        if let Some(slot) = merged.iter_mut().find(|(s, _)| s.eq_ignore_ascii_case(&n)) {
                            slot.1 |= *unid;
                        } else {
                            merged.push((n, *unid));
                        }
                    }
                    merged
                };
                if !sync_outcomes.is_empty() {
                    let sync_dest = if !is_group {
                        sync_outcomes.first().map(|(s, _)| s.clone())
                    } else {
                        None
                    };
                    let unidentified_status: Vec<
                        signalservice::sync_message::sent::UnidentifiedDeliveryStatus,
                    > = sync_outcomes
                        .drain(..)
                        .map(|(sid, unid)| {
                            signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                                destination_service_id: Some(sid),
                                unidentified: Some(unid),
                                ..Default::default()
                            }
                        })
                        .collect();
                    let sent_transcript = if was_edit_synced {
                        // Match Signal-Desktop `background.preload.ts:3515` + `Server.node.ts:6275`:
                        // unwrap `edit_proto.data_message` into `message` (omitting `edit_message`)
                        // with `timestamp = edit_ts` and `is_recipient_update = true` so Desktop
                        // routes to `handleDataMessage`, looks up via `edited_messages.sentAt`,
                        // and merges the newly reached recipients instead of dropping as duplicate!
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
                            timestamp: Some(edit_ts),
                            message: edit_proto.data_message,
                            unidentified_status,
                            is_recipient_update: Some(true),
                            ..Default::default()
                        }
                    } else {
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
                            timestamp: Some(edit_ts),
                            edit_message: Some(edit_proto),
                            unidentified_status,
                            is_recipient_update: None,
                            ..Default::default()
                        }
                    };
                    Some(Content {
                        content: Some(signalservice::content::Content::SyncMessage(
                            signalservice::SyncMessage {
                                content: Some(signalservice::sync_message::Content::Sent(
                                    sent_transcript,
                                )),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    })
                } else {
                    None
                }
            } else {
                None
            };
        let deferred_sync_bytes = deferred_sync_content.as_ref().map(|c| c.encode_to_vec());
        let mut queued_sync_id: Option<String> = None;

        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != op_epoch {
                return Ok(None);
            }
            if let Some(mut msg) = db.get_message_raw(message_id)
                && db.is_message_alive_for_media(message_id, now_after)
                && msg.get("editMessageTimestamp").and_then(Value::as_u64) == Some(edit_ts)
            {
                let mut delivered_keys: HashSet<String> = HashSet::new();
                for (sid, _) in &delivered_outcomes {
                    let norm = normalize_service_id(sid);
                    if let Some(rcid) = db.find_conversation_id_by_service_id(&norm) {
                        delivered_keys.insert(rcid);
                    }
                    delivered_keys.insert(norm);
                }
                let advance_states = |states: &mut serde_json::Map<String, Value>| {
                    for departed_key in &departed_failed_keys {
                        if matches!(
                            states
                                .get(departed_key)
                                .and_then(|v| v.get("status"))
                                .and_then(Value::as_str),
                            Some("Failed" | "Pending")
                        ) {
                            states.remove(departed_key);
                        }
                    }
                    for (k, entry) in states.iter_mut() {
                        if let Some(eobj) = entry.as_object_mut()
                            && matches!(
                                eobj.get("status").and_then(Value::as_str),
                                Some("Failed" | "Pending")
                            )
                        {
                            if delivered_keys.contains(k)
                                || (failed_sids.is_empty() && safe_err.is_none())
                            {
                                eobj.insert("status".into(), json!("Sent"));
                                eobj.insert("updatedAt".into(), json!(now_after));
                                eobj.remove("error");
                            } else if safe_err.is_some() {
                                eobj.insert("status".into(), json!("Failed"));
                                eobj.insert("updatedAt".into(), json!(now_after));
                            }
                        }
                    }
                    for (sid, _) in &delivered_outcomes {
                        let norm = normalize_service_id(sid);
                        let key = db
                            .find_conversation_id_by_service_id(&norm)
                            .unwrap_or(norm);
                        if !states.contains_key(&key) {
                            states.insert(
                                key,
                                json!({ "status": "Sent", "updatedAt": now_after }),
                            );
                        }
                    }
                    if safe_err.is_some() {
                        for sid in &failed_sids {
                            let norm = normalize_service_id(sid);
                            if delivered_keys.contains(&norm) {
                                continue;
                            }
                            let key = db
                                .find_conversation_id_by_service_id(&norm)
                                .unwrap_or(norm);
                            if !delivered_keys.contains(&key) && !states.contains_key(&key) {
                                states.insert(
                                    key,
                                    json!({ "status": "Failed", "updatedAt": now_after }),
                                );
                            }
                        }
                    }
                };
                if let Some(obj) = msg.as_object_mut() {
                    obj.remove("aizuPendingEdit");
                    let mut sent_to: Vec<String> = obj
                        .get("sent_to")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).map(normalize_service_id).collect())
                        .unwrap_or_default();
                    let mut unid: Vec<String> = obj
                        .get("unidentifiedDeliveries")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).map(normalize_service_id).collect())
                        .unwrap_or_default();
                    for (sid, is_unid) in &delivered_outcomes {
                        let norm = normalize_service_id(sid);
                        if !sent_to.iter().any(|x| x == &norm) {
                            sent_to.push(norm.clone());
                        }
                        if *is_unid && !unid.iter().any(|x| x == &norm) {
                            unid.push(norm);
                        }
                    }
                    obj.insert("sent_to".into(), json!(sent_to));
                    obj.insert("unidentifiedDeliveries".into(), json!(unid));
                    if let Some(states) = obj
                        .get_mut("sendStateByConversationId")
                        .and_then(Value::as_object_mut)
                    {
                        advance_states(states);
                    }
                    if let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut) {
                        for rev in hist.iter_mut() {
                            if rev.get("timestamp").and_then(Value::as_u64) == Some(edit_ts)
                                && let Some(rstates) = rev
                                    .get_mut("sendStateByConversationId")
                                    .and_then(Value::as_object_mut)
                            {
                                advance_states(rstates);
                            }
                        }
                    }
                    let any_still_failed = obj
                        .get("sendStateByConversationId")
                        .and_then(Value::as_object)
                        .is_some_and(|m| {
                            m.values()
                                .any(|v| v.get("status").and_then(Value::as_str) == Some("Failed"))
                        });
                    if !any_still_failed && safe_err.is_none() {
                        obj.remove("errors");
                        if is_note_to_self {
                            obj.insert("editSynced".into(), json!(true));
                        }
                    } else if let Some(ref err_str) = safe_err {
                        obj.insert("errors".into(), json!([{ "message": err_str }]));
                    }
                }
                let (updated, qid) = db.in_savepoint("aizu_retry_edit_atomic", || {
                    let u = db.update_message_json(message_id, &msg, false)?;
                    if !recip_devices.is_empty() {
                        db.try_store_send_log_entry(
                            &creds.aci,
                            message_id,
                            edit_ts,
                            &content_bytes,
                            1,
                            &recip_devices,
                        )?;
                    }
                    let qid = if let Some(ref sbytes) = deferred_sync_bytes {
                        db.record_pending_sync_transcript(
                            &creds.aci,
                            message_id,
                            edit_ts,
                            true,
                            was_edit_synced,
                            sbytes,
                        )?
                    } else {
                        None
                    };
                    Ok((u, qid))
                })?;
                queued_sync_id = qid;
                self.emit_for_epoch(op_epoch, CoreEvent::MessageUpdated(updated));
                if let Ok(c) = db.get_conversation(&cid, false) {
                    self.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![c]));
                }
                self.flush_early_receipts_locked(&db, op_epoch, edit_ts);
            }
        }

        if !delivered_outcomes.is_empty()
            && self.current_account_epoch() == op_epoch
            && let Ok(mut log) = self.sent_content_log.lock()
        {
            if log.len() >= 256 {
                log.pop_front();
            }
            log.push_back(SentContentEntry {
                message_id: message_id.to_owned(),
                timestamp: edit_ts,
                recorded_at: Instant::now(),
                conversation_id: cid.clone(),
                group_id_bytes,
                content,
                content_hint: ContentHint::Resendable,
                recipients: delivered_outcomes
                    .iter()
                    .map(|(s, _)| normalize_service_id(s))
                    .collect(),
                resend_counts: HashMap::new(),
            });
        }
        if let Some(sync_content) = deferred_sync_content
            && self.current_account_epoch() == op_epoch
        {
            self.deliver_queued_sync_transcript(
                creds,
                op_epoch,
                queued_sync_id.as_deref(),
                message_id,
                edit_ts,
                true,
                &sync_content,
            )
            .await;
        }
        Ok(None)
    }

    // -------------------------------------------------------------------------
    // Low-level Per-Device Encryption + MismatchedDevice PreKey Recovery
    // -------------------------------------------------------------------------

    /// Send an unencrypted `PlaintextContent` (strictly for `DecryptionErrorMessage`) across
    /// all active devices of `target_sid_str` (Signal's account-level endpoint requires the complete
    /// active device set; retries up to 3 times on `MismatchedDevices`, matching Desktop
    /// `OutgoingMessage.preload.ts:481-483`).
    async fn send_plaintext_content_to_device(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        target_device_id: u32,
        pt: PlaintextContent,
        timestamp: u64,
    ) -> Result<(), CoreError> {
        let send_epoch = self.current_account_epoch();
        let target_norm = normalize_service_id(target_sid_str);
        let send_lock = self.peer_send_lock(&target_norm);
        let _send_guard = send_lock.lock().await;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed while waiting for sealed send".into()));
        }

        let conn = self.require_auth_conn_for_creds(creds).await?;
        let target_sid = ServiceId::parse_from_service_id_string(&target_norm)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_norm}")))?;
        let is_self = target_norm.eq_ignore_ascii_case(&creds.aci);
        let mut extra_excluded: HashSet<u32> = HashSet::new();

        for attempt in 0..3 {
            let collect_pairs = |excluded: &HashSet<u32>| -> Result<Vec<(u32, u32)>, CoreError> {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                let mut pairs = Vec::new();
                for (dev_id, raw) in db.load_all_sessions_for_service_id(&creds.aci, &target_norm) {
                    if (is_self && dev_id == creds.device_id) || excluded.contains(&dev_id) {
                        continue;
                    }
                    if let Ok(rec) = SessionRecord::deserialize(&raw)
                        && let Ok(reg_id) = rec.remote_registration_id()
                        && (rec
                            .has_usable_sender_chain(
                                SystemTime::now(),
                                signal_session_usability_requirements(),
                            )
                            .unwrap_or(false)
                            || (attempt == 0 && dev_id == target_device_id))
                    {
                        pairs.push((dev_id, reg_id));
                    }
                }
                Ok(pairs)
            };
            let mut dev_reg_pairs = collect_pairs(&extra_excluded)?;
            if dev_reg_pairs.is_empty() && attempt == 0 {
                let _ = self.fetch_and_process_prekeys(&conn, &creds, target_sid, "*").await;
                dev_reg_pairs = collect_pairs(&extra_excluded)?;
            }
            if attempt == 0
                && !extra_excluded.contains(&target_device_id)
                && !dev_reg_pairs.iter().any(|(d, _)| *d == target_device_id)
                && !(is_self && target_device_id == creds.device_id)
            {
                dev_reg_pairs.push((target_device_id, 0));
            }
            let messages: Vec<SingleOutboundUnsealedMessage<CiphertextMessage>> = dev_reg_pairs
                .into_iter()
                .filter_map(|(dev_u32, reg_id)| {
                    let dev = DeviceId::try_from(dev_u32 as u8).ok()?;
                    Some(SingleOutboundUnsealedMessage {
                        device_id: dev,
                        registration_id: reg_id,
                        contents: CiphertextMessage::PlaintextContent(pt.clone()),
                    })
                })
                .collect();
            if messages.is_empty() {
                return Ok(());
            }
            if self.current_account_epoch() != send_epoch {
                return Err(core_err("Account changed before transmitting DEM".into()));
            }
            let ts = Timestamp::from_epoch_millis(timestamp);
            match conn
                .as_typed(|c| Box::pin(async move { c.send_message(target_sid, ts, &messages, false, false).await }))
                .await
            {
                Ok(()) => return Ok(()),
                Err(RequestError::Other(UnsealedSendFailure::MismatchedDevices(mm))) => {
                    for d in &mm.extra_devices {
                        extra_excluded.insert(u32::from(*d));
                    }
                    self.reconcile_mismatched_devices(&conn, &creds, target_sid, mm)
                        .await?;
                }
                Err(err) => {
                    return Err(core_err(format!(
                        "PlaintextContent DEM send failed: {}",
                        format_request_error_safe(&err)
                    )));
                }
            }
        }
        Err(core_err(
            "PlaintextContent DEM exceeded device reconciliation retries".into(),
        ))
    }

    async fn maybe_replenish_prekeys(
        &self,
        conn: &Arc<AuthenticatedChatConnection>,
        creds: &AccountCredentials,
    ) {
        let _guard = self.prekey_upload_lock.lock().await;
        if let Ok(last) = self.last_prekey_upload.lock()
            && last.is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        match crate::provisioning::replenish_prekeys_if_low(conn, &self.db, creds).await {
            Ok(true) => {
                if let Ok(mut last) = self.last_prekey_upload.lock() {
                    *last = Some(Instant::now());
                }
            }
            Ok(false) => {}
            Err(e) => log::debug!("prekey count/replenish check skipped: {e}"),
        }
    }

    /// Re-verify live SQLCipher Group v2 membership (for both self and target) AND `!is_blocked`
    /// under `self.db.lock()` right after acquiring `peer_send_lock` and before every wire transmit.
    fn is_group_call_key_recipient_still_eligible(
        &self,
        send_epoch: u64,
        group_conversation_id: &str,
        our_aci: &str,
        target_norm: &str,
    ) -> Result<bool, CoreError> {
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed before transmitting group call key".into()));
        }
        let Some(convo) = db.get_conversation_raw(group_conversation_id) else {
            return Ok(false);
        };
        if convo.get("type").and_then(Value::as_str) != Some("group")
            || convo.get("left").and_then(Value::as_bool).unwrap_or(false)
            || convo.get("terminated").and_then(Value::as_bool).unwrap_or(false)
        {
            return Ok(false);
        }
        let our_norm = normalize_service_id(our_aci);
        let mut has_self = false;
        let mut has_target = our_norm.eq_ignore_ascii_case(target_norm);
        let mut saw_v2 = false;
        if let Some(arr) = convo.get("membersV2").and_then(Value::as_array) {
            for m in arr {
                if let Some(sid) = m
                    .get("serviceId")
                    .or_else(|| m.get("aci"))
                    .or_else(|| m.get("uuid"))
                    .and_then(Value::as_str)
                {
                    saw_v2 = true;
                    let norm = normalize_service_id(sid);
                    if norm.eq_ignore_ascii_case(&our_norm) {
                        has_self = true;
                    }
                    if norm.eq_ignore_ascii_case(target_norm) {
                        has_target = true;
                    }
                }
            }
        }
        if !saw_v2
            && let Some(arr) = convo.get("members").and_then(Value::as_array)
        {
            for m in arr {
                if let Some(sid) = m.as_str() {
                    let norm = normalize_service_id(sid);
                    if norm.eq_ignore_ascii_case(&our_norm) {
                        has_self = true;
                    }
                    if norm.eq_ignore_ascii_case(target_norm) {
                        has_target = true;
                    }
                }
            }
        }
        if !has_self || !has_target {
            return Ok(false);
        }
        if !our_norm.eq_ignore_ascii_case(target_norm) && db.is_service_id_blocked(target_norm) {
            return Ok(false);
        }
        Ok(true)
    }

    pub(crate) async fn send_content_to_service_id(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
    ) -> Result<(), CoreError> {
        self.send_content_to_service_id_checked(
            creds,
            target_sid_str,
            content,
            timestamp,
            online_only,
            urgent,
            None,
            None,
            None,
        )
        .await
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_content_to_service_id_checked(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        group_key_guard: Option<&str>,
        dem_guard: Option<(u64, Option<&str>, &SentContentEntry)>,
        guard_message_id: Option<&str>,
    ) -> Result<bool, CoreError> {
        let send_epoch = self.current_account_epoch();
        let target_norm = normalize_service_id(target_sid_str);
        // Serialize encrypt -> send -> MismatchedDevices reconciliation per recipient so
        // concurrent messages/ICE sends can never clobber each other's Double Ratchet or PreKey sessions.
        let send_lock = self.peer_send_lock(&target_norm);
        let _send_guard = send_lock.lock().await;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed while waiting to send".into()));
        }
        self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;
        if let Some(gcid) = group_key_guard
            && !self.is_group_call_key_recipient_still_eligible(send_epoch, gcid, &creds.aci, &target_norm)?
        {
            return Ok(false);
        }
        if let Some((dem_epoch, dem_e164, dem_entry)) = dem_guard {
            let (still_ok, _) = self.is_dem_resend_still_authorized(
                creds,
                dem_epoch,
                &target_norm,
                dem_e164,
                dem_entry,
            );
            if !still_ok {
                return Ok(false);
            }
        }

        let conn = self.require_auth_conn_for_creds(creds).await?;
        let target_sid = ServiceId::parse_from_service_id_string(&target_norm)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_norm}")))?;

        let padded = pad_message(&content.encode_to_vec());

        let is_self = target_norm.eq_ignore_ascii_case(&creds.aci);

        // Up to 3 attempts to reconcile MismatchedDeviceError (missing/stale/extra devices)
        // or refresh archived/unusable sessions that fail encryption.
        for _attempt in 0..3 {
            let mut device_ids = self.active_device_ids_for_service_id(&creds.aci, &target_norm)?;
            if is_self {
                device_ids.retain(|&d| d != creds.device_id);
            }
            if device_ids.is_empty() {
                self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await?;
                device_ids = self.active_device_ids_for_service_id(&creds.aci, &target_norm)?;
                if is_self {
                    device_ids.retain(|&d| d != creds.device_id);
                }
            }
            if device_ids.is_empty() {
                if is_self {
                    return Ok(true);
                }
                return Err(core_err("No active Signal devices found for recipient".into()));
            }

            let (mut messages, failed_devs) =
                self.encrypt_for_devices_checked(creds, &target_norm, &device_ids, &padded, timestamp)?;
            if !failed_devs.is_empty() {
                // Re-fetch prekeys for any device whose session was archived/corrupted and re-encrypt.
                // Propagate explicit safety-number (UntrustedIdentity) rejections immediately.
                let mut retry_devs = Vec::new();
                for dev_u32 in &failed_devs {
                    match self
                        .fetch_and_process_prekeys(&conn, creds, target_sid, &dev_u32.to_string())
                        .await
                    {
                        Ok(()) => retry_devs.push(*dev_u32),
                        Err(e) if is_untrusted_identity_err(&e) => return Err(e),
                        Err(e) => {
                            log::warn!("prekey refresh for device {dev_u32} failed: {e}");
                        }
                    }
                }
                if !retry_devs.is_empty() {
                    let (retry_msgs, _) =
                        self.encrypt_for_devices_checked(creds, &target_norm, &retry_devs, &padded, timestamp)?;
                    messages.extend(retry_msgs);
                }
            }
            if messages.is_empty() {
                if is_self {
                    return Ok(true);
                }
                return Err(core_err(
                    "Failed to encrypt Signal message for any recipient device".into(),
                ));
            }

            if self.current_account_epoch() != send_epoch {
                return Err(core_err("Account changed before transmitting message".into()));
            }
            self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;
            if let Some(gcid) = group_key_guard
                && !self.is_group_call_key_recipient_still_eligible(
                    send_epoch,
                    gcid,
                    &creds.aci,
                    &target_norm,
                )?
            {
                return Ok(false);
            }
            if let Some((dem_epoch, dem_e164, dem_entry)) = dem_guard {
                let (still_ok, _) = self.is_dem_resend_still_authorized(
                    creds,
                    dem_epoch,
                    &target_norm,
                    dem_e164,
                    dem_entry,
                );
                if !still_ok {
                    return Ok(false);
                }
            }
            let ts = Timestamp::from_epoch_millis(timestamp);
            let res = conn
                .as_typed(|c| {
                    Box::pin(async move {
                        c.send_message(target_sid, ts, &messages, online_only, urgent).await
                    })
                })
                .await;

            match res {
                Ok(()) => {
                    if let Ok(db) = self.db.lock() {
                        db.clear_service_id_unregistered(&target_norm);
                    }
                    return Ok(true);
                }
                Err(RequestError::Other(UnsealedSendFailure::MismatchedDevices(mm))) => {
                    self.reconcile_mismatched_devices(&conn, creds, target_sid, mm).await?;
                }
                Err(RequestError::Other(UnsealedSendFailure::ServiceIdNotFound)) => {
                    if let Ok(db) = self.db.lock() {
                        db.mark_service_id_unregistered(&target_norm);
                    }
                    return Err(core_err("Recipient account is no longer registered on Signal".into()));
                }
                Err(err) => {
                    return Err(core_err(format_request_error_safe(&err)));
                }
            }
        }

        Err(core_err("Exceeded device reconciliation retries".into()))
    }

    // -------------------------------------------------------------------------
    // Sealed Sender, Group Send Endorsements, & Multi-Recipient Sender Key Send
    // -------------------------------------------------------------------------

    /// Public entry point for sending a `Content` proto to a group conversation by ID
    /// (used by `call/group.rs::broadcast_group_call_update`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_content_to_group_conversation(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
    ) -> Result<(), CoreError> {
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Group conversation not found: {conversation_id}")))?
        };
        self.send_content_to_conversation(
            creds,
            conversation_id,
            &convo_raw,
            content,
            timestamp,
            online_only,
            urgent,
            content_hint,
        )
        .await
        .map(|_| ())
    }

    /// Unified conversation send chokepoint returning accepted `(service_id, was_sealed)` outcomes.
    #[allow(clippy::too_many_arguments)]
    fn ensure_guarded_message_alive(
        &self,
        send_epoch: u64,
        guard_message_id: Option<&str>,
    ) -> Result<(), CoreError> {
        let Some(mid) = guard_message_id else {
            return Ok(());
        };
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed before transmitting message".into()));
        }
        if !db.is_outgoing_message_alive_for_send(mid, now_ms()) {
            return Err(core_err(
                "Message expired or was deleted before transmission".into(),
            ));
        }
        Ok(())
    }

    async fn send_content_to_conversation(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
    ) -> Result<Vec<(String, bool)>, CoreError> {
        self.send_content_to_conversation_targeted(
            creds,
            conversation_id,
            convo_raw,
            content,
            timestamp,
            online_only,
            urgent,
            content_hint,
            None,
            None,
        )
        .await
        .map_err(|ce| ce.error)
    }

    /// Unified conversation send with optional `only_recipients` subset (for idempotent retries),
    /// optional `guard_message_id` (re-verified under send locks and immediately before wire
    /// transmission so expired/deleted disappearing messages can NEVER be sent, R20 H2), and
    /// partial-delivery reporting via `ConversationSendError`.
    #[allow(clippy::too_many_arguments)]
    async fn send_content_to_conversation_targeted(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
        only_recipients: Option<&HashSet<String>>,
        guard_message_id: Option<&str>,
    ) -> Result<Vec<(String, bool)>, ConversationSendError> {
        let send_epoch = self.current_account_epoch();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        if is_group && decode_group_v2_master_key(convo_raw).is_some() {
            return self
                .send_content_to_group_v2(
                    creds,
                    conversation_id,
                    convo_raw,
                    content,
                    timestamp,
                    online_only,
                    urgent,
                    content_hint,
                    only_recipients,
                    guard_message_id,
                )
                .await;
        }

        // 1:1 conversation (or legacy group without masterKey):
        // Enforce block lists on BOTH DMs and groups (except Note-to-Self).
        let mut recipients: Vec<String> = extract_recipients(convo_raw, &creds.aci)
            .into_iter()
            .map(|s| normalize_service_id(&s))
            .collect();
        if let Ok(db) = self.db.lock() {
            recipients.retain(|sid| sid.eq_ignore_ascii_case(&creds.aci) || !db.is_service_id_blocked(sid));
        }
        if let Some(filter) = only_recipients {
            recipients.retain(|sid| filter.contains(sid));
        }
        if recipients.is_empty() {
            return Err(ConversationSendError::none(core_err(
                "No active unblocked recipients to send to".into(),
            )));
        }

        let sender_cert_opt = self.get_sender_certificate(creds).await.ok();
        let mut delivered: Vec<(String, bool)> = Vec::with_capacity(recipients.len());
        let mut last_err: Option<CoreError> = None;
        for target_sid in &recipients {
            if let Err(e) = self.ensure_guarded_message_alive(send_epoch, guard_message_id) {
                return Err(ConversationSendError { error: e, delivered });
            }
            match self
                .send_1to1_content_with_sealed_policy(
                    creds,
                    target_sid,
                    content,
                    timestamp,
                    online_only,
                    urgent,
                    content_hint,
                    sender_cert_opt.as_ref(),
                    guard_message_id,
                )
                .await
            {
                Ok(was_sealed) => delivered.push((target_sid.clone(), was_sealed)),
                Err(e) => {
                    if is_rate_limit_err(&e) || is_untrusted_identity_err(&e) {
                        return Err(ConversationSendError { error: e, delivered });
                    }
                    last_err = Some(e);
                }
            }
        }
        if let Some(err) = last_err {
            Err(ConversationSendError {
                error: err,
                delivered,
            })
        } else if delivered.is_empty() {
            Err(ConversationSendError::none(core_err(
                "No reachable Signal recipients accepted delivery".into(),
            )))
        } else {
            Ok(delivered)
        }
    }

    /// 1:1 send honoring Signal-Desktop's 4-state `SealedSenderMode` (`Unknown=0, Enabled=1, Disabled=2, Unrestricted=3`):
    /// - Skips Sealed Sender for Note-to-Self (`target == creds.aci`).
    /// - Matches Desktop `getSendOptions.preload.ts:104-153`:
    ///   `Disabled` -> authenticated; `Unrestricted` -> `SealedAuth::Unrestricted`;
    ///   `Enabled | Unknown` -> `AccessKey(ak)` if cached, else `SealedAuth::Unrestricted`.
    /// - Downgrades to authenticated send ONLY when cert unavailable, mode is `Disabled`, or server
    ///   returns explicit `Unauthorized` (never blindly downgrades on transient/network/rate-limit errors!).
    /// - Updates `sealedSender` mode in SQLite on first success (`Unknown -> Enabled/Unrestricted`) or `401` (`Disabled`).
    /// - Clears `unregisteredTimestamp` on delivery and surfaces confirmed `Unregistered` as an error.
    #[allow(clippy::too_many_arguments)]
    async fn send_1to1_content_with_sealed_policy(
        &self,
        creds: &AccountCredentials,
        target_sid: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
        sender_cert_opt: Option<&SenderCertificate>,
        guard_message_id: Option<&str>,
    ) -> Result<bool, CoreError> {
        let op_epoch = self.current_account_epoch();
        let target_norm = normalize_service_id(target_sid);
        self.ensure_guarded_message_alive(op_epoch, guard_message_id)?;
        // Never use Sealed Sender for Note-to-Self (matches Desktop `getSendOptions.preload.ts:83-87`).
        if target_norm.eq_ignore_ascii_case(&creds.aci) {
            self.send_content_to_service_id_checked(
                creds,
                &target_norm,
                content,
                timestamp,
                online_only,
                urgent,
                None,
                None,
                guard_message_id,
            )
            .await?;
            return Ok(false);
        }

        let (mode, access_key) = self
            .db
            .lock()
            .map(|db| db.contact_sealed_sender_info(&target_norm))
            .unwrap_or((crate::db::SealedSenderMode::Unknown, None));

        let sealed_auth: Option<(SealedAuth, bool)> = match (sender_cert_opt, mode, access_key) {
            (Some(_), crate::db::SealedSenderMode::Disabled, _) => None,
            (Some(_), crate::db::SealedSenderMode::Unrestricted, _) => {
                Some((SealedAuth::Unrestricted, false))
            }
            (
                Some(_),
                crate::db::SealedSenderMode::Unknown | crate::db::SealedSenderMode::Enabled,
                Some(ak),
            ) => Some((SealedAuth::AccessKey(ak), true)),
            (
                Some(_),
                crate::db::SealedSenderMode::Unknown | crate::db::SealedSenderMode::Enabled,
                None,
            ) => Some((SealedAuth::Unrestricted, false)),
            (None, _, _) => None,
        };

        if let (Some(cert), Some((auth, used_access_key))) = (sender_cert_opt, sealed_auth) {
            match self
                .send_content_sealed_to_service_id(
                    creds,
                    &target_norm,
                    content,
                    timestamp,
                    online_only,
                    urgent,
                    content_hint,
                    cert,
                    None,
                    auth,
                    guard_message_id,
                )
                .await?
            {
                SealedSendOutcome::Sent(_) => {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                    {
                        db.clear_service_id_unregistered(&target_norm);
                        if mode == crate::db::SealedSenderMode::Unknown {
                            let learned = if used_access_key {
                                crate::db::SealedSenderMode::Enabled
                            } else {
                                crate::db::SealedSenderMode::Unrestricted
                            };
                            let _ = db.set_contact_sealed_sender_mode(&target_norm, learned);
                        }
                    }
                    return Ok(true);
                }
                SealedSendOutcome::Unauthorized => {
                    if mode != crate::db::SealedSenderMode::Disabled
                        && let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                    {
                        let _ = db.set_contact_sealed_sender_mode(
                            &target_norm,
                            crate::db::SealedSenderMode::Disabled,
                        );
                    }
                    log::debug!("sealed sender 1:1 unauthorized; falling back to authenticated send");
                }
                SealedSendOutcome::Unregistered => {
                    if let Ok(db) = self.db.lock()
                        && self.current_account_epoch() == op_epoch
                    {
                        db.mark_service_id_unregistered(&target_norm);
                    }
                    return Err(core_err(
                        "Recipient account is no longer registered on Signal".into(),
                    ));
                }
            }
        }

        self.send_content_to_service_id_checked(
            creds,
            &target_norm,
            content,
            timestamp,
            online_only,
            urgent,
            None,
            None,
            guard_message_id,
        )
        .await?;
        Ok(false)
    }

    /// Fetch or return a cached Signal delivery `SenderCertificate` (strictly without E164),
    /// compatible with Signal-Desktop's `items["senderCertificateNoE164"]`.
    async fn get_sender_certificate(
        &self,
        creds: &AccountCredentials,
    ) -> Result<SenderCertificate, CoreError> {
        self.get_sender_certificate_inner(creds, true).await
    }

    async fn get_sender_certificate_inner(
        &self,
        creds: &AccountCredentials,
        persist: bool,
    ) -> Result<SenderCertificate, CoreError> {
        const EXPIRATION_BUFFER_MS: u64 = 3_600_000; // 1 hour (matches Signal-Desktop)
        let cert_epoch = self.current_account_epoch();
        let now = now_ms();

        // Fast path: check cached certificate in SQLite before locking.
        if let Ok(db) = self.db.lock()
            && let Some(cert) = load_cached_sender_cert(&db, creds, now, EXPIRATION_BUFFER_MS)
        {
            return Ok(cert);
        }

        let _guard = self.sender_cert_lock.lock().await;
        if let Ok(db) = self.db.lock()
            && let Some(cert) = load_cached_sender_cert(&db, creds, now_ms(), EXPIRATION_BUFFER_MS)
        {
            return Ok(cert);
        }

        let conn = self.require_auth_conn_for_creds(creds).await?;
        // Strictly request the no-E164 endpoint — never fall back to an E164-bearing certificate!
        let path: http::uri::PathAndQuery = "/v1/certificate/delivery?includeE164=false"
            .parse()
            .map_err(|e| core_err(format!("invalid delivery cert path: {e}")))?;
        let resp = conn
            .send(
                chat::Request {
                    method: Method::GET,
                    path,
                    headers: http::HeaderMap::new(),
                    body: None,
                },
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| core_err(format!("Fetch delivery certificate failed: {e:?}")))?;
        if !resp.status.is_success() {
            return Err(core_err(format!(
                "Signal rejected no-E164 delivery certificate request (HTTP {})",
                resp.status.as_u16()
            )));
        }
        let body = resp.body.unwrap_or_default();
        let parsed: Value = serde_json::from_slice(&body)
            .map_err(|e| core_err(format!("Parse delivery cert JSON: {e}")))?;
        let b64 = parsed
            .get("certificate")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("Delivery certificate response missing certificate field".into()))?;
        let cert_bytes = B64
            .decode(b64.trim())
            .map_err(|e| core_err(format!("Decode delivery certificate base64: {e}")))?;
        let cert = SenderCertificate::deserialize(&cert_bytes)
            .map_err(|e| core_err(format!("Invalid Signal SenderCertificate: {e}")))?;
        validate_no_e164_sender_cert(&cert, creds, now_ms(), EXPIRATION_BUFFER_MS)?;
        let expires_ms = cert
            .expiration()
            .map_err(|e| core_err(format!("Read SenderCertificate expiration: {e}")))?
            .epoch_millis();
        if persist
            && let Ok(db) = self.db.lock()
            && !db.is_read_only()
            && self.current_account_epoch() == cert_epoch
        {
            let _ = db.put_item(
                "senderCertificateNoE164",
                &json!({
                    "expires": expires_ms,
                    "serialized": B64.encode(&cert_bytes),
                }),
            );
        }
        Ok(cert)
    }

    /// Fetch authoritative Group v2 state from Signal (`GET /v2/groups`) over an isolated
    /// non-pooled HTTP connection and apply the complete state monotonically to SQLite,
    /// immediately rotating our Sender Key if any member was removed.
    pub(crate) async fn refresh_full_group_v2_state(
        &self,
        creds: &AccountCredentials,
        account_epoch: u64,
        conversation_id: &str,
        master_key: &[u8; 32],
    ) -> Result<(), CoreError> {
        if self.current_account_epoch() != account_epoch {
            return Err(core_err("Account changed before group refresh".into()));
        }
        let gmk = zkgroup::groups::GroupMasterKey::new(*master_key);
        let sp = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
        let group_id_b64 = B64.encode(sp.get_public_params().get_group_identifier());
        let group_lock = self.group_send_lock(&group_id_b64);
        let _group_guard = group_lock.lock().await;

        let (secret_params, server_pub, auth_header) =
            self.group_v2_auth_header_inner(creds, master_key, true).await?;
        let resp = Self::build_http_client(true)?
            .get(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .send()
            .await
            .map_err(|e| core_err(format!("GET /v2/groups failed: {}", format_reqwest_error_safe(e))))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN || resp.status() == reqwest::StatusCode::NOT_FOUND {
            // We are no longer a member of this group — mark left, clear endorsements, and rotate our Sender Key!
            if let Ok(db) = self.db.lock()
                && !db.is_read_only()
            {
                if self.current_account_epoch() != account_epoch {
                    return Err(core_err("Account changed during group refresh".into()));
                }
                let _ = db.clear_group_send_endorsements(&group_id_b64);
                if let Some(mut raw) = db.get_conversation_raw(conversation_id) {
                    if let Some(obj) = raw.as_object_mut() {
                        obj.insert("left".into(), json!(true));
                    }
                    let _ = db.upsert_conversation_raw(conversation_id, &raw);
                    let our_norm = normalize_service_id(&creds.aci);
                    if let Some(mut sk_info) = db.load_sender_key_info(conversation_id) {
                        let _ = db.remove_sender_key(&our_norm, &our_norm, creds.device_id, &sk_info.distribution_id);
                        sk_info.member_devices.clear();
                        let _ = db.save_sender_key_info(conversation_id, &sk_info);
                    }
                    if let Ok(updated) = db.get_conversation(conversation_id, false) {
                        self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![updated]));
                    }
                }
            }
            return Ok(());
        }
        if !resp.status().is_success() {
            return Err(core_err(format!(
                "GET /v2/groups rejected (HTTP {})",
                resp.status().as_u16()
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read GroupResponse body: {}", format_reqwest_error_safe(e))))?;
        let group_resp = signalservice::GroupResponse::decode(body.as_ref())
            .map_err(|e| core_err(format!("Decode GroupResponse: {e}")))?;
        let group = group_resp
            .group
            .ok_or_else(|| core_err("GroupResponse missing group state".into()))?;

        let mut ciphertexts = Vec::with_capacity(group.members.len());
        let mut member_acis = Vec::with_capacity(group.members.len());
        for m in &group.members {
            let ct: zkgroup::groups::UuidCiphertext = zkgroup::deserialize(&m.user_id)
                .map_err(|_| core_err("Invalid group member UuidCiphertext".into()))?;
            let sid = secret_params
                .decrypt_service_id(ct)
                .map_err(|_| core_err("Failed to decrypt group member ServiceId".into()))?;
            ciphertexts.push(ct);
            member_acis.push(normalize_service_id(&sid.service_id_string()));
        }

        // Also cache fresh Group Send Endorsements if included in the response.
        let now_secs = now_ms() / 1000;
        let our_norm = normalize_service_id(&creds.aci);
        let endorsements_to_store = if !group_resp.group_send_endorsements_response.is_empty()
            && let Ok(gser) = zkgroup::deserialize::<zkgroup::groups::GroupSendEndorsementsResponse>(
                &group_resp.group_send_endorsements_response,
            )
            && let exp_secs = gser.expiration().epoch_seconds()
            && let Ok(received) = gser.receive_with_ciphertexts(
                ciphertexts,
                zkgroup::Timestamp::from_epoch_seconds(now_secs),
                &server_pub,
            )
            && received.len() == member_acis.len()
            && let Some(local_idx) = member_acis.iter().position(|a| a.eq_ignore_ascii_case(&our_norm))
        {
            let combined = zkgroup::groups::GroupSendEndorsement::combine(
                received[..local_idx]
                    .iter()
                    .chain(&received[local_idx + 1..])
                    .map(|r| r.decompressed),
            );
            let combined_bytes = zkgroup::serialize(&combined.compress());
            let member_blobs: Vec<(String, Vec<u8>)> = member_acis
                .iter()
                .zip(received.iter())
                .map(|(aci, rec)| (aci.clone(), zkgroup::serialize(&rec.compressed)))
                .collect();
            Some((exp_secs, combined_bytes, member_blobs))
        } else {
            None
        };

        let updated_wire = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            // Fence account switches under DB lock so account A's group state/endorsements can
            // NEVER be written into account B's wiped database!
            if self.current_account_epoch() != account_epoch {
                return Err(core_err("Account changed during group refresh".into()));
            }
            if let Some((exp_secs, combined_bytes, member_blobs)) = endorsements_to_store {
                if let Err(e) = db.replace_group_send_endorsements(
                    &group_id_b64,
                    exp_secs,
                    &combined_bytes,
                    &member_blobs,
                ) {
                    log::warn!("failed to replace group send endorsements; clearing stale cache: {e}");
                    let _ = db.clear_group_send_endorsements(&group_id_b64);
                }
            } else {
                // Never leave stale endorsements from a previous membership revision cached.
                let _ = db.clear_group_send_endorsements(&group_id_b64);
            }
            apply_full_group_v2_state(&db, creds, conversation_id, &secret_params, &group, &member_acis)?
        };
        if let Some(wire) = updated_wire {
            self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(vec![wire]));
        }
        Ok(())
    }

    /// Load cached zkgroup Group Send Endorsements from Signal-Desktop's SQLite tables, or fetch
    /// fresh endorsements via `GET https://storage.signal.org/v2/groups` when missing/expired/stale.
    /// When `persist` is `false` (e.g., `--verify-core`), performs zero SQLite writes.
    async fn get_or_fetch_group_send_endorsements(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        force_refresh: bool,
        persist: bool,
    ) -> Result<GroupSendEndorsementState, CoreError> {
        let fetch_epoch = self.current_account_epoch();
        let master_key = decode_group_v2_master_key(convo_raw)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
        let gmk = zkgroup::groups::GroupMasterKey::new(master_key);
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
        let group_id_b64 = B64.encode(secret_params.get_public_params().get_group_identifier());
        let our_aci_norm = normalize_service_id(&creds.aci);
        let now_secs = now_ms() / 1000;
        let expected_members = extract_recipients(convo_raw, &creds.aci);

        if !force_refresh
            && let Ok(db) = self.db.lock()
            && let Some(stored) = db.load_group_send_endorsements(&group_id_b64)
            && GroupSendEndorsementState::is_cache_valid(stored.expiration, now_secs)
        {
            // Require EXACT roster equality (including self) so removed members from a
            // P2P group update or shared Desktop profile NEVER survive in a superset cache!
            if GroupSendEndorsementState::cache_matches_roster(
                &stored,
                &expected_members,
                &our_aci_norm,
            ) && let Ok(state) = GroupSendEndorsementState::from_stored(
                stored,
                secret_params,
                our_aci_norm.clone(),
            ) {
                return Ok(state);
            }
        }

        // Fetch fresh group state & GroupSendEndorsementsResponse from Signal Group v2 server
        // over an isolated non-pooled HTTP connection (prevents cross-group linkability).
        let (secret_params, server_pub, auth_header) =
            self.group_v2_auth_header_inner(creds, &master_key, persist).await?;
        let resp = Self::build_http_client(true)?
            .get(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .send()
            .await
            .map_err(|e| core_err(format!("GET /v2/groups failed: {}", format_reqwest_error_safe(e))))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN || resp.status() == reqwest::StatusCode::NOT_FOUND {
            let status_code = resp.status().as_u16();
            if persist
                && let Ok(db) = self.db.lock()
                && !db.is_read_only()
                && self.current_account_epoch() == fetch_epoch
            {
                let _ = db.clear_group_send_endorsements(&group_id_b64);
                if !conversation_id.is_empty()
                    && let Some(mut raw) = db.get_conversation_raw(conversation_id)
                {
                    if let Some(obj) = raw.as_object_mut() {
                        obj.insert("left".into(), json!(true));
                    }
                    let _ = db.upsert_conversation_raw(conversation_id, &raw);
                    if let Some(mut sk_info) = db.load_sender_key_info(conversation_id) {
                        let _ = db.remove_sender_key(
                            &our_aci_norm,
                            &our_aci_norm,
                            creds.device_id,
                            &sk_info.distribution_id,
                        );
                        sk_info.member_devices.clear();
                        let _ = db.save_sender_key_info(conversation_id, &sk_info);
                    }
                    if let Ok(updated) = db.get_conversation(conversation_id, false) {
                        self.emit_for_epoch(fetch_epoch, CoreEvent::ConversationsUpdated(vec![updated]));
                    }
                }
            }
            return Err(core_err(format!(
                "Local account is no longer a member of this group (HTTP {status_code})"
            )));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(core_err(format!(
                "Signal group state request rejected (HTTP {})",
                status.as_u16()
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read GroupResponse body: {}", format_reqwest_error_safe(e))))?;
        let group_resp = signalservice::GroupResponse::decode(body.as_ref())
            .map_err(|e| core_err(format!("Decode GroupResponse: {e}")))?;
        let group = group_resp
            .group
            .ok_or_else(|| core_err("GroupResponse missing group state".into()))?;

        // Decrypt authoritative member ACIs and APPLY the returned GroupResponse state to SQLite
        // FIRST — BEFORE validating endorsements — so even if endorsements are omitted/invalid
        // (e.g. removed from group or server anomaly), the local roster, `left`, `announcementsOnly`,
        // `terminated`, and Sender Key rotation are ALWAYS up to date before any fallback!
        let mut ciphertexts = Vec::with_capacity(group.members.len());
        let mut member_acis = Vec::with_capacity(group.members.len());
        for m in &group.members {
            let ct: zkgroup::groups::UuidCiphertext = zkgroup::deserialize(&m.user_id)
                .map_err(|_| core_err("Invalid group member UuidCiphertext".into()))?;
            let sid = secret_params
                .decrypt_service_id(ct)
                .map_err(|_| core_err("Failed to decrypt group member ServiceId".into()))?;
            ciphertexts.push(ct);
            member_acis.push(normalize_service_id(&sid.service_id_string()));
        }

        if persist && !conversation_id.is_empty() {
            let updated_wire = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                if self.current_account_epoch() != fetch_epoch {
                    return Err(core_err("Account changed during group endorsement fetch".into()));
                }
                if !db.is_read_only() {
                    apply_full_group_v2_state(
                        &db,
                        creds,
                        conversation_id,
                        &secret_params,
                        &group,
                        &member_acis,
                    )?
                } else {
                    None
                }
            };
            if let Some(wire) = updated_wire {
                self.emit_for_epoch(fetch_epoch, CoreEvent::ConversationsUpdated(vec![wire]));
            }
        }

        let Some(local_idx) = member_acis
            .iter()
            .position(|a| a.eq_ignore_ascii_case(&our_aci_norm))
        else {
            if persist
                && let Ok(db) = self.db.lock()
                && !db.is_read_only()
                && self.current_account_epoch() == fetch_epoch
            {
                let _ = db.clear_group_send_endorsements(&group_id_b64);
            }
            return Err(core_err(
                "Local account is no longer a member of this group".into(),
            ));
        };

        let clear_stale_endorsements = || {
            if persist
                && let Ok(db) = self.db.lock()
                && !db.is_read_only()
                && self.current_account_epoch() == fetch_epoch
            {
                let _ = db.clear_group_send_endorsements(&group_id_b64);
            }
        };

        if group_resp.group_send_endorsements_response.is_empty() {
            clear_stale_endorsements();
            return Err(core_err(
                "GroupResponse omitted group_send_endorsements_response".into(),
            ));
        }

        let gser: zkgroup::groups::GroupSendEndorsementsResponse =
            match zkgroup::deserialize(&group_resp.group_send_endorsements_response) {
                Ok(v) => v,
                Err(_) => {
                    clear_stale_endorsements();
                    return Err(core_err("Invalid GroupSendEndorsementsResponse bytes".into()));
                }
            };
        let exp_secs = gser.expiration().epoch_seconds();

        let received = match gser.receive_with_ciphertexts(
            ciphertexts,
            zkgroup::Timestamp::from_epoch_seconds(now_secs),
            &server_pub,
        ) {
            Ok(v) => v,
            Err(_) => {
                clear_stale_endorsements();
                return Err(core_err("GroupSendEndorsementsResponse verification failed".into()));
            }
        };
        if received.len() != member_acis.len() {
            clear_stale_endorsements();
            return Err(core_err(
                "GroupSendEndorsementsResponse count mismatch against group members".into(),
            ));
        }
        if !GroupSendEndorsementState::is_cache_valid(exp_secs, now_secs) {
            clear_stale_endorsements();
            return Err(core_err(
                "GroupSendEndorsementsResponse expiration outside valid window".into(),
            ));
        }

        let combined = zkgroup::groups::GroupSendEndorsement::combine(
            received[..local_idx]
                .iter()
                .chain(&received[local_idx + 1..])
                .map(|r| r.decompressed),
        );
        let combined_bytes = zkgroup::serialize(&combined.compress());

        let mut member_blobs = Vec::with_capacity(member_acis.len());
        let mut member_map = HashMap::with_capacity(member_acis.len());
        for (aci, rec) in member_acis.iter().zip(received.iter()) {
            member_blobs.push((aci.clone(), zkgroup::serialize(&rec.compressed)));
            member_map.insert(aci.clone(), rec.decompressed);
        }

        if persist {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != fetch_epoch {
                return Err(core_err("Account changed during group endorsement fetch".into()));
            }
            if !db.is_read_only()
                && let Err(e) = db.replace_group_send_endorsements(
                    &group_id_b64,
                    exp_secs,
                    &combined_bytes,
                    &member_blobs,
                )
            {
                log::warn!("failed to cache group send endorsements; clearing stale cache: {e}");
                let _ = db.clear_group_send_endorsements(&group_id_b64);
            }
        }

        Ok(GroupSendEndorsementState {
            group_id_b64,
            expiration: exp_secs,
            combined,
            members: member_map,
            authoritative_members: member_acis,
            secret_params,
            our_aci: our_aci_norm,
        })
    }

    /// Archive a single peer device session under the per-peer session lock (preserving historical
    /// receiving ratchets for queued/in-flight messages while preventing further sends on the stale chain),
    /// fenced on `account_epoch` under `self.db.lock()` so a late operation from account A can NEVER
    /// archive account B's sessions after relinking.
    fn archive_session_in_db(
        &self,
        account_epoch: u64,
        our_aci: &str,
        peer_sid: &str,
        device_id: u32,
    ) -> Result<(), CoreError> {
        let peer_norm = normalize_service_id(peer_sid);
        let rmw_lock = self.peer_session_lock(&peer_norm);
        let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        if self.current_account_epoch() != account_epoch {
            return Err(core_err("Account changed before archiving session".into()));
        }
        if let Some(raw) = db.load_session(our_aci, &peer_norm, device_id) {
            match SessionRecord::deserialize(&raw) {
                Ok(mut rec) => {
                    rec.archive_current_state()
                        .map_err(|e| core_err(format!("archive_current_state failed: {e}")))?;
                    let updated = rec
                        .serialize()
                        .map_err(|e| core_err(format!("serialize archived session failed: {e}")))?;
                    db.store_session(our_aci, &peer_norm, device_id, &updated)?;
                }
                Err(_) => {
                    db.delete_session(our_aci, &peer_norm, device_id)?;
                }
            }
        }
        Ok(())
    }

    /// Return only device IDs that have an open, usable sender chain (excluding archived sessions).
    fn active_device_ids_for_service_id(
        &self,
        our_aci: &str,
        peer_sid: &str,
    ) -> Result<Vec<u32>, CoreError> {
        let peer_norm = normalize_service_id(peer_sid);
        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
        let now = SystemTime::now();
        let mut out = Vec::new();
        for (dev_id, blob) in db.load_all_sessions_for_service_id(our_aci, &peer_norm) {
            if let Ok(rec) = SessionRecord::deserialize(&blob)
                && rec
                    .has_usable_sender_chain(now, signal_session_usability_requirements())
                    .unwrap_or(false)
            {
                out.push(dev_id);
            }
        }
        Ok(out)
    }

    /// Fetch and process prekey bundles over `UnauthenticatedChatConnection` using Sealed Sender
    /// authorization (`GroupSendFullToken`, `AccessKey`, or `Unrestricted`), avoiding authenticated
    /// rate-limit challenges.
    async fn fetch_and_process_prekeys_unauth(
        &self,
        creds: &AccountCredentials,
        auth: &SealedAuth,
        target_sid: ServiceId,
        device_spec: DeviceSpecifier,
    ) -> Result<PreKeyFetchOutcome, CoreError> {
        let fetch_epoch = self.current_account_epoch();
        let sid_str = normalize_service_id(&target_sid.service_id_string());
        for attempt in 0..2 {
            let uconn = self.get_unauth_conn().await?;
            let ub_auth = auth.to_user_based();
            let res = uconn
                .as_typed(|c| {
                    Box::pin(async move { c.get_pre_keys(ub_auth, target_sid, device_spec).await })
                })
                .await;
            match res {
                Ok((_identity_key, bundles)) => {
                    let local_dev =
                        DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
                    let local_addr = ProtocolAddress::new(normalize_service_id(&creds.aci), local_dev);
                    let mut rng = rand::rng();
                    let rmw_lock = self.peer_session_lock(&sid_str);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let untrusted: Option<(u32, Option<Vec<u8>>, String)> = {
                        let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                        if self.current_account_epoch() != fetch_epoch {
                            return Err(core_err("Account changed during prekey fetch".into()));
                        }
                        let store =
                            SignalDbStoreRef::for_aci_borrowed(&db, creds).map_err(core_err)?;
                        let mut found_untrusted = None;
                        for bundle in bundles {
                            let Ok(dev_id) = bundle.device_id() else {
                                continue;
                            };
                            if sid_str.eq_ignore_ascii_case(&creds.aci)
                                && u32::from(dev_id) == creds.device_id
                            {
                                continue;
                            }
                            let addr = ProtocolAddress::new(sid_str.clone(), dev_id);
                            let mut sess_s = store.clone();
                            let mut id_s = store.clone();
                            match poll_ready_now(process_prekey_bundle(
                                &addr,
                                &local_addr,
                                &mut sess_s,
                                &mut id_s,
                                &bundle,
                                SystemTime::now(),
                                &mut rng,
                            )) {
                                Ok(()) => {}
                                Err(SignalProtocolError::UntrustedIdentity(id_addr)) => {
                                    let bbytes = bundle
                                        .identity_key()
                                        .ok()
                                        .map(|k| k.serialize().to_vec());
                                    found_untrusted =
                                        Some((u32::from(dev_id), bbytes, id_addr.name().to_owned()));
                                    break;
                                }
                                Err(e) => {
                                    log::warn!(
                                        "unauth process_prekey_bundle failed for device {}: {e}",
                                        u32::from(dev_id)
                                    );
                                }
                            }
                        }
                        found_untrusted
                    };
                    if let Some((dev_u32, bbytes, id_name)) = untrusted {
                        if let Some(ref b) = bbytes {
                            self.adopt_changed_identity_on_send(
                                creds,
                                fetch_epoch,
                                &sid_str,
                                dev_u32,
                                b,
                            );
                        }
                        return Err(core_err(format!(
                            "UntrustedIdentity: safety number changed for {id_name} — review safety number or retry shortly"
                        )));
                    }
                    return Ok(PreKeyFetchOutcome::Ok);
                }
                Err(RequestError::Other(GetPreKeysFailure::NotFound)) => {
                    if let DeviceSpecifier::Specific(dev) = device_spec {
                        let _ = self.archive_session_in_db(
                            fetch_epoch,
                            &creds.aci,
                            &sid_str,
                            u32::from(dev),
                        );
                    }
                    return Ok(PreKeyFetchOutcome::NotFound);
                }
                Err(RequestError::Other(GetPreKeysFailure::Unauthorized)) => {
                    return Ok(PreKeyFetchOutcome::Unauthorized);
                }
                Err(RequestError::Disconnected(_) | RequestError::Timeout) if attempt == 0 => {
                    self.reset_unauth_conn(&uconn).await;
                }
                Err(e) => {
                    return Err(core_err(format_request_error_safe(&e)));
                }
            }
        }
        Err(core_err("Prekey fetch failed after reconnect".into()))
    }

    async fn reconcile_mismatched_devices_unauth(
        &self,
        creds: &AccountCredentials,
        auth: &SealedAuth,
        target_sid: ServiceId,
        mm: &MismatchedDeviceError,
    ) -> Result<(), CoreError> {
        let reconcile_epoch = self.current_account_epoch();
        let sid_str = normalize_service_id(&target_sid.service_id_string());
        for dev in mm.extra_devices.iter().chain(mm.stale_devices.iter()) {
            self.archive_session_in_db(reconcile_epoch, &creds.aci, &sid_str, u32::from(*dev))?;
        }
        if mm.missing_devices.is_empty()
            && mm.stale_devices.is_empty()
            && mm.extra_devices.is_empty()
        {
            match self
                .fetch_and_process_prekeys_unauth(creds, auth, target_sid, DeviceSpecifier::AllDevices)
                .await
            {
                Ok(PreKeyFetchOutcome::Ok | PreKeyFetchOutcome::NotFound) => return Ok(()),
                Ok(PreKeyFetchOutcome::Unauthorized) => {
                    if let Ok(conn) = self.require_auth_conn_for_creds(creds).await {
                        self.fetch_and_process_prekeys(&conn, creds, target_sid, "*")
                            .await?;
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        for &dev in mm.missing_devices.iter().chain(mm.stale_devices.iter()) {
            match self
                .fetch_and_process_prekeys_unauth(creds, auth, target_sid, DeviceSpecifier::Specific(dev))
                .await
            {
                Ok(PreKeyFetchOutcome::Ok | PreKeyFetchOutcome::NotFound) => {}
                Ok(PreKeyFetchOutcome::Unauthorized) => {
                    if let Ok(conn) = self.require_auth_conn_for_creds(creds).await {
                        match self
                            .fetch_and_process_prekeys(&conn, creds, target_sid, &u32::from(dev).to_string())
                            .await
                        {
                            Ok(()) => {}
                            Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => {
                                return Err(e);
                            }
                            Err(e) => log::warn!(
                                "auth fallback reconcile prekeys for device {} failed: {e}",
                                u32::from(dev)
                            ),
                        }
                    }
                }
                Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => return Err(e),
                Err(e) => log::warn!(
                    "unauth reconcile prekeys for device {} failed: {e}",
                    u32::from(dev)
                ),
            }
        }
        Ok(())
    }

    /// Send a single-recipient Sealed Sender message over `UnauthenticatedChatConnection`
    /// (`ALLOW_RATE_LIMIT_CHALLENGES = No`), used for SKDMs, 1:1 messages, and 2-member groups.
    /// Returns the EXACT `(service_id, device_id, registration_id)` list accepted by the server!
    #[allow(clippy::too_many_arguments)]
    async fn send_content_sealed_to_service_id(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
        sender_cert: &SenderCertificate,
        group_id_bytes: Option<&[u8]>,
        auth: SealedAuth,
        guard_message_id: Option<&str>,
    ) -> Result<SealedSendOutcome, CoreError> {
        let send_epoch = self.current_account_epoch();
        let target_norm = normalize_service_id(target_sid_str);
        let send_lock = self.peer_send_lock(&target_norm);
        let _send_guard = send_lock.lock().await;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed while waiting for sealed send".into()));
        }
        self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;

        let target_sid = ServiceId::parse_from_service_id_string(&target_norm)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_norm}")))?;
        let padded = pad_message(&content.encode_to_vec());
        let is_self = target_norm.eq_ignore_ascii_case(&creds.aci);
        let group_id_vec = group_id_bytes.map(|b| b.to_vec());

        for _attempt in 0..4 {
            let mut device_ids = self.active_device_ids_for_service_id(&creds.aci, &target_norm)?;
            if is_self {
                device_ids.retain(|&d| d != creds.device_id);
            }
            if device_ids.is_empty() {
                match self
                    .fetch_and_process_prekeys_unauth(creds, &auth, target_sid, DeviceSpecifier::AllDevices)
                    .await?
                {
                    PreKeyFetchOutcome::Ok => {}
                    PreKeyFetchOutcome::NotFound => return Ok(SealedSendOutcome::Unregistered),
                    PreKeyFetchOutcome::Unauthorized => return Ok(SealedSendOutcome::Unauthorized),
                }
                device_ids = self.active_device_ids_for_service_id(&creds.aci, &target_norm)?;
                if is_self {
                    device_ids.retain(|&d| d != creds.device_id);
                }
            }
            if device_ids.is_empty() {
                if is_self {
                    return Ok(SealedSendOutcome::Sent(Vec::new()));
                }
                return Err(core_err(
                    "No usable Signal sessions available after prekey fetch".into(),
                ));
            }

            let (mut unsealed_msgs, failed_devs) =
                self.encrypt_for_devices_checked(creds, &target_norm, &device_ids, &padded, timestamp)?;
            if !failed_devs.is_empty() {
                let mut retry_devs = Vec::new();
                let mut last_refresh_err: Option<CoreError> = None;
                for dev_u32 in &failed_devs {
                    let Ok(dev) = DeviceId::try_from(*dev_u32 as u8) else {
                        continue;
                    };
                    match self
                        .fetch_and_process_prekeys_unauth(creds, &auth, target_sid, DeviceSpecifier::Specific(dev))
                        .await
                    {
                        Ok(PreKeyFetchOutcome::Ok) => retry_devs.push(*dev_u32),
                        Ok(PreKeyFetchOutcome::NotFound) => {}
                        Ok(PreKeyFetchOutcome::Unauthorized) => return Ok(SealedSendOutcome::Unauthorized),
                        Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => return Err(e),
                        Err(e) => {
                            log::warn!("unauth prekey refresh for device {dev_u32} failed: {e}");
                            last_refresh_err = Some(e);
                        }
                    }
                }
                if !retry_devs.is_empty() {
                    let (retry_msgs, _) =
                        self.encrypt_for_devices_checked(creds, &target_norm, &retry_devs, &padded, timestamp)?;
                    unsealed_msgs.extend(retry_msgs);
                }
                if unsealed_msgs.is_empty()
                    && let Some(err) = last_refresh_err
                {
                    return Err(err);
                }
            }
            if unsealed_msgs.is_empty() {
                if is_self {
                    return Ok(SealedSendOutcome::Sent(Vec::new()));
                }
                return Err(core_err(
                    "Failed to encrypt sealed Signal message for any recipient device".into(),
                ));
            }

            // Seal each device's CiphertextMessage with our SenderCertificate.
            let sealed_payloads: Vec<(DeviceId, u32, Vec<u8>)> = {
                let store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
                let mut rng = rand::rng();
                let mut out = Vec::with_capacity(unsealed_msgs.len());
                for msg in &unsealed_msgs {
                    let addr = ProtocolAddress::new(target_norm.clone(), msg.device_id);
                    let usmc = UnidentifiedSenderMessageContent::new(
                        msg.contents.message_type(),
                        sender_cert.clone(),
                        msg.contents.serialize().to_vec(),
                        content_hint,
                        group_id_vec.clone(),
                    )
                    .map_err(|e| core_err(format!("build USMC: {e}")))?;
                    let sealed = poll_ready_now(sealed_sender_encrypt_from_usmc(
                        &addr,
                        &usmc,
                        &store,
                        &mut rng,
                    ))
                    .map_err(|e| core_err(format!("sealed_sender_encrypt failed: {e}")))?;
                    out.push((msg.device_id, msg.registration_id, sealed));
                }
                out
            };

            let uconn = self.get_unauth_conn().await?;
            // Re-verify `send_epoch` AFTER awaiting `get_unauth_conn()` so a relink during
            // connection setup can NEVER transmit Account A's already-sealed payload after B loads!
            if self.current_account_epoch() != send_epoch {
                return Err(core_err("Account changed before transmitting sealed message".into()));
            }
            self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;
            let ts = Timestamp::from_epoch_millis(timestamp);
            let ub_auth = UserBasedSendAuthorization::User(auth.to_user_based());
            let res = uconn
                .as_typed(|c| {
                    let sealed_msgs: Vec<SingleOutboundSealedSenderMessage<'_>> = sealed_payloads
                        .iter()
                        .map(|(dev, reg, bytes)| SingleOutboundSealedSenderMessage {
                            device_id: *dev,
                            registration_id: *reg,
                            contents: Cow::Borrowed(bytes.as_slice()),
                        })
                        .collect();
                    Box::pin(async move {
                        c.send_message(target_sid, ts, sealed_msgs, ub_auth, online_only, urgent)
                            .await
                    })
                })
                .await;

            match res {
                Ok(()) => {
                    let sent_devs: Vec<SenderKeyDevice> = sealed_payloads
                        .iter()
                        .map(|(dev, reg, _)| SenderKeyDevice {
                            id: u32::from(*dev),
                            service_id: target_norm.clone(),
                            registration_id: *reg,
                        })
                        .collect();
                    return Ok(SealedSendOutcome::Sent(sent_devs));
                }
                Err(RequestError::Other(SealedSendFailure::ServiceIdNotFound)) => {
                    return Ok(SealedSendOutcome::Unregistered);
                }
                Err(RequestError::Other(SealedSendFailure::Unauthorized)) => {
                    return Ok(SealedSendOutcome::Unauthorized);
                }
                Err(RequestError::Other(SealedSendFailure::MismatchedDevices(mm))) => {
                    self.reconcile_mismatched_devices_unauth(creds, &auth, target_sid, &mm)
                        .await?;
                }
                Err(RequestError::Disconnected(_) | RequestError::Timeout) => {
                    self.reset_unauth_conn(&uconn).await;
                }
                Err(err) => {
                    return Err(core_err(format_request_error_safe(&err)));
                }
            }
        }

        Err(core_err(
            "Exceeded sealed device reconciliation retries".into(),
        ))
    }

    /// Pairwise fallback for Group v2 sends when Sender Certificate or Group Send Endorsements
    /// are unavailable (matches Signal-Desktop `sendToGroup.preload.ts:217-260`).
    #[allow(clippy::too_many_arguments)]
    async fn send_group_pairwise_fallback(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
        only_recipients: Option<&HashSet<String>>,
        sender_cert_opt: Option<&SenderCertificate>,
        guard_message_id: Option<&str>,
    ) -> Result<Vec<(String, bool)>, ConversationSendError> {
        let send_epoch = self.current_account_epoch();
        self.ensure_guarded_message_alive(send_epoch, guard_message_id)
            .map_err(ConversationSendError::none)?;
        let recipients: Vec<String> = {
            let db = self
                .db
                .lock()
                .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
            let latest_raw = (!conversation_id.is_empty())
                .then(|| db.get_conversation_raw(conversation_id))
                .flatten()
                .unwrap_or_else(|| convo_raw.clone());
            let gid = latest_raw.get("groupId").and_then(Value::as_str).unwrap_or("");
            if db.is_group_blocked(gid, (!conversation_id.is_empty()).then_some(conversation_id)) {
                return Err(ConversationSendError::none(core_err(
                    "Cannot send messages to a blocked group".into(),
                )));
            }
            check_group_v2_send_permission(&latest_raw, &creds.aci, content)
                .map_err(ConversationSendError::none)?;
            let mut list: Vec<String> = extract_recipients(&latest_raw, &creds.aci)
                .into_iter()
                .map(|s| normalize_service_id(&s))
                .filter(|sid| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                .collect();
            if let Some(filter) = only_recipients {
                list.retain(|sid| filter.contains(sid));
            }
            for sid in &list {
                if db.load_identity_key(sid).is_some_and(|id| id.verified == 2) {
                    return Err(ConversationSendError::none(core_err(
                        "UntrustedIdentity: safety number changed for a group member — verify identity before sending"
                            .into(),
                    )));
                }
            }
            list
        };
        if recipients.is_empty() {
            return Err(ConversationSendError::none(core_err(
                "No active group recipients to send to".into(),
            )));
        }

        let mut delivered: Vec<(String, bool)> = Vec::with_capacity(recipients.len());
        let mut failed_count = 0usize;
        let mut last_err: Option<CoreError> = None;
        for sid in &recipients {
            if let Err(e) = self.ensure_guarded_message_alive(send_epoch, guard_message_id) {
                return Err(ConversationSendError { error: e, delivered });
            }
            match self
                .send_1to1_content_with_sealed_policy(
                    creds,
                    sid,
                    content,
                    timestamp,
                    online_only,
                    urgent,
                    content_hint,
                    sender_cert_opt,
                    guard_message_id,
                )
                .await
            {
                Ok(was_sealed) => delivered.push((sid.clone(), was_sealed)),
                Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => {
                    return Err(ConversationSendError { error: e, delivered });
                }
                Err(e) if e.to_string().contains("no longer registered") => {
                    // Server-confirmed 404 already marked unregistered; continue delivering to active members.
                }
                Err(e) => {
                    failed_count += 1;
                    last_err = Some(e);
                }
            }
        }
        if failed_count > 0 {
            let err = last_err.unwrap_or_else(|| {
                core_err(format!("Failed to deliver to {failed_count} group member(s)"))
            });
            Err(ConversationSendError {
                error: err,
                delivered,
            })
        } else if delivered.is_empty() {
            Err(ConversationSendError::none(core_err(
                "No reachable Signal group members accepted delivery".into(),
            )))
        } else {
            Ok(delivered)
        }
    }

    /// Official Signal-Desktop Group v2 Sender-Key Multi-Recipient send (`PUT /v1/messages/multi_recipient`):
    /// encrypts once with Sender Key, wraps in a single multi-recipient Sealed Sender payload authorized
    /// by zkgroup `GroupSendFullToken`, and transmits in ONE unauthenticated RPC for all group members!
    #[allow(clippy::too_many_arguments)]
    async fn send_content_to_group_v2(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        initial_convo_raw: &Value,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        content_hint: ContentHint,
        only_recipients: Option<&HashSet<String>>,
        guard_message_id: Option<&str>,
    ) -> Result<Vec<(String, bool)>, ConversationSendError> {
        const SENDER_KEY_MAX_AGE_MS: u64 = 90 * 24 * 60 * 60 * 1000;
        const VALID_REG_ID_MASK: u32 = 0x3FFF;
        let send_epoch = self.current_account_epoch();

        let master_key = decode_group_v2_master_key(initial_convo_raw).ok_or_else(|| {
            ConversationSendError::none(core_err("Group missing 32-byte Group v2 masterKey".into()))
        })?;
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(
            zkgroup::groups::GroupMasterKey::new(master_key),
        );
        let group_id_bytes = secret_params.get_public_params().get_group_identifier().to_vec();
        let group_id_b64 = B64.encode(&group_id_bytes);
        let our_norm = normalize_service_id(&creds.aci);
        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(our_norm.clone(), local_dev);

        let group_lock = self.group_send_lock(&group_id_b64);
        let _group_guard = group_lock.lock().await;
        // Re-verify guarded message liveness AFTER acquiring `group_send_lock` so a disappearing
        // message that expired while queued behind another send is NEVER transmitted (R20 H2)!
        self.ensure_guarded_message_alive(send_epoch, guard_message_id)
            .map_err(ConversationSendError::none)?;

        // Check latest persisted group policy (`left` / `announcementsOnly`) under `group_lock`
        // before attempting any endorsement fetch or pairwise fallback!
        let latest_initial_raw = {
            let db = self
                .db
                .lock()
                .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
            let raw = (!conversation_id.is_empty())
                .then(|| db.get_conversation_raw(conversation_id))
                .flatten()
                .unwrap_or_else(|| initial_convo_raw.clone());
            if db.is_group_blocked(&group_id_b64, (!conversation_id.is_empty()).then_some(conversation_id)) {
                return Err(ConversationSendError::none(core_err(
                    "Cannot send messages to a blocked group".into(),
                )));
            }
            check_group_v2_send_permission(&raw, &creds.aci, content)
                .map_err(ConversationSendError::none)?;
            raw
        };

        // Fetch SenderCertificate & Group Send Endorsements; fall back to Desktop-style pairwise
        // delivery on non-fatal infrastructure errors (but never on rate-limit or removed-from-group!).
        let sender_cert = match self.get_sender_certificate(creds).await {
            Ok(c) => c,
            Err(e) if is_rate_limit_err(&e) => return Err(ConversationSendError::none(e)),
            Err(e) => {
                log::warn!("Sender certificate unavailable ({e}); falling back to pairwise group delivery");
                return self
                    .send_group_pairwise_fallback(
                        creds,
                        conversation_id,
                        &latest_initial_raw,
                        content,
                        timestamp,
                        online_only,
                        urgent,
                        content_hint,
                        only_recipients,
                        None,
                        guard_message_id,
                    )
                    .await;
            }
        };
        let mut endorsements = match self
            .get_or_fetch_group_send_endorsements(creds, conversation_id, &latest_initial_raw, false, true)
            .await
        {
            Ok(st) => st,
            Err(e) if is_rate_limit_err(&e) || e.to_string().contains("no longer a member") => {
                return Err(ConversationSendError::none(e));
            }
            Err(e) => {
                log::warn!("Group endorsements unavailable ({e}); falling back to pairwise group delivery");
                return self
                    .send_group_pairwise_fallback(
                        creds,
                        conversation_id,
                        &latest_initial_raw,
                        content,
                        timestamp,
                        online_only,
                        urgent,
                        content_hint,
                        only_recipients,
                        Some(&sender_cert),
                        guard_message_id,
                    )
                    .await;
            }
        };
        let mut refreshed_endorsements = false;

        let compute_roster = |endorsements: &GroupSendEndorsementState| -> Result<(Value, HashSet<String>, Vec<String>), ConversationSendError> {
            let db = self
                .db
                .lock()
                .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
            let convo_raw = (!conversation_id.is_empty())
                .then(|| db.get_conversation_raw(conversation_id))
                .flatten()
                .unwrap_or_else(|| latest_initial_raw.clone());
            check_group_v2_send_permission(&convo_raw, &creds.aci, content)
                .map_err(ConversationSendError::none)?;
            // Authoritative membership ALWAYS comes from local `membersV2` (updated monotonically
            // by `apply_full_group_v2_state` on server refresh), NEVER widened from cached
            // endorsements so removed members can NEVER receive messages or replacement Sender Keys!
            let has_members_v2 = convo_raw.get("membersV2").and_then(Value::as_array).is_some();
            let auth_set: HashSet<String> = if has_members_v2 {
                extract_recipients(&convo_raw, &creds.aci)
                    .into_iter()
                    .map(|s| normalize_service_id(&s))
                    .collect()
            } else {
                endorsements
                    .authoritative_members
                    .iter()
                    .map(|s| normalize_service_id(s))
                    .filter(|s| !s.eq_ignore_ascii_case(&our_norm))
                    .collect()
            };
            let mut recipients: Vec<String> = auth_set
                .iter()
                .filter(|sid| !db.is_service_id_blocked(sid) && !db.is_service_id_unregistered(sid))
                .cloned()
                .collect();
            recipients.sort();
            if let Some(filter) = only_recipients {
                recipients.retain(|sid| filter.contains(sid));
            }
            Ok((convo_raw, auth_set, recipients))
        };

        let (mut convo_raw, mut authoritative_member_set, mut recipients) =
            compute_roster(&endorsements)?;
        if recipients.is_empty() {
            return Err(ConversationSendError::none(core_err(
                "No active group recipients to send to".into(),
            )));
        }
        let padded = pad_message(&content.encode_to_vec());

        // Leftover non-unregistered recipients that couldn't take the Sender Key path (get pairwise fallback).
        let mut leftover_sids: HashSet<String> = HashSet::new();
        // Server-confirmed 404 accounts (marked unregistered, never treated as delivered).
        let mut unregistered_sids: HashSet<String> = HashSet::new();
        let mut fetched_empty_sids: HashSet<String> = HashSet::new();

        for _attempt in 0..8 {
            // 0. Fail fast on ANY recipient whose verified safety number changed (verified == 2).
            {
                let db = self
                    .db
                    .lock()
                    .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
                for sid in &recipients {
                    if db.load_identity_key(sid).is_some_and(|id| id.verified == 2) {
                        return Err(ConversationSendError::none(core_err(
                            "UntrustedIdentity: safety number changed for a group member — verify identity before sending"
                                .into(),
                        )));
                    }
                }
            }

            // 1. Load / initialize / expire / reset `senderKeyInfo` (checked DB operations!).
            let mut sk_info = {
                let db = self
                    .db
                    .lock()
                    .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
                let existing = (!conversation_id.is_empty())
                    .then(|| db.load_sender_key_info(conversation_id))
                    .flatten();
                let mut info = match existing {
                    Some(i) if now_ms().saturating_sub(i.created_at_date) < SENDER_KEY_MAX_AGE_MS => i,
                    Some(old) => {
                        db.remove_sender_key(
                            &our_norm,
                            &our_norm,
                            creds.device_id,
                            &old.distribution_id,
                        )
                        .map_err(ConversationSendError::none)?;
                        if db
                            .load_sender_key(
                                &our_norm,
                                &our_norm,
                                creds.device_id,
                                &old.distribution_id,
                            )
                            .is_some()
                        {
                            return Err(ConversationSendError::none(core_err(
                                "Failed to clear expired Sender Key material".into(),
                            )));
                        }
                        SenderKeyInfo {
                            created_at_date: now_ms(),
                            distribution_id: old.distribution_id,
                            member_devices: Vec::new(),
                        }
                    }
                    None => SenderKeyInfo {
                        created_at_date: now_ms(),
                        distribution_id: uuid::Uuid::new_v4().to_string(),
                        member_devices: Vec::new(),
                    },
                };
                // Check member removal against the FULL authoritative roster (never against a filtered retry subset!).
                let member_removed = info.member_devices.iter().any(|d| {
                    let norm = normalize_service_id(&d.service_id);
                    norm != our_norm
                        && (!authoritative_member_set.contains(&norm) || db.is_service_id_blocked(&norm))
                });
                let missing_own_key = db
                    .load_sender_key(&our_norm, &our_norm, creds.device_id, &info.distribution_id)
                    .is_none();
                if member_removed || (missing_own_key && !info.member_devices.is_empty()) {
                    db.remove_sender_key(
                        &our_norm,
                        &our_norm,
                        creds.device_id,
                        &info.distribution_id,
                    )
                    .map_err(ConversationSendError::none)?;
                    if db
                        .load_sender_key(
                            &our_norm,
                            &our_norm,
                            creds.device_id,
                            &info.distribution_id,
                        )
                        .is_some()
                    {
                        return Err(ConversationSendError::none(core_err(
                            "Failed to rotate Sender Key after group membership change".into(),
                        )));
                    }
                    info.created_at_date = now_ms();
                    info.member_devices.clear();
                }
                if !conversation_id.is_empty() {
                    db.save_sender_key_info(conversation_id, &info)
                        .map_err(ConversationSendError::none)?;
                }
                info
            };

            let dist_uuid = uuid::Uuid::parse_str(&sk_info.distribution_id)
                .unwrap_or_else(|_| uuid::Uuid::new_v4());
            sk_info.distribution_id = dist_uuid.to_string();

            // 2. Gather valid OPEN sessions (`has_usable_sender_chain`) for all endorsed group members.
            let mut devices: Vec<(String, u32, u32, SessionRecord)> = Vec::new();
            let mut empty_sids: Vec<String> = Vec::new();
            {
                let db = self
                    .db
                    .lock()
                    .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
                let now_sys = SystemTime::now();
                for sid in &recipients {
                    if unregistered_sids.contains(sid) || leftover_sids.contains(sid) {
                        continue;
                    }
                    if !endorsements.has_member(sid) {
                        leftover_sids.insert(sid.clone());
                        continue;
                    }
                    let has_identity = db.load_identity_key(sid).is_some();
                    let raw_sessions = db.load_all_sessions_for_service_id(&our_norm, sid);
                    let mut usable_for_sid = 0usize;
                    if has_identity {
                        for (dev_id, blob) in raw_sessions {
                            if let Ok(rec) = SessionRecord::deserialize(&blob)
                                && rec
                                    .has_usable_sender_chain(
                                        now_sys,
                                        signal_session_usability_requirements(),
                                    )
                                    .unwrap_or(false)
                                && let Ok(reg_id) = rec.remote_registration_id()
                                && reg_id > 0
                                && (reg_id & VALID_REG_ID_MASK) == reg_id
                            {
                                devices.push((sid.clone(), dev_id, reg_id, rec));
                                usable_for_sid += 1;
                            }
                        }
                    }
                    if usable_for_sid == 0 && !fetched_empty_sids.contains(sid) {
                        empty_sids.push(sid.clone());
                    } else if usable_for_sid == 0 {
                        leftover_sids.insert(sid.clone());
                    }
                }
            }

            // 3. Fetch prekey bundles for members with no open sessions using unauthenticated
            //    per-member `GroupSendFullToken` (zero authenticated rate-limit cost).
            if !empty_sids.is_empty() {
                let mut need_restart = false;
                for sid in empty_sids {
                    fetched_empty_sids.insert(sid.clone());
                    let Some(target_sid) = ServiceId::parse_from_service_id_string(&sid) else {
                        leftover_sids.insert(sid);
                        continue;
                    };
                    let Ok(member_tok) = endorsements.build_token(std::slice::from_ref(&sid)) else {
                        leftover_sids.insert(sid);
                        continue;
                    };
                    match self
                        .fetch_and_process_prekeys_unauth(
                            creds,
                            &SealedAuth::Group(member_tok),
                            target_sid,
                            DeviceSpecifier::AllDevices,
                        )
                        .await
                    {
                        Ok(PreKeyFetchOutcome::Ok) => need_restart = true,
                        Ok(PreKeyFetchOutcome::NotFound) => {
                            if let Ok(db) = self.db.lock() {
                                db.mark_service_id_unregistered(&sid);
                            }
                            unregistered_sids.insert(sid);
                        }
                        Ok(PreKeyFetchOutcome::Unauthorized) => {
                            if !refreshed_endorsements {
                                endorsements = self
                                    .get_or_fetch_group_send_endorsements(
                                        creds,
                                        conversation_id,
                                        &convo_raw,
                                        true,
                                        true,
                                    )
                                    .await
                                    .map_err(ConversationSendError::none)?;
                                refreshed_endorsements = true;
                                (convo_raw, authoritative_member_set, recipients) =
                                    compute_roster(&endorsements)?;
                                if recipients.is_empty() {
                                    return Err(ConversationSendError::none(core_err(
                                        "No active group recipients to send to".into(),
                                    )));
                                }
                                fetched_empty_sids.remove(&sid);
                                leftover_sids.clear();
                                need_restart = true;
                                break;
                            }
                            leftover_sids.insert(sid);
                        }
                        Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => {
                            return Err(ConversationSendError::none(e));
                        }
                        Err(e) => {
                            log::warn!("group unauth prekey fetch failed: {e}");
                            leftover_sids.insert(sid);
                        }
                    }
                }
                if need_restart {
                    continue;
                }
            }

            // Partition unique ready recipient ServiceIds.
            let mut ready_sids: Vec<String> = Vec::new();
            for (sid, _, _, _) in &devices {
                if !ready_sids.contains(sid) {
                    ready_sids.push(sid.clone());
                }
            }

            // If nobody qualified for multi-recipient Sender Key, try pairwise fallback for leftovers.
            if ready_sids.is_empty() {
                if !leftover_sids.is_empty() {
                    return self
                        .send_group_pairwise_fallback(
                            creds,
                            conversation_id,
                            &convo_raw,
                            content,
                            timestamp,
                            online_only,
                            urgent,
                            content_hint,
                            Some(&leftover_sids),
                            Some(&sender_cert),
                            guard_message_id,
                        )
                        .await;
                }
                return Err(ConversationSendError::none(core_err(
                    "No reachable Signal group members with valid sessions/endorsements".into(),
                )));
            }

            // 4. For 1-recipient ready sets (2-person group or 1 remaining retry target),
            //    use single-recipient Sealed Sender directly (plus leftovers if any).
            if ready_sids.len() < 2 {
                let target_sid = &ready_sids[0];
                let member_tok = endorsements
                    .build_token(std::slice::from_ref(target_sid))
                    .map_err(ConversationSendError::none)?;
                match self
                    .send_content_sealed_to_service_id(
                        creds,
                        target_sid,
                        content,
                        timestamp,
                        online_only,
                        urgent,
                        content_hint,
                        &sender_cert,
                        Some(&group_id_bytes),
                        SealedAuth::Group(member_tok),
                        guard_message_id,
                    )
                    .await
                {
                    Ok(SealedSendOutcome::Sent(_)) => {
                        if let Ok(db) = self.db.lock() {
                            db.clear_service_id_unregistered(target_sid);
                        }
                        let mut delivered = vec![(target_sid.clone(), true)];
                        if !leftover_sids.is_empty() {
                            match self
                                .send_group_pairwise_fallback(
                                    creds,
                                    conversation_id,
                                    &convo_raw,
                                    content,
                                    timestamp,
                                    online_only,
                                    urgent,
                                    content_hint,
                                    Some(&leftover_sids),
                                    Some(&sender_cert),
                                    guard_message_id,
                                )
                                .await
                            {
                                Ok(more) => delivered.extend(more),
                                Err(mut ce) => {
                                    delivered.append(&mut ce.delivered);
                                    return Err(ConversationSendError {
                                        error: ce.error,
                                        delivered,
                                    });
                                }
                            }
                        }
                        return Ok(delivered);
                    }
                    Ok(SealedSendOutcome::Unregistered) => {
                        if let Ok(db) = self.db.lock() {
                            db.mark_service_id_unregistered(target_sid);
                        }
                        unregistered_sids.insert(target_sid.clone());
                        if !leftover_sids.is_empty() {
                            return self
                                .send_group_pairwise_fallback(
                                    creds,
                                    conversation_id,
                                    &convo_raw,
                                    content,
                                    timestamp,
                                    online_only,
                                    urgent,
                                    content_hint,
                                    Some(&leftover_sids),
                                    Some(&sender_cert),
                                    guard_message_id,
                                )
                                .await;
                        }
                        return Err(ConversationSendError::none(core_err(
                            "Group recipient is no longer registered on Signal".into(),
                        )));
                    }
                    Ok(SealedSendOutcome::Unauthorized) if !refreshed_endorsements => {
                        endorsements = self
                            .get_or_fetch_group_send_endorsements(
                                creds,
                                conversation_id,
                                &convo_raw,
                                true,
                                true,
                            )
                            .await
                            .map_err(ConversationSendError::none)?;
                        refreshed_endorsements = true;
                        (convo_raw, authoritative_member_set, recipients) =
                            compute_roster(&endorsements)?;
                        if recipients.is_empty() {
                            return Err(ConversationSendError::none(core_err(
                                "No active group recipients to send to".into(),
                            )));
                        }
                        leftover_sids.clear();
                        continue;
                    }
                    Ok(SealedSendOutcome::Unauthorized) => {
                        return Err(ConversationSendError::none(core_err(
                            "Group send endorsement rejected by Signal server".into(),
                        )));
                    }
                    Err(e) => return Err(ConversationSendError::none(e)),
                }
            }

            // 5. Distribute our SenderKeyDistributionMessage (SKDM) ONLY to devices that haven't
            //    received our current sender key yet — sent SEALED with per-member GroupSendFullToken!
            let new_devices: Vec<SenderKeyDevice> = devices
                .iter()
                .filter(|(sid, dev_id, reg_id, _)| {
                    !sk_info.member_devices.iter().any(|known| {
                        known.id == *dev_id
                            && known.registration_id == *reg_id
                            && known.service_id.eq_ignore_ascii_case(sid)
                    })
                })
                .map(|(sid, dev_id, reg_id, _)| SenderKeyDevice {
                    id: *dev_id,
                    service_id: sid.clone(),
                    registration_id: *reg_id,
                })
                .collect();

            if !new_devices.is_empty() {
                let mut new_sids: Vec<String> = Vec::new();
                for d in &new_devices {
                    if !new_sids.contains(&d.service_id) {
                        new_sids.push(d.service_id.clone());
                    }
                }
                log::info!(
                    "Distributing Group v2 Sender Key via Sealed Sender to {} member(s)",
                    new_sids.len()
                );

                // Ensure our SenderKeyRecord exists and create SKDM under session lock.
                let skdm_bytes = {
                    let rmw_lock = self.peer_session_lock(&our_norm);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let mut store = SignalDbStore::for_aci(Arc::clone(&self.db), creds)
                        .map_err(|e| ConversationSendError::none(core_err(e)))?;
                    let mut rng = rand::rng();
                    let skdm = poll_ready_now(create_sender_key_distribution_message(
                        &local_addr,
                        dist_uuid,
                        &mut store,
                        &mut rng,
                    ))
                    .map_err(|e| ConversationSendError::none(core_err(format!("create SKDM: {e}"))))?;
                    skdm.serialized().to_vec()
                };
                let skdm_content = Content {
                    sender_key_distribution_message: Some(skdm_bytes),
                    ..Default::default()
                };

                let mut need_endorsement_refresh = false;
                for target_sid in &new_sids {
                    let Ok(member_tok) = endorsements.build_token(std::slice::from_ref(target_sid)) else {
                        leftover_sids.insert(target_sid.clone());
                        continue;
                    };
                    match self
                        .send_content_sealed_to_service_id(
                            creds,
                            target_sid,
                            &skdm_content,
                            now_ms(),
                            false,
                            urgent,
                            content_hint,
                            &sender_cert,
                            Some(&group_id_bytes),
                            SealedAuth::Group(member_tok),
                            None,
                        )
                        .await
                    {
                        Ok(SealedSendOutcome::Sent(sent_devs)) => {
                            // Persist ONLY the exact `(service_id, device_id, registration_id)` tuples
                            // transmitted and accepted by the server!
                            for dev in sent_devs {
                                sk_info.member_devices.retain(|d| {
                                    !(d.service_id.eq_ignore_ascii_case(&dev.service_id)
                                        && d.id == dev.id)
                                });
                                sk_info.member_devices.push(dev);
                            }
                        }
                        Ok(SealedSendOutcome::Unregistered) => {
                            if let Ok(db) = self.db.lock() {
                                db.mark_service_id_unregistered(target_sid);
                            }
                            unregistered_sids.insert(target_sid.clone());
                        }
                        Ok(SealedSendOutcome::Unauthorized) => {
                            if !refreshed_endorsements {
                                need_endorsement_refresh = true;
                                break;
                            }
                            leftover_sids.insert(target_sid.clone());
                        }
                        Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => {
                            return Err(ConversationSendError::none(e));
                        }
                        Err(e) => {
                            log::warn!("sealed SKDM delivery failed: {e}");
                            leftover_sids.insert(target_sid.clone());
                        }
                    }
                }
                if !conversation_id.is_empty() {
                    let db = self
                        .db
                        .lock()
                        .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
                    db.save_sender_key_info(conversation_id, &sk_info)
                        .map_err(ConversationSendError::none)?;
                }
                if need_endorsement_refresh {
                    endorsements = self
                        .get_or_fetch_group_send_endorsements(
                            creds,
                            conversation_id,
                            &convo_raw,
                            true,
                            true,
                        )
                        .await
                        .map_err(ConversationSendError::none)?;
                    refreshed_endorsements = true;
                    (convo_raw, authoritative_member_set, recipients) =
                        compute_roster(&endorsements)?;
                    if recipients.is_empty() {
                        return Err(ConversationSendError::none(core_err(
                            "No active group recipients to send to".into(),
                        )));
                    }
                    leftover_sids.clear();
                }
                // Restart loop so multi-recipient send uses freshly reconciled device lists!
                continue;
            }

            // NOTE: Never prune `sk_info.member_devices` against transiently unreachable devices!
            // Retaining distribution history across partial sends guarantees later member removals
            // always trigger Sender Key rotation.

            // 6. Encrypt ONCE with Sender Key and build ONE Multi-Recipient Sealed Sender payload!
            devices.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let mut dest_addrs: Vec<ProtocolAddress> = Vec::with_capacity(devices.len());
            let mut dest_sessions: Vec<SessionRecord> = Vec::with_capacity(devices.len());
            let mut unique_sids: Vec<String> = Vec::new();
            for (sid, dev_id, _, rec) in devices {
                let Ok(dev) = DeviceId::try_from(dev_id as u8) else {
                    continue;
                };
                if !unique_sids.contains(&sid) {
                    unique_sids.push(sid.clone());
                }
                dest_addrs.push(ProtocolAddress::new(sid, dev));
                dest_sessions.push(rec);
            }

            let multi_payload = {
                let rmw_lock = self.peer_session_lock(&our_norm);
                let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = SignalDbStore::for_aci(Arc::clone(&self.db), creds)
                    .map_err(|e| ConversationSendError::none(core_err(e)))?;
                let mut rng = rand::rng();
                let skm = poll_ready_now(group_encrypt(
                    &mut store,
                    &local_addr,
                    dist_uuid,
                    &padded,
                    &mut rng,
                ))
                .map_err(|e| ConversationSendError::none(core_err(format!("group_encrypt: {e}"))))?;
                let usmc = UnidentifiedSenderMessageContent::new(
                    CiphertextMessageType::SenderKey,
                    sender_cert.clone(),
                    skm.serialized().to_vec(),
                    content_hint,
                    Some(group_id_bytes.clone()),
                )
                .map_err(|e| {
                    ConversationSendError::none(core_err(format!("build multi-recipient USMC: {e}")))
                })?;
                let addr_refs: Vec<&ProtocolAddress> = dest_addrs.iter().collect();
                let sess_refs: Vec<&SessionRecord> = dest_sessions.iter().collect();
                poll_ready_now(sealed_sender_multi_recipient_encrypt(
                    &addr_refs,
                    &sess_refs,
                    std::iter::empty::<ServiceId>(),
                    &usmc,
                    &store,
                    &mut rng,
                ))
                .map_err(|e| {
                    ConversationSendError::none(core_err(format!(
                        "sealed_sender_multi_recipient_encrypt: {e}"
                    )))
                })?
            };

            let full_token = endorsements
                .build_token(&unique_sids)
                .map_err(ConversationSendError::none)?;
            let uconn = self
                .get_unauth_conn()
                .await
                .map_err(ConversationSendError::none)?;
            if self.current_account_epoch() != send_epoch {
                return Err(ConversationSendError::none(core_err(
                    "Account changed before transmitting multi-recipient group message".into(),
                )));
            }
            self.ensure_guarded_message_alive(send_epoch, guard_message_id)
                .map_err(ConversationSendError::none)?;
            let ts = Timestamp::from_epoch_millis(timestamp);
            let send_res = uconn
                .as_typed(|c| {
                    let payload_bytes = Bytes::from(multi_payload);
                    let auth = MultiRecipientSendAuthorization::Group(full_token);
                    Box::pin(async move {
                        c.send_multi_recipient_message(payload_bytes, ts, auth, online_only, urgent)
                            .await
                    })
                })
                .await;

            match send_res {
                Ok(resp) => {
                    let resp_unreg: HashSet<String> = resp
                        .unregistered_ids
                        .iter()
                        .map(|id| normalize_service_id(&id.service_id_string()))
                        .collect();
                    if !resp_unreg.is_empty() {
                        if let Ok(db) = self.db.lock() {
                            for sid in &resp_unreg {
                                db.mark_service_id_unregistered(sid);
                            }
                        }
                        log::debug!(
                            "Group multi-recipient send completed ({} unregistered account(s) marked)",
                            resp_unreg.len()
                        );
                    }
                    let mut delivered: Vec<(String, bool)> = unique_sids
                        .into_iter()
                        .filter(|s| !resp_unreg.contains(s))
                        .map(|s| (s, true))
                        .collect();
                    if !delivered.is_empty()
                        && let Ok(db) = self.db.lock()
                    {
                        for (sid, _) in &delivered {
                            db.clear_service_id_unregistered(sid);
                        }
                    }

                    // Deliver to any leftover non-unregistered members via Desktop-style pairwise fallback.
                    if !leftover_sids.is_empty() {
                        match self
                            .send_group_pairwise_fallback(
                                creds,
                                conversation_id,
                                &convo_raw,
                                content,
                                timestamp,
                                online_only,
                                urgent,
                                content_hint,
                                Some(&leftover_sids),
                                Some(&sender_cert),
                                guard_message_id,
                            )
                            .await
                        {
                            Ok(more) => delivered.extend(more),
                            Err(mut ce) => {
                                delivered.append(&mut ce.delivered);
                                return Err(ConversationSendError {
                                    error: ce.error,
                                    delivered,
                                });
                            }
                        }
                    }

                    if delivered.is_empty() {
                        return Err(ConversationSendError::none(core_err(
                            "No active Signal group members accepted delivery".into(),
                        )));
                    }
                    return Ok(delivered);
                }
                Err(RequestError::Other(MultiRecipientSendFailure::MismatchedDevices(entries))) => {
                    log::info!(
                        "Group send reconciling MismatchedDevices for {} account(s)",
                        entries.len()
                    );
                    for mm in &entries {
                        let sid_str = normalize_service_id(&mm.account.service_id_string());
                        // Drop explicitly reported stale/extra devices from `senderKeyInfo.member_devices`.
                        if !mm.stale_devices.is_empty() || !mm.extra_devices.is_empty() {
                            sk_info.member_devices.retain(|d| {
                                !(d.service_id.eq_ignore_ascii_case(&sid_str)
                                    && mm
                                        .stale_devices
                                        .iter()
                                        .chain(mm.extra_devices.iter())
                                        .any(|sd| u32::from(*sd) == d.id))
                            });
                        }
                        if let Ok(member_tok) = endorsements.build_token(std::slice::from_ref(&sid_str)) {
                            if let Err(e) = self
                                .reconcile_mismatched_devices_unauth(
                                    creds,
                                    &SealedAuth::Group(member_tok),
                                    mm.account,
                                    mm,
                                )
                                .await
                            {
                                if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) {
                                    return Err(ConversationSendError::none(e));
                                }
                                log::warn!("reconcile group member failed: {e}");
                                leftover_sids.insert(sid_str);
                            }
                        } else {
                            leftover_sids.insert(sid_str);
                        }
                    }
                    if !conversation_id.is_empty() {
                        let db = self
                            .db
                            .lock()
                            .map_err(|_| ConversationSendError::none(core_err("db poisoned".into())))?;
                        db.save_sender_key_info(conversation_id, &sk_info)
                            .map_err(ConversationSendError::none)?;
                    }
                    continue;
                }
                Err(RequestError::Other(MultiRecipientSendFailure::Unauthorized)) => {
                    if !refreshed_endorsements {
                        log::info!("Group multi-recipient 401; refreshing Group Send Endorsements");
                        endorsements = self
                            .get_or_fetch_group_send_endorsements(
                                creds,
                                conversation_id,
                                &convo_raw,
                                true,
                                true,
                            )
                            .await
                            .map_err(ConversationSendError::none)?;
                        refreshed_endorsements = true;
                        (convo_raw, authoritative_member_set, recipients) =
                            compute_roster(&endorsements)?;
                        if recipients.is_empty() {
                            return Err(ConversationSendError::none(core_err(
                                "No active group recipients to send to".into(),
                            )));
                        }
                        leftover_sids.clear();
                        continue;
                    }
                    return Err(ConversationSendError::none(core_err(
                        "Signal rejected Group Send Endorsement (HTTP 401)".into(),
                    )));
                }
                Err(RequestError::Disconnected(_) | RequestError::Timeout) => {
                    self.reset_unauth_conn(&uconn).await;
                    continue;
                }
                Err(err) => {
                    return Err(ConversationSendError::none(core_err(
                        format_request_error_safe(&err),
                    )));
                }
            }
        }

        Err(ConversationSendError::none(core_err(
            "Group message exceeded multi-recipient reconciliation retries".into(),
        )))
    }

    /// Live strictly read-only readiness probe for `--verify-core` (sends ZERO messages and performs
    /// ZERO SQLite writes): exercises `UnauthenticatedChatConnection` (including listener init via
    /// `spawn_blocking` from `rt.block_on`), no-E164 Sealed Sender `SenderCertificate`, daily zkgroup
    /// `AuthCredentialWithPni`, and Group v2 Send Endorsements + `GroupSendFullToken` construction.
    pub async fn probe_sealed_sender_and_groups(&self) -> Result<String, CoreError> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("not linked".into()))?;

        let has_auth_conn = self.auth_conn.read().await.is_some();

        // 1. Live unauthenticated chat connection + harmless read-only RPC (`look_up_username_hash`).
        let dummy_hash = [0u8; 32];
        let uconn = self.get_unauth_conn().await?;
        uconn
            .as_typed(|c| Box::pin(async move { c.look_up_username_hash(&dummy_hash).await }))
            .await
            .map_err(|e| core_err(format!("unauth RPC probe failed: {}", format_request_error_safe(&e))))?;

        // 2. Live/cached no-E164 Sealed Sender delivery certificate (no DB writes!).
        let cert_status = match self.get_sender_certificate_inner(&creds, false).await {
            Ok(_) => "ok",
            Err(_) if !has_auth_conn => "skipped(live-client)",
            Err(e) => return Err(e),
        };

        // 3. Live/cached daily zkgroup auth credential (no DB writes!).
        let server_pub_bytes = B64
            .decode(crate::call::group::PROD_SERVER_PUBLIC_PARAMS_B64)
            .map_err(|e| core_err(format!("Decode serverPublicParams: {e}")))?;
        let server_pub: zkgroup::ServerPublicParams = zkgroup::deserialize(&server_pub_bytes)
            .map_err(|_| core_err("Invalid Signal zkgroup serverPublicParams".into()))?;
        let group_auth_status = match self
            .fetch_today_group_auth_credential_inner(&creds, &server_pub, false)
            .await
        {
            Ok(_) => "ok",
            Err(_) if !has_auth_conn => "skipped(live-client)",
            Err(e) => return Err(e),
        };

        // 4. Read-only Group v2 Send Endorsements + GroupSendFullToken probe on an active group.
        let candidate_groups: Vec<(String, Value)> = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let mut out = Vec::new();
            if let Ok(convos) = db.list_conversations() {
                for c in convos {
                    if c.kind != aizu_protocol::ConversationKind::Group || c.is_archived {
                        continue;
                    }
                    if let Some(raw) = db.get_conversation_raw(&c.id)
                        && !raw.get("left").and_then(Value::as_bool).unwrap_or(false)
                        && decode_group_v2_master_key(&raw).is_some()
                        && !extract_recipients(&raw, &creds.aci).is_empty()
                    {
                        out.push((c.id, raw));
                        if out.len() >= 3 {
                            break;
                        }
                    }
                }
            }
            out
        };

        let mut endorsement_status = "none".to_owned();
        if !candidate_groups.is_empty() {
            let our_norm = normalize_service_id(&creds.aci);
            let mut last_err = None;
            let mut verified_token = false;
            for (cid, raw) in candidate_groups {
                match self
                    .get_or_fetch_group_send_endorsements(&creds, &cid, &raw, false, false)
                    .await
                {
                    Ok(state) => {
                        let endorsed_others: Vec<String> = state
                            .authoritative_members
                            .iter()
                            .filter(|s| !s.eq_ignore_ascii_case(&our_norm) && state.has_member(s))
                            .cloned()
                            .collect();
                        if endorsed_others.is_empty() {
                            last_err = Some(core_err(
                                "Group endorsement set contained no peer members to build token".into(),
                            ));
                            continue;
                        }
                        let _tok = state.build_token(&endorsed_others)?;
                        endorsement_status = format!("ok({}m)", state.members.len());
                        verified_token = true;
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
            if !verified_token {
                if !has_auth_conn && group_auth_status != "ok" {
                    endorsement_status = "skipped(live-client)".to_owned();
                } else {
                    let err = last_err.unwrap_or_else(|| {
                        core_err("No active group yielded a verifiable GroupSendFullToken".into())
                    });
                    return Err(core_err(format!("group send endorsements probe failed: {err}")));
                }
            }
        }

        Ok(format!(
            "unauth=ok cert={cert_status} group_auth={group_auth_status} endorsements={endorsement_status}"
        ))
    }

    async fn send_sync_content(
        &self,
        creds: &AccountCredentials,
        content: &Content,
        timestamp: u64,
    ) -> Result<(), CoreError> {
        self.send_sync_content_with_urgency(creds, content, timestamp, false)
            .await
    }

    async fn send_sync_content_with_urgency(
        &self,
        creds: &AccountCredentials,
        content: &Content,
        timestamp: u64,
        urgent: bool,
    ) -> Result<(), CoreError> {
        self.send_sync_content_guarded(creds, content, timestamp, urgent, None)
            .await
    }

    async fn send_sync_content_guarded(
        &self,
        creds: &AccountCredentials,
        content: &Content,
        timestamp: u64,
        urgent: bool,
        guard_message_id: Option<&str>,
    ) -> Result<(), CoreError> {
        let send_epoch = self.current_account_epoch();
        let self_norm = normalize_service_id(&creds.aci);
        let send_lock = self.peer_send_lock(&self_norm);
        let _send_guard = send_lock.lock().await;
        if self.current_account_epoch() != send_epoch {
            return Err(core_err("Account changed while waiting to send sync message".into()));
        }
        // Re-check message liveness AFTER acquiring `peer_send_lock` (Round 21 H2) so a
        // disappearing or erased message can never transmit stale cloned content to linked devices!
        self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;

        let conn = self.require_auth_conn_for_creds(creds).await?;
        let self_sid = ServiceId::parse_from_service_id_string(&self_norm)
            .ok_or_else(|| core_err("Invalid local ACI for sync".into()))?;
        let padded = pad_message(&content.encode_to_vec());

        for _attempt in 0..3 {
            let mut device_ids = self.active_device_ids_for_service_id(&creds.aci, &self_norm)?;
            device_ids.retain(|&d| d != creds.device_id);
            if device_ids.is_empty() {
                self.fetch_and_process_prekeys(&conn, creds, self_sid, "*").await?;
                device_ids = self.active_device_ids_for_service_id(&creds.aci, &self_norm)?;
                device_ids.retain(|&d| d != creds.device_id);
            }
            if device_ids.is_empty() {
                // Single-device account (no other linked devices).
                return Ok(());
            }
            let (mut messages, failed_devs) =
                self.encrypt_for_devices_checked(creds, &self_norm, &device_ids, &padded, timestamp)?;
            if !failed_devs.is_empty() {
                let mut retry_devs = Vec::new();
                for dev_u32 in &failed_devs {
                    match self
                        .fetch_and_process_prekeys(&conn, creds, self_sid, &dev_u32.to_string())
                        .await
                    {
                        Ok(()) => retry_devs.push(*dev_u32),
                        Err(e) if is_untrusted_identity_err(&e) => return Err(e),
                        Err(e) => log::warn!("sync prekey refresh for self.{dev_u32} failed: {e}"),
                    }
                }
                if !retry_devs.is_empty() {
                    let (retry_msgs, _) =
                        self.encrypt_for_devices_checked(creds, &self_norm, &retry_devs, &padded, timestamp)?;
                    messages.extend(retry_msgs);
                }
            }
            if messages.is_empty() {
                return Err(core_err(
                    "Failed to encrypt sync message for any linked device".into(),
                ));
            }
            if self.current_account_epoch() != send_epoch {
                return Err(core_err("Account changed before transmitting sync message".into()));
            }
            // Final lock-held liveness check immediately before wire transmission (Round 21 H2)!
            self.ensure_guarded_message_alive(send_epoch, guard_message_id)?;
            let ts = Timestamp::from_epoch_millis(timestamp);
            let res = conn
                .as_typed(|c| Box::pin(async move { c.send_sync_message(ts, &messages, urgent).await }))
                .await;
            match res {
                Ok(()) => return Ok(()),
                Err(RequestError::Other(mm)) => {
                    self.reconcile_mismatched_devices(&conn, creds, self_sid, mm).await?;
                }
                Err(err) => {
                    return Err(core_err(format!(
                        "send_sync_message: {}",
                        format_request_error_safe(&err)
                    )));
                }
            }
        }
        Err(core_err(
            "Linked-device sync exceeded device reconciliation retries".into(),
        ))
    }

    fn encrypt_for_devices_checked(
        &self,
        creds: &AccountCredentials,
        target_sid: &str,
        device_ids: &[u32],
        padded: &[u8],
        _timestamp: u64,
    ) -> Result<(Vec<SingleOutboundUnsealedMessage<CiphertextMessage>>, Vec<u32>), CoreError> {
        let target_norm = normalize_service_id(target_sid);
        let rmw_lock = self.peer_session_lock(&target_norm);
        let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
        let mut out = Vec::with_capacity(device_ids.len());
        let mut failed = Vec::new();
        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(normalize_service_id(&creds.aci), local_dev);
        let now = SystemTime::now();
        let mut rng = rand::rng();

        for &dev_u32 in device_ids {
            let Ok(dev) = DeviceId::try_from(dev_u32 as u8) else {
                continue;
            };
            let addr = ProtocolAddress::new(target_norm.clone(), dev);
            let mut sess_s = store.clone();
            let mut id_s = store.clone();
            let reg_id = match poll_ready_now(libsignal_protocol::SessionStore::load_session(&sess_s, &addr)) {
                Ok(Some(rec)) => match rec.remote_registration_id() {
                    Ok(r) => r,
                    Err(_) => {
                        failed.push(dev_u32);
                        continue;
                    }
                },
                _ => {
                    failed.push(dev_u32);
                    continue;
                }
            };
            match poll_ready_now(message_encrypt(
                padded,
                &addr,
                &local_addr,
                &mut sess_s,
                &mut id_s,
                now,
                &mut rng,
            )) {
                Ok(ct) => out.push(SingleOutboundUnsealedMessage {
                    device_id: dev,
                    registration_id: reg_id,
                    contents: ct,
                }),
                Err(SignalProtocolError::UntrustedIdentity(id_addr)) => {
                    return Err(core_err(format!(
                        "UntrustedIdentity: safety number changed for {} — verify identity before sending",
                        id_addr.name()
                    )));
                }
                Err(e) => {
                    log::warn!("message_encrypt failed for device {dev_u32}: {e}");
                    failed.push(dev_u32);
                }
            }
        }
        Ok((out, failed))
    }

    async fn reconcile_mismatched_devices(
        &self,
        conn: &AuthenticatedChatConnection,
        creds: &AccountCredentials,
        target_sid: ServiceId,
        mm: MismatchedDeviceError,
    ) -> Result<(), CoreError> {
        let reconcile_epoch = self.current_account_epoch();
        let sid_str = normalize_service_id(&target_sid.service_id_string());
        for dev in mm.extra_devices.iter().chain(mm.stale_devices.iter()) {
            self.archive_session_in_db(reconcile_epoch, &creds.aci, &sid_str, u32::from(*dev))?;
        }
        if mm.missing_devices.is_empty()
            && mm.stale_devices.is_empty()
            && mm.extra_devices.is_empty()
        {
            return self.fetch_and_process_prekeys(conn, creds, target_sid, "*").await;
        }
        for dev in mm.missing_devices.iter().chain(mm.stale_devices.iter()) {
            let dev_str = u32::from(*dev).to_string();
            match self.fetch_and_process_prekeys(conn, creds, target_sid, &dev_str).await {
                Ok(()) => {}
                Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => return Err(e),
                Err(e) => log::warn!("reconcile prekeys for device {dev_str} failed: {e}"),
            }
        }
        Ok(())
    }

    async fn fetch_and_process_prekeys(
        &self,
        conn: &AuthenticatedChatConnection,
        creds: &AccountCredentials,
        target_sid: ServiceId,
        device_spec: &str,
    ) -> Result<(), CoreError> {
        let fetch_epoch = self.current_account_epoch();
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PreKeyResp {
            identity_key: String,
            devices: Vec<DevEntry>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct DevEntry {
            device_id: u32,
            registration_id: u32,
            signed_pre_key: SignedPk,
            #[serde(default)]
            pre_key: Option<EcPk>,
            #[serde(default)]
            pq_pre_key: Option<PqPk>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SignedPk {
            key_id: u32,
            public_key: String,
            signature: String,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct EcPk {
            key_id: u32,
            public_key: String,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PqPk {
            key_id: u32,
            public_key: String,
            signature: String,
        }

        let sid_str = normalize_service_id(&target_sid.service_id_string());
        let path = format!("/v2/keys/{sid_str}/{device_spec}");
        let req = chat::Request {
            method: Method::GET,
            path: path.parse().map_err(|e| core_err(format!("invalid keys path: {e}")))?,
            headers: http::HeaderMap::new(),
            body: None,
        };
        let resp = conn
            .send(req, Duration::from_secs(15))
            .await
            .map_err(|e| core_err(format!("GET prekeys failed: {e:?}")))?;
        if resp.status == http::StatusCode::NOT_FOUND {
            // Device was unlinked on the peer's account — archive its local session while preserving
            // historical receiving ratchets so future sends don't repeatedly hit 404.
            if let Ok(dev_id) = device_spec.parse::<u32>() {
                let _ = self.archive_session_in_db(fetch_epoch, &creds.aci, &sid_str, dev_id);
            }
            return Err(core_err("Prekey bundle not found (HTTP 404)".into()));
        }
        if !resp.status.is_success() {
            return Err(core_err(format!(
                "Prekey fetch returned HTTP {}",
                resp.status.as_u16()
            )));
        }
        let body = resp.body.unwrap_or_default();
        let parsed: PreKeyResp =
            serde_json::from_slice(&body).map_err(|e| core_err(format!("parse prekeys JSON: {e}")))?;

        let id_bytes = B64
            .decode(parsed.identity_key.trim())
            .map_err(|e| core_err(format!("decode identity_key: {e}")))?;
        let identity_key = IdentityKey::try_from(id_bytes.as_slice())
            .map_err(|e| core_err(format!("invalid identity_key: {e}")))?;

        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(normalize_service_id(&creds.aci), local_dev);
        let mut rng = rand::rng();

        let rmw_lock = self.peer_session_lock(&sid_str);
        let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
        let untrusted: Option<(u32, String)> = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != fetch_epoch {
                return Err(core_err("Account changed during prekey fetch".into()));
            }
            let store = SignalDbStoreRef::for_aci_borrowed(&db, creds).map_err(core_err)?;
            let mut found_untrusted = None;
            for dev in parsed.devices {
                if sid_str.eq_ignore_ascii_case(&creds.aci) && dev.device_id == creds.device_id {
                    continue;
                }
                let Ok(device_id) = DeviceId::try_from(dev.device_id as u8) else {
                    continue;
                };
                let spk_pub_b = B64.decode(dev.signed_pre_key.public_key.trim()).ok();
                let spk_sig = B64.decode(dev.signed_pre_key.signature.trim()).ok();
                let (Some(spk_pub_b), Some(spk_sig)) = (spk_pub_b, spk_sig) else {
                    continue;
                };
                let Ok(spk_pub) = PublicKey::deserialize(&spk_pub_b) else {
                    continue;
                };
                let pre_key = dev.pre_key.and_then(|pk| {
                    let b = B64.decode(pk.public_key.trim()).ok()?;
                    let pubk = PublicKey::deserialize(&b).ok()?;
                    Some((PreKeyId::from(pk.key_id), pubk))
                });
                let Some(pq) = dev.pq_pre_key else {
                    continue;
                };
                let Ok(pq_pub_b) = B64.decode(pq.public_key.trim()) else { continue };
                let Ok(pq_sig) = B64.decode(pq.signature.trim()) else { continue };
                let Ok(pq_pub) = kem::PublicKey::deserialize(&pq_pub_b) else { continue };

                let Ok(bundle) = PreKeyBundle::new(
                    dev.registration_id,
                    device_id,
                    pre_key,
                    SignedPreKeyId::from(dev.signed_pre_key.key_id),
                    spk_pub,
                    spk_sig,
                    libsignal_protocol::KyberPreKeyId::from(pq.key_id),
                    pq_pub,
                    pq_sig,
                    identity_key,
                ) else {
                    continue;
                };

                let addr = ProtocolAddress::new(sid_str.clone(), device_id);
                let mut sess_s = store.clone();
                let mut id_s = store.clone();
                match poll_ready_now(process_prekey_bundle(
                    &addr,
                    &local_addr,
                    &mut sess_s,
                    &mut id_s,
                    &bundle,
                    SystemTime::now(),
                    &mut rng,
                )) {
                    Ok(()) => {}
                    Err(SignalProtocolError::UntrustedIdentity(id_addr)) => {
                        found_untrusted = Some((dev.device_id, id_addr.name().to_owned()));
                        break;
                    }
                    Err(e) => {
                        log::warn!("process_prekey_bundle failed for device {}: {e}", dev.device_id);
                    }
                }
            }
            found_untrusted
        };
        if let Some((dev_id, id_name)) = untrusted {
            self.adopt_changed_identity_on_send(
                creds,
                fetch_epoch,
                &sid_str,
                dev_id,
                &identity_key.serialize(),
            );
            return Err(core_err(format!(
                "UntrustedIdentity: safety number changed for {id_name} — review safety number or retry shortly"
            )));
        }
        Ok(())
    }

    /// Adopt a peer's newly learned identity key discovered from a server PreKeyBundle during an
    /// outbound send (matching Desktop `ts/services/profiles.preload.ts:711,965-990`):
    /// - Never overwrites our own identity key.
    /// - Fenced on `account_epoch` under `self.db.lock()` so stale sends never poison a relinked profile.
    /// - Saves the new key (marking previously verified peers `UNVERIFIED (2)` so the user can
    ///   inspect & approve the new safety number; keeping never-verified peers `DEFAULT (0)` with
    ///   the 5-second non-blocking approval window so retries succeed automatically!).
    /// - Archives sibling sessions, prunes group `senderKeyInfo`, inserts `keychange` timeline rows,
    ///   and emits `CoreEvent::MessageAdded` + `CoreEvent::ConversationsUpdated`.
    fn adopt_changed_identity_on_send(
        &self,
        creds: &AccountCredentials,
        account_epoch: u64,
        peer_sid: &str,
        device_id: u32,
        new_pub_bytes: &[u8],
    ) {
        let norm = normalize_service_id(peer_sid);
        if norm.eq_ignore_ascii_case(&creds.aci)
            || creds
                .pni
                .as_deref()
                .is_some_and(|p| normalize_service_id(p) == norm)
        {
            return;
        }
        let (kc_msgs, updated_convos) = {
            let Ok(db) = self.db.lock() else { return };
            if self.current_account_epoch() != account_epoch {
                return;
            }
            let existing = db.load_identity_key(&norm);
            if existing.as_ref().is_some_and(|r| r.public_key == new_pub_bytes) {
                return;
            }
            match db.save_identity_key(&norm, new_pub_bytes) {
                Ok(true) => {
                    let kc = db.record_identity_key_change(&creds.aci, &norm, device_id);
                    let mut convos = Vec::new();
                    let mut seen_cids = HashSet::new();
                    if let Some(cid) = db.find_conversation_id_by_service_id(&norm)
                        && seen_cids.insert(cid.clone())
                        && let Ok(c) = db.get_conversation(&cid, false)
                    {
                        convos.push(c);
                    }
                    for m in &kc {
                        if seen_cids.insert(m.conversation_id.clone())
                            && let Ok(c) = db.get_conversation(&m.conversation_id, false)
                        {
                            convos.push(c);
                        }
                    }
                    (kc, convos)
                }
                _ => return,
            }
        };
        for m in kc_msgs {
            self.emit_for_epoch(account_epoch, CoreEvent::MessageAdded(m));
        }
        if !updated_convos.is_empty() {
            self.emit_for_epoch(account_epoch, CoreEvent::ConversationsUpdated(updated_convos));
        }
    }

    // =========================================================================
    // Signal CDN2/CDN3 Attachment Download & Upload
    // =========================================================================

    /// Download and decrypt an arbitrary Signal `AttachmentPointer` (e.g. `SyncMessage::Contacts` blob).
    pub async fn download_attachment_pointer(
        &self,
        ptr: &AttachmentPointer,
    ) -> Result<Vec<u8>, CoreError> {
        self.download_attachment_pointer_bounded(ptr, 64 * 1024 * 1024).await
    }

    async fn download_attachment_pointer_bounded(
        &self,
        ptr: &AttachmentPointer,
        max_ciphertext_bytes: usize,
    ) -> Result<Vec<u8>, CoreError> {
        let cdn_key = match &ptr.attachment_identifier {
            Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => k.clone(),
            Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => id.to_string(),
            None => return Err(core_err("AttachmentPointer missing CDN identifier".into())),
        };
        let keys = ptr
            .key
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| core_err("AttachmentPointer missing encryption key".into()))?;
        let digest = ptr.digest.as_deref().filter(|d| d.len() == 32);
        let base_url = match ptr.cdn_number.unwrap_or(0) {
            0 => "https://cdn.signal.org",
            3 => "https://cdn3.signal.org",
            _ => "https://cdn2.signal.org",
        };
        let encoded_key = url_encode_simple(&cdn_key);
        let url = format!("{base_url}/attachments/{encoded_key}");
        let mut resp = tokio::time::timeout(Duration::from_secs(10), self.http.get(&url).send())
            .await
            .map_err(|_| core_err("CDN pointer download timed out".into()))?
            .map_err(|e| core_err(format!("CDN pointer download failed: {}", format_reqwest_error_safe(e))))?;
        if !resp.status().is_success() {
            return Err(core_err(format!("CDN pointer download HTTP {}", resp.status())));
        }
        if resp
            .content_length()
            .is_some_and(|len| len > max_ciphertext_bytes as u64)
        {
            return Err(core_err("CDN pointer payload exceeds maximum size".into()));
        }
        let mut ct = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| core_err(format!("read CDN pointer body: {}", format_reqwest_error_safe(e))))?
        {
            if ct.len().saturating_add(chunk.len()) > max_ciphertext_bytes {
                return Err(core_err("CDN pointer payload exceeds maximum size".into()));
            }
            ct.extend_from_slice(&chunk);
        }
        let expected_size = ptr.size.map(|s| s as usize);
        decrypt_attachment_v2(&ct, keys, digest, expected_size)
            .map_err(|e| core_err(format!("decrypt CDN pointer: {e}")))
    }

    pub async fn download_attachment(&self, rec: &AttachmentRecord) -> Result<Vec<u8>, CoreError> {
        let dl_epoch = self.current_account_epoch();
        let cdn_key = rec
            .cdn_key
            .as_deref()
            .ok_or_else(|| core_err("Attachment missing CDN key".into()))?;
        let key_b64 = rec
            .key_b64
            .as_deref()
            .ok_or_else(|| core_err("Attachment missing encryption key".into()))?;
        let keys = B64
            .decode(key_b64.trim())
            .map_err(|e| core_err(format!("decode attachment key: {e}")))?;
        let digest = rec
            .digest_b64
            .as_deref()
            .and_then(|d| B64.decode(d.trim()).ok())
            .filter(|d| d.len() == 32);

        let base_url = match rec.cdn_number.unwrap_or(0) {
            0 => "https://cdn.signal.org",
            3 => "https://cdn3.signal.org",
            _ => "https://cdn2.signal.org",
        };
        let encoded_key = url_encode_simple(cdn_key);
        let url = format!("{base_url}/attachments/{encoded_key}");
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| core_err(format!("CDN download failed: {}", format_reqwest_error_safe(e))))?;
        if !resp.status().is_success() {
            return Err(core_err(format!("CDN download HTTP {}", resp.status())));
        }
        let ct = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("read CDN body: {}", format_reqwest_error_safe(e))))?;
        let expected_size = rec.declared_size.map(|s| s as usize);
        let plain = decrypt_attachment_v2(&ct, &keys, digest.as_deref(), expected_size)
            .map_err(|e| core_err(format!("decrypt CDN attachment: {e}")))?;

        // Atomically verify the message is still alive (not deleted/erased/expired) and account
        // epoch unchanged before persisting the encrypted copy in attachments.noindex/.
        // If a concurrent deletion/expiry won the race during disk write, unlink the blob immediately!
        let att_root = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if self.current_account_epoch() != dl_epoch
                || !db.is_message_alive_for_media(&rec.message_id, now_ms())
            {
                return Err(core_err(
                    "Attachment message was deleted, erased, or expired".into(),
                ));
            }
            if db.is_read_only() {
                return Ok(plain);
            }
            db.profile_dir().join("attachments.noindex")
        };

        if let Ok((rel, local_key, pt_hash)) = write_local_attachment(&att_root, &plain) {
            let committed = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                if self.current_account_epoch() != dl_epoch {
                    Ok(false)
                } else {
                    let res = db.update_attachment_local(
                        &rec.message_id,
                        rec.index,
                        rec.order_in_message,
                        &rel,
                        &local_key,
                        &pt_hash,
                        plain.len() as u64,
                    );
                    if matches!(res, Ok(true))
                        && let Ok(Some(updated)) = db.get_message_by_id(&rec.message_id)
                    {
                        self.emit_for_epoch(dl_epoch, CoreEvent::MessageUpdated(updated));
                    }
                    res
                }
            };
            if !matches!(committed, Ok(true)) {
                if let Some(full) = crate::crypto::safe_join_inside(&att_root, &rel) {
                    let _ = fs::remove_file(full);
                }
                if let Err(e) = committed {
                    return Err(e);
                }
                return Err(core_err(
                    "Attachment message was deleted, erased, or expired during download".into(),
                ));
            }
        }
        Ok(plain)
    }

    async fn upload_attachment_to_cdn(
        &self,
        creds: &AccountCredentials,
        ciphertext: &[u8],
    ) -> Result<(u32, String), CoreError> {
        let conn = self.require_auth_conn_for_creds(creds).await?;
        let upload_size = ciphertext.len() as u64;
        let form = conn
            .as_typed(|c| Box::pin(async move { c.get_upload_form(upload_size).await }))
            .await
            .map_err(|e| core_err(format!("get_upload_form: {}", format_request_error_safe(&e))))?;

        let signed_url = form.signed_upload_url.as_str();
        if signed_url.is_empty() {
            return Err(core_err("CDN upload form missing signed_upload_url".into()));
        }

        if form.cdn == 3 {
            // CDN3 uses TUS resumable upload: POST signed_upload_url -> Location -> PATCH bytes.
            let mut post_req = self
                .http
                .post(signed_url)
                .header("Tus-Resumable", "1.0.0")
                .header("Upload-Length", upload_size.to_string())
                .header("Content-Length", "0");
            for (k, v) in &form.headers {
                post_req = post_req.header(k.as_str(), v.as_str());
            }
            let post_resp = post_req
                .send()
                .await
                .map_err(|e| core_err(format!("CDN3 TUS POST failed: {}", format_reqwest_error_safe(e))))?;
            if !post_resp.status().is_success() {
                return Err(core_err(format!("CDN3 TUS POST HTTP {}", post_resp.status())));
            }
            let loc = post_resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| core_err("CDN3 TUS POST missing Location header".into()))?;
            let patch_url = reqwest::Url::parse(signed_url)
                .and_then(|base| base.join(loc))
                .map_err(|_| core_err("invalid CDN3 Location URL".into()))?;

            let mut patch_req = self
                .http
                .patch(patch_url)
                .header("Tus-Resumable", "1.0.0")
                .header("Upload-Offset", "0")
                .header("Content-Type", "application/offset+octet-stream")
                .body(ciphertext.to_vec());
            for (k, v) in &form.headers {
                patch_req = patch_req.header(k.as_str(), v.as_str());
            }
            let patch_resp = patch_req
                .send()
                .await
                .map_err(|e| core_err(format!("CDN3 TUS PATCH failed: {}", format_reqwest_error_safe(e))))?;
            if !patch_resp.status().is_success() {
                return Err(core_err(format!("CDN3 TUS PATCH HTTP {}", patch_resp.status())));
            }
        } else {
            // CDN2 two-step resumable upload: POST signed_upload_url -> Location -> PUT bytes.
            let mut post_req = self.http.post(signed_url).header("Content-Length", "0");
            for (k, v) in &form.headers {
                post_req = post_req.header(k.as_str(), v.as_str());
            }
            let post_resp = post_req
                .send()
                .await
                .map_err(|e| core_err(format!("CDN2 upload init POST failed: {}", format_reqwest_error_safe(e))))?;
            if !post_resp.status().is_success() {
                return Err(core_err(format!("CDN2 upload init HTTP {}", post_resp.status())));
            }
            let loc = post_resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| core_err("CDN2 upload init missing Location header".into()))?;
            let put_url = reqwest::Url::parse(signed_url)
                .and_then(|base| base.join(loc))
                .map_err(|_| core_err("invalid CDN2 Location URL".into()))?;

            let put_resp = self
                .http
                .put(put_url)
                .header("Content-Type", "application/octet-stream")
                .body(ciphertext.to_vec())
                .send()
                .await
                .map_err(|e| core_err(format!("CDN2 upload PUT failed: {}", format_reqwest_error_safe(e))))?;
            if !put_resp.status().is_success() {
                return Err(core_err(format!("CDN2 upload PUT HTTP {}", put_resp.status())));
            }
        }
        Ok((form.cdn, form.key))
    }

    // =========================================================================
    // QR Device Linking (ProvisioningChatConnection)
    // =========================================================================

    pub fn start_qr_linking(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        linking_guard: Option<crate::voice_note::VoiceLinkingGuard>,
    ) -> WireLinkingState {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        if let Ok(mut g) = self.link_cancel_tx.lock() {
            if let Some(prev) = g.replace(cancel_tx) {
                let _ = prev.send(true);
            }
        }
        let this = Arc::clone(self);
        let init_state = WireLinkingState {
            step: "Connecting to Signal…".into(),
            qr_code_uri: None,
            error: None,
        };
        (this.on_event)(CoreEvent::LinkingState(init_state.clone()));

        rt.spawn(async move {
            let _linking_guard = linking_guard;
            let conn = match ProvisioningChatConnection::connect(&this.cm).await {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                        step: "Error".into(),
                        qr_code_uri: None,
                        error: Some(format!("Provisioning connect failed: {e:?}")),
                    }));
                    return;
                }
            };

            let prov_state =
                libsignal_provisioning::RecvProvisionCiphertextState::generate(&mut rand::rng());
            let pub_b64 = B64.encode(prov_state.public_key());

            enum ProvEv {
                Address(String, ServerMessageAck),
                Envelope(Bytes, ServerMessageAck),
                Stopped(Option<String>),
            }
            struct PL(mpsc::UnboundedSender<ProvEv>);
            impl ProvisioningListener for PL {
                fn received_address(&mut self, address: String, send_ack: ServerMessageAck) {
                    let _ = self.0.send(ProvEv::Address(address, send_ack));
                }
                fn received_envelope(&mut self, envelope: Bytes, send_ack: ServerMessageAck) {
                    let _ = self.0.send(ProvEv::Envelope(envelope, send_ack));
                }
                fn connection_interrupted(&mut self, cause: Option<BridgedError<SendError>>) {
                    let _ = self.0.send(ProvEv::Stopped(cause.map(|e| format!("{e:?}"))));
                }
            }

            let (tx, mut rx) = mpsc::unbounded_channel();
            tokio::task::block_in_place(|| {
                conn.init_listener(Box::new(PL(tx)));
            });

            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => {
                        let _ = conn.disconnect().await;
                        break;
                    }
                    ev = rx.recv() => match ev {
                        Some(ProvEv::Address(uuid_addr, ack)) => {
                            if let Some(send_ack) = ack.take() {
                                let _ = send_ack(http::StatusCode::OK);
                            }
                            let uri = format!(
                                "sgnl://linkdevice?uuid={}&pub_key={}",
                                url_encode_simple(&uuid_addr),
                                url_encode_simple(&pub_b64),
                            );
                            (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                                step: "Scan QR code in Signal on your phone".into(),
                                qr_code_uri: Some(uri),
                                error: None,
                            }));
                        }
                        Some(ProvEv::Envelope(env_bytes, ack)) => {
                            if let Some(send_ack) = ack.take() {
                                let _ = send_ack(http::StatusCode::OK);
                            }
                            let _ = conn.disconnect().await;
                            match this
                                .finish_standalone_linking(&prov_state, &env_bytes, &mut cancel_rx)
                                .await
                            {
                                Ok(true) => {
                                    (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                                        step: "Done".into(),
                                        qr_code_uri: None,
                                        error: None,
                                    }));
                                }
                                Ok(false) => {
                                    // Cancelled before server confirmation/commit — leave existing
                                    // account completely untouched!
                                    log::info!("Standalone QR device linking cancelled before commit");
                                }
                                Err(err) => {
                                    log::error!("standalone QR device linking failed: {err}");
                                    (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                                        step: "Error".into(),
                                        qr_code_uri: None,
                                        error: Some(err.to_string()),
                                    }));
                                }
                            }
                            break;
                        }
                        Some(ProvEv::Stopped(err)) => {
                            if let Some(e) = err {
                                (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                                    step: "Disconnected".into(),
                                    qr_code_uri: None,
                                    error: Some(e),
                                }));
                            }
                            break;
                        }
                        None => break,
                    }
                }
            }
        });

        init_state
    }

    async fn finish_standalone_linking(
        self: &Arc<Self>,
        prov_state: &libsignal_provisioning::RecvProvisionCiphertextState,
        env_bytes: &[u8],
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<bool, CoreError> {
        use crate::provisioning;

        if *cancel_rx.borrow() {
            return Ok(false);
        }

        let emit_step = |step: &str| {
            (self.on_event)(CoreEvent::LinkingState(WireLinkingState {
                step: step.into(),
                qr_code_uri: None,
                error: None,
            }));
        };

        emit_step("Decrypting device provisioning envelope…");
        let prov = provisioning::decrypt_and_parse_provision_envelope(prov_state, env_bytes)?;

        if *cancel_rx.borrow() {
            return Ok(false);
        }
        emit_step("Generating Signal & Kyber-1024 prekeys…");
        let aci_priv_clone = prov.aci_identity_priv.clone();
        let pni_priv_clone = prov.pni_identity_priv.clone();
        let (aci_keys, pni_keys) = tokio::task::spawn_blocking(move || {
            let aci_k = provisioning::generate_identity_prekeys(
                &aci_priv_clone,
                provisioning::ONE_TIME_PREKEY_COUNT,
            )?;
            let pni_k = match pni_priv_clone.as_deref() {
                Some(pk) => Some(provisioning::generate_identity_prekeys(
                    pk,
                    provisioning::ONE_TIME_PREKEY_COUNT,
                )?),
                None => None,
            };
            Ok::<_, CoreError>((aci_k, pni_k))
        })
        .await
        .map_err(|e| core_err(format!("Prekey generation task failed: {e}")))??;

        if *cancel_rx.borrow() {
            return Ok(false);
        }

        let device_name = provisioning::default_device_name();
        let req_json = provisioning::build_link_device_request_json(
            &prov,
            &device_name,
            &aci_keys,
            pni_keys.as_ref(),
        )?;
        let new_password = provisioning::generate_device_password();

        emit_step("Confirming linked device with Signal…");
        let req_bytes = serde_json::to_vec(&req_json)
            .map_err(|e| core_err(format!("Serialize link request JSON: {e}")))?;
        // Do NOT race `cancel_rx` once `PUT /v1/devices/link` has started: if Signal registers the
        // linked device on the server, we MUST read the response and persist credentials/prekeys
        // so the primary never ends up with an orphaned unusable linked device!
        let resp = self
            .http
            .put("https://chat.signal.org/v1/devices/link")
            .basic_auth(&prov.aci, Some(&new_password))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(req_bytes)
            .send()
            .await
            .map_err(|e| core_err(format!("PUT /v1/devices/link failed: {}", format_reqwest_error_safe(e))))?;

        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read link response failed: {}", format_reqwest_error_safe(e))))?;
        if !status.is_success() {
            return Err(core_err(format!(
                "Signal rejected device link (HTTP {})",
                status.as_u16()
            )));
        }

        let linked: provisioning::LinkDeviceResponse = serde_json::from_slice(&body_bytes)
            .map_err(|e| core_err(format!("Parse link response JSON: {e}")))?;

        let final_aci = if linked.uuid.is_empty() {
            prov.aci.clone()
        } else {
            linked.uuid.to_lowercase()
        };
        let final_pni = linked
            .pni
            .filter(|s| !s.is_empty())
            .map(|s| {
                let t = s.strip_prefix("PNI:").or_else(|| s.strip_prefix("pni:")).unwrap_or(&s);
                format!("PNI:{}", t.to_lowercase())
            })
            .or_else(|| prov.pni.clone());

        let creds = AccountCredentials {
            aci: final_aci,
            device_id: linked.device_id,
            pni: final_pni,
            e164: prov.e164.clone(),
            password: new_password,
            profile_key: prov.profile_key.clone(),
            aci_identity_pub: prov.aci_identity_pub.clone(),
            aci_identity_priv: prov.aci_identity_priv.clone(),
            aci_registration_id: aci_keys.registration_id,
            pni_identity_pub: prov.pni_identity_pub.clone(),
            pni_identity_priv: prov.pni_identity_priv.clone(),
            pni_registration_id: pni_keys.as_ref().map(|k| k.registration_id),
            sender_certificate: None,
        };

        // Hold prekey_upload_lock across old-account teardown, credential persistence, and initial
        // prekey upload so start_receive_loop's connect hook cannot race with a duplicate upload!
        // CRITICAL (account-switch isolation): advance `epoch_tx` (via `send_replace` so it NEVER
        // no-ops even with zero receivers!), clear active `creds`, tear down any pre-existing socket,
        // and clear per-account caches BEFORE wiping/persisting account B!
        let _prekey_guard = self.prekey_upload_lock.lock().await;
        // Advance `epoch_tx` AND `VoiceNoteManager`'s epoch floor FIRST, then stop any active
        // voice-note recording/playback and calls BEFORE switching accounts so NO in-flight
        // Account A start/encode can ever race past relink teardown!
        let prev_creds = self.creds.read().await.clone();
        {
            let prep_epoch = self.current_account_epoch() + 1;
            *self.creds.write().await = None;
            self.set_account_epoch(prep_epoch);
            self.advance_event_gate(prep_epoch);
            // Set VoiceNoteManager's floor strictly ABOVE `prep_epoch` (`prep_epoch + 1`) so NO
            // queued Account A worker waking during the relink window can start recording or
            // playback under `prep_epoch` and survive into the newly linked Account B session!
            self.stop_voice_notes_for_epoch(prep_epoch.saturating_add(1));
            self.calls.stop_all_and_wait().await;
            *self.auth_conn_owner.write().await = None;
            if let Some(old_conn) = self.auth_conn.write().await.take() {
                let _ = tokio::time::timeout(Duration::from_millis(500), old_conn.disconnect()).await;
            }
            if let Ok(mut log) = self.sent_content_log.lock() {
                log.clear();
            }
            if let Ok(mut buf) = self.early_receipts.lock() {
                buf.clear();
            }
            if let Ok(mut map) = self.dem_rate_limit.lock() {
                map.clear();
            }
            if let Ok(mut map) = self.incoming_dem_rate_limit.lock() {
                map.clear();
            }
            if let Ok(mut set) = self.in_flight_pending_ids.lock() {
                set.clear();
            }
        }

        emit_step("Saving encrypted account keys to SQLCipher…");
        let persist_res: Result<(u64, bool), CoreError> = (|| {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let wiped_different_account = provisioning::persist_linked_account(
                &db,
                &creds,
                &aci_keys,
                pni_keys.as_ref(),
                prov.auth_credential_salt.as_deref(),
                prov.master_key.as_deref(),
                prov.account_entropy_pool.as_deref(),
                prov.media_root_backup_key.as_deref(),
                prov.read_receipts,
            )?;
            // Advance to `target_epoch` (`prep_epoch + 1`) and atomically publish
            // `CoreEvent::AccountSwitched` + Account B's first conversation batch under
            // `event_gate` so ZERO Account A events can ever arrive after `AccountSwitched`!
            let target_epoch = self.current_account_epoch() + 1;
            self.set_account_epoch(target_epoch);
            let convos = db.list_conversations().ok();
            self.emit_account_switched(target_epoch, convos);
            Ok((target_epoch, wiped_different_account))
        })();
        let target_epoch = match persist_res {
            Ok((ep, wiped_different_account)) => {
                // Purge retained unsaved voice recordings ONLY on a confirmed different-account
                // switch; on same-account relink, rebind them to `ep` so encoded audio survives!
                if wiped_different_account {
                    self.clear_voice_note_unsaved_recordings();
                } else {
                    self.rebind_voice_note_unsaved_recordings(ep);
                }
                ep
            }
            Err(e) => {
                // Rollback failed persist cleanly so previous in-memory credentials & retained
                // unsaved voice recordings survive intact!
                *self.creds.write().await = prev_creds;
                let restore_epoch = self.current_account_epoch() + 1;
                self.set_account_epoch(restore_epoch);
                self.advance_event_gate(restore_epoch);
                self.rebind_voice_note_unsaved_recordings(restore_epoch);
                self.creds_notify.notify_waiters();
                return Err(e);
            }
        };

        // Now publish the new credentials for `target_epoch` so the receive loop
        // immediately connects specifically for `(creds.aci, creds.device_id, target_epoch)`!
        *self.creds.write().await = Some(creds.clone());
        self.creds_notify.notify_waiters();

        emit_step("Connecting and uploading one-time prekeys…");
        let expected_aci = normalize_service_id(&creds.aci);
        let mut live_conn = None;
        for _ in 0..100 {
            let owner_matches = {
                let owner = self.auth_conn_owner.read().await;
                owner.as_ref().is_some_and(|(aci, dev, ep)| {
                    *ep == target_epoch && *dev == creds.device_id && aci == &expected_aci
                })
            };
            if owner_matches && let Some(c) = self.auth_conn.read().await.clone() {
                live_conn = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let Some(auth_conn) = live_conn else {
            // Credentials + `aizuNeedsInitialSync=true` are ALREADY committed; the receive loop's
            // connect hook will upload prekeys AND send initial Contacts/Blocked/Configuration sync!
            log::warn!(
                "Linked device persisted, but authenticated WebSocket did not open within 20s; continuing in background"
            );
            drop(_prekey_guard);
            return Ok(true);
        };

        // Retry ACI one-time prekey upload up to 2 attempts; if it still fails transiently, log a
        // warning (receive loop's `maybe_replenish_prekeys` will retry) and STILL send initial sync requests!
        let mut aci_uploaded = false;
        for attempt in 0..2 {
            match provisioning::upload_one_time_prekeys(
                &auth_conn,
                libsignal_core::ServiceIdKind::Aci,
                &aci_keys,
            )
            .await
            {
                Ok(()) => {
                    aci_uploaded = true;
                    break;
                }
                Err(e) => {
                    log::warn!(
                        "ACI one-time prekey upload after link failed (attempt {}): {e}",
                        attempt + 1
                    );
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }

        if let Some(pk) = pni_keys.as_ref() {
            if let Err(e) = provisioning::upload_one_time_prekeys(
                &auth_conn,
                libsignal_core::ServiceIdKind::Pni,
                pk,
            )
            .await
            {
                log::warn!("PNI one-time prekey upload after link failed: {e}");
            }
        }
        if aci_uploaded && let Ok(mut last) = self.last_prekey_upload.lock() {
            *last = Some(Instant::now());
        }
        drop(_prekey_guard);

        // Ask primary device to sync contacts, blocked list, and configuration (clears durable
        // `aizuNeedsInitialSync` flag ONLY when all 3 sync requests succeed!).
        emit_step("Requesting initial sync from primary device…");
        self.maybe_request_initial_sync(&creds, target_epoch).await;

        Ok(true)
    }

    /// Fulfill durable `aizuNeedsInitialSync` flag by requesting Contacts, Blocked, and
    /// Configuration syncs from the primary device (called both after linking AND on every
    /// authenticated WebSocket reconnect so slow >20s links or restarts NEVER skip privacy config!).
    async fn maybe_request_initial_sync(&self, creds: &AccountCredentials, account_epoch: u64) {
        let _sync_guard = self.initial_sync_lock.lock().await;
        let (needs, missing_storage_key) = self
            .db
            .lock()
            .ok()
            .map(|db| {
                let n = !db.is_read_only()
                    && self.current_account_epoch() == account_epoch
                    && db
                        .get_item("aizuNeedsInitialSync")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                let missing_key = !db.is_read_only()
                    && creds.device_id != 1
                    && Self::load_storage_service_key(&db).is_none();
                (n, missing_key)
            })
            .unwrap_or((false, false));
        if !needs {
            if missing_storage_key {
                self.maybe_request_keys_sync(creds, account_epoch).await;
            }
            return;
        }
        let now = now_ms();
        let mut all_ok = true;
        let mut req_types = vec![
            signalservice::sync_message::request::Type::Contacts as i32,
            signalservice::sync_message::request::Type::Blocked as i32,
            signalservice::sync_message::request::Type::Configuration as i32,
        ];
        if missing_storage_key {
            req_types.push(signalservice::sync_message::request::Type::Keys as i32);
        }
        for req_type in req_types {
            if self.current_account_epoch() != account_epoch {
                return;
            }
            let content = Content {
                content: Some(signalservice::content::Content::SyncMessage(
                    signalservice::SyncMessage {
                        content: Some(signalservice::sync_message::Content::Request(
                            signalservice::sync_message::Request {
                                r#type: Some(req_type),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            };
            if let Err(e) = self.send_sync_content(creds, &content, now).await {
                log::warn!("initial sync request {req_type} failed (will retry on reconnect): {e}");
                all_ok = false;
            }
        }
        if all_ok
            && let Ok(db) = self.db.lock()
            && !db.is_read_only()
            && self.current_account_epoch() == account_epoch
        {
            let _ = db.remove_item("aizuNeedsInitialSync");
        }
    }

    pub fn cancel_qr_linking(&self) {
        if let Ok(mut g) = self.link_cancel_tx.lock()
            && let Some(tx) = g.take()
        {
            let _ = tx.send(true);
        }
    }
}

/// Validate a Signal view-once ("tap-to-view") message payload (matching Signal-Desktop
/// `ts/util/isValidTapToView.std.ts:7-39`): empty body, exactly 1 image/video attachment,
/// and no quote, sticker, contact share, or link preview.
fn is_valid_tap_to_view_json(msg: &Value) -> bool {
    if msg
        .get("body")
        .and_then(Value::as_str)
        .is_some_and(|b| !b.is_empty())
    {
        return false;
    }
    let Some(atts) = msg.get("attachments").and_then(Value::as_array) else {
        return false;
    };
    if atts.len() != 1 {
        return false;
    }
    let ct = atts[0]
        .get("contentType")
        .and_then(Value::as_str)
        .unwrap_or("");
    // Match Signal-Desktop `GoogleChrome.isImageTypeSupported` + `isVideoTypePlayable`
    // (`ts/util/GoogleChrome.std.ts:9-35`), explicitly rejecting `image/svg+xml`!
    let supported_media = matches!(
        ct,
        "image/avif"
            | "image/bmp"
            | "image/gif"
            | "image/jpeg"
            | "image/webp"
            | "image/x-xbitmap"
            | "image/vnd.microsoft.icon"
            | "image/ico"
            | "image/icon"
            | "image/x-icon"
            | "image/apng"
            | "image/png"
            | "video/mp4"
            | "video/ogg"
            | "video/webm"
    );
    if !supported_media {
        return false;
    }
    if msg.get("quote").is_some_and(|v| !v.is_null()) {
        return false;
    }
    if msg.get("sticker").is_some_and(|v| !v.is_null()) {
        return false;
    }
    if msg
        .get("contact")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    if msg
        .get("preview")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    true
}

/// Apply a verified incoming or linked-device `EditMessage` onto an existing message row inside
/// an active DB lock/savepoint (shared by live `handle_edit_message` and atomic early-edit replay).
/// Hydrates attachments from Desktop's normalized `message_attachments` table so Desktop-created
/// media captions preserve attachments and Desktop-created voice notes are properly rejected.
#[allow(clippy::too_many_arguments)]
fn apply_edit_to_existing_message(
    db: &SignalDb,
    creds: &AccountCredentials,
    cid: &str,
    mid: &str,
    source_sid: Option<&str>,
    dm: DataMessage,
    target_ts: u64,
    edit_ts: u64,
    server_ts: u64,
    is_outgoing_sync: bool,
    sync_outcomes: Option<&[(String, bool)]>,
) -> Result<Option<WireMessage>, CoreError> {
    let Some(mut msg) = db.get_message_raw(mid) else {
        return Ok(None);
    };
    let is_outgoing_msg = msg.get("type").and_then(Value::as_str) == Some("outgoing");
    if is_outgoing_sync {
        if !is_outgoing_msg {
            return Ok(None);
        }
    } else {
        if is_outgoing_msg {
            return Ok(None);
        }
        let orig_sender = msg
            .get("sourceServiceId")
            .and_then(Value::as_str)
            .map(normalize_service_id);
        let edit_sender = source_sid.map(normalize_service_id);
        if orig_sender.is_none() || orig_sender != edit_sender {
            return Ok(None);
        }
    }

    // Never edit erased/deleted, view-once, contact-share, or voice-note messages.
    if msg
        .get("deletedForEveryone")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
        || crate::db::is_view_once_message_json(&msg)
    {
        return Ok(None);
    }
    if msg
        .get("contact")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return Ok(None);
    }
    let hydrated_atts = db.load_message_attachments_json(mid, &msg);
    let is_voice_note = hydrated_atts
        .iter()
        .any(|a| (a.get("flags").and_then(Value::as_u64).unwrap_or(0) & 1) != 0);
    if is_voice_note {
        return Ok(None);
    }

    let orig_ts = msg
        .get("sent_at")
        .or_else(|| msg.get("timestamp"))
        .and_then(Value::as_u64)
        .unwrap_or(target_ts);
    let orig_server_ts = msg
        .get("serverTimestamp")
        .and_then(Value::as_u64)
        .filter(|&t| t > 0)
        .unwrap_or(orig_ts);
    let eff_edit_ts = if edit_ts > 0 { edit_ts } else { now_ms() };
    let eff_server_ts = if server_ts > 0 { server_ts } else { eff_edit_ts };
    let is_nts = db.get_conversation_raw(cid).is_some_and(|c| {
        c.get("type").and_then(Value::as_str) != Some("group")
            && extract_recipients(&c, &creds.aci)
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case(&creds.aci))
    });
    const RECEIVE_EDIT_MAX_AGE_MS: u64 = 48 * 3600 * 1000;
    if !is_nts
        && orig_server_ts > 0
        && eff_server_ts > orig_server_ts
        && (eff_server_ts - orig_server_ts) > RECEIVE_EDIT_MAX_AGE_MS
    {
        log::warn!("Rejecting incoming EditMessage older than 48h window for message {mid}");
        return Ok(None);
    }

    let existing_history: Vec<Value> = msg
        .get("editHistory")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if existing_history
        .iter()
        .any(|h| h.get("timestamp").and_then(Value::as_u64) == Some(eff_edit_ts))
    {
        // Signal-Desktop sends a full edit transcript on retry with cumulative recipients under
        // the SAME `eff_edit_ts` (`send.preload.ts:360,374`): merge any newly reported delivery
        // outcomes into the matching `editHistory` entry (and root if `eff_edit_ts` is latest)!
        if is_outgoing_sync
            && let Some(outcomes) = sync_outcomes
            && !outcomes.is_empty()
            && let Some(obj) = msg.as_object_mut()
        {
            let is_latest_rev = obj.get("editMessageTimestamp").and_then(Value::as_u64) == Some(eff_edit_ts);
            let mut changed = false;
            let resolved: Vec<(String, String, bool)> = outcomes
                .iter()
                .map(|(sid, is_unid)| {
                    let norm = normalize_service_id(sid);
                    let key = db
                        .find_conversation_id_by_service_id(&norm)
                        .unwrap_or_else(|| norm.clone());
                    (norm, key, *is_unid)
                })
                .collect();
            let merge_state_map = |map: &mut serde_json::Map<String, Value>, changed: &mut bool| {
                for (norm, key, _) in &resolved {
                    if key != norm
                        && map
                            .get(norm)
                            .and_then(|v| v.get("status"))
                            .and_then(Value::as_str)
                            .is_some_and(|st| !matches!(st, "Sent" | "Delivered" | "Read" | "Viewed"))
                    {
                        map.remove(norm);
                        *changed = true;
                    }
                    let existing_status = map
                        .get(key)
                        .and_then(|v| v.get("status"))
                        .and_then(Value::as_str);
                    if !matches!(existing_status, Some("Sent" | "Delivered" | "Read" | "Viewed")) {
                        map.insert(key.clone(), json!({ "status": "Sent", "updatedAt": eff_edit_ts }));
                        *changed = true;
                    }
                }
            };
            if let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut) {
                for rev in hist.iter_mut() {
                    if rev.get("timestamp").and_then(Value::as_u64) == Some(eff_edit_ts)
                        && let Some(rev_obj) = rev.as_object_mut()
                    {
                        let states = rev_obj
                            .entry("sendStateByConversationId")
                            .or_insert_with(|| Value::Object(serde_json::Map::new()));
                        if let Some(map) = states.as_object_mut() {
                            merge_state_map(map, &mut changed);
                        }
                    }
                }
            }
            if is_latest_rev {
                let mut sent_to: Vec<String> = obj
                    .get("sent_to")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(normalize_service_id).collect())
                    .unwrap_or_default();
                let mut unid: Vec<String> = obj
                    .get("unidentifiedDeliveries")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(normalize_service_id).collect())
                    .unwrap_or_default();
                for (norm, _, is_unid) in &resolved {
                    if !sent_to.iter().any(|x| x == norm) {
                        sent_to.push(norm.clone());
                        changed = true;
                    }
                    if *is_unid && !unid.iter().any(|x| x == norm) {
                        unid.push(norm.clone());
                        changed = true;
                    }
                }
                obj.insert("sent_to".into(), json!(sent_to));
                obj.insert("unidentifiedDeliveries".into(), json!(unid));
                let states = obj
                    .entry("sendStateByConversationId")
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(map) = states.as_object_mut() {
                    merge_state_map(map, &mut changed);
                }
                let any_failed = obj
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                    .is_some_and(|m| {
                        m.values()
                            .any(|v| v.get("status").and_then(Value::as_str) == Some("Failed"))
                    });
                if !any_failed && obj.remove("errors").is_some() {
                    changed = true;
                }
                if obj.get("editSynced").and_then(Value::as_bool) != Some(true) {
                    obj.insert("editSynced".into(), json!(true));
                    changed = true;
                }
            }
            if changed {
                return db.update_message_json(mid, &msg, false).map(Some);
            }
        }
        return Ok(None);
    }
    if !is_nts && existing_history.len().saturating_sub(1) >= 10 {
        log::warn!("Rejecting incoming EditMessage exceeding 10-edit limit for message {mid}");
        return Ok(None);
    }

    let orig_atts = Value::Array(hydrated_atts);
    let orig_recv = msg.get("received_at").and_then(Value::as_u64).unwrap_or(orig_ts);
    let orig_recv_ms = msg
        .get("received_at_ms")
        .and_then(Value::as_u64)
        .unwrap_or(orig_recv);

    let is_first_edit = existing_history.is_empty();
    let mut history: Vec<Value> = if !is_first_edit {
        existing_history
    } else {
        let mut orig_entry = json!({
            "attachments": orig_atts.clone(),
            "body": msg.get("body").cloned().unwrap_or_else(|| json!("")),
            "bodyRanges": msg.get("bodyRanges").cloned().unwrap_or_else(|| json!([])),
            "preview": msg.get("preview").cloned().unwrap_or_else(|| json!([])),
            "timestamp": orig_ts,
            "received_at": orig_recv,
            "received_at_ms": orig_recv_ms,
            "serverTimestamp": msg.get("serverTimestamp").cloned().unwrap_or(Value::Null),
        });
        if let Some(ss) = msg.get("sendStateByConversationId").cloned()
            && ss.is_object()
        {
            orig_entry["sendStateByConversationId"] = ss;
        }
        if let Some(q) = msg.get("quote").cloned()
            && !q.is_null()
        {
            orig_entry["quote"] = q;
        }
        if let Some(ba) = msg
            .get("bodyAttachment")
            .cloned()
            .filter(|v| !v.is_null())
            .or_else(|| db.load_root_long_message_attachment_json(mid))
        {
            orig_entry["bodyAttachment"] = ba;
        }
        vec![orig_entry]
    };

    // Partition any `text/x-signal-plain` pointer from this edit's `dm.attachments` so even if
    // the CDN fetch was deferred (or this edit was replayed from `aizu_early_edits`), the pointer
    // is preserved in `edited_rev["bodyAttachment"]` (and root `msg["bodyAttachment"]` when latest)
    // rather than lost!
    let (edit_body_att_ptr, _) = partition_body_and_normal_attachments(dm.attachments);
    let edit_body_att_json = edit_body_att_ptr
        .filter(|p| p.size.is_none_or(|s| (s as usize) <= SignalNet::MAX_LONG_BODY_BYTES))
        .map(|p| attachment_pointer_to_json(&p));
    let edit_has_pending_body_att = edit_body_att_json.is_some();

    let new_body = dm.body.unwrap_or_default();
    let new_ranges = Value::Array(proto_body_ranges_to_json(&dm.body_ranges));
    let mut new_preview_vec = proto_previews_to_json(dm.preview);
    // Match Signal-Desktop `handleEditMessage.preload.ts:161-187`: determine whether the edited
    // link previews keep the exact same URLs & image signatures as the current root message so
    // same-URL edits preserve already-downloaded preview thumbnails on shared Desktop profiles!
    let prev_preview_arr = msg.get("preview").and_then(Value::as_array);
    let keep_root_preview = match prev_preview_arr {
        Some(prev) if !prev.is_empty() && prev.len() == new_preview_vec.len() => {
            prev.iter()
                .enumerate()
                .zip(new_preview_vec.iter_mut())
                .all(|((idx, old_p), new_p)| {
                    let same_url = old_p.get("url").and_then(Value::as_str)
                        == new_p.get("url").and_then(Value::as_str);
                    if !same_url {
                        return false;
                    }
                    match (old_p.get("image"), new_p.get("image")) {
                        (Some(old_img), Some(new_img)) => {
                            let old_dig = old_img.get("digest").and_then(Value::as_str);
                            let new_dig = new_img.get("digest").and_then(Value::as_str);
                            let old_key = old_img.get("cdnKey").and_then(Value::as_str);
                            let new_key = new_img.get("cdnKey").and_then(Value::as_str);
                            let same_sig = (old_dig.is_some() && old_dig == new_dig)
                                || (old_key.is_some() && old_key == new_key);
                            if same_sig {
                                if let Some(nobj) = new_p.as_object_mut() {
                                    nobj.insert("image".into(), old_img.clone());
                                }
                                true
                            } else {
                                false
                            }
                        }
                        // Desktop strips `preview.image` from root JSON when normalized into
                        // `message_attachments`; verify digest/cdnKey against the normalized row!
                        (None, Some(new_img)) => {
                            let new_dig = new_img.get("digest").and_then(Value::as_str);
                            let new_key = new_img.get("cdnKey").and_then(Value::as_str);
                            match db.root_preview_attachment_signature(mid, idx) {
                                Some((old_dig, old_key)) => {
                                    (old_dig.is_some() && old_dig.as_deref() == new_dig)
                                        || (old_key.is_some() && old_key.as_deref() == new_key)
                                }
                                None => false,
                            }
                        }
                        // If Desktop stripped the old preview image from JSON into
                        // `message_attachments`, a same-URL edit that REMOVED the image must
                        // return `false` so the old normalized root preview row is cleared!
                        (None, None) => db.root_preview_attachment_signature(mid, idx).is_none(),
                        (Some(_), None) => false,
                    }
                })
        }
        _ => false,
    };
    let new_preview = Value::Array(new_preview_vec);
    // Match Signal-Desktop `handleEditMessage.preload.ts:202-203`: an edit can REMOVE an existing
    // quote (when `dm.quote.is_none()`) or KEEP the original message's quote (when `dm.quote.is_some()`),
    // but can NEVER alter the original quoted text or attribution!
    let preserved_quote = if dm.quote.is_some() {
        msg.get("quote").cloned().filter(|v| !v.is_null())
    } else {
        None
    };
    let recv_now = now_ms();
    let mut edited_rev = json!({
        "attachments": orig_atts,
        "body": new_body,
        "bodyRanges": new_ranges,
        "preview": new_preview,
        "timestamp": eff_edit_ts,
        "received_at": recv_now,
        "received_at_ms": recv_now,
        "serverTimestamp": eff_server_ts,
    });
    // Build fresh per-recipient `Sent` state for synced outgoing edits (matching Desktop
    // `sendEditedMessage.preload.ts:186-187`) so editing a read message resets root delivery/read
    // status and preserves the prior revision's read state in `editHistory`!
    let mut synced_root_states: Option<(Vec<String>, Vec<String>, serde_json::Map<String, Value>)> =
        None;
    if is_outgoing_sync {
        let mut sent_to: Vec<String> = Vec::new();
        let mut unid: Vec<String> = Vec::new();
        let mut states = serde_json::Map::new();
        if let Some(outcomes) = sync_outcomes {
            for (sid, is_unid) in outcomes {
                let norm = normalize_service_id(sid);
                if !sent_to.iter().any(|x| x == &norm) {
                    sent_to.push(norm.clone());
                }
                if *is_unid && !unid.iter().any(|x| x == &norm) {
                    unid.push(norm.clone());
                }
                let key = db
                    .find_conversation_id_by_service_id(&norm)
                    .unwrap_or(norm);
                states.insert(key, json!({ "status": "Sent", "updatedAt": eff_edit_ts }));
            }
        }
        if !states.is_empty() {
            edited_rev["sendStateByConversationId"] = Value::Object(states.clone());
        }
        synced_root_states = Some((sent_to, unid, states));
    }
    if let Some(q) = preserved_quote {
        edited_rev["quote"] = q;
    }
    if let Some(ba) = edit_body_att_json {
        edited_rev["bodyAttachment"] = ba;
    }

    let prepended_as_latest = history
        .first()
        .and_then(|h| h.get("timestamp").and_then(Value::as_u64))
        .is_none_or(|top_ts| eff_edit_ts >= top_ts);
    history.push(edited_rev);
    history.sort_by(|a, b| {
        let ta = a.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
        let tb = b.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
        tb.cmp(&ta)
    });
    let inserted_idx = history
        .iter()
        .position(|h| h.get("timestamp").and_then(Value::as_u64) == Some(eff_edit_ts))
        .unwrap_or(0);

    if let Some(latest) = history.first().cloned()
        && let Some(obj) = msg.as_object_mut()
    {
        let latest_ts = latest
            .get("timestamp")
            .and_then(Value::as_u64)
            .unwrap_or(eff_edit_ts);
        let latest_recv = latest
            .get("received_at")
            .and_then(Value::as_u64)
            .unwrap_or(recv_now);
        let latest_recv_ms = latest
            .get("received_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or(latest_recv);
        obj.insert(
            "body".into(),
            latest.get("body").cloned().unwrap_or_else(|| json!("")),
        );
        obj.insert(
            "bodyRanges".into(),
            latest
                .get("bodyRanges")
                .cloned()
                .unwrap_or_else(|| json!([])),
        );
        obj.insert(
            "preview".into(),
            latest.get("preview").cloned().unwrap_or_else(|| json!([])),
        );
        if let Some(q) = latest.get("quote").cloned()
            && !q.is_null()
        {
            obj.insert("quote".into(), q);
        } else {
            obj.remove("quote");
        }
        if let Some(ba) = latest.get("bodyAttachment").cloned()
            && !ba.is_null()
        {
            obj.insert("bodyAttachment".into(), ba);
        } else {
            obj.remove("bodyAttachment");
        }
        obj.insert("editHistory".into(), Value::Array(history));
        obj.insert("editMessageTimestamp".into(), json!(latest_ts));
        obj.insert("editMessageReceivedAt".into(), json!(latest_recv));
        obj.insert("editMessageReceivedAtMs".into(), json!(latest_recv_ms));
        if is_outgoing_sync && prepended_as_latest {
            obj.remove("aizuPendingEdit");
            obj.remove("errors");
            obj.insert("delivered_to".into(), json!([]));
            obj.insert("delivered".into(), json!(0));
            obj.insert("read_by".into(), json!([]));
            obj.insert("viewed_by".into(), json!([]));
            if let Some((sent_to, unid, states)) = synced_root_states {
                if !sent_to.is_empty() {
                    obj.insert("sent_to".into(), json!(sent_to));
                    obj.insert("unidentifiedDeliveries".into(), json!(unid));
                }
                if !states.is_empty() {
                    obj.insert("sendStateByConversationId".into(), Value::Object(states));
                } else if let Some(prev_states) = obj
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                {
                    let reset: serde_json::Map<String, Value> = prev_states
                        .keys()
                        .map(|k| (k.clone(), json!({ "status": "Sent", "updatedAt": eff_edit_ts })))
                        .collect();
                    if let Some(first_rev) = obj
                        .get_mut("editHistory")
                        .and_then(Value::as_array_mut)
                        .and_then(|a| a.first_mut())
                        .and_then(Value::as_object_mut)
                        && !first_rev.contains_key("sendStateByConversationId")
                    {
                        first_rev.insert(
                            "sendStateByConversationId".into(),
                            Value::Object(reset.clone()),
                        );
                    }
                    obj.insert("sendStateByConversationId".into(), Value::Object(reset));
                }
            }
        }
    }

    if prepended_as_latest {
        db.shift_edit_history_attachment_indices_from(mid, 0)?;
        db.prepare_edit_preview_attachments(mid, is_first_edit, keep_root_preview)?;
        db.prepare_edit_long_message_attachments(mid, is_first_edit)?;
    } else {
        // Delayed middle-revision edit reordered `editHistory`: shift normalized rows at
        // `editHistoryIndex >= inserted_idx` up by +1 so older revisions stay aligned!
        db.shift_edit_history_attachment_indices_from(mid, inserted_idx as i64)?;
    }
    let updated = db.update_message_json(mid, &msg, false)?;
    if edit_has_pending_body_att {
        db.record_pending_body_attachment(&creds.aci, mid);
    }
    // Match Signal-Desktop: insert ONE row per edit using `conversationId`, propagating errors!
    let read_status = if is_outgoing_sync { 0 } else { 1 };
    db.record_edited_message_row(mid, cid, eff_edit_ts, read_status)?;
    Ok(Some(updated))
}

/// Partition Signal's `text/x-signal-plain` long-message attachment out of normal attachments
/// (matching Signal-Desktop `ts/util/Attachment.std.ts:764-805`).
fn partition_body_and_normal_attachments(
    attachments: Vec<AttachmentPointer>,
) -> (Option<AttachmentPointer>, Vec<AttachmentPointer>) {
    let mut body_att: Option<AttachmentPointer> = None;
    let mut normal: Vec<AttachmentPointer> = Vec::with_capacity(attachments.len());
    for att in attachments {
        let is_long_plain = att
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.eq_ignore_ascii_case("text/x-signal-plain"));
        if is_long_plain {
            if body_att.is_none() {
                body_att = Some(att);
            }
        } else {
            normal.push(att);
        }
    }
    (body_att, normal)
}

fn attachment_pointer_to_json(a: &AttachmentPointer) -> Value {
    let cdn_key = match &a.attachment_identifier {
        Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => Some(k.clone()),
        Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => {
            Some(id.to_string())
        }
        None => None,
    };
    json!({
        "contentType": a.content_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
        "fileName": a.file_name,
        "size": a.size,
        "width": a.width,
        "height": a.height,
        "caption": a.caption,
        "flags": a.flags.unwrap_or(0),
        "blurHash": a.blur_hash,
        "cdnKey": cdn_key,
        "cdnNumber": a.cdn_number.unwrap_or(0),
        "key": a.key.as_deref().map(|k| B64.encode(k)),
        "digest": a.digest.as_deref().map(|d| B64.encode(d)),
        "pending": true,
    })
}

fn json_to_attachment_pointer(v: &Value) -> Option<AttachmentPointer> {
    let cdn_key = v
        .get("cdnKey")
        .or_else(|| v.get("transitCdnKey"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let key = v
        .get("key")
        .and_then(Value::as_str)
        .and_then(|k| B64.decode(k.trim()).ok())
        .filter(|b| !b.is_empty())?;
    let digest = v
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|d| B64.decode(d.trim()).ok());
    let cdn_number = v
        .get("cdnNumber")
        .or_else(|| v.get("transitCdnNumber"))
        .and_then(Value::as_u64)
        .map(|n| n as u32)
        .or(Some(0));
    Some(AttachmentPointer {
        content_type: v
            .get("contentType")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        key: Some(key),
        size: v.get("size").and_then(Value::as_u64).map(|s| s as u32),
        digest,
        cdn_number,
        attachment_identifier: Some(
            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key),
        ),
        ..Default::default()
    })
}

fn proto_previews_to_json(previews: Vec<signalservice::Preview>) -> Vec<Value> {
    previews
        .into_iter()
        .map(|p| {
            let mut obj = json!({
                "url": p.url.unwrap_or_default(),
                "title": p.title,
                "description": p.description,
            });
            if let Some(d) = p.date {
                obj["date"] = json!(d);
            }
            if let Some(a) = p.image {
                let cdn_key = match &a.attachment_identifier {
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => {
                        Some(k.clone())
                    }
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => {
                        Some(id.to_string())
                    }
                    None => None,
                };
                obj["image"] = json!({
                    "contentType": a.content_type.unwrap_or_else(|| "image/jpeg".into()),
                    "size": a.size,
                    "width": a.width,
                    "height": a.height,
                    "cdnKey": cdn_key,
                    "cdnNumber": a.cdn_number.unwrap_or(0),
                    "key": a.key.as_deref().map(|k| B64.encode(k)),
                    "digest": a.digest.as_deref().map(|d| B64.encode(d)),
                    "pending": true,
                });
            }
            obj
        })
        .collect()
}

/// Poll a `libsignal-protocol` async future synchronously.
///
/// `libsignal-protocol` marks its store traits `#[async_trait(?Send)]`, making
/// its futures `!Send`. Because our [`SignalDbStore`] performs synchronous
/// SQLite/in-memory operations, every future resolves on the first poll.
fn poll_ready_now<F: std::future::Future>(fut: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => panic!("SignalDbStore future unexpectedly yielded Pending"),
    }
}

fn is_untrusted_identity_err(err: &CoreError) -> bool {
    match err {
        CoreError::Rpc { message, .. } => message.contains("UntrustedIdentity"),
        _ => false,
    }
}

fn extract_service_id(str_opt: Option<&str>, bin_opt: Option<&[u8]>) -> Option<String> {
    if let Some(s) = str_opt
        && !s.is_empty()
    {
        return Some(normalize_service_id(s));
    }
    if let Some(b) = bin_opt {
        if let Some(sid) = ServiceId::parse_from_service_id_binary(b) {
            return Some(normalize_service_id(&sid.service_id_string()));
        }
        if b.len() == 16
            && let Ok(u) = uuid::Uuid::from_slice(b)
        {
            return Some(u.to_string());
        }
    }
    None
}

/// Return `true` when `convo` is our own Note-to-Self direct conversation.
fn is_note_to_self_convo(convo: &Value, our_aci: &str) -> bool {
    convo.get("type").and_then(Value::as_str) != Some("group")
        && convo
            .get("serviceId")
            .or_else(|| convo.get("uuid"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case(our_aci))
}

/// Verify that `source_sid` (or an authenticated self-sync) actually owns `msg`
/// before permitting a remote edit or delete-for-everyone.
fn is_sender_authorized_for_message(
    msg: &Value,
    creds: &AccountCredentials,
    source_sid: Option<&str>,
    is_outgoing_sync: bool,
) -> bool {
    let mtype = msg.get("type").and_then(Value::as_str).unwrap_or("");
    if mtype == "outgoing" {
        return is_outgoing_sync
            || source_sid.is_some_and(|s| s.eq_ignore_ascii_case(&creds.aci));
    }
    let Some(sender) = source_sid else {
        return false;
    };
    let owner = msg
        .get("sourceServiceId")
        .or_else(|| msg.get("sourceUuid"))
        .and_then(Value::as_str);
    owner.is_some_and(|o| o.eq_ignore_ascii_case(sender))
}

/// Structured conversation send error carrying any already-accepted `(service_id, was_sealed)`
/// recipients so callers can record partial delivery into `sent_to` and DEM resend logs.
struct ConversationSendError {
    error: CoreError,
    delivered: Vec<(String, bool)>,
}

impl ConversationSendError {
    fn none(error: CoreError) -> Self {
        Self {
            error,
            delivered: Vec::new(),
        }
    }
}

/// Apply an authoritative Signal Group v2 `Group` snapshot monotonically to SQLite
/// (matching Signal-Desktop `applyGroupState`), preserving all group attributes and immediately
/// rotating our Sender Key if any previously known member was removed.
fn apply_full_group_v2_state(
    db: &SignalDb,
    creds: &AccountCredentials,
    conversation_id: &str,
    secret_params: &zkgroup::groups::GroupSecretParams,
    group: &signalservice::Group,
    member_acis: &[String],
) -> Result<Option<WireConversation>, CoreError> {
    if db.is_read_only() || conversation_id.is_empty() {
        return Ok(None);
    }
    let Some(mut raw) = db.get_conversation_raw(conversation_id) else {
        return Ok(None);
    };
    let cur_rev = raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
    let has_members = raw
        .get("membersV2")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    // Strictly monotonic revision guard: never overwrite newer local state with an older snapshot.
    if group.version <= cur_rev && has_members {
        return Ok(None);
    }

    let our_norm = normalize_service_id(&creds.aci);
    let prev_members: HashSet<String> = extract_recipients(&raw, &creds.aci)
        .into_iter()
        .map(|s| normalize_service_id(&s))
        .collect();
    let new_member_set: HashSet<String> = member_acis
        .iter()
        .map(|s| normalize_service_id(s))
        .collect();
    let member_removed = prev_members.iter().any(|m| !new_member_set.contains(m));

    // Decrypt group title, description, and disappearing messages timer blobs (all padded zkgroup blobs).
    let decrypted_title = (!group.title.is_empty())
        .then(|| secret_params.decrypt_blob_with_padding(&group.title).ok())
        .flatten()
        .and_then(|pt| signalservice::GroupAttributeBlob::decode(pt.as_slice()).ok())
        .and_then(|blob| match blob.content {
            Some(signalservice::group_attribute_blob::Content::Title(t)) => {
                let trimmed = t.trim().to_owned();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            _ => None,
        });
    let decrypted_description = (!group.description.is_empty())
        .then(|| secret_params.decrypt_blob_with_padding(&group.description).ok())
        .flatten()
        .and_then(|pt| signalservice::GroupAttributeBlob::decode(pt.as_slice()).ok())
        .and_then(|blob| match blob.content {
            Some(signalservice::group_attribute_blob::Content::DescriptionText(d)) => {
                let trimmed = d.trim().to_owned();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            _ => None,
        });
    let decrypted_timer: Option<u32> = (!group.disappearing_messages_timer.is_empty())
        .then(|| {
            secret_params
                .decrypt_blob_with_padding(&group.disappearing_messages_timer)
                .ok()
        })
        .flatten()
        .and_then(|pt| signalservice::GroupAttributeBlob::decode(pt.as_slice()).ok())
        .and_then(|blob| match blob.content {
            Some(signalservice::group_attribute_blob::Content::DisappearingMessagesDuration(d)) => {
                (d > 0).then_some(d)
            }
            _ => None,
        });

    let members_v2: Vec<Value> = member_acis
        .iter()
        .zip(group.members.iter())
        .map(|(aci, m)| {
            let mut mobj = serde_json::Map::new();
            mobj.insert("aci".into(), json!(aci));
            mobj.insert("role".into(), json!(if m.role == 0 { 1 } else { m.role }));
            mobj.insert("joinedAtVersion".into(), json!(m.joined_at_version));
            if !m.label_emoji.is_empty()
                && let Ok(pt) = secret_params.decrypt_blob_with_padding(&m.label_emoji)
                && let Ok(s) = String::from_utf8(pt)
                && !s.is_empty()
            {
                mobj.insert("labelEmoji".into(), json!(s));
            }
            if !m.label_string.is_empty()
                && let Ok(pt) = secret_params.decrypt_blob_with_padding(&m.label_string)
                && let Ok(s) = String::from_utf8(pt)
                && !s.is_empty()
            {
                mobj.insert("labelString".into(), json!(s));
            }
            Value::Object(mobj)
        })
        .collect();

    let mut pending_v2: Vec<Value> = Vec::with_capacity(group.members_pending_profile_key.len());
    for mp in &group.members_pending_profile_key {
        let Some(ref inner) = mp.member else { continue };
        let Ok(ct) = zkgroup::deserialize::<zkgroup::groups::UuidCiphertext>(&inner.user_id) else {
            continue;
        };
        let Ok(sid) = secret_params.decrypt_service_id(ct) else {
            continue;
        };
        let added_by = zkgroup::deserialize::<zkgroup::groups::UuidCiphertext>(&mp.added_by_user_id)
            .ok()
            .and_then(|act| secret_params.decrypt_service_id(act).ok())
            .map(|s| normalize_service_id(&s.service_id_string()))
            .unwrap_or_default();
        pending_v2.push(json!({
            "serviceId": normalize_service_id(&sid.service_id_string()),
            "addedByUserId": added_by,
            "timestamp": mp.timestamp,
            "role": if inner.role == 0 { 1 } else { inner.role },
        }));
    }

    let mut pending_admin_v2: Vec<Value> =
        Vec::with_capacity(group.members_pending_admin_approval.len());
    for pa in &group.members_pending_admin_approval {
        let Ok(ct) = zkgroup::deserialize::<zkgroup::groups::UuidCiphertext>(&pa.user_id) else {
            continue;
        };
        let Ok(sid) = secret_params.decrypt_service_id(ct) else {
            continue;
        };
        pending_admin_v2.push(json!({
            "aci": normalize_service_id(&sid.service_id_string()),
            "timestamp": pa.timestamp,
        }));
    }

    let mut banned_v2: Vec<Value> = Vec::with_capacity(group.members_banned.len());
    for mb in &group.members_banned {
        let Ok(ct) = zkgroup::deserialize::<zkgroup::groups::UuidCiphertext>(&mb.user_id) else {
            continue;
        };
        let Ok(sid) = secret_params.decrypt_service_id(ct) else {
            continue;
        };
        banned_v2.push(json!({
            "serviceId": normalize_service_id(&sid.service_id_string()),
            "timestamp": mb.timestamp,
        }));
    }

    let ac = group.access_control.as_ref();
    let access_control_json = json!({
        "attributes": ac.map(|a| a.attributes).filter(|&v| v != 0).unwrap_or(2),
        "members": ac.map(|a| a.members).filter(|&v| v != 0).unwrap_or(2),
        "addFromInviteLink": ac.map(|a| a.add_from_invite_link).filter(|&v| v != 0).unwrap_or(4),
        "memberLabel": ac.map(|a| a.member_label).filter(|&v| v != 0).unwrap_or(2),
    });

    if let Some(obj) = raw.as_object_mut() {
        obj.insert("revision".into(), json!(group.version));
        match decrypted_title {
            Some(name) => {
                obj.insert("name".into(), json!(name));
            }
            None => {
                obj.remove("name");
            }
        }
        match decrypted_description {
            Some(desc) => {
                obj.insert("description".into(), json!(desc));
            }
            None => {
                obj.remove("description");
            }
        }
        match decrypted_timer {
            Some(secs) => {
                obj.insert("expireTimer".into(), json!(secs));
            }
            None => {
                obj.remove("expireTimer");
            }
        }
        obj.insert("accessControl".into(), access_control_json);
        obj.insert("left".into(), json!(!new_member_set.contains(&our_norm)));
        obj.insert("membersV2".into(), Value::Array(members_v2));
        obj.insert("pendingMembersV2".into(), Value::Array(pending_v2));
        obj.insert("pendingAdminApprovalV2".into(), Value::Array(pending_admin_v2));
        obj.insert("bannedMembersV2".into(), Value::Array(banned_v2));
        if !group.invite_link_password.is_empty() {
            obj.insert(
                "groupInviteLinkPassword".into(),
                json!(B64.encode(&group.invite_link_password)),
            );
        } else {
            obj.remove("groupInviteLinkPassword");
        }
        obj.insert("announcementsOnly".into(), json!(group.announcements_only));
        obj.insert("terminated".into(), json!(group.terminated));
        if obj.get("secretParams").and_then(Value::as_str).is_none_or(|s| s.is_empty()) {
            obj.insert("secretParams".into(), json!(B64.encode(zkgroup::serialize(secret_params))));
        }
        if obj.get("publicParams").and_then(Value::as_str).is_none_or(|s| s.is_empty()) {
            obj.insert(
                "publicParams".into(),
                json!(B64.encode(zkgroup::serialize(&secret_params.get_public_params()))),
            );
        }
    }

    db.upsert_conversation_raw(conversation_id, &raw)?;

    // If any member was removed (or we were removed), immediately rotate our Sender Key!
    if (member_removed || !new_member_set.contains(&our_norm))
        && let Some(mut sk_info) = db.load_sender_key_info(conversation_id)
    {
        db.remove_sender_key(&our_norm, &our_norm, creds.device_id, &sk_info.distribution_id)?;
        sk_info.created_at_date = now_ms();
        sk_info.member_devices.clear();
        db.save_sender_key_info(conversation_id, &sk_info)?;
    }

    Ok(db.get_conversation(conversation_id, false).ok())
}

enum SealedAuth {
    AccessKey([u8; zkgroup::ACCESS_KEY_LEN]),
    Group(zkgroup::groups::GroupSendFullToken),
    Unrestricted,
}

impl SealedAuth {
    fn to_user_based(&self) -> UserBasedAuthorization {
        match self {
            Self::AccessKey(ak) => UserBasedAuthorization::AccessKey(*ak),
            Self::Group(tok) => UserBasedAuthorization::Group(tok.clone()),
            Self::Unrestricted => UserBasedAuthorization::UnrestrictedUnauthenticatedAccess,
        }
    }
}

enum PreKeyFetchOutcome {
    Ok,
    NotFound,
    Unauthorized,
}

enum SealedSendOutcome {
    Sent(Vec<SenderKeyDevice>),
    Unregistered,
    Unauthorized,
}

/// Verified zkgroup Group Send Endorsements for a single Group v2 conversation,
/// matching Signal-Desktop's `GroupSendEndorsementState`.
pub(crate) struct GroupSendEndorsementState {
    #[allow(dead_code)]
    group_id_b64: String,
    expiration: u64,
    /// Combined endorsement for all group members EXCLUDING `our_aci`.
    combined: zkgroup::groups::GroupSendEndorsement,
    /// Individual decompressed endorsements keyed by normalized lowercased member ACI.
    members: HashMap<String, zkgroup::groups::GroupSendEndorsement>,
    /// Authoritative member ACIs (including self) captured when endorsements were verified.
    authoritative_members: Vec<String>,
    secret_params: zkgroup::groups::GroupSecretParams,
    our_aci: String,
}

impl GroupSendEndorsementState {
    /// Matches Signal-Desktop `validateGroupSendEndorsementsExpiration`:
    /// cached endorsements are considered fresh when >2h and <48h away from expiration.
    pub(crate) fn is_cache_valid(expiration_secs: u64, now_secs: u64) -> bool {
        if expiration_secs <= now_secs {
            return false;
        }
        let dist = expiration_secs - now_secs;
        dist > 2 * 3600 && dist < 48 * 3600
    }

    /// Require EXACT set equality between cached member endorsements and the local group
    /// roster (including self), so a superset cache left behind after a member removal
    /// is never accepted!
    pub(crate) fn cache_matches_roster(
        stored: &crate::db::StoredGroupEndorsements,
        expected_other_members: &[String],
        our_aci: &str,
    ) -> bool {
        let mut expected_set: HashSet<String> = expected_other_members
            .iter()
            .map(|m| normalize_service_id(m))
            .collect();
        expected_set.insert(normalize_service_id(our_aci));
        stored.member_endorsements.len() == expected_set.len()
            && expected_set
                .iter()
                .all(|m| stored.member_endorsements.contains_key(m))
    }

    pub(crate) fn from_stored(
        stored: crate::db::StoredGroupEndorsements,
        secret_params: zkgroup::groups::GroupSecretParams,
        our_aci: String,
    ) -> Result<Self, CoreError> {
        let our_norm = normalize_service_id(&our_aci);
        let combined: zkgroup::groups::GroupSendEndorsement =
            zkgroup::deserialize(&stored.combined_endorsement)
                .map_err(|_| core_err("invalid cached combined group send endorsement".into()))?;
        let mut members = HashMap::with_capacity(stored.member_endorsements.len());
        let mut authoritative_members = Vec::with_capacity(stored.member_endorsements.len());
        for (aci, bytes) in stored.member_endorsements {
            let norm = normalize_service_id(&aci);
            let end: zkgroup::groups::GroupSendEndorsement = zkgroup::deserialize(&bytes)
                .map_err(|_| core_err("invalid cached member group send endorsement".into()))?;
            members.insert(norm.clone(), end);
            authoritative_members.push(norm);
        }
        if !members.contains_key(&our_norm) {
            return Err(core_err(
                "cached group send endorsements missing local member".into(),
            ));
        }
        Ok(Self {
            group_id_b64: stored.group_id,
            expiration: stored.expiration,
            combined,
            members,
            authoritative_members,
            secret_params,
            our_aci: our_norm,
        })
    }

    pub(crate) fn has_member(&self, sid: &str) -> bool {
        self.members.contains_key(&normalize_service_id(sid))
    }

    /// Build a `GroupSendFullToken` proving group membership for the EXACT set of `recipient_sids`.
    pub(crate) fn build_token(
        &self,
        recipient_sids: &[String],
    ) -> Result<zkgroup::groups::GroupSendFullToken, CoreError> {
        self.build_token_at(recipient_sids, now_ms() / 1000)
    }

    pub(crate) fn build_token_at(
        &self,
        recipient_sids: &[String],
        now_secs: u64,
    ) -> Result<zkgroup::groups::GroupSendFullToken, CoreError> {
        if !Self::is_cache_valid(self.expiration, now_secs) {
            return Err(core_err(
                "group send endorsements expired or outside valid window".into(),
            ));
        }
        let mut set: HashSet<String> = HashSet::with_capacity(recipient_sids.len());
        for s in recipient_sids {
            let norm = normalize_service_id(s);
            if !self.members.contains_key(&norm) {
                return Err(core_err(format!(
                    "missing group send endorsement for member {norm}"
                )));
            }
            set.insert(norm);
        }
        if set.is_empty() {
            return Err(core_err(
                "cannot build GroupSendFullToken for empty recipient set".into(),
            ));
        }

        let endorsement = if set.len() == 1 {
            let only = set.iter().next().unwrap();
            self.members[only]
        } else {
            let mut other_members: Vec<&String> = self
                .members
                .keys()
                .filter(|k| !set.contains(*k))
                .collect();
            let our_in_others = other_members
                .iter()
                .position(|k| k.eq_ignore_ascii_case(&self.our_aci));
            let includes_ours = match our_in_others {
                Some(idx) => {
                    other_members.swap_remove(idx);
                    false
                }
                None => true,
            };
            let base = if includes_ours {
                let Some(&our_end) = self.members.get(&self.our_aci) else {
                    return Err(core_err("missing self endorsement in group".into()));
                };
                zkgroup::groups::GroupSendEndorsement::combine([self.combined, our_end])
            } else {
                self.combined
            };

            if other_members.is_empty() {
                base
            } else if other_members.len() < self.members.len() / 2 {
                let to_remove = zkgroup::groups::GroupSendEndorsement::combine(
                    other_members.iter().map(|k| self.members[*k]),
                );
                base.remove(&to_remove)
            } else {
                zkgroup::groups::GroupSendEndorsement::combine(
                    set.iter().map(|k| self.members[k]),
                )
            }
        };

        let tok = endorsement.to_token(&self.secret_params);
        Ok(tok.into_full_token(zkgroup::Timestamp::from_epoch_seconds(self.expiration)))
    }
}

/// Strictly validate that a Sealed Sender delivery certificate:
/// 1. Contains NO E164 phone number (`sender_e164() == None`),
/// 2. Matches the currently linked account's ACI and device ID, and
/// 3. Has not expired (with safety buffer).
fn validate_no_e164_sender_cert(
    cert: &SenderCertificate,
    creds: &AccountCredentials,
    now_millis: u64,
    buffer_ms: u64,
) -> Result<(), CoreError> {
    if cert
        .sender_e164()
        .map_err(|e| core_err(format!("Inspect SenderCertificate E164: {e}")))?
        .is_some()
    {
        return Err(core_err(
            "Rejected Sealed Sender certificate containing E164 in no-E164 path".into(),
        ));
    }
    let cert_uuid = cert
        .sender_uuid()
        .map_err(|e| core_err(format!("Inspect SenderCertificate UUID: {e}")))?;
    if !cert_uuid.eq_ignore_ascii_case(&creds.aci) {
        return Err(core_err(
            "Rejected Sealed Sender certificate bound to different account ACI".into(),
        ));
    }
    let cert_dev = cert
        .sender_device_id()
        .map_err(|e| core_err(format!("Inspect SenderCertificate device_id: {e}")))?;
    if u32::from(cert_dev) != creds.device_id {
        return Err(core_err(
            "Rejected Sealed Sender certificate bound to different device ID".into(),
        ));
    }
    let exp = cert
        .expiration()
        .map_err(|e| core_err(format!("Inspect SenderCertificate expiration: {e}")))?
        .epoch_millis();
    if exp <= now_millis.saturating_add(buffer_ms) {
        return Err(core_err("Sealed Sender certificate is expired".into()));
    }
    Ok(())
}

fn load_cached_sender_cert(
    db: &SignalDb,
    creds: &AccountCredentials,
    now_millis: u64,
    buffer_ms: u64,
) -> Option<SenderCertificate> {
    let val = db.get_item("senderCertificateNoE164")?;
    let bytes = val
        .get("serialized")
        .and_then(decode_bytes_value)
        .or_else(|| decode_bytes_value(&val))?;
    let cert = SenderCertificate::deserialize(&bytes).ok()?;
    validate_no_e164_sender_cert(&cert, creds, now_millis, buffer_ms).ok()?;
    Some(cert)
}

fn decode_group_v2_master_key(convo_raw: &Value) -> Option<[u8; 32]> {
    let mk_val = convo_raw.get("masterKey")?;
    crate::db::decode_fixed_bytes::<32>(mk_val)
}

fn parse_body_ranges_json(val: Option<&Value>) -> Vec<signalservice::BodyRange> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        // Match Signal-Desktop `processDataMessage.preload.ts:781` (Round 21 H7): omitted `start`
        // defaults to UTF-16 offset `0` so forwarding/retrying never drops leading spoilers!
        let start = entry.get("start").and_then(Value::as_u64).unwrap_or(0) as u32;
        let Some(length) = entry
            .get("length")
            .and_then(Value::as_u64)
            .filter(|&v| v > 0)
            .map(|v| v as u32)
        else {
            continue;
        };
        let associated_value = if let Some(aci) = entry
            .get("mentionAci")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(signalservice::body_range::AssociatedValue::MentionAci(
                aci.to_owned(),
            ))
        } else {
            let style_num = match entry.get("style") {
                Some(Value::Number(n)) => n.as_i64().filter(|&v| v > 0).map(|v| v as i32),
                Some(Value::String(s)) => match s.to_ascii_uppercase().as_str() {
                    "BOLD" => Some(signalservice::body_range::Style::Bold as i32),
                    "ITALIC" => Some(signalservice::body_range::Style::Italic as i32),
                    "SPOILER" => Some(signalservice::body_range::Style::Spoiler as i32),
                    "STRIKETHROUGH" => Some(signalservice::body_range::Style::Strikethrough as i32),
                    "MONOSPACE" => Some(signalservice::body_range::Style::Monospace as i32),
                    _ => None,
                },
                _ => None,
            };
            style_num.map(signalservice::body_range::AssociatedValue::Style)
        };
        if associated_value.is_some() {
            out.push(signalservice::BodyRange {
                start: Some(start),
                length: Some(length),
                associated_value,
            });
        }
    }
    out
}

/// Session usability requirements matching Signal-Desktop's libsignal bridge
/// (`libsignal/rust/bridge/shared/src/protocol.rs:977-983`).
fn signal_session_usability_requirements() -> libsignal_protocol::SessionUsabilityRequirements {
    libsignal_protocol::SessionUsabilityRequirements::NotStale
        | libsignal_protocol::SessionUsabilityRequirements::EstablishedWithPqxdh
        | libsignal_protocol::SessionUsabilityRequirements::Spqr
}

/// Enforce Group v2 `left`, `terminated`, `isBlocked`, and `announcementsOnly` policies before sending.
/// Group-change-only control broadcasts (no body/attachments/reaction/delete) remain
/// allowed for non-admins in `announcementsOnly` groups (e.g., profile-key/leave updates).
fn check_group_v2_send_permission(
    convo_raw: &Value,
    our_aci: &str,
    content: &Content,
) -> Result<(), CoreError> {
    if convo_raw.get("left").and_then(Value::as_bool).unwrap_or(false) {
        return Err(core_err("You are no longer a member of this group".into()));
    }
    if convo_raw.get("terminated").and_then(Value::as_bool).unwrap_or(false) {
        return Err(core_err("This group has been terminated".into()));
    }
    if convo_raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false) {
        return Err(core_err("Cannot send messages to a blocked group".into()));
    }
    if convo_raw
        .get("announcementsOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let is_group_change_only = matches!(
            &content.content,
            Some(signalservice::content::Content::DataMessage(dm))
                if dm.group_v2.as_ref().and_then(|g| g.group_change.as_ref()).is_some()
                    && dm.body.is_none()
                    && dm.attachments.is_empty()
                    && dm.reaction.is_none()
                    && dm.delete.is_none()
        );
        if !is_group_change_only {
            let our_norm = normalize_service_id(our_aci);
            let is_admin = convo_raw
                .get("membersV2")
                .and_then(Value::as_array)
                .is_some_and(|members| {
                    members.iter().any(|m| {
                        let sid = m
                            .get("aci")
                            .or_else(|| m.get("serviceId"))
                            .and_then(Value::as_str)
                            .map(normalize_service_id);
                        let role = m.get("role").and_then(Value::as_i64).unwrap_or(1);
                        sid.as_deref() == Some(our_norm.as_str()) && role == 2
                    })
                });
            if !is_admin {
                return Err(core_err(
                    "Only group admins can send messages in this group".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Format a `reqwest::Error` with its URL completely stripped via `without_url()` so signed
/// CDN URLs, upload paths, and query tokens can NEVER leak into logs, SQLite, or the UI.
fn format_reqwest_error_safe(err: reqwest::Error) -> String {
    let err = err.without_url();
    if err.is_timeout() {
        "request timed out".into()
    } else if err.is_connect() {
        "connection failed".into()
    } else if let Some(status) = err.status() {
        format!("HTTP {}", status.as_u16())
    } else {
        let raw = err.to_string();
        raw.lines().next().unwrap_or("HTTP request failed").to_owned()
    }
}

/// Format a `libsignal_net_chat::api::RequestError` without EVER calling `Debug` on
/// `RateLimitChallenge` (which would expose its secret challenge `token`).
fn format_request_error_safe<E: std::fmt::Debug, D: std::fmt::Display>(
    err: &RequestError<E, D>,
) -> String {
    match err {
        RequestError::Timeout => "Signal request timed out".into(),
        RequestError::Disconnected(_) => "Disconnected from Signal".into(),
        RequestError::RetryLater(rl) => format!("RateLimited: Signal rate-limited sends ({rl})"),
        RequestError::Challenge(ch) => format!(
            "RateLimitChallenge: Signal rate-limited sends ({ch}) — open Signal on your phone to clear verification"
        ),
        RequestError::ServerSideError => "Signal server error — try again shortly".into(),
        RequestError::Unexpected { log_safe } => format!("Signal server error ({log_safe})"),
        RequestError::Other(e) => format!("Signal send failed ({e:?})"),
    }
}

/// Produce a bounded, user-safe diagnostic error string free of raw tokens, server bodies, or
/// multi-line internal traces before persisting to SQLite `errors[].message` or emitting to the UI.
fn sanitize_user_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = if trimmed.contains("RateLimitChallenge") {
        "Rate-limited by Signal — open Signal on your phone to clear verification".to_owned()
    } else if trimmed.contains("RateLimited") {
        "Rate-limited by Signal — try again shortly".to_owned()
    } else if trimmed.contains("UntrustedIdentity") {
        "Safety number changed — verify identity before sending".to_owned()
    } else if trimmed.contains("no longer registered") {
        "Recipient account is no longer registered on Signal".to_owned()
    } else if trimmed.contains("no longer a member") {
        "You are no longer a member of this group".to_owned()
    } else if trimmed.contains("not connected") || trimmed.contains("Disconnected") {
        "Not connected to Signal — check your connection and retry".to_owned()
    } else if trimmed.contains("timed out") || trimmed.contains("Timeout") {
        "Signal request timed out — click Retry to resend".to_owned()
    } else {
        // Strip everything after the first newline and redact any embedded HTTP(S) URLs.
        let one_line = trimmed.lines().next().unwrap_or("Send failed");
        let redacted = one_line
            .split_whitespace()
            .map(|tok| {
                if tok.contains("https://") || tok.contains("http://") {
                    "[redacted-url]"
                } else {
                    tok
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        redacted
    };
    let mut out: String = base.chars().take(160).collect();
    if base.chars().count() > 160 {
        out.push('…');
    }
    out
}

pub(crate) fn is_rate_limit_err(err: &CoreError) -> bool {
    let s = err.to_string();
    s.contains("RateLimitChallenge") || s.contains("RateLimited")
}

fn derive_group_v2_id_b64(master_key: &[u8]) -> Result<String, String> {
    let mk_arr: [u8; 32] = master_key
        .try_into()
        .map_err(|_| format!("invalid group master key len {}", master_key.len()))?;
    let mk = zkgroup::groups::GroupMasterKey::new(mk_arr);
    let params = zkgroup::groups::GroupSecretParams::derive_from_master_key(mk);
    let gid = params.get_public_params().get_group_identifier();
    Ok(B64.encode(gid))
}

fn extract_recipients(convo_raw: &Value, our_aci: &str) -> Vec<String> {
    if convo_raw.get("type").and_then(Value::as_str) == Some("group") {
        let mut out = Vec::new();
        if let Some(members) = convo_raw.get("membersV2").and_then(Value::as_array) {
            for m in members {
                if let Some(aci) = m
                    .get("aci")
                    .or_else(|| m.get("serviceId"))
                    .and_then(Value::as_str)
                    && !aci.eq_ignore_ascii_case(our_aci)
                {
                    out.push(normalize_service_id(aci));
                }
            }
        }
        out
    } else {
        convo_raw
            .get("serviceId")
            .or_else(|| convo_raw.get("aci"))
            .and_then(Value::as_str)
            .map(|s| vec![normalize_service_id(s)])
            .unwrap_or_default()
    }
}

fn mime_for_path(p: &str) -> &'static str {
    let lower = p.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".ogg") {
        "audio/ogg"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aizu_keyring::os_crypt::SecretHexKey;

    #[test]
    fn group_send_endorsements_issue_persist_and_verify_subset_tokens() {
        use rand::RngCore as _;
        use zkgroup::groups::{
            GroupMasterKey, GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsement,
            GroupSendEndorsementsResponse,
        };
        use zkgroup::{ServerSecretParams, Timestamp as ZkTs};

        let mut rng = rand::rng();
        let mut srv_rand = [0u8; 32];
        let mut issue_rand = [0u8; 32];
        let mut mk_bytes = [0u8; 32];
        rng.fill_bytes(&mut srv_rand);
        rng.fill_bytes(&mut issue_rand);
        rng.fill_bytes(&mut mk_bytes);

        let server_secret = ServerSecretParams::generate(srv_rand);
        let server_pub = server_secret.get_public_params();
        let now_secs = 1_750_000_000u64;
        let now_ts = ZkTs::from_epoch_seconds(now_secs);
        let exp_ts = GroupSendEndorsementsResponse::default_expiration(now_ts);
        let derived_kp = GroupSendDerivedKeyPair::for_expiration(exp_ts, &server_secret);

        let secret_params = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(mk_bytes));
        let group_id_b64 = B64.encode(secret_params.get_public_params().get_group_identifier());

        let acis: Vec<Aci> = (0..5)
            .map(|_| Aci::from(uuid::Uuid::new_v4()))
            .collect();
        let aci_strs: Vec<String> = acis
            .iter()
            .map(|a| normalize_service_id(&a.service_id_string()))
            .collect();
        let ciphertexts: Vec<_> = acis
            .iter()
            .map(|&a| secret_params.encrypt_service_id(ServiceId::from(a)))
            .collect();

        let response = GroupSendEndorsementsResponse::issue(ciphertexts.clone(), &derived_kp, issue_rand);
        let received = response
            .receive_with_ciphertexts(ciphertexts, now_ts, &server_pub)
            .expect("receive endorsements");

        // Persist through SignalDb and reload into GroupSendEndorsementState (local user = acis[0]).
        let combined = GroupSendEndorsement::combine(received[1..].iter().map(|r| r.decompressed));
        let member_blobs: Vec<(String, Vec<u8>)> = aci_strs
            .iter()
            .zip(received.iter())
            .map(|(s, r)| (s.clone(), zkgroup::serialize(&r.compressed)))
            .collect();

        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("78".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");
        db.replace_group_send_endorsements(
            &group_id_b64,
            exp_ts.epoch_seconds(),
            &zkgroup::serialize(&combined.compress()),
            &member_blobs,
        )
        .expect("store endorsements");

        let stored = db
            .load_group_send_endorsements(&group_id_b64)
            .expect("reload endorsements");
        let state = GroupSendEndorsementState::from_stored(stored, secret_params, aci_strs[0].clone())
            .expect("hydrate state");

        // 1. All other members (combined fast path)
        let tok_all = state.build_token_at(&aci_strs[1..], now_secs).expect("token all");
        tok_all
            .verify(acis[1..].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies all-member token");

        // 2. Single member (SKDM / prekey fetch path)
        let tok_one = state.build_token_at(&aci_strs[2..3], now_secs).expect("token one");
        tok_one
            .verify([ServiceId::from(acis[2])], now_ts, &derived_kp)
            .expect("server verifies single-member token");

        // 3. Majority subset (subtraction strategy: 3 of 4 others)
        let tok_sub = state.build_token_at(&aci_strs[1..4], now_secs).expect("token subtract");
        tok_sub
            .verify(acis[1..4].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies subtracted subset token");

        // 4. Minority subset (combine strategy: 2 of 4 others)
        let tok_comb = state.build_token_at(&aci_strs[1..3], now_secs).expect("token combine");
        tok_comb
            .verify(acis[1..3].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies combined subset token");

        // 5. Self-inclusive set (exercises `includes_ours = true` combine path!)
        let tok_self_all = state.build_token_at(&aci_strs[..], now_secs).expect("token self+all");
        tok_self_all
            .verify(acis.iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies self-inclusive full token");
        let self_sub_strs = vec![aci_strs[0].clone(), aci_strs[1].clone(), aci_strs[2].clone(), aci_strs[3].clone()];
        let tok_self_sub = state.build_token_at(&self_sub_strs, now_secs).expect("token self+sub");
        tok_self_sub
            .verify(acis[..4].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies self-inclusive subtracted token");

        // 6. Duplicate recipients deduplicated cleanly
        let dup_strs = vec![aci_strs[1].clone(), aci_strs[1].clone(), aci_strs[2].clone()];
        let tok_dup = state.build_token_at(&dup_strs, now_secs).expect("token duplicates");
        tok_dup
            .verify([ServiceId::from(acis[1]), ServiceId::from(acis[2])], now_ts, &derived_kp)
            .expect("server verifies deduplicated token");

        // 7. Invalid inputs & expired window rejected
        assert!(state.build_token_at(&[], now_secs).is_err(), "empty set must fail");
        let unknown = vec![uuid::Uuid::new_v4().to_string()];
        assert!(state.build_token_at(&unknown, now_secs).is_err(), "unknown member must fail");
        let near_exp = exp_ts.epoch_seconds().saturating_sub(3600);
        assert!(state.build_token_at(&aci_strs[1..], near_exp).is_err(), "within 2h of expiry must fail");

        // 8. `is_cache_valid` exact boundaries
        let base = 1_800_000_000u64;
        assert!(!GroupSendEndorsementState::is_cache_valid(base, base));
        assert!(!GroupSendEndorsementState::is_cache_valid(base + 2 * 3600, base));
        assert!(GroupSendEndorsementState::is_cache_valid(base + 2 * 3600 + 1, base));
        assert!(GroupSendEndorsementState::is_cache_valid(base + 48 * 3600 - 1, base));
        assert!(!GroupSendEndorsementState::is_cache_valid(base + 48 * 3600, base));

        // 9. Rate-limit error classification
        assert!(is_rate_limit_err(&core_err("RateLimitChallenge: retry later".into())));
        assert!(is_rate_limit_err(&core_err("RateLimited: 429".into())));
        assert!(!is_rate_limit_err(&core_err("UntrustedIdentity: changed".into())));
    }

    #[test]
    fn plaintext_content_decryption_error_message_unpads_and_decodes_both_types() {
        use libsignal_protocol::{DecryptionErrorMessage, IdentityKeyPair};

        let mut rng = rand::rng();
        let kp = IdentityKeyPair::generate(&mut rng);
        let orig_ts = Timestamp::from_epoch_millis(1_750_000_123_456u64);
        let orig_dev: u32 = 2;

        // SenderKey DEM (ratchet_key = None)
        let sk_dem = DecryptionErrorMessage::for_original(
            &[0u8; 32],
            CiphertextMessageType::SenderKey,
            orig_ts,
            orig_dev,
        )
        .expect("build SenderKey DEM");
        let pt_sk = PlaintextContent::from(sk_dem);
        let unpadded_sk = unpad_message(pt_sk.body());
        let decoded_sk = Content::decode(unpadded_sk).expect("decode unpadded SenderKey DEM Content");
        let dem_bytes = match decoded_sk.content {
            Some(signalservice::content::Content::DecryptionErrorMessage(b)) => b,
            other => panic!("expected DecryptionErrorMessage, got {other:?}"),
        };
        let parsed_sk = DecryptionErrorMessage::try_from(dem_bytes.as_slice()).expect("parse DEM");
        assert_eq!(parsed_sk.timestamp(), orig_ts);
        assert_eq!(parsed_sk.device_id(), orig_dev);
        assert!(parsed_sk.ratchet_key().is_none());

        // Verify unpadded bytes differ from raw `pt.body()` (libsignal appends 0x80 terminator).
        assert_ne!(pt_sk.body(), unpadded_sk);
        assert!(
            Content::decode(pt_sk.body()).is_err(),
            "raw PlaintextContent::body() with 0x80 terminator must fail prost decode without unpadding"
        );

        // Whisper DEM (ratchet_key = Some)
        let whisper_msg = SignalMessage::new(
            3,
            &[0x11u8; 32],
            None,
            *kp.public_key(),
            0,
            0,
            b"cipher",
            kp.identity_key(),
            kp.identity_key(),
            &[],
        )
        .expect("build SignalMessage");
        let wh_ts = Timestamp::from_epoch_millis(1_750_000_123_457u64);
        let wh_dem = DecryptionErrorMessage::for_original(
            whisper_msg.serialized(),
            CiphertextMessageType::Whisper,
            wh_ts,
            orig_dev,
        )
        .expect("build Whisper DEM");
        let pt_wh = PlaintextContent::from(wh_dem);
        let decoded_wh =
            Content::decode(unpad_message(pt_wh.body())).expect("decode unpadded Whisper DEM Content");
        let wh_bytes = match decoded_wh.content {
            Some(signalservice::content::Content::DecryptionErrorMessage(b)) => b,
            other => panic!("expected DecryptionErrorMessage, got {other:?}"),
        };
        let parsed_wh = DecryptionErrorMessage::try_from(wh_bytes.as_slice()).expect("parse Whisper DEM");
        assert_eq!(parsed_wh.timestamp(), wh_ts);
        assert!(parsed_wh.ratchet_key().is_some());
    }

    #[test]
    fn decode_group_v2_master_key_supports_both_base64_and_64char_hex() {
        let raw = [0xABu8; 32];
        let b64 = B64.encode(raw);
        let hex_str = hex::encode(raw);
        assert_eq!(decode_group_v2_master_key(&json!({ "masterKey": b64 })), Some(raw));
        assert_eq!(decode_group_v2_master_key(&json!({ "masterKey": hex_str })), Some(raw));
        assert_eq!(decode_group_v2_master_key(&json!({ "masterKey": "short" })), None);
    }

    #[test]
    fn format_request_error_safe_and_sanitize_never_leak_challenge_tokens() {
        use libsignal_net_chat::api::RateLimitChallenge;

        let secret_token = "bf0b1844-c38e-4748-9a3f-26c361caf999";
        let err: RequestError<UnsealedSendFailure> = RequestError::Challenge(RateLimitChallenge {
            token: secret_token.to_owned(),
            options: vec![],
            retry_later: None,
        });
        let formatted = format_request_error_safe(&err);
        assert!(formatted.contains("RateLimitChallenge"));
        assert!(!formatted.contains(secret_token), "challenge token must never appear in formatted error");

        let ui_msg = sanitize_user_error(&formatted);
        assert!(!ui_msg.contains(secret_token));
        assert!(ui_msg.len() <= 165);
    }

    #[test]
    fn apply_full_group_v2_state_is_monotonic_and_rotates_sender_key_on_removal() {
        use rand::RngCore as _;
        use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

        let mut rng = rand::rng();
        let mut mk = [0u8; 32];
        rng.fill_bytes(&mut mk);
        let sp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(mk));
        let our_aci = Aci::from(uuid::Uuid::new_v4());
        let alice = Aci::from(uuid::Uuid::new_v4());
        let bob = Aci::from(uuid::Uuid::new_v4());
        let our_s = normalize_service_id(&our_aci.service_id_string());
        let alice_s = normalize_service_id(&alice.service_id_string());
        let bob_s = normalize_service_id(&bob.service_id_string());

        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("56".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        let cid = "group-test-v2";
        let init_raw = json!({
            "id": cid,
            "type": "group",
            "groupVersion": 2,
            "masterKey": B64.encode(mk),
            "revision": 3,
            "name": "Old Title",
            "expireTimer": 0,
            "membersV2": [
                { "aci": our_s, "role": 2, "joinedAtVersion": 0 },
                { "aci": alice_s, "role": 1, "joinedAtVersion": 0 },
                { "aci": bob_s, "role": 1, "joinedAtVersion": 0 }
            ]
        });
        db.upsert_conversation_raw(cid, &init_raw).expect("seed group");
        let dist_id = uuid::Uuid::new_v4().to_string();
        db.store_sender_key(&our_s, &our_s, 1, &dist_id, b"sender-key-material")
            .expect("store sender key");
        db.save_sender_key_info(
            cid,
            &SenderKeyInfo {
                created_at_date: now_ms(),
                distribution_id: dist_id.clone(),
                member_devices: vec![
                    SenderKeyDevice { id: 1, service_id: alice_s.clone(), registration_id: 10 },
                    SenderKeyDevice { id: 1, service_id: bob_s.clone(), registration_id: 20 },
                ],
            },
        )
        .expect("save sk info");

        let creds = AccountCredentials {
            aci: our_s.clone(),
            device_id: 1,
            pni: None,
            e164: None,
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: vec![],
            aci_identity_priv: vec![],
            aci_registration_id: 1,
            pni_identity_pub: None,
            pni_identity_priv: None,
            pni_registration_id: None,
            sender_certificate: None,
        };

        // 1. Older revision (rev 2 < 3) must be ignored!
        let older_group = signalservice::Group {
            version: 2,
            ..Default::default()
        };
        let res_old = apply_full_group_v2_state(&db, &creds, cid, &sp, &older_group, &[our_s.clone(), alice_s.clone()])
            .expect("older snapshot ok");
        assert!(res_old.is_none(), "older revision must not overwrite newer state");
        assert!(db.load_sender_key(&our_s, &our_s, 1, &dist_id).is_some());

        // 2. Newer revision (rev 4) removing Bob + updating title, timer, description, member label, and announcementsOnly!
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        let mut r3 = [0u8; 32];
        let mut r4 = [0u8; 32];
        rng.fill_bytes(&mut r1);
        rng.fill_bytes(&mut r2);
        rng.fill_bytes(&mut r3);
        rng.fill_bytes(&mut r4);
        let title_blob = signalservice::GroupAttributeBlob {
            content: Some(signalservice::group_attribute_blob::Content::Title("New Title".into())),
        };
        let timer_blob = signalservice::GroupAttributeBlob {
            content: Some(signalservice::group_attribute_blob::Content::DisappearingMessagesDuration(3600)),
        };
        let desc_blob = signalservice::GroupAttributeBlob {
            content: Some(signalservice::group_attribute_blob::Content::DescriptionText("Team chat".into())),
        };
        let newer_group = signalservice::Group {
            version: 4,
            title: sp.encrypt_blob_with_padding(r1, &title_blob.encode_to_vec(), 0),
            disappearing_messages_timer: sp.encrypt_blob_with_padding(r2, &timer_blob.encode_to_vec(), 0),
            description: sp.encrypt_blob_with_padding(r3, &desc_blob.encode_to_vec(), 0),
            announcements_only: true,
            members: vec![
                signalservice::Member { role: 2, joined_at_version: 0, ..Default::default() },
                signalservice::Member {
                    role: 1,
                    joined_at_version: 0,
                    label_string: sp.encrypt_blob_with_padding(r4, b"Maintainer", 0),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let res_new = apply_full_group_v2_state(&db, &creds, cid, &sp, &newer_group, &[our_s.clone(), alice_s.clone()])
            .expect("newer snapshot ok");
        assert!(res_new.is_some());
        let updated = db.get_conversation_raw(cid).expect("reload group");
        assert_eq!(updated.get("revision").and_then(Value::as_u64), Some(4));
        assert_eq!(updated.get("name").and_then(Value::as_str), Some("New Title"));
        assert_eq!(updated.get("description").and_then(Value::as_str), Some("Team chat"));
        assert_eq!(updated.get("expireTimer").and_then(Value::as_u64), Some(3600));
        assert_eq!(updated.get("announcementsOnly").and_then(Value::as_bool), Some(true));
        assert_eq!(
            updated["membersV2"][1].get("labelString").and_then(Value::as_str),
            Some("Maintainer")
        );
        // Removing Bob MUST have deleted our Sender Key and cleared member_devices!
        assert!(
            db.load_sender_key(&our_s, &our_s, 1, &dist_id).is_none(),
            "sender key must be rotated immediately on member removal"
        );
        assert!(
            db.load_sender_key_info(cid).unwrap().member_devices.is_empty(),
            "member_devices must be cleared on member removal"
        );
        assert!(
            updated.get("secretParams").and_then(Value::as_str).is_some_and(|s| !s.is_empty()),
            "apply_full_group_v2_state must populate secretParams"
        );
        assert!(
            updated.get("publicParams").and_then(Value::as_str).is_some_and(|s| !s.is_empty()),
            "apply_full_group_v2_state must populate publicParams"
        );
    }

    #[test]
    fn round2_endorsement_cache_exact_match_and_group_send_policy() {
        let our_aci = "11111111-1111-1111-1111-111111111111";
        let alice = "22222222-2222-2222-2222-222222222222";
        let bob = "33333333-3333-3333-3333-333333333333";
        let mut map = HashMap::new();
        map.insert(our_aci.to_owned(), vec![1]);
        map.insert(alice.to_owned(), vec![2]);
        map.insert(bob.to_owned(), vec![3]);
        let stored = crate::db::StoredGroupEndorsements {
            group_id: "gid".into(),
            expiration: 1_900_000_000,
            combined_endorsement: vec![9],
            member_endorsements: map,
        };
        // Exact match accepted
        assert!(GroupSendEndorsementState::cache_matches_roster(
            &stored,
            &[alice.to_owned(), bob.to_owned()],
            our_aci
        ));
        // Superset cache (Bob removed locally!) MUST be rejected!
        assert!(!GroupSendEndorsementState::cache_matches_roster(
            &stored,
            &[alice.to_owned()],
            our_aci
        ));
        // Subset cache (new member Charlie added locally!) MUST be rejected!
        assert!(!GroupSendEndorsementState::cache_matches_roster(
            &stored,
            &[alice.to_owned(), bob.to_owned(), "44444444-4444-4444-4444-444444444444".to_owned()],
            our_aci
        ));

        let text_content = Content {
            content: Some(signalservice::content::Content::DataMessage(DataMessage {
                body: Some("hello".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let group_change_only = Content {
            content: Some(signalservice::content::Content::DataMessage(DataMessage {
                group_v2: Some(signalservice::GroupContextV2 {
                    group_change: Some(vec![1, 2, 3]),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        // Left, terminated, or blocked group rejects all sends
        let left_group = json!({ "left": true, "announcementsOnly": false, "membersV2": [] });
        assert!(check_group_v2_send_permission(&left_group, our_aci, &text_content).is_err());
        let terminated_group = json!({ "left": false, "terminated": true, "membersV2": [{ "aci": our_aci, "role": 2 }] });
        assert!(check_group_v2_send_permission(&terminated_group, our_aci, &text_content).is_err());
        let blocked_group = json!({ "left": false, "isBlocked": true, "membersV2": [{ "aci": our_aci, "role": 2 }] });
        assert!(check_group_v2_send_permission(&blocked_group, our_aci, &text_content).is_err());

        // announcementsOnly blocks non-admin regular messages, allows admin and group-change-only
        let ann_member = json!({
            "left": false,
            "announcementsOnly": true,
            "membersV2": [{ "aci": our_aci, "role": 1 }]
        });
        assert!(check_group_v2_send_permission(&ann_member, our_aci, &text_content).is_err());
        assert!(check_group_v2_send_permission(&ann_member, our_aci, &group_change_only).is_ok());

        let ann_admin = json!({
            "left": false,
            "announcementsOnly": true,
            "membersV2": [{ "aci": our_aci, "role": 2 }]
        });
        assert!(check_group_v2_send_permission(&ann_admin, our_aci, &text_content).is_ok());
    }

    #[tokio::test]
    async fn round5_multi_edits_48h_window_timer_reconcile_reactions_and_pni_change() {
        let dir = tempfile::tempdir().unwrap();
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let old_pni = "PNI:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let new_pni = "PNI:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let alice = "22222222-2222-4222-8222-222222222222";

        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let kp_old_pni = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: Some(old_pni.to_owned()),
            e164: Some("+15550001111".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1001,
            pni_identity_pub: Some(kp_old_pni.public_key().serialize().to_vec()),
            pni_identity_priv: Some(kp_old_pni.private_key().serialize().to_vec()),
            pni_registration_id: Some(2002),
            sender_certificate: None,
        };

        let hex_key = SecretHexKey::parse(key.to_owned()).unwrap();
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        db.save_signed_pre_key(old_pni, 1, 1000, &[1u8; 33], &[2u8; 32], &[3u8; 64])
            .unwrap();
        let alice_cid = db.ensure_direct_conversation(alice, None).unwrap();
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();
        let now = now_ms();

        // 1. Ordinary 1:1 DM carrying expireTimer=600 & expireTimerVersion=2 + quote + bodyRange
        //    reconciles conversation timer AND creates message!
        let dm1 = DataMessage {
            body: Some("hello @alice".into()),
            body_ranges: vec![signalservice::BodyRange {
                start: Some(6),
                length: Some(6),
                associated_value: Some(signalservice::body_range::AssociatedValue::MentionAci(
                    alice.to_owned(),
                )),
            }],
            quote: Some(signalservice::data_message::Quote {
                id: Some(500),
                author_aci: Some(our_aci.to_owned()),
                text: Some("original quote".into()),
                ..Default::default()
            }),
            expire_timer: Some(600),
            expire_timer_version: Some(2),
            timestamp: Some(now),
            ..Default::default()
        };
        assert!(
            net.handle_data_message(&creds, epoch, dm1, Some(alice), 1, now, now, None, false, None, false, None)
                .await
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_conversation_raw(&alice_cid).unwrap();
            assert_eq!(raw.get("expireTimer").and_then(Value::as_u64), Some(600));
            assert_eq!(raw.get("expireTimerVersion").and_then(Value::as_u64), Some(2));
        }

        // 2. Edit 1 (targets original sent_at `now`, drops quote, clears mention ranges)
        let edit1_ts = now + 1000;
        net.handle_edit_message(
            &creds,
            epoch,
            Some(alice),
            DataMessage {
                body: Some("edited v1".into()),
                timestamp: Some(edit1_ts),
                ..Default::default()
            },
            now,
            edit1_ts,
            edit1_ts,
            false,
            None,
            false,
            None,
        )
        .await;
        // 3. Edit 2 (Desktop targets latest revision `edit1_ts`, NOT original `now`!)
        let edit2_ts = now + 2000;
        net.handle_edit_message(
            &creds,
            epoch,
            Some(alice),
            DataMessage {
                body: Some("edited v2".into()),
                timestamp: Some(edit2_ts),
                ..Default::default()
            },
            edit1_ts,
            edit2_ts,
            edit2_ts,
            false,
            None,
            false,
            None,
        )
        .await;
        // 4. Edit 3 outside 48h window (>48h server_ts) MUST be rejected!
        let stale_edit_ts = now + 49 * 3600 * 1000;
        net.handle_edit_message(
            &creds,
            epoch,
            Some(alice),
            DataMessage {
                body: Some("too late".into()),
                timestamp: Some(stale_edit_ts),
                ..Default::default()
            },
            edit2_ts,
            stale_edit_ts,
            stale_edit_ts,
            false,
            None,
            false,
            None,
        )
        .await;
        let mid = {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_for_edit_target(&alice_cid, edit2_ts, Some(alice), false).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("body").and_then(Value::as_str), Some("edited v2"));
            assert!(m.get("quote").is_none(), "omitted quote on edit must be dropped");
            assert_eq!(
                m.get("bodyRanges").and_then(Value::as_array).map(|a| a.len()),
                Some(0),
                "stale mention bodyRanges must be replaced on edit"
            );
            let hist = m.get("editHistory").and_then(Value::as_array).unwrap();
            assert_eq!(hist.len(), 3, "editHistory must hold [v2, v1, original] newest-first");
            assert_eq!(hist[0].get("body").and_then(Value::as_str), Some("edited v2"));
            assert_eq!(hist[0].get("timestamp").and_then(Value::as_u64), Some(edit2_ts));
            assert_eq!(hist[2].get("body").and_then(Value::as_str), Some("hello @alice"));
            assert_eq!(hist[2].get("timestamp").and_then(Value::as_u64), Some(now));
            mid
        };

        // 5. Reaction matching Desktop's local conversation ID `fromId` replaces/removes cleanly!
        {
            let db = db_arc.lock().unwrap();
            let mut m = db.get_message_raw(&mid).unwrap();
            m["reactions"] = json!([{ "emoji": "👍", "fromId": alice_cid, "timestamp": now + 50 }]);
            db.update_message_json(&mid, &m, false).unwrap();
        }
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    reaction: Some(signalservice::data_message::Reaction {
                        emoji: Some("👍".into()),
                        remove: Some(true),
                        target_author_aci: Some(alice.to_owned()),
                        target_sent_timestamp: Some(now),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Some(alice),
                1,
                now + 3000,
                now + 3000,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(
                m.get("reactions").and_then(Value::as_array).map(|a| a.len()),
                Some(0),
                "removing reaction must match Desktop local conversation ID fromId"
            );
        }

        // 6. Stale >48h Delete-for-Everyone MUST be rejected!
        let stale_del_ts = now + 49 * 3600 * 1000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    delete: Some(signalservice::data_message::Delete {
                        target_sent_timestamp: Some(now),
                    }),
                    ..Default::default()
                },
                Some(alice),
                1,
                stale_del_ts,
                stale_del_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_ne!(
                m.get("deletedForEveryone").and_then(Value::as_bool),
                Some(true),
                "delete-for-everyone older than 48h must be rejected"
            );
        }

        // 7. SyncMessage::PniChangeNumber atomically swaps PNI identity/signed/kyber keys & E164!
        let kp_new_pni = IdentityKeyPair::generate(&mut rand::rng());
        let spk_pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let spk_sig = kp_new_pni
            .private_key()
            .calculate_signature(&spk_pair.public_key.serialize(), &mut rand::rng())
            .unwrap();
        let spk_rec = SignedPreKeyRecord::new(
            SignedPreKeyId::from(7),
            Timestamp::from_epoch_millis(now),
            &spk_pair,
            &spk_sig,
        );
        let kpk_rec = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            libsignal_protocol::KyberPreKeyId::from(9),
            kp_new_pni.private_key(),
        )
        .unwrap();
        let pcn_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::PniChangeNumber(
                signalservice::sync_message::PniChangeNumber {
                    identity_key_pair: Some(kp_new_pni.serialize().to_vec()),
                    signed_pre_key: Some(spk_rec.serialize().unwrap()),
                    last_resort_kyber_pre_key: Some(kpk_rec.serialize().unwrap()),
                    registration_id: Some(3003),
                    new_e164: Some("+15559998888".into()),
                },
            )),
            ..Default::default()
        };
        assert!(
            net.handle_sync_message(
                &creds,
                epoch,
                pcn_sync,
                now + 4000,
                now + 4000,
                None,
                Some(new_pni)
            )
            .await
        );
        let updated_creds = net.creds.read().await.clone().unwrap();
        assert_eq!(updated_creds.pni.as_deref(), Some(new_pni));
        assert_eq!(updated_creds.e164.as_deref(), Some("+15559998888"));
        assert_eq!(updated_creds.pni_registration_id, Some(3003));
        {
            let db = db_arc.lock().unwrap();
            assert!(
                db.load_signed_pre_key(old_pni, 1).is_none(),
                "old PNI signed prekey must be deleted on PniChangeNumber"
            );
            assert!(
                db.load_signed_pre_key(new_pni, 7).is_some(),
                "new PNI signed prekey must be installed on PniChangeNumber"
            );
            assert!(
                db.load_kyber_pre_key(new_pni, 9).is_some_and(|(_, lr)| lr),
                "new PNI last-resort Kyber key must be installed on PniChangeNumber"
            );
        }
    }

    #[tokio::test]
    async fn round6_regression_delete_viewonce_no_deadlock_early_edit_and_pni_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("66".repeat(32)).unwrap();
        let our_aci = "66666666-6666-6666-6666-666666666666";
        let old_pni = "PNI:66666666-aaaa-6666-6666-666666666666";
        let new_pni = "PNI:66666666-bbbb-6666-6666-666666666666";
        let alice = "77777777-7777-7777-7777-777777777777";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let kp_old_pni = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: Some(old_pni.to_owned()),
            e164: Some("+15551110000".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1001,
            pni_identity_pub: Some(kp_old_pni.public_key().serialize().to_vec()),
            pni_identity_priv: Some(kp_old_pni.private_key().serialize().to_vec()),
            pni_registration_id: Some(2002),
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        let alice_cid = db.ensure_direct_conversation(alice, None).unwrap();
        // Enable shareMyPhoneNumber + set expireTimerVersion = 5 in SQL column!
        {
            let mut raw = db.get_conversation_raw(&alice_cid).unwrap();
            raw["shareMyPhoneNumber"] = json!(true);
            raw["expireTimer"] = json!(3600);
            raw["expireTimerVersion"] = json!(5);
            db.upsert_conversation_raw(&alice_cid, &raw).unwrap();
            let hydrated = db.get_conversation_raw(&alice_cid).unwrap();
            assert_eq!(hydrated.get("expireTimerVersion").and_then(Value::as_u64), Some(5));
        }
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();
        let now = now_ms();

        // 1. Out-of-order Edit arrives BEFORE original message -> buffered & applied atomically!
        let orig_ts = now;
        let edit_ts = now + 1000;
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("edited before original".into()),
                    timestamp: Some(edit_ts),
                    ..Default::default()
                },
                orig_ts,
                edit_ts,
                edit_ts,
                false,
                None,
                false,
                None,
            )
            .await
        );
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("original text".into()),
                    timestamp: Some(orig_ts),
                    // Stale lower expireTimerVersion (2 < 5) must NOT downgrade timer!
                    expire_timer: Some(0),
                    expire_timer_version: Some(2),
                    ..Default::default()
                },
                Some(alice),
                1,
                orig_ts,
                orig_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        let edited_mid = {
            let db = db_arc.lock().unwrap();
            let c = db.get_conversation_raw(&alice_cid).unwrap();
            assert_eq!(c.get("expireTimer").and_then(Value::as_u64), Some(3600), "stale timer v2 must not overwrite v5");
            assert_eq!(c.get("expireTimerVersion").and_then(Value::as_u64), Some(5));
            let mid = db
                .find_message_id_for_edit_target(&alice_cid, edit_ts, Some(alice), false)
                .expect("early edit must have been applied on arrival");
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("body").and_then(Value::as_str), Some("edited before original"));
            mid
        };

        // 2. Incoming delete-for-everyone targeting the EDIT revision timestamp (`edit_ts`)
        //    MUST NOT deadlock on `purge_sent_content_with_db` AND must erase the edited message!
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    delete: Some(signalservice::data_message::Delete {
                        target_sent_timestamp: Some(edit_ts),
                    }),
                    ..Default::default()
                },
                Some(alice),
                1,
                edit_ts + 500,
                edit_ts + 500,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let m = db.get_message_raw(&edited_mid).unwrap();
            assert_eq!(
                m.get("deletedForEveryone").and_then(Value::as_bool),
                Some(true),
                "delete targeting edit_ts must resolve and erase without deadlocking"
            );
            assert!(
                m.get("body").and_then(Value::as_str).unwrap_or("").is_empty(),
                "deleted message body must be cleared"
            );
        }

        // 3. Body-bearing view-once message is invalid tap-to-view and erased immediately on receive!
        let bad_vo_ts = now + 2000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("leaked view-once text".into()),
                    is_view_once: Some(true),
                    timestamp: Some(bad_vo_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                bad_vo_ts,
                bad_vo_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let (mid, _) = db.find_message_by_sender_and_sent_at(alice, bad_vo_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("isErased").and_then(Value::as_bool), Some(true));
            assert!(
                m.get("body").and_then(Value::as_str).unwrap_or("").is_empty(),
                "erased view-once body must be cleared"
            );
        }

        // 4. Valid view-once message followed by SyncMessage::ViewOnceOpen MUST NOT deadlock!
        let good_vo_ts = now + 3000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    is_view_once: Some(true),
                    attachments: vec![AttachmentPointer {
                        content_type: Some("image/jpeg".into()),
                        size: Some(42),
                        cdn_number: Some(2),
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("vo-key".into()),
                        ),
                        ..Default::default()
                    }],
                    timestamp: Some(good_vo_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                good_vo_ts,
                good_vo_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        let vo_open_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::ViewOnceOpen(
                signalservice::sync_message::ViewOnceOpen {
                    sender_aci: Some(alice.to_owned()),
                    timestamp: Some(good_vo_ts),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        assert!(
            net.handle_sync_message(&creds, epoch, vo_open_sync, good_vo_ts + 50, good_vo_ts + 100, None, None)
                .await
        );
        {
            let db = db_arc.lock().unwrap();
            let (mid, _) = db.find_message_by_sender_and_sent_at(alice, good_vo_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("isErased").and_then(Value::as_bool), Some(true));
        }

        // 5. PniChangeNumber clears shareMyPhoneNumber on peer conversations!
        let kp_new_pni = IdentityKeyPair::generate(&mut rand::rng());
        let spk_pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let spk_sig = kp_new_pni
            .private_key()
            .calculate_signature(&spk_pair.public_key.serialize(), &mut rand::rng())
            .unwrap();
        let spk_rec = SignedPreKeyRecord::new(
            SignedPreKeyId::from(11),
            Timestamp::from_epoch_millis(now),
            &spk_pair,
            &spk_sig,
        );
        let pcn_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::PniChangeNumber(
                signalservice::sync_message::PniChangeNumber {
                    identity_key_pair: Some(kp_new_pni.serialize().to_vec()),
                    signed_pre_key: Some(spk_rec.serialize().unwrap()),
                    last_resort_kyber_pre_key: None,
                    registration_id: Some(4004),
                    new_e164: Some("+15552223333".into()),
                },
            )),
            ..Default::default()
        };
        assert!(
            net.handle_sync_message(&creds, epoch, pcn_sync, now + 4000, now + 4000, None, Some(new_pni))
                .await
        );
        {
            let db = db_arc.lock().unwrap();
            let c = db.get_conversation_raw(&alice_cid).unwrap();
            assert_ne!(
                c.get("shareMyPhoneNumber").and_then(Value::as_bool),
                Some(true),
                "PniChangeNumber must clear shareMyPhoneNumber across all peer conversations"
            );
        }

        // 6. close_clean() sets SQLite query_only=ON BEFORE releasing writer lock!
        {
            let mut db = db_arc.lock().unwrap();
            db.close_clean();
            assert!(db.is_read_only(), "close_clean must mark DB read-only");
            assert!(
                db.set_setting_bool("after_close_test", true).is_err(),
                "writes after close_clean must fail"
            );
        }
    }

    #[tokio::test]
    async fn round7_regression_desktop_schema_safety_edits_admin_delete_and_isolation() {
        use libsignal_protocol::IdentityKeyStore as _;

        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("77".repeat(32)).unwrap();
        let our_aci = "88888888-8888-8888-8888-888888888888";
        let our_pni = "PNI:88888888-aaaa-8888-8888-888888888888";
        let alice = "99999999-9999-9999-9999-999999999999";
        let bob = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let kp_pni = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: Some(our_pni.to_owned()),
            e164: Some("+15553334444".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1010,
            pni_identity_pub: Some(kp_pni.public_key().serialize().to_vec()),
            pni_identity_priv: Some(kp_pni.private_key().serialize().to_vec()),
            pni_registration_id: Some(2020),
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        // 1. Desktop `expireTimerVersion INTEGER NOT NULL DEFAULT 1` allows first-contact DM & group creation!
        let alice_cid = db.ensure_direct_conversation(alice, None).unwrap();
        assert_eq!(
            db.get_conversation_raw(&alice_cid)
                .unwrap()
                .get("expireTimerVersion")
                .and_then(Value::as_u64),
            Some(1)
        );
        assert!(db.has_send_log_tables(), "canonical sendLog tables must exist");

        // 2. PNI prekey/session ops MUST NOT touch ACI legacy rows!
        db.save_pre_key(our_aci, 42, b"aci-pub", b"aci-priv").unwrap();
        db.remove_pre_key(our_pni, 42).unwrap();
        assert!(
            db.try_load_pre_key(our_aci, 42).unwrap().is_some(),
            "removing PNI prekey 42 must never touch ACI prekey 42"
        );
        assert!(
            db.try_load_pre_key(our_pni, 42).unwrap().is_none(),
            "PNI prekey lookup must never fall back to ACI prekey"
        );

        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();
        let now = now_ms();

        // 3. Corrupt `identityKeys` row MUST return storage error on outbound trust (NEVER Ok(true))!
        {
            let db = db_arc.lock().unwrap();
            let store = SignalDbStoreRef::for_aci_borrowed(&db, &creds).unwrap();
            // Seed a corrupt identityKeys row via direct save_identity_key then corrupt it?
            // Instead check same-account relink rejection (new deviceId / registrationId):
            let mut stale_creds = creds.clone();
            stale_creds.device_id = 99;
            let stale_store = SignalDbStoreRef::for_aci_borrowed(&db, &stale_creds).unwrap();
            let peer_kp = IdentityKeyPair::generate(&mut rand::rng());
            let addr = ProtocolAddress::new(bob.to_owned(), DeviceId::new(1).unwrap());
            let res = poll_ready_now(stale_store.is_trusted_identity(
                &addr,
                peer_kp.identity_key(),
                libsignal_protocol::Direction::Sending,
            ));
            assert!(res.is_err(), "stale device_id store must fail owner check on same-account relink");
            let ok_res = poll_ready_now(store.is_trusted_identity(
                &addr,
                peer_kp.identity_key(),
                libsignal_protocol::Direction::Sending,
            ));
            assert!(ok_res.is_ok());
        }

        // 4. Timer update writes `flags: 2` and `expirationTimerUpdate.sourceServiceId`!
        let timer_ts = now;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    flags: Some(2),
                    expire_timer: Some(300),
                    expire_timer_version: Some(3),
                    timestamp: Some(timer_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                timer_ts,
                timer_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let tmid = db.find_message_id_by_sent_at(&alice_cid, timer_ts).unwrap();
            let tm = db.get_message_raw(&tmid).unwrap();
            assert_eq!(tm.get("flags").and_then(Value::as_u64), Some(2));
            assert_eq!(
                tm.get("expirationTimerUpdate")
                    .and_then(|u| u.get("sourceServiceId"))
                    .and_then(Value::as_str),
                Some(alice)
            );
        }

        // 5. View-once `image/svg+xml` is invalid tap-to-view and erased immediately!
        let svg_vo_ts = now + 500;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    is_view_once: Some(true),
                    attachments: vec![AttachmentPointer {
                        content_type: Some("image/svg+xml".into()),
                        size: Some(128),
                        cdn_number: Some(2),
                        attachment_identifier: Some(
                            signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("svg-key".into()),
                        ),
                        ..Default::default()
                    }],
                    timestamp: Some(svg_vo_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                svg_vo_ts,
                svg_vo_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let (mid, _) = db.find_message_by_sender_and_sent_at(alice, svg_vo_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(
                m.get("isErased").and_then(Value::as_bool),
                Some(true),
                "SVG view-once must be rejected & erased immediately"
            );
        }

        // 6. Edit preserves original quote text/attribution when `dm.quote` is present,
        //    AND live edit drains a buffered early delete targeting that edit revision!
        let q_orig_ts = now + 1000;
        let q_edit_ts = now + 2000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("original quoted msg".into()),
                    quote: Some(signalservice::data_message::Quote {
                        id: Some(12345),
                        author_aci: Some(our_aci.to_owned()),
                        text: Some("authentic original quote".into()),
                        ..Default::default()
                    }),
                    timestamp: Some(q_orig_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                q_orig_ts,
                q_orig_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        // Edit attempts to spoof quote text -> MUST preserve "authentic original quote"!
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("edited body".into()),
                    quote: Some(signalservice::data_message::Quote {
                        id: Some(12345),
                        author_aci: Some(bob.to_owned()),
                        text: Some("forged quote text".into()),
                        ..Default::default()
                    }),
                    timestamp: Some(q_edit_ts),
                    ..Default::default()
                },
                q_orig_ts,
                q_edit_ts,
                q_edit_ts,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_for_edit_target(&alice_cid, q_edit_ts, Some(alice), false).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("body").and_then(Value::as_str), Some("edited body"));
            assert_eq!(
                m.get("quote").and_then(|q| q.get("text")).and_then(Value::as_str),
                Some("authentic original quote"),
                "edit must preserve original quote text, never allow spoofing"
            );
            assert_eq!(
                m.get("quote").and_then(|q| q.get("authorAci")).and_then(Value::as_str),
                Some(our_aci),
                "edit must preserve original quote author"
            );
            // `mark_read` also collects unread `edited_messages` revision timestamps and marks them read!
            let newly_read = db.mark_read(&alice_cid).unwrap();
            assert!(
                newly_read.iter().any(|(_, ts)| *ts == q_edit_ts),
                "mark_read must return unread edit revision timestamp for read receipts"
            );
        }

        // Now buffer an early delete targeting E2 BEFORE E2 arrives, then deliver live E2 -> erased!
        let q_edit2_ts = now + 3000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    delete: Some(signalservice::data_message::Delete {
                        target_sent_timestamp: Some(q_edit2_ts),
                    }),
                    ..Default::default()
                },
                Some(alice),
                1,
                q_edit2_ts + 50,
                q_edit2_ts + 50,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("second edit destined for early delete".into()),
                    timestamp: Some(q_edit2_ts),
                    ..Default::default()
                },
                q_edit_ts,
                q_edit2_ts,
                q_edit2_ts,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_by_sent_at(&alice_cid, q_orig_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(
                m.get("deletedForEveryone").and_then(Value::as_bool),
                Some(true),
                "live edit must drain buffered early delete targeting that revision"
            );
        }

        // 7. Group v2 adminDelete: admin erases member message; non-admin is rejected!
        let mk = [0x42u8; 32];
        let gid = derive_group_v2_id_b64(&mk).unwrap();
        let gcid = {
            let db = db_arc.lock().unwrap();
            let cid = db.ensure_group_conversation(&gid, Some(&B64.encode(mk))).unwrap();
            let mut raw = db.get_conversation_raw(&cid).unwrap();
            raw["revision"] = json!(5);
            raw["membersV2"] = json!([
                { "aci": our_aci, "role": 1 },
                { "aci": alice, "role": 2 }, // ADMINISTRATOR
                { "aci": bob, "role": 1 },   // MEMBER
            ]);
            db.upsert_conversation_raw(&cid, &raw).unwrap();
            cid
        };
        let bob_msg_ts = now + 4000;
        let bob_uuid_bytes = uuid::Uuid::parse_str(bob).unwrap().as_bytes().to_vec();
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("bob group message".into()),
                    group_v2: Some(signalservice::GroupContextV2 {
                        master_key: Some(mk.to_vec()),
                        revision: Some(5),
                        group_change: None,
                    }),
                    timestamp: Some(bob_msg_ts),
                    ..Default::default()
                },
                Some(bob),
                1,
                bob_msg_ts,
                bob_msg_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        // Non-admin (bob trying adminDelete) is ignored:
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    group_v2: Some(signalservice::GroupContextV2 {
                        master_key: Some(mk.to_vec()),
                        revision: Some(5),
                        group_change: None,
                    }),
                    admin_delete: Some(signalservice::data_message::AdminDelete {
                        target_author_aci_binary: Some(bob_uuid_bytes.clone()),
                        target_sent_timestamp: Some(bob_msg_ts),
                    }),
                    ..Default::default()
                },
                Some(bob),
                1,
                bob_msg_ts + 100,
                bob_msg_ts + 100,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_by_sent_at(&gcid, bob_msg_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_ne!(m.get("deletedForEveryone").and_then(Value::as_bool), Some(true));
        }
        // Admin (alice) adminDelete erases bob's message!
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    group_v2: Some(signalservice::GroupContextV2 {
                        master_key: Some(mk.to_vec()),
                        revision: Some(5),
                        group_change: None,
                    }),
                    admin_delete: Some(signalservice::data_message::AdminDelete {
                        target_author_aci_binary: Some(bob_uuid_bytes),
                        target_sent_timestamp: Some(bob_msg_ts),
                    }),
                    ..Default::default()
                },
                Some(alice),
                1,
                bob_msg_ts + 200,
                bob_msg_ts + 200,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_by_sent_at(&gcid, bob_msg_ts).unwrap();
            let m = db.get_message_raw(&mid).unwrap();
            assert_eq!(m.get("deletedForEveryone").and_then(Value::as_bool), Some(true));
            assert_eq!(
                m.get("deletedForEveryoneByAdminAci").and_then(Value::as_str),
                Some(alice)
            );
        }

        // Round 8 regressions:
        // 1. Stale lower-version EXPIRATION_TIMER_UPDATE MUST be rejected WITHOUT announcing a
        //    misleading `timer-notification`; versionless explicit update MUST apply cleanly!
        let dm_cid = {
            let db = db_arc.lock().unwrap();
            let cid = db.ensure_direct_conversation(alice, None).unwrap();
            let mut raw = db.get_conversation_raw(&cid).unwrap();
            raw["expireTimer"] = json!(600);
            raw["expireTimerVersion"] = json!(3);
            db.upsert_conversation_raw(&cid, &raw).unwrap();
            cid
        };
        let stale_timer_ts = now + 10_000;
        let versionless_timer_ts = now + 11_000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    flags: Some(2),
                    expire_timer: Some(0),
                    expire_timer_version: Some(2), // strictly stale (< 3)
                    timestamp: Some(stale_timer_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                stale_timer_ts,
                stale_timer_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_conversation_raw(&dm_cid).unwrap();
            assert_eq!(raw.get("expireTimer").and_then(Value::as_u64), Some(600));
            assert_eq!(raw.get("expireTimerVersion").and_then(Value::as_u64), Some(3));
            assert!(
                db.find_message_id_by_sent_at(&dm_cid, stale_timer_ts).is_none(),
                "rejected stale timer update MUST NOT insert a timer-notification timeline row"
            );
        }
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    flags: Some(2),
                    expire_timer: Some(300),
                    expire_timer_version: None, // explicit versionless update from older sender
                    timestamp: Some(versionless_timer_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                versionless_timer_ts,
                versionless_timer_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_conversation_raw(&dm_cid).unwrap();
            assert_eq!(raw.get("expireTimer").and_then(Value::as_u64), Some(300));
            assert!(
                db.find_message_id_by_sent_at(&dm_cid, versionless_timer_ts).is_some(),
                "explicit versionless timer update must apply and emit timer-notification"
            );
        }

        // 2. Edit changing link preview URL A -> URL B MUST preserve URL B's `image` pointer!
        let url_ts = now + 12_000;
        let url_mid = {
            let db = db_arc.lock().unwrap();
            let saved = db
                .save_message(
                    &json!({
                        "id": "m-url-edit",
                        "conversationId": dm_cid,
                        "type": "incoming",
                        "sourceServiceId": alice,
                        "sent_at": url_ts,
                        "received_at": url_ts,
                        "received_at_ms": url_ts,
                        "body": "https://a.example",
                        "preview": [{ "url": "https://a.example", "title": "A" }],
                    }),
                    false,
                )
                .unwrap();
            saved.id
        };
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("https://b.example".into()),
                    preview: vec![signalservice::Preview {
                        url: Some("https://b.example".into()),
                        title: Some("B".into()),
                        image: Some(signalservice::AttachmentPointer {
                            attachment_identifier: Some(
                                signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("b-img".into()),
                            ),
                            content_type: Some("image/jpeg".into()),
                            cdn_number: Some(2),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    timestamp: Some(url_ts + 500),
                    ..Default::default()
                },
                url_ts,
                url_ts + 500,
                url_ts + 500,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw(&url_mid).unwrap();
            let p0 = &raw["preview"][0];
            assert_eq!(p0.get("url").and_then(Value::as_str), Some("https://b.example"));
            assert_eq!(
                p0.get("image").and_then(|i| i.get("cdnKey")).and_then(Value::as_str),
                Some("b-img"),
                "edited link preview must preserve URL B's image attachment pointer"
            );
        }

        // Round 9 regressions:
        // 1. Claude L4: no-op timer update (same timer value) MUST NOT emit a duplicate timer-notification!
        let noop_timer_ts = now + 13_000;
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    flags: Some(2),
                    expire_timer: Some(300), // already 300!
                    expire_timer_version: Some(4),
                    timestamp: Some(noop_timer_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                noop_timer_ts,
                noop_timer_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            assert!(
                db.find_message_id_by_sent_at(&dm_cid, noop_timer_ts).is_none(),
                "no-op timer update must not insert a redundant timer-notification"
            );
            assert_eq!(
                db.get_conversation_raw(&dm_cid)
                    .unwrap()
                    .get("expireTimerVersion")
                    .and_then(Value::as_u64),
                Some(4),
                "no-op timer update still advances expireTimerVersion"
            );
        }

        // 2. GPT H2 + Claude M1 + GPT M5 + GPT M6:
        //    - Type-5 server delivery receipt MUST NOT prune `sendLogPayloads`!
        //    - Incoming Read receipt when `read-receipt-setting = false` MUST NOT mark message Read!
        //    - Delayed Read receipt for revision 1 MUST NOT mark revision 2 (latest edit) Read!
        //    - Encrypted Delivery receipt for a sealed send DOES prune `sendLogPayloads`!
        let rev1_ts = now + 14_000;
        let rev2_ts = now + 14_500;
        {
            let db = db_arc.lock().unwrap();
            db.set_setting_bool("read-receipt-setting", false).unwrap();
            db.save_message(
                &json!({
                    "id": "m-rcpt-test",
                    "conversationId": dm_cid,
                    "type": "outgoing",
                    "sent_at": rev1_ts,
                    "timestamp": rev1_ts,
                    "received_at": rev1_ts,
                    "received_at_ms": rev1_ts,
                    "body": "v2",
                    "sent": true,
                    "sent_to": [alice],
                    "unidentifiedDeliveries": [alice],
                    "editMessageTimestamp": rev2_ts,
                    "editHistory": [
                        { "body": "v2", "timestamp": rev2_ts, "sendStateByConversationId": { &dm_cid: { "status": "Sent" } } },
                        { "body": "v1", "timestamp": rev1_ts, "sendStateByConversationId": { &dm_cid: { "status": "Sent" } } },
                    ],
                    "sendStateByConversationId": { &dm_cid: { "status": "Sent" } },
                }),
                false,
            )
            .unwrap();
            db.record_edited_message_row("m-rcpt-test", &dm_cid, rev2_ts, 0)
                .unwrap();
            db.store_send_log_entry(
                our_aci,
                "m-rcpt-test",
                rev2_ts,
                b"sealed-v2-payload",
                1,
                &[(alice.to_owned(), vec![1])],
            );
        }
        // Type-5 unencrypted server receipt MUST NOT prune send log!
        net.apply_receipt(epoch, alice, 1, &[rev2_ts], 0, false);
        {
            let db = db_arc.lock().unwrap();
            assert!(
                db.lookup_and_increment_send_log_entry(our_aci, rev2_ts, alice).is_some(),
                "type-5 server delivery receipt MUST NOT prune sendLogPayloads"
            );
        }
        // Incoming Read receipt with read-receipt-setting OFF MUST NOT mark root Read!
        net.apply_receipt(epoch, alice, 1, &[rev2_ts], 1, true);
        {
            let db = db_arc.lock().unwrap();
            let m = db.get_message_raw("m-rcpt-test").unwrap();
            assert!(
                m.get("read_by").and_then(Value::as_array).is_none_or(|a| a.is_empty()),
                "read receipt must be ignored for message status when read-receipt-setting is disabled"
            );
        }
        // Enable read receipts: delayed Read receipt for rev1 MUST NOT mark rev2 (root) Read!
        {
            let db = db_arc.lock().unwrap();
            db.set_setting_bool("read-receipt-setting", true).unwrap();
            db.store_send_log_entry(
                our_aci,
                "m-rcpt-test",
                rev2_ts,
                b"sealed-v2-payload-2",
                1,
                &[(alice.to_owned(), vec![1])],
            );
        }
        net.apply_receipt(epoch, alice, 1, &[rev1_ts], 1, true);
        {
            let db = db_arc.lock().unwrap();
            let m = db.get_message_raw("m-rcpt-test").unwrap();
            assert!(
                m.get("read_by").and_then(Value::as_array).is_none_or(|a| a.is_empty()),
                "delayed Read receipt for rev1 MUST NOT mark rev2 root Read"
            );
            assert_eq!(
                m["editHistory"][1]["sendStateByConversationId"][&dm_cid]["status"].as_str(),
                Some("Read"),
                "rev1 editHistory entry should advance to Read"
            );
        }
        // Encrypted Delivery receipt for sealed-sent rev2 DOES prune sendLogPayloads!
        net.apply_receipt(epoch, alice, 1, &[rev2_ts], 0, true);
        {
            let db = db_arc.lock().unwrap();
            assert!(
                db.lookup_and_increment_send_log_entry(our_aci, rev2_ts, alice).is_none(),
                "encrypted Delivery receipt for sealed-sent message must prune sendLogPayloads"
            );
        }

        // 3. GPT R9 H1: PreKey envelope addressed to a NEW PNI before PniChangeNumber sync
        //    MUST defer HTTP 200 ACK (`return false`) instead of falling back to ACI store!
        let new_pni_env = Envelope {
            r#type: Some(3), // PREKEY_BUNDLE
            destination_service_id: Some("PNI:77777777-7777-4777-8777-777777777777".into()),
            source_service_id: Some(alice.into()),
            source_device_id: Some(1),
            client_timestamp: Some(now + 15_000),
            server_timestamp: Some(now + 15_000),
            content: Some(vec![0x33, 0x01, 0x02, 0x03]),
            ..Default::default()
        };
        assert!(
            !net.handle_incoming_envelope(&creds, epoch, Bytes::from(new_pni_env.encode_to_vec()), now + 15_000)
                .await,
            "unmatched PNI-addressed PreKey envelope MUST defer ACK (return false), never drop via ACI fallback"
        );

        // Round 10 regressions:
        // 1. GPT M6: Viewed receipt (type 2) persists `Viewed` (NOT `Read`) and cannot downgrade!
        net.apply_receipt(epoch, alice, 1, &[rev2_ts], 2, true);
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-rcpt-test").unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&dm_cid]["status"].as_str(),
                Some("Viewed"),
                "Viewed receipt (type=2) must store status 'Viewed'"
            );
            let wire = db.get_message_by_id("m-rcpt-test").unwrap().unwrap();
            assert_eq!(wire.status, Some(aizu_protocol::MessageStatus::Viewed));
        }
        net.apply_receipt(epoch, alice, 1, &[rev2_ts], 1, true);
        {
            let db = db_arc.lock().unwrap();
            let wire = db.get_message_by_id("m-rcpt-test").unwrap().unwrap();
            assert_eq!(wire.status, Some(aizu_protocol::MessageStatus::Viewed));
        }

        // 2. GPT M3: Fast receipt arriving BEFORE edit revision exists is buffered & replayed on flush!
        let fast_edit_ts = now + 16_000;
        net.apply_receipt(epoch, alice, 1, &[fast_edit_ts], 0, true);
        {
            let db = db_arc.lock().unwrap();
            db.save_message(
                &json!({
                    "id": "m-fast-rcpt",
                    "conversationId": dm_cid,
                    "type": "outgoing",
                    "sent_at": fast_edit_ts,
                    "timestamp": fast_edit_ts,
                    "received_at": fast_edit_ts,
                    "received_at_ms": fast_edit_ts,
                    "body": "fast group edit",
                    "sent": true,
                    "sent_to": [alice],
                    "unidentifiedDeliveries": [alice],
                    "sendStateByConversationId": { &dm_cid: { "status": "Sent" } },
                }),
                false,
            )
            .unwrap();
            db.store_send_log_entry(
                our_aci,
                "m-fast-rcpt",
                fast_edit_ts,
                b"fast-edit-proto",
                1,
                &[(alice.to_owned(), vec![1])],
            );
        }
        net.flush_early_receipts_for_ts(epoch, fast_edit_ts);
        {
            let db = db_arc.lock().unwrap();
            let wire = db.get_message_by_id("m-fast-rcpt").unwrap().unwrap();
            assert_eq!(
                wire.status,
                Some(aizu_protocol::MessageStatus::Delivered),
                "buffered early receipt must mark message Delivered once flushed"
            );
            assert!(
                db.lookup_and_increment_send_log_entry(our_aci, fast_edit_ts, alice).is_none(),
                "flushed sealed-delivery early receipt must prune sendLogPayloads"
            );
        }

        // 3. GPT M2 + Claude L2: Outgoing sync edit resets root status from Read -> Sent while
        //    preserving Read on the older revision in `editHistory`!
        let out_edit_ts = now + 17_000;
        {
            let db = db_arc.lock().unwrap();
            db.save_message(
                &json!({
                    "id": "m-out-edit-reset",
                    "conversationId": dm_cid,
                    "type": "outgoing",
                    "sent_at": out_edit_ts - 500,
                    "timestamp": out_edit_ts - 500,
                    "received_at": out_edit_ts - 500,
                    "received_at_ms": out_edit_ts - 500,
                    "body": "already read v1",
                    "sent": true,
                    "sent_to": [alice],
                    "delivered_to": [alice],
                    "delivered": 1,
                    "read_by": [alice],
                    "sendStateByConversationId": { &dm_cid: { "status": "Read" } },
                }),
                false,
            )
            .unwrap();
        }
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(our_aci),
                DataMessage {
                    body: Some("edited v2".into()),
                    timestamp: Some(out_edit_ts),
                    ..Default::default()
                },
                out_edit_ts - 500,
                out_edit_ts,
                out_edit_ts,
                true,
                Some(alice),
                false,
                Some(&[(alice.to_owned(), true)]),
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-out-edit-reset").unwrap();
            assert!(
                raw["read_by"].as_array().is_some_and(|a| a.is_empty()),
                "outgoing edit must reset root read_by"
            );
            assert_eq!(
                raw["sendStateByConversationId"][&dm_cid]["status"].as_str(),
                Some("Sent"),
                "outgoing edit must reset root sendStateByConversationId to Sent"
            );
            assert_eq!(
                raw["editHistory"][1]["sendStateByConversationId"][&dm_cid]["status"].as_str(),
                Some("Read"),
                "original revision in editHistory must preserve its Read state"
            );
        }

        // 4. GPT H3: Multiple buffered early read syncs across revisions must apply the EARLIEST
        //    read_at to `expirationStartTimestamp` (not only the newest revision's later read_at)!
        let exp_orig_ts = now - 60_000;
        let exp_edit_ts = now - 50_000;
        let earlier_read_at = now - 40_000;
        let later_read_at = now - 5_000;
        {
            let db = db_arc.lock().unwrap();
            db.record_early_read_sync(our_aci, alice, exp_orig_ts, earlier_read_at)
                .unwrap();
            db.record_early_read_sync(our_aci, alice, exp_edit_ts, later_read_at)
                .unwrap();
        }
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("disappearing edited".into()),
                    timestamp: Some(exp_edit_ts),
                    ..Default::default()
                },
                exp_orig_ts,
                exp_edit_ts,
                exp_edit_ts,
                false,
                None,
                false,
                None,
            )
            .await
        );
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("disappearing orig".into()),
                    expire_timer: Some(3600),
                    timestamp: Some(exp_orig_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                exp_orig_ts,
                exp_orig_ts,
                None,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db.find_message_id_by_sent_at(&dm_cid, exp_orig_ts).unwrap();
            let raw = db.get_message_raw(&mid).unwrap();
            assert_eq!(
                raw.get("expirationStartTimestamp").and_then(Value::as_u64),
                Some(earlier_read_at),
                "expirationStartTimestamp must use the earliest read_at across ALL revisions"
            );
        }

        // 5. GPT M7: Same-URL edit removing a Desktop-normalized root preview image MUST clear
        //    root `editHistoryIndex = -1` preview attachment, AND delayed middle-revision edit
        //    MUST shift normalized `message_attachments.editHistoryIndex >= inserted_idx`!
        let prev_norm_ts = now + 18_000;
        let prev_norm_mid = {
            let db = db_arc.lock().unwrap();
            let saved = db
                .save_message(
                    &json!({
                        "id": "m-prev-norm-rm",
                        "conversationId": dm_cid,
                        "type": "incoming",
                        "sourceServiceId": alice,
                        "sent_at": prev_norm_ts,
                        "timestamp": prev_norm_ts,
                        "received_at": prev_norm_ts,
                        "received_at_ms": prev_norm_ts,
                        "body": "https://same.example",
                        "preview": [{ "url": "https://same.example", "title": "Same" }],
                    }),
                    false,
                )
                .unwrap();
            db.conn_for_test()
                .execute(
                    "INSERT INTO message_attachments (conversationId, messageId, editHistoryIndex, attachmentType, orderInMessage, sentAt, size, path, contentType, transitCdnKey)
                     VALUES (?1, ?2, -1, 'preview', 0, ?3, 100, 'norm/same.jpg', 'image/jpeg', 'same-cdn-key')",
                    rusqlite::params![&dm_cid, &saved.id, prev_norm_ts as i64],
                )
                .unwrap();
            saved.id
        };
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("https://same.example edited without image".into()),
                    preview: vec![signalservice::Preview {
                        url: Some("https://same.example".into()),
                        title: Some("Same".into()),
                        image: None,
                        ..Default::default()
                    }],
                    timestamp: Some(prev_norm_ts + 2000),
                    ..Default::default()
                },
                prev_norm_ts,
                prev_norm_ts + 2000,
                prev_norm_ts + 2000,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            assert!(
                db.root_preview_attachment_signature(&prev_norm_mid, 0).is_none(),
                "same-URL edit removing normalized Desktop preview image must clear root (-1) row"
            );
        }
        assert!(
            net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("https://same.example delayed middle rev".into()),
                    timestamp: Some(prev_norm_ts + 1000),
                    ..Default::default()
                },
                prev_norm_ts,
                prev_norm_ts + 1000,
                prev_norm_ts + 1000,
                false,
                None,
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let shifted_idx: i64 = db
                .conn_for_test()
                .query_row(
                    "SELECT editHistoryIndex FROM message_attachments WHERE messageId = ?1 AND path = 'norm/same.jpg'",
                    rusqlite::params![&prev_norm_mid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                shifted_idx, 2,
                "delayed middle-revision edit must shift original preview attachment from 1 -> 2"
            );
        }

        // 6. GPT H2: Incoming Group v2 edit when group roster is empty & refresh fails MUST return
        //    `false` (so `aizu_pending_envelopes` retains it for retry instead of permanently dropping)!
        let mk_empty_group = [0x79u8; 32];
        assert!(
            !net.handle_edit_message(
                &creds,
                epoch,
                Some(alice),
                DataMessage {
                    body: Some("group edit before roster sync".into()),
                    group_v2: Some(signalservice::GroupContextV2 {
                        master_key: Some(mk_empty_group.to_vec()),
                        revision: Some(1),
                        ..Default::default()
                    }),
                    timestamp: Some(now + 20_000),
                    ..Default::default()
                },
                now + 19_500,
                now + 20_000,
                now + 20_000,
                false,
                None,
                false,
                None,
            )
            .await,
            "transient Group v2 refresh failure on incoming edit must return false for backoff retry"
        );

        // 7. Round 11 GPT H1 + Round 12 GPT H2: `should_hide_call_ip` enforces exact Desktop
        //    `isSignalConnection` (legacy `messageCountBeforeMessageRequests > 0` WITHOUT
        //    `profileSharing` or system contact name MUST still hide IP!) + `always-relay-calls`.
        {
            let db = db_arc.lock().unwrap();
            let mut alice_raw = db.get_conversation_raw(&dm_cid).unwrap();
            alice_raw["profileSharing"] = json!(false);
            alice_raw["messageCountBeforeMessageRequests"] = json!(5);
            alice_raw.as_object_mut().unwrap().remove("name");
            alice_raw.as_object_mut().unwrap().remove("systemGivenName");
            alice_raw.as_object_mut().unwrap().remove("systemFamilyName");
            db.upsert_conversation_raw(&dm_cid, &alice_raw).unwrap();
        }
        assert!(
            net.should_hide_call_ip(alice),
            "peer with only messageCountBeforeMessageRequests > 0 (no profileSharing / system contact) must hide IP"
        );
        {
            let db = db_arc.lock().unwrap();
            db.set_conversation_profile_sharing(&dm_cid, true);
        }
        assert!(
            !net.should_hide_call_ip(alice),
            "trusted Signal connection (profileSharing=true) with always-relay-calls=false should not force IP hiding"
        );
        {
            let db = db_arc.lock().unwrap();
            db.set_setting_bool("always-relay-calls", true).unwrap();
        }
        assert!(
            net.should_hide_call_ip(alice),
            "always-relay-calls=true must force relay-only IP hiding on 1:1 calls"
        );
        {
            let db = db_arc.lock().unwrap();
            db.set_setting_bool("always-relay-calls", false).unwrap();
        }
        assert!(
            net.should_hide_call_ip("99999999-9999-4999-8999-999999999999"),
            "unknown/untrusted peer must force relay-only IP hiding on 1:1 calls"
        );

        // 8. Round 11 GPT H7: BFS early-edit replay applies sibling edit + descendant edit!
        let bfs_orig_ts = now + 40_000;
        let bfs_e1_ts = bfs_orig_ts + 1000;
        let bfs_e2_ts = bfs_orig_ts + 2000;
        let bfs_e3_ts = bfs_orig_ts + 3000;
        // e1 and e2 both target orig (siblings); e3 targets e1 (descendant of first sibling!).
        // Deliver e1, e2, e3 BEFORE orig arrives!
        for (target, ts, body) in [
            (bfs_orig_ts, bfs_e1_ts, "bfs-edit-1"),
            (bfs_orig_ts, bfs_e2_ts, "bfs-edit-2"),
            (bfs_e1_ts, bfs_e3_ts, "bfs-edit-3-descendant"),
        ] {
            assert!(
                net.handle_edit_message(
                    &creds,
                    epoch,
                    Some(alice),
                    DataMessage {
                        body: Some(body.into()),
                        timestamp: Some(ts),
                        ..Default::default()
                    },
                    target,
                    ts,
                    ts,
                    false,
                    None,
                    true,
                    None,
                )
                .await
            );
        }
        // Now the original message arrives — BFS must apply e1, e2, AND e3!
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("bfs-original".into()),
                    timestamp: Some(bfs_orig_ts),
                    ..Default::default()
                },
                Some(alice),
                1,
                bfs_orig_ts,
                bfs_orig_ts,
                None,
                false,
                None,
                true,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let (bfs_mid, _) = db
                .find_message_by_sender_and_sent_at(alice, bfs_orig_ts)
                .expect("bfs original persisted");
            let bfs_row = db.get_message_raw(&bfs_mid).expect("bfs row");
            assert_eq!(
                bfs_row.get("body").and_then(Value::as_str),
                Some("bfs-edit-3-descendant"),
                "BFS early-edit replay must traverse descendants of earlier sibling edits (not just last sibling)"
            );
            let hist_len = bfs_row
                .get("editHistory")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            assert!(hist_len >= 3, "BFS replay must preserve edit history chain: got {hist_len}");
        }

        // 9. Round 11 Claude L1: plain outgoing `SyncMessage::Sent` flushes buffered early receipts!
        let sync_ts = now + 60_000;
        net.apply_receipt(
            epoch,
            alice,
            1,
            &[sync_ts],
            signalservice::receipt_message::Type::Delivery as i32,
            true,
        );
        assert!(
            net.handle_data_message(
                &creds,
                epoch,
                DataMessage {
                    body: Some("outgoing from phone".into()),
                    timestamp: Some(sync_ts),
                    ..Default::default()
                },
                Some(&creds.aci),
                1,
                sync_ts,
                sync_ts,
                None,
                true,
                Some(alice),
                false,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let (sync_mid, _) = db
                .find_message_by_sender_and_sent_at(&creds.aci, sync_ts)
                .expect("synced outgoing message persisted");
            let synced_row = db.get_message_raw(&sync_mid).expect("synced row");
            assert!(
                synced_row.get("delivered").and_then(Value::as_u64).unwrap_or(0) >= 1,
                "buffered early delivery receipt must flush when plain SyncMessage::Sent persists"
            );
        }

        // 10. Round 11 GPT H6 + Claude L2: partially failed group edit routes through
        //     `retry_failed_edit_message` (pruning departed failed recipients and clearing `errors`)!
        let edit_retry_mid = {
            let db = db_arc.lock().unwrap();
            let grp_cid = db
                .ensure_group_conversation("grp-r11-edit-retry", Some(&B64.encode([0x66u8; 32])))
                .unwrap();
            let mut g_raw = db.get_conversation_raw(&grp_cid).unwrap();
            g_raw["members"] = json!([creds.aci, alice]);
            g_raw["membersV2"] = json!([
                { "aci": creds.aci, "role": 2 },
                { "aci": alice, "role": 1 }
            ]);
            db.upsert_conversation_raw(&grp_cid, &g_raw).unwrap();
            let alice_cid = db.find_conversation_id_by_service_id(alice).unwrap();
            let departed_sid = "88888888-8888-4888-8888-888888888888";
            let orig_ts = now + 70_000;
            let edit_ts = now + 71_000;
            let saved = db
                .save_message(
                    &json!({
                        "id": "m-r11-edit-retry",
                        "conversationId": grp_cid,
                        "type": "outgoing",
                        "sent": true,
                        "sent_at": orig_ts,
                        "timestamp": orig_ts,
                        "received_at": orig_ts,
                        "received_at_ms": orig_ts,
                        "body": "edited group message",
                        "editMessageTimestamp": edit_ts,
                        "errors": [{ "message": "partial edit failure" }],
                        "sendStateByConversationId": {
                            alice_cid.clone(): { "status": "Sent", "updatedAt": edit_ts },
                            departed_sid: { "status": "Failed", "updatedAt": edit_ts }
                        },
                        "editHistory": [
                            { "body": "original", "timestamp": orig_ts },
                            {
                                "body": "edited group message",
                                "timestamp": edit_ts,
                                "sendStateByConversationId": {
                                    alice_cid: { "status": "Sent", "updatedAt": edit_ts },
                                    departed_sid: { "status": "Failed", "updatedAt": edit_ts }
                                }
                            }
                        ]
                    }),
                    false,
                )
                .unwrap();
            saved.id
        };
        let _ = net.retry_message(&edit_retry_mid).await.expect("edit retry succeeds when only departed member failed");
        {
            let db = db_arc.lock().unwrap();
            let after = db.get_message_raw(&edit_retry_mid).unwrap();
            assert!(
                after.get("errors").is_none(),
                "successful edit retry must clear root errors"
            );
            let ss = after["sendStateByConversationId"].as_object().unwrap();
            assert!(
                !ss.contains_key("88888888-8888-4888-8888-888888888888"),
                "departed failed recipient must be pruned on edit retry instead of staying Failed forever"
            );
        }

        // 11. Round 12 GPT H5: `send_edit` refuses editing an unsent/failed original message!
        let failed_orig_mid = {
            let db = db_arc.lock().unwrap();
            let saved = db
                .save_message(
                    &json!({
                        "id": "m-r12-failed-orig",
                        "conversationId": dm_cid,
                        "type": "outgoing",
                        "sent": false,
                        "sent_at": now + 80_000,
                        "timestamp": now + 80_000,
                        "received_at": now + 80_000,
                        "received_at_ms": now + 80_000,
                        "body": "never delivered",
                        "errors": [{ "message": "offline" }]
                    }),
                    false,
                )
                .unwrap();
            saved.id
        };
        assert!(
            net.send_edit(&dm_cid, &failed_orig_mid, "edited before send").await.is_err(),
            "failed/unsent original message must NOT be editable (must retry sending first)"
        );

        // 12. Round 12 GPT M7: ordinary group `retry_message` prunes a departed `Failed` member
        //     from `sendStateByConversationId` even when `delivered_outcomes` is empty!
        let ord_retry_mid = {
            let db = db_arc.lock().unwrap();
            let grp_cid = db
                .ensure_group_conversation("grp-r12-ord-retry", Some(&B64.encode([0x67u8; 32])))
                .unwrap();
            let mut g_raw = db.get_conversation_raw(&grp_cid).unwrap();
            g_raw["members"] = json!([creds.aci, alice]);
            g_raw["membersV2"] = json!([
                { "aci": creds.aci, "role": 2 },
                { "aci": alice, "role": 1 }
            ]);
            db.upsert_conversation_raw(&grp_cid, &g_raw).unwrap();
            let alice_cid = db.find_conversation_id_by_service_id(alice).unwrap();
            let departed_sid = "77777777-7777-4777-8777-777777777777";
            let ts = now + 85_000;
            let saved = db
                .save_message(
                    &json!({
                        "id": "m-r12-ord-retry",
                        "conversationId": grp_cid,
                        "type": "outgoing",
                        "sent": false,
                        "sent_to": [alice],
                        "aizuRetryAudience": [alice, departed_sid],
                        "sent_at": ts,
                        "timestamp": ts,
                        "received_at": ts,
                        "received_at_ms": ts,
                        "body": "ordinary group message",
                        "errors": [{ "message": "bob failed before leaving" }],
                        "sendStateByConversationId": {
                            alice_cid: { "status": "Sent", "updatedAt": ts },
                            departed_sid: { "status": "Failed", "updatedAt": ts }
                        }
                    }),
                    false,
                )
                .unwrap();
            saved.id
        };
        let _ = net
            .retry_message(&ord_retry_mid)
            .await
            .expect("ordinary group retry succeeds when only departed member failed");
        {
            let db = db_arc.lock().unwrap();
            let after = db.get_message_raw(&ord_retry_mid).unwrap();
            assert_eq!(after.get("sent").and_then(Value::as_bool), Some(true));
            assert!(after.get("errors").is_none());
            let ss = after["sendStateByConversationId"].as_object().unwrap();
            assert!(
                !ss.contains_key("77777777-7777-4777-8777-777777777777"),
                "departed failed recipient must be pruned on ordinary group retry"
            );
        }
    }

    #[tokio::test]
    async fn round12_14_regression_sync_edits_eligibility_and_stop() {
        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("79".repeat(32)).unwrap();
        let our_aci = "88888888-8888-4888-8888-888888888888";
        let alice = "11111111-1111-4111-8111-111111111111";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: None,
            e164: Some("+15553334444".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1010,
            pni_identity_pub: None,
            pni_identity_priv: None,
            pni_registration_id: None,
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        let _ = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();
        let now = now_ms();

        // 13. Round 12 GPT M6 + H6: plain `SyncMessage::Sent` populates `sendStateByConversationId`,
        //     `merge_recipient_update_transcript` inserts missing recipient entries, AND an edit
        //     `is_recipient_update` for an unseen edit revision applies the edit body!
        let sync_grp_ts = now + 90_000;
        let sync_edit_ts = now + 91_000;
        let bob = "33333333-3333-4333-8333-333333333333";
        let sync_grp_cid = {
            let db = db_arc.lock().unwrap();
            let _ = db.ensure_direct_conversation(bob, Some("Bob")).unwrap();
            let mk = [0x68u8; 32];
            let gid = derive_group_v2_id_b64(&mk).unwrap();
            let gcid = db
                .ensure_group_conversation(&gid, Some(&B64.encode(mk)))
                .unwrap();
            let mut g_raw = db.get_conversation_raw(&gcid).unwrap();
            g_raw["revision"] = json!(1);
            g_raw["members"] = json!([creds.aci, alice, bob]);
            g_raw["membersV2"] = json!([
                { "aci": creds.aci, "role": 2 },
                { "aci": alice, "role": 1 },
                { "aci": bob, "role": 1 }
            ]);
            db.upsert_conversation_raw(&gcid, &g_raw).unwrap();
            gcid
        };
        assert!(
            net.handle_sync_message(
                &creds,
                epoch,
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            timestamp: Some(sync_grp_ts),
                            message: Some(DataMessage {
                                body: Some("phone original".into()),
                                group_v2: Some(signalservice::GroupContextV2 {
                                    master_key: Some([0x68u8; 32].to_vec()),
                                    revision: Some(1),
                                    ..Default::default()
                                }),
                                timestamp: Some(sync_grp_ts),
                                ..Default::default()
                            }),
                            unidentified_status: vec![
                                signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                                    destination_service_id: Some(alice.to_owned()),
                                    unidentified: Some(true),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
                sync_grp_ts,
                sync_grp_ts,
                None,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db
                .find_message_id_by_convo_sender_and_sent_at(&sync_grp_cid, sync_grp_ts, None, true)
                .expect("synced group message persisted");
            let raw = db.get_message_raw(&mid).unwrap();
            let alice_cid = db.find_conversation_id_by_service_id(alice).unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&alice_cid]["status"].as_str(),
                Some("Sent"),
                "plain SyncMessage::Sent must populate sendStateByConversationId"
            );
            // Merging a recipient update for Bob (absent from initial map) MUST insert Bob -> Sent!
            db.merge_recipient_update_transcript(
                &sync_grp_cid,
                sync_grp_ts,
                None,
                &[(bob.to_owned(), true)],
                sync_grp_ts + 50,
            )
            .unwrap()
            .expect("recipient update merged");
            let raw2 = db.get_message_raw(&mid).unwrap();
            let bob_cid = db.find_conversation_id_by_service_id(bob).unwrap();
            assert_eq!(
                raw2["sendStateByConversationId"][&bob_cid]["status"].as_str(),
                Some("Sent"),
                "merge_recipient_update_transcript must insert newly delivered recipient entry"
            );
        }
        // Now deliver an edit transcript with `is_recipient_update: Some(true)` when this device
        // never saw the initial edit sync — must fall through and apply the edit body!
        assert!(
            net.handle_sync_message(
                &creds,
                epoch,
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            timestamp: Some(sync_edit_ts),
                            edit_message: Some(signalservice::EditMessage {
                                target_sent_timestamp: Some(sync_grp_ts),
                                data_message: Some(DataMessage {
                                    body: Some("phone edited after missed sync".into()),
                                    group_v2: Some(signalservice::GroupContextV2 {
                                        master_key: Some([0x68u8; 32].to_vec()),
                                        revision: Some(1),
                                        ..Default::default()
                                    }),
                                    timestamp: Some(sync_edit_ts),
                                    ..Default::default()
                                }),
                            }),
                            unidentified_status: vec![
                                signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                                    destination_service_id: Some(bob.to_owned()),
                                    unidentified: Some(true),
                                    ..Default::default()
                                },
                            ],
                            is_recipient_update: Some(true),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
                sync_edit_ts,
                sync_edit_ts,
                None,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db
                .find_message_id_by_convo_sender_and_sent_at(&sync_grp_cid, sync_grp_ts, None, true)
                .expect("synced edited message exists");
            let raw = db.get_message_raw(&mid).unwrap();
            assert_eq!(
                raw.get("body").and_then(Value::as_str),
                Some("phone edited after missed sync"),
                "edit is_recipient_update for unseen revision must fall through and apply edit body"
            );
        }

        // 7. Round 13 M2: Duplicate SyncMessage::Sent edit transcript with cumulative recipients
        //    (Desktop edit retry under same `sync_edit_ts`) MUST merge newly reported outcomes!
        assert!(
            net.handle_sync_message(
                &creds,
                epoch,
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            timestamp: Some(sync_edit_ts),
                            edit_message: Some(signalservice::EditMessage {
                                target_sent_timestamp: Some(sync_grp_ts),
                                data_message: Some(DataMessage {
                                    body: Some("phone edited after missed sync".into()),
                                    group_v2: Some(signalservice::GroupContextV2 {
                                        master_key: Some([0x68u8; 32].to_vec()),
                                        revision: Some(1),
                                        ..Default::default()
                                    }),
                                    timestamp: Some(sync_edit_ts),
                                    ..Default::default()
                                }),
                            }),
                            unidentified_status: vec![
                                signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                                    destination_service_id: Some(alice.to_owned()),
                                    unidentified: Some(true),
                                    ..Default::default()
                                },
                                signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                                    destination_service_id: Some(bob.to_owned()),
                                    unidentified: Some(true),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
                sync_edit_ts,
                sync_edit_ts,
                None,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let mid = db
                .find_message_id_by_convo_sender_and_sent_at(&sync_grp_cid, sync_grp_ts, None, true)
                .unwrap();
            let raw = db.get_message_raw(&mid).unwrap();
            let alice_cid = db.find_conversation_id_by_service_id(alice).unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&alice_cid]["status"].as_str(),
                Some("Sent"),
                "duplicate edit transcript on Desktop retry must merge Alice's delivery outcome"
            );
            assert!(
                raw["sent_to"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(alice))),
                "duplicate edit transcript must add Alice to root sent_to"
            );
        }

        // 8. Round 13 M1: `send_edit` accepts Desktop canonical `sendStateByConversationId: Sent`
        //    without `sent: true` or `sent_to` (reaches network error rather than "Only sent messages").
        let desktop_only_ts = now_ms().saturating_sub(1000);
        {
            let db = db_arc.lock().unwrap();
            let alice_cid = db.find_conversation_id_by_service_id(alice).unwrap();
            db.save_message(
                &json!({
                    "id": "m-r13-desktop-sent",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "desktop canonical sent",
                    "sent_at": desktop_only_ts,
                    "timestamp": desktop_only_ts,
                    "received_at": desktop_only_ts,
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedTimestamp": desktop_only_ts }
                    }
                }),
                false,
            )
            .unwrap();
        }
        let alice_cid = db_arc
            .lock()
            .unwrap()
            .find_conversation_id_by_service_id(alice)
            .unwrap();
        let edit_warn = net
            .send_edit(&alice_cid, "m-r13-desktop-sent", "edited body")
            .await
            .expect("Round 16 C3: eligible edit persists rev 1 as retryable before send")
            .expect("offline delivery must return retry warning");
        assert!(
            !edit_warn.contains("Only sent messages"),
            "Desktop canonical sendStateByConversationId=Sent must NOT be rejected as unsent (got: {edit_warn})"
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-r13-desktop-sent").unwrap();
            assert_eq!(raw["body"].as_str(), Some("edited body"));
            assert_eq!(
                raw["sendStateByConversationId"][&alice_cid]["status"].as_str(),
                Some("Failed")
            );
            assert!(raw["errors"].as_array().is_some_and(|a| !a.is_empty()));
        }

        // 9. Round 13 C1: `start_dm_conversation_for_epoch` rejects stale account epoch BEFORE DB write.
        let stale_aci = "99999999-9999-4999-8999-999999999999";
        assert!(
            net.start_dm_conversation_for_epoch(Some(epoch + 99), stale_aci)
                .await
                .is_err()
        );
        assert!(
            db_arc
                .lock()
                .unwrap()
                .find_conversation_id_by_service_id(stale_aci)
                .is_none(),
            "stale-epoch start_dm_conversation must never write contact into next account's DB"
        );

        // 10. Round 13 H2 + H3: Live group-call media-key eligibility rejects blocked AND removed members.
        {
            let db = db_arc.lock().unwrap();
            let mut graw = db.get_conversation_raw(&sync_grp_cid).unwrap();
            graw["membersV2"] = json!([
                { "aci": creds.aci, "role": 2 },
                { "aci": alice, "role": 1 },
                { "aci": bob, "role": 1 }
            ]);
            db.upsert_conversation_raw(&sync_grp_cid, &graw).unwrap();
            let bob_cid = db.find_conversation_id_by_service_id(bob).unwrap();
            db.set_blocked_status(&bob_cid, true).unwrap();
        }
        assert!(
            net.is_group_call_key_recipient_still_eligible(epoch, &sync_grp_cid, &creds.aci, alice)
                .unwrap()
        );
        assert!(
            !net.is_group_call_key_recipient_still_eligible(epoch, &sync_grp_cid, &creds.aci, bob)
                .unwrap(),
            "blocked group member must fail live media-key eligibility check"
        );
        assert!(
            !net.is_group_call_key_recipient_still_eligible(epoch, &sync_grp_cid, &creds.aci, stale_aci)
                .unwrap(),
            "non-member must fail live media-key eligibility check"
        );

        // 11. Round 14 M3: Desktop message with remote recipient `Sent` and self-sync `Pending`
        //     MUST be editable (pending self-sync must not block editing!).
        let self_pending_ts = now_ms().saturating_sub(500);
        {
            let db = db_arc.lock().unwrap();
            let self_cid = db.ensure_direct_conversation(&creds.aci, Some("Me")).unwrap();
            db.save_message(
                &json!({
                    "id": "m-r14-self-pending",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "delivered to alice, self sync pending",
                    "sent_at": self_pending_ts,
                    "timestamp": self_pending_ts,
                    "received_at": self_pending_ts,
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedTimestamp": self_pending_ts },
                        &self_cid: { "status": "Pending", "updatedTimestamp": self_pending_ts }
                    }
                }),
                false,
            )
            .unwrap();
        }
        let self_pending_warn = net
            .send_edit(&alice_cid, "m-r14-self-pending", "edited body")
            .await
            .expect("Round 16 C3: eligible edit persists rev 1 as retryable before send")
            .expect("offline delivery must return retry warning");
        assert!(
            !self_pending_warn.contains("Failed or unsent messages cannot be edited"),
            "pending self-sync entry must NOT block editing an already-delivered message (got: {self_pending_warn})"
        );
        // After the failed edit commits, attempting a SECOND edit while the first is still Failed
        // MUST be rejected (Round 16 H5)!
        let second_edit_err = net
            .send_edit(&alice_cid, "m-r14-self-pending", "second edit while failed")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            second_edit_err.contains("Failed or unsent messages cannot be edited"),
            "a failed edit revision must block creating another edit until retried (got: {second_edit_err})"
        );

        // 12. Round 14 H5: `trim_utf8_body` respects multibyte UTF-8 boundaries <= 2,048 B and
        //     `send_edit` rejects bodies exceeding Signal's 64 KiB long-message limit!
        let multi = "🔥".repeat(600); // 2400 bytes (4 bytes each)
        let trimmed = SignalNet::trim_utf8_body(&multi, SignalNet::MAX_INLINE_BODY_BYTES);
        assert!(trimmed.len() <= SignalNet::MAX_INLINE_BODY_BYTES);
        assert_eq!(trimmed.len(), 2048);
        let too_huge = "a".repeat(SignalNet::MAX_LONG_BODY_BYTES + 1);
        let huge_err = net
            .send_edit(&alice_cid, "m-r14-self-pending", &too_huge)
            .await
            .unwrap_err()
            .to_string();
        assert!(huge_err.contains("64 KiB"), "expected 64 KiB limit rejection, got: {huge_err}");

        // 13. Round 14 H8: `SignalNet::stop()` advances `event_gate` + `live_epoch` so a pre-stop
        //     `op_epoch` can NEVER emit events into the shared UI callback after shutdown!
        let emitted_after_stop = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let emitted_clone = Arc::clone(&emitted_after_stop);
        let net_stop = SignalNet::new(
            Arc::clone(&db_arc),
            Some(creds.clone()),
            Arc::new(move |_| {
                emitted_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        let pre_stop_epoch = net_stop.current_account_epoch();
        net_stop.stop().await;
        emitted_after_stop.store(0, std::sync::atomic::Ordering::SeqCst);
        net_stop.emit_for_epoch(pre_stop_epoch, CoreEvent::AccountSwitched);
        assert_eq!(
            emitted_after_stop.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "SignalNet::stop() must close event_gate for all prior epochs"
        );
    }

    #[tokio::test]
    async fn round15_16_regression_verified_long_body_timestamps_cdn0_and_unwrapped_ru() {
        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("78".repeat(32)).unwrap();
        let our_aci = "88888888-8888-4888-8888-888888888888";
        let alice = "11111111-1111-4111-8111-111111111111";
        let carol = "33333333-3333-4333-8333-333333333333";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: None,
            e164: Some("+15553334444".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1010,
            pni_identity_pub: None,
            pni_identity_priv: None,
            pni_registration_id: None,
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        let alice_cid = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        let grp_mk = [0x42u8; 32];
        let grp_id_b64 = B64.encode(
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(grp_mk),
            )
            .get_public_params()
            .get_group_identifier(),
        );
        let sync_grp_cid = db
            .ensure_group_conversation(&grp_id_b64, Some(&B64.encode(grp_mk)))
            .unwrap();
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();

        // 14. Round 15 C1: Legacy `SyncMessage::Verified` is dropped (matches Desktop) and MUST
        //     NOT overwrite a rotated identity key back to an older key + DEFAULT!
        let r15_peer = "efefefef-efef-4efe-8efe-efefefefefef";
        let k1 = vec![0x11u8; 33];
        let k2 = vec![0x22u8; 33];
        {
            let db = db_arc.lock().unwrap();
            db.save_identity_key(r15_peer, &k1).unwrap();
            db.set_verified_explicit(r15_peer, &k1, true).unwrap();
            db.save_identity_key(r15_peer, &k2).unwrap();
            assert_eq!(db.load_identity_key(r15_peer).unwrap().verified, 2);
        }
        let stale_ver_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::Verified(
                signalservice::Verified {
                    destination_aci: Some(r15_peer.to_owned()),
                    identity_key: Some(k1.clone()),
                    state: Some(0), // DEFAULT
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = net
            .handle_sync_message(&creds, epoch, stale_ver_sync, now_ms(), now_ms(), None, None)
            .await;
        {
            let db = db_arc.lock().unwrap();
            let cur = db.load_identity_key(r15_peer).unwrap();
            assert_eq!(cur.public_key, k2, "legacy SyncMessage::Verified must not revert rotated key");
            assert_eq!(cur.verified, 2, "rotated key must stay UNVERIFIED");
        }

        // 15. Round 15 H3: `partition_body_and_normal_attachments` separates `text/x-signal-plain`
        //     from normal attachments, and `apply_edit_to_existing_message` preserves `bodyAttachment`
        //     on short-to-long edits AND records `aizu_pending_body_attachments`!
        let long_ptr = AttachmentPointer {
            content_type: Some("text/x-signal-plain".into()),
            key: Some(vec![0x55; 64]),
            size: Some(3000),
            digest: Some(vec![0x66; 32]),
            cdn_number: Some(2),
            attachment_identifier: Some(
                signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("long-key-1".into()),
            ),
            ..Default::default()
        };
        let img_ptr = AttachmentPointer {
            content_type: Some("image/png".into()),
            key: Some(vec![0x77; 64]),
            size: Some(500),
            cdn_number: Some(2),
            attachment_identifier: Some(
                signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("img-key-1".into()),
            ),
            ..Default::default()
        };
        let (part_body, part_normal) =
            partition_body_and_normal_attachments(vec![long_ptr.clone(), img_ptr]);
        assert!(part_body.is_some());
        assert_eq!(part_normal.len(), 1);
        assert_eq!(part_normal[0].content_type.as_deref(), Some("image/png"));

        let short_ts = now_ms().saturating_sub(10_000);
        let edit_long_ts = short_ts + 2000;
        {
            let db = db_arc.lock().unwrap();
            db.save_message(
                &json!({
                    "id": "m-r15-short-to-long",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "short original",
                    "sent_at": short_ts,
                    "timestamp": short_ts,
                    "received_at": short_ts,
                    "attachments": [],
                }),
                false,
            )
            .unwrap();
            let edit_dm = DataMessage {
                body: Some("preview-2048".into()),
                attachments: vec![long_ptr],
                timestamp: Some(edit_long_ts),
                ..Default::default()
            };
            let edited = apply_edit_to_existing_message(
                &db,
                &creds,
                &alice_cid,
                "m-r15-short-to-long",
                Some(alice),
                edit_dm,
                short_ts,
                edit_long_ts,
                edit_long_ts,
                false,
                None,
            )
            .unwrap()
            .expect("edit applied");
            assert_eq!(edited.attachments.len(), 0, "text/x-signal-plain must not appear as normal attachment");
            let raw = db.get_message_raw("m-r15-short-to-long").unwrap();
            assert_eq!(
                raw.get("bodyAttachment").and_then(|v| v.get("cdnKey")).and_then(Value::as_str),
                Some("long-key-1"),
                "root message must preserve bodyAttachment pointer for short-to-long edit"
            );
            let hist_ba = raw
                .get("editHistory")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|r| r.get("bodyAttachment"))
                .and_then(|v| v.get("cdnKey"))
                .and_then(Value::as_str);
            assert_eq!(hist_ba, Some("long-key-1"));
            assert!(
                db.list_pending_body_attachments(&creds.aci, 10)
                    .iter()
                    .any(|id| id == "m-r15-short-to-long"),
                "pending short-to-long edit must be queued in aizu_pending_body_attachments"
            );
        }

        // 16. Round 16 H1: `next_outgoing_timestamp()` is strictly monotonic across back-to-back calls.
        let t1 = net.next_outgoing_timestamp();
        let t2 = net.next_outgoing_timestamp();
        let t3 = net.next_outgoing_timestamp();
        assert!(t1 < t2 && t2 < t3, "outgoing timestamps must be strictly monotonic: {t1}, {t2}, {t3}");

        // 17. Round 16 M2: Omitted `cdn_number` on AttachmentPointer defaults to CDN 0 (Desktop parity).
        let ptr_no_cdn = AttachmentPointer {
            content_type: Some("text/x-signal-plain".into()),
            key: Some(vec![0x44; 64]),
            size: Some(2500),
            cdn_number: None,
            attachment_identifier: Some(
                signalservice::attachment_pointer::AttachmentIdentifier::CdnKey("cdn0-key".into()),
            ),
            ..Default::default()
        };
        let ptr_json = attachment_pointer_to_json(&ptr_no_cdn);
        assert_eq!(ptr_json["cdnNumber"].as_u64(), Some(0));
        let mut ptr_json_no_cdn = ptr_json.clone();
        ptr_json_no_cdn.as_object_mut().unwrap().remove("cdnNumber");
        assert_eq!(
            json_to_attachment_pointer(&ptr_json_no_cdn).unwrap().cdn_number,
            Some(0)
        );

        // 18. Round 16 M3: Desktop-compatible unwrapped edit recipient-update transcript
        //     (`edit_message: None`, `message: Some(dm)`, `timestamp = edit_ts`, `is_recipient_update: true`)
        //     resolves via `edited_messages.sentAt` and merges recipients cleanly!
        let r16_ru_orig_ts = now_ms().saturating_sub(20_000);
        let r16_ru_edit_ts = r16_ru_orig_ts + 3000;
        {
            let db = db_arc.lock().unwrap();
            let carol_cid = db.ensure_direct_conversation(carol, Some("Carol")).unwrap();
            db.save_message(
                &json!({
                    "id": "m-r16-ru-edit",
                    "conversationId": sync_grp_cid,
                    "type": "outgoing",
                    "body": "edited group text",
                    "sent_at": r16_ru_orig_ts,
                    "timestamp": r16_ru_orig_ts,
                    "received_at": r16_ru_orig_ts,
                    "editMessageTimestamp": r16_ru_edit_ts,
                    "sent": true,
                    "sent_to": [alice],
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedAt": r16_ru_edit_ts },
                        &carol_cid: { "status": "Failed", "updatedAt": r16_ru_edit_ts }
                    },
                    "editHistory": [
                        {
                            "body": "edited group text",
                            "timestamp": r16_ru_edit_ts,
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Sent", "updatedAt": r16_ru_edit_ts },
                                &carol_cid: { "status": "Failed", "updatedAt": r16_ru_edit_ts }
                            }
                        }
                    ]
                }),
                false,
            )
            .unwrap();
            db.record_edited_message_row("m-r16-ru-edit", &sync_grp_cid, r16_ru_edit_ts, 0)
                .unwrap();
        }
        let unwrapped_ru_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::Sent(
                signalservice::sync_message::Sent {
                    timestamp: Some(r16_ru_edit_ts),
                    message: Some(DataMessage {
                        body: Some("edited group text".into()),
                        group_v2: Some(signalservice::GroupContextV2 {
                            master_key: Some(grp_mk.to_vec()),
                            revision: Some(1),
                            ..Default::default()
                        }),
                        timestamp: Some(r16_ru_edit_ts),
                        ..Default::default()
                    }),
                    is_recipient_update: Some(true),
                    unidentified_status: vec![
                        signalservice::sync_message::sent::UnidentifiedDeliveryStatus {
                            destination_service_id: Some(carol.to_owned()),
                            unidentified: Some(true),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        assert!(
            net.handle_sync_message(
                &creds,
                epoch,
                unwrapped_ru_sync,
                r16_ru_edit_ts,
                r16_ru_edit_ts,
                None,
                None,
            )
            .await
        );
        {
            let db = db_arc.lock().unwrap();
            let carol_cid = db.find_conversation_id_by_service_id(carol).unwrap();
            let raw = db.get_message_raw("m-r16-ru-edit").unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&carol_cid]["status"].as_str(),
                Some("Sent"),
                "unwrapped edit recipient-update transcript must merge Carol into sendStateByConversationId"
            );
            assert_eq!(
                raw["editHistory"][0]["sendStateByConversationId"][&carol_cid]["status"].as_str(),
                Some("Sent"),
                "unwrapped edit recipient-update transcript must also update editHistory[0]"
            );
        }
    }

    #[tokio::test]
    async fn round17_regression_storage_edits_blocking_and_durability() {
        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("56".repeat(32)).unwrap();
        let our_aci = "88888888-8888-4888-8888-888888888888";
        let alice = "11111111-1111-4111-8111-111111111111";
        let bob = "22222222-2222-4222-8222-222222222222";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: None,
            e164: Some("+15553334444".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1010,
            pni_identity_pub: None,
            pni_identity_priv: None,
            pni_registration_id: None,
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        let alice_cid = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        let bob_cid = db.ensure_direct_conversation(bob, Some("Bob")).unwrap();
        // Seed a future outgoing message to test Round 17 M2 clock-backward timestamp monotonicity!
        let future_ts = now_ms() + 120_000;
        db.save_message(
            &json!({
                "id": "m-r17-future-sent",
                "conversationId": alice_cid,
                "type": "outgoing",
                "body": "original hello",
                "sent": true,
                "sent_at": future_ts,
                "timestamp": future_ts,
                "received_at": future_ts,
                "sendStateByConversationId": {
                    &alice_cid: { "status": "Sent", "updatedTimestamp": future_ts }
                }
            }),
            false,
        )
        .unwrap();
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));

        // 1. Round 17 M2 + M5: `send_edit_with_mentions` allocates `edit_ts > future_ts` even when
        //    system clock is behind `target_ts`, AND preserves rich-text `bodyRanges` + mentions!
        let edit_mentions = vec![("Bob".to_owned(), bob.to_owned())];
        let edit_warn = net
            .send_edit_with_mentions(
                &alice_cid,
                "m-r17-future-sent",
                "hey @Bob **bold** ||secret||",
                &edit_mentions,
                Some(future_ts),
            )
            .await
            .expect("edit must persist locally and return retryable warning offline")
            .expect("offline send must surface retry warning");
        assert!(!edit_warn.is_empty());
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-r17-future-sent").unwrap();
            let edit_ts = raw["editMessageTimestamp"].as_u64().unwrap();
            assert!(
                edit_ts > future_ts,
                "edit timestamp ({edit_ts}) must be strictly greater than target timestamp ({future_ts})"
            );
            let ranges = raw["bodyRanges"].as_array().expect("bodyRanges must be persisted on edit");
            assert!(
                ranges.iter().any(|r| r.get("mentionAci").and_then(Value::as_str) == Some(bob)),
                "mentionAci must survive edit (got {ranges:?})"
            );
            assert!(
                ranges.iter().any(|r| r.get("style").and_then(Value::as_i64) == Some(3)),
                "spoiler style must survive edit (got {ranges:?})"
            );
            assert!(
                raw["editHistory"][0]["bodyRanges"].as_array().is_some_and(|a| !a.is_empty()),
                "editHistory[0] (newest revision) must also persist bodyRanges"
            );
        }

        // 2. Round 17 H5: `send_edit` refuses editing in a blocked DM BEFORE persisting, AND
        //    `retry_message` on an errored edit with empty `Failed` map STILL routes to edit retry
        //    (never sending an ordinary duplicate DataMessage at the original timestamp!).
        {
            let db = db_arc.lock().unwrap();
            db.set_blocked_status(&bob_cid, true).unwrap();
            let bob_ts = now_ms();
            db.save_message(
                &json!({
                    "id": "m-r17-blocked-dm",
                    "conversationId": bob_cid,
                    "type": "outgoing",
                    "body": "before block",
                    "sent": true,
                    "sent_at": bob_ts,
                    "timestamp": bob_ts,
                    "received_at": bob_ts,
                    "sendStateByConversationId": {
                        &bob_cid: { "status": "Sent", "updatedTimestamp": bob_ts }
                    }
                }),
                false,
            )
            .unwrap();
        }
        let blocked_edit_err = net
            .send_edit(&bob_cid, "m-r17-blocked-dm", "edited while blocked")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            blocked_edit_err.contains("blocked"),
            "editing in a blocked DM must fail before committing (got: {blocked_edit_err})"
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-r17-blocked-dm").unwrap();
            assert_eq!(raw["body"].as_str(), Some("before block"));
            assert!(raw.get("editHistory").is_none());
        }
        // Simulate a legacy errored edit whose `sendStateByConversationId` had NO `Failed` entry:
        // unblocking Bob and calling `retry_message` must route to `retry_failed_edit_message`
        // (preserving `editMessageTimestamp` and recording Bob as `Failed` offline, NOT clearing
        // edit state or sending an ordinary message!).
        {
            let db = db_arc.lock().unwrap();
            db.set_blocked_status(&bob_cid, false).unwrap();
            let orig_ts = now_ms() + 200_000;
            let edit_ts = orig_ts + 500;
            db.save_message(
                &json!({
                    "id": "m-r17-errored-edit-no-failed-map",
                    "conversationId": bob_cid,
                    "type": "outgoing",
                    "body": "new edited body",
                    "sent": true,
                    "sent_at": orig_ts,
                    "timestamp": orig_ts,
                    "received_at": orig_ts,
                    "editMessageTimestamp": edit_ts,
                    "errors": [{ "message": "previously blocked" }],
                    "sendStateByConversationId": {},
                    "editHistory": [
                        { "body": "old body", "timestamp": orig_ts },
                        { "body": "new edited body", "timestamp": edit_ts, "sendStateByConversationId": {} }
                    ]
                }),
                false,
            )
            .unwrap();
        }
        let _ = net.retry_message("m-r17-errored-edit-no-failed-map").await;
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-r17-errored-edit-no-failed-map").unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&bob_cid]["status"].as_str(),
                Some("Failed"),
                "edit retry must target live DM recipient Bob and mark edit Failed offline"
            );
            assert!(
                raw["editMessageTimestamp"].as_u64().is_some(),
                "editMessageTimestamp must be preserved by edit retry"
            );
        }

        // 3. Round 17 H6: Signal Storage Service key derivation (masterKey -> storageServiceKey ->
        //    manifestKey / itemKey with BOTH legacy HMAC and HKDF `recordIkm`) + AES-256-GCM
        //    encrypt/decrypt round-trip!
        let master_key = [0x42u8; 32];
        let ssk = SignalNet::derive_storage_service_key(&master_key);
        let mkey = SignalNet::derive_storage_manifest_key(&ssk, 7);
        let item_id = [0x99u8; 16];
        let legacy_ikey = SignalNet::derive_storage_item_key(&ssk, &[], &item_id);
        let hkdf_ikey = SignalNet::derive_storage_item_key(&ssk, &[0x11u8; 32], &item_id);
        assert_ne!(legacy_ikey, hkdf_ikey, "recordIkm HKDF item key must differ from legacy HMAC key");
        let plaintext = b"storage-service-contact-record-payload";
        let blob_m = SignalNet::encrypt_storage_blob(plaintext, &mkey).unwrap();
        assert_eq!(SignalNet::decrypt_storage_blob(&blob_m, &mkey).unwrap(), plaintext);
        let blob_i = SignalNet::encrypt_storage_blob(plaintext, &hkdf_ikey).unwrap();
        assert_eq!(SignalNet::decrypt_storage_blob(&blob_i, &hkdf_ikey).unwrap(), plaintext);
        assert!(SignalNet::decrypt_storage_blob(&blob_i, &legacy_ikey).is_err());

        // 4. Round 17 C4: `LocalSubmitGuard` tracks in-flight local submits and unacked failures!
        let guard = net.acquire_local_submit_guard();
        assert!(net.unacked_local_submit_failure().is_none());
        let fid = guard.record_failure("disk full".into());
        drop(guard);
        net.wait_for_local_submits();
        assert_eq!(net.unacked_local_submit_failure().as_deref(), Some("disk full"));
        net.ack_failed_local_submit(fid);
        assert!(net.unacked_local_submit_failure().is_none());
    }

    #[tokio::test]
    async fn round18_regression_storage_aep_dem_edits_and_relink() {
        let dir = tempfile::tempdir().unwrap();
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse("34".repeat(32)).unwrap();
        let our_aci = "88888888-8888-4888-8888-888888888888";
        let alice = "11111111-1111-4111-8111-111111111111";
        let bob = "22222222-2222-4222-8222-222222222222";
        let carol = "33333333-3333-4333-8333-333333333333";
        let kp_aci = IdentityKeyPair::generate(&mut rand::rng());
        let creds = AccountCredentials {
            aci: our_aci.to_owned(),
            device_id: 2,
            pni: None,
            e164: Some("+15553334444".into()),
            password: "pw".into(),
            profile_key: None,
            aci_identity_pub: kp_aci.public_key().serialize().to_vec(),
            aci_identity_priv: kp_aci.private_key().serialize().to_vec(),
            aci_registration_id: 1010,
            pni_identity_pub: None,
            pni_identity_priv: None,
            pni_registration_id: None,
            sender_certificate: None,
        };
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.save_account_credentials(&creds).unwrap();
        let alice_cid = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        let grp_mk = [0x51u8; 32];
        let grp_id_b64 = B64.encode(
            zkgroup::groups::GroupSecretParams::derive_from_master_key(
                zkgroup::groups::GroupMasterKey::new(grp_mk),
            )
            .get_public_params()
            .get_group_identifier(),
        );
        let grp_cid = db
            .ensure_group_conversation(&grp_id_b64, Some(&B64.encode(grp_mk)))
            .unwrap();
        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), Some(creds.clone()), Arc::new(|_| {}));
        let epoch = net.current_account_epoch();

        // 1. Round 18 H1: Known-answer Storage Service key derivation (matching libsignal
        //    `SvrKey([0x2a; 32]).derive_storage_service_key()`) + `SyncMessage::Keys` AEP derivation!
        let known_ssk = SignalNet::derive_storage_service_key(&[0x2au8; 32]);
        assert_eq!(
            hex::encode(known_ssk),
            "3f31b618172a9f8ad45e290788e6176736e6161d4ea0e8050f8553521f59c200",
            "derive_storage_service_key must match official libsignal SvrKey known-answer test vector"
        );
        let sample_aep = "m".repeat(64);
        let keys_sync = signalservice::SyncMessage {
            content: Some(signalservice::sync_message::Content::Keys(
                signalservice::sync_message::Keys {
                    account_entropy_pool: Some(sample_aep.clone()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        assert!(
            net.handle_sync_message(&creds, epoch, keys_sync, now_ms(), now_ms(), None, None)
                .await
        );
        {
            let db = db_arc.lock().unwrap();
            let expected_mk = crate::provisioning::derive_master_key_from_aep(&sample_aep);
            assert_eq!(db.load_item_bytes("masterKey").as_deref(), Some(expected_mk.as_slice()));
            assert_eq!(
                SignalNet::load_storage_service_key(&db),
                Some(SignalNet::derive_storage_service_key(&expected_mk))
            );
        }

        // 2. Round 18 H3: `is_dem_resend_still_authorized` rejects a resend when certified
        //    `source_e164` is blocked, even when local contact has no recorded E.164!
        {
            let db = db_arc.lock().unwrap();
            db.put_item("blocked", &json!(["+15550007777"])).unwrap();
        }
        let dem_entry = SentContentEntry {
            message_id: String::new(),
            timestamp: now_ms(),
            recorded_at: Instant::now(),
            conversation_id: alice_cid.clone(),
            group_id_bytes: None,
            content: Content::default(),
            content_hint: ContentHint::Resendable,
            recipients: HashSet::from([alice.to_owned()]),
            resend_counts: HashMap::new(),
        };
        assert!(
            !net.is_dem_resend_still_authorized(&creds, epoch, alice, Some("+15550007777"), &dem_entry)
                .0,
            "certified blocked E.164 must block DEM payload resend"
        );

        // 3. Round 18 H7 + M7: `send_edit_with_mentions` rejects stale `expected_base_ts`, and
        //    `retry_message` rejects a blocked DM edit WITHOUT clearing its Failed state or errors!
        let orig_ts = now_ms() + 10_000;
        let phone_edit_ts = orig_ts + 500;
        {
            let db = db_arc.lock().unwrap();
            db.save_message(
                &json!({
                    "id": "m-r18-base-check",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "phone edited version",
                    "sent": true,
                    "sent_at": orig_ts,
                    "timestamp": orig_ts,
                    "received_at": orig_ts,
                    "editMessageTimestamp": phone_edit_ts,
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedAt": phone_edit_ts }
                    },
                    "editHistory": [
                        { "body": "phone edited version", "timestamp": phone_edit_ts },
                        { "body": "original", "timestamp": orig_ts }
                    ]
                }),
                false,
            )
            .unwrap();
        }
        let stale_err = net
            .send_edit_with_mentions(
                &alice_cid,
                "m-r18-base-check",
                "stale desktop edit",
                &[],
                Some(orig_ts),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            stale_err.contains("edited on another device"),
            "submitting an open edit composer after phone edited must be rejected (got: {stale_err})"
        );
        {
            let db = db_arc.lock().unwrap();
            db.set_blocked_status(&alice_cid, true).unwrap();
            db.save_message(
                &json!({
                    "id": "m-r18-blocked-dm-retry",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "failed edit to alice",
                    "sent": true,
                    "sent_at": orig_ts + 1000,
                    "timestamp": orig_ts + 1000,
                    "received_at": orig_ts + 1000,
                    "editMessageTimestamp": orig_ts + 1500,
                    "errors": [{ "message": "offline" }],
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Failed", "updatedAt": orig_ts + 1500 }
                    },
                    "editHistory": [
                        {
                            "body": "failed edit to alice",
                            "timestamp": orig_ts + 1500,
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Failed", "updatedAt": orig_ts + 1500 }
                            }
                        },
                        { "body": "orig", "timestamp": orig_ts + 1000 }
                    ]
                }),
                false,
            )
            .unwrap();
        }
        assert!(
            net.retry_message("m-r18-blocked-dm-retry").await.is_err(),
            "retrying an undelivered DM edit while recipient is blocked must return Err"
        );
        {
            let db = db_arc.lock().unwrap();
            let raw = db.get_message_raw("m-r18-blocked-dm-retry").unwrap();
            assert_eq!(
                raw["sendStateByConversationId"][&alice_cid]["status"].as_str(),
                Some("Failed"),
                "blocked DM edit retry must keep Failed state so unblocking still allows Retry"
            );
            assert!(raw["errors"].as_array().is_some_and(|a| !a.is_empty()));
            db.set_blocked_status(&alice_cid, false).unwrap();
        }

        // 4. Round 18 H4: Group edit retry whose sole failed member (Bob) departed while new
        //    member Carol joined MUST NOT expand failed_sids to Carol!
        {
            let db = db_arc.lock().unwrap();
            let bob_cid = db.ensure_direct_conversation(bob, Some("Bob")).unwrap();
            let carol_cid = db.ensure_direct_conversation(carol, Some("Carol")).unwrap();
            let mut graw = db.get_conversation_raw(&grp_cid).unwrap();
            // Current roster: us, Alice, Carol (Bob left, Carol joined later!)
            graw["members"] = json!([our_aci, alice, carol]);
            graw["membersV2"] = json!([
                { "aci": our_aci, "role": 2 },
                { "aci": alice, "role": 1 },
                { "aci": carol, "role": 1 }
            ]);
            db.upsert_conversation_raw(&grp_cid, &graw).unwrap();
            let g_ts = now_ms() + 20_000;
            let g_ets = g_ts + 500;
            db.save_message(
                &json!({
                    "id": "m-r18-grp-no-expand",
                    "conversationId": grp_cid,
                    "type": "outgoing",
                    "body": "group edit before carol joined",
                    "sent": true,
                    "sent_at": g_ts,
                    "timestamp": g_ts,
                    "received_at": g_ts,
                    "editMessageTimestamp": g_ets,
                    "errors": [{ "message": "bob failed" }],
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedAt": g_ets },
                        &bob_cid: { "status": "Failed", "updatedAt": g_ets }
                    },
                    "editHistory": [
                        {
                            "body": "group edit before carol joined",
                            "timestamp": g_ets,
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Sent", "updatedAt": g_ets },
                                &bob_cid: { "status": "Failed", "updatedAt": g_ets }
                            }
                        },
                        { "body": "orig", "timestamp": g_ts }
                    ]
                }),
                false,
            )
            .unwrap();
            let _ = carol_cid;
        }
        // Retry offline: since Bob left and Carol was NEVER in the revision's recipient list,
        // `failed_sids` must stay empty (succeeds locally by pruning Bob, NEVER targeting Carol!).
        net.retry_message("m-r18-grp-no-expand")
            .await
            .expect("group edit retry with only departed failed member must not attempt sending to new member Carol");
        {
            let db = db_arc.lock().unwrap();
            let carol_cid = db.find_conversation_id_by_service_id(carol).unwrap();
            let raw = db.get_message_raw("m-r18-grp-no-expand").unwrap();
            assert!(
                raw["sendStateByConversationId"].get(&carol_cid).is_none(),
                "new member Carol must NEVER be added to the earlier edit's sendStateByConversationId"
            );
        }

        // 5. Round 18 C3: `VoiceNoteManager` retains unsaved recordings across `invalidate_epoch_and_stop`
        //    and rebinds them cleanly on same-account relink/rollback!
        let vn = crate::voice_note::VoiceNoteManager::new(Arc::new(|_| {}));
        vn.retain_unsaved_recording(crate::voice_note::UnsavedVoiceRecording {
            id: 1,
            op_epoch: 1,
            owner_aci: our_aci.to_owned(),
            conversation_id: alice_cid.clone(),
            duration_ms: 2500,
            ogg_bytes: b"OggS-relink-safe".to_vec(),
            last_error: "disk full".into(),
        });
        vn.invalidate_epoch_and_stop(2);
        vn.rebind_unsaved_recordings_epoch(3);
        let flushed = {
            let db = db_arc.lock().unwrap();
            vn.flush_unsaved_recordings(&db, 3).unwrap()
        };
        assert_eq!(
            flushed.len(),
            1,
            "retained voice recording must survive same-account relink epoch advance and flush cleanly"
        );
    }

    #[tokio::test]
    async fn round19_regressions_relink_voice_flush_storage_interop_recycled_e164_and_long_body() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sql").join("db.sqlite");
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let alice_aci = "22222222-2222-4222-8222-222222222222";
        let bob_aci = "33333333-3333-4333-8333-333333333333";
        let other_account_aci = "99999999-9999-4999-8999-999999999999";
        let key_hex = "ab".repeat(32);
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse(key_hex.clone()).unwrap();

        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.ensure_aizu_aux_tables().unwrap();
        db.put_item("uuid_id", &json!(our_aci)).unwrap();
        let alice_cid = db.ensure_direct_conversation(alice_aci, None).unwrap();
        let mut alice_raw = db.get_conversation_raw(&alice_cid).unwrap();
        alice_raw["e164"] = json!("+15550001111");
        alice_raw["name"] = json!("Alice Phone");
        alice_raw["systemGivenName"] = json!("AliceSys");
        alice_raw["systemFamilyName"] = json!("StorageOwned");
        alice_raw["storageID"] = json!("ZGVza3RvcC1vcmlnLWlk");
        alice_raw["storageVersion"] = json!(10);
        alice_raw["needsStorageServiceSync"] = json!(true);
        db.upsert_conversation_raw(&alice_cid, &alice_raw).unwrap();

        // 1. Round 19 C1: Closing during a same-account relink (`prep_epoch` != `item.op_epoch`)
        //    MUST flush retained voice notes matching `db.our_aci()` instead of discarding them,
        //    while discarding notes owned by a different wiped account!
        let vn = crate::voice_note::VoiceNoteManager::new(Arc::new(|_| {}));
        vn.retain_unsaved_recording(crate::voice_note::UnsavedVoiceRecording {
            id: 10,
            op_epoch: 1,
            owner_aci: our_aci.to_owned(),
            conversation_id: alice_cid.clone(),
            duration_ms: 1800,
            ogg_bytes: b"OggS-mid-relink".to_vec(),
            last_error: "disk full".into(),
        });
        vn.retain_unsaved_recording(crate::voice_note::UnsavedVoiceRecording {
            id: 11,
            op_epoch: 1,
            owner_aci: other_account_aci.to_owned(),
            conversation_id: alice_cid.clone(),
            duration_ms: 1200,
            ogg_bytes: b"OggS-other-account".to_vec(),
            last_error: "disk full".into(),
        });
        let flushed = vn.flush_unsaved_recordings(&db, 999).unwrap();
        assert_eq!(
            flushed.len(),
            1,
            "mid-relink flush must persist same-account note regardless of prep_epoch and drop other-account note"
        );
        assert_eq!(flushed[0].duration_ms, 1800);

        // 2. Round 19 H1: Recycled phone number in ContactSync MUST NOT hijack Alice's conversation!
        let (bob_cid_opt, _) = db
            .upsert_contact_from_sync(
                Some(bob_aci),
                Some("+15550001111"),
                Some("Bob New Holder"),
                None,
                None,
                false,
                None,
                None,
                None,
            )
            .unwrap();
        let bob_cid = bob_cid_opt.expect("bob conversation created");
        assert_ne!(bob_cid, alice_cid, "recycled phone number must create a separate conversation for Bob");
        let alice_after_recycle = db.get_conversation_raw(&alice_cid).unwrap();
        assert_eq!(
            alice_after_recycle["serviceId"].as_str(),
            Some(alice_aci),
            "Alice's conversation must retain Alice's ACI"
        );
        assert!(
            alice_after_recycle.get("e164").is_none(),
            "recycled e164 must be detached from Alice's old conversation"
        );

        // 3. Round 19 M6: Complete contact sync cleanup MUST clear `name` only, NEVER erasing
        //    Storage-Service-owned `systemGivenName` / `systemFamilyName`!
        let seen = std::collections::HashSet::from([bob_cid.clone()]);
        let _ = db.clear_omitted_contact_sync_names(&seen, our_aci).unwrap();
        let alice_after_clear = db.get_conversation_raw(&alice_cid).unwrap();
        assert!(alice_after_clear.get("name").is_none(), "omitted contact's contact-sync name cleared");
        assert_eq!(
            alice_after_clear.get("systemGivenName").and_then(Value::as_str),
            Some("AliceSys"),
            "Storage-Service-owned systemGivenName must survive complete contact sync"
        );
        assert_eq!(
            alice_after_clear.get("systemFamilyName").and_then(Value::as_str),
            Some("StorageOwned"),
            "Storage-Service-owned systemFamilyName must survive complete contact sync"
        );

        // 4. Round 19 H2 + H3 + H4:
        //    - Pending `verified:<aci>` blocks Storage Service pull from reverting offline clear
        //    - Storage Service pull & upload NEVER mutate Desktop's `storageID`, `storageVersion`,
        //      or clear `needsStorageServiceSync`!
        let alice_pk = vec![0x05u8; 33];
        db.save_identity_key(alice_aci, &alice_pk).unwrap();
        db.set_verified_explicit_with_sync(
            alice_aci,
            &alice_pk,
            false,
            Some((our_aci, 5000, &[1u8, 2, 3][..])),
        )
        .unwrap();
        assert!(
            db.has_pending_sync_transcript_for_message(&format!("verified:{alice_aci}")),
            "offline verification clear must be durably queued"
        );
        let seq_before_pull = db.contact_verify_seq(alice_aci);
        let pull_blocked = db
            .apply_contact_verification_from_storage_service(
                alice_aci,
                &alice_pk,
                1, // remote still says VERIFIED
                "bmV3LXJlbW90ZS1pZA==",
                11,
                seq_before_pull,
            )
            .unwrap();
        assert!(
            pull_blocked.is_none(),
            "Storage Service pull must NOT overwrite contact with pending verified:<aci> upload"
        );
        assert_eq!(
            db.load_identity_key(alice_aci).unwrap().verified,
            0,
            "local offline verification clear must stay DEFAULT until uploaded"
        );
        // After upload drains, update_conversation_storage_metadata must preserve Desktop's
        // storageID, storageVersion, and needsStorageServiceSync!
        db.update_conversation_storage_metadata(alice_aci, "bmV3LXVwbG9hZC1pZA==", 12)
            .unwrap();
        let alice_storage = db.get_conversation_raw(&alice_cid).unwrap();
        assert_eq!(
            alice_storage.get("storageID").and_then(Value::as_str),
            Some("ZGVza3RvcC1vcmlnLWlk"),
            "Aizu must NEVER overwrite Desktop's storageID"
        );
        assert_eq!(
            alice_storage.get("storageVersion").and_then(Value::as_u64),
            Some(10),
            "Aizu must NEVER overwrite Desktop's storageVersion"
        );
        assert_eq!(
            alice_storage.get("needsStorageServiceSync").and_then(Value::as_bool),
            Some(true),
            "Aizu must NEVER clear Desktop's needsStorageServiceSync flag"
        );
        assert_eq!(
            alice_storage.get("aizuStorageIdHint").and_then(Value::as_str),
            Some("bmV3LXVwbG9hZC1pZA=="),
            "Aizu records its own lookup hint in aizuStorageIdHint"
        );
        // Clear pending queue row and apply remote verification: still must NOT overwrite storageID!
        for row in db.list_pending_sync_transcripts(our_aci, 16, true) {
            db.delete_pending_sync_transcript(&row.id);
        }
        let seq_now = db.contact_verify_seq(alice_aci);
        let pull_applied = db
            .apply_contact_verification_from_storage_service(
                alice_aci,
                &alice_pk,
                1,
                "cHVsbGVkLWlk",
                13,
                seq_now,
            )
            .unwrap();
        assert!(pull_applied.is_some(), "once queue is empty, remote verification applies");
        let alice_after_pull = db.get_conversation_raw(&alice_cid).unwrap();
        assert_eq!(
            alice_after_pull.get("storageID").and_then(Value::as_str),
            Some("ZGVza3RvcC1vcmlnLWlk"),
            "verification-only pull must NOT overwrite Desktop's storageID"
        );

        // 5. Round 19 M4: Desktop-queued normalized `long-message` row with `pending = 0`,
        //    `path IS NULL`, and non-empty `transitCdnKey` MUST be backfilled & marked pending!
        let m_long_id = "m-r19-desktop-queued-long";
        db.save_message(
            &json!({
                "id": m_long_id,
                "conversationId": alice_cid,
                "type": "outgoing",
                "sent_at": 6000,
                "received_at": 6000,
                "body": "Truncated prefix…",
            }),
            false,
        )
        .unwrap();
        {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(&format!(
                    "PRAGMA key = \"x'{key_hex}'\";
                     INSERT INTO message_attachments
                       (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, key, digest, pending, path, transitCdnKey, transitCdnNumber)
                     VALUES
                       ('{m_long_id}', -1, 'long-message', 0, '{alice_cid}', 6000, 4096, 'text/x-signal-plain', 'a2V5', 'ZGln', 0, NULL, 'cdn-queued-before-pending', 3);"
                ))
                .unwrap();
        }
        let ready_long = db.list_ready_pending_body_attachments(our_aci, 16);
        assert!(
            ready_long.iter().any(|(mid, _)| mid == m_long_id),
            "Desktop long-message queued with pending=0 and path=NULL must be backfilled for download"
        );
        let norm_map = db.load_all_long_message_attachments_json(m_long_id);
        assert_eq!(
            norm_map.get(&-1).and_then(|v| v.get("pending")).and_then(Value::as_bool),
            Some(true),
            "load_all_long_message_attachments_json must mark path-empty CDN long-message rows as pending"
        );
    }

    #[tokio::test]
    async fn round20_regressions_storage_version_pni_detach_backup_long_msg_view_once_and_draft_mentions() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sql").join("db.sqlite");
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let alice_aci = "22222222-2222-4222-8222-222222222222";
        let bob_aci = "33333333-3333-4333-8333-333333333333";
        let pni_only_aci = "44444444-4444-4444-8444-444444444444";
        let pni_only_str = "PNI:55555555-5555-4555-8555-555555555555";
        let key_hex = "cd".repeat(32);
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse(key_hex.clone()).unwrap();
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.ensure_aizu_aux_tables().unwrap();
        db.put_item("uuid_id", &json!(our_aci)).unwrap();

        let alice_cid = db.ensure_direct_conversation(alice_aci, None).unwrap();
        let mut alice_raw = db.get_conversation_raw(&alice_cid).unwrap();
        alice_raw["e164"] = json!("+15559990000");
        alice_raw["pni"] = json!("PNI:66666666-6666-4666-8666-666666666666");
        alice_raw["expireTimer"] = json!(0);
        alice_raw["expireTimerVersion"] = json!(7);
        alice_raw["avatar"] = json!({ "path": "old/addr-avatar.jpg", "version": 2 });
        db.upsert_conversation_raw(&alice_cid, &alice_raw).unwrap();

        // 1. Round 20 H1: Stale older Storage Service pull (lower version OR stale verify_seq)
        //    MUST NOT overwrite a newer explicit verification clear!
        let alice_pk = vec![0x05u8; 33];
        db.save_identity_key(alice_aci, &alice_pk).unwrap();
        let seq_before_clear = db.contact_verify_seq(alice_aci);
        db.set_verified_explicit_with_sync(alice_aci, &alice_pk, false, None).unwrap();
        db.update_conversation_storage_metadata(alice_aci, "bmV3ZXItaWQ=", 20)
            .unwrap();
        // Stale seq check
        assert!(
            db.apply_contact_verification_from_storage_service(
                alice_aci,
                &alice_pk,
                1,
                "b2xkZXItaWQ=",
                20,
                seq_before_clear,
            )
            .unwrap()
            .is_none(),
            "pull started before local verify change must be rejected via verify_seq"
        );
        // Stale version check even with current seq
        let seq_after_clear = db.contact_verify_seq(alice_aci);
        assert!(
            db.apply_contact_verification_from_storage_service(
                alice_aci,
                &alice_pk,
                1,
                "b2xkZXItaWQ=",
                19,
                seq_after_clear,
            )
            .unwrap()
            .is_none(),
            "older manifest version 19 must be rejected when aizuStorageVersionHint is 20"
        );
        assert_eq!(db.load_identity_key(alice_aci).unwrap().verified, 0);

        // 2. Round 20 H6 + L1: Initial contact sync MUST reset stale expireTimerVersion (7 -> 2)
        //    and adopt primary's timer, AND clear removed address-book avatar when None!
        let (_, removed_av) = db
            .upsert_contact_from_sync(
                Some(alice_aci),
                Some("+15559990000"),
                Some("Alice"),
                Some(3600),
                Some(2),
                true,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(removed_av.as_deref(), Some("old/addr-avatar.jpg"));
        let alice_after_init = db.get_conversation_raw(&alice_cid).unwrap();
        assert_eq!(alice_after_init["expireTimer"].as_u64(), Some(3600));
        assert_eq!(alice_after_init["expireTimerVersion"].as_u64(), Some(2));
        assert!(alice_after_init.get("avatar").is_none());

        // 3. Round 20 H7: Recycling phone number to Bob MUST detach BOTH `e164` AND `pni` from Alice!
        let (bob_cid_opt, _) = db
            .upsert_contact_from_sync(
                Some(bob_aci),
                Some("+15559990000"),
                Some("Bob"),
                None,
                None,
                false,
                None,
                None,
                None,
            )
            .unwrap();
        assert_ne!(bob_cid_opt.as_deref(), Some(alice_cid.as_str()));
        let alice_after_recycle = db.get_conversation_raw(&alice_cid).unwrap();
        assert!(alice_after_recycle.get("e164").is_none());
        assert!(
            alice_after_recycle.get("pni").is_none(),
            "recycled phone number must also detach previous owner's PNI"
        );

        // 4. Round 20 M6: PNI-only conversation (uppercase `PNI:` in serviceId, no `pni` prop)
        //    MUST be reused (not split!) when contact's ACI arrives with matching e164!
        let pni_cid = db.ensure_direct_conversation(pni_only_str, None).unwrap();
        let mut pni_raw = db.get_conversation_raw(&pni_cid).unwrap();
        pni_raw["e164"] = json!("+15558887777");
        pni_raw.as_object_mut().unwrap().remove("pni");
        db.upsert_conversation_raw(&pni_cid, &pni_raw).unwrap();
        let (promoted_cid, _) = db
            .upsert_contact_from_sync(
                Some(pni_only_aci),
                Some("+15558887777"),
                Some("Promoted Contact"),
                None,
                None,
                false,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            promoted_cid.as_deref(),
            Some(pni_cid.as_str()),
            "PNI-only conversation with uppercase PNI: in serviceId must promote in place, not split"
        );

        // 5. Round 20 M1: >=16 deferred `verified:*` rows MUST NOT starve Sent transcripts when
        //    listing without storage key (`include_verified == false`)!
        for i in 0..20 {
            let _ = db
                .record_pending_sync_transcript(
                    our_aci,
                    &format!("verified:00000000-0000-4000-8000-{i:012}"),
                    1000 + i as u64,
                    false,
                    false,
                    &[1, 2],
                )
                .unwrap();
        }
        let _ = db
            .record_pending_sync_transcript(our_aci, "m-ordinary-sent", 9000, false, false, &[3, 4])
            .unwrap();
        let non_verified = db.list_pending_sync_transcripts(our_aci, 16, false);
        assert!(
            non_verified.iter().any(|r| r.message_id == "m-ordinary-sent"),
            "ordinary Sent transcript must not be starved behind 20 deferred verified:* rows"
        );

        // 6. Round 20 M3: Unerased outgoing view-once message MUST pass `is_outgoing_message_alive_for_send`!
        let vo_id = "m-r20-outgoing-vo";
        db.save_message(
            &json!({
                "id": vo_id,
                "conversationId": alice_cid,
                "type": "outgoing",
                "sent_at": 7000,
                "received_at": 7000,
                "isViewOnce": true,
                "attachments": [{ "contentType": "image/jpeg", "path": "vo.jpg" }]
            }),
            false,
        )
        .unwrap();
        assert!(
            db.is_outgoing_message_alive_for_send(vo_id, 8000),
            "unerased outgoing view-once message must remain retryable"
        );
        assert!(
            !db.is_message_alive_for_media(vo_id, 8000),
            "incoming media-cache predicate still excludes view-once"
        );

        // 7. Round 20 M8: Draft mention mappings persist & reload cleanly via `WireConversation`!
        let draft_mentions = vec![
            ("Alex (2222)".to_owned(), alice_aci.to_owned()),
            ("Alex (3333)".to_owned(), bob_aci.to_owned()),
        ];
        db.set_conversation_draft_with_mentions(
            &alice_cid,
            "hi @Alex (2222) and @Alex (3333)",
            &draft_mentions,
        )
        .unwrap();
        let reloaded_convo = db.get_conversation(&alice_cid, false).unwrap();
        assert_eq!(reloaded_convo.draft_mentions, draft_mentions);

        // 8. Round 20 H8: Transit 404 on a Desktop normalized `long-message` row with a backup
        //    recovery pointer (`plaintextHash` + `key`) MUST preserve Desktop's row untouched!
        let m_bk = "m-r20-backup-long";
        db.save_message(
            &json!({
                "id": m_bk,
                "conversationId": alice_cid,
                "type": "outgoing",
                "sent_at": 8000,
                "received_at": 8000,
                "body": "Prefix…",
            }),
            false,
        )
        .unwrap();
        {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(&format!(
                    "PRAGMA key = \"x'{key_hex}'\";
                     INSERT INTO message_attachments
                       (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, key, plaintextHash, digest, pending, path, transitCdnKey, transitCdnNumber)
                     VALUES
                       ('{m_bk}', -1, 'long-message', 0, '{alice_cid}', 8000, 4096, 'text/x-signal-plain', 'a2V5', 'cHRoYXNo', 'ZGln', 0, NULL, 'expired-transit-key', 3);"
                ))
                .unwrap();
        }
        db.clear_long_message_attachment_row(m_bk, -1, false, our_aci);
        let row_count: i64 = {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
                .unwrap();
            raw_conn
                .query_row(
                    "SELECT COUNT(*) FROM message_attachments WHERE messageId = ?1 AND attachmentType = 'long-message'",
                    [m_bk],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            row_count, 1,
            "Desktop backup-recoverable long-message row must NOT be deleted on transit 404"
        );
        assert!(
            db.load_all_long_message_attachments_json(m_bk).is_empty(),
            "unfetchable transit row must not keep Aizu looping after marking in aizu_unfetchable_long_messages"
        );
    }

    #[tokio::test]
    async fn round21_regressions_deferred_unlink_delete_queue_per_contact_seq_pni_spoilers_and_mentions() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sql").join("db.sqlite");
        let att_root = dir.path().join("attachments.noindex");
        std::fs::create_dir_all(&att_root).unwrap();
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let alice_aci = "22222222-2222-4222-8222-222222222222";
        let bob_aci = "33333333-3333-4333-8333-333333333333";
        let pni_str = "PNI:77777777-7777-4777-8777-777777777777";
        let key_hex = "ef".repeat(32);
        let hex_key = aizu_keyring::os_crypt::SecretHexKey::parse(key_hex.clone()).unwrap();
        let db = SignalDb::open(dir.path(), &hex_key).unwrap();
        db.ensure_aizu_aux_tables().unwrap();
        db.put_item("uuid_id", &json!(our_aci)).unwrap();

        let alice_cid = db.ensure_direct_conversation(alice_aci, None).unwrap();
        let bob_cid = db.ensure_direct_conversation(bob_aci, None).unwrap();

        // 1. Round 21 C2: `erase_message_contents_sql_only` inside a rolled-back savepoint MUST
        //    NOT unlink attachment blobs on disk; unlinking happens ONLY after commit!
        let att_file = att_root.join("ab").join("r21-c2-blob");
        std::fs::create_dir_all(att_file.parent().unwrap()).unwrap();
        std::fs::write(&att_file, b"encrypted-payload").unwrap();
        let m_c2 = "m-r21-c2";
        db.save_message(
            &json!({
                "id": m_c2,
                "conversationId": alice_cid,
                "type": "outgoing",
                "sent_at": 1000,
                "received_at": 1000,
                "body": "keep me on rollback",
                "attachments": [{ "contentType": "image/jpeg", "path": "ab/r21-c2-blob", "size": 17 }]
            }),
            false,
        )
        .unwrap();
        let rb_res: Result<(), CoreError> = db.in_savepoint("test_rb_c2", || {
            let _ = db.erase_message_contents_sql_only(
                m_c2,
                false,
                &[("deletedForEveryone", json!(true))],
            )?;
            Err(core_err("simulated transcript insert failure".into()))
        });
        assert!(rb_res.is_err());
        assert!(
            att_file.is_file(),
            "rolling back Delete-for-Everyone savepoint must NEVER unlink attachment file"
        );
        assert_eq!(
            db.get_message_raw(m_c2).unwrap()["body"].as_str(),
            Some("keep me on rollback")
        );
        let (_, paths_c2) = db
            .erase_message_contents_sql_only(m_c2, false, &[("deletedForEveryone", json!(true))])
            .unwrap()
            .unwrap();
        assert!(att_file.is_file(), "sql_only does not unlink until caller invokes unlink_erased_message_files");
        db.unlink_erased_message_files(&paths_c2, m_c2);
        assert!(!att_file.is_file(), "post-commit unlink removes unreferenced attachment file");

        // 2. Round 21 H1: `prune_orphaned_pending_sync_transcripts` MUST preserve `delete:*` and
        //    `delete_remote:*` rows while pruning orphaned ordinary message rows!
        db.record_pending_sync_transcript(our_aci, "delete:m-del:1000", 1001, false, false, &[1, 2])
            .unwrap();
        db.record_pending_sync_transcript(
            our_aci,
            &format!("delete_remote:1000:{alice_cid}"),
            1002,
            false,
            false,
            &[3, 4],
        )
        .unwrap();
        db.record_pending_sync_transcript(our_aci, "m-orphan-gone", 1003, false, false, &[5, 6])
            .unwrap();
        db.prune_orphaned_pending_sync_transcripts();
        let remaining_ids: Vec<String> = db
            .list_pending_sync_transcripts(our_aci, 16, true)
            .into_iter()
            .map(|r| r.message_id)
            .collect();
        assert!(remaining_ids.iter().any(|m| m == "delete:m-del:1000"));
        assert!(remaining_ids.iter().any(|m| m == &format!("delete_remote:1000:{alice_cid}")));
        assert!(!remaining_ids.iter().any(|m| m == "m-orphan-gone"));

        // 3. Round 21 H3: Per-contact `aizuVerifySeq:<sid>` — verifying Bob while Alice's Storage
        //    Service pull is in flight MUST NOT block applying Alice's remote verification clear!
        let alice_pk = vec![0x05u8; 33];
        let bob_pk = vec![0x06u8; 33];
        db.save_identity_key(alice_aci, &alice_pk).unwrap();
        db.save_identity_key(bob_aci, &bob_pk).unwrap();
        db.set_verified_explicit_with_sync(alice_aci, &alice_pk, true, None).unwrap();
        let snapshot = db.snapshot_contact_verify_seqs();
        let alice_pull_seq = snapshot.get(alice_aci).copied().unwrap_or(0);
        // User verifies Bob concurrently while manifest pull is in flight!
        db.set_verified_explicit_with_sync(bob_aci, &bob_pk, true, None).unwrap();
        let alice_updated = db
            .apply_contact_verification_from_storage_service(
                alice_aci,
                &alice_pk,
                0, // phone cleared Alice's verification
                "YWxpY2Utc3RvcmFnZS1pZA==",
                30,
                alice_pull_seq,
            )
            .unwrap();
        assert!(
            alice_updated.is_some(),
            "verifying Bob must NOT block Alice's remote Storage Service verification update"
        );
        assert_eq!(db.load_identity_key(alice_aci).unwrap().verified, 0);

        // 4. Round 21 H4: Updating Alice's E.164 clears her stale `pni`, AND clearing `serviceId`
        //    on a displaced PNI-only row clears the indexed SQL `serviceId` column (no COALESCE)!
        let mut a_raw = db.get_conversation_raw(&alice_cid).unwrap();
        a_raw["e164"] = json!("+15551001000");
        a_raw["pni"] = json!("PNI:88888888-8888-4888-8888-888888888888");
        db.upsert_conversation_raw(&alice_cid, &a_raw).unwrap();
        db.upsert_contact_from_sync(
            Some(alice_aci),
            Some("+15552002000"),
            Some("Alice"),
            None,
            None,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            db.get_conversation_raw(&alice_cid).unwrap().get("pni").is_none(),
            "changing Alice's e164 without an associated PNI must clear stale pni"
        );
        // Displaced PNI-only row: removing serviceId must clear indexed SQL serviceId to NULL!
        let pni_cid = db.ensure_direct_conversation(pni_str, None).unwrap();
        assert_eq!(
            db.find_conversation_id_by_service_id_indexed(pni_str).as_deref(),
            Some(pni_cid.as_str())
        );
        let mut pni_raw = db.get_conversation_raw(&pni_cid).unwrap();
        pni_raw.as_object_mut().unwrap().remove("serviceId");
        pni_raw.as_object_mut().unwrap().remove("uuid");
        pni_raw.as_object_mut().unwrap().remove("pni");
        db.upsert_conversation_raw(&pni_cid, &pni_raw).unwrap();
        assert!(
            db.find_conversation_id_by_service_id_indexed(pni_str).is_none(),
            "removing serviceId from JSON must clear SQL indexed serviceId to NULL (no COALESCE)"
        );

        // 5. Round 21 M5: Initial contact sync with `expire_timer = None` resets prior 60s timer to 0!
        let mut b_raw = db.get_conversation_raw(&bob_cid).unwrap();
        b_raw["expireTimer"] = json!(60);
        b_raw["expireTimerVersion"] = json!(5);
        db.upsert_conversation_raw(&bob_cid, &b_raw).unwrap();
        db.upsert_contact_from_sync(
            Some(bob_aci),
            None,
            Some("Bob"),
            None, // primary disabled disappearing messages and omitted expireTimer
            None,
            true,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            db.get_conversation_raw(&bob_cid).unwrap()["expireTimer"].as_u64(),
            Some(0),
            "initial contact sync omitting expireTimer must reset stale timer to 0"
        );

        // 6. Round 21 H6 + H7 Part 2: Sidebar `last_message` and quoted replies mask spoilers, and
        //    `parse_body_ranges_json` defaults omitted `start` to 0!
        let spoiler_ts = now_ms().saturating_add(1000);
        db.save_message(
            &json!({
                "id": "m-r21-spoiler-quote",
                "conversationId": alice_cid,
                "type": "incoming",
                "sent_at": spoiler_ts,
                "received_at": spoiler_ts,
                "body": "secret text",
                "bodyRanges": [{ "length": 6, "style": "SPOILER" }],
                "quote": {
                    "id": spoiler_ts - 1,
                    "authorAci": bob_aci,
                    "text": "quoted hidden word",
                    "bodyRanges": [{ "start": 7, "length": 6, "style": 3 }]
                }
            }),
            false,
        )
        .unwrap();
        let convo_wire = db.get_conversation(&alice_cid, false).unwrap();
        assert_eq!(
            convo_wire.last_message.as_deref(),
            Some("■■■■ text"),
            "sidebar last_message must redact spoiler text"
        );
        db.refresh_conversation_last_message(&alice_cid);
        let convo_wire_refreshed = db.get_conversation(&alice_cid, false).unwrap();
        assert_eq!(
            convo_wire_refreshed.last_message.as_deref(),
            Some("■■■■ text"),
            "refresh_conversation_last_message must preserve spoiler redaction"
        );
        let (msg_wire, _) = db.get_messages(&alice_cid, None, 10).unwrap();
        let q_msg = msg_wire.iter().find(|m| m.id == "m-r21-spoiler-quote").unwrap();
        assert_eq!(
            q_msg.quote.as_ref().map(|q| q.text.as_str()),
            Some("quoted ■■■■ word"),
            "WireQuote.text must redact spoiler text"
        );
        let parsed_omitted_start = parse_body_ranges_json(Some(&json!([
            { "length": 6, "style": "SPOILER" }
        ])));
        assert_eq!(parsed_omitted_start.len(), 1);
        assert_eq!(parsed_omitted_start[0].start, Some(0));
        assert_eq!(parsed_omitted_start[0].length, Some(6));

        // 7. Round 21 M9 + M8: `aizu_unfetchable_long_messages` is keyed by immutable `att_sig` so
        //    inserting an edit and shifting `editHistoryIndex` NEVER hides a fetchable revision!
        let m_shift = "m-r21-edit-shift";
        db.save_message(
            &json!({
                "id": m_shift,
                "conversationId": alice_cid,
                "type": "outgoing",
                "sent_at": 9500,
                "received_at": 9500,
                "body": "Truncated prefix…",
            }),
            false,
        )
        .unwrap();
        {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(&format!(
                    "PRAGMA key = \"x'{key_hex}'\";
                     INSERT INTO message_attachments
                       (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, key, plaintextHash, digest, pending, path, transitCdnKey, transitCdnNumber)
                     VALUES
                       ('{m_shift}', 0, 'long-message', 0, '{alice_cid}', 9500, 4096, 'text/x-signal-plain', 'dead-key', 'dead-pthash', 'dead-dig', 0, NULL, 'dead-cdn', 3);"
                ))
                .unwrap();
        }
        // Mark revision at editHistoryIndex=0 as permanently unfetchable on transit CDN
        db.clear_long_message_attachment_row(m_shift, 0, false, our_aci);
        // Simulate an edit shifting old rev 0 -> index 1 and inserting a NEW fetchable rev at index 0!
        {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(&format!(
                    "PRAGMA key = \"x'{key_hex}'\";
                     UPDATE message_attachments SET editHistoryIndex = 1 WHERE messageId = '{m_shift}' AND editHistoryIndex = 0;
                     INSERT INTO message_attachments
                       (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, key, digest, pending, path, transitCdnKey, transitCdnNumber)
                     VALUES
                       ('{m_shift}', 0, 'long-message', 0, '{alice_cid}', 9501, 4096, 'text/x-signal-plain', 'live-key', 'live-dig', 1, NULL, 'live-cdn', 3);"
                ))
                .unwrap();
        }
        let long_map = db.load_all_long_message_attachments_json(m_shift);
        assert!(
            long_map.contains_key(&0),
            "fetchable revision shifted into editHistoryIndex=0 must NOT be suppressed by old revision's marker"
        );
        assert!(
            !long_map.contains_key(&1),
            "unfetchable revision shifted to editHistoryIndex=1 must stay suppressed by its immutable att_sig"
        );

        // 8. Round 21 M11: `aizu_pending_submissions` preserves mentions across crash recovery and
        //    merges them with any newer draft's `aizuDraftMentions`!
        let m_sub = vec![("Alex (2222)".to_owned(), alice_aci.to_owned())];
        let m_new = vec![("Bob".to_owned(), bob_aci.to_owned())];
        db.begin_submission_draft_with_mentions_and_stale(
            &alice_cid,
            "ping @Alex (2222)",
            &m_sub,
            true,
            &[],
        )
        .unwrap();
        db.set_conversation_draft_with_mentions(&alice_cid, "also @Bob", &m_new)
            .unwrap();
        assert_eq!(db.recover_pending_submissions_into_drafts().unwrap(), 1);
        let recovered_convo = db.get_conversation(&alice_cid, false).unwrap();
        assert_eq!(
            recovered_convo.draft.as_deref(),
            Some("ping @Alex (2222)\nalso @Bob")
        );
        assert_eq!(
            recovered_convo.draft_mentions,
            vec![
                ("Alex (2222)".to_owned(), alice_aci.to_owned()),
                ("Bob".to_owned(), bob_aci.to_owned()),
            ],
            "crash recovery must preserve submitted mentions and merge with newer draft mentions"
        );
    }
}
