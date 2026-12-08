//! Pure-Rust Signal core for Aizu backed by `signalapp/libsignal` (`v0.108.0`)
//! and `rusqlite` (system `libsqlcipher`) — zero Node.js, zero V8, zero Electron.

pub mod call;
pub mod crypto;
pub mod db;
pub mod fts;
pub mod net;
pub mod proto;
pub mod provisioning;
pub mod rich_text;
pub mod store;
pub mod voice_note;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aizu_keyring::os_crypt::SecretHexKey;
use aizu_protocol::{
    CoreError, CoreEvent, CoreMetrics, InitResult, MediaDeviceKind, MediaDevicesSnapshot,
    MediaGalleryItem, ResolvedMedia, VoicePlaybackState, VoiceRecordingState, WireCallState,
    WireConversation, WireDraftAttachment, WireDraftVoiceNote, WireLinkingState, WireMessage,
    WireSafetyNumber, WireSearchResult,
};
use libsignal_core::ServiceId;
use serde_json::Value;
use tempfile::TempDir;

use crate::crypto::{read_local_attachment, safe_join_inside};
use crate::db::{SignalDb, core_err};
use crate::net::{EventCallback, SignalNet};
use crate::store::SignalDbStore;
pub use crate::voice_note::TakenVoiceRecording;
use crate::voice_note::{EncodedVoiceNote, VoiceNoteManager};

/// Session-bound handle returned by `NativeCore::take_voice_recording` that retains its session
/// `Arc`s and in-flight finish guard so `finish_taken_voice_recording_and_send` can ALWAYS encode
/// and durably commit to `aizu_draft_voice_notes` even if `NativeCore::shutdown()` runs concurrently!
pub struct TakenVoiceNote {
    taken: TakenVoiceRecording,
    voice_notes: Arc<VoiceNoteManager>,
    net: Arc<SignalNet>,
    db: Arc<Mutex<SignalDb>>,
    temp_dir: PathBuf,
}

/// Attachment item submitted from the UI composer: either an on-disk file path or a durable
/// SQLCipher-backed recovered voice note (`aizu_draft_voice_notes`) that preserves Signal's
/// `VOICE_MESSAGE` flag and duration across retries and app restarts.
#[derive(Clone, Debug)]
pub enum ComposerAttachment {
    FilePath(PathBuf),
    DraftVoiceNote { draft_id: String, duration_ms: u64 },
    DraftAttachment { draft_id: String, file_name: String, content_type: String },
}

const AIZU_SIGNAL_VERSION: &str = "8.37.0-rust";

struct ActiveSession {
    db: Arc<Mutex<SignalDb>>,
    net: Arc<SignalNet>,
    voice_notes: Arc<VoiceNoteManager>,
    temp_media: TempDir,
    /// Exclusive `flock` lock file inside `temp_media` held for the lifetime of this session so
    /// a future writable startup can safely sweep stale `aizu-media-*` directories left behind
    /// after `SIGKILL`/crash without ever disturbing another running Aizu instance!
    _temp_media_lock: Option<fs::File>,
}

/// In-process pure-Rust Signal core engine (owns a compact 2-thread Tokio runtime,
/// SQLCipher connection, and `libsignal-net` WebSocket client).
#[derive(Clone)]
pub struct NativeCore {
    rt: Arc<tokio::runtime::Runtime>,
    started_at: Instant,
    on_event: EventCallback,
    session: Arc<Mutex<Option<ActiveSession>>>,
}

impl std::fmt::Debug for NativeCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.session.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("NativeCore")
            .field("active", &active)
            .finish_non_exhaustive()
    }
}

impl NativeCore {
    /// Start the compact in-process Tokio runtime (2 worker threads, tiny RAM footprint).
    pub fn spawn(on_event: impl Fn(CoreEvent) + Send + Sync + 'static) -> Result<Self, CoreError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("aizu-signal")
            .enable_all()
            .build()
            .map_err(|e| core_err(format!("tokio runtime: {e}")))?;

        Ok(Self {
            rt: Arc::new(rt),
            started_at: Instant::now(),
            on_event: Arc::new(on_event),
            session: Arc::new(Mutex::new(None)),
        })
    }

    pub fn init(
        &self,
        profile_dir: &Path,
        key: &SecretHexKey,
        offline_only: bool,
    ) -> Result<InitResult, CoreError> {
        self.init_with_mode(profile_dir, key, offline_only, false)
    }

    /// Initialize strictly read-only (`SQLITE_OPEN_READ_ONLY`, no profile writer lock, no startup
    /// DB mutations, no production receive/sweeper loop) — used by `--verify-core`.
    pub fn init_read_only(
        &self,
        profile_dir: &Path,
        key: &SecretHexKey,
    ) -> Result<InitResult, CoreError> {
        self.init_with_mode(profile_dir, key, true, true)
    }

    fn init_with_mode(
        &self,
        profile_dir: &Path,
        key: &SecretHexKey,
        offline_only: bool,
        read_only: bool,
    ) -> Result<InitResult, CoreError> {
        let db = if read_only {
            SignalDb::open_read_only(profile_dir, key)?
        } else {
            let db = SignalDb::open(profile_dir, key)?;
            // Immediately sweep expired disappearing messages and aged (>30d) unopened view-once
            // messages on EVERY writable open — including `--offline` mode — so expired secrets
            // are never shown in writable offline sessions!
            let now = crate::db::now_ms();
            let _ = db.purge_expired_messages(now);
            let _ = db.purge_aged_view_once_messages(now);
            if !offline_only
                && let Ok(n) = db.mark_interrupted_sending_messages_as_failed(0)
                && n > 0
            {
                log::warn!("Recovered {n} interrupted outgoing message(s) stuck in Sending -> Retry");
            }
            db
        };
        let creds = db.account_credentials();
        let linked = creds.is_some();
        let convos = db.list_conversations()?;
        let self_aci = creds.as_ref().map(|c| c.aci.clone());
        let self_convo = convos.iter().find(|c| c.is_note_to_self);
        let self_id = self_convo.map(|c| c.id.clone());
        let self_title = self_convo.map(|c| c.title.clone());

        // Create private temp media dir BEFORE spawning background tasks so an early temp-dir
        // failure cannot leak orphaned sweeper / receive-loop tasks holding the profile lock!
        // On writable opens, also sweep stale `aizu-media-*` directories whose owner crashed/SIGKILLed.
        let (temp_media, temp_media_lock) = {
            let temp_root = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            if !read_only {
                sweep_stale_temp_media_dirs(&temp_root);
            }
            let mut b = tempfile::Builder::new();
            b.prefix("aizu-media-");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                b.permissions(fs::Permissions::from_mode(0o700));
            }
            let dir = b
                .tempdir_in(&temp_root)
                .map_err(|e| core_err(format!("create temp media dir: {e}")))?;
            let lock_file = acquire_temp_media_lock(dir.path());
            (dir, lock_file)
        };
        let mut db = db;
        db.set_temp_attachment_dir(temp_media.path().to_path_buf());

        let db_arc = Arc::new(Mutex::new(db));
        let net = SignalNet::new(Arc::clone(&db_arc), creds.clone(), Arc::clone(&self.on_event));
        let voice_notes = Arc::new(VoiceNoteManager::new(Arc::clone(&self.on_event)));
        net.attach_voice_notes(Arc::clone(&voice_notes));

        // Always start local disappearing-message & 30-day view-once sweepers on writable opens
        // (even in `--offline` mode!), and start the network receive loop when online.
        if !read_only {
            net.start_expiry_sweeper(self.rt.handle());
            if !offline_only {
                net.start_receive_loop(self.rt.handle());
            }
        }

        let socket_status = net.current_socket_status();
        let mut guard = self.session.lock().map_err(|_| core_err("session lock poisoned".into()))?;
        *guard = Some(ActiveSession {
            db: db_arc,
            net,
            voice_notes,
            temp_media,
            _temp_media_lock: temp_media_lock,
        });

        Ok(InitResult {
            status: if linked { "linked" } else { "unlinked" }.into(),
            signal_version: AIZU_SIGNAL_VERSION.into(),
            self_id,
            self_aci,
            self_title,
            conversation_count: convos.len(),
            socket_status,
        })
    }

    fn with_db<T>(&self, f: impl FnOnce(&SignalDb) -> Result<T, CoreError>) -> Result<T, CoreError> {
        let db_arc = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            Arc::clone(&guard.as_ref().ok_or(CoreError::Disconnected)?.db)
        };
        let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
        f(&db)
    }

    fn net(&self) -> Result<Arc<SignalNet>, CoreError> {
        let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
        Ok(Arc::clone(&guard.as_ref().ok_or(CoreError::Disconnected)?.net))
    }

    pub fn list_conversations(&self) -> Result<Vec<WireConversation>, CoreError> {
        self.with_db(|db| db.list_conversations())
    }

    pub fn get_conversation(&self, id: &str) -> Result<WireConversation, CoreError> {
        self.with_db(|db| db.get_conversation(id, true))
    }

    pub fn get_messages(
        &self,
        conversation_id: &str,
        before_timestamp: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<WireMessage>, bool), CoreError> {
        self.with_db(|db| db.get_messages(conversation_id, before_timestamp, limit))
    }

    pub fn get_messages_before_cursor(
        &self,
        conversation_id: &str,
        before_timestamp: Option<u64>,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<WireMessage>, bool), CoreError> {
        self.with_db(|db| db.get_messages_before_cursor(conversation_id, before_timestamp, before_id, limit))
    }

    pub fn send_message(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachment_paths: &[PathBuf],
    ) -> Result<Option<WireMessage>, CoreError> {
        self.send_message_with_mentions(conversation_id, body, quote_message_id, attachment_paths, &[])
    }

    pub fn send_message_with_mentions(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachment_paths: &[PathBuf],
        mentions: &[(String, String)],
    ) -> Result<Option<WireMessage>, CoreError> {
        let op_epoch = self.current_account_epoch();
        let items: Vec<ComposerAttachment> = attachment_paths
            .iter()
            .cloned()
            .map(ComposerAttachment::FilePath)
            .collect();
        self.send_message_with_options_for_epoch(
            op_epoch,
            conversation_id,
            body,
            quote_message_id,
            &items,
            mentions,
            None,
        )
    }

    pub fn acquire_local_submit_guard(&self) -> Result<net::LocalSubmitGuard, CoreError> {
        Ok(self.net()?.acquire_local_submit_guard())
    }

    pub fn ack_failed_local_submit(&self, id: u64) {
        if let Ok(net) = self.net() {
            net.ack_failed_local_submit(id);
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.voice_notes.is_shutting_down()))
            .unwrap_or(true)
    }

    /// Pass 1 (100% local disk + SQLCipher, ZERO network I/O): stage attachments into
    /// `attachments.noindex` and commit the outgoing `messages` row + delete `submission_id` &
    /// `draft_voice_note_id` atomically so clean close never loses submitted clipboard images!
    #[allow(clippy::too_many_arguments)]
    pub fn persist_message_locally_for_epoch(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachments: &[ComposerAttachment],
        mentions: &[(String, String)],
        submission_id: Option<&str>,
    ) -> Result<net::PersistedOutgoingMessage, CoreError> {
        let (net, db_arc, temp_dir) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (
                Arc::clone(&sess.net),
                Arc::clone(&sess.db),
                sess.temp_media.path().to_path_buf(),
            )
        };
        if net.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before sending message".into()));
        }
        let cid = conversation_id.to_owned();
        let body = body.to_owned();
        let quote = quote_message_id.map(ToOwned::to_owned);
        let mut atts: Vec<crate::net::OutboundAttachment> = Vec::with_capacity(attachments.len());
        let mut temp_files_to_unlink: Vec<PathBuf> = Vec::new();
        for item in attachments {
            match item {
                ComposerAttachment::FilePath(p) => {
                    atts.push(crate::net::OutboundAttachment {
                        path: p.to_string_lossy().into_owned(),
                        file_name: None,
                        content_type: None,
                        is_voice_note: false,
                        voice_duration_ms: None,
                        draft_voice_note_id: None,
                        draft_attachment_id: None,
                    });
                }
                ComposerAttachment::DraftVoiceNote { draft_id, duration_ms } => {
                    let loaded = {
                        let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
                        if net.current_account_epoch() != op_epoch {
                            for p in &temp_files_to_unlink {
                                let _ = fs::remove_file(p);
                            }
                            return Err(core_err("Account changed before sending voice note".into()));
                        }
                        db.load_draft_voice_note_bytes(draft_id)?
                    };
                    let Some((_orig_cid, stored_dur, ogg_bytes)) = loaded else {
                        for p in &temp_files_to_unlink {
                            let _ = fs::remove_file(p);
                        }
                        return Err(core_err("Saved voice note draft is no longer available".into()));
                    };
                    let tmp_path = temp_dir.join(format!(
                        "draft-vn-{}-{}.ogg",
                        crate::db::now_ms(),
                        uuid::Uuid::new_v4()
                    ));
                    if let Err(e) = fs::write(&tmp_path, &ogg_bytes) {
                        let _ = fs::remove_file(&tmp_path);
                        for p in &temp_files_to_unlink {
                            let _ = fs::remove_file(p);
                        }
                        return Err(core_err(format!("stage draft voice note: {e}")));
                    }
                    temp_files_to_unlink.push(tmp_path.clone());
                    let eff_dur = if stored_dur > 0 { stored_dur } else { *duration_ms };
                    atts.push(crate::net::OutboundAttachment {
                        path: tmp_path.to_string_lossy().into_owned(),
                        file_name: None,
                        content_type: Some("audio/ogg; codecs=opus".into()),
                        is_voice_note: true,
                        voice_duration_ms: Some(eff_dur),
                        draft_voice_note_id: Some(draft_id.clone()),
                        draft_attachment_id: None,
                    });
                }
                ComposerAttachment::DraftAttachment {
                    draft_id,
                    file_name,
                    content_type,
                } => {
                    let loaded = {
                        let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
                        if net.current_account_epoch() != op_epoch {
                            for p in &temp_files_to_unlink {
                                let _ = fs::remove_file(p);
                            }
                            return Err(core_err("Account changed before sending draft attachment".into()));
                        }
                        db.load_draft_attachment_bytes(draft_id)?
                    };
                    let Some((_orig_cid, stored_name, stored_ct, raw_bytes)) = loaded else {
                        for p in &temp_files_to_unlink {
                            let _ = fs::remove_file(p);
                        }
                        return Err(core_err("Saved draft attachment is no longer available".into()));
                    };
                    let eff_name = if stored_name.is_empty() {
                        file_name.clone()
                    } else {
                        stored_name
                    };
                    let eff_ct = if stored_ct.is_empty() {
                        content_type.clone()
                    } else {
                        stored_ct
                    };
                    let ext = Path::new(&eff_name)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("bin");
                    let tmp_path = temp_dir.join(format!(
                        "draft-att-{}-{}.{ext}",
                        crate::db::now_ms(),
                        uuid::Uuid::new_v4()
                    ));
                    if let Err(e) = fs::write(&tmp_path, &raw_bytes) {
                        let _ = fs::remove_file(&tmp_path);
                        for p in &temp_files_to_unlink {
                            let _ = fs::remove_file(p);
                        }
                        return Err(core_err(format!("stage draft attachment: {e}")));
                    }
                    temp_files_to_unlink.push(tmp_path.clone());
                    atts.push(crate::net::OutboundAttachment {
                        path: tmp_path.to_string_lossy().into_owned(),
                        file_name: Some(eff_name),
                        content_type: Some(eff_ct),
                        is_voice_note: false,
                        voice_duration_ms: None,
                        draft_voice_note_id: None,
                        draft_attachment_id: Some(draft_id.clone()),
                    });
                }
            }
        }
        let is_pure_voice_note = body.trim().is_empty()
            && atts.len() == 1
            && atts[0].is_voice_note;
        let top_voice_dur = is_pure_voice_note.then(|| atts[0].voice_duration_ms).flatten();
        let mentions = mentions.to_vec();
        let sub_id = submission_id.map(ToOwned::to_owned);
        let res = self.rt.block_on(async move {
            net.persist_outgoing_message_locally(
                &cid,
                &body,
                quote.as_deref(),
                &atts,
                &mentions,
                None,
                is_pure_voice_note,
                top_voice_dur,
                Some(op_epoch),
                sub_id.as_deref(),
            )
            .await
        });
        for p in temp_files_to_unlink {
            let _ = fs::remove_file(p);
        }
        res
    }

    /// Pass 2 (network I/O): upload locally persisted attachments to CDN & send over WebSocket.
    pub fn transmit_persisted_message(
        &self,
        persisted: net::PersistedOutgoingMessage,
    ) -> Result<Option<WireMessage>, CoreError> {
        let net = self.net()?;
        self.rt
            .block_on(async move { net.transmit_persisted_outgoing_message(persisted).await })
    }

    pub fn mark_persisted_message_interrupted(&self, persisted: net::PersistedOutgoingMessage) {
        if let Ok(net) = self.net() {
            net.mark_persisted_message_interrupted(persisted);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_message_with_options_for_epoch(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachments: &[ComposerAttachment],
        mentions: &[(String, String)],
        submission_id: Option<&str>,
    ) -> Result<Option<WireMessage>, CoreError> {
        let persisted = self.persist_message_locally_for_epoch(
            op_epoch,
            conversation_id,
            body,
            quote_message_id,
            attachments,
            mentions,
            submission_id,
        )?;
        self.transmit_persisted_message(persisted)
    }

    /// Durably record an isolated per-submission caption + selected mention mappings in
    /// `aizu_pending_submissions` (and optionally clear `conversations.json["draft"]` + delete any
    /// `stale_submission_ids` from prior failed restores) in ONE atomic SQLCipher savepoint BEFORE
    /// clearing the composer (Round 21 M11)!
    pub fn begin_submission_draft_with_mentions_and_stale(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        mentions: &[(String, String)],
        clear_convo_draft: bool,
        stale_submission_ids: &[String],
    ) -> Result<Option<String>, CoreError> {
        let (db_arc, net) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.db), Arc::clone(&sess.net))
        };
        let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
        if net.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before recording submission draft".into()));
        }
        db.begin_submission_draft_with_mentions_and_stale(
            conversation_id,
            body,
            mentions,
            clear_convo_draft,
            stale_submission_ids,
        )
    }

    pub fn begin_submission_draft_with_stale(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        clear_convo_draft: bool,
        stale_submission_ids: &[String],
    ) -> Result<Option<String>, CoreError> {
        self.begin_submission_draft_with_mentions_and_stale(
            op_epoch,
            conversation_id,
            body,
            &[],
            clear_convo_draft,
            stale_submission_ids,
        )
    }

    pub fn begin_submission_draft(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        clear_convo_draft: bool,
    ) -> Result<Option<String>, CoreError> {
        self.begin_submission_draft_with_stale(op_epoch, conversation_id, body, clear_convo_draft, &[])
    }

    /// Atomically persist `draft_text` + `mentions` into `conversations.json` AND delete all
    /// `submission_ids` from `aizu_pending_submissions` in ONE SQLCipher savepoint!
    pub fn set_conversation_draft_and_delete_submissions(
        &self,
        conversation_id: &str,
        draft_text: &str,
        mentions: &[(String, String)],
        submission_ids: &[String],
    ) -> Result<Option<u64>, CoreError> {
        self.with_db(|db| {
            db.set_conversation_draft_with_mentions_and_delete_submissions(
                conversation_id,
                draft_text,
                mentions,
                submission_ids,
            )
        })
    }

    pub fn delete_pending_submission(&self, submission_id: &str) {
        let _ = self.with_db(|db| {
            db.delete_pending_submission(submission_id);
            Ok(())
        });
    }

    pub fn list_draft_voice_notes(&self) -> Result<Vec<WireDraftVoiceNote>, CoreError> {
        self.with_db(|db| Ok(db.list_draft_voice_notes()))
    }

    pub fn delete_draft_voice_note(&self, draft_id: &str) {
        let _ = self.with_db(|db| {
            db.delete_draft_voice_note(draft_id);
            Ok(())
        });
    }

    /// Persist a temporary attachment file (e.g. clipboard image) into SQLCipher
    /// (`aizu_draft_attachments`) so clean exit never discards unsent clipboard images!
    pub fn save_draft_attachment_from_path(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        file_path: &Path,
        file_name: &str,
        content_type: &str,
    ) -> Result<WireDraftAttachment, CoreError> {
        let bytes = fs::read(file_path)
            .map_err(|e| core_err(format!("read temp attachment before saving draft: {e}")))?;
        let (db_arc, net) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.db), Arc::clone(&sess.net))
        };
        let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
        if net.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before saving draft attachment".into()));
        }
        let owner = db
            .our_aci()
            .ok_or_else(|| core_err("Not linked (missing local ACI)".into()))?;
        db.save_draft_attachment(&owner, conversation_id, file_name, content_type, &bytes)
    }

    pub fn list_draft_attachments(&self) -> Result<Vec<WireDraftAttachment>, CoreError> {
        self.with_db(|db| Ok(db.list_draft_attachments()))
    }

    pub fn delete_draft_attachment(&self, draft_id: &str) {
        let _ = self.with_db(|db| {
            db.delete_draft_attachment(draft_id);
            Ok(())
        });
    }

    pub fn set_expire_timer(
        &self,
        conversation_id: &str,
        expire_seconds: u32,
    ) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        self.rt
            .block_on(async move { net.set_expire_timer(&cid, expire_seconds).await })
    }

    pub fn start_dm_conversation(&self, query: &str) -> Result<WireConversation, CoreError> {
        let op_epoch = self.current_account_epoch();
        self.start_dm_conversation_for_epoch(op_epoch, query)
    }

    pub fn start_dm_conversation_for_epoch(
        &self,
        op_epoch: u64,
        query: &str,
    ) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let q = query.to_owned();
        self.rt
            .block_on(async move { net.start_dm_conversation_for_epoch(Some(op_epoch), &q).await })
    }

    pub fn create_group_conversation(
        &self,
        title: &str,
        member_conversation_ids: &[String],
    ) -> Result<WireConversation, CoreError> {
        let op_epoch = self.current_account_epoch();
        self.create_group_conversation_for_epoch(op_epoch, title, member_conversation_ids)
    }

    pub fn create_group_conversation_for_epoch(
        &self,
        op_epoch: u64,
        title: &str,
        member_conversation_ids: &[String],
    ) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let t = title.to_owned();
        let members = member_conversation_ids.to_vec();
        self.rt.block_on(async move {
            net.create_group_conversation_for_epoch(Some(op_epoch), &t, &members)
                .await
        })
    }

    pub fn update_group_name(
        &self,
        conversation_id: &str,
        title: &str,
    ) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        let t = title.to_owned();
        self.rt
            .block_on(async move { net.update_group_name(&cid, &t).await })
    }

    pub fn leave_group(&self, conversation_id: &str) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        self.rt.block_on(async move { net.leave_group(&cid).await })
    }

    pub fn respond_message_request(
        &self,
        conversation_id: &str,
        action: &str,
    ) -> Result<WireConversation, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        let act = action.to_owned();
        self.rt
            .block_on(async move { net.respond_message_request(&cid, &act).await })
    }

    pub fn forward_message(
        &self,
        source_message_id: &str,
        target_conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        let net = self.net()?;
        let src = source_message_id.to_owned();
        let dst = target_conversation_id.to_owned();
        self.rt
            .block_on(async move { net.forward_message(&src, &dst).await })
    }

    pub fn current_account_epoch(&self) -> u64 {
        self.session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.net.current_account_epoch()))
            .unwrap_or(0)
    }

    pub fn next_voice_recording_id(&self) -> u64 {
        self.session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.voice_notes.allocate_recording_id()))
            .unwrap_or(0)
    }

    pub fn start_voice_recording(&self, conversation_id: &str) -> Result<VoiceRecordingState, CoreError> {
        let op_epoch = self.current_account_epoch();
        let rec_id = self.next_voice_recording_id();
        self.start_voice_recording_for_epoch(op_epoch, rec_id, conversation_id)
    }

    pub fn start_voice_recording_for_epoch(
        &self,
        op_epoch: u64,
        recording_id: u64,
        conversation_id: &str,
    ) -> Result<VoiceRecordingState, CoreError> {
        let (vn, input_dev, db_arc) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (
                Arc::clone(&sess.voice_notes),
                sess.net.calls().selected_devices().audio_input,
                Arc::clone(&sess.db),
            )
        };
        vn.start_recording(input_dev.as_deref(), op_epoch, recording_id, conversation_id, db_arc)
    }

    /// Synchronously detach the matching active recorder on the UI thread BEFORE clearing the UI
    /// recording controls, guaranteeing that starting a second voice note can NEVER destroy the one
    /// just submitted and clean app shutdown waits for encoding + durable SQLCipher persistence!
    pub fn take_voice_recording(
        &self,
        expected_recording_id: Option<u64>,
        conversation_id: &str,
    ) -> Result<TakenVoiceNote, CoreError> {
        let (vn, net, db, temp_dir) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (
                Arc::clone(&sess.voice_notes),
                Arc::clone(&sess.net),
                Arc::clone(&sess.db),
                sess.temp_media.path().to_path_buf(),
            )
        };
        let taken = vn.take_recording(expected_recording_id, conversation_id)?;
        Ok(TakenVoiceNote {
            taken,
            voice_notes: vn,
            net,
            db,
            temp_dir,
        })
    }

    pub fn finish_voice_recording_and_send(
        &self,
        conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        let op_epoch = self.current_account_epoch();
        let taken = self.take_voice_recording(None, conversation_id)?;
        self.finish_taken_voice_recording_and_send(op_epoch, taken)
            .map_err(|(msg, _)| core_err(msg))
    }

    /// Encode and send a synchronously taken `TakenVoiceNote`.
    /// ALWAYS persists the encoded Ogg Opus bytes durably into SQLCipher (`aizu_draft_voice_notes`)
    /// BEFORE releasing the shutdown finish guard or attempting network upload — so clean app close
    /// during Opus encoding, crashes, PipeWire interruptions, or pre-persist send failures NEVER
    /// lose the recording! The draft row is then atomically deleted inside `aizu_persist_outgoing_atomic`
    /// when `save_message` commits!
    pub fn finish_taken_voice_recording_and_send(
        &self,
        op_epoch: u64,
        taken_note: TakenVoiceNote,
    ) -> Result<Option<WireMessage>, (String, Option<WireDraftVoiceNote>)> {
        let TakenVoiceNote {
            mut taken,
            voice_notes: vn,
            net,
            db: db_arc,
            temp_dir,
        } = taken_note;
        // Keep the finish guard alive across BOTH Opus encoding AND durable SQLCipher draft
        // persistence so `NativeCore::shutdown()` never tears down the epoch/DB mid-encode!
        let finish_guard = taken.take_finish_guard();
        let cid = taken.conversation_id().to_owned();
        // Use the owner ACI captured at `start_recording` time (Round 21 C1) rather than reading
        // `db.our_aci()` lazily here, so a finish worker waking after an account switch NEVER
        // attributes Account A's voice note to Account B!
        let recording_owner_aci = taken.owner_aci().map(ToOwned::to_owned);
        let is_same_owner_still_active = || -> bool {
            let Some(ref expected) = recording_owner_aci else {
                return false;
            };
            db_arc
                .lock()
                .ok()
                .and_then(|db| db.our_aci())
                .is_some_and(|cur| cur.eq_ignore_ascii_case(expected))
        };
        let persist_durable_draft =
            |ogg_bytes: &[u8], duration_ms: u64| -> Result<WireDraftVoiceNote, String> {
                let db = db_arc.lock().map_err(|_| "db poisoned".to_owned())?;
                if net.current_account_epoch() != op_epoch {
                    return Err("Account switched before saving voice note draft".to_owned());
                }
                let owner = db
                    .our_aci()
                    .ok_or_else(|| "Not linked (missing local ACI)".to_owned())?;
                if let Some(ref expected) = recording_owner_aci
                    && !owner.eq_ignore_ascii_case(expected)
                {
                    return Err("Account switched before saving voice note draft".to_owned());
                }
                db.save_draft_voice_note(&owner, &cid, duration_ms, ogg_bytes)
                    .map_err(|e| e.to_string())
            };
        if net.current_account_epoch() != op_epoch && !is_same_owner_still_active() {
            drop(finish_guard);
            return Err(("Account switched before finishing voice recording".into(), None));
        }
        let (ogg_bytes, duration_ms) = match vn
            .encode_taken_recording(taken)
            .map_err(|e| (e.to_string(), None))?
        {
            EncodedVoiceNote::Complete { ogg_bytes, duration_ms, .. } => (ogg_bytes, duration_ms),
            EncodedVoiceNote::Interrupted { ogg_bytes, duration_ms, error, .. } => {
                let draft_res = persist_durable_draft(&ogg_bytes, duration_ms);
                if let Err(ref db_err) = draft_res
                    && (net.current_account_epoch() == op_epoch || is_same_owner_still_active())
                    && let Some(owner_aci) = recording_owner_aci.clone()
                {
                    let uid = vn.allocate_recording_id();
                    vn.retain_unsaved_recording(crate::voice_note::UnsavedVoiceRecording {
                        id: uid,
                        op_epoch,
                        owner_aci,
                        conversation_id: cid.clone(),
                        duration_ms,
                        ogg_bytes,
                        last_error: db_err.clone(),
                    });
                }
                drop(finish_guard);
                let (msg, draft) = match draft_res {
                    Ok(d) => (
                        format!("{error} — captured audio saved as draft voice note"),
                        Some(d),
                    ),
                    Err(db_err) => (
                        format!("{error} (failed to save draft voice note: {db_err})"),
                        None,
                    ),
                };
                return Err((msg, draft));
            }
            EncodedVoiceNote::AlreadyRecovered => {
                drop(finish_guard);
                return Ok(None);
            }
        };

        // Durably persist into `aizu_draft_voice_notes` FIRST while `finish_guard` keeps the
        // account epoch & SQLCipher handle open! If persistence fails (e.g. full disk), retain the
        // encoded Ogg bytes in `vn.unsaved_recordings` BEFORE releasing `finish_guard` and stop
        // immediately so `prepare_clean_shutdown` vetoes closing (and retries saving once disk
        // space is freed) without racing a duplicate send attempt!
        let durable_draft = match persist_durable_draft(&ogg_bytes, duration_ms) {
            Ok(d) => {
                drop(finish_guard);
                d
            }
            Err(db_err) => {
                if (net.current_account_epoch() == op_epoch || is_same_owner_still_active())
                    && let Some(owner_aci) = recording_owner_aci.clone()
                {
                    let uid = vn.allocate_recording_id();
                    vn.retain_unsaved_recording(crate::voice_note::UnsavedVoiceRecording {
                        id: uid,
                        op_epoch,
                        owner_aci,
                        conversation_id: cid.clone(),
                        duration_ms,
                        ogg_bytes,
                        last_error: db_err.clone(),
                    });
                }
                drop(finish_guard);
                log::error!("Failed to persist voice note draft before send: {db_err}");
                return Err((
                    format!(
                        "Unable to save voice note ({db_err}) — recording retained in memory; free disk space before closing."
                    ),
                    None,
                ));
            }
        };

        // If the app is closing cleanly, the voice note is now durably persisted in SQLCipher and
        // will automatically recover into the composer on next launch!
        if vn.is_shutting_down() {
            return Ok(None);
        }

        // Write temporary plaintext Ogg under `db_arc.lock()` fenced on `op_epoch` so an account
        // switch cannot recreate Account A media after wipe, then unlink unconditionally below.
        let ogg_path = {
            let _db_guard = db_arc
                .lock()
                .map_err(|_| ("db poisoned during voice note staging".to_owned(), Some(durable_draft.clone())))?;
            if net.current_account_epoch() != op_epoch {
                return Err(("Account switched during voice note encoding".into(), None));
            }
            let _ = fs::create_dir_all(&temp_dir);
            let p = temp_dir.join(format!(
                "voice-note-{}-{}.ogg",
                crate::db::now_ms(),
                uuid::Uuid::new_v4()
            ));
            if let Err(e) = fs::write(&p, &ogg_bytes) {
                let _ = fs::remove_file(&p);
                return Err((format!("write voice note: {e}"), Some(durable_draft)));
            }
            p
        };

        let att = crate::net::OutboundAttachment {
            path: ogg_path.to_string_lossy().into_owned(),
            file_name: None,
            content_type: Some("audio/ogg; codecs=opus".into()),
            is_voice_note: true,
            voice_duration_ms: Some(duration_ms),
            draft_voice_note_id: Some(durable_draft.id.clone()),
            draft_attachment_id: None,
        };
        let cid_send = cid.clone();
        let net_for_send = Arc::clone(&net);
        let res = self.rt.block_on(async move {
            net_for_send
                .send_text_message_with_options(
                    &cid_send,
                    "",
                    None,
                    &[att],
                    &[],
                    None,
                    true,
                    Some(duration_ms),
                    Some(op_epoch),
                    None,
                )
                .await
        });
        let _ = fs::remove_file(&ogg_path);
        match res {
            Ok(w) => Ok(w),
            Err(e) => {
                let draft = (net.current_account_epoch() == op_epoch).then_some(durable_draft);
                Err((e.to_string(), draft))
            }
        }
    }

    pub fn cancel_voice_recording(&self) {
        if let Ok(g) = self.session.lock()
            && let Some(sess) = g.as_ref()
        {
            sess.voice_notes.cancel_recording();
        }
    }

    pub fn cancel_voice_recording_for_id(&self, recording_id: u64) {
        if let Ok(g) = self.session.lock()
            && let Some(sess) = g.as_ref()
        {
            sess.voice_notes.cancel_recording_for_id(recording_id);
        }
    }

    pub fn toggle_voice_playback(
        &self,
        message_id: &str,
        attachment_index: usize,
    ) -> Result<VoicePlaybackState, CoreError> {
        let op_epoch = self.current_account_epoch();
        self.toggle_voice_playback_for_epoch(message_id, attachment_index, op_epoch)
    }

    pub fn toggle_voice_playback_for_epoch(
        &self,
        message_id: &str,
        attachment_index: usize,
        op_epoch: u64,
    ) -> Result<VoicePlaybackState, CoreError> {
        let resolved = self.resolve_attachment(message_id, attachment_index, false)?;
        let path_str = resolved
            .path
            .ok_or_else(|| core_err("Voice note attachment not available locally".into()))?;
        let (vn, out_dev) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.voice_notes), sess.net.calls().selected_devices().audio_output)
        };
        vn.toggle_playback(
            message_id,
            attachment_index,
            Path::new(&path_str),
            out_dev.as_deref(),
            op_epoch,
        )
    }

    pub fn stop_voice_playback(&self) {
        if let Ok(g) = self.session.lock()
            && let Some(sess) = g.as_ref()
        {
            sess.voice_notes.stop_playback();
        }
    }

    pub fn edit_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        body: &str,
    ) -> Result<Option<String>, CoreError> {
        self.edit_message_with_mentions(conversation_id, message_id, body, &[], None)
    }

    pub fn edit_message_with_mentions(
        &self,
        conversation_id: &str,
        message_id: &str,
        body: &str,
        mentions: &[(String, String)],
        expected_base_ts: Option<u64>,
    ) -> Result<Option<String>, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        let mid = message_id.to_owned();
        let body = body.to_owned();
        let mentions = mentions.to_vec();
        self.rt.block_on(async move {
            net.send_edit_with_mentions(&cid, &mid, &body, &mentions, expected_base_ts)
                .await
        })
    }

    pub fn delete_message(&self, message_id: &str, for_everyone: bool) -> Result<(), CoreError> {
        let net = self.net()?;
        let mid = message_id.to_owned();
        self.rt.block_on(async move { net.delete_message(&mid, for_everyone).await })
    }

    pub fn send_reaction(&self, message_id: &str, emoji: &str, remove: bool) -> Result<(), CoreError> {
        let net = self.net()?;
        let mid = message_id.to_owned();
        let emoji = emoji.to_owned();
        self.rt.block_on(async move { net.send_reaction(&mid, &emoji, remove).await })
    }

    pub fn mark_read(&self, conversation_id: &str) -> Result<(), CoreError> {
        let (newly_read, convo_opt, read_epoch, net) = {
            let guard = self.session.lock().map_err(|_| core_err("session lock poisoned".into()))?;
            let sess = guard.as_ref().ok_or_else(|| core_err("Core not initialized".into()))?;
            let db = sess.db.lock().map_err(|_| core_err("db lock poisoned".into()))?;
            let read_epoch = sess.net.current_account_epoch();
            let newly_read = db.mark_read(conversation_id)?;
            let convo_opt = db.get_conversation(conversation_id, false).ok();
            (newly_read, convo_opt, read_epoch, Arc::clone(&sess.net))
        };
        if let Some(convo) = convo_opt {
            net.emit_for_epoch(read_epoch, CoreEvent::ConversationsUpdated(vec![convo]));
        }
        if !newly_read.is_empty() {
            let cid = conversation_id.to_owned();
            self.rt.spawn(async move {
                net.send_read_receipts(read_epoch, &cid, newly_read).await;
            });
        }
        Ok(())
    }

    pub fn send_typing(&self, conversation_id: &str, started: bool) -> Result<(), CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        self.rt.spawn(async move {
            net.send_typing(&cid, started).await;
        });
        Ok(())
    }

    pub fn set_conversation_state(&self, id: &str, patch: Value) -> Result<WireConversation, CoreError> {
        let (convo, op_epoch, net) = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = guard.as_ref().ok_or(CoreError::Disconnected)?;
            let db = sess.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let op_epoch = sess.net.current_account_epoch();
            let convo = db.set_conversation_state(id, &patch)?;
            (convo, op_epoch, Arc::clone(&sess.net))
        };
        net.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo.clone()]));
        Ok(convo)
    }

    /// Persist a conversation's crash-recovery draft text & mention mappings in SQLCipher and
    /// return its monotonic `draftTimestamp` WITHOUT emitting `CoreEvent::ConversationsUpdated`
    /// (so submitting a caption with attachments does not repopulate the cleared UI conversation cache!).
    pub fn set_conversation_draft_silent(
        &self,
        id: &str,
        draft: &str,
        mentions: &[(String, String)],
    ) -> Result<Option<u64>, CoreError> {
        self.with_db(|db| db.set_conversation_draft_with_mentions(id, draft, mentions))
    }

    pub fn search_messages(
        &self,
        query: &str,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WireSearchResult>, CoreError> {
        self.with_db(|db| db.search_messages(query, conversation_id, limit))
    }

    pub fn get_conversation_media(
        &self,
        conversation_id: &str,
        kind: &str,
        limit: usize,
    ) -> Result<Vec<MediaGalleryItem>, CoreError> {
        self.with_db(|db| db.get_conversation_media(conversation_id, kind, limit))
    }

    pub fn resolve_attachment(
        &self,
        message_id: &str,
        attachment_index: usize,
        thumbnail: bool,
    ) -> Result<ResolvedMedia, CoreError> {
        let ctx = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = guard.as_ref().ok_or(CoreError::Disconnected)?;
            let db = sess.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            if let Some(raw) = db.get_message_raw(message_id) {
                if crate::db::is_view_once_message_json(&raw) {
                    return Err(core_err(
                        "View-once media can only be viewed on your phone".into(),
                    ));
                }
                if raw.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                    || raw.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                    || crate::db::is_message_expired_json(&raw, crate::db::now_ms())
                {
                    return Err(core_err("Attachment was deleted or expired".into()));
                }
            } else {
                return Err(core_err("Message not found".into()));
            }
            let rec = db
                .get_attachment_record(message_id, attachment_index)
                .ok_or_else(|| core_err("Attachment not found".into()))?;
            (
                rec,
                db.profile_dir().to_path_buf(),
                sess.temp_media.path().to_path_buf(),
                db.is_read_only(),
                Arc::clone(&sess.db),
                Arc::clone(&sess.net),
                sess.net.current_account_epoch(),
            )
        };
        let (rec, profile_dir, temp_dir, read_only, db_arc, net_arc, op_epoch) = ctx;

        // Atomically stage plaintext temp media outside `db.lock()` and commit via `rename` ONLY
        // while holding `db.lock()` after re-verifying the account epoch AND message liveness
        // (prevents an in-flight download/read from resurrecting plaintext after expiry, deletion,
        // or account relinking!).
        let publish_temp = |is_thumb: bool, content_type: &str, plain: &[u8]| -> Result<PathBuf, CoreError> {
            let (stage, final_path) =
                stage_temp_media(&temp_dir, message_id, attachment_index, is_thumb, content_type, plain)?;
            let commit_res = {
                let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
                if net_arc.current_account_epoch() != op_epoch {
                    let _ = fs::remove_file(&stage);
                    return Err(core_err("Account changed during attachment resolve".into()));
                }
                if !db.is_message_alive_for_media(message_id, crate::db::now_ms()) {
                    let _ = fs::remove_file(&stage);
                    return Err(core_err("Attachment was deleted or expired".into()));
                }
                fs::rename(&stage, &final_path)
                    .map_err(|e| core_err(format!("publish temp media: {e}")))
            };
            if commit_res.is_err() {
                let _ = fs::remove_file(&stage);
            }
            commit_res?;
            Ok(final_path)
        };

        let att_root = profile_dir.join("attachments.noindex");

        // Try thumbnail first if requested and present locally.
        if thumbnail
            && let Some(tp) = rec.thumbnail_path.as_deref()
            && let Some(abs) = safe_join_inside(&att_root, tp)
            && abs.is_file()
        {
            match read_local_attachment(
                &abs,
                rec.thumbnail_local_key.as_deref(),
                rec.thumbnail_version,
                rec.thumbnail_size.map(|s| s as usize),
            ) {
                Ok(plain) => {
                    let out_path = publish_temp(true, &rec.content_type, &plain)?;
                    return Ok(ResolvedMedia {
                        path: Some(out_path.to_string_lossy().into_owned()),
                        pending: false,
                        content_type: Some(rec.content_type),
                        file_name: rec.file_name,
                        size: Some(plain.len() as u64),
                    });
                }
                Err(e) => {
                    log::warn!("local thumbnail decrypt failed for {message_id}[{attachment_index}]: {e}; falling back");
                }
            }
        }

        // Try full local attachment on disk.
        if let Some(rel) = rec.path.as_deref()
            && let Some(abs) = safe_join_inside(&att_root, rel)
            && abs.is_file()
        {
            match read_local_attachment(
                &abs,
                rec.local_key.as_deref(),
                rec.version,
                (rec.size > 0).then_some(rec.size as usize),
            ) {
                Ok(plain) => {
                    let out_path = publish_temp(false, &rec.content_type, &plain)?;
                    return Ok(ResolvedMedia {
                        path: Some(out_path.to_string_lossy().into_owned()),
                        pending: false,
                        content_type: Some(rec.content_type),
                        file_name: rec.file_name,
                        size: Some(plain.len() as u64),
                    });
                }
                Err(e) => {
                    log::warn!("local attachment decrypt failed for {message_id}[{attachment_index}]: {e}");
                    if rec.cdn_key.is_none() || rec.key_b64.is_none() {
                        return Err(core_err(format!("decrypt attachment: {e}")));
                    }
                }
            }
        }

        // Otherwise download from Signal CDN2/CDN3 on demand (skipped in read-only verify mode).
        if !read_only && rec.cdn_key.is_some() && rec.key_b64.is_some() {
            let net = self.net()?;
            let rec_clone = rec.clone();
            let plain = self.rt.block_on(async move { net.download_attachment(&rec_clone).await })?;
            let out_path = publish_temp(false, &rec.content_type, &plain)?;
            return Ok(ResolvedMedia {
                path: Some(out_path.to_string_lossy().into_owned()),
                pending: false,
                content_type: Some(rec.content_type),
                file_name: rec.file_name,
                size: Some(plain.len() as u64),
            });
        }

        Ok(ResolvedMedia {
            path: None,
            pending: rec.pending,
            content_type: Some(rec.content_type),
            file_name: rec.file_name,
            size: Some(rec.size),
        })
    }

    pub fn resolve_avatar(&self, conversation_id: &str) -> Result<Option<PathBuf>, CoreError> {
        let (convo_raw, profile_dir, temp_dir, db_arc, net_arc, op_epoch) = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = guard.as_ref().ok_or(CoreError::Disconnected)?;
            let db = sess.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let raw = match db.get_conversation_raw(conversation_id) {
                Some(v) => v,
                None => return Ok(None),
            };
            (
                raw,
                db.profile_dir().to_path_buf(),
                sess.temp_media.path().to_path_buf(),
                Arc::clone(&sess.db),
                Arc::clone(&sess.net),
                sess.net.current_account_epoch(),
            )
        };

        let Some(avatar) = convo_raw.get("profileAvatar").or_else(|| convo_raw.get("avatar")) else {
            return Ok(None);
        };
        let Some(rel) = avatar.get("path").and_then(Value::as_str) else {
            return Ok(None);
        };

        let candidates = [
            profile_dir.join("attachments.noindex"),
            profile_dir.join("avatars.noindex"),
        ];
        for root in &candidates {
            if let Some(abs) = safe_join_inside(root, rel)
                && abs.is_file()
            {
                let local_key = avatar.get("localKey").and_then(Value::as_str);
                let version = avatar.get("version").and_then(Value::as_u64).map(|v| v as u32);
                let size = avatar.get("size").and_then(Value::as_u64).map(|s| s as usize);
                if let Ok(plain) = read_local_attachment(&abs, local_key, version, size) {
                    // Re-acquire `db.lock()` (which serializes with account-switch media wipe!)
                    // and verify the account epoch & conversation still match BEFORE writing a
                    // single byte to `temp_dir`, so an in-flight decode can NEVER recreate Account
                    // A's avatar after relinking to Account B!
                    let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
                    if net_arc.current_account_epoch() != op_epoch
                        || db.get_conversation_raw(conversation_id).is_none()
                    {
                        return Ok(None);
                    }
                    let sanitized = sanitize_filename(conversation_id);
                    let out = temp_dir.join(format!("avatar-{sanitized}.bin"));
                    let stage = temp_dir.join(format!(
                        ".stage-avatar-{sanitized}-{}.bin",
                        uuid::Uuid::new_v4()
                    ));
                    if fs::write(&stage, &plain).is_ok() {
                        if fs::rename(&stage, &out).is_ok() {
                            return Ok(Some(out));
                        }
                    }
                    let _ = fs::remove_file(&stage);
                }
            }
        }
        Ok(None)
    }

    pub fn get_safety_number(&self, conversation_id: &str) -> Result<WireSafetyNumber, CoreError> {
        let (db_arc, net) = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = guard.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.db), Arc::clone(&sess.net))
        };
        let creds = self
            .rt
            .block_on(net.credentials())
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (remote_sid_str, remote_sid, verified) = {
            let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            // Match Signal-Desktop `ts/util/safetyNumber.preload.ts:34`: safety numbers are
            // strictly ACI-based (`isAciString`); never fingerprint a PNI-only contact!
            let sid = c
                .get("aci")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| c.get("serviceId").and_then(Value::as_str).filter(|s| !s.is_empty()))
                .ok_or_else(|| core_err("Safety numbers only apply to 1:1 chats".into()))?
                .to_owned();
            let parsed = ServiceId::parse_from_service_id_string(&sid)
                .ok_or_else(|| core_err("Invalid remote ACI".into()))?;
            if !matches!(parsed, ServiceId::Aci(_)) {
                return Err(core_err(
                    "Safety numbers require the contact's Signal ACI (not available for PNI-only contacts)."
                        .into(),
                ));
            }
            let id_row = db
                .load_identity_key(&sid)
                .ok_or_else(|| core_err("No stored identity key for this contact yet".into()))?;
            (sid, parsed, id_row)
        };
        let _ = remote_sid_str;

        let local_sid = ServiceId::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let store = SignalDbStore::for_aci(db_arc, &creds).map_err(core_err)?;
        let (display, _scannable) = store
            .compute_safety_number(&local_sid, &remote_sid, &verified.public_key)
            .map_err(core_err)?;

        Ok(WireSafetyNumber {
            conversation_id: conversation_id.to_owned(),
            number: display,
            verified: verified.verified == 1,
        })
    }

    /// Explicitly mark a 1:1 contact as verified or unverified ONLY IF their live identity key
    /// STILL matches `expected_safety_number`, preventing a stale "Clear Verification" button
    /// from accidentally verifying a brand-new replacement identity key!
    pub fn set_verified_explicit(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        expected_safety_number: &str,
        desired_verified: bool,
    ) -> Result<bool, CoreError> {
        let (db_arc, net) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.db), Arc::clone(&sess.net))
        };
        if net.current_account_epoch() != op_epoch {
            return Err(core_err("Account changed before updating verification".into()));
        }
        let creds = self
            .rt
            .block_on(net.credentials())
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (remote_sid_str, remote_sid, expected_pk) = {
            let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
            if net.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before updating verification".into()));
            }
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let sid = c
                .get("aci")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| c.get("serviceId").and_then(Value::as_str).filter(|s| !s.is_empty()))
                .ok_or_else(|| core_err("Not a 1:1 conversation".into()))?
                .to_owned();
            let parsed = ServiceId::parse_from_service_id_string(&sid)
                .ok_or_else(|| core_err("Invalid remote ACI".into()))?;
            if !matches!(parsed, ServiceId::Aci(_)) {
                return Err(core_err(
                    "Safety number verification requires the contact's Signal ACI (not available for PNI-only contacts)."
                        .into(),
                ));
            }
            let id_row = db
                .load_identity_key(&sid)
                .ok_or_else(|| core_err("No stored identity key for this contact yet".into()))?;
            (sid, parsed, id_row.public_key)
        };

        let local_sid = ServiceId::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let store = SignalDbStore::for_aci(Arc::clone(&db_arc), &creds).map_err(core_err)?;
        let (live_display, _) = store
            .compute_safety_number(&local_sid, &remote_sid, &expected_pk)
            .map_err(core_err)?;
        if live_display != expected_safety_number {
            return Err(core_err(
                "Contact's safety number changed — review the updated safety number before changing verification."
                    .into(),
            ));
        }

        // Build `SyncMessage::Verified` (`SendMessage.preload.ts:2598`) and persist it atomically
        // alongside `identityKeys` + `conversations` (`needsStorageServiceSync: true`) so linked
        // devices update both immediately when online and upon reconnect if toggled offline!
        let sync_ts = net.next_outgoing_timestamp();
        let sync_content =
            net::SignalNet::build_verified_sync_content(&remote_sid_str, &expected_pk, desired_verified);
        let sync_bytes = prost::Message::encode_to_vec(&sync_content);

        let (verified, queued_sync_id, convo) = {
            let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
            if net.current_account_epoch() != op_epoch {
                return Err(core_err("Account changed before updating verification".into()));
            }
            let (v, qid) = db.set_verified_explicit_with_sync(
                &remote_sid_str,
                &expected_pk,
                desired_verified,
                Some((&creds.aci, sync_ts, &sync_bytes)),
            )?;
            let updated = db.get_conversation(conversation_id, false)?;
            (v, qid, updated)
        };
        net.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo]));
        // Attempt immediate linked-device delivery asynchronously; on failure the durable row in
        // `aizu_pending_sync_transcripts` is automatically retried on reconnect!
        let net_sync = Arc::clone(&net);
        let creds_sync = creds.clone();
        let remote_sync = remote_sid_str.clone();
        self.rt.spawn(async move {
            net_sync
                .deliver_pending_verified_sync(
                    &creds_sync,
                    op_epoch,
                    queued_sync_id.as_deref(),
                    &remote_sync,
                    sync_ts,
                    &sync_content,
                )
                .await;
        });
        Ok(verified)
    }

    pub fn set_verified(&self, conversation_id: &str) -> Result<bool, CoreError> {
        let sn = self.get_safety_number(conversation_id)?;
        let op_epoch = self.current_account_epoch();
        self.set_verified_explicit(op_epoch, conversation_id, &sn.number, !sn.verified)
    }

    pub fn retry_message(&self, message_id: &str) -> Result<(), CoreError> {
        let net = self.net()?;
        let mid = message_id.to_owned();
        let _ = self
            .rt
            .block_on(async move { net.retry_message(&mid).await })?;
        Ok(())
    }

    pub fn start_audio_call(&self, conversation_id: &str) -> Result<WireCallState, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        self.rt.block_on(async move {
            if net.is_group_conversation(&cid) {
                net.calls().start_or_join_group_call(&net, &cid, false).await
            } else {
                net.calls().start_outgoing_call(&net, &cid, false).await
            }
        })
    }

    pub fn start_video_call(&self, conversation_id: &str) -> Result<WireCallState, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        self.rt.block_on(async move {
            if net.is_group_conversation(&cid) {
                net.calls().start_or_join_group_call(&net, &cid, true).await
            } else {
                net.calls().start_outgoing_call(&net, &cid, true).await
            }
        })
    }

    pub fn accept_call(&self, call_id: u64, with_video: bool) -> Result<(), CoreError> {
        self.net()?.calls().accept_call(call_id, with_video)
    }

    pub fn decline_call(&self, call_id: u64) -> Result<(), CoreError> {
        self.net()?.calls().decline_call(call_id)
    }

    pub fn hangup_call(&self, call_id: u64) -> Result<(), CoreError> {
        self.net()?.calls().hangup_call(call_id)
    }

    pub fn set_call_muted(&self, muted: bool) -> Result<(), CoreError> {
        self.net()?.calls().set_muted(muted)
    }

    pub fn set_call_video_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        self.net()?.calls().set_video_enabled(enabled)
    }

    pub fn set_call_screen_sharing(&self, enabled: bool) -> Result<(), CoreError> {
        self.net()?.calls().set_screen_sharing(enabled)
    }

    pub fn list_media_devices(&self) -> Result<MediaDevicesSnapshot, CoreError> {
        Ok(self.net()?.calls().list_media_devices())
    }

    pub fn select_media_device(
        &self,
        kind: MediaDeviceKind,
        device_id: Option<String>,
    ) -> Result<MediaDevicesSnapshot, CoreError> {
        Ok(self.net()?.calls().select_media_device(kind, device_id))
    }

    pub fn take_call_video_frame(
        &self,
        is_local: bool,
        participant_id: u32,
    ) -> Option<aizu_protocol::WireVideoFrame> {
        self.net().ok()?.calls().take_video_frame(is_local, participant_id)
    }

    pub fn probe_calling_relays(&self) -> Result<String, CoreError> {
        let net = self.net()?;
        Ok(self.rt.block_on(async move { call::probe_calling_relays(&net).await }))
    }

    /// Open a short-lived authenticated chat socket for `--verify-core` WITHOUT starting the
    /// receive/maintenance loop and WITHOUT acknowledging/consuming any queued envelopes.
    pub fn connect_read_only_for_verify(&self) -> Result<(), CoreError> {
        let net = self.net()?;
        self.rt
            .block_on(async move { net.connect_read_only_for_verify().await })
    }

    /// Read-only live probe for `--verify-core`: tests `UnauthenticatedChatConnection` (including
    /// listener init from `rt.block_on`), Sealed Sender `SenderCertificate`, daily zkgroup group
    /// auth credentials, and Group v2 Send Endorsements without writing to SQLite or sending messages.
    pub fn probe_sealed_sender_and_groups(&self) -> Result<String, CoreError> {
        let net = self.net()?;
        self.rt
            .block_on(async move { net.probe_sealed_sender_and_groups().await })
    }

    pub fn start_linking(&self) -> Result<WireLinkingState, CoreError> {
        let linking_guard = {
            let guard = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            if let Some(sess) = guard.as_ref() {
                let lg = sess.voice_notes.try_begin_linking()?;
                sess.voice_notes.stop_playback();
                Some(lg)
            } else {
                None
            }
        };
        let net = self.net()?;
        Ok(net.start_qr_linking(self.rt.handle(), linking_guard))
    }

    pub fn cancel_linking(&self) -> Result<(), CoreError> {
        let net = self.net()?;
        net.cancel_qr_linking();
        Ok(())
    }

    pub fn set_window_focus(&self, _focused: bool) -> Result<(), CoreError> {
        Ok(())
    }

    pub fn get_metrics(&self) -> Result<CoreMetrics, CoreError> {
        let (rss_bytes, anon_bytes) = read_self_memory_bytes();
        Ok(CoreMetrics {
            pid: std::process::id(),
            rss_bytes,
            heap_used_bytes: anon_bytes,
            uptime_secs: self.started_at.elapsed().as_secs_f64(),
        })
    }

    /// Phase 1 of clean window close: wait for all in-flight voice-note encodings AND local
    /// outgoing submission staging (`attachments.noindex` + `save_message`) to finish, and verify
    /// every voice note committed durably to SQLCipher! Returns `Err(reason)` (canceling shutdown
    /// so the UI can veto closing and let the user free disk space!) if any voice note could not
    /// be persisted, and NEVER tears down `net` or closes SQLCipher until `finish_shutdown()` runs!
    pub fn prepare_clean_shutdown(&self) -> Result<(), String> {
        let (vn, net, db_arc) = {
            let g = self.session.lock().map_err(|_| "session poisoned".to_owned())?;
            let Some(sess) = g.as_ref() else {
                return Ok(());
            };
            (
                Arc::clone(&sess.voice_notes),
                Arc::clone(&sess.net),
                Arc::clone(&sess.db),
            )
        };
        // Check local submit completions & veto conditions BEFORE stopping any live healthy voice
        // recording so a vetoed shutdown NEVER discards in-progress recorded audio (Round 22 C3)!
        net.wait_for_local_submits();
        if let Some(local_err) = net.unacked_local_submit_failure() {
            return Err(format!("pending message could not be saved locally: {local_err}"));
        }
        if vn.has_live_healthy_recording() {
            return Err(
                "Finish or cancel the active voice recording before closing.".to_owned(),
            );
        }
        vn.begin_shutdown_and_wait();
        net.wait_for_local_submits();
        let flush_res = {
            let cur_epoch = net.current_account_epoch();
            match db_arc.lock() {
                Ok(db) => vn.flush_unsaved_recordings(&db, cur_epoch),
                Err(_) => Err("database mutex poisoned".into()),
            }
        };
        if let Err(e) = flush_res {
            vn.cancel_shutdown();
            return Err(e);
        }
        if let Some(local_err) = net.unacked_local_submit_failure() {
            vn.cancel_shutdown();
            return Err(format!("pending message could not be saved locally: {local_err}"));
        }
        Ok(())
    }

    /// Phase 2 of clean window close (call ONLY after `prepare_clean_shutdown()` returned `Ok(())`
    /// and any temporary clipboard attachments have been cleaned up): stops WebSocket/runtime and
    /// cleanly checkpoints SQLCipher WAL.
    pub fn finish_shutdown(&self) {
        let sess = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = sess {
            self.rt.block_on(async {
                sess.net.stop().await;
            });
            if let Ok(mut db) = sess.db.lock() {
                db.close_clean();
            }
            drop(sess);
        }
    }

    /// Clean, fast (< 150ms worst-case, < 20ms typical) shutdown: waits for in-flight local
    /// voice/submit durability, disconnects WebSocket, and checkpoints SQLCipher WAL.
    pub fn shutdown(&self) {
        let _ = self.prepare_clean_shutdown();
        self.finish_shutdown();
    }
}

fn stage_temp_media(
    temp_dir: &Path,
    message_id: &str,
    index: usize,
    is_thumb: bool,
    content_type: &str,
    bytes: &[u8],
) -> Result<(PathBuf, PathBuf), CoreError> {
    let ext = match content_type {
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "application/pdf" => "pdf",
        _ => "bin",
    };
    let kind = if is_thumb { "thumb" } else { "full" };
    let final_path = temp_dir.join(format!("att-{}-{index}-{kind}.{ext}", sanitize_filename(message_id)));
    let stage_path = temp_dir.join(format!(
        ".stage-{}-{index}-{kind}-{}.{ext}",
        sanitize_filename(message_id),
        uuid::Uuid::new_v4()
    ));
    if let Err(e) = fs::write(&stage_path, bytes) {
        let _ = fs::remove_file(&stage_path);
        return Err(core_err(format!("write temp media: {e}")));
    }
    Ok((stage_path, final_path))
}

fn sanitize_filename(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn acquire_temp_media_lock(dir: &Path) -> Option<fs::File> {
    let lock_path = dir.join(".aizu-media.lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .ok()?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Some(file)
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new().create(true).write(true).open(&lock_path).ok()
    }
}

/// Remove stale `aizu-media-*` temp directories left behind after `SIGKILL`/crash without ever
/// disturbing another live Aizu process (which holds an exclusive `flock` on `.aizu-media.lock`,
/// or for an older pre-lock binary, was modified within the last 24 hours).
fn sweep_stale_temp_media_dirs(temp_root: &Path) {
    let Ok(entries) = fs::read_dir(temp_root) else {
        return;
    };
    #[cfg(unix)]
    let my_uid = unsafe { libc::geteuid() };
    let legacy_cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(24 * 3600));

    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("aizu-media-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != my_uid {
                continue;
            }
        }
        let lock_path = path.join(".aizu-media.lock");
        if lock_path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&lock_path) else {
                    continue;
                };
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    // Acquired exclusive lock -> previous owner process is dead; safe to sweep!
                    let _ = fs::remove_dir_all(&path);
                    drop(file);
                }
            }
        } else if let (Some(cutoff), Ok(mtime)) = (legacy_cutoff, meta.modified())
            && mtime < cutoff
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn read_self_memory_bytes() -> (u64, u64) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let parse_kb = |prefix: &str| -> u64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (parse_kb("VmRSS:"), parse_kb("RssAnon:"))
}
