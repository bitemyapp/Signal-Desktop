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
    WireConversation, WireLinkingState, WireMessage, WireSafetyNumber, WireSearchResult,
};
use libsignal_core::ServiceId;
use serde_json::Value;
use tempfile::TempDir;

use crate::crypto::{read_local_attachment, safe_join_inside};
use crate::db::{SignalDb, core_err};
use crate::net::{EventCallback, SignalNet};
use crate::store::SignalDbStore;
use crate::voice_note::VoiceNoteManager;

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
        self.send_message_with_mentions_for_epoch(
            op_epoch,
            conversation_id,
            body,
            quote_message_id,
            attachment_paths,
            mentions,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_message_with_mentions_for_epoch(
        &self,
        op_epoch: u64,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachment_paths: &[PathBuf],
        mentions: &[(String, String)],
        submitted_draft: Option<&str>,
    ) -> Result<Option<WireMessage>, CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        let body = body.to_owned();
        let quote = quote_message_id.map(ToOwned::to_owned);
        let atts: Vec<crate::net::OutboundAttachment> = attachment_paths
            .iter()
            .map(|p| crate::net::OutboundAttachment {
                path: p.to_string_lossy().into_owned(),
                file_name: None,
                content_type: None,
            })
            .collect();
        let mentions = mentions.to_vec();
        let draft_owned = submitted_draft.map(ToOwned::to_owned);
        self.rt.block_on(async move {
            net.send_text_message_with_options(
                &cid,
                &body,
                quote.as_deref(),
                &atts,
                &mentions,
                None,
                false,
                None,
                Some(op_epoch),
                draft_owned.as_deref(),
            )
            .await
        })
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
        let (vn, input_dev) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (
                Arc::clone(&sess.voice_notes),
                sess.net.calls().selected_devices().audio_input,
            )
        };
        vn.start_recording(input_dev.as_deref(), op_epoch, recording_id, conversation_id)
    }

    pub fn finish_voice_recording_and_send(
        &self,
        conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        let op_epoch = self.current_account_epoch();
        self.finish_voice_recording_and_send_for_epoch(op_epoch, None, conversation_id, None)
            .map_err(|(msg, _)| core_err(msg))
    }

    /// Finish recording for `(op_epoch, expected_recording_id, conversation_id)` and send as a voice
    /// note. If pre-persist delivery fails on the SAME account (e.g., removed from group while
    /// recording) and `recovery_dir` is provided, moves the encoded Ogg file into `recovery_dir`
    /// (`0o600`, `create_new`) and returns `Err((msg, Some(recovered_path)))` so the UI preserves
    /// the recording in `failed_draft` instead of destroying it! Always unlinks the `temp_media` copy.
    pub fn finish_voice_recording_and_send_for_epoch(
        &self,
        op_epoch: u64,
        expected_recording_id: Option<u64>,
        conversation_id: &str,
        recovery_dir: Option<&Path>,
    ) -> Result<Option<WireMessage>, (String, Option<PathBuf>)> {
        let (vn, net, db_arc, temp_dir) = {
            let g = self
                .session
                .lock()
                .map_err(|_| ("session poisoned".to_owned(), None))?;
            let sess = g.as_ref().ok_or_else(|| (CoreError::Disconnected.to_string(), None))?;
            (
                Arc::clone(&sess.voice_notes),
                Arc::clone(&sess.net),
                Arc::clone(&sess.db),
                sess.temp_media.path().to_path_buf(),
            )
        };
        if net.current_account_epoch() != op_epoch {
            return Err(("Account switched before finishing voice recording".into(), None));
        }
        let (ogg_path, duration_ms) = vn
            .finish_recording(expected_recording_id, conversation_id, &temp_dir, &db_arc)
            .map_err(|e| (e.to_string(), None))?;
        let cid = conversation_id.to_owned();
        let att = crate::net::OutboundAttachment {
            path: ogg_path.to_string_lossy().into_owned(),
            file_name: Some("voice-note.ogg".into()),
            content_type: Some("audio/ogg; codecs=opus".into()),
        };
        let net_for_send = Arc::clone(&net);
        let res = self.rt.block_on(async move {
            net_for_send
                .send_text_message_with_options(
                    &cid,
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
        match res {
            Ok(w) => {
                let _ = fs::remove_file(&ogg_path);
                Ok(w)
            }
            Err(e) => {
                let recovered = if net.current_account_epoch() == op_epoch
                    && let Some(rdir) = recovery_dir
                {
                    let rec_name = format!(
                        "voice-note-recovery-{}-{}.ogg",
                        crate::db::now_ms(),
                        uuid::Uuid::new_v4()
                    );
                    let dest = rdir.join(rec_name);
                    let saved_ok = fs::read(&ogg_path).ok().and_then(|bytes| {
                        #[cfg(unix)]
                        use std::os::unix::fs::OpenOptionsExt;
                        let mut opts = fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        opts.mode(0o600);
                        let mut f = opts.open(&dest).ok()?;
                        use std::io::Write;
                        f.write_all(&bytes).ok()?;
                        Some(())
                    });
                    if saved_ok.is_some() {
                        if net.current_account_epoch() == op_epoch {
                            Some(dest)
                        } else {
                            let _ = fs::remove_file(&dest);
                            None
                        }
                    } else {
                        let _ = fs::remove_file(&dest);
                        None
                    }
                } else {
                    None
                };
                // Always unlink the temporary copy in `temp_media`.
                let _ = fs::remove_file(&ogg_path);
                Err((e.to_string(), recovered))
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

    pub fn edit_message(&self, conversation_id: &str, message_id: &str, body: &str) -> Result<(), CoreError> {
        let net = self.net()?;
        let cid = conversation_id.to_owned();
        let mid = message_id.to_owned();
        let body = body.to_owned();
        self.rt.block_on(async move { net.send_edit(&cid, &mid, &body).await })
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
        let (remote_sid_str, verified) = {
            let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let sid = c
                .get("serviceId")
                .or_else(|| c.get("aci"))
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("Safety numbers only apply to 1:1 chats".into()))?
                .to_owned();
            let id_row = db
                .load_identity_key(&sid)
                .ok_or_else(|| core_err("No stored identity key for this contact yet".into()))?;
            (sid, id_row)
        };

        let local_sid = ServiceId::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let remote_sid = ServiceId::parse_from_service_id_string(&remote_sid_str)
            .ok_or_else(|| core_err("Invalid remote ACI".into()))?;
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

    pub fn set_verified(&self, conversation_id: &str) -> Result<bool, CoreError> {
        let (db_arc, net) = {
            let g = self.session.lock().map_err(|_| core_err("session poisoned".into()))?;
            let sess = g.as_ref().ok_or(CoreError::Disconnected)?;
            (Arc::clone(&sess.db), Arc::clone(&sess.net))
        };
        let (verified, convo, op_epoch) = {
            let db = db_arc.lock().map_err(|_| core_err("db poisoned".into()))?;
            let op_epoch = net.current_account_epoch();
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let sid = c
                .get("serviceId")
                .or_else(|| c.get("aci"))
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("Not a 1:1 conversation".into()))?;
            let v = db.toggle_verified(sid)?;
            let updated = db.get_conversation(conversation_id, false)?;
            (v, updated, op_epoch)
        };
        net.emit_for_epoch(op_epoch, CoreEvent::ConversationsUpdated(vec![convo]));
        Ok(verified)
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
        if let Ok(guard) = self.session.lock()
            && let Some(sess) = guard.as_ref()
        {
            sess.voice_notes.cancel_recording();
            sess.voice_notes.stop_playback();
        }
        let net = self.net()?;
        Ok(net.start_qr_linking(self.rt.handle()))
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

    /// Clean, fast (< 150ms worst-case, < 20ms typical) shutdown: disconnects WebSocket and checkpoints SQLCipher WAL.
    pub fn shutdown(&self) {
        let sess = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = sess {
            sess.voice_notes.cancel_recording();
            sess.voice_notes.stop_playback();
            self.rt.block_on(async {
                sess.net.stop().await;
            });
            if let Ok(mut db) = sess.db.lock() {
                db.close_clean();
            }
            drop(sess);
        }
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
