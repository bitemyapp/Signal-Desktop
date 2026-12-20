//! `aizome_kit::Program` implementation for Aizu 合図 (native Signal client).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aizome_kit::WindowState;
use aizome_kit::prelude::*;
use aizome_kit::theme::ThemeChoice;
use aizu_core::NativeCore;
use aizu_keyring::os_crypt::SecretHexKey;
use aizu_keyring::{CandidateStatus, KeyCandidate, KeySourceKind, SignalProfile};
use aizu_protocol::{
    CallPhase, CoreEvent, MessageKind, MessageStatus, WireAttachment, WireCallState, WireConversation,
    WireLinkingState, WireMessage, WireQuote, WireReaction, WireSafetyNumber, WireSearchResult,
};
use serde_json::json;

use crate::demo::build_demo_dataset;
use crate::format::format_bytes;
use crate::instance::{SingleInstance, acquire};
use crate::media::{decode_image_file, generate_demo_photo};
use crate::state::{
    AizuState, ChatFilter, ComposerMode, InspectorTab, LaunchOptions, Msg, Overlay, Phase, SavedDraft,
    SessionProvenance, SettingsTab, StagedAttachment,
};
use crate::ui::view_root;

pub struct AizuApp {
    pub state: AizuState,
    _instance: Option<SingleInstance>,
    /// Exclusive `0700` `O_EXCL` directory created via `tempfile::Builder` for clipboard paste
    /// staging (impossible for another local user in `/tmp` to pre-create or hijack; wiped on
    /// account switch and app exit).
    paste_temp_dir: Option<tempfile::TempDir>,
}

impl AizuApp {
    pub fn new(options: LaunchOptions) -> Self {
        Self { state: AizuState::new(options), _instance: None, paste_temp_dir: None }
    }

    fn state_dir() -> PathBuf {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| {
                std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/")).join(".local/state")
            });
        base.join("aizome").join("aizu")
    }

    fn init_demo(&mut self) {
        let demo = build_demo_dataset();
        self.state.provenance = SessionProvenance {
            profile_id: "demo".into(),
            profile_label: "Demo Profile (Fictional Data)".into(),
            profile_path: None,
            key_source_label: "Offline Demo".into(),
            key_source_detail: "No network or keyring access".into(),
            backup_note: Some("Demo mode — no disk writes".into()),
            native_binding_saved: false,
            signal_version: "8.37.0 (demo)".into(),
            self_id: Some(demo.self_id),
            self_title: Some("You".into()),
        };
        self.state.conversations = demo.conversations;
        self.state.messages = demo.messages_by_convo;
        self.state.media_cache.insert("att:m-4:0".into(), generate_demo_photo(640, 360, 3));
        self.state.active_conversation_id = self.state.conversations.first().map(|c| c.id.clone());
        self.state.phase = Phase::Ready;
        self.state.snap_bottom_token += 1;
    }

    fn start_discovery(&mut self, cx: &mut Cx<Msg>) {
        self.state.phase = Phase::Discovering;
        let extra = self.state.options.profile.clone();
        cx.spawn(move || {
            let report = aizu_keyring::discover_all(extra.as_deref(), Duration::from_secs(3));
            Msg::DiscoveryFinished(report)
        });
    }

    fn boot_with_key(&mut self, profile: SignalProfile, candidate: KeyCandidate, cx: &mut Cx<Msg>) {
        let Some(hex_key) = candidate.resolved_key.clone() else {
            self.state.phase =
                Phase::ChooseKeyring { error: Some("Selected keyring entry has no decrypted key.".into()) };
            return;
        };

        // Persist any unsaved composer/stowed drafts & verify any retained voice notes BEFORE
        // shutting down the outgoing core so switching profiles never drops unsaved drafts,
        // in-flight voice recordings, or clipboard attachments (Round 19 C2 / Round 21 M10)!
        if self.state.core.is_some() {
            if self.state.voice_recording.active || self.state.voice_recording_id.is_some() {
                self.state.status_banner = Some((
                    "Finish or cancel the active voice recording before switching profiles.".into(),
                    true,
                ));
                return;
            }
            if self.state.pending_clipboard_pastes > 0 {
                self.state.status_banner = Some((
                    "Wait a moment for the clipboard image paste to finish before switching profiles."
                        .into(),
                    true,
                ));
                return;
            }
            if !self.persist_active_draft_before_exit() {
                self.state.status_banner = Some((
                    "Cannot switch profiles yet: failed to save unsent drafts or attachments to SQLCipher (free disk space first)."
                        .into(),
                    true,
                ));
                return;
            }
            if let Some(prev) = self.state.core.as_ref()
                && let Err(e) = prev.prepare_clean_shutdown()
            {
                self.state.status_banner = Some((
                    format!("Cannot switch profiles yet: pending voice note could not be saved ({e})."),
                    true,
                ));
                return;
            }
        }
        // Bump `core_gen` BEFORE shutting down the old core so ANY late `CoreEvent` emitted by
        // the old `NativeCore` across a network await is unconditionally discarded!
        self.state.core_gen = self.state.core_gen.wrapping_add(1);
        let core_gen = self.state.core_gen;
        // Shut down any previous core cleanly before switching profiles.
        if let Some(prev) = self.state.core.take() {
            prev.finish_shutdown();
        }
        // Clear `active_key_for_save` until the new core actually unlocks (Round 23 H7) so a
        // failed profile switch can NEVER pair profile B's key with profile A's provenance!
        self.state.active_key_for_save = None;
        self.state.phase =
            Phase::Unlocking { profile_label: profile.label.clone(), source_label: candidate.label.clone() };

        let sender = cx.stream();
        let offline_only = self.state.options.offline_only;
        let state_dir = Self::state_dir();

        cx.spawn(move || {
            let backup_note = match aizu_keyring::backup::ensure_safety_backup(&profile.path, &state_dir) {
                Ok(Some(receipt)) => Some(if receipt.created_now {
                    format!("Backed up {} to {}", format_bytes(receipt.db_bytes), receipt.backup_dir.display())
                } else {
                    format!("Snapshot up-to-date ({})", format_bytes(receipt.db_bytes))
                }),
                Ok(None) => None,
                Err(e) => Some(format!("Backup skipped: {e}")),
            };

            let res = (|| -> Result<(NativeCore, aizu_protocol::InitResult), String> {
                // CRITICAL (Round 22 C1 / Round 23 C1+C2): For a brand-new standalone profile
                // whose SQLCipher key was freshly generated in memory:
                // 1. Acquire an exclusive non-blocking `.aizu-fresh-init.lock` and re-check under
                //    the lock that `sql/db.sqlite` does not yet exist and no peer holds the profile
                //    so two concurrent `--isolated` instances can NEVER overwrite the winning DB's key!
                // 2. Persist the key to Secret Service (waiting for any prompt completion) BEFORE
                //    creating/encrypting SQLCipher, holding `_fresh_init_lock` across `handle.init`!
                let _fresh_init_lock = if candidate.id.starts_with("fresh:") {
                    let lock = aizu_core::db::acquire_fresh_profile_init_lock(&profile.path)
                        .map_err(|e| e.to_string())?;
                    if fs::symlink_metadata(profile.path.join("sql").join("db.sqlite")).is_ok()
                        || aizu_core::db::is_profile_locked_by_another_process(&profile.path)
                    {
                        return Err(
                            "An Aizu standalone profile already exists or is open in another instance — rescan keyrings and select it instead of creating a new key."
                                .into(),
                        );
                    }
                    aizu_keyring::secret_service::store_native_key(
                        &profile.id,
                        &profile.label,
                        hex_key.as_str(),
                        Duration::from_secs(5),
                    )
                    .map_err(|e| {
                        format!(
                            "Failed to save new standalone profile key to Secret Service ({e}). Unlock your desktop keyring and try again."
                        )
                    })?;
                    Some(lock)
                } else {
                    None
                };
                let handle = NativeCore::spawn(move |ev| {
                    let _ = sender.send(Msg::CoreEvent { core_gen, event: ev });
                })
                .map_err(|e| e.to_string())?;
                let init = handle.init(&profile.path, &hex_key, offline_only).map_err(|e| {
                    handle.shutdown();
                    e.to_string()
                })?;
                drop(_fresh_init_lock);
                Ok((handle, init))
            })();

            Msg::CoreBootFinished { core_gen, profile, candidate, backup_note, result: res }
        });
    }

    fn load_conversations(&self, cx: &mut Cx<Msg>) {
        let Some(core) = self.state.core.clone() else {
            return;
        };
        let account_gen = self.state.account_gen;
        cx.spawn(move || Msg::ConversationsLoaded {
            account_gen,
            result: core.list_conversations().map_err(|e| e.to_string()),
        });
    }

    fn load_messages(
        &mut self,
        conversation_id: String,
        before: Option<(u64, String)>,
        prepend: bool,
        cx: &mut Cx<Msg>,
    ) {
        if self.state.options.demo {
            return;
        }
        let Some(core) = self.state.core.clone() else {
            return;
        };
        let account_gen = self.state.account_gen;
        if prepend {
            self.state.loading_older = true;
        }
        cx.spawn(move || {
            let res = core
                .get_messages_before_cursor(
                    &conversation_id,
                    before.as_ref().map(|(ts, _)| *ts),
                    before.as_ref().map(|(_, id)| id.as_str()),
                    60,
                )
                .map_err(|e| e.to_string());
            Msg::MessagesLoaded { account_gen, conversation_id, prepend, result: res }
        });
    }

    fn queue_avatar_decodes(&mut self, cx: &mut Cx<Msg>) {
        if self.state.options.demo {
            return;
        }
        let Some(core) = self.state.core.clone() else {
            return;
        };
        let account_gen = self.state.account_gen;
        let to_fetch: Vec<(String, String)> = self
            .state
            .conversations
            .iter()
            .filter(|c| c.avatar_path.is_some())
            .take(40)
            .filter_map(|c| {
                let key = crate::ui::sidebar::avatar_cache_key(c)?;
                (!self.state.media_cache.is_pending_or_known(&key)).then_some((c.id.clone(), key))
            })
            .collect();

        for (cid, key) in to_fetch {
            self.state.media_cache.mark_in_flight(key.clone());
            let c = core.clone();
            cx.spawn(move || {
                let res = c.resolve_avatar(&cid).map_err(|e| e.to_string()).and_then(|opt| match opt {
                    Some(p) => decode_image_file(&p, 96),
                    None => Err("no avatar".into()),
                });
                Msg::MediaDecoded { account_gen, key, result: res }
            });
        }
    }

    fn queue_active_media_decodes(&mut self, cx: &mut Cx<Msg>) {
        if self.state.options.demo {
            return;
        }
        let Some(core) = self.state.core.clone() else {
            return;
        };
        let account_gen = self.state.account_gen;
        let to_fetch: Vec<(String, usize)> = self
            .state
            .active_messages()
            .iter()
            .rev()
            .flat_map(|m| m.attachments.iter().filter(|a| a.is_image()).map(|a| (m.id.clone(), a.index)))
            .filter(|(mid, idx)| {
                let key = format!("att:{mid}:{idx}");
                !self.state.media_cache.is_pending_or_known(&key)
            })
            .take(24)
            .collect();

        for (mid, idx) in to_fetch {
            let key = format!("att:{mid}:{idx}");
            self.state.media_cache.mark_in_flight(key.clone());
            let c = core.clone();
            cx.spawn(move || {
                let res =
                    c.resolve_attachment(&mid, idx, true).map_err(|e| e.to_string()).and_then(
                        |resolved| match resolved.path {
                            Some(p) => decode_image_file(Path::new(&p), 640),
                            None => Err("pending".into()),
                        },
                    );
                Msg::MediaDecoded { account_gen, key, result: res }
            });
        }
    }

    fn ensure_paste_temp_dir(&mut self) -> Option<PathBuf> {
        if let Some(ref td) = self.paste_temp_dir {
            return Some(td.path().to_path_buf());
        }
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let mut b = tempfile::Builder::new();
        b.prefix("aizu-paste-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            b.permissions(fs::Permissions::from_mode(0o700));
        }
        let td = b.tempdir_in(&base).ok()?;
        let path = td.path().to_path_buf();
        self.paste_temp_dir = Some(td);
        Some(path)
    }

    fn unlink_temp_attachments(atts: &[StagedAttachment]) {
        for att in atts {
            if att.is_temp {
                let _ = fs::remove_file(&att.path);
            }
        }
    }

    fn cleanup_all_temp_attachments(&mut self) {
        Self::unlink_temp_attachments(&self.state.staged_attachments);
        for d in self.state.drafts.values() {
            Self::unlink_temp_attachments(&d.attachments);
        }
        self.paste_temp_dir = None;
    }

    /// Persist a conversation's normalized draft text to SQLCipher synchronously AND atomically
    /// delete any `extra_sub_ids` + previously failed `stale_submission_ids` for `cid` inside ONE
    /// SQLCipher savepoint (eliminating any crash duplication window between restore and delete!).
    /// ONLY updates cached `c.draft` / `c.draft_timestamp` on SQLCipher `Ok`.
    fn persist_conversation_draft_text_with_subs(
        &mut self,
        cid: &str,
        raw_text: &str,
        mentions: &[(String, String)],
        extra_sub_ids: &[String],
    ) -> bool {
        if self.state.options.demo {
            return true;
        }
        let Some(core) = self.state.core.as_ref() else {
            return true;
        };
        let normalized = if raw_text.trim().is_empty() {
            ""
        } else {
            raw_text
        };
        let normalized_mentions: Vec<(String, String)> = if normalized.is_empty() {
            Vec::new()
        } else {
            mentions
                .iter()
                .filter(|(n, a)| !n.is_empty() && !a.is_empty())
                .map(|(n, a)| (n.clone(), a.to_lowercase()))
                .collect()
        };
        let (prev, prev_mentions) = self
            .state
            .conversations
            .iter()
            .find(|c| c.id == cid)
            .map(|c| (c.draft.as_deref().unwrap_or(""), c.draft_mentions.as_slice()))
            .unwrap_or(("", &[]));
        let mut all_sub_ids: Vec<String> = self
            .state
            .stale_submission_ids
            .get(cid)
            .cloned()
            .unwrap_or_default();
        for sid in extra_sub_ids {
            if !sid.is_empty() && !all_sub_ids.iter().any(|x| x == sid) {
                all_sub_ids.push(sid.clone());
            }
        }
        if normalized == prev
            && normalized_mentions.as_slice() == prev_mentions
            && all_sub_ids.is_empty()
        {
            return true;
        }
        let res = if all_sub_ids.is_empty() {
            core.set_conversation_draft_silent(cid, normalized, &normalized_mentions)
        } else {
            core.set_conversation_draft_and_delete_submissions(
                cid,
                normalized,
                &normalized_mentions,
                &all_sub_ids,
            )
        };
        match res {
            Ok(updated_ts) => {
                self.state.stale_submission_ids.remove(cid);
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == cid) {
                    c.draft = (!normalized.is_empty()).then_some(normalized.to_owned());
                    c.draft_timestamp = if normalized.is_empty() { None } else { updated_ts };
                    c.draft_mentions = normalized_mentions;
                }
                true
            }
            Err(e) => {
                if !all_sub_ids.is_empty() {
                    self.state
                        .stale_submission_ids
                        .insert(cid.to_owned(), all_sub_ids);
                }
                log::warn!("persist_conversation_draft_text({cid}) failed: {e}");
                false
            }
        }
    }

    fn persist_conversation_draft_text(
        &mut self,
        cid: &str,
        raw_text: &str,
        mentions: &[(String, String)],
    ) -> bool {
        self.persist_conversation_draft_text_with_subs(cid, raw_text, mentions, &[])
    }

    /// Match Signal-Desktop `Attachment.std.ts:807-850` + `net.rs::mime_for_path`:
    /// ONLY non-GIF visual media (`image/png`, `image/jpeg`, `image/webp`, `video/mp4`,
    /// `video/webm`) may be batched into a single multi-attachment `DataMessage`. Documents,
    /// PDFs, GIFs, audio files, voice notes, and unknown files MUST each be sent in their own
    /// 1-attachment `DataMessage` so Desktop never drops the second file!
    fn is_batchable_visual_media(att: &StagedAttachment) -> bool {
        if att.is_voice_note || att.draft_voice_note_id.is_some() {
            return false;
        }
        let ext = att
            .path
            .extension()
            .or_else(|| Path::new(&att.file_name).extension())
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "mp4" | "webm")
    }

    fn content_type_for_staged(att: &StagedAttachment) -> &'static str {
        let ext = att
            .path
            .extension()
            .or_else(|| Path::new(&att.file_name).extension())
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            "mp4" => "video/mp4",
            "webm" => "video/webm",
            "pdf" => "application/pdf",
            _ if att.is_image => "image/png",
            _ => "application/octet-stream",
        }
    }

    /// Build a durable `StagedAttachment` chip from a SQLCipher `WireDraftVoiceNote`.
    fn staged_from_draft_voice_note(draft: &aizu_protocol::WireDraftVoiceNote) -> StagedAttachment {
        let secs = draft.duration_ms / 1000;
        StagedAttachment {
            path: PathBuf::new(),
            file_name: format!("Voice note ({}:{:02})", secs / 60, secs % 60),
            size_bytes: draft.size_bytes,
            is_image: false,
            is_temp: false,
            is_voice_note: true,
            duration_ms: Some(draft.duration_ms),
            draft_voice_note_id: Some(draft.id.clone()),
            draft_attachment_id: None,
        }
    }

    /// Build a durable `StagedAttachment` chip from a SQLCipher `WireDraftAttachment`.
    fn staged_from_draft_attachment(draft: &aizu_protocol::WireDraftAttachment) -> StagedAttachment {
        let is_image = draft.content_type.starts_with("image/");
        StagedAttachment {
            path: PathBuf::new(),
            file_name: draft.file_name.clone(),
            size_bytes: draft.size_bytes,
            is_image,
            is_temp: false,
            is_voice_note: false,
            duration_ms: None,
            draft_voice_note_id: None,
            draft_attachment_id: Some(draft.id.clone()),
        }
    }

    /// Attach a durable SQLCipher-backed recovered attachment (e.g. clipboard image) without duplicates.
    fn attach_recovered_draft_attachment(&mut self, draft: aizu_protocol::WireDraftAttachment) {
        let att = Self::staged_from_draft_attachment(&draft);
        let already_staged = self
            .state
            .staged_attachments
            .iter()
            .any(|a| a.draft_attachment_id.as_deref() == Some(draft.id.as_str()))
            || self.state.drafts.values().any(|d| {
                d.attachments
                    .iter()
                    .any(|a| a.draft_attachment_id.as_deref() == Some(draft.id.as_str()))
            });
        if already_staged {
            return;
        }
        let is_active =
            self.state.active_conversation_id.as_deref() == Some(draft.conversation_id.as_str());
        let in_edit = matches!(self.state.composer_mode, ComposerMode::Edit { .. });
        if is_active && !in_edit {
            self.state.staged_attachments.push(att);
        } else {
            self.state
                .drafts
                .entry(draft.conversation_id)
                .or_default()
                .attachments
                .push(att);
        }
    }

    /// Attach a durable SQLCipher-backed recovered voice note to its conversation without duplicates.
    fn attach_recovered_voice_note(&mut self, draft: aizu_protocol::WireDraftVoiceNote) {
        let att = Self::staged_from_draft_voice_note(&draft);
        let already_staged = self
            .state
            .staged_attachments
            .iter()
            .any(|a| a.draft_voice_note_id.as_deref() == Some(draft.id.as_str()))
            || self.state.drafts.values().any(|d| {
                d.attachments
                    .iter()
                    .any(|a| a.draft_voice_note_id.as_deref() == Some(draft.id.as_str()))
            });
        if already_staged {
            return;
        }
        let is_active = self.state.active_conversation_id.as_deref() == Some(draft.conversation_id.as_str());
        let in_edit = matches!(self.state.composer_mode, ComposerMode::Edit { .. });
        if is_active && !in_edit {
            self.state.staged_attachments.push(att);
        } else {
            self.state
                .drafts
                .entry(draft.conversation_id)
                .or_default()
                .attachments
                .push(att);
        }
    }

    /// Persist the active chat's normal/reply composer draft AND any user-touched stowed/inactive
    /// drafts in `self.state.drafts` to SQLCipher synchronously before exit or relinking (never
    /// persisting `ComposerMode::Edit`, and NEVER letting attachment-only recovery entries such as
    /// boot-restored voice notes overwrite an existing SQLCipher text draft with `""`!).
    /// Returns `true` ONLY when EVERY touched draft committed cleanly to SQLCipher!
    fn persist_active_draft_before_exit(&mut self) -> bool {
        if self.state.options.demo || self.state.core.is_none() {
            return true;
        }
        let mut all_ok = true;
        if let Some(cid) = self.state.active_conversation_id.clone() {
            if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
                if let Some((stowed_text, stowed_mentions)) = self
                    .state
                    .drafts
                    .get(&cid)
                    .filter(|d| d.text_touched)
                    .map(|d| (d.text.clone(), d.mentions.clone()))
                {
                    if !self.persist_conversation_draft_text(&cid, &stowed_text, &stowed_mentions) {
                        all_ok = false;
                    }
                }
            } else {
                let draft_text = self.state.composer.text();
                let draft_mentions = self.state.active_mentions.clone();
                if !self.persist_conversation_draft_text(&cid, &draft_text, &draft_mentions) {
                    all_ok = false;
                }
            }
        }
        let inactive_touched: Vec<(String, String, Vec<(String, String)>)> = self
            .state
            .drafts
            .iter()
            .filter(|(cid, d)| {
                d.text_touched
                    && self.state.active_conversation_id.as_deref() != Some(cid.as_str())
            })
            .map(|(cid, d)| (cid.clone(), d.text.clone(), d.mentions.clone()))
            .collect();
        for (cid, text, mentions) in inactive_touched {
            if !self.persist_conversation_draft_text(&cid, &text, &mentions) {
                all_ok = false;
            }
        }
        // Flush any remaining conversations that still carry uncleaned `stale_submission_ids` from
        // an earlier failed restore so their pending rows are atomically reconciled before exit!
        let remaining_stale_cids: Vec<String> = self
            .state
            .stale_submission_ids
            .keys()
            .cloned()
            .collect();
        for cid in remaining_stale_cids {
            let (text, mentions) = self
                .state
                .drafts
                .get(&cid)
                .map(|d| (d.text.clone(), d.mentions.clone()))
                .or_else(|| {
                    self.state
                        .conversations
                        .iter()
                        .find(|c| c.id == cid)
                        .map(|c| (c.draft.clone().unwrap_or_default(), c.draft_mentions.clone()))
                })
                .unwrap_or_default();
            if !self.persist_conversation_draft_text(&cid, &text, &mentions) {
                all_ok = false;
            }
        }
        // Durably persist ALL unsent temporary attachments (e.g. clipboard images pasted or
        // restored after a failed submit!) into SQLCipher `aizu_draft_attachments` BEFORE
        // `cleanup_all_temp_attachments()` unlinks `/tmp` so freeing disk space and closing
        // NEVER discards a clipboard image (Round 18 C2)!
        if let Some(core) = self.state.core.clone() {
            let op_epoch = core.current_account_epoch();
            if let Some(cid) = self.state.active_conversation_id.clone()
                && !matches!(self.state.composer_mode, ComposerMode::Edit { .. })
            {
                for att in &mut self.state.staged_attachments {
                    if att.is_temp && att.draft_attachment_id.is_none() {
                        let ct = Self::content_type_for_staged(att);
                        match core.save_draft_attachment_from_path(
                            op_epoch,
                            &cid,
                            &att.path,
                            &att.file_name,
                            ct,
                        ) {
                            Ok(saved) => {
                                let _ = fs::remove_file(&att.path);
                                att.path = PathBuf::new();
                                att.is_temp = false;
                                att.draft_attachment_id = Some(saved.id);
                            }
                            Err(e) => {
                                log::warn!("save_draft_attachment_from_path({cid}) failed: {e}");
                                all_ok = false;
                            }
                        }
                    }
                }
            }
            for (cid, draft) in &mut self.state.drafts {
                for att in &mut draft.attachments {
                    if att.is_temp && att.draft_attachment_id.is_none() {
                        let ct = Self::content_type_for_staged(att);
                        match core.save_draft_attachment_from_path(
                            op_epoch,
                            cid,
                            &att.path,
                            &att.file_name,
                            ct,
                        ) {
                            Ok(saved) => {
                                let _ = fs::remove_file(&att.path);
                                att.path = PathBuf::new();
                                att.is_temp = false;
                                att.draft_attachment_id = Some(saved.id);
                            }
                            Err(e) => {
                                log::warn!("save_draft_attachment_from_path({cid}) failed: {e}");
                                all_ok = false;
                            }
                        }
                    }
                }
            }
        }
        all_ok
    }

    /// Cleanly flush all drafts, wait for in-flight voice-note encodings & local attachment staging
    /// BEFORE deleting clipboard temp files, and veto closing with an explicit error banner if any
    /// draft or voice note failed to persist (e.g. disk full)!
    fn try_clean_shutdown(&mut self, cx: &mut Cx<Msg>) -> bool {
        if self.state.pending_clipboard_pastes > 0 {
            self.state.status_banner = Some((
                "Wait a moment for the clipboard image paste to finish before closing.".into(),
                true,
            ));
            return false;
        }
        if !self.persist_active_draft_before_exit() {
            self.state.status_banner = Some((
                "Unable to save unsent drafts before closing (disk full?) — free disk space and try closing again."
                    .into(),
                true,
            ));
            return false;
        }
        if let Some(core) = self.state.core.as_ref()
            && let Err(e) = core.prepare_clean_shutdown()
        {
            self.state.status_banner = Some((format!("Cannot close yet: {e}"), true));
            return false;
        }
        // Only clean up clipboard temp attachments AFTER `prepare_clean_shutdown()` verified all
        // in-flight local submit workers have already staged their files into `attachments.noindex`!
        self.cleanup_all_temp_attachments();
        if let Some(core) = self.state.core.take() {
            core.finish_shutdown();
        }
        cx.quit();
        true
    }

    /// Stow the current non-edit draft for the active conversation before switching into `Edit` mode.
    /// Flushes any text edit or explicit draft clear to SQLCipher immediately; if the write fails
    /// (e.g. disk full), retains the touched draft (even when empty!) so clean exit retries it!
    fn stow_active_draft_before_edit(&mut self) {
        if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
            return;
        }
        let Some(cid) = self.state.active_conversation_id.clone() else {
            return;
        };
        let saved = SavedDraft {
            text: self.state.composer.text(),
            text_touched: true,
            attachments: std::mem::take(&mut self.state.staged_attachments),
            mode: std::mem::take(&mut self.state.composer_mode),
            mentions: std::mem::take(&mut self.state.active_mentions),
        };
        let persisted_ok = self.persist_conversation_draft_text(&cid, &saved.text, &saved.mentions);
        if !saved.is_empty() || !persisted_ok {
            self.state.drafts.insert(cid, saved);
        } else {
            self.state.drafts.remove(&cid);
        }
    }

    /// Restore any draft stowed before entering `ComposerMode::Edit`, or clear the composer if none.
    fn restore_draft_after_edit(&mut self, cid: &str) {
        let extra_atts = std::mem::take(&mut self.state.staged_attachments);
        Self::unlink_temp_attachments(&extra_atts);
        if let Some(stowed) = self.state.drafts.remove(cid) {
            self.state.composer = EditorContent::new(&stowed.text);
            self.state.staged_attachments = stowed.attachments;
            self.state.composer_mode = stowed.mode;
            self.state.active_mentions = stowed.mentions;
        } else {
            self.state.composer = EditorContent::new("");
            self.state.composer_mode = ComposerMode::Normal;
            self.state.active_mentions.clear();
        }
    }

    /// Flush all account-scoped UI caches (conversations, messages, open chat, drafts,
    /// staged temp files, media cache, active call overlays, and identity provenance).
    fn reset_account_ui_state(&mut self) {
        self.state.account_gen = self.state.account_gen.wrapping_add(1);
        self.cleanup_all_temp_attachments();
        self.state.conversations.clear();
        self.state.filter = ChatFilter::All;
        self.state.sidebar_query.clear();
        self.state.active_conversation_id = None;
        self.state.messages.clear();
        self.state.has_more_older.clear();
        self.state.loading_older = false;
        self.state.composer = EditorContent::new("");
        self.state.drafts.clear();
        self.state.stale_submission_ids.clear();
        self.state.pending_failed_edits.clear();
        self.state.composer_mode = ComposerMode::Normal;
        self.state.active_mentions.clear();
        self.state.revealed_spoilers.clear();
        self.state.voice_recording = Default::default();
        self.state.voice_recording_conversation_id = None;
        self.state.voice_recording_id = None;
        self.state.voice_playback = None;
        self.state.group_rename_draft = None;
        self.state.staged_attachments.clear();
        self.state.pending_clipboard_pastes = 0;
        self.state.emoji_popover_open = false;
        self.state.last_typing_sent = None;
        self.state.in_chat_search_open = false;
        self.state.in_chat_query.clear();
        self.state.in_chat_results.clear();
        self.state.highlighted_message_id = None;
        self.state.unseen_while_scrolled_up = 0;
        self.state.gallery_items.clear();
        self.state.safety_number = None;
        self.state.media_cache = crate::media::MediaCache::new(192);
        self.state.overlay = Overlay::None;
        self.state.status_banner = None;
        self.state.active_call = None;
        self.state.call_starting = false;
        self.state.ended_call_ids.clear();
        self.state.remote_video_frame = None;
        self.state.local_video_frame = None;
        self.state.participant_video_frames.clear();
        self.state.active_group_calls.clear();
        self.state.video_call_expanded = false;
        self.state.provenance.self_id = None;
        self.state.provenance.self_title = None;
    }

    fn select_conversation(&mut self, id: String, cx: &mut Cx<Msg>) {
        // Persist FULL draft (text, staged attachments, reply mode, mentions) from previous
        // conversation so switching chats never drops unsent attachments or leaks temp pastes.
        // Never persist an in-progress `ComposerMode::Edit` buffer as an ordinary conversation draft!
        if let Some(prev_id) = self.state.active_conversation_id.clone() {
            let prev_mode = std::mem::take(&mut self.state.composer_mode);
            let prev_atts = std::mem::take(&mut self.state.staged_attachments);
            let prev_mentions = std::mem::take(&mut self.state.active_mentions);
            if matches!(prev_mode, ComposerMode::Edit { .. }) {
                Self::unlink_temp_attachments(&prev_atts);
                // If an ordinary/reply draft was stowed before entering Edit mode, persist it to
                // SQLCipher now so switching chats during an edit never loses that draft on exit!
                if let Some((stowed_text, stowed_mentions)) = self
                    .state
                    .drafts
                    .get(&prev_id)
                    .filter(|d| d.text_touched)
                    .map(|d| (d.text.clone(), d.mentions.clone()))
                {
                    self.persist_conversation_draft_text(&prev_id, &stowed_text, &stowed_mentions);
                }
            } else {
                let draft_text = self.state.composer.text();
                let persisted_ok =
                    self.persist_conversation_draft_text(&prev_id, &draft_text, &prev_mentions);
                let saved = SavedDraft {
                    text: draft_text,
                    text_touched: true,
                    attachments: prev_atts,
                    mode: prev_mode,
                    mentions: prev_mentions,
                };
                if !saved.is_empty() || !persisted_ok {
                    // Keep touched draft even when empty if SQLCipher failed (e.g. disk full) so
                    // clean exit retries clearing or saving it once disk space is available!
                    self.state.drafts.insert(prev_id, saved);
                } else if let Some(old) = self.state.drafts.remove(&prev_id) {
                    Self::unlink_temp_attachments(&old.attachments);
                }
            }
        }

        // Restore full draft for newly selected conversation (taking ownership of staged_attachments
        // so active chat attachments are never duplicated between `drafts` and `staged_attachments`).
        // If `next_draft` was an attachment-only recovery entry (`!text_touched`, e.g. a voice-note
        // draft restored on boot), hydrate its text from SQLCipher `convo.draft` so we NEVER discard
        // an existing saved text draft!
        let (convo_saved_text, convo_saved_mentions) = self
            .state
            .conversations
            .iter()
            .find(|c| c.id == id)
            .map(|c| (c.draft.clone().unwrap_or_default(), c.draft_mentions.clone()))
            .unwrap_or_default();
        let next_draft = match self.state.drafts.remove(&id) {
            Some(mut d) => {
                if !d.text_touched && d.text.is_empty() {
                    d.text = convo_saved_text;
                    if d.mentions.is_empty() {
                        d.mentions = convo_saved_mentions;
                    }
                }
                d
            }
            None => SavedDraft {
                text: convo_saved_text,
                text_touched: true,
                mentions: convo_saved_mentions,
                ..Default::default()
            },
        };

        self.state.active_conversation_id = Some(id.clone());
        self.state.composer = EditorContent::new(&next_draft.text);
        self.state.composer_mode = next_draft.mode;
        self.state.active_mentions = next_draft.mentions;
        self.state.group_rename_draft = None;
        self.state.staged_attachments = next_draft.attachments;
        self.state.emoji_popover_open = false;
        if let Some((mid, orig_body, base_revision_ts, attempted_body, attempted_mentions)) =
            self.state.pending_failed_edits.remove(&id)
        {
            self.stow_active_draft_before_edit();
            self.state.composer_mode = ComposerMode::Edit {
                message_id: mid,
                original_body: orig_body,
                base_revision_ts,
            };
            self.state.composer = EditorContent::new(&attempted_body);
            self.state.active_mentions = attempted_mentions;
        }
        self.state.unseen_while_scrolled_up = 0;
        self.state.snap_bottom_token += 1;
        self.state.scroll_edges = ScrollEdges { at_bottom: true, near_top: false, overflow_y: false };
        self.state.highlighted_message_id = None;
        self.state.in_chat_search_open = false;
        self.state.in_chat_query.clear();
        self.state.in_chat_results.clear();
        self.state.safety_number = None;
        self.state.gallery_items.clear();

        if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == id) {
            c.unread_count = 0;
            c.marked_unread = false;
        }

        self.load_messages(id.clone(), None, false, cx);

        if let Some(core) = self.state.core.clone() {
            let cid = id.clone();
            let account_gen = self.state.account_gen;
            cx.spawn(move || {
                let _ = core.mark_read(&cid);
                Msg::ConversationDetailLoaded {
                    account_gen,
                    result: core.get_conversation(&cid).map_err(|e| e.to_string()),
                }
            });
        }

        if self.state.inspector_open && self.state.inspector_tab != InspectorTab::Info {
            self.load_gallery(id, self.state.inspector_tab, cx);
        }

        self.queue_active_media_decodes(cx);
        cx.focus("composer-input");
    }

    fn load_gallery(&self, conversation_id: String, tab: InspectorTab, cx: &mut Cx<Msg>) {
        let kind = match tab {
            InspectorTab::Media => "media",
            InspectorTab::Files => "documents",
            InspectorTab::Links => "links",
            InspectorTab::Info => return,
        };
        if self.state.options.demo {
            return;
        }
        let Some(core) = self.state.core.clone() else {
            return;
        };
        let account_gen = self.state.account_gen;
        cx.spawn(move || {
            let res = core.get_conversation_media(&conversation_id, kind, 60).map_err(|e| e.to_string());
            Msg::GalleryLoaded { account_gen, conversation_id, tab, result: res }
        });
    }

    fn upsert_conversation(&mut self, incoming: WireConversation) {
        if let Some(existing) = self.state.conversations.iter_mut().find(|c| c.id == incoming.id) {
            let old_avatar_key = crate::ui::sidebar::avatar_cache_key(existing);
            let new_avatar_key = crate::ui::sidebar::avatar_cache_key(&incoming);
            let prev_members = existing.members.clone();
            *existing = incoming;
            if existing.members.is_none() {
                existing.members = prev_members;
            }
            if old_avatar_key != new_avatar_key {
                self.state.media_cache.remove_prefix(&format!("avatar:{}:", existing.id));
            }
        } else {
            self.state.conversations.push(incoming);
        }
    }

    /// Keep open in-chat and global search snippets in sync with live message edits, deletions,
    /// and newly added spoiler ranges so deleted or concealed text NEVER remains visible (R23 H5)!
    fn sync_open_search_results_for_message(&mut self, msg: &WireMessage) {
        let should_remove =
            msg.is_deleted || (msg.is_view_once && msg.body.is_empty()) || msg.body.trim().is_empty();
        let updated_snippet = if should_remove {
            None
        } else {
            Some(aizu_core::rich_text::format_notification_body(&msg.body, &msg.body_ranges))
        };
        let update_list = |list: &mut Vec<WireSearchResult>| {
            if should_remove {
                list.retain(|r| r.message.id != msg.id);
            } else if let Some(ref snip) = updated_snippet {
                for r in list.iter_mut() {
                    if r.message.id == msg.id {
                        r.message = msg.clone();
                        r.snippet = snip.clone();
                    }
                }
            }
        };
        update_list(&mut self.state.in_chat_results);
        if let Overlay::GlobalSearch { results, .. } = &mut self.state.overlay {
            update_list(results);
        }
    }

    fn remove_open_search_results_for_message(&mut self, message_id: &str) {
        self.state.in_chat_results.retain(|r| r.message.id != message_id);
        if let Overlay::GlobalSearch { results, .. } = &mut self.state.overlay {
            results.retain(|r| r.message.id != message_id);
        }
    }

    fn evict_message_media_and_lightbox(&mut self, message_id: &str) {
        self.state.media_cache.remove_prefix(&format!("att:{message_id}:"));
        self.state.media_cache.remove_prefix(&format!("full:{message_id}:"));
        let close_lightbox = matches!(
            &self.state.overlay,
            Overlay::Lightbox { message_id: open_id, .. } if open_id == message_id
        );
        if close_lightbox {
            if let Overlay::Lightbox { image_key, .. } = &self.state.overlay {
                let k = image_key.clone();
                self.state.media_cache.remove(&k);
            }
            self.state.overlay = Overlay::None;
        }
    }

    fn upsert_message(&mut self, msg: WireMessage, cx: &mut Cx<Msg>) {
        let cid = msg.conversation_id.clone();
        let is_active = self.state.active_conversation_id.as_deref() == Some(cid.as_str());
        let list = self.state.messages.entry(cid.clone()).or_default();
        let mut was_new = false;
        let mut was_incoming_edit = false;
        if let Some(slot) = list.iter_mut().find(|m| m.id == msg.id) {
            if !msg.is_outgoing()
                && msg.is_edited
                && (!slot.is_edited
                    || slot.edit_timestamp != msg.edit_timestamp
                    || slot.body != msg.body
                    || slot.body_ranges != msg.body_ranges
                    || slot.quote != msg.quote
                    || slot.attachments != msg.attachments
                    || slot.link_previews != msg.link_previews)
            {
                was_incoming_edit = true;
            }
            *slot = msg.clone();
        } else {
            was_new = true;
            list.push(msg.clone());
            list.sort_by_key(|m| (m.received_at, m.timestamp));
        }

        if was_new && is_active {
            if !self.state.scroll_edges.at_bottom && !msg.is_outgoing() {
                self.state.unseen_while_scrolled_up += 1;
            } else {
                self.state.snap_bottom_token += 1;
                if self.state.window_focused
                    && let Some(core) = self.state.core.clone()
                {
                    let cid2 = cid.clone();
                    cx.spawn(move || {
                        let _ = core.mark_read(&cid2);
                        Msg::ActionCompleted(Ok(()))
                    });
                }
            }
            self.queue_active_media_decodes(cx);
        } else if was_incoming_edit
            && is_active
            && self.state.window_focused
            && let Some(core) = self.state.core.clone()
        {
            // Match Signal-Desktop `handleEditMessage.preload.ts:328`: mark incoming edits in
            // the open, focused conversation read immediately so `edited_messages` read receipts
            // and read syncs fire without waiting for the next chat switch!
            let cid2 = cid.clone();
            cx.spawn(move || {
                let _ = core.mark_read(&cid2);
                Msg::ActionCompleted(Ok(()))
            });
        }
    }

    fn stage_files(&mut self, paths: Vec<PathBuf>, is_temp: bool) {
        for path in paths {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let file_name =
                path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "attachment".to_owned());
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let is_image = matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif");
            self.state.staged_attachments.push(StagedAttachment {
                path,
                file_name,
                size_bytes: meta.len(),
                is_image,
                is_temp,
                is_voice_note: false,
                duration_ms: None,
                draft_voice_note_id: None,
                draft_attachment_id: None,
            });
        }
    }

    fn update_window_title(&self, cx: &mut Cx<Msg>) {
        let Some(win) = self.state.main_window else {
            return;
        };
        let unread = self.state.total_unread();
        let title = if let Some(call) = &self.state.active_call {
            match call.phase {
                CallPhase::IncomingRinging => format!("Incoming Call · {} — Aizu", call.peer_name),
                _ => format!("On Call · {} — Aizu", call.peer_name),
            }
        } else {
            match (&self.state.phase, self.state.active_conversation()) {
                (Phase::Ready, Some(c)) if unread > 0 => format!("({unread}) {} — Aizu", c.title),
                (Phase::Ready, Some(c)) => format!("{} — Aizu", c.title),
                _ => "Aizu — Signal".to_owned(),
            }
        };
        cx.set_title(win, title);
    }
}

impl Program for AizuApp {
    type Msg = Msg;

    fn info(&self) -> AppInfo {
        AppInfo::new("org.aizome.Aizu", "Aizu", "Signal").icon(Icon::MessageSquare)
    }

    fn launched(&mut self, cx: &mut Cx<Msg>) {
        let win = cx.open_window(WindowSpec::new("Aizu — Signal").size(1200.0, 780.0).min_size(760.0, 500.0));
        self.state.main_window = Some(win);

        self._instance = acquire(
            self.state.options.isolated_instance || self.state.options.demo,
            cx.stream(),
            Msg::ExternalActivation,
        );

        if self.state.options.demo {
            self.init_demo();
            self.update_window_title(cx);
        } else {
            self.start_discovery(cx);
        }
    }

    fn menus(&self) -> MenuBar<Msg> {
        let info = self.info();
        let app_menu = Menu::new(info.name.clone())
            .item(MenuItem::role_item("About Aizu", MenuRole::About))
            .separator()
            .item(
                MenuItem::new("Settings & Keyring…", Msg::OpenSettings(SettingsTab::Keyring))
                    .shortcut(Shortcut::cmd(',')),
            )
            .item(MenuItem::new("Switch Signal Profile / Keyring…", Msg::OpenKeyringChooser))
            .separator()
            .item(MenuItem::role_item("Hide Aizu", MenuRole::Hide).shortcut(Shortcut::cmd('H')))
            .item(MenuItem::role_item("Hide Others", MenuRole::HideOthers).shortcut(Shortcut::cmd('H').alt()))
            .separator()
            .item(MenuItem::new("Quit Aizu", Msg::QuitRequested).shortcut(Shortcut::cmd('Q')));

        let edit_menu = Menu::new("Edit")
            .item(MenuItem::role_item("Undo", MenuRole::Undo).shortcut(Shortcut::cmd('Z')))
            .item(MenuItem::role_item("Redo", MenuRole::Redo).shortcut(Shortcut::cmd('Z').shift()))
            .separator()
            .item(MenuItem::role_item("Cut", MenuRole::Cut).shortcut(Shortcut::cmd('X')))
            .item(MenuItem::role_item("Copy", MenuRole::Copy).shortcut(Shortcut::cmd('C')))
            .item(MenuItem::role_item("Paste", MenuRole::Paste).shortcut(Shortcut::cmd('V')))
            .item(MenuItem::role_item("Select All", MenuRole::SelectAll).shortcut(Shortcut::cmd('A')))
            .separator()
            .item(MenuItem::new("Find in Conversation…", Msg::InChatSearchToggle).shortcut(Shortcut::cmd('F')))
            .item(MenuItem::new("Search All Messages…", Msg::OpenGlobalSearch).shortcut(Shortcut::cmd('F').shift()));

        let convo_menu = Menu::new("Conversation")
            .item(MenuItem::new("New Conversation…", Msg::OpenNewChat).shortcut(Shortcut::cmd('N')))
            .item(MenuItem::new("Quick Switcher…", Msg::OpenQuickSwitcher).shortcut(Shortcut::cmd('K')))
            .separator()
            .item(
                MenuItem::new("Previous Conversation", Msg::SelectNextConversation(-1))
                    .shortcut(Shortcut::cmd_key(ShortcutKey::Up)),
            )
            .item(
                MenuItem::new("Next Conversation", Msg::SelectNextConversation(1))
                    .shortcut(Shortcut::cmd_key(ShortcutKey::Down)),
            )
            .separator()
            .item(MenuItem::new("All Chats", Msg::SetFilter(ChatFilter::All)).shortcut(Shortcut::cmd('1')))
            .item(MenuItem::new("Unread Chats", Msg::SetFilter(ChatFilter::Unread)).shortcut(Shortcut::cmd('2')))
            .item(MenuItem::new("Group Chats", Msg::SetFilter(ChatFilter::Groups)).shortcut(Shortcut::cmd('3')))
            .item(MenuItem::new("Archived Chats", Msg::SetFilter(ChatFilter::Archived)).shortcut(Shortcut::cmd('4')))
            .separator()
            .item(MenuItem::new("Attach File…", Msg::PickAttachments).shortcut(Shortcut::cmd('O')))
            .item(MenuItem::new("Toggle Details Inspector", Msg::ToggleInspector).shortcut(Shortcut::cmd('I')));

        let view_menu = Menu::new("View")
            .item(MenuItem::new("Toggle Day / Night Theme", Msg::ToggleTheme))
            .item(MenuItem::new("Jump to Latest Message", Msg::JumpToBottom).shortcut(Shortcut::cmd('J')))
            .item(MenuItem::new("Keyboard Shortcuts", Msg::OpenSettings(SettingsTab::Shortcuts)));

        MenuBar::standard(&info)
            .replace(&info.name, app_menu)
            .replace("Edit", edit_menu)
            .with_menu(convo_menu)
            .with_menu(view_menu)
    }

    fn close_requested(&mut self, _window: WindowKey, cx: &mut Cx<Msg>) -> bool {
        self.try_clean_shutdown(cx)
    }

    fn window_state(&mut self, _window: WindowKey, state: WindowState, cx: &mut Cx<Msg>) {
        let focused = state.activated && !state.suspended;
        if self.state.window_focused != focused {
            self.state.window_focused = focused;
            if let Some(core) = self.state.core.clone() {
                cx.spawn(move || {
                    let _ = core.set_window_focus(focused);
                    Msg::ActionCompleted(Ok(()))
                });
            }
        }
    }

    fn update(&mut self, msg: Msg, cx: &mut Cx<Msg>) {
        match msg {
            Msg::DiscoveryFinished(report) => {
                let auto = if !self.state.options.choose_keyring {
                    report.auto_select(self.state.options.profile.as_deref()).map(|(p, c)| (p.clone(), c.clone()))
                } else {
                    None
                };
                self.state.discovery = Some(report);
                if let Some((profile, cand)) = auto {
                    self.boot_with_key(profile, cand, cx);
                } else {
                    self.state.phase = Phase::ChooseKeyring { error: None };
                }
            }
            Msg::RescanKeyrings => self.start_discovery(cx),
            Msg::SelectProfileCandidate { profile_idx, candidate_idx } => {
                let pair = self.state.discovery.as_ref().and_then(|r| {
                    let pres = r.profiles.get(profile_idx)?;
                    let cand = pres.candidates.get(candidate_idx)?;
                    Some((pres.profile.clone(), cand.clone()))
                });
                if let Some((profile, cand)) = pair {
                    self.boot_with_key(profile, cand, cx);
                }
            }
            Msg::UnlockCollection(path) => {
                let path_clone = path.clone();
                cx.spawn(move || {
                    let res = aizu_keyring::secret_service::unlock_collection(&path_clone, Duration::from_secs(5));
                    Msg::UnlockCollectionFinished { path: path_clone, result: res }
                });
            }
            Msg::UnlockCollectionFinished { result, .. } => match result {
                Ok(true) => self.start_discovery(cx),
                Ok(false) => {
                    self.state.phase =
                        Phase::ChooseKeyring { error: Some("Keyring unlock prompt was dismissed.".into()) };
                }
                Err(e) => {
                    self.state.phase = Phase::ChooseKeyring { error: Some(format!("Failed to unlock keyring: {e}")) };
                }
            },
            Msg::BrowseCustomProfile => {
                if let Some(win) = self.state.main_window {
                    cx.open_panel(
                        win,
                        FileDialog::new().title("Choose Signal Profile Folder").directories(),
                        |paths| Msg::CustomProfilePicked(paths.unwrap_or_default()),
                    );
                }
            }
            Msg::CustomProfilePicked(paths) => {
                if let Some(dir) = paths.into_iter().next() {
                    self.state.options.profile = Some(dir);
                    self.state.options.choose_keyring = true;
                    self.start_discovery(cx);
                }
            }
            Msg::StartFreshStandaloneProfile => {
                let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
                let xdg =
                    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"));
                let dir = xdg.join("aizome/aizu-profile");
                // Never overwrite an existing standalone database's keyring entry with a brand-new key!
                if dir.join("sql").join("db.sqlite").is_file() {
                    self.state.status_banner = Some((
                        "An Aizu standalone profile already exists — select it in the profile list instead of creating a new key."
                            .into(),
                        true,
                    ));
                    return;
                }
                let _ = fs::create_dir_all(&dir);
                let key = SecretHexKey::generate();
                let profile = aizu_keyring::inspect_profile("Aizu Standalone Profile", dir);
                let cand = KeyCandidate {
                    id: format!("fresh:{}", profile.id),
                    kind: KeySourceKind::AizuNativeSecretService,
                    label: "New Aizu Keyring Entry".into(),
                    detail: "Fresh 256-bit SQLCipher key".into(),
                    collection_path: None,
                    status: CandidateStatus::Verified,
                    resolved_key: Some(key),
                };
                self.boot_with_key(profile, cand, cx);
            }
            Msg::CoreBootFinished { core_gen, profile, candidate, backup_note, result } => {
                if core_gen != self.state.core_gen {
                    if let Ok((stale_handle, _)) = result {
                        stale_handle.shutdown();
                    }
                    return;
                }
                match result {
                Ok((handle, init)) => {
                    let native_already = candidate.kind == KeySourceKind::AizuNativeSecretService;
                    // Clear demo mode and any previous session state so switching profiles
                    // (including from --demo) loads real messages, avatars, and media.
                    self.state.options.demo = false;
                    self.reset_account_ui_state();

                    self.state.core = Some(handle.clone());
                    self.state.active_key_for_save = candidate.resolved_key.clone();
                    self.state.socket_status = init.socket_status.clone();
                    self.state.provenance = SessionProvenance {
                        profile_id: profile.id.clone(),
                        profile_label: profile.label.clone(),
                        profile_path: Some(profile.path.clone()),
                        key_source_label: candidate.label.clone(),
                        key_source_detail: format!("{} — {}", candidate.kind.display_name(), candidate.detail),
                        backup_note,
                        native_binding_saved: native_already,
                        signal_version: init.signal_version.clone(),
                        self_id: init.self_id.clone(),
                        self_title: init.self_title.clone(),
                    };

                    if init.status == "linked" {
                        self.state.phase = Phase::Ready;
                        // Hydrate any durable recovered voice notes & clipboard attachments saved
                        // in SQLCipher across restarts!
                        if let Ok(saved_vns) = handle.list_draft_voice_notes() {
                            for vn in saved_vns {
                                self.attach_recovered_voice_note(vn);
                            }
                        }
                        if let Ok(saved_atts) = handle.list_draft_attachments() {
                            for att in saved_atts {
                                self.attach_recovered_draft_attachment(att);
                            }
                        }
                        self.load_conversations(cx);
                        cx.send(Msg::RefreshMetrics);
                    } else {
                        self.state.phase = Phase::Linking {
                            state: WireLinkingState { step: "Starting…".into(), qr_code_uri: None, error: None },
                        };
                        cx.send(Msg::StartLinkingNewDevice);
                    }
                    self.update_window_title(cx);
                }
                Err(err) => {
                    self.state.active_key_for_save = None;
                    self.state.provenance = SessionProvenance::default();
                    self.state.phase = Phase::ChooseKeyring { error: Some(err) };
                }
                }
            }
            Msg::SaveNativeKeyringBinding => {
                if self.state.core.is_some()
                    && !self.state.provenance.profile_id.is_empty()
                    && let Some(key) = self.state.active_key_for_save.clone()
                {
                    let pid = self.state.provenance.profile_id.clone();
                    let label = self.state.provenance.profile_label.clone();
                    cx.spawn(move || {
                        let res = aizu_keyring::secret_service::store_native_key(
                            &pid,
                            &label,
                            key.as_str(),
                            Duration::from_secs(5),
                        );
                        Msg::NativeKeyringSaved(res)
                    });
                }
            }
            Msg::NativeKeyringSaved(res) => match res {
                Ok(()) => {
                    self.state.provenance.native_binding_saved = true;
                    self.state.status_banner =
                        Some(("Saved clean Aizu keyring binding in Secret Service.".into(), false));
                }
                Err(e) => {
                    // Never leave `native_binding_saved` stuck true after a failed keyring write
                    // so the manual Save button in Settings remains enabled (Round 22 C1)!
                    self.state.provenance.native_binding_saved = false;
                    self.state.status_banner = Some((format!("Could not save keyring binding: {e}"), true));
                }
            },
            Msg::StartLinkingNewDevice => {
                // Veto starting linking while a voice recording (including PipeWire startup,
                // Round 21 H8) or clipboard paste read is active so backing out of the QR screen
                // can NEVER destroy in-progress audio or drop a completing pasted image!
                if self.state.voice_recording.active || self.state.voice_recording_id.is_some() {
                    self.state.overlay = Overlay::None;
                    self.state.status_banner = Some((
                        "Finish or cancel the active voice recording before linking a device.".into(),
                        true,
                    ));
                    return;
                }
                if self.state.pending_clipboard_pastes > 0 {
                    self.state.overlay = Overlay::None;
                    self.state.status_banner = Some((
                        "Wait a moment for the clipboard image paste to finish before linking.".into(),
                        true,
                    ));
                    return;
                }
                // Flush active & stowed unsaved text drafts AND staged clipboard attachments into
                // SQLCipher BEFORE entering `Phase::Linking`; veto linking if persistence fails
                // (e.g. disk full) so completing a same-account relink (`AccountSwitched`) can
                // NEVER unlink an unsaved clipboard temporary file (Round 19 C2)!
                if !self.persist_active_draft_before_exit() {
                    self.state.overlay = Overlay::None;
                    self.state.status_banner = Some((
                        "Cannot start linking yet: failed to save unsent drafts or clipboard attachments to SQLCipher (free disk space or remove staged attachments first)."
                            .into(),
                        true,
                    ));
                    return;
                }
                self.state.overlay = Overlay::None;
                if let Some(core) = self.state.core.clone() {
                    self.state.phase = Phase::Linking {
                        state: WireLinkingState { step: "Connecting…".into(), qr_code_uri: None, error: None },
                    };
                    cx.spawn(move || Msg::LinkingStarted(core.start_linking().map_err(|e| e.to_string())));
                }
            }
            Msg::LinkingStarted(res) => match res {
                Ok(st) => self.state.phase = Phase::Linking { state: st },
                Err(e) => {
                    self.state.phase = Phase::Linking {
                        state: WireLinkingState { step: "Error".into(), qr_code_uri: None, error: Some(e) },
                    };
                }
            },
            Msg::CancelLinking => {
                if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || {
                        let _ = core.cancel_linking();
                        Msg::ActionCompleted(Ok(()))
                    });
                }
                if self.state.provenance.self_id.is_some() {
                    self.state.phase = Phase::Ready;
                } else {
                    self.state.phase = Phase::ChooseKeyring { error: None };
                }
            }
            Msg::RefreshMetrics => {
                if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || Msg::MetricsLoaded(core.get_metrics().map_err(|e| e.to_string())));
                }
            }
            Msg::MetricsLoaded(Ok(m)) => self.state.core_metrics = Some(m),
            Msg::MetricsLoaded(Err(_)) => {}

            Msg::CoreEvent { core_gen, event: ev } => {
                if core_gen != self.state.core_gen {
                    return;
                }
                match ev {
                CoreEvent::AccountSwitched => {
                    // Flush ALL cached Account A conversations, open chat messages, drafts,
                    // media cache, and staged temp files BEFORE Account B's batches render!
                    self.reset_account_ui_state();
                    self.update_window_title(cx);
                }
                CoreEvent::SocketStatus(s) => self.state.socket_status = s,
                CoreEvent::ConversationsUpdated(batch) => {
                    for c in batch {
                        if c.is_note_to_self && self.state.provenance.self_id.is_none() {
                            self.state.provenance.self_id = Some(c.id.clone());
                            self.state.provenance.self_title = Some(c.title.clone());
                        }
                        self.upsert_conversation(c);
                    }
                    self.queue_avatar_decodes(cx);
                    self.update_window_title(cx);
                }
                CoreEvent::MessageAdded(m) => {
                    self.sync_open_search_results_for_message(&m);
                    self.upsert_message(m, cx);
                    self.update_window_title(cx);
                }
                CoreEvent::MessageUpdated(m) => {
                    if m.is_deleted || (m.is_view_once && m.attachments.is_empty()) {
                        self.evict_message_media_and_lightbox(&m.id);
                    }
                    self.sync_open_search_results_for_message(&m);
                    self.upsert_message(m, cx);
                }
                CoreEvent::MessageRemoved { id, conversation_id } => {
                    self.evict_message_media_and_lightbox(&id);
                    self.remove_open_search_results_for_message(&id);
                    if let Some(list) = self.state.messages.get_mut(&conversation_id) {
                        list.retain(|m| m.id != id);
                    }
                }
                CoreEvent::Notification(n) => {
                    if !n.silent && !self.state.window_focused {
                        cx.notify(&n.title, n.body.as_deref().unwrap_or("New Signal message"));
                    }
                }
                CoreEvent::BadgeCount(_) => self.update_window_title(cx),
                CoreEvent::LinkingState(st) => {
                    if st.step.eq_ignore_ascii_case("Done") || st.step.eq_ignore_ascii_case("Complete") {
                        self.state.phase = Phase::Ready;
                        if let Some(core) = self.state.core.clone() {
                            if let Ok(saved_vns) = core.list_draft_voice_notes() {
                                for vn in saved_vns {
                                    self.attach_recovered_voice_note(vn);
                                }
                            }
                            if let Ok(saved_atts) = core.list_draft_attachments() {
                                for att in saved_atts {
                                    self.attach_recovered_draft_attachment(att);
                                }
                            }
                        }
                        self.load_conversations(cx);
                        cx.send(Msg::SaveNativeKeyringBinding);
                    } else if matches!(self.state.phase, Phase::Linking { .. }) {
                        self.state.phase = Phase::Linking { state: st };
                    }
                }
                CoreEvent::CallStateChanged(call) => {
                    // Ignore queued heartbeats for calls the user already hung up / declined.
                    if let Some(c) = &call
                        && self.state.ended_call_ids.contains(&c.call_id)
                    {
                        return;
                    }
                    self.state.call_starting = false;
                    let is_new_incoming = call.as_ref().is_some_and(|c| {
                        c.phase == CallPhase::IncomingRinging
                            && self.state.active_call.as_ref().map(|p| p.call_id) != Some(c.call_id)
                    });
                    if is_new_incoming && let Some(c) = &call {
                        if !self.state.window_focused {
                            cx.notify(
                                &c.peer_name,
                                if c.is_video_call {
                                    "Incoming Signal video call"
                                } else {
                                    "Incoming Signal audio call"
                                },
                            );
                        }
                        if let Some(win) = self.state.main_window {
                            cx.activate(win);
                        }
                    }
                    match &call {
                        None => {
                            self.state.remote_video_frame = None;
                            self.state.local_video_frame = None;
                            self.state.participant_video_frames.clear();
                            self.state.video_call_expanded = false;
                        }
                        Some(c) => {
                            if !c.local_video_enabled {
                                self.state.local_video_frame = None;
                            }
                            if !c.remote_video_enabled {
                                self.state.remote_video_frame = None;
                            }
                            if c.is_group_call {
                                let active_ids: std::collections::HashSet<u32> =
                                    c.participants.iter().map(|p| p.demux_id).collect();
                                self.state.participant_video_frames.retain(|id, _| active_ids.contains(id));
                            }
                        }
                    }
                    self.state.active_call = call;
                    self.update_window_title(cx);
                }
                CoreEvent::CallVideoFrameReady { call_id, is_local, participant_id } => {
                    if self.state.active_call.as_ref().is_some_and(|c| c.call_id == call_id)
                        && let Some(core) = &self.state.core
                        && let Some(frame) = core.take_call_video_frame(is_local, participant_id)
                        && frame.call_id == call_id
                        && let Some(img) = Image::from_premultiplied_rgba(frame.width, frame.height, frame.rgba)
                    {
                        if is_local {
                            self.state.local_video_frame = Some(img);
                        } else if participant_id != 0 {
                            self.state.participant_video_frames.insert(participant_id, img);
                        } else {
                            self.state.remote_video_frame = Some(img);
                        }
                    }
                }
                CoreEvent::GroupCallActive { conversation_id, era_id } => {
                    if let Some(era) = era_id {
                        self.state.active_group_calls.insert(conversation_id, era);
                    } else {
                        self.state.active_group_calls.remove(&conversation_id);
                    }
                }
                CoreEvent::VoiceRecordingState(st) => {
                    // Gate by `recording_id` so late ticks or inactive states from a previous
                    // (submitted/interrupted) recording can NEVER hide a newer live recording!
                    let matches_current = st.recording_id == 0
                        || self.state.voice_recording_id == Some(st.recording_id);
                    if matches_current && (!st.active || self.state.voice_recording_id.is_some()) {
                        let ended = !st.active && st.recording_id != 0;
                        self.state.voice_recording = st;
                        if ended {
                            self.state.voice_recording_id = None;
                            self.state.voice_recording_conversation_id = None;
                        }
                    }
                }
                CoreEvent::VoiceRecordingRecovered { recording_id, draft, error } => {
                    // Only clear live recording UI controls if this recovery belongs to the
                    // CURRENT live recording — NEVER clear a newer second live recording!
                    if self.state.voice_recording_id == Some(recording_id) {
                        self.state.voice_recording = Default::default();
                        self.state.voice_recording_conversation_id = None;
                        self.state.voice_recording_id = None;
                    }
                    self.attach_recovered_voice_note(draft);
                    self.state.status_banner = Some((error, true));
                }
                CoreEvent::VoicePlaybackState(st) => {
                    self.state.voice_playback = st;
                }
                CoreEvent::CoreError(err) => {
                    self.state.status_banner = Some((format!("Signal core notice: {err}"), true));
                }
                CoreEvent::Exited(code) => {
                    if self.state.core.is_some() && code != Some(0) {
                        self.state.status_banner =
                            Some((format!("Signal core exited unexpectedly (code {code:?})."), true));
                    }
                }
                }
            }

            Msg::SetFilter(f) => self.state.filter = f,
            Msg::SidebarQueryChanged(q) => self.state.sidebar_query = q,
            Msg::SelectConversation(id) => {
                self.state.overlay = Overlay::None;
                self.select_conversation(id, cx);
                self.update_window_title(cx);
            }
            Msg::SelectNextConversation(delta) => {
                let ids: Vec<String> = self.state.visible_conversations().into_iter().map(|c| c.id.clone()).collect();
                if ids.is_empty() {
                    return;
                }
                let cur = self
                    .state
                    .active_conversation_id
                    .as_deref()
                    .and_then(|id| ids.iter().position(|x| x == id))
                    .unwrap_or(0);
                let next = (cur as i32 + delta).rem_euclid(ids.len() as i32) as usize;
                self.select_conversation(ids[next].clone(), cx);
                self.update_window_title(cx);
            }
            Msg::SelectPinnedIndex(idx) => {
                let pinned: Vec<String> = self
                    .state
                    .conversations
                    .iter()
                    .filter(|c| c.is_pinned && !c.is_archived)
                    .map(|c| c.id.clone())
                    .collect();
                if let Some(id) = pinned.get(idx).cloned() {
                    self.select_conversation(id, cx);
                }
            }
            Msg::ConversationsLoaded { account_gen, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(list) => {
                        if self.state.provenance.self_id.is_none()
                            && let Some(nts) = list.iter().find(|c| c.is_note_to_self)
                        {
                            self.state.provenance.self_id = Some(nts.id.clone());
                            self.state.provenance.self_title = Some(nts.title.clone());
                        }
                        // Evict cached portraits for any conversation whose avatar changed or was
                        // removed since the previous refresh (Round 23 L2).
                        for old_c in &self.state.conversations {
                            let new_key = list
                                .iter()
                                .find(|c| c.id == old_c.id)
                                .and_then(crate::ui::sidebar::avatar_cache_key);
                            if crate::ui::sidebar::avatar_cache_key(old_c) != new_key {
                                self.state.media_cache.remove_prefix(&format!("avatar:{}:", old_c.id));
                            }
                        }
                        self.state.conversations = list;
                        if self.state.active_conversation_id.is_none()
                            && let Some(first) = self.state.visible_conversations().first()
                        {
                            let id = first.id.clone();
                            self.select_conversation(id, cx);
                        }
                        self.queue_avatar_decodes(cx);
                        self.update_window_title(cx);
                    }
                    Err(e) => {
                        self.state.status_banner = Some((format!("Failed to load conversations: {e}"), true));
                    }
                }
            }
            Msg::ConversationDetailLoaded { account_gen, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                if let Ok(detail) = result {
                    self.upsert_conversation(detail);
                }
            }

            Msg::MessagesLoaded { account_gen, conversation_id, prepend, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                self.state.loading_older = false;
                match result {
                    Ok((mut msgs, has_more)) => {
                        self.state.has_more_older.insert(conversation_id.clone(), has_more);
                        let is_active =
                            self.state.active_conversation_id.as_deref() == Some(conversation_id.as_str());
                        if prepend {
                            let entry = self.state.messages.entry(conversation_id.clone()).or_default();
                            let existing_ids: std::collections::HashSet<String> =
                                entry.iter().map(|m| m.id.clone()).collect();
                            msgs.retain(|m| !existing_ids.contains(&m.id));
                            if !msgs.is_empty() {
                                msgs.append(entry);
                                *entry = msgs;
                                entry.sort_by(|a, b| a.received_at.cmp(&b.received_at).then_with(|| a.id.cmp(&b.id)));
                                if is_active {
                                    self.state.prepend_token += 1;
                                }
                            }
                        } else {
                            self.state.messages.insert(conversation_id.clone(), msgs);
                            if is_active {
                                self.state.snap_bottom_token += 1;
                            }
                        }
                        if is_active {
                            self.queue_active_media_decodes(cx);
                        }
                    }
                    Err(e) => {
                        self.state.status_banner = Some((format!("Failed to load messages: {e}"), true));
                    }
                }
            }
            Msg::LoadOlderMessages => {
                if self.state.loading_older {
                    return;
                }
                let Some(cid) = self.state.active_conversation_id.clone() else {
                    return;
                };
                if !self.state.has_more_older.get(&cid).copied().unwrap_or(false) {
                    return;
                }
                let oldest = self
                    .state
                    .messages
                    .get(&cid)
                    .and_then(|v| v.first())
                    .map(|m| (m.received_at, m.id.clone()));
                self.load_messages(cid, oldest, true, cx);
            }
            Msg::TimelineEdgesChanged(edges) => {
                self.state.scroll_edges = edges;
                if edges.at_bottom {
                    self.state.unseen_while_scrolled_up = 0;
                }
                if edges.near_top && !self.state.loading_older {
                    cx.send(Msg::LoadOlderMessages);
                }
            }
            Msg::JumpToBottom => {
                self.state.snap_bottom_token += 1;
                self.state.unseen_while_scrolled_up = 0;
                self.state.scroll_edges.at_bottom = true;
            }
            Msg::ClearHighlight => self.state.highlighted_message_id = None,

            Msg::InChatSearchToggle => {
                self.state.in_chat_search_open = !self.state.in_chat_search_open;
                if self.state.in_chat_search_open {
                    cx.focus("in-chat-search");
                } else {
                    self.state.in_chat_query.clear();
                    self.state.in_chat_results.clear();
                }
            }
            Msg::InChatSearchChanged(q) => {
                self.state.in_chat_query = q.clone();
                if q.trim().is_empty() {
                    self.state.in_chat_results.clear();
                    return;
                }
                let Some(cid) = self.state.active_conversation_id.clone() else {
                    return;
                };
                if self.state.options.demo {
                    let ql = q.to_ascii_lowercase();
                    let title = self.state.active_conversation().map(|c| c.title.clone()).unwrap_or_default();
                    self.state.in_chat_results = self
                        .state
                        .active_messages()
                        .iter()
                        .filter(|m| !m.is_deleted && m.body.to_ascii_lowercase().contains(&ql))
                        .map(|m| WireSearchResult {
                            message: m.clone(),
                            conversation_title: title.clone(),
                            snippet: aizu_core::rich_text::format_notification_body(&m.body, &m.body_ranges),
                        })
                        .collect();
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    let cid_copy = cid.clone();
                    let q_copy = q.clone();
                    cx.spawn(move || Msg::InChatSearchLoaded {
                        account_gen,
                        conversation_id: cid_copy,
                        query: q_copy,
                        result: core.search_messages(&q, Some(&cid), 40).map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::InChatSearchLoaded { account_gen, conversation_id, query, result } => {
                if account_gen == self.state.account_gen
                    && self.state.active_conversation_id.as_deref() == Some(conversation_id.as_str())
                    && self.state.in_chat_query == query
                    && let Ok(res) = result
                {
                    self.state.in_chat_results = res;
                }
            }
            Msg::JumpToMessage { conversation_id, message_id } => {
                self.state.overlay = Overlay::None;
                if self.state.active_conversation_id.as_deref() != Some(conversation_id.as_str()) {
                    self.select_conversation(conversation_id, cx);
                }
                self.state.highlighted_message_id = Some(message_id);
                cx.after(Duration::from_secs(3), Msg::ClearHighlight);
            }

            // Composer & sending
            Msg::ComposerEdit(action) => {
                self.state.composer.perform(action);
                // Throttled typing indicator (every 8s while actively typing).
                if !self.state.options.demo
                    && !self.state.composer.text().trim().is_empty()
                    && self.state.last_typing_sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(8))
                    && let (Some(core), Some(cid)) =
                        (self.state.core.clone(), self.state.active_conversation_id.clone())
                {
                    self.state.last_typing_sent = Some(Instant::now());
                    cx.spawn(move || {
                        let _ = core.send_typing(&cid, true);
                        Msg::ActionCompleted(Ok(()))
                    });
                }
            }
            Msg::ComposerEscape => {
                if !matches!(self.state.overlay, Overlay::None) {
                    self.state.overlay = Overlay::None;
                } else if self.state.emoji_popover_open {
                    self.state.emoji_popover_open = false;
                } else if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
                    if let Some(cid) = self.state.active_conversation_id.clone() {
                        self.restore_draft_after_edit(&cid);
                    } else {
                        self.state.composer_mode = ComposerMode::Normal;
                        self.state.composer = EditorContent::new("");
                    }
                } else if !matches!(self.state.composer_mode, ComposerMode::Normal) {
                    self.state.composer_mode = ComposerMode::Normal;
                }
            }
            Msg::ComposerUpWhenEmpty => {
                if let Some(last_mine) = self
                    .state
                    .active_messages()
                    .iter()
                    .rev()
                    .find(|m| {
                        m.is_outgoing()
                            && !m.is_deleted
                            && !m.is_view_once
                            && !m.body.is_empty()
                            && !matches!(m.status, Some(MessageStatus::Error | MessageStatus::Sending))
                            && m.error_text.is_none()
                    })
                {
                    let id = last_mine.id.clone();
                    let base_revision_ts = last_mine.edit_timestamp.unwrap_or(last_mine.timestamp);
                    let (editable_body, edit_mentions) =
                        aizu_core::rich_text::decode_rich_text_for_editing(
                            &last_mine.body,
                            &last_mine.body_ranges,
                        );
                    self.stow_active_draft_before_edit();
                    self.state.composer_mode = ComposerMode::Edit {
                        message_id: id,
                        original_body: editable_body.clone(),
                        base_revision_ts,
                    };
                    self.state.composer = EditorContent::new(&editable_body);
                    self.state.active_mentions = edit_mentions;
                }
            }
            Msg::ComposerPasteNonText => {
                if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
                    return;
                }
                let Some(target_cid) = self.state.active_conversation_id.clone() else {
                    return;
                };
                let Some(paste_dir) = self.ensure_paste_temp_dir() else {
                    return;
                };
                let account_gen = self.state.account_gen;
                self.state.pending_clipboard_pastes =
                    self.state.pending_clipboard_pastes.saturating_add(1);
                static PASTE_SEQ: AtomicU64 = AtomicU64::new(1);
                let seq = PASTE_SEQ.fetch_add(1, Ordering::Relaxed);
                let clip = cx.clipboard_read();
                cx.spawn(move || {
                    let mimes = clip.types();
                    let picked = [("image/png", "png"), ("image/jpeg", "jpg"), ("image/webp", "webp")]
                        .into_iter()
                        .find(|(m, _)| mimes.iter().any(|x| x == m));

                    let result = picked.and_then(|(mime, ext)| {
                        let bytes = clip.read_type(mime, Duration::from_secs(2), 25 * 1024 * 1024)?;
                        let now = chrono::Utc::now();
                        let stamp = now.format("%Y%m%d-%H%M%S");
                        let nanos = now.timestamp_subsec_nanos();
                        let name = format!("clipboard-{stamp}-{seq:04}.{ext}");
                        let dest = paste_dir.join(format!("paste-{stamp}-{nanos:09}-{seq:04}.{ext}"));
                        // Create exclusively with `0o600` inside our `O_EXCL` `0o700` TempDir so
                        // no other local user can pre-create, read, or swap the clipboard file!
                        let mut file = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&dest)
                            .ok()?;
                        if file.write_all(&bytes).is_err() {
                            drop(file);
                            let _ = fs::remove_file(&dest);
                            return None;
                        }
                        Some((account_gen, target_cid, dest, name, bytes.len() as u64))
                    });
                    Msg::ClipboardImageReady(result)
                });
            }
            Msg::ClipboardImageReady(Some((account_gen, target_cid, path, file_name, size_bytes))) => {
                self.state.pending_clipboard_pastes =
                    self.state.pending_clipboard_pastes.saturating_sub(1);
                if account_gen != self.state.account_gen {
                    let _ = fs::remove_file(&path);
                    return;
                }
                let att = StagedAttachment {
                    path,
                    file_name,
                    size_bytes,
                    is_image: true,
                    is_temp: true,
                    is_voice_note: false,
                    duration_ms: None,
                    draft_voice_note_id: None,
                    draft_attachment_id: None,
                };
                let in_edit = matches!(self.state.composer_mode, ComposerMode::Edit { .. });
                if matches!(self.state.phase, Phase::Ready)
                    && !in_edit
                    && self.state.active_conversation_id.as_deref() == Some(target_cid.as_str())
                {
                    self.state.staged_attachments.push(att);
                } else if self.state.conversations.iter().any(|c| c.id == target_cid) {
                    // Preserve late-completing pastes in the conversation's stowed draft even if
                    // the user switched chats, opened Edit, opened Linking, or entered discovery!
                    self.state.drafts.entry(target_cid).or_default().attachments.push(att);
                } else {
                    let _ = fs::remove_file(att.path);
                }
            }
            Msg::ClipboardImageReady(None) => {
                self.state.pending_clipboard_pastes =
                    self.state.pending_clipboard_pastes.saturating_sub(1);
            }
            Msg::ComposerSubmit => {
                let Some(cid) = self.state.active_conversation_id.clone() else {
                    return;
                };
                let body = self.state.composer.text();
                let trimmed = body.trim().to_owned();
                if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
                    if trimmed.is_empty() {
                        return;
                    }
                    let ComposerMode::Edit {
                        message_id,
                        original_body,
                        base_revision_ts,
                    } = std::mem::take(&mut self.state.composer_mode)
                    else {
                        unreachable!();
                    };
                    let edit_mentions = std::mem::take(&mut self.state.active_mentions);
                    self.restore_draft_after_edit(&cid);
                    self.state.emoji_popover_open = false;
                    self.state.last_typing_sent = None;
                    if self.state.options.demo {
                        if let Some(list) = self.state.messages.get_mut(&cid)
                            && let Some(m) = list.iter_mut().find(|m| m.id == message_id)
                        {
                            let (wire_body, _, _) =
                                aizu_core::rich_text::encode_outbound_rich_text(&trimmed, &edit_mentions);
                            m.body = wire_body;
                            m.is_edited = true;
                        }
                    } else if let Some(core) = self.state.core.clone() {
                        let account_gen = self.state.account_gen;
                        cx.spawn(move || {
                            let res = core
                                .edit_message_with_mentions(
                                    &cid,
                                    &message_id,
                                    &trimmed,
                                    &edit_mentions,
                                    Some(base_revision_ts),
                                )
                                .map_err(|e| e.to_string());
                            Msg::EditCompleted {
                                account_gen,
                                conversation_id: cid,
                                message_id,
                                original_body,
                                base_revision_ts,
                                attempted_body: trimmed,
                                attempted_mentions: edit_mentions,
                                result: res,
                            }
                        });
                    }
                    return;
                }
                if trimmed.is_empty() && self.state.staged_attachments.is_empty() {
                    return;
                }

                if self.state.options.demo {
                    let mode = std::mem::take(&mut self.state.composer_mode);
                    let staged = std::mem::take(&mut self.state.staged_attachments);
                    let mentions = std::mem::take(&mut self.state.active_mentions);
                    self.state.composer = EditorContent::new("");
                    self.state.drafts.remove(&cid);
                    self.state.emoji_popover_open = false;
                    self.state.last_typing_sent = None;
                    self.state.snap_bottom_token += 1;

                    self.state.demo_next_msg_id += 1;
                    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                    let quote = match mode {
                        ComposerMode::Reply { author_name, preview, .. } => Some(WireQuote {
                            id: now_ms.saturating_sub(1000),
                            author_id: "demo-reply".into(),
                            author_name,
                            text: preview,
                            has_attachment: false,
                            referenced_message_not_found: false,
                        }),
                        _ => None,
                    };
                    let attachments: Vec<WireAttachment> = staged
                        .into_iter()
                        .enumerate()
                        .map(|(i, s)| WireAttachment {
                            index: i,
                            content_type: if s.is_image {
                                "image/png".into()
                            } else {
                                "application/octet-stream".into()
                            },
                            file_name: Some(s.file_name),
                            size: s.size_bytes,
                            width: None,
                            height: None,
                            caption: None,
                            is_voice_note: false,
                            duration_ms: None,
                            path: Some(s.path.display().to_string()),
                            thumbnail_path: None,
                            local_key: None,
                            version: None,
                            pending: false,
                            blur_hash: None,
                        })
                        .collect();
                    let (wire_body, proto_ranges, _) =
                        aizu_core::rich_text::encode_outbound_rich_text(&trimmed, &mentions);
                    let demo_ranges: Vec<aizu_protocol::WireBodyRange> = proto_ranges
                        .into_iter()
                        .filter_map(|r| {
                            let start = r.start?;
                            let length = r.length?;
                            match r.associated_value? {
                                aizu_core::proto::signalservice::body_range::AssociatedValue::MentionAci(aci) => {
                                    let name = mentions
                                        .iter()
                                        .find(|(_, a)| a.eq_ignore_ascii_case(&aci))
                                        .map(|(n, _)| n.clone());
                                    Some(aizu_protocol::WireBodyRange {
                                        start,
                                        length,
                                        kind: aizu_protocol::BodyRangeKind::Mention,
                                        mention_aci: Some(aci),
                                        mention_name: name,
                                    })
                                }
                                aizu_core::proto::signalservice::body_range::AssociatedValue::Style(s) => {
                                    let kind = match s {
                                        1 => aizu_protocol::BodyRangeKind::Bold,
                                        2 => aizu_protocol::BodyRangeKind::Italic,
                                        3 => aizu_protocol::BodyRangeKind::Spoiler,
                                        4 => aizu_protocol::BodyRangeKind::Strikethrough,
                                        5 => aizu_protocol::BodyRangeKind::Monospace,
                                        _ => return None,
                                    };
                                    Some(aizu_protocol::WireBodyRange {
                                        start,
                                        length,
                                        kind,
                                        mention_aci: None,
                                        mention_name: None,
                                    })
                                }
                                _ => None,
                            }
                        })
                        .collect();
                    let msg = WireMessage {
                        id: format!("demo-sent-{}", self.state.demo_next_msg_id),
                        conversation_id: cid.clone(),
                        timestamp: now_ms,
                        received_at: now_ms,
                        server_timestamp: Some(now_ms),
                        kind: MessageKind::Outgoing,
                        author_id: "demo-self".into(),
                        author_name: "You".into(),
                        author_color: "ultramarine".into(),
                        body: wire_body,
                        body_incomplete: false,
                        body_ranges: demo_ranges,
                        is_edited: false,
                        edit_timestamp: None,
                        is_deleted: false,
                        is_view_once: false,
                        expire_timer: 0,
                        expiration_start_timestamp: None,
                        status: Some(MessageStatus::Delivered),
                        error_text: None,
                        quote,
                        reactions: vec![],
                        attachments,
                        link_previews: vec![],
                        sticker_emoji: None,
                        is_sticker: false,
                        has_story_reply: false,
                    };
                    self.upsert_message(msg, cx);
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == cid) {
                        c.last_message = Some(trimmed);
                        c.last_message_timestamp = Some(now_ms);
                        c.active_at = Some(now_ms);
                        c.last_message_status = Some("delivered".into());
                    }
                    return;
                }

                let Some(core) = self.state.core.clone() else {
                    return;
                };
                let op_epoch = core.current_account_epoch();
                let account_gen = self.state.account_gen;
                let stale_subs = self
                    .state
                    .stale_submission_ids
                    .get(&cid)
                    .cloned()
                    .unwrap_or_default();

                // Atomically stash THIS submission's caption in its own isolated
                // `aizu_pending_submissions` row, clear `conversations.json["draft"]`, AND delete
                // any stale prior submission rows BEFORE clearing the composer or launching the
                // worker! If SQLCipher fails (e.g. disk full), abort submit with an explicit banner
                // and leave all user input intact in the composer!
                let submission_id = match core.begin_submission_draft_with_mentions_and_stale(
                    op_epoch,
                    &cid,
                    &trimmed,
                    &self.state.active_mentions,
                    true,
                    &stale_subs,
                ) {
                    Ok(sid) => {
                        self.state.stale_submission_ids.remove(&cid);
                        if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == cid) {
                            c.draft = None;
                            c.draft_timestamp = None;
                            c.draft_mentions.clear();
                        }
                        sid
                    }
                    Err(e) => {
                        log::warn!("begin_submission_draft_with_stale({cid}) failed: {e}");
                        self.state.status_banner = Some((
                            format!("Unable to save message before sending ({e}) — your draft was kept."),
                            true,
                        ));
                        return;
                    }
                };

                let mode = std::mem::take(&mut self.state.composer_mode);
                let staged = std::mem::take(&mut self.state.staged_attachments);
                let quote_id = match &mode {
                    ComposerMode::Reply { message_id, .. } => Some(message_id.clone()),
                    _ => None,
                };
                let mut pending_text = (!trimmed.is_empty()).then_some(trimmed);
                let mut pending_mentions = std::mem::take(&mut self.state.active_mentions);
                let mut pending_quote_id = quote_id;
                let mut pending_mode = mode;
                let mut pending_sub_id = submission_id;
                self.state.composer = EditorContent::new("");
                self.state.drafts.remove(&cid);
                self.state.emoji_popover_open = false;
                self.state.last_typing_sent = None;
                self.state.snap_bottom_token += 1;

                // Partition staged attachments IN EXACT USER-STAGED ORDER matching Signal-Desktop
                // `Attachment.std.ts:807-850`:
                // - Consecutive non-GIF visual media (images & playable videos) batch into albums
                //   of up to 32 attachments per `DataMessage`.
                // - Documents, PDFs, GIFs, audio, unknown files stay standalone 1-attachment
                //   `DataMessage`s in their exact user-staged position (NEVER reordered behind
                //   later photos, and retaining caption + quote when staged first!).
                // - Voice notes stay standalone 1-attachment `DataMessage`s with empty body; if
                //   caption text hasn't been emitted before a leading voice note, emit a text-only
                //   `SendUnit` right before that voice note.
                const MAX_MEDIA_ALBUM_ATTACHMENTS: usize = 32;
                struct SendUnit {
                    body: String,
                    quote_id: Option<String>,
                    mode: ComposerMode,
                    mentions: Vec<(String, String)>,
                    submission_id: Option<String>,
                    attachments: Vec<StagedAttachment>,
                }

                let mut units: Vec<SendUnit> = Vec::new();
                let mut visual_run: Vec<StagedAttachment> = Vec::new();

                let flush_visual_run = |visual_run: &mut Vec<StagedAttachment>,
                                        units: &mut Vec<SendUnit>,
                                        pending_text: &mut Option<String>,
                                        pending_mentions: &mut Vec<(String, String)>,
                                        pending_quote_id: &mut Option<String>,
                                        pending_mode: &mut ComposerMode,
                                        pending_sub_id: &mut Option<String>| {
                    if visual_run.is_empty() {
                        return;
                    }
                    let chunk = std::mem::take(visual_run);
                    let body = pending_text.take().unwrap_or_default();
                    let mentions = if !body.is_empty() {
                        std::mem::take(pending_mentions)
                    } else {
                        Vec::new()
                    };
                    let sub_id = if !body.is_empty() {
                        pending_sub_id.take()
                    } else {
                        None
                    };
                    let qid = pending_quote_id.take();
                    let unit_mode = if qid.is_some() {
                        std::mem::replace(pending_mode, ComposerMode::Normal)
                    } else {
                        ComposerMode::Normal
                    };
                    units.push(SendUnit {
                        body,
                        quote_id: qid,
                        mode: unit_mode,
                        mentions,
                        submission_id: sub_id,
                        attachments: chunk,
                    });
                };

                let has_non_voice_unit = pending_text.is_some()
                    || staged
                        .iter()
                        .any(|s| !(s.is_voice_note || s.draft_voice_note_id.is_some()));

                for s in staged {
                    if s.is_voice_note || s.draft_voice_note_id.is_some() {
                        flush_visual_run(
                            &mut visual_run,
                            &mut units,
                            &mut pending_text,
                            &mut pending_mentions,
                            &mut pending_quote_id,
                            &mut pending_mode,
                            &mut pending_sub_id,
                        );
                        if let Some(body) = pending_text.take() {
                            let qid = pending_quote_id.take();
                            let unit_mode = if qid.is_some() {
                                std::mem::replace(&mut pending_mode, ComposerMode::Normal)
                            } else {
                                ComposerMode::Normal
                            };
                            units.push(SendUnit {
                                body,
                                quote_id: qid,
                                mode: unit_mode,
                                mentions: std::mem::take(&mut pending_mentions),
                                submission_id: pending_sub_id.take(),
                                attachments: Vec::new(),
                            });
                        }
                        // Only attach a reply quote to a leading voice note when there are NO
                        // non-voice units (text/photos/files) in this submission (Round 18 L1)!
                        let qid = if !has_non_voice_unit {
                            pending_quote_id.take()
                        } else {
                            None
                        };
                        let unit_mode = if qid.is_some() {
                            std::mem::replace(&mut pending_mode, ComposerMode::Normal)
                        } else {
                            ComposerMode::Normal
                        };
                        units.push(SendUnit {
                            body: String::new(),
                            quote_id: qid,
                            mode: unit_mode,
                            mentions: Vec::new(),
                            submission_id: None,
                            attachments: vec![s],
                        });
                    } else if Self::is_batchable_visual_media(&s) {
                        visual_run.push(s);
                        if visual_run.len() >= MAX_MEDIA_ALBUM_ATTACHMENTS {
                            flush_visual_run(
                                &mut visual_run,
                                &mut units,
                                &mut pending_text,
                                &mut pending_mentions,
                                &mut pending_quote_id,
                                &mut pending_mode,
                                &mut pending_sub_id,
                            );
                        }
                    } else {
                        flush_visual_run(
                            &mut visual_run,
                            &mut units,
                            &mut pending_text,
                            &mut pending_mentions,
                            &mut pending_quote_id,
                            &mut pending_mode,
                            &mut pending_sub_id,
                        );
                        let body = pending_text.take().unwrap_or_default();
                        let mentions = if !body.is_empty() {
                            std::mem::take(&mut pending_mentions)
                        } else {
                            Vec::new()
                        };
                        let sub_id = if !body.is_empty() {
                            pending_sub_id.take()
                        } else {
                            None
                        };
                        let qid = pending_quote_id.take();
                        let unit_mode = if qid.is_some() {
                            std::mem::replace(&mut pending_mode, ComposerMode::Normal)
                        } else {
                            ComposerMode::Normal
                        };
                        units.push(SendUnit {
                            body,
                            quote_id: qid,
                            mode: unit_mode,
                            mentions,
                            submission_id: sub_id,
                            attachments: vec![s],
                        });
                    }
                }
                flush_visual_run(
                    &mut visual_run,
                    &mut units,
                    &mut pending_text,
                    &mut pending_mentions,
                    &mut pending_quote_id,
                    &mut pending_mode,
                    &mut pending_sub_id,
                );
                if let Some(body) = pending_text.take() {
                    let qid = pending_quote_id.take();
                    let unit_mode = if qid.is_some() {
                        std::mem::replace(&mut pending_mode, ComposerMode::Normal)
                    } else {
                        ComposerMode::Normal
                    };
                    units.push(SendUnit {
                        body,
                        quote_id: qid,
                        mode: unit_mode,
                        mentions: std::mem::take(&mut pending_mentions),
                        submission_id: pending_sub_id.take(),
                        attachments: Vec::new(),
                    });
                }

                // Acquire `LocalSubmitGuard` SYNCHRONOUSLY on the UI thread BEFORE spawning the
                // worker so clean window close waits for Pass 1 (local attachment staging into
                // `attachments.noindex` + SQLCipher `save_message`) BEFORE deleting clipboard temp
                // files or closing SQLCipher, while NEVER blocking close on Pass 2 CDN/WS I/O!
                let submit_guard = core.acquire_local_submit_guard().ok();
                let core_send = core.clone();
                let cid_send = cid.clone();
                cx.spawn(move || {
                    let mut persisted_units: Vec<aizu_core::net::PersistedOutgoingMessage> =
                        Vec::with_capacity(units.len());
                    let mut last_msg: Option<WireMessage> = None;
                    let mut first_err: Option<String> = None;
                    let mut failed_text = String::new();
                    let mut failed_text_touched = false;
                    let mut failed_atts: Vec<StagedAttachment> = Vec::new();
                    let mut failed_mode = ComposerMode::Normal;
                    let mut failed_mentions: Vec<(String, String)> = Vec::new();
                    let mut failed_sub_id: Option<String> = None;
                    let mut failed_submit_id: Option<u64> = None;

                    // Pass 1 (100% local disk + SQLCipher, zero network I/O).
                    for unit in units {
                        let composer_atts: Vec<aizu_core::ComposerAttachment> = unit
                            .attachments
                            .iter()
                            .map(|s| {
                                if let Some(ref did) = s.draft_voice_note_id {
                                    aizu_core::ComposerAttachment::DraftVoiceNote {
                                        draft_id: did.clone(),
                                        duration_ms: s.duration_ms.unwrap_or(100),
                                    }
                                } else if let Some(ref did) = s.draft_attachment_id {
                                    aizu_core::ComposerAttachment::DraftAttachment {
                                        draft_id: did.clone(),
                                        file_name: s.file_name.clone(),
                                        content_type: Self::content_type_for_staged(s).to_owned(),
                                    }
                                } else {
                                    aizu_core::ComposerAttachment::FilePath(s.path.clone())
                                }
                            })
                            .collect();
                        let temp_paths: Vec<PathBuf> = unit
                            .attachments
                            .iter()
                            .filter(|s| s.is_temp)
                            .map(|s| s.path.clone())
                            .collect();
                        match core_send.persist_message_locally_for_epoch(
                            op_epoch,
                            &cid_send,
                            &unit.body,
                            unit.quote_id.as_deref(),
                            &composer_atts,
                            &unit.mentions,
                            unit.submission_id.as_deref(),
                        ) {
                            Ok(persisted) => {
                                for tp in temp_paths {
                                    let _ = fs::remove_file(tp);
                                }
                                persisted_units.push(persisted);
                            }
                            Err(e) => {
                                let err_str = e.to_string();
                                if first_err.is_none() {
                                    first_err = Some(err_str.clone());
                                }
                                if failed_submit_id.is_none()
                                    && let Some(ref g) = submit_guard
                                {
                                    failed_submit_id = Some(g.record_failure(err_str));
                                }
                                if !unit.body.is_empty() {
                                    if failed_text.is_empty() {
                                        failed_text = unit.body;
                                    } else {
                                        failed_text.push('\n');
                                        failed_text.push_str(&unit.body);
                                    }
                                    failed_text_touched = true;
                                }
                                if failed_sub_id.is_none() {
                                    failed_sub_id = unit.submission_id;
                                }
                                failed_atts.extend(unit.attachments);
                                failed_mentions.extend(unit.mentions);
                                if matches!(failed_mode, ComposerMode::Normal)
                                    && !matches!(unit.mode, ComposerMode::Normal)
                                {
                                    failed_mode = unit.mode;
                                }
                            }
                        }
                    }
                    drop(submit_guard);

                    // Pass 2 (network I/O):
                    // - If `failed_submit_id.is_some()`, `prepare_clean_shutdown` WILL veto closing,
                    //   so still transmit any units that persisted cleanly!
                    // - If `core_send.is_shutting_down()` is true and Pass 1 had zero failures,
                    //   explicitly mark persisted units as interrupted/retryable (`Error` +
                    //   `MessageUpdated`) so if shutdown is later vetoed for another reason (e.g.
                    //   an unsaved voice note) they immediately expose Retry instead of stranding
                    //   in `Sending` (Round 18 M5)!
                    if core_send.is_shutting_down() && failed_submit_id.is_none() {
                        for persisted in persisted_units {
                            core_send.mark_persisted_message_interrupted(persisted);
                        }
                    } else {
                        for persisted in persisted_units {
                            match core_send.transmit_persisted_message(persisted) {
                                Ok(w) => {
                                    if w.is_some() {
                                        last_msg = w;
                                    }
                                }
                                Err(e) => {
                                    if first_err.is_none() {
                                        first_err = Some(e.to_string());
                                    }
                                }
                            }
                        }
                    }

                    match first_err {
                        None => Msg::MessageSent {
                            account_gen,
                            conversation_id: cid_send,
                            submission_id: None,
                            failed_submit_id: None,
                            failed_draft: None,
                            result: Ok(last_msg),
                        },
                        Some(err) => {
                            let failed_draft = if failed_text_touched
                                || !failed_atts.is_empty()
                                || !failed_mentions.is_empty()
                                || !matches!(failed_mode, ComposerMode::Normal)
                            {
                                Some(SavedDraft {
                                    text: failed_text,
                                    text_touched: failed_text_touched,
                                    attachments: failed_atts,
                                    mode: failed_mode,
                                    mentions: failed_mentions,
                                })
                            } else {
                                None
                            };
                            Msg::MessageSent {
                                account_gen,
                                conversation_id: cid_send,
                                submission_id: failed_sub_id,
                                failed_submit_id,
                                failed_draft,
                                result: Err(err),
                            }
                        }
                    }
                });
            }
            Msg::MessageSent {
                account_gen,
                conversation_id,
                submission_id,
                failed_submit_id,
                failed_draft,
                result,
            } => {
                if let Some(fid) = failed_submit_id
                    && let Some(core) = self.state.core.as_ref()
                {
                    core.ack_failed_local_submit(fid);
                }
                if account_gen != self.state.account_gen {
                    if let Some(draft) = failed_draft {
                        Self::unlink_temp_attachments(&draft.attachments);
                    }
                    return;
                }
                match result {
                    Ok(Some(msg)) => {
                        if let Some(sid) = submission_id
                            && let Some(core) = self.state.core.as_ref()
                        {
                            core.delete_pending_submission(&sid);
                        }
                        self.upsert_message(msg, cx);
                        self.state.snap_bottom_token += 1;
                    }
                    Ok(None) => {
                        if let Some(sid) = submission_id
                            && let Some(core) = self.state.core.as_ref()
                        {
                            core.delete_pending_submission(&sid);
                        }
                    }
                    Err(e) => {
                        // Restore/merge FULL unsent draft (text, staged attachments, reply mode,
                        // AND mentions) when sending failed before persisting a retryable message
                        // row — AND atomically persist the restored text + delete `submission_id`
                        // inside ONE SQLCipher savepoint (eliminating any crash duplication window
                        // and tracking stale submission IDs if the write fails!).
                        let sub_ids: Vec<String> = submission_id.clone().into_iter().collect();
                        let mut handled_submission = false;
                        if let Some(mut draft) = failed_draft {
                            let draft_has_text = draft.text_touched || !draft.text.is_empty();
                            let is_active_chat = self.state.active_conversation_id.as_deref()
                                == Some(conversation_id.as_str());
                            let in_edit_mode =
                                matches!(self.state.composer_mode, ComposerMode::Edit { .. });
                            if is_active_chat && !in_edit_mode {
                                let cur_text = self.state.composer.text();
                                if cur_text.trim().is_empty() {
                                    if !draft.text.is_empty() {
                                        self.state.composer = EditorContent::new(&draft.text);
                                    }
                                } else if !draft.text.is_empty() {
                                    let merged = format!("{}\n{}", draft.text, cur_text);
                                    self.state.composer = EditorContent::new(&merged);
                                }
                                if !draft.mentions.is_empty() {
                                    draft.mentions.append(&mut self.state.active_mentions);
                                    self.state.active_mentions = draft.mentions;
                                }
                                if !draft.attachments.is_empty() {
                                    draft.attachments.append(&mut self.state.staged_attachments);
                                    self.state.staged_attachments = draft.attachments;
                                }
                                if matches!(self.state.composer_mode, ComposerMode::Normal)
                                    && !matches!(draft.mode, ComposerMode::Normal)
                                {
                                    self.state.composer_mode = draft.mode;
                                }
                                if draft_has_text {
                                    let active_text = self.state.composer.text();
                                    let active_mentions = self.state.active_mentions.clone();
                                    let _ = self.persist_conversation_draft_text_with_subs(
                                        &conversation_id,
                                        &active_text,
                                        &active_mentions,
                                        &sub_ids,
                                    );
                                    handled_submission = true;
                                }
                            } else if self.state.conversations.iter().any(|c| c.id == conversation_id)
                                && !draft.is_empty()
                            {
                                let persist_info = if let Some(existing) =
                                    self.state.drafts.get_mut(&conversation_id)
                                {
                                    if draft_has_text {
                                        if existing.text.trim().is_empty() {
                                            existing.text = draft.text;
                                        } else if !draft.text.is_empty() {
                                            existing.text = format!("{}\n{}", draft.text, existing.text);
                                        }
                                        existing.text_touched = true;
                                    }
                                    if !draft.attachments.is_empty() {
                                        draft.attachments.append(&mut existing.attachments);
                                        existing.attachments = draft.attachments;
                                    }
                                    if !draft.mentions.is_empty() {
                                        draft.mentions.append(&mut existing.mentions);
                                        existing.mentions = draft.mentions;
                                    }
                                    if matches!(existing.mode, ComposerMode::Normal)
                                        && !matches!(draft.mode, ComposerMode::Normal)
                                    {
                                        existing.mode = draft.mode;
                                    }
                                    draft_has_text.then(|| (existing.text.clone(), existing.mentions.clone()))
                                } else {
                                    let info = draft_has_text.then(|| (draft.text.clone(), draft.mentions.clone()));
                                    self.state.drafts.insert(conversation_id.clone(), draft);
                                    info
                                };
                                if let Some((merged_text, merged_mentions)) = persist_info {
                                    let _ = self.persist_conversation_draft_text_with_subs(
                                        &conversation_id,
                                        &merged_text,
                                        &merged_mentions,
                                        &sub_ids,
                                    );
                                    handled_submission = true;
                                }
                            } else {
                                Self::unlink_temp_attachments(&draft.attachments);
                            }
                        }
                        if !handled_submission
                            && let Some(sid) = submission_id
                            && let Some(core) = self.state.core.as_ref()
                        {
                            core.delete_pending_submission(&sid);
                        }
                        self.state.status_banner = Some((format!("Failed to send message: {e}"), true));
                    }
                }
            }
            Msg::EditCompleted {
                account_gen,
                conversation_id,
                message_id,
                original_body,
                base_revision_ts,
                attempted_body,
                attempted_mentions,
                result,
            } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(None) => {}
                    Ok(Some(partial_warn)) => {
                        // Revision was ALREADY committed locally with failed recipients + Retry
                        // button — NEVER reopen `ComposerMode::Edit` (which would create a newer
                        // revision targeting the failed one and strand recipients who missed it!).
                        self.state.status_banner = Some((
                            format!(
                                "Edit saved but not yet delivered to all recipients ({partial_warn}) — click Retry on the message to resend."
                            ),
                            true,
                        ));
                    }
                    Err(e) => {
                        let superseded_by_remote = e.contains("edited on another device");
                        // Never discard the user's edited text or mentions when an edit fails BEFORE
                        // committing (unless a newer linked-device edit superseded our base revision,
                        // in which case reopening the stale edit would overwrite the newer revision!).
                        if !superseded_by_remote {
                            if self.state.active_conversation_id.as_deref() == Some(conversation_id.as_str())
                                && !matches!(self.state.composer_mode, ComposerMode::Edit { .. })
                            {
                                self.stow_active_draft_before_edit();
                                self.state.composer_mode = ComposerMode::Edit {
                                    message_id,
                                    original_body,
                                    base_revision_ts,
                                };
                                self.state.composer = EditorContent::new(&attempted_body);
                                self.state.active_mentions = attempted_mentions;
                                cx.focus("composer-input");
                            } else if self.state.conversations.iter().any(|c| c.id == conversation_id) {
                                self.state.pending_failed_edits.insert(
                                    conversation_id,
                                    (
                                        message_id,
                                        original_body,
                                        base_revision_ts,
                                        attempted_body,
                                        attempted_mentions,
                                    ),
                                );
                            }
                        }
                        self.state.status_banner = Some((format!("Failed to edit message: {e}"), true));
                    }
                }
            }

            Msg::StartReply(message_id) => {
                if let Some(m) = self.state.active_messages().iter().find(|m| m.id == message_id) {
                    let preview = if m.body.is_empty() && !m.attachments.is_empty() {
                        "Attachment".to_owned()
                    } else {
                        aizu_core::rich_text::format_notification_body(&m.body, &m.body_ranges)
                    };
                    let author_name = m.author_name.clone();
                    // If currently editing another message, restore the stowed ordinary draft
                    // FIRST so switching directly from Edit -> Reply never overwrites or sends
                    // the edit buffer as a new reply!
                    if matches!(self.state.composer_mode, ComposerMode::Edit { .. }) {
                        if let Some(cid) = self.state.active_conversation_id.clone() {
                            self.restore_draft_after_edit(&cid);
                        } else {
                            self.state.composer = EditorContent::new("");
                        }
                    }
                    self.state.composer_mode =
                        ComposerMode::Reply { message_id, author_name, preview };
                    cx.focus("composer-input");
                }
            }
            Msg::StartEdit(message_id) => {
                if let Some(m) = self.state.active_messages().iter().find(|m| m.id == message_id)
                    && m.is_outgoing()
                    && !m.is_deleted
                    && !m.is_view_once
                    && !matches!(m.status, Some(MessageStatus::Error | MessageStatus::Sending))
                    && m.error_text.is_none()
                {
                    if m.body_incomplete {
                        self.state.status_banner = Some((
                            "Cannot edit this message until its full long-message text finishes downloading."
                                .into(),
                            true,
                        ));
                        return;
                    }
                    let base_revision_ts = m.edit_timestamp.unwrap_or(m.timestamp);
                    let (editable_body, edit_mentions) =
                        aizu_core::rich_text::decode_rich_text_for_editing(&m.body, &m.body_ranges);
                    self.stow_active_draft_before_edit();
                    self.state.composer_mode = ComposerMode::Edit {
                        message_id,
                        original_body: editable_body.clone(),
                        base_revision_ts,
                    };
                    self.state.composer = EditorContent::new(&editable_body);
                    self.state.active_mentions = edit_mentions;
                    cx.focus("composer-input");
                }
            }
            Msg::CancelComposerMode => {
                let was_edit = matches!(self.state.composer_mode, ComposerMode::Edit { .. });
                if was_edit {
                    if let Some(cid) = self.state.active_conversation_id.clone() {
                        self.restore_draft_after_edit(&cid);
                    } else {
                        self.state.composer_mode = ComposerMode::Normal;
                        self.state.composer = EditorContent::new("");
                    }
                } else {
                    self.state.composer_mode = ComposerMode::Normal;
                }
            }
            Msg::ToggleEmojiPopover => self.state.emoji_popover_open = !self.state.emoji_popover_open,
            Msg::InsertEmoji(emoji) => {
                self.state.composer.perform(EditorAction::Insert(emoji));
                self.state.emoji_popover_open = false;
                cx.focus("composer-input");
            }
            Msg::PickAttachments => {
                if let Some(win) = self.state.main_window {
                    cx.open_panel(win, FileDialog::new().title("Attach Files").multiple(), |paths| {
                        Msg::AttachmentsPicked(paths.unwrap_or_default())
                    });
                }
            }
            Msg::AttachmentsPicked(paths) | Msg::DropFiles(paths) => self.stage_files(paths, false),
            Msg::RemoveStagedAttachment(idx) => {
                if idx < self.state.staged_attachments.len() {
                    let removed = self.state.staged_attachments.remove(idx);
                    if removed.is_temp {
                        let _ = fs::remove_file(removed.path);
                    }
                    if let Some(did) = removed.draft_voice_note_id
                        && let Some(core) = self.state.core.as_ref()
                    {
                        core.delete_draft_voice_note(&did);
                    }
                    if let Some(did) = removed.draft_attachment_id
                        && let Some(core) = self.state.core.as_ref()
                    {
                        core.delete_draft_attachment(&did);
                    }
                }
            }
            Msg::CopyMessageText(t) => {
                cx.set_clipboard_text(&t);
                self.state.status_banner = Some(("Copied message text to clipboard.".into(), false));
            }
            Msg::CopyLink(url) => {
                cx.set_clipboard_text(&url);
                self.state.status_banner = Some(("Copied link to clipboard.".into(), false));
            }
            Msg::OpenReactionPicker(message_id) => {
                self.state.overlay = Overlay::ReactionPicker { message_id };
            }
            Msg::ToggleReaction { message_id, emoji, remove } => {
                if matches!(self.state.overlay, Overlay::ReactionPicker { .. }) {
                    self.state.overlay = Overlay::None;
                }
                if self.state.options.demo {
                    if let Some(cid) = self.state.active_conversation_id.clone()
                        && let Some(list) = self.state.messages.get_mut(&cid)
                        && let Some(m) = list.iter_mut().find(|m| m.id == message_id)
                    {
                        if remove {
                            m.reactions.retain(|r| !(r.is_me && r.emoji == emoji));
                        } else {
                            m.reactions.retain(|r| !r.is_me);
                            m.reactions.push(WireReaction {
                                emoji,
                                from_id: "demo-self".into(),
                                from_name: "You".into(),
                                timestamp: chrono::Utc::now().timestamp_millis().max(0) as u64,
                                is_me: true,
                            });
                        }
                    }
                } else if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || {
                        Msg::ActionCompleted(core.send_reaction(&message_id, &emoji, remove).map_err(|e| e.to_string()))
                    });
                }
            }
            Msg::RequestDeleteMessage { message_id, can_delete_for_everyone } => {
                self.state.overlay = Overlay::ConfirmDelete { message_id, can_delete_for_everyone };
            }
            Msg::ConfirmDeleteMessage { message_id, for_everyone } => {
                self.state.overlay = Overlay::None;
                if self.state.options.demo {
                    if let Some(cid) = self.state.active_conversation_id.clone()
                        && let Some(list) = self.state.messages.get_mut(&cid)
                    {
                        if for_everyone {
                            if let Some(m) = list.iter_mut().find(|m| m.id == message_id) {
                                m.is_deleted = true;
                                m.body.clear();
                            }
                        } else {
                            list.retain(|m| m.id != message_id);
                        }
                    }
                } else if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || {
                        Msg::ActionCompleted(core.delete_message(&message_id, for_everyone).map_err(|e| e.to_string()))
                    });
                }
            }
            Msg::RetryMessage(message_id) => {
                if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || Msg::ActionCompleted(core.retry_message(&message_id).map_err(|e| e.to_string())));
                }
            }
            Msg::ActionCompleted(Ok(())) => {}
            Msg::ActionCompleted(Err(e)) => {
                self.state.status_banner = Some((format!("Action failed: {e}"), true));
            }

            // Inspector & Conversation state mutations
            Msg::ToggleInspector => {
                self.state.inspector_open = !self.state.inspector_open;
                if self.state.inspector_open
                    && let Some(cid) = self.state.active_conversation_id.clone()
                    && self.state.inspector_tab != InspectorTab::Info
                {
                    self.load_gallery(cid, self.state.inspector_tab, cx);
                }
            }
            Msg::SetInspectorTab(tab) => {
                self.state.inspector_tab = tab;
                if let Some(cid) = self.state.active_conversation_id.clone() {
                    self.load_gallery(cid, tab, cx);
                }
            }
            Msg::TogglePin(id) => {
                let next = !self.state.conversations.iter().find(|c| c.id == id).is_some_and(|c| c.is_pinned);
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == id) {
                    c.is_pinned = next;
                }
                if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core.set_conversation_state(&id, json!({ "pinned": next })).map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::ToggleArchive(id) => {
                let next = !self.state.conversations.iter().find(|c| c.id == id).is_some_and(|c| c.is_archived);
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == id) {
                    c.is_archived = next;
                }
                if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core.set_conversation_state(&id, json!({ "archived": next })).map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::ToggleMarkUnread(id) => {
                let next = !self.state.conversations.iter().find(|c| c.id == id).is_some_and(|c| c.has_unread());
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == id) {
                    c.marked_unread = next;
                    if !next {
                        c.unread_count = 0;
                    }
                }
                if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core
                            .set_conversation_state(&id, json!({ "markedUnread": next }))
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::SetMute { conversation_id, mute_until } => {
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                    c.is_muted = mute_until > 0;
                    c.mute_expires_at = (mute_until > 0).then_some(mute_until);
                }
                if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core
                            .set_conversation_state(&conversation_id, json!({ "mutedUntil": mute_until }))
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::SetExpireTimer { conversation_id, secs } => {
                if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                    c.expire_timer = secs;
                }
                if !self.state.options.demo
                    && let Some(core) = self.state.core.clone()
                {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core
                            .set_expire_timer(&conversation_id, secs as u32)
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::LoadSafetyNumber(cid) => {
                if self.state.options.demo {
                    self.state.safety_number = Some(WireSafetyNumber {
                        conversation_id: cid,
                        number: "418297304519820471638291047561928374650192837465102938475610".into(),
                        verified: true,
                    });
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || {
                        let res = core.get_safety_number(&cid).map_err(|e| e.to_string());
                        Msg::SafetyNumberLoaded { account_gen, conversation_id: cid, result: res }
                    });
                }
            }
            Msg::SafetyNumberLoaded { account_gen, conversation_id, result } => {
                if account_gen != self.state.account_gen
                    || self.state.active_conversation_id.as_deref() != Some(conversation_id.as_str())
                {
                    return;
                }
                match result {
                    Ok(sn) => self.state.safety_number = Some(sn),
                    Err(e) => {
                        self.state.status_banner = Some((format!("Could not compute safety number: {e}"), true));
                    }
                }
            }
            Msg::SetVerified {
                conversation_id: cid,
                expected_safety_number,
                verified,
            } => {
                if self.state.options.demo {
                    if let Some(sn) = &mut self.state.safety_number
                        && sn.conversation_id == cid
                        && sn.number == expected_safety_number
                    {
                        sn.verified = verified;
                    }
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == cid) {
                        c.is_verified = verified;
                    }
                } else if let Some(core) = self.state.core.clone() {
                    let op_epoch = core.current_account_epoch();
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::VerifiedToggled {
                        account_gen,
                        conversation_id: cid.clone(),
                        result: core
                            .set_verified_explicit(op_epoch, &cid, &expected_safety_number, verified)
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::VerifiedToggled { account_gen, conversation_id, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(v) => {
                        if let Some(sn) = &mut self.state.safety_number
                            && sn.conversation_id == conversation_id
                        {
                            sn.verified = v;
                        }
                        if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                            c.is_verified = v;
                        }
                    }
                    Err(e) => {
                        // Refresh safety number immediately (e.g. contact's identity key rotated
                        // while the inspector was open!).
                        self.state.safety_number = None;
                        cx.send(Msg::LoadSafetyNumber(conversation_id));
                        self.state.status_banner = Some((format!("Verification update rejected: {e}"), true));
                    }
                }
            }
            Msg::GalleryLoaded { account_gen, conversation_id, tab, result } => {
                if account_gen != self.state.account_gen
                    || self.state.active_conversation_id.as_deref() != Some(conversation_id.as_str())
                    || self.state.inspector_tab != tab
                {
                    return;
                }
                if let Ok(items) = result {
                    self.state.gallery_items = items;
                }
            }

            // Media & Lightbox
            Msg::MediaDecoded { account_gen, key, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(img) => self.state.media_cache.insert(key, img),
                    Err(err) => {
                        log::warn!("media decode failed for {key}: {err}");
                        self.state.media_cache.mark_failed(&key);
                    }
                }
            }
            Msg::OpenAttachment { message_id, attachment_index } => {
                let found = self.state.active_messages().iter().find(|m| m.id == message_id).and_then(|m| {
                    let a = m.attachments.get(attachment_index)?;
                    Some((
                        a.file_name.clone().unwrap_or_else(|| a.content_type.clone()),
                        format!("{} · {}", m.author_name, format_bytes(a.size)),
                        a.is_image(),
                    ))
                });
                let Some((title, subtitle, is_image)) = found else {
                    return;
                };
                let key = format!("att:{message_id}:{attachment_index}");
                if self.state.options.demo && is_image {
                    self.state.overlay = Overlay::Lightbox {
                        message_id,
                        attachment_index,
                        title,
                        subtitle,
                        image_key: key,
                        file_path: None,
                    };
                    return;
                }
                if let Some(core) = self.state.core.clone() {
                    self.state.media_cache.clear_failed(&key);
                    if is_image {
                        self.state.overlay = Overlay::Lightbox {
                            message_id: message_id.clone(),
                            attachment_index,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            image_key: key.clone(),
                            file_path: None,
                        };
                    }
                    let inline_key = key.clone();
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || {
                        let res = core
                            .resolve_attachment(&message_id, attachment_index, false)
                            .map_err(|e| e.to_string())
                            .and_then(|r| {
                                r.path.map(PathBuf::from).ok_or_else(|| "Attachment unavailable on Signal CDN".into())
                            });
                        let _ = inline_key;
                        Msg::AttachmentResolvedForOpen {
                            account_gen,
                            message_id,
                            attachment_index,
                            title,
                            subtitle,
                            is_image,
                            result: res,
                        }
                    });
                }
            }
            Msg::AttachmentResolvedForOpen {
                account_gen,
                message_id,
                attachment_index,
                title,
                subtitle,
                is_image,
                result,
            } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(path) => {
                        if is_image {
                            // Only update the lightbox if it is still open for THIS exact `(message_id, attachment_index)`!
                            let still_same_attachment = matches!(
                                &self.state.overlay,
                                Overlay::Lightbox {
                                    message_id: open_id,
                                    attachment_index: open_idx,
                                    ..
                                } if open_id == &message_id && *open_idx == attachment_index
                            );
                            if still_same_attachment {
                                let full_key = format!("full:{message_id}:{attachment_index}:{}", path.display());
                                self.state.overlay = Overlay::Lightbox {
                                    message_id,
                                    attachment_index,
                                    title,
                                    subtitle,
                                    image_key: full_key.clone(),
                                    file_path: Some(path.clone()),
                                };
                                let account_gen = self.state.account_gen;
                                cx.spawn(move || Msg::MediaDecoded {
                                    account_gen,
                                    key: full_key,
                                    result: decode_image_file(&path, 2048),
                                });
                            }
                        } else {
                            cx.open_url(&format!("file://{}", path.display()));
                        }
                    }
                    Err(e) => {
                        self.state.status_banner = Some((e, true));
                    }
                }
            }
            Msg::SaveAttachment { message_id, attachment_index, suggested_name } => {
                if let Some(win) = self.state.main_window {
                    cx.save_panel(
                        win,
                        FileDialog::new().title("Save Attachment").file_name(&suggested_name),
                        move |dest| Msg::SaveAttachmentPathPicked {
                            message_id: message_id.clone(),
                            attachment_index,
                            dest,
                        },
                    );
                }
            }
            Msg::SaveAttachmentPathPicked { message_id, attachment_index, dest } => {
                let Some(dest) = dest else {
                    return;
                };
                if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || {
                        let res = core
                            .resolve_attachment(&message_id, attachment_index, false)
                            .map_err(|e| e.to_string())
                            .and_then(|r| {
                                let src = r.path.ok_or_else(|| "Attachment not downloaded yet".to_owned())?;
                                fs::copy(&src, &dest).map_err(|e| e.to_string())?;
                                Ok(())
                            });
                        Msg::ActionCompleted(res)
                    });
                }
            }
            Msg::OpenExternalUrl(url) => {
                // Security: allowlist http/https only for untrusted message links and link previews.
                let trimmed = url.trim();
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("https://") || lower.starts_with("http://") {
                    cx.open_url(trimmed);
                } else {
                    self.state.status_banner = Some(("Blocked unsupported link scheme.".into(), true));
                }
            }
            Msg::OpenLocalFile(path) => {
                cx.open_url(&format!("file://{}", path.display()));
            }

            // 1:1 Voice & Video Calls
            Msg::StartAudioCall(ref cid) | Msg::StartVideoCall(ref cid) => {
                let with_video = matches!(msg, Msg::StartVideoCall(_));
                let cid = cid.clone();
                if self.state.active_call.is_some() || self.state.call_starting {
                    self.state.status_banner = Some(("A call is already active.".into(), true));
                    return;
                }
                if self.state.options.demo {
                    let convo = self.state.conversations.iter().find(|c| c.id == cid);
                    let peer_name = convo.map(|c| c.title.clone()).unwrap_or_else(|| "Contact".to_owned());
                    let is_group = convo.is_some_and(|c| c.kind == aizu_protocol::ConversationKind::Group);
                    let call_id = self.state.demo_next_msg_id.wrapping_add(1);
                    self.state.demo_next_msg_id = call_id;
                    let participants = if is_group {
                        vec![
                            aizu_protocol::WireCallParticipant {
                                demux_id: 0x10,
                                service_id: Some("self".into()),
                                display_name: "You".into(),
                                audio_muted: false,
                                video_enabled: with_video,
                                is_speaking: false,
                                is_self: true,
                            },
                            aizu_protocol::WireCallParticipant {
                                demux_id: 0x20,
                                service_id: Some("demo-maya".into()),
                                display_name: "Maya Lin".into(),
                                audio_muted: false,
                                video_enabled: with_video,
                                is_speaking: true,
                                is_self: false,
                            },
                            aizu_protocol::WireCallParticipant {
                                demux_id: 0x30,
                                service_id: Some("demo-devon".into()),
                                display_name: "Devon Brooks".into(),
                                audio_muted: true,
                                video_enabled: false,
                                is_speaking: false,
                                is_self: false,
                            },
                        ]
                    } else {
                        Vec::new()
                    };
                    self.state.active_call = Some(WireCallState {
                        call_id,
                        conversation_id: cid.clone(),
                        peer_name,
                        peer_id: cid,
                        phase: CallPhase::OutgoingRinging,
                        is_outgoing: true,
                        is_group_call: is_group,
                        is_video_call: with_video,
                        muted: false,
                        remote_muted: false,
                        local_video_enabled: with_video,
                        remote_video_enabled: is_group && with_video,
                        camera_available: true,
                        screen_sharing: false,
                        connected_at_ms: None,
                        local_level: 0,
                        remote_level: 0,
                        status_detail: Some(
                            if is_group {
                                "Joining group call…"
                            } else if with_video {
                                "Demo video"
                            } else {
                                "Demo audio"
                            }
                            .into(),
                        ),
                        era_id: is_group.then(|| format!("demo-era-{call_id}")),
                        participants,
                    });
                    self.state.local_video_frame = with_video.then(|| generate_demo_photo(320, 240, 1));
                    self.state.remote_video_frame = None;
                    self.state.participant_video_frames.clear();
                    self.state.video_call_expanded = false;
                    self.update_window_title(cx);
                    cx.after(Duration::from_millis(1200), Msg::DemoCallConnected(call_id));
                } else if let Some(core) = self.state.core.clone() {
                    self.state.call_starting = true;
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || {
                        let res = if with_video {
                            core.start_video_call(&cid)
                        } else {
                            core.start_audio_call(&cid)
                        };
                        Msg::CallStarted {
                            account_gen,
                            result: res.map_err(|e| e.to_string()),
                        }
                    });
                }
            }
            Msg::CallStarted { account_gen, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(st) => {
                        self.state.call_starting = false;
                        // Do not overwrite a newer CallStateChanged snapshot or resurrect an ended call.
                        if self.state.active_call.is_none() && !self.state.ended_call_ids.contains(&st.call_id) {
                            self.state.active_call = Some(st);
                            self.update_window_title(cx);
                        }
                    }
                    Err(e) => {
                        self.state.call_starting = false;
                        self.state.status_banner = Some((format!("Call failed: {e}"), true));
                    }
                }
            }
            Msg::DemoCallConnected(call_id) => {
                if let Some(call) = &mut self.state.active_call
                    && call.call_id == call_id
                    && call.phase == CallPhase::OutgoingRinging
                {
                    call.phase = CallPhase::Connected;
                    call.connected_at_ms = Some(chrono::Utc::now().timestamp_millis().max(0) as u64);
                    call.remote_level = 24;
                    call.local_level = 16;
                    if call.is_video_call {
                        call.remote_video_enabled = true;
                        if call.is_group_call {
                            self.state.participant_video_frames.insert(0x20, generate_demo_photo(480, 270, 2));
                        } else {
                            self.state.remote_video_frame = Some(generate_demo_photo(640, 360, 2));
                        }
                    }
                    self.update_window_title(cx);
                }
            }
            Msg::AcceptCall { call_id, with_video } => {
                if self.state.options.demo {
                    if let Some(call) = &mut self.state.active_call
                        && call.call_id == call_id
                    {
                        call.phase = CallPhase::Connected;
                        call.connected_at_ms = Some(chrono::Utc::now().timestamp_millis().max(0) as u64);
                        call.local_video_enabled = with_video;
                        if with_video {
                            call.is_video_call = true;
                            self.state.local_video_frame = Some(generate_demo_photo(320, 240, 1));
                        }
                        if call.remote_video_enabled {
                            self.state.remote_video_frame = Some(generate_demo_photo(640, 360, 2));
                        }
                        self.update_window_title(cx);
                    }
                } else if let Some(core) = self.state.core.clone() {
                    if let Some(call) = &mut self.state.active_call
                        && call.call_id == call_id
                    {
                        call.phase = CallPhase::Connecting;
                        call.local_video_enabled = with_video;
                        if with_video {
                            call.is_video_call = true;
                        }
                    }
                    cx.spawn(move || {
                        Msg::ActionCompleted(core.accept_call(call_id, with_video).map_err(|e| e.to_string()))
                    });
                }
            }
            Msg::DeclineCall(call_id) => {
                if self.state.ended_call_ids.len() > 64 {
                    self.state.ended_call_ids.clear();
                }
                self.state.ended_call_ids.insert(call_id);
                self.state.call_starting = false;
                if self.state.active_call.as_ref().is_some_and(|c| c.call_id == call_id) {
                    self.state.active_call = None;
                    self.state.remote_video_frame = None;
                    self.state.local_video_frame = None;
                    self.state.participant_video_frames.clear();
                    self.state.video_call_expanded = false;
                    self.update_window_title(cx);
                }
                if !self.state.options.demo
                    && let Some(core) = self.state.core.clone()
                {
                    cx.spawn(move || Msg::ActionCompleted(core.decline_call(call_id).map_err(|e| e.to_string())));
                }
            }
            Msg::HangupCall(call_id) => {
                if self.state.ended_call_ids.len() > 64 {
                    self.state.ended_call_ids.clear();
                }
                self.state.ended_call_ids.insert(call_id);
                self.state.call_starting = false;
                if self.state.active_call.as_ref().is_some_and(|c| c.call_id == call_id) {
                    self.state.active_call = None;
                    self.state.remote_video_frame = None;
                    self.state.local_video_frame = None;
                    self.state.participant_video_frames.clear();
                    self.state.video_call_expanded = false;
                    self.update_window_title(cx);
                }
                if !self.state.options.demo
                    && let Some(core) = self.state.core.clone()
                {
                    cx.spawn(move || Msg::ActionCompleted(core.hangup_call(call_id).map_err(|e| e.to_string())));
                }
            }
            Msg::ToggleCallMute => {
                if let Some(call) = &mut self.state.active_call {
                    call.muted = !call.muted;
                    let next = call.muted;
                    if !self.state.options.demo
                        && let Some(core) = self.state.core.clone()
                    {
                        cx.spawn(move || Msg::ActionCompleted(core.set_call_muted(next).map_err(|e| e.to_string())));
                    }
                }
            }
            Msg::ToggleCallVideo => {
                if let Some(call) = &mut self.state.active_call {
                    let next = !(call.local_video_enabled && !call.screen_sharing);
                    call.screen_sharing = false;
                    call.local_video_enabled = next;
                    if next {
                        call.is_video_call = true;
                        if self.state.options.demo {
                            self.state.local_video_frame = Some(generate_demo_photo(320, 240, 1));
                        }
                    } else {
                        self.state.local_video_frame = None;
                    }
                    if !self.state.options.demo
                        && let Some(core) = self.state.core.clone()
                    {
                        cx.spawn(move || {
                            Msg::ActionCompleted(core.set_call_video_enabled(next).map_err(|e| e.to_string()))
                        });
                    }
                }
            }
            Msg::ToggleCallScreenShare => {
                if let Some(call) = &mut self.state.active_call {
                    let next = !call.screen_sharing;
                    if self.state.options.demo {
                        call.screen_sharing = next;
                        call.local_video_enabled = next;
                        if next {
                            call.is_video_call = true;
                            call.status_detail = Some("Sharing screen (demo)".into());
                            self.state.local_video_frame = Some(generate_demo_photo(640, 360, 3));
                        } else {
                            call.status_detail = None;
                            self.state.local_video_frame = None;
                        }
                    } else if let Some(core) = self.state.core.clone() {
                        call.status_detail = Some(
                            if next { "Choose screen to share…" } else { "Stopping screen share…" }.into(),
                        );
                        cx.spawn(move || {
                            Msg::ActionCompleted(core.set_call_screen_sharing(next).map_err(|e| e.to_string()))
                        });
                    }
                }
            }
            Msg::OpenCallDevices => {
                if self.state.options.demo {
                    let snap = self.state.media_devices.clone().unwrap_or_else(|| {
                        aizu_protocol::MediaDevicesSnapshot {
                            audio_inputs: vec![aizu_protocol::MediaDeviceInfo {
                                id: "demo-mic-1".into(),
                                name: "Built-in Microphone".into(),
                                kind: aizu_protocol::MediaDeviceKind::AudioInput,
                            }],
                            audio_outputs: vec![aizu_protocol::MediaDeviceInfo {
                                id: "demo-spk-1".into(),
                                name: "Headphones".into(),
                                kind: aizu_protocol::MediaDeviceKind::AudioOutput,
                            }],
                            video_inputs: vec![aizu_protocol::MediaDeviceInfo {
                                id: "/dev/video0".into(),
                                name: "Integrated Webcam (/dev/video0)".into(),
                                kind: aizu_protocol::MediaDeviceKind::VideoInput,
                            }],
                            ..Default::default()
                        }
                    });
                    self.state.media_devices = Some(snap.clone());
                    self.state.overlay = Overlay::CallDevices { devices: snap };
                } else if let Some(core) = self.state.core.clone() {
                    let initial = self.state.media_devices.clone().unwrap_or_default();
                    self.state.overlay = Overlay::CallDevices { devices: initial };
                    cx.spawn(move || {
                        Msg::MediaDevicesLoaded(core.list_media_devices().map_err(|e| e.to_string()))
                    });
                }
            }
            Msg::MediaDevicesLoaded(Ok(snap)) => {
                self.state.media_devices = Some(snap.clone());
                if matches!(self.state.overlay, Overlay::CallDevices { .. }) {
                    self.state.overlay = Overlay::CallDevices { devices: snap };
                }
            }
            Msg::MediaDevicesLoaded(Err(e)) => {
                self.state.status_banner = Some((format!("Could not list devices: {e}"), true));
            }
            Msg::SelectMediaDevice { kind, device_id } => {
                if self.state.options.demo {
                    let mut snap = self.state.media_devices.clone().unwrap_or_default();
                    match kind {
                        aizu_protocol::MediaDeviceKind::AudioInput => snap.selected_audio_input = device_id,
                        aizu_protocol::MediaDeviceKind::AudioOutput => snap.selected_audio_output = device_id,
                        aizu_protocol::MediaDeviceKind::VideoInput => snap.selected_video_input = device_id,
                    }
                    self.state.media_devices = Some(snap.clone());
                    self.state.overlay = Overlay::CallDevices { devices: snap };
                } else if let Some(core) = self.state.core.clone() {
                    cx.spawn(move || {
                        Msg::MediaDevicesLoaded(
                            core.select_media_device(kind, device_id).map_err(|e| e.to_string()),
                        )
                    });
                }
            }
            Msg::ToggleVideoCallExpanded => {
                self.state.video_call_expanded = !self.state.video_call_expanded;
            }

            // New Chat, Group Management, Mentions, Spoilers, Forwarding, Message Requests, Voice Notes
            Msg::OpenNewChat => {
                self.state.overlay = Overlay::NewChat {
                    tab: 0,
                    dm_query: String::new(),
                    group_name: String::new(),
                    selected_member_ids: Vec::new(),
                    creating: false,
                    error: None,
                };
                cx.focus("new-chat-dm-input");
            }
            Msg::NewChatTab(t) => {
                if let Overlay::NewChat { tab, error, .. } = &mut self.state.overlay {
                    *tab = t;
                    *error = None;
                }
                cx.focus(if t == 0 { "new-chat-dm-input" } else { "new-chat-group-input" });
            }
            Msg::NewChatDmQueryChanged(q) => {
                if let Overlay::NewChat { dm_query, error, .. } = &mut self.state.overlay {
                    *dm_query = q;
                    *error = None;
                }
            }
            Msg::NewChatGroupNameChanged(name) => {
                if let Overlay::NewChat { group_name, error, .. } = &mut self.state.overlay {
                    *group_name = name;
                    *error = None;
                }
            }
            Msg::NewChatToggleMember(cid) => {
                if let Overlay::NewChat { selected_member_ids, error, .. } = &mut self.state.overlay {
                    if let Some(pos) = selected_member_ids.iter().position(|id| id == &cid) {
                        selected_member_ids.remove(pos);
                    } else {
                        selected_member_ids.push(cid);
                    }
                    *error = None;
                }
            }
            Msg::NewChatSubmit => {
                let params = if let Overlay::NewChat {
                    tab,
                    dm_query,
                    group_name,
                    selected_member_ids,
                    creating,
                    error,
                } = &mut self.state.overlay
                {
                    if *creating {
                        None
                    } else {
                        *creating = true;
                        *error = None;
                        Some((*tab, dm_query.clone(), group_name.clone(), selected_member_ids.clone()))
                    }
                } else {
                    None
                };
                if let Some((tab, dm_query, group_name, selected_members)) = params {
                    if self.state.options.demo {
                        self.state.demo_next_msg_id += 1;
                        let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                        let convo = if tab == 0 {
                            let label = dm_query.trim().trim_start_matches('@').to_owned();
                            aizu_protocol::WireConversation {
                                id: format!("demo-dm-{}", self.state.demo_next_msg_id),
                                kind: aizu_protocol::ConversationKind::Private,
                                title: label.clone(),
                                profile_name: Some(label.clone()),
                                username: label.contains('.').then_some(label),
                                e164: None,
                                aci: Some(format!("demo-aci-{}", self.state.demo_next_msg_id)),
                                color: "ultramarine".into(),
                                avatar_path: None,
                                avatar_key: None,
                                avatar_size: None,
                                avatar_version: None,
                                unread_count: 0,
                                marked_unread: false,
                                is_pinned: false,
                                is_archived: false,
                                is_muted: false,
                                mute_expires_at: None,
                                is_blocked: false,
                                is_verified: false,
                                is_note_to_self: false,
                                is_message_request: false,
                                expire_timer: 0,
                                last_message: None,
                                last_message_timestamp: Some(now_ms),
                                last_message_status: None,
                                last_message_author: None,
                                draft: None,
                                draft_timestamp: None,
                                draft_mentions: Vec::new(),
                                active_at: Some(now_ms),
                                member_count: 0,
                                about: None,
                                about_emoji: None,
                                members: None,
                                typing_users: vec![],
                            }
                        } else {
                            let mut members = vec![aizu_protocol::WireGroupMember {
                                id: "demo-self".into(),
                                name: "You".into(),
                                role: "admin".into(),
                                aci: Some("demo-self".into()),
                                e164: None,
                                color: "ultramarine".into(),
                                avatar_path: None,
                            }];
                            for mid in &selected_members {
                                if let Some(c) = self.state.conversations.iter().find(|c| &c.id == mid) {
                                    members.push(aizu_protocol::WireGroupMember {
                                        id: c.id.clone(),
                                        name: c.title.clone(),
                                        role: "member".into(),
                                        aci: c.aci.clone(),
                                        e164: c.e164.clone(),
                                        color: c.color.clone(),
                                        avatar_path: c.avatar_path.clone(),
                                    });
                                }
                            }
                            let count = members.len() as u32;
                            aizu_protocol::WireConversation {
                                id: format!("demo-grp-{}", self.state.demo_next_msg_id),
                                kind: aizu_protocol::ConversationKind::Group,
                                title: group_name.trim().to_owned(),
                                profile_name: None,
                                username: None,
                                e164: None,
                                aci: None,
                                color: "teal".into(),
                                avatar_path: None,
                                avatar_key: None,
                                avatar_size: None,
                                avatar_version: None,
                                unread_count: 0,
                                marked_unread: false,
                                is_pinned: false,
                                is_archived: false,
                                is_muted: false,
                                mute_expires_at: None,
                                is_blocked: false,
                                is_verified: false,
                                is_note_to_self: false,
                                is_message_request: false,
                                expire_timer: 0,
                                last_message: None,
                                last_message_timestamp: Some(now_ms),
                                last_message_status: None,
                                last_message_author: None,
                                draft: None,
                                draft_timestamp: None,
                                draft_mentions: Vec::new(),
                                active_at: Some(now_ms),
                                member_count: count,
                                about: None,
                                about_emoji: None,
                                members: Some(members),
                                typing_users: vec![],
                            }
                        };
                        let account_gen = self.state.account_gen;
                        cx.send(Msg::NewChatCreated { account_gen, result: Ok(convo) });
                    } else if let Some(core) = self.state.core.clone() {
                        let op_epoch = core.current_account_epoch();
                        let account_gen = self.state.account_gen;
                        cx.spawn(move || {
                            let res = if tab == 0 {
                                core.start_dm_conversation_for_epoch(op_epoch, &dm_query)
                            } else {
                                core.create_group_conversation_for_epoch(
                                    op_epoch,
                                    &group_name,
                                    &selected_members,
                                )
                            };
                            Msg::NewChatCreated {
                                account_gen,
                                result: res.map_err(|e| e.to_string()),
                            }
                        });
                    }
                }
            }
            Msg::NewChatCreated { account_gen, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                match result {
                    Ok(convo) => {
                        let id = convo.id.clone();
                        self.upsert_conversation(convo);
                        self.state.overlay = Overlay::None;
                        self.select_conversation(id, cx);
                        self.update_window_title(cx);
                    }
                    Err(e) => {
                        if let Overlay::NewChat { creating, error, .. } = &mut self.state.overlay {
                            *creating = false;
                            *error = Some(e);
                        } else {
                            self.state.status_banner = Some((format!("Could not start conversation: {e}"), true));
                        }
                    }
                }
            }
            Msg::OpenForwardMessage(message_id) => {
                self.state.overlay = Overlay::ForwardMessage {
                    message_id,
                    query: String::new(),
                };
                cx.focus("forward-search-input");
            }
            Msg::ForwardQueryChanged(q) => {
                if let Overlay::ForwardMessage { query, .. } = &mut self.state.overlay {
                    *query = q;
                }
            }
            Msg::ConfirmForwardMessage { message_id, target_conversation_id } => {
                self.state.overlay = Overlay::None;
                if self.state.options.demo {
                    let src_body = self
                        .state
                        .messages
                        .values()
                        .flatten()
                        .find(|m| m.id == message_id)
                        .map(|m| m.body.clone())
                        .unwrap_or_default();
                    self.state.demo_next_msg_id += 1;
                    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                    let fwd = WireMessage {
                        id: format!("demo-fwd-{}", self.state.demo_next_msg_id),
                        conversation_id: target_conversation_id.clone(),
                        timestamp: now_ms,
                        received_at: now_ms,
                        server_timestamp: Some(now_ms),
                        kind: MessageKind::Outgoing,
                        author_id: "demo-self".into(),
                        author_name: "You".into(),
                        author_color: "ultramarine".into(),
                        body: src_body.clone(),
                        body_incomplete: false,
                        body_ranges: vec![],
                        is_edited: false,
                        edit_timestamp: None,
                        is_deleted: false,
                        is_view_once: false,
                        expire_timer: 0,
                        expiration_start_timestamp: None,
                        status: Some(MessageStatus::Delivered),
                        error_text: None,
                        quote: None,
                        reactions: vec![],
                        attachments: vec![],
                        link_previews: vec![],
                        sticker_emoji: None,
                        is_sticker: false,
                        has_story_reply: false,
                    };
                    self.upsert_message(fwd, cx);
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == target_conversation_id) {
                        c.last_message = Some(src_body);
                        c.last_message_timestamp = Some(now_ms);
                        c.active_at = Some(now_ms);
                    }
                    self.select_conversation(target_conversation_id, cx);
                } else if let Some(core) = self.state.core.clone() {
                    let target = target_conversation_id.clone();
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || {
                        let res = core
                            .forward_message(&message_id, &target)
                            .map_err(|e| e.to_string());
                        Msg::MessageSent {
                            account_gen,
                            conversation_id: target,
                            submission_id: None,
                            failed_submit_id: None,
                            failed_draft: None,
                            result: res,
                        }
                    });
                    self.select_conversation(target_conversation_id, cx);
                }
            }
            Msg::InsertMention { display_name, aci } => {
                let aci_low = aci.to_lowercase();
                // Disambiguate colliding display names targeting distinct ACIs (e.g. two group
                // members both named "Alex") so `encode_outbound_rich_text` maps each token to
                // its exact selected member instead of targeting the first one twice (R19 M10)!
                let existing_label = self
                    .state
                    .active_mentions
                    .iter()
                    .find(|(_, a)| a.eq_ignore_ascii_case(&aci_low))
                    .map(|(n, _)| n.clone());
                let effective_label = if let Some(lbl) = existing_label {
                    lbl
                } else {
                    let name_collides = self
                        .state
                        .active_mentions
                        .iter()
                        .any(|(n, a)| n == &display_name && !a.eq_ignore_ascii_case(&aci_low));
                    if name_collides {
                        let short4: String = aci_low.chars().take(4).collect();
                        let cand4 = format!("{display_name} ({short4})");
                        let collides4 = self
                            .state
                            .active_mentions
                            .iter()
                            .any(|(n, a)| n == &cand4 && !a.eq_ignore_ascii_case(&aci_low));
                        if collides4 {
                            let short8: String = aci_low.chars().take(8).collect();
                            format!("{display_name} ({short8})")
                        } else {
                            cand4
                        }
                    } else {
                        display_name
                    }
                };
                let current = self.state.composer.text().to_owned();
                let next = if let Some(at_idx) = current.rfind('@') {
                    format!("{}@{effective_label} ", &current[..at_idx])
                } else {
                    format!("{current}@{effective_label} ")
                };
                self.state.composer.set_text(&next);
                if !self
                    .state
                    .active_mentions
                    .iter()
                    .any(|(n, a)| n == &effective_label && a.eq_ignore_ascii_case(&aci_low))
                {
                    self.state.active_mentions.push((effective_label, aci_low));
                }
                cx.focus("composer-input");
            }
            Msg::RevealSpoiler(message_id) => {
                self.state.revealed_spoilers.insert(message_id);
            }
            Msg::RespondMessageRequest { conversation_id, action } => {
                if self.state.options.demo {
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                        c.is_message_request = false;
                        if action == "block" || action == "block_and_delete" {
                            c.is_blocked = true;
                        }
                        if action == "delete" || action == "block_and_delete" {
                            c.is_archived = true;
                        }
                    }
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core
                            .respond_message_request(&conversation_id, &action)
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::StartGroupRename => {
                if let Some(convo) = self.state.active_conversation() {
                    self.state.group_rename_draft = Some(convo.title.clone());
                }
            }
            Msg::GroupRenameChanged(name) => {
                self.state.group_rename_draft = Some(name);
            }
            Msg::CancelGroupRename => {
                self.state.group_rename_draft = None;
            }
            Msg::CommitGroupRename(conversation_id) => {
                let title = self.state.group_rename_draft.take().unwrap_or_default();
                if title.trim().is_empty() {
                    return;
                }
                if self.state.options.demo {
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                        c.title = title.trim().to_owned();
                    }
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core
                            .update_group_name(&conversation_id, &title)
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::LeaveGroup(conversation_id) => {
                self.state.group_rename_draft = None;
                if self.state.options.demo {
                    if let Some(c) = self.state.conversations.iter_mut().find(|c| c.id == conversation_id) {
                        c.is_archived = true;
                    }
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    cx.spawn(move || Msg::ConversationDetailLoaded {
                        account_gen,
                        result: core.leave_group(&conversation_id).map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::StartVoiceRecording => {
                let Some(cid) = self.state.active_conversation_id.clone() else {
                    return;
                };
                self.state.voice_recording_conversation_id = Some(cid.clone());
                if self.state.options.demo {
                    self.state.voice_recording_id = Some(1);
                    self.state.voice_recording = aizu_protocol::VoiceRecordingState {
                        recording_id: 1,
                        active: true,
                        duration_ms: 1400,
                        levels: vec![18, 42, 65, 50, 74, 30, 58],
                    };
                } else if let Some(core) = self.state.core.clone() {
                    let op_epoch = core.current_account_epoch();
                    let rec_id = core.next_voice_recording_id();
                    self.state.voice_recording_id = Some(rec_id);
                    cx.spawn(move || Msg::VoiceRecordingStarted {
                        recording_id: rec_id,
                        result: core
                            .start_voice_recording_for_epoch(op_epoch, rec_id, &cid)
                            .map(|_| ())
                            .map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::VoiceRecordingStarted { recording_id, result } => {
                if let Err(e) = result {
                    if self.state.voice_recording_id == Some(recording_id) {
                        self.state.voice_recording_id = None;
                        self.state.voice_recording_conversation_id = None;
                        self.state.voice_recording = Default::default();
                    }
                    self.state.status_banner = Some((e, true));
                }
            }
            Msg::FinishVoiceRecording => {
                let rec_id = self.state.voice_recording_id.take();
                let Some(cid) = self
                    .state
                    .voice_recording_conversation_id
                    .take()
                    .or_else(|| self.state.active_conversation_id.clone())
                else {
                    self.state.voice_recording = Default::default();
                    return;
                };
                if self.state.options.demo {
                    let dur = self.state.voice_recording.duration_ms.max(1200);
                    self.state.voice_recording = Default::default();
                    self.state.demo_next_msg_id += 1;
                    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                    let msg = WireMessage {
                        id: format!("demo-vn-{}", self.state.demo_next_msg_id),
                        conversation_id: cid.clone(),
                        timestamp: now_ms,
                        received_at: now_ms,
                        server_timestamp: Some(now_ms),
                        kind: MessageKind::Outgoing,
                        author_id: "demo-self".into(),
                        author_name: "You".into(),
                        author_color: "ultramarine".into(),
                        body: String::new(),
                        body_incomplete: false,
                        body_ranges: vec![],
                        is_edited: false,
                        edit_timestamp: None,
                        is_deleted: false,
                        is_view_once: false,
                        expire_timer: 0,
                        expiration_start_timestamp: None,
                        status: Some(MessageStatus::Delivered),
                        error_text: None,
                        quote: None,
                        reactions: vec![],
                        attachments: vec![WireAttachment {
                            index: 0,
                            content_type: "audio/ogg; codecs=opus".into(),
                            file_name: Some("voice-note.ogg".into()),
                            size: 12_400,
                            width: None,
                            height: None,
                            caption: None,
                            is_voice_note: true,
                            duration_ms: Some(dur),
                            path: None,
                            thumbnail_path: None,
                            local_key: None,
                            version: Some(2),
                            pending: false,
                            blur_hash: None,
                        }],
                        link_previews: vec![],
                        sticker_emoji: None,
                        is_sticker: false,
                        has_story_reply: false,
                    };
                    self.upsert_message(msg, cx);
                } else if let Some(core) = self.state.core.clone() {
                    // Synchronously detach the active recorder BEFORE resetting recording UI state
                    // so starting a second voice note immediately afterwards can NEVER cancel or
                    // destroy this submitted recording!
                    let op_epoch = core.current_account_epoch();
                    let account_gen = self.state.account_gen;
                    self.state.voice_recording = Default::default();
                    let taken = match core.take_voice_recording(rec_id, &cid) {
                        Ok(t) => t,
                        Err(e) => {
                            self.state.status_banner = Some((format!("Voice note: {e}"), true));
                            return;
                        }
                    };
                    cx.spawn(move || {
                        match core.finish_taken_voice_recording_and_send(op_epoch, taken) {
                            Ok(w) => Msg::MessageSent {
                                account_gen,
                                conversation_id: cid,
                                submission_id: None,
                                failed_submit_id: None,
                                failed_draft: None,
                                result: Ok(w),
                            },
                            Err((err, recovered_draft)) => {
                                let failed_draft = recovered_draft.map(|d| SavedDraft {
                                    text: String::new(),
                                    text_touched: false,
                                    attachments: vec![Self::staged_from_draft_voice_note(&d)],
                                    mode: ComposerMode::Normal,
                                    mentions: Vec::new(),
                                });
                                Msg::MessageSent {
                                    account_gen,
                                    conversation_id: cid,
                                    submission_id: None,
                                    failed_submit_id: None,
                                    failed_draft,
                                    result: Err(err),
                                }
                            }
                        }
                    });
                }
            }
            Msg::CancelVoiceRecording => {
                self.state.voice_recording = Default::default();
                self.state.voice_recording_conversation_id = None;
                let rec_id = self.state.voice_recording_id.take();
                if !self.state.options.demo
                    && let Some(core) = self.state.core.clone()
                {
                    cx.spawn(move || {
                        if let Some(id) = rec_id {
                            core.cancel_voice_recording_for_id(id);
                        } else {
                            core.cancel_voice_recording();
                        }
                        Msg::ActionCompleted(Ok(()))
                    });
                }
            }
            Msg::ToggleVoicePlayback { message_id, attachment_index } => {
                if self.state.options.demo {
                    let toggle_pause = self.state.voice_playback.as_ref().is_some_and(|vp| {
                        vp.message_id == message_id && vp.attachment_index == attachment_index
                    });
                    if toggle_pause {
                        if let Some(vp) = &mut self.state.voice_playback {
                            vp.playing = !vp.playing;
                        }
                    } else {
                        self.state.voice_playback = Some(aizu_protocol::VoicePlaybackState {
                            message_id,
                            attachment_index,
                            playing: true,
                            position_ms: 400,
                            duration_ms: 4200,
                        });
                    }
                } else if let Some(core) = self.state.core.clone() {
                    let op_epoch = core.current_account_epoch();
                    cx.spawn(move || {
                        Msg::ActionCompleted(
                            core.toggle_voice_playback_for_epoch(&message_id, attachment_index, op_epoch)
                                .map(|_| ())
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
            }
            Msg::StopVoicePlayback => {
                self.state.voice_playback = None;
                if !self.state.options.demo
                    && let Some(core) = self.state.core.clone()
                {
                    cx.spawn(move || {
                        core.stop_voice_playback();
                        Msg::ActionCompleted(Ok(()))
                    });
                }
            }

            // Overlays & Global Actions
            Msg::OpenQuickSwitcher => {
                self.state.overlay = Overlay::QuickSwitcher { query: String::new(), selected: 0 };
                cx.focus("quick-switcher-input");
            }
            Msg::QuickSwitcherQuery(q) => {
                if let Overlay::QuickSwitcher { query, selected } = &mut self.state.overlay {
                    *query = q;
                    *selected = 0;
                }
            }
            Msg::QuickSwitcherMove(delta) => {
                if let Overlay::QuickSwitcher { query, selected } = &self.state.overlay {
                    let count = self.state.quick_switcher_matches(query).len();
                    if count > 0 {
                        let next = (*selected as i32 + delta).rem_euclid(count as i32) as usize;
                        if let Overlay::QuickSwitcher { selected: s, .. } = &mut self.state.overlay {
                            *s = next;
                        }
                    }
                }
            }
            Msg::QuickSwitcherConfirm => {
                let picked = if let Overlay::QuickSwitcher { query, selected } = &self.state.overlay {
                    let matches = self.state.quick_switcher_matches(query);
                    matches.get((*selected).min(matches.len().saturating_sub(1))).map(|c| c.id.clone())
                } else {
                    None
                };
                if let Some(id) = picked {
                    self.state.overlay = Overlay::None;
                    self.select_conversation(id, cx);
                }
            }
            Msg::OpenGlobalSearch => {
                self.state.overlay =
                    Overlay::GlobalSearch { query: String::new(), results: Vec::new(), searching: false };
                cx.focus("global-search-input");
            }
            Msg::GlobalSearchQuery(q) => {
                let trimmed = q.trim().to_owned();
                if trimmed.is_empty() {
                    self.state.overlay = Overlay::GlobalSearch { query: q, results: Vec::new(), searching: false };
                    return;
                }
                if self.state.options.demo {
                    let ql = trimmed.to_ascii_lowercase();
                    let mut results = Vec::new();
                    for c in &self.state.conversations {
                        if let Some(ms) = self.state.messages.get(&c.id) {
                            for m in ms {
                                if !m.is_deleted && m.body.to_ascii_lowercase().contains(&ql) {
                                    results.push(WireSearchResult {
                                        message: m.clone(),
                                        conversation_title: c.title.clone(),
                                        snippet: aizu_core::rich_text::format_notification_body(&m.body, &m.body_ranges),
                                    });
                                }
                            }
                        }
                    }
                    self.state.overlay = Overlay::GlobalSearch { query: q, results, searching: false };
                } else if let Some(core) = self.state.core.clone() {
                    let account_gen = self.state.account_gen;
                    self.state.overlay =
                        Overlay::GlobalSearch { query: q.clone(), results: Vec::new(), searching: true };
                    cx.spawn(move || Msg::GlobalSearchLoaded {
                        account_gen,
                        query: q.clone(),
                        result: core.search_messages(&trimmed, None, 60).map_err(|e| e.to_string()),
                    });
                }
            }
            Msg::GlobalSearchLoaded { account_gen, query, result } => {
                if account_gen != self.state.account_gen {
                    return;
                }
                if let Overlay::GlobalSearch { query: cur, results, searching } = &mut self.state.overlay
                    && *cur == query
                {
                    *searching = false;
                    if let Ok(r) = result {
                        *results = r;
                    }
                }
            }
            Msg::OpenSettings(tab) => {
                self.state.overlay = Overlay::Settings { tab };
                if tab == SettingsTab::Diagnostics {
                    cx.send(Msg::RefreshMetrics);
                }
            }
            Msg::OpenKeyringChooser => {
                if self.state.core.is_some() {
                    // Veto leaving the live chat screen for the profile chooser while a voice
                    // recording or clipboard paste is active (Round 22 M1) so recording controls
                    // never disappear and in-flight pastes are never stranded!
                    if self.state.voice_recording.active || self.state.voice_recording_id.is_some() {
                        self.state.overlay = Overlay::None;
                        self.state.status_banner = Some((
                            "Finish or cancel the active voice recording before switching profiles."
                                .into(),
                            true,
                        ));
                        return;
                    }
                    if self.state.pending_clipboard_pastes > 0 {
                        self.state.overlay = Overlay::None;
                        self.state.status_banner = Some((
                            "Wait a moment for the clipboard image paste to finish before switching profiles."
                                .into(),
                            true,
                        ));
                        return;
                    }
                }
                self.state.overlay = Overlay::None;
                self.state.options.choose_keyring = true;
                self.start_discovery(cx);
            }
            Msg::CloseOverlay => self.state.overlay = Overlay::None,
            Msg::ToggleTheme => {
                let mut next = cx.appearance();
                next.theme = match next.theme {
                    ThemeChoice::Day => ThemeChoice::Night,
                    _ => ThemeChoice::Day,
                };
                cx.set_appearance(next);
            }
            Msg::DismissBanner => self.state.status_banner = None,
            Msg::ExternalActivation(_arg) => {
                if let Some(win) = self.state.main_window {
                    cx.activate(win);
                }
            }
            Msg::QuitRequested => {
                let _ = self.try_clean_shutdown(cx);
            }
        }
    }

    fn view(&self, _window: WindowKey) -> Element<Msg> {
        view_root(&self.state)
    }
}
