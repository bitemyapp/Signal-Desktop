//! Pure-Rust SQLCipher persistence layer (`rusqlite` + system `libsqlcipher`)
//! compatible with Signal-Desktop's `sql/db.sqlite` schema (and bootstrapping a
//! fresh compatible database when linking a new device).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use aizu_keyring::os_crypt::SecretHexKey;
use aizu_protocol::{
    BodyRangeKind, ConversationKind, CoreError, MediaGalleryItem, MessageKind, MessageStatus,
    WireAttachment, WireBodyRange, WireConversation, WireDraftAttachment, WireDraftVoiceNote,
    WireGroupMember, WireLinkPreview, WireMessage, WireQuote, WireReaction, WireSearchResult,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};

use crate::fts::register_signal_tokenizer;

pub(crate) fn core_err(message: String) -> CoreError {
    CoreError::Rpc {
        code: "CORE".into(),
        message,
    }
}

/// Normalize a Signal ServiceId string matching official Signal-Desktop (`normalizeServiceId`):
/// UUIDs are lowercased while a leading `PNI:` prefix is preserved in uppercase
/// (required by Signal-Desktop `isPniString`/`QualifiedAddress` and `libsignal_core::ServiceId`).
pub fn normalize_service_id(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.as_bytes().get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"pni:"))
        && let Some(rest) = trimmed.get(4..)
    {
        format!("PNI:{}", rest.to_ascii_lowercase())
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Policy verdict for an incoming 1:1 call Offer before answering or revealing IP/ICE candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingCallPolicy {
    Allow,
    Blocked,
    NeedsPermission,
    /// No local conversation record (or unverified safety number change) — silently ignore
    /// without sending `HANGUP_NEED_PERMISSION` (matching Signal-Desktop `calling.preload.ts:3423`
    /// so we never abort a legitimate call on the user's primary phone).
    Ignore,
}

/// Account credentials & cryptographic identity loaded from Signal-Desktop's `items` table.
#[derive(Clone)]
pub struct AccountCredentials {
    pub aci: String,
    pub device_id: u32,
    pub pni: Option<String>,
    pub e164: Option<String>,
    pub password: String,
    pub profile_key: Option<Vec<u8>>,
    pub aci_identity_pub: Vec<u8>,
    pub aci_identity_priv: Vec<u8>,
    pub aci_registration_id: u32,
    pub pni_identity_pub: Option<Vec<u8>>,
    pub pni_identity_priv: Option<Vec<u8>>,
    pub pni_registration_id: Option<u32>,
    pub sender_certificate: Option<Vec<u8>>,
}

impl std::fmt::Debug for AccountCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountCredentials")
            .field("aci", &self.aci)
            .field("device_id", &self.device_id)
            .field("has_pni", &self.pni.is_some())
            .field("password", &"<redacted>")
            .field("aci_identity_priv", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Drop for AccountCredentials {
    fn drop(&mut self) {
        // Scrub in-memory secret material on drop.
        unsafe {
            for b in self.password.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
            for b in &mut self.aci_identity_priv {
                std::ptr::write_volatile(b, 0);
            }
            if let Some(pk) = &mut self.profile_key {
                for b in pk {
                    std::ptr::write_volatile(b, 0);
                }
            }
            if let Some(priv_k) = &mut self.pni_identity_priv {
                for b in priv_k {
                    std::ptr::write_volatile(b, 0);
                }
            }
        }
    }
}

/// Raw attachment record used when resolving local or remote CDN attachments.
#[derive(Clone, Debug)]
pub struct AttachmentRecord {
    pub message_id: String,
    pub conversation_id: String,
    pub index: usize,
    pub order_in_message: i64,
    pub content_type: String,
    pub file_name: Option<String>,
    pub size: u64,
    /// Explicitly declared attachment byte size (`Some(0)` for real empty attachments vs `None` if absent).
    pub declared_size: Option<u64>,
    pub flags: u32,
    pub path: Option<String>,
    pub local_key: Option<String>,
    pub version: Option<u32>,
    pub thumbnail_path: Option<String>,
    pub thumbnail_local_key: Option<String>,
    pub thumbnail_version: Option<u32>,
    pub thumbnail_size: Option<u64>,
    pub cdn_key: Option<String>,
    pub cdn_number: Option<u32>,
    pub key_b64: Option<String>,
    pub digest_b64: Option<String>,
    pub pending: bool,
}

/// Per-device sender key distribution tracking entry (matches Signal-Desktop `SenderKeyDeviceType`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SenderKeyDevice {
    pub id: u32,
    pub service_id: String,
    pub registration_id: u32,
}

/// Group sender key metadata persisted in `conversations.json["senderKeyInfo"]`
/// (matches Signal-Desktop `SenderKeyInfoType`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SenderKeyInfo {
    pub created_at_date: u64,
    pub distribution_id: String,
    #[serde(default)]
    pub member_devices: Vec<SenderKeyDevice>,
}

/// Cached zkgroup Group Send Endorsements stored in Signal-Desktop's
/// `groupSendCombinedEndorsement` & `groupSendMemberEndorsement` tables.
#[derive(Clone, Debug)]
pub struct StoredGroupEndorsements {
    pub group_id: String,
    /// Unix expiration timestamp in seconds.
    pub expiration: u64,
    /// Serialized compressed combined endorsement (all members excluding local user).
    pub combined_endorsement: Vec<u8>,
    /// Map of lowercased member ACI -> serialized compressed member endorsement.
    pub member_endorsements: HashMap<String, Vec<u8>>,
}

/// Signal-Desktop `SEALED_SENDER` enum (`ts/types/SealedSender.std.ts`):
/// `0 = UNKNOWN`, `1 = ENABLED`, `2 = DISABLED`, `3 = UNRESTRICTED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedSenderMode {
    Unknown = 0,
    Enabled = 1,
    Disabled = 2,
    Unrestricted = 3,
}

impl SealedSenderMode {
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::Enabled,
            2 => Self::Disabled,
            3 => Self::Unrestricted,
            _ => Self::Unknown,
        }
    }
}

/// Stored identity key row from `identityKeys`.
#[derive(Clone, Debug)]
pub struct StoredIdentityRow {
    pub id: String,
    pub public_key: Vec<u8>,
    pub verified: i64,
    pub first_use: bool,
    pub timestamp: i64,
    pub nonblocking_approval: bool,
    pub prior_public_keys: Vec<Vec<u8>>,
}

/// SQL predicate matching Signal-Desktop `ts/sql/migrations/1030-unblock-event.std.ts:10-29`
/// + `ts/sql/Server.node.ts:4532` (`shouldAffectPreview = 1 AND isGroupLeaveEventFromOther = 0`)
/// so `profile-change`, `keychange`, `verified-change`, `change-number-notification`, etc.
/// NEVER shadow a real conversation preview during edit/erase/expiration refresh (Round 23 H6).
const SHOULD_AFFECT_PREVIEW_SQL: &str = "(
    COALESCE(type, json_extract(json, '$.type'), '') NOT IN (
        'change-number-notification',
        'contact-removed-notification',
        'conversation-merge',
        'group-v1-migration',
        'keychange',
        'message-history-unsynced',
        'profile-change',
        'story',
        'universal-timer-notification',
        'verified-change'
    )
    AND NOT (
        COALESCE(type, json_extract(json, '$.type'), '') = 'message-request-response-event'
        AND COALESCE(json_extract(json, '$.messageRequestResponseEvent'), '') IN ('ACCEPT', 'BLOCK', 'UNBLOCK')
    )
    AND COALESCE(json_extract(json, '$.group_update.isGroupLeaveEventFromOther'), 0) = 0
    AND json_extract(json, '$.storyId') IS NULL
)";

fn message_affects_preview_json(msg: &Value) -> bool {
    let msg_type = msg.get("type").and_then(Value::as_str).unwrap_or("");
    if matches!(
        msg_type,
        "change-number-notification"
            | "contact-removed-notification"
            | "conversation-merge"
            | "group-v1-migration"
            | "keychange"
            | "message-history-unsynced"
            | "profile-change"
            | "story"
            | "universal-timer-notification"
            | "verified-change"
    ) {
        return false;
    }
    if msg_type == "message-request-response-event"
        && matches!(
            msg.get("messageRequestResponseEvent").and_then(Value::as_str),
            Some("ACCEPT" | "BLOCK" | "UNBLOCK")
        )
    {
        return false;
    }
    if msg
        .get("group_update")
        .and_then(|g| g.get("isGroupLeaveEventFromOther"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    if msg
        .get("storyId")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    true
}

/// Durably persisted decrypted Signal envelope awaiting completion after a transient error.
#[derive(Clone, Debug)]
pub struct PendingEnvelopeRow {
    pub id: String,
    pub source_sid: Option<String>,
    pub source_e164: Option<String>,
    pub source_device: u32,
    pub timestamp: u64,
    pub server_timestamp: u64,
    pub was_sealed: bool,
    pub updated_pni: Option<String>,
    pub content_bytes: Vec<u8>,
}

/// Durably persisted outgoing payload entry in Signal-Desktop's canonical `sendLogPayloads`
/// for 24-hour DEM retry recovery across restarts and Desktop/Aizu handoffs.
#[derive(Clone, Debug)]
pub struct PersistedSendLogEntry {
    pub message_id: String,
    pub timestamp: u64,
    pub conversation_id: String,
    pub group_id_bytes: Option<Vec<u8>>,
    pub content_bytes: Vec<u8>,
    pub content_hint: i32,
}

/// Durably buffered early `EditMessage` awaiting its target message's arrival/replay.
#[derive(Clone, Debug)]
pub struct EarlyEditRow {
    pub edit_ts: u64,
    pub server_ts: u64,
    pub is_outgoing_sync: bool,
    pub was_sealed: bool,
    pub sync_outcomes: Option<Vec<(String, bool)>>,
    pub dm_bytes: Vec<u8>,
}

/// Durable queued linked-device `SyncMessage::Sent` transcript awaiting reconnect retry
/// when peer delivery succeeded but syncing to our own linked devices failed transiently.
#[derive(Clone, Debug)]
pub struct PendingSyncTranscript {
    pub id: String,
    pub message_id: String,
    pub timestamp: u64,
    pub is_edit: bool,
    pub content_bytes: Vec<u8>,
}

/// Minimal conversation lookup index built on demand for resolving names & group members.
struct ConvoIndex {
    by_id: HashMap<String, Value>,
    by_service_id: HashMap<String, String>,
    by_e164: HashMap<String, String>,
    by_group_id: HashMap<String, String>,
    our_id: Option<String>,
    our_aci: Option<String>,
}

impl ConvoIndex {
    fn load(conn: &Connection, our_aci: Option<&str>) -> Result<Self, CoreError> {
        let mut by_id = HashMap::new();
        let mut by_service_id = HashMap::new();
        let mut by_e164 = HashMap::new();
        let mut by_group_id = HashMap::new();
        let mut our_id = None;

        let has_etv = table_columns(conn, "conversations").contains("expireTimerVersion");
        let sql = if has_etv {
            "SELECT id, json, expireTimerVersion FROM conversations"
        } else {
            "SELECT id, json, NULL FROM conversations"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| core_err(format!("prepare conversations: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(|e| core_err(format!("query conversations: {e}")))?;

        for row in rows.flatten() {
            let (id, raw_json, etv_col) = row;
            let Ok(mut val) = serde_json::from_str::<Value>(&raw_json) else {
                continue;
            };
            if let Some(obj) = val.as_object_mut() {
                obj.entry("id").or_insert_with(|| Value::String(id.clone()));
                // Signal-Desktop stores `expireTimerVersion` in the SQL column with precedence
                // over JSON (`ts/sql/Server.node.ts:942-944`).
                if let Some(etv) = etv_col {
                    obj.insert("expireTimerVersion".into(), json!(etv));
                }
            }
            if let Some(sid) = val.get("serviceId").and_then(Value::as_str).or_else(|| val.get("aci").and_then(Value::as_str)) {
                let norm = sid.to_lowercase();
                if our_aci.is_some_and(|a| a.eq_ignore_ascii_case(&norm)) {
                    our_id = Some(id.clone());
                }
                by_service_id.insert(norm, id.clone());
            }
            if let Some(pni) = val.get("pni").and_then(Value::as_str) {
                by_service_id.insert(pni.to_lowercase(), id.clone());
            }
            if let Some(e164) = val.get("e164").and_then(Value::as_str) {
                by_e164.insert(e164.to_owned(), id.clone());
            }
            if let Some(gid) = val.get("groupId").and_then(Value::as_str) {
                by_group_id.insert(gid.to_owned(), id.clone());
            }
            by_id.insert(id, val);
        }

        Ok(Self {
            by_id,
            by_service_id,
            by_e164,
            by_group_id,
            our_id,
            our_aci: our_aci.map(|s| s.to_lowercase()),
        })
    }

    fn lookup(&self, key: &str) -> Option<&Value> {
        if let Some(v) = self.by_id.get(key) {
            return Some(v);
        }
        let lower = key.to_lowercase();
        if let Some(id) = self.by_service_id.get(&lower) {
            return self.by_id.get(id);
        }
        if let Some(id) = self.by_e164.get(key) {
            return self.by_id.get(id);
        }
        if let Some(id) = self.by_group_id.get(key) {
            return self.by_id.get(id);
        }
        None
    }

    fn is_self_id(&self, id_or_sid: &str) -> bool {
        if self.our_id.as_deref() == Some(id_or_sid) {
            return true;
        }
        if let Some(aci) = &self.our_aci {
            return aci.eq_ignore_ascii_case(id_or_sid);
        }
        false
    }
}

/// Exclusive bidirectional profile writer lock coordinating BOTH Aizu instances (via
/// `.aizu-writer.lock` advisory `flock`) AND Signal-Desktop / Electron (via full Chromium
/// `ProcessSingleton`: `SingletonLock` + `SingletonCookie` + `SingletonSocket` listener replying
/// `b"ACK"` so launching Signal-Desktop exits cleanly as a second instance without touching SQLite!).
pub struct ProfileWriterLock {
    _flock_file: fs::File,
    #[cfg(unix)]
    singleton_lock_path: PathBuf,
    #[cfg(unix)]
    singleton_cookie_path: PathBuf,
    #[cfg(unix)]
    singleton_socket_path: PathBuf,
    #[cfg(unix)]
    singleton_target: String,
    #[cfg(unix)]
    cookie_value: String,
    #[cfg(unix)]
    socket_target_path: PathBuf,
    #[cfg(unix)]
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    listener_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(unix)]
    _socket_dir: Option<tempfile::TempDir>,
}

impl Drop for ProfileWriterLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            self.shutdown.store(true, std::sync::atomic::Ordering::Release);
            // Wake the blocking `accept()` loop once and join cleanly.
            let _ = std::os::unix::net::UnixStream::connect(&self.socket_target_path);
            if let Some(handle) = self.listener_thread.take() {
                let _ = handle.join();
            }
            if let Ok(cur) = fs::read_link(&self.singleton_lock_path)
                && cur.to_str() == Some(self.singleton_target.as_str())
            {
                let _ = fs::remove_file(&self.singleton_lock_path);
            }
            if let Ok(cur) = fs::read_link(&self.singleton_cookie_path)
                && cur.to_str() == Some(self.cookie_value.as_str())
            {
                let _ = fs::remove_file(&self.singleton_cookie_path);
            }
            if let Ok(cur) = fs::read_link(&self.singleton_socket_path)
                && cur == self.socket_target_path
            {
                let _ = fs::remove_file(&self.singleton_socket_path);
            }
        }
    }
}

#[cfg(unix)]
fn local_hostname() -> String {
    let mut host_buf = [0u8; 256];
    unsafe {
        if libc::gethostname(host_buf.as_mut_ptr().cast(), host_buf.len()) == 0 {
            std::ffi::CStr::from_ptr(host_buf.as_ptr().cast())
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        }
    }
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM means the process exists (owned by another UID); only ESRCH confirms it is dead!
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Probe whether a live Chromium/Electron (Signal-Desktop) or Aizu instance is actively listening
/// on `<profile_dir>/SingletonSocket` with a matching `SingletonCookie`. Connects and closes
/// immediately without sending `"START"` so an active Signal-Desktop window is never disturbed.
#[cfg(unix)]
fn is_chromium_singleton_socket_alive(profile_dir: &Path) -> bool {
    let socket_link = profile_dir.join("SingletonSocket");
    let cookie_link = profile_dir.join("SingletonCookie");
    let Ok(raw_target) = fs::read_link(&socket_link) else {
        return false;
    };
    let Ok(profile_cookie) = fs::read_link(&cookie_link) else {
        return false;
    };
    if profile_cookie.as_os_str().is_empty() {
        return false;
    }
    let socket_target = if raw_target.is_absolute() {
        raw_target
    } else {
        profile_dir.join(raw_target)
    };
    let Some(remote_dir) = socket_target.parent() else {
        return false;
    };
    let Ok(remote_cookie) = fs::read_link(remote_dir.join("SingletonCookie")) else {
        return false;
    };
    if remote_cookie != profile_cookie {
        return false;
    }
    std::os::unix::net::UnixStream::connect(&socket_target).is_ok()
}

#[cfg(unix)]
fn atomic_replace_symlink(target: &Path, dest: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::symlink;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.tmp-{}-{}",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("link"),
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp)
        .map_err(|e| core_err(format!("create temp symlink {}: {e}", tmp.display())))?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(core_err(format!("install symlink {}: {e}", dest.display())));
    }
    Ok(())
}

#[cfg(unix)]
enum SingletonLockState {
    Free,
    /// Dead same-host PID with dead socket — eligible for safe rename-and-verify reclaim
    /// when `allow_stale_reclaim` is true and no other Signal/Aizu process is active.
    Stale { target: String },
}

#[cfg(unix)]
fn proc_parent_pid_and_state(pid: u32) -> Option<(u32, char)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 1..)?.trim_start();
    let mut parts = rest.split_whitespace();
    let state = parts.next()?.chars().next()?;
    let ppid = parts.next()?.parse::<u32>().ok()?;
    Some((ppid, state))
}

#[cfg(unix)]
fn cmdline_is_signal_client(cmdline_bytes: &[u8], exe_path: Option<&Path>) -> bool {
    let args: Vec<String> = cmdline_bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if args.is_empty() {
        return false;
    }
    let argv0_base = Path::new(&args[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&args[0])
        .to_ascii_lowercase();
    let exe_base = exe_path
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.trim_end_matches(" (deleted)").to_ascii_lowercase());

    let is_aizu_bin = |name: &str| name == "aizome-aizu" || name == ".aizome-aizu-wrapped";
    if is_aizu_bin(&argv0_base) || exe_base.as_deref().is_some_and(is_aizu_bin) {
        // Read-only probe and demo processes never contend for a writable Signal profile.
        if args.iter().any(|a| a == "--verify-core" || a == "--demo") {
            return false;
        }
        return true;
    }

    let is_signal_desktop_bin = |name: &str| name.contains("signal-desktop");
    if is_signal_desktop_bin(&argv0_base)
        || exe_base.as_deref().is_some_and(is_signal_desktop_bin)
    {
        return true;
    }

    let is_electron_bin = |name: &str| name == "electron" || name.starts_with("electron");
    if is_electron_bin(&argv0_base) || exe_base.as_deref().is_some_and(is_electron_bin) {
        return args.iter().skip(1).any(|a| {
            let l = a.to_ascii_lowercase();
            l.contains("signal-desktop") || l.contains("signal/resources")
        });
    }

    false
}

#[cfg(unix)]
fn any_other_signal_client_process_running() -> bool {
    let our_pid = std::process::id();
    let mut ancestors = HashSet::new();
    let mut cur = our_pid;
    for _ in 0..64 {
        if !ancestors.insert(cur) {
            break;
        }
        match proc_parent_pid_and_state(cur) {
            Some((ppid, _)) if ppid > 1 && ppid != cur => cur = ppid,
            _ => break,
        }
    }

    let Ok(entries) = fs::read_dir("/proc") else {
        return true; // Fail closed if /proc is unreadable.
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if ancestors.contains(&pid) {
            continue;
        }
        if matches!(proc_parent_pid_and_state(pid), Some((_, 'Z'))) {
            continue;
        }
        let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let exe_path = fs::read_link(format!("/proc/{pid}/exe")).ok();
        if cmdline_is_signal_client(&bytes, exe_path.as_deref()) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn inspect_singleton_lock(profile_dir: &Path) -> Result<SingletonLockState, CoreError> {
    // 1. Live Chromium/Electron/Aizu socket listening on SingletonSocket is definitive proof of an active owner.
    if is_chromium_singleton_socket_alive(profile_dir) {
        return Err(core_err(format!(
            "Signal profile {} is currently open in another Signal client (active SingletonSocket). Close it before opening this profile in Aizu to prevent E2EE session/sender-key corruption.",
            profile_dir.display()
        )));
    }
    let singleton = profile_dir.join("SingletonLock");
    if fs::symlink_metadata(&singleton).is_err() {
        return Ok(SingletonLockState::Free);
    }
    let Ok(target) = fs::read_link(&singleton) else {
        return Err(core_err(format!(
            "Signal profile {} has a non-symlink or unreadable SingletonLock; close any running Signal client first.",
            profile_dir.display()
        )));
    };
    let Some(target_str) = target.to_str() else {
        return Err(core_err(format!(
            "Signal profile {} has an unreadable SingletonLock; close any running Signal client first.",
            profile_dir.display()
        )));
    };
    let Some((lock_host, pid_str)) = target_str.rsplit_once('-') else {
        return Err(core_err(format!(
            "Signal profile {} has an unrecognized SingletonLock ({target_str}); close any running Signal client or remove {} before retrying.",
            profile_dir.display(),
            singleton.display()
        )));
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return Err(core_err(format!(
            "Signal profile {} has an unrecognized SingletonLock PID ({target_str}); close any running Signal client or remove {} before retrying.",
            profile_dir.display(),
            singleton.display()
        )));
    };
    let our_host = local_hostname();
    if our_host.is_empty() || our_host != lock_host {
        // Lock belongs to another host on a shared filesystem — fail closed!
        return Err(core_err(format!(
            "Signal profile {} is locked by another host ({lock_host}, PID {pid}). Close the other Signal client first to prevent E2EE ratchet/sender-key corruption.",
            profile_dir.display()
        )));
    }
    if pid != std::process::id() && is_pid_alive(pid) {
        let proc_cmd = fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_owned())
            .filter(|s| !s.is_empty());
        let looks_like_signal_client = proc_cmd.as_deref().is_none_or(|cmd| {
            let lower = cmd.to_ascii_lowercase();
            lower.contains("signal")
                || lower.contains("aizu")
                || lower.contains("electron")
                || lower.contains("chromium")
        });
        if looks_like_signal_client {
            let client = if proc_cmd
                .as_deref()
                .is_some_and(|s| s.contains("aizome-aizu"))
            {
                "another Aizu instance"
            } else {
                "Signal-Desktop or another process"
            };
            return Err(core_err(format!(
                "Signal profile {} is currently open in {client} (PID {pid}). Close it before opening this profile in Aizu to prevent E2EE session/sender-key corruption.",
                profile_dir.display()
            )));
        }
    }
    Ok(SingletonLockState::Stale {
        target: target_str.to_owned(),
    })
}

#[cfg(unix)]
fn check_singleton_lock_conflict(profile_dir: &Path) -> Result<(), CoreError> {
    match inspect_singleton_lock(profile_dir)? {
        SingletonLockState::Free => Ok(()),
        SingletonLockState::Stale { target, .. } => Err(core_err(format!(
            "Signal profile {} contains a leftover SingletonLock ({target}; process not active).",
            profile_dir.display()
        ))),
    }
}

pub struct SignalDb {
    conn: Connection,
    profile_dir: PathBuf,
    temp_attachment_dir: Option<PathBuf>,
    has_message_attachments: bool,
    has_messages_fts: bool,
    has_expires_at: bool,
    message_cols: HashSet<String>,
    convo_cols: HashSet<String>,
    convo_indexed_cols: HashSet<String>,
    attachment_cols: HashSet<String>,
    read_only: bool,
    /// Exclusive bidirectional writer lock held while this writable `SignalDb` is open, preventing
    /// Signal-Desktop or another Aizu instance from concurrently writing sessions / sender keys.
    _writer_lock: Option<ProfileWriterLock>,
}

/// Acquire the exclusive bidirectional profile writer lock (`flock` + Chromium `ProcessSingleton`
/// `SingletonLock`/`SingletonCookie`/`SingletonSocket` with `ACK` responder), safely reclaiming
/// verified-stale same-host locks left behind by crashed processes.
pub fn try_acquire_profile_writer_lock(profile_dir: &Path) -> Result<ProfileWriterLock, CoreError> {
    acquire_profile_writer_lock_inner(profile_dir, true)
}

/// Non-reclaiming exclusive profile lock acquisition for `--verify-core`: NEVER touches an
/// existing `SingletonLock` pathname.
pub fn try_acquire_profile_writer_lock_no_reclaim(
    profile_dir: &Path,
) -> Result<ProfileWriterLock, CoreError> {
    acquire_profile_writer_lock_inner(profile_dir, false)
}

/// Refuse concurrent writable access when Signal-Desktop or another writable Aizu process
/// holds the same Signal profile directory, and claim Electron's full Chromium `ProcessSingleton`
/// (`SingletonLock` + `SingletonCookie` + `SingletonSocket` replying `b"ACK"`) so launching
/// Signal-Desktop afterward cleanly exits as a second instance without touching SQLite!
fn acquire_profile_writer_lock(profile_dir: &Path) -> Result<ProfileWriterLock, CoreError> {
    acquire_profile_writer_lock_inner(profile_dir, true)
}

fn acquire_profile_writer_lock_inner(
    profile_dir: &Path,
    allow_stale_reclaim: bool,
) -> Result<ProfileWriterLock, CoreError> {
    #[cfg(unix)]
    {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. Acquire non-blocking exclusive advisory flock on `<profile_dir>/.aizu-writer.lock`.
        let lock_path = profile_dir.join(".aizu-writer.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| core_err(format!("open profile lock {}: {e}", lock_path.display())))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(core_err(format!(
                "Signal profile {} is already open in another writable Aizu instance. Close the other instance first to prevent E2EE ratchet/sender-key corruption.",
                profile_dir.display()
            )));
        }

        // 2. Inspect existing Electron/Chromium `SingletonSocket` and `SingletonLock`.
        if let SingletonLockState::Stale { target, .. } = inspect_singleton_lock(profile_dir)?
            && !allow_stale_reclaim
        {
            return Err(core_err(format!(
                "Signal profile {} already has a leftover SingletonLock ({target}).",
                profile_dir.display()
            )));
        }

        // 3. Prepare our private 0700 socket dir, bind `SingletonSocket`, and start the `ACK`
        //    responder BEFORE publishing `SingletonLock` so there is ZERO window where
        //    `SingletonLock` exists without a listening `SingletonSocket`!
        let socket_dir = tempfile::Builder::new()
            .prefix("aizu-singleton-")
            .tempdir()
            .map_err(|e| core_err(format!("create singleton socket dir: {e}")))?;
        let _ = fs::set_permissions(socket_dir.path(), fs::Permissions::from_mode(0o700));
        let socket_target_path = socket_dir.path().join("SingletonSocket");
        let listener = UnixListener::bind(&socket_target_path)
            .map_err(|e| core_err(format!("bind SingletonSocket: {e}")))?;

        let cookie_value = rand::random::<u64>().to_string();
        let remote_cookie_path = socket_dir.path().join("SingletonCookie");
        symlink(&cookie_value, &remote_cookie_path)
            .map_err(|e| core_err(format!("create remote SingletonCookie: {e}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let listener_thread = std::thread::Builder::new()
            .name("aizu-singleton".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut conn) = stream else {
                        continue;
                    };
                    let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let _ = conn.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                    // Drain full Chromium `START\0...` payload (up to 32 KiB kMaxMessageLength)
                    // using a short post-first-byte idle timeout so oversized argvs never fail!
                    let mut total_read = 0usize;
                    let mut buf = [0u8; 4096];
                    loop {
                        match conn.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                total_read += n;
                                if total_read >= 32 * 1024 {
                                    break;
                                }
                                let _ = conn.set_read_timeout(Some(std::time::Duration::from_millis(80)));
                            }
                            Err(_) => break,
                        }
                    }
                    if total_read > 0 {
                        // Respond with Chromium's exact `kACKToken` ("ACK", no trailing NUL)
                        // so Electron `requestSingleInstanceLock()` sees `PROCESS_NOTIFIED` and exits cleanly!
                        let _ = conn.write_all(b"ACK");
                        let _ = conn.flush();
                    }
                }
            })
            .ok();

        let stop_listener = |shutdown: &Arc<AtomicBool>,
                             sock_path: &Path,
                             thread: &mut Option<std::thread::JoinHandle<()>>| {
            shutdown.store(true, Ordering::Release);
            let _ = std::os::unix::net::UnixStream::connect(sock_path);
            if let Some(h) = thread.take() {
                let _ = h.join();
            }
        };

        // 4. Atomically claim `SingletonLock` via `symlink`. If a verified-stale same-host lock
        //    exists AND `allow_stale_reclaim` is enabled, reclaim it safely ONLY when no other
        //    Signal-Desktop / Aizu process is active, using rename-then-verify-or-restore so a
        //    concurrently starting Signal-Desktop lock is never silently discarded!
        let singleton_lock_path = profile_dir.join("SingletonLock");
        let our_host = local_hostname();
        let singleton_target = if our_host.is_empty() {
            format!("localhost-{}", std::process::id())
        } else {
            format!("{our_host}-{}", std::process::id())
        };
        let mut listener_thread = listener_thread;
        match symlink(&singleton_target, &singleton_lock_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !allow_stale_reclaim {
                    stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                    return Err(core_err(format!(
                        "Signal profile {} already has an existing SingletonLock ({e}).",
                        profile_dir.display()
                    )));
                }
                let stale_target = match inspect_singleton_lock(profile_dir) {
                    Ok(SingletonLockState::Stale { target, .. }) => target,
                    Ok(SingletonLockState::Free) => {
                        // Disappeared between symlink and inspect; retry atomic symlink once.
                        if let Err(e2) = symlink(&singleton_target, &singleton_lock_path) {
                            stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                            return Err(core_err(format!(
                                "Signal profile {} was claimed concurrently ({e2}).",
                                profile_dir.display()
                            )));
                        }
                        String::new()
                    }
                    Err(err) => {
                        stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                        return Err(err);
                    }
                };
                if !stale_target.is_empty() {
                    // Never reclaim a stale lock while another Signal-Desktop / Aizu process is active
                    // or if the lock symlink was modified within the last 2 seconds (startup window).
                    let too_fresh = fs::symlink_metadata(&singleton_lock_path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|mt| std::time::SystemTime::now().duration_since(mt).ok())
                        .is_some_and(|age| age < std::time::Duration::from_secs(2));
                    if too_fresh || any_other_signal_client_process_running() {
                        stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                        return Err(core_err(format!(
                            "Signal profile {} has a recently modified or contested SingletonLock ({stale_target}); close any starting Signal client and retry.",
                            profile_dir.display()
                        )));
                    }
                    // Rename to a private temp name, verify its target STILL equals `stale_target`,
                    // and restore immediately if another client replaced it right before `rename`!
                    let quarantine = profile_dir.join(format!(
                        ".aizu-reclaim-lock-{}-{}",
                        std::process::id(),
                        rand::random::<u64>()
                    ));
                    if let Err(re) = fs::rename(&singleton_lock_path, &quarantine) {
                        stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                        return Err(core_err(format!(
                            "Signal profile {} stale SingletonLock could not be reclaimed ({re}).",
                            profile_dir.display()
                        )));
                    }
                    let moved_target = fs::read_link(&quarantine)
                        .ok()
                        .and_then(|p| p.to_str().map(ToOwned::to_owned));
                    if moved_target.as_deref() != Some(stale_target.as_str()) {
                        // A concurrent process replaced SingletonLock just before rename — restore it!
                        let _ = fs::rename(&quarantine, &singleton_lock_path);
                        stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                        return Err(core_err(format!(
                            "Signal profile {} was claimed concurrently by another Signal client.",
                            profile_dir.display()
                        )));
                    }
                    let _ = fs::remove_file(&quarantine);
                    if let Err(e2) = symlink(&singleton_target, &singleton_lock_path) {
                        stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                        return Err(core_err(format!(
                            "Signal profile {} was claimed concurrently ({e2}).",
                            profile_dir.display()
                        )));
                    }
                }
            }
            Err(e) => {
                stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
                return Err(core_err(format!(
                    "create profile SingletonLock {}: {e}",
                    singleton_lock_path.display()
                )));
            }
        }
        // Re-verify ownership after publishing so any unexpected symlink race fails closed.
        let verified = fs::read_link(&singleton_lock_path)
            .ok()
            .and_then(|p| p.to_str().map(ToOwned::to_owned));
        if verified.as_deref() != Some(singleton_target.as_str()) {
            stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
            return Err(core_err(format!(
                "Signal profile {} was claimed concurrently by another Signal client.",
                profile_dir.display()
            )));
        }

        // 5. Publish `SingletonCookie` and `SingletonSocket` symlinks pointing to our ALREADY-BOUND socket.
        let singleton_cookie_path = profile_dir.join("SingletonCookie");
        let singleton_socket_path = profile_dir.join("SingletonSocket");
        if let Err(e) = atomic_replace_symlink(Path::new(&cookie_value), &singleton_cookie_path)
            .and_then(|()| atomic_replace_symlink(&socket_target_path, &singleton_socket_path))
        {
            stop_listener(&shutdown, &socket_target_path, &mut listener_thread);
            if let Ok(cur) = fs::read_link(&singleton_lock_path)
                && cur.to_str() == Some(singleton_target.as_str())
            {
                let _ = fs::remove_file(&singleton_lock_path);
            }
            return Err(e);
        }

        Ok(ProfileWriterLock {
            _flock_file: file,
            singleton_lock_path,
            singleton_cookie_path,
            singleton_socket_path,
            singleton_target,
            cookie_value,
            socket_target_path,
            shutdown,
            listener_thread,
            _socket_dir: Some(socket_dir),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = allow_stale_reclaim;
        let lock_path = profile_dir.join(".aizu-writer.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| core_err(format!("open profile lock {}: {e}", lock_path.display())))?;
        Ok(ProfileWriterLock { _flock_file: file })
    }
}

/// Exclusive non-blocking lock acquired around brand-new standalone profile creation
/// (`fresh:` Secret Service write + initial SQLCipher DB open) so two `--isolated` instances
/// can NEVER race and overwrite the winning database's Secret Service key (Round 23 C2).
pub fn acquire_fresh_profile_init_lock(profile_dir: &Path) -> Result<fs::File, CoreError> {
    fs::create_dir_all(profile_dir)
        .map_err(|e| core_err(format!("create profile dir {}: {e}", profile_dir.display())))?;
    let lock_path = profile_dir.join(".aizu-fresh-init.lock");
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut opts = fs::OpenOptions::new();
        opts.create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW);
        let file = opts
            .open(&lock_path)
            .map_err(|e| core_err(format!("open fresh-profile init lock {}: {e}", lock_path.display())))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(core_err(format!(
                "Another Aizu instance is already initializing the standalone profile at {}.",
                profile_dir.display()
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| core_err(format!("open fresh-profile init lock {}: {e}", lock_path.display())))
    }
}

/// Non-mutating probe used by `--verify-core` to detect whether Signal-Desktop or a live Aizu
/// process already holds this profile (so `--verify-core` won't displace its authenticated socket!).
pub fn is_profile_locked_by_another_process(profile_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;

        if check_singleton_lock_conflict(profile_dir).is_err() {
            return true;
        }
        let lock_path = profile_dir.join(".aizu-writer.lock");
        if let Ok(file) = fs::OpenOptions::new().read(true).open(&lock_path) {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return true;
            }
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = profile_dir;
        false
    }
}

impl SignalDb {
    /// Open (or bootstrap) `<profile_dir>/sql/db.sqlite` encrypted with `hex_key` for read-write use,
    /// enforcing exclusive profile ownership so concurrent writers cannot reuse Sender Key iterations.
    pub fn open(profile_dir: &Path, hex_key: &SecretHexKey) -> Result<Self, CoreError> {
        let sql_dir = profile_dir.join("sql");
        fs::create_dir_all(&sql_dir).map_err(|e| core_err(format!("mkdir sql dir: {e}")))?;
        let writer_lock = acquire_profile_writer_lock(profile_dir)?;
        let db_path = sql_dir.join("db.sqlite");

        let conn = Connection::open(&db_path)
            .map_err(|e| core_err(format!("open {}: {e}", db_path.display())))?;

        let mut key_pragma = format!("PRAGMA key = \"x'{}'\";", hex_key.as_str());
        let key_res = conn.execute_batch(&key_pragma);
        unsafe {
            for b in key_pragma.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        key_res.map_err(|e| core_err(format!("PRAGMA key failed: {e}")))?;

        // Immediately verify decryption against sqlite_master so wrong keys fail fast.
        let verify: Result<i64, _> = conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0));
        if let Err(err) = verify {
            let msg = err.to_string();
            return Err(CoreError::BadDatabaseKey {
                code: "SQLITE_NOTADB".into(),
                message: format!("SQLCipher unlock failed: {msg}"),
            });
        }

        // Register Signal's custom FTS5 tokenizer before any write triggers can fire.
        if let Err(err) = register_signal_tokenizer(&conn) {
            log::warn!("signal_tokenizer registration note: {err}");
        }

        let _ = conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        );

        let has_items = table_exists(&conn, "items");
        if !has_items {
            bootstrap_fresh_schema(&conn)?;
        } else {
            // Migrate any legacy lowercase `pni:` keys written by earlier Aizu builds
            // to canonical uppercase `PNI:` so Signal-Desktop DB coexistence and
            // `kyberPreKey_triples` foreign-key constraints never break.
            if let Err(err) = normalize_lowercase_pni_keys(&conn) {
                log::warn!("PNI key normalization note: {err}");
            }
            ensure_group_send_endorsement_tables(&conn)?;
            // Upgrade pre-Round-8 standalone profiles that lack Desktop's generated `expiresAt`
            // column + `messages_expires_at` index so the 5-second sweeper is always O(log N)!
            // (Desktop profiles already have `expiresAt`, so this is a no-op on shared profiles.)
            let existing_mcols = table_columns(&conn, "messages");
            if !table_has_column_including_generated(&conn, "messages", "expiresAt")
                && existing_mcols.contains("expireTimer")
                && existing_mcols.contains("expirationStartTimestamp")
            {
                let _ = conn.execute(
                    "ALTER TABLE messages ADD COLUMN expiresAt INT GENERATED ALWAYS AS (ifnull(expirationStartTimestamp + (expireTimer * 1000), 9007199254740991))",
                    [],
                );
            }
            // Always ensure `messages_expires_at` exists whenever `expiresAt` is present so an
            // interruption between `ALTER TABLE` and `CREATE INDEX` heals on the next open!
            if table_has_column_including_generated(&conn, "messages", "expiresAt") {
                let _ = conn.execute(
                    "CREATE INDEX IF NOT EXISTS messages_expires_at ON messages (expiresAt)",
                    [],
                );
            }
            if table_exists(&conn, "edited_messages")
                && table_columns(&conn, "edited_messages").contains("sentAt")
            {
                let _ = conn.execute(
                    "CREATE INDEX IF NOT EXISTS edited_messages_sent_at ON edited_messages (sentAt)",
                    [],
                );
            }
        }

        let has_message_attachments = table_exists(&conn, "message_attachments");
        let has_messages_fts = table_exists(&conn, "messages_fts");
        let has_expires_at = table_has_column_including_generated(&conn, "messages", "expiresAt");
        let message_cols = table_columns(&conn, "messages");
        let convo_cols = table_columns(&conn, "conversations");
        let convo_indexed_cols = table_indexed_leading_columns(&conn, "conversations");
        let attachment_cols = if has_message_attachments {
            table_columns(&conn, "message_attachments")
        } else {
            HashSet::new()
        };

        let db = Self {
            conn,
            profile_dir: profile_dir.to_path_buf(),
            temp_attachment_dir: None,
            has_message_attachments,
            has_messages_fts,
            has_expires_at,
            message_cols,
            convo_cols,
            convo_indexed_cols,
            attachment_cols,
            read_only: false,
            _writer_lock: Some(writer_lock),
        };
        db.ensure_aizu_aux_tables()?;
        Ok(db)
    }

    /// Open `<profile_dir>/sql/db.sqlite` strictly read-only (`SQLITE_OPEN_READ_ONLY`) with zero
    /// schema mutations, zero WAL checkpoints, and no writer lock — used by `--verify-core` so
    /// verification can run cleanly even alongside an active Aizu GUI without mutating live state.
    pub fn open_read_only(profile_dir: &Path, hex_key: &SecretHexKey) -> Result<Self, CoreError> {
        let db_path = profile_dir.join("sql").join("db.sqlite");
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .map_err(|e| core_err(format!("open read-only {}: {e}", db_path.display())))?;

        let mut key_pragma = format!("PRAGMA key = \"x'{}'\";", hex_key.as_str());
        let key_res = conn.execute_batch(&key_pragma);
        unsafe {
            for b in key_pragma.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        key_res.map_err(|e| core_err(format!("PRAGMA key failed: {e}")))?;

        let verify: Result<i64, _> = conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0));
        if let Err(err) = verify {
            let msg = err.to_string();
            return Err(CoreError::BadDatabaseKey {
                code: "SQLITE_NOTADB".into(),
                message: format!("SQLCipher unlock failed: {msg}"),
            });
        }
        if let Err(err) = register_signal_tokenizer(&conn) {
            log::warn!("signal_tokenizer registration note: {err}");
        }
        let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;");

        let has_message_attachments = table_exists(&conn, "message_attachments");
        let has_messages_fts = table_exists(&conn, "messages_fts");
        let has_expires_at = table_has_column_including_generated(&conn, "messages", "expiresAt");
        let message_cols = table_columns(&conn, "messages");
        let convo_cols = table_columns(&conn, "conversations");
        let convo_indexed_cols = table_indexed_leading_columns(&conn, "conversations");
        let attachment_cols = if has_message_attachments {
            table_columns(&conn, "message_attachments")
        } else {
            HashSet::new()
        };

        Ok(Self {
            conn,
            profile_dir: profile_dir.to_path_buf(),
            temp_attachment_dir: None,
            has_message_attachments,
            has_messages_fts,
            has_expires_at,
            message_cols,
            convo_cols,
            convo_indexed_cols,
            attachment_cols,
            read_only: true,
            _writer_lock: None,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[cfg(test)]
    pub(crate) fn conn_for_test(&self) -> &Connection {
        &self.conn
    }

    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    /// Register the session temporary directory holding decrypted plaintext media copies so
    /// expiry, remote delete, local delete, and view-once erasure immediately unlink them!
    pub fn set_temp_attachment_dir(&mut self, dir: PathBuf) {
        self.temp_attachment_dir = Some(dir);
    }

    pub fn temp_attachment_dir(&self) -> Option<PathBuf> {
        self.temp_attachment_dir.clone()
    }

    /// Unlink any decrypted plaintext temp media files (`att-<sanitized_id>-*` or `.stage-<sanitized_id>-*`)
    /// written for `message_id`.
    pub fn unlink_temp_media_for_message(&self, message_id: &str) {
        let Some(ref dir) = self.temp_attachment_dir else {
            return;
        };
        let sanitized: String = message_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let att_prefix = format!("att-{sanitized}-");
        let stage_prefix = format!(".stage-{sanitized}-");
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && (name.starts_with(&att_prefix) || name.starts_with(&stage_prefix))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    /// Deterministically checkpoint SQLCipher WAL, lock SQLite into kernel-enforced read-only
    /// `PRAGMA query_only = ON` so NO straggling background thread can write after lock release,
    /// and release the exclusive profile writer lock (`SingletonLock`/`.aizu-writer.lock`).
    pub fn close_clean(&mut self) {
        if !self.read_only {
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
            self.read_only = true;
            let _ = self.conn.execute_batch("PRAGMA query_only = ON;");
        }
        self._writer_lock = None;
    }

    // -------------------------------------------------------------------------
    // Items / Account Credentials
    // -------------------------------------------------------------------------

    pub fn get_item(&self, id: &str) -> Option<Value> {
        let raw: String = self
            .conn
            .query_row("SELECT json FROM items WHERE id = ?1", [id], |r| r.get(0))
            .optional()
            .ok()??;
        let parsed: Value = serde_json::from_str(&raw).ok()?;
        parsed.get("value").cloned()
    }

    pub fn put_item(&self, id: &str, value: &Value) -> Result<(), CoreError> {
        let payload = json!({ "id": id, "value": value });
        let raw = serde_json::to_string(&payload).map_err(|e| core_err(e.to_string()))?;
        self.conn
            .execute("INSERT OR REPLACE INTO items (id, json) VALUES (?1, ?2)", params![id, raw])
            .map_err(|e| core_err(format!("put_item({id}): {e}")))?;
        Ok(())
    }

    pub fn remove_item(&self, id: &str) -> Result<(), CoreError> {
        self.conn
            .execute("DELETE FROM items WHERE id = ?1", [id])
            .map_err(|e| core_err(format!("remove_item({id}): {e}")))?;
        Ok(())
    }

    pub fn get_setting_bool(&self, id: &str, default: bool) -> bool {
        self.get_item(id).and_then(|v| v.as_bool()).unwrap_or(default)
    }

    pub fn set_setting_bool(&self, id: &str, value: bool) -> Result<(), CoreError> {
        self.put_item(id, &Value::Bool(value))
    }

    pub fn our_aci(&self) -> Option<String> {
        let uuid_id = self.get_item("uuid_id")?.as_str()?.to_owned();
        let (aci, _) = split_encoded_id(&uuid_id);
        (!aci.is_empty()).then(|| aci.to_lowercase())
    }

    /// Fallible variant of `our_aci()` that distinguishes a genuinely absent `uuid_id` row
    /// (`Ok(None)`) from a transient SQLite read error (`Err`), required for safe migrations.
    fn try_our_aci(&self) -> Result<Option<String>, CoreError> {
        let raw_opt: Option<String> = self
            .conn
            .query_row("SELECT json FROM items WHERE id = 'uuid_id'", [], |r| r.get(0))
            .optional()
            .map_err(|e| core_err(format!("read items.uuid_id: {e}")))?;
        let Some(raw) = raw_opt else {
            return Ok(None);
        };
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| core_err(format!("parse items.uuid_id json: {e}")))?;
        let Some(uuid_id) = parsed.get("value").and_then(Value::as_str) else {
            return Ok(None);
        };
        let (aci, _) = split_encoded_id(uuid_id);
        Ok((!aci.is_empty()).then(|| normalize_service_id(aci)))
    }

    pub fn account_credentials(&self) -> Option<AccountCredentials> {
        let uuid_id = self.get_item("uuid_id")?.as_str()?.to_owned();
        let (aci_raw, dev_opt) = split_encoded_id(&uuid_id);
        if aci_raw.is_empty() {
            return None;
        }
        let aci = normalize_service_id(aci_raw);
        let device_id = dev_opt.unwrap_or(1);
        let password = self.get_item("password")?.as_str()?.to_owned();
        let pni = self.get_item("pni").and_then(|v| v.as_str().map(normalize_service_id));
        let e164 = self
            .get_item("number_id")
            .and_then(|v| v.as_str().map(|s| split_encoded_id(s).0.to_owned()));
        let profile_key = self.get_item("profileKey").and_then(|v| decode_bytes_value(&v));
        let sender_certificate = self
            .get_item("senderCertificate")
            .and_then(|v| v.get("certificate").and_then(decode_bytes_value).or_else(|| decode_bytes_value(&v)));

        let id_map = self.get_item("identityKeyMap")?;
        let aci_kp = lookup_map_ci(&id_map, &aci)?;
        let aci_identity_pub = aci_kp.get("pubKey").and_then(decode_bytes_value)?;
        let aci_identity_priv = aci_kp.get("privKey").and_then(decode_bytes_value)?;

        let reg_map = self.get_item("registrationIdMap")?;
        let aci_registration_id = lookup_map_ci(&reg_map, &aci)
            .and_then(Value::as_u64)
            .map(|n| n as u32)?;

        let (pni_identity_pub, pni_identity_priv, pni_registration_id) = if let Some(pni_str) = &pni {
            let pkp = lookup_map_ci(&id_map, pni_str);
            (
                pkp.and_then(|v| v.get("pubKey")).and_then(decode_bytes_value),
                pkp.and_then(|v| v.get("privKey")).and_then(decode_bytes_value),
                lookup_map_ci(&reg_map, pni_str).and_then(Value::as_u64).map(|n| n as u32),
            )
        } else {
            (None, None, None)
        };

        Some(AccountCredentials {
            aci,
            device_id,
            pni,
            e164,
            password,
            profile_key,
            aci_identity_pub,
            aci_identity_priv,
            aci_registration_id,
            pni_identity_pub,
            pni_identity_priv,
            pni_registration_id,
            sender_certificate,
        })
    }

    pub fn save_account_credentials(&self, creds: &AccountCredentials) -> Result<(), CoreError> {
        self.put_item("uuid_id", &Value::String(format!("{}.{}", creds.aci, creds.device_id)))?;
        self.put_item("password", &Value::String(creds.password.clone()))?;
        if let Some(pni) = &creds.pni {
            self.put_item("pni", &Value::String(pni.clone()))?;
        }
        if let Some(e164) = &creds.e164 {
            self.put_item("number_id", &Value::String(format!("{}.{}", e164, creds.device_id)))?;
        }
        if let Some(pk) = &creds.profile_key {
            self.put_item("profileKey", &Value::String(B64.encode(pk)))?;
        }
        let mut id_map = Map::new();
        id_map.insert(
            creds.aci.clone(),
            json!({
                "pubKey": B64.encode(&creds.aci_identity_pub),
                "privKey": B64.encode(&creds.aci_identity_priv),
            }),
        );
        let mut reg_map = Map::new();
        reg_map.insert(creds.aci.clone(), json!(creds.aci_registration_id));
        if let (Some(pni), Some(pubk), Some(privk), Some(reg)) = (
            &creds.pni,
            &creds.pni_identity_pub,
            &creds.pni_identity_priv,
            creds.pni_registration_id,
        ) {
            id_map.insert(
                pni.clone(),
                json!({
                    "pubKey": B64.encode(pubk),
                    "privKey": B64.encode(privk),
                }),
            );
            reg_map.insert(pni.clone(), json!(reg));
        }
        self.put_item("identityKeyMap", &Value::Object(id_map))?;
        self.put_item("registrationIdMap", &Value::Object(reg_map))?;

        if table_exists(&self.conn, "aizu_meta") {
            let _ = self.conn.execute(
                "INSERT OR REPLACE INTO aizu_meta (key, value) VALUES ('owner_aci', ?1)",
                [normalize_service_id(&creds.aci)],
            );
        }

        // Ensure self ("Note to Self") conversation exists.
        if self.find_conversation_id_by_service_id(&creds.aci).is_none() {
            let cid = uuid::Uuid::new_v4().to_string();
            let now = now_ms();
            let obj = json!({
                "id": cid,
                "type": "private",
                "serviceId": creds.aci,
                "e164": creds.e164,
                "pni": creds.pni,
                "active_at": now,
                "timestamp": now,
                "color": "ultramarine",
                "unreadCount": 0,
            });
            self.upsert_conversation_raw(&cid, &obj)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Conversations
    // -------------------------------------------------------------------------

    pub fn list_conversations(&self) -> Result<Vec<WireConversation>, CoreError> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref())?;
        let mut out: Vec<WireConversation> = idx
            .by_id
            .values()
            .filter_map(|v| serialize_conversation(v, &idx, false))
            .collect();
        out.sort_by(|a, b| {
            b.is_pinned
                .cmp(&a.is_pinned)
                .then_with(|| b.sort_timestamp().cmp(&a.sort_timestamp()))
        });
        Ok(out)
    }

    pub fn get_conversation(&self, id: &str, include_members: bool) -> Result<WireConversation, CoreError> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref())?;
        let val = idx
            .by_id
            .get(id)
            .ok_or_else(|| core_err(format!("Conversation not found: {id}")))?;
        serialize_conversation(val, &idx, include_members)
            .ok_or_else(|| core_err(format!("Invalid conversation row: {id}")))
    }

    pub fn get_conversation_raw(&self, id: &str) -> Option<Value> {
        if self.convo_cols.contains("expireTimerVersion") {
            let (raw, etv_col): (String, Option<i64>) = self
                .conn
                .query_row(
                    "SELECT json, expireTimerVersion FROM conversations WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .ok()??;
            let mut val: Value = serde_json::from_str(&raw).ok()?;
            // Signal-Desktop stores `expireTimerVersion` in the SQL column (stripped from JSON)
            // and gives the SQL column precedence on hydration (`ts/sql/Server.node.ts:942-944`).
            if let Some(etv) = etv_col
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("expireTimerVersion".into(), json!(etv));
            }
            Some(val)
        } else {
            let raw: String = self
                .conn
                .query_row("SELECT json FROM conversations WHERE id = ?1", [id], |r| r.get(0))
                .optional()
                .ok()??;
            serde_json::from_str(&raw).ok()
        }
    }

    /// O(log N) indexed SQL lookup for a conversation ID by `serviceId`/`uuid` using exact
    /// indexed equality (NO `lower(...)` wrapper, which defeats plain `conversations(serviceId)`
    /// B-tree indexes!) and NEVER scanning unindexed columns or triggering `ConvoIndex::load`!
    pub fn find_conversation_id_by_service_id_indexed(&self, service_id: &str) -> Option<String> {
        let norm = normalize_service_id(service_id);
        let bare = norm.strip_prefix("PNI:").unwrap_or(&norm);
        if self.convo_cols.contains("serviceId") && self.convo_indexed_cols.contains("serviceId") {
            if let Ok(Some(id)) = self
                .conn
                .query_row(
                    "SELECT id FROM conversations WHERE serviceId = ?1 LIMIT 1",
                    [&norm],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            {
                return Some(id);
            }
            if bare != norm
                && let Ok(Some(id)) = self
                    .conn
                    .query_row(
                        "SELECT id FROM conversations WHERE serviceId = ?1 LIMIT 1",
                        [bare],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
            {
                return Some(id);
            }
        }
        if self.convo_cols.contains("uuid")
            && self.convo_indexed_cols.contains("uuid")
            && let Ok(Some(id)) = self
                .conn
                .query_row(
                    "SELECT id FROM conversations WHERE uuid = ?1 LIMIT 1",
                    [bare],
                    |r| r.get::<_, String>(0),
                )
                .optional()
        {
            return Some(id);
        }
        None
    }

    fn our_conversation_id(&self) -> Option<String> {
        self.our_aci()
            .and_then(|aci| self.find_conversation_id_by_service_id_indexed(&aci))
    }

    pub fn find_conversation_id_by_service_id(&self, service_id: &str) -> Option<String> {
        if let Some(id) = self.find_conversation_id_by_service_id_indexed(service_id) {
            return Some(id);
        }
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref()).ok()?;
        idx.lookup(service_id)
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    }

    pub fn set_conversation_profile_sharing(&self, conversation_id: &str, enabled: bool) {
        if self.read_only {
            return;
        }
        if let Some(mut raw) = self.get_conversation_raw(conversation_id)
            && raw.get("profileSharing").and_then(Value::as_bool) != Some(enabled)
            && let Some(obj) = raw.as_object_mut()
        {
            obj.insert("profileSharing".into(), json!(enabled));
            let _ = self.upsert_conversation_raw(conversation_id, &raw);
        }
    }

    /// Clear stale protocol state (sessions, sender keys, prekeys, endorsements) before saving a
    /// freshly re-linked device for the SAME account. Preserves `aizu_pending_envelopes` and early
    /// marker tables because already-ACKed decrypted messages for the SAME account cannot be redelivered!
    pub fn clear_protocol_state_for_relink(&self) -> Result<(), CoreError> {
        if self.read_only {
            return Err(core_err("Cannot clear protocol state on read-only DB".into()));
        }
        for table in [
            "sessions",
            "senderKeys",
            "preKeys",
            "signedPreKeys",
            "kyberPreKeys",
            "kyberPreKey_triples",
            "groupSendCombinedEndorsement",
            "groupSendMemberEndorsement",
        ] {
            if table_exists(&self.conn, table) {
                let sql = format!("DELETE FROM {table}");
                self.conn
                    .execute(&sql, [])
                    .map_err(|e| core_err(format!("clear {table} on relink: {e}")))?;
            }
        }
        Ok(())
    }

    /// Remove stale prekey material owned by a previous PNI (`PNI:<uuid>`) AND reset per-contact
    /// `shareMyPhoneNumber` consent across all conversations when processing `SyncMessage::PniChangeNumber`,
    /// matching Signal-Desktop `AccountManager.setPni` -> `removeOurOldPni` + `clearShareMyPhoneNumber()`.
    pub fn remove_our_old_pni(&self, old_pni: &str) -> Result<(), CoreError> {
        if self.read_only {
            return Err(core_err("Cannot remove old PNI keys on read-only DB".into()));
        }
        let norm = normalize_service_id(old_pni);
        let pattern = format!("{norm}:%");
        for table in ["preKeys", "signedPreKeys", "kyberPreKeys", "kyberPreKey_triples"] {
            if table_exists(&self.conn, table) {
                let sql = format!("DELETE FROM {table} WHERE lower(id) LIKE lower(?1)");
                self.conn
                    .execute(&sql, [&pattern])
                    .map_err(|e| core_err(format!("remove old PNI from {table}: {e}")))?;
            }
        }
        let _ = self.remove_item("groupCredentials");
        self.clear_share_my_phone_number()?;
        Ok(())
    }

    /// Clear `shareMyPhoneNumber` on every conversation so a phone-number / PNI change never
    /// silently carries old phone-number sharing consent onto the new PNI
    /// (matches Desktop `ConversationController.clearShareMyPhoneNumber`).
    pub fn clear_share_my_phone_number(&self) -> Result<(), CoreError> {
        if self.read_only {
            return Ok(());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM conversations WHERE json_extract(json, '$.shareMyPhoneNumber') IS NOT NULL")
            .map_err(|e| core_err(format!("prepare clear_share_my_phone_number: {e}")))?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(|e| core_err(format!("query clear_share_my_phone_number: {e}")))?
            .flatten()
            .collect();
        drop(stmt);
        for cid in ids {
            if let Some(mut raw) = self.get_conversation_raw(&cid)
                && let Some(obj) = raw.as_object_mut()
                && obj.remove("shareMyPhoneNumber").is_some()
            {
                self.upsert_conversation_raw(&cid, &raw)?;
            }
        }
        Ok(())
    }

    /// Read previous account identifiers (`(prev_aci, prev_e164, has_existing_history)`)
    /// directly from `items` and `conversations`/`messages`, independent of whether full login
    /// credentials (`password` / `identityKeyMap`) still exist (Signal-Desktop retains `uuid_id`
    /// and `number_id` after unlink!).
    pub fn previous_account_identifiers(&self) -> (Option<String>, Option<String>, bool) {
        let prev_aci = self.our_aci().filter(|s| !s.is_empty());
        let prev_e164 = self
            .get_item("number_id")
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .map(|s| s.split('.').next().unwrap_or(&s).trim().to_owned())
            .filter(|s| !s.is_empty());
        let has_msgs: bool = table_exists(&self.conn, "messages")
            && self
                .conn
                .query_row("SELECT EXISTS(SELECT 1 FROM messages LIMIT 1)", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                != 0;
        let has_convos: bool = table_exists(&self.conn, "conversations")
            && self
                .conn
                .query_row("SELECT EXISTS(SELECT 1 FROM conversations LIMIT 1)", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                != 0;
        (prev_aci, prev_e164, has_msgs || has_convos)
    }

    /// Execute `f` inside a named SQLite `SAVEPOINT`, atomically releasing on `Ok` and
    /// rolling back on `Err` (used to commit libsignal ratchet/prekey mutations and
    /// `aizu_pending_envelopes` durability in a SINGLE crash-atomic transaction!).
    pub fn in_savepoint<T>(
        &self,
        name: &str,
        f: impl FnOnce() -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.conn
            .execute_batch(&format!("SAVEPOINT {name}"))
            .map_err(|e| core_err(format!("SAVEPOINT {name}: {e}")))?;
        match f() {
            Ok(val) => {
                if let Err(e) = self.conn.execute_batch(&format!("RELEASE SAVEPOINT {name}")) {
                    let _ = self
                        .conn
                        .execute_batch(&format!("ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name}"));
                    return Err(core_err(format!("RELEASE SAVEPOINT {name}: {e}")));
                }
                Ok(val)
            }
            Err(err) => {
                let _ = self
                    .conn
                    .execute_batch(&format!("ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name}"));
                Err(err)
            }
        }
    }

    /// SQL-only account wipe (called inside an outer crash-atomic savepoint so on-disk media
    /// directories are only deleted AFTER SQLite commits!).
    pub fn clear_all_account_data_sql_only(&self) -> Result<(), CoreError> {
        if self.read_only {
            return Err(core_err("Cannot wipe account data on read-only DB".into()));
        }
        self.in_savepoint("aizu_account_wipe", || {
            for table in [
                "attachment_downloads",
                "attachment_backup_jobs",
                "attachment_downloads_backup_stats",
                "account",
                "attachments_protected_from_deletion",
                "backup_cdn_object_metadata",
                "badgeImageFiles",
                "badges",
                "callLinks",
                "callsHistory",
                "chatFolders",
                "customChatColors",
                "defunctCallLinks",
                "donationReceipts",
                "edited_messages",
                "favorite_stickers",
                "groupCallRingCancellations",
                "groupSendCombinedEndorsement",
                "groupSendMemberEndorsement",
                "hidden_sticker_packs",
                "identityKeys",
                "items",
                "jobs",
                "key_transparency_account_data",
                "kyberPreKey_triples",
                "kyberPreKeys",
                "linkedDevices",
                "megaphones",
                "message_attachments",
                "messages",
                "notificationProfiles",
                "pinnedMessages",
                "preKeys",
                "reactions",
                "recentEmojis",
                "recentGifs",
                "senderKeys",
                "sendLogMessageIds",
                "sendLogPayloads",
                "sendLogRecipients",
                "sessions",
                "signedPreKeys",
                "sticker_packs",
                "sticker_references",
                "stickers",
                "storyDistributionMembers",
                "storyDistributions",
                "storyReads",
                "syncTasks",
                "unprocessed",
                "uninstalled_sticker_packs",
                "conversations",
                "aizu_pending_envelopes",
                "aizu_early_view_once_opens",
                "aizu_early_deletes",
                "aizu_early_read_syncs",
                "aizu_early_edits",
                "aizu_pending_sync_transcripts",
                "aizu_pending_body_attachments",
                "aizu_unfetchable_long_messages",
                "aizu_pending_submissions",
                "aizu_draft_voice_notes",
                "aizu_draft_attachments",
                "aizu_send_log_resends",
                "aizu_send_log",
                "aizu_meta",
            ] {
                if table_exists(&self.conn, table) {
                    let sql = format!("DELETE FROM {table}");
                    self.conn
                        .execute(&sql, [])
                        .map_err(|e| core_err(format!("wipe {table} on account change: {e}")))?;
                }
            }
            if table_exists(&self.conn, "account") {
                let _ = self
                    .conn
                    .execute("INSERT OR IGNORE INTO account (id) VALUES (1)", []);
            }
            Ok(())
        })
    }

    /// Remove on-disk attachment/sticker directories after a different-account wipe has committed.
    pub fn remove_account_media_dirs(&self) {
        if self.read_only {
            return;
        }
        for subdir in ["attachments.noindex", "stickers.noindex"] {
            let dir = self.profile_dir.join(subdir);
            if dir.is_dir() {
                let _ = fs::remove_dir_all(&dir);
            }
        }
        if let Some(ref td) = self.temp_attachment_dir
            && let Ok(entries) = fs::read_dir(td)
        {
            for entry in entries.flatten() {
                // Keep `.aizu-media.lock` intact so this live process's flock marker survives
                // relinking and a future startup can sweep decrypted media if this process crashes!
                if entry.file_name() == ".aizu-media.lock" {
                    continue;
                }
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Full atomic wipe when linking a DIFFERENT Signal account onto an existing profile directory
    /// (matching Signal-Desktop `ts/sql/Server.node.ts:8842-8901` `removeAll()`).
    pub fn clear_all_account_data_for_account_change(&self) -> Result<(), CoreError> {
        self.clear_all_account_data_sql_only()?;
        self.remove_account_media_dirs();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Durable Decrypted Pending Envelopes, Early ViewOnceOpen & Early Delete Persistence
    // -------------------------------------------------------------------------

    pub fn ensure_aizu_aux_tables(&self) -> Result<(), CoreError> {
        if self.read_only {
            return Err(core_err("Cannot create auxiliary tables on read-only DB".into()));
        }
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS aizu_pending_envelopes (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL DEFAULT '',
                    source_sid TEXT,
                    source_e164 TEXT,
                    source_device INTEGER NOT NULL,
                    timestamp INTEGER NOT NULL,
                    server_timestamp INTEGER NOT NULL,
                    was_sealed INTEGER NOT NULL,
                    updated_pni TEXT,
                    content_bytes BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_retry_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS aizu_early_view_once_opens (
                    owner_aci TEXT NOT NULL DEFAULT '',
                    sender_sid TEXT NOT NULL,
                    sent_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (sender_sid, sent_at)
                );
                CREATE TABLE IF NOT EXISTS aizu_early_deletes (
                    owner_aci TEXT NOT NULL DEFAULT '',
                    conversation_id TEXT NOT NULL,
                    sender_sid TEXT NOT NULL,
                    target_sent_at INTEGER NOT NULL,
                    deleted_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (conversation_id, sender_sid, target_sent_at)
                );
                CREATE TABLE IF NOT EXISTS aizu_early_read_syncs (
                    owner_aci TEXT NOT NULL,
                    sender_sid TEXT NOT NULL,
                    sent_at INTEGER NOT NULL,
                    read_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_aci, sender_sid, sent_at)
                );
                CREATE TABLE IF NOT EXISTS aizu_early_edits (
                    owner_aci TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    sender_sid TEXT NOT NULL,
                    target_sent_at INTEGER NOT NULL,
                    edit_ts INTEGER NOT NULL,
                    server_ts INTEGER NOT NULL,
                    is_outgoing_sync INTEGER NOT NULL,
                    was_sealed INTEGER NOT NULL DEFAULT 0,
                    sync_outcomes_json TEXT,
                    dm_bytes BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (owner_aci, conversation_id, sender_sid, target_sent_at, edit_ts)
                );
                CREATE TABLE IF NOT EXISTS aizu_pending_sync_transcripts (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    is_edit INTEGER NOT NULL DEFAULT 0,
                    content_bytes BLOB NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS aizu_pending_body_attachments (
                    message_id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_retry_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS aizu_unfetchable_long_messages (
                    message_id TEXT NOT NULL,
                    att_sig TEXT NOT NULL,
                    owner_aci TEXT NOT NULL,
                    PRIMARY KEY (message_id, att_sig)
                );
                CREATE TABLE IF NOT EXISTS aizu_pending_submissions (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    body TEXT NOT NULL,
                    mentions_json TEXT NOT NULL DEFAULT '[]',
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS aizu_draft_voice_notes (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    ogg_bytes BLOB NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS aizu_draft_attachments (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner_aci TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    bytes BLOB NOT NULL,
                    created_at INTEGER NOT NULL
                );
                -- Metadata-only resend counter referencing Desktop's canonical `sendLogPayloads.id`
                -- (holds ZERO message content/plaintext so Desktop erasure always removes payloads!).
                CREATE TABLE IF NOT EXISTS aizu_send_log_resends (
                    payload_id INTEGER NOT NULL,
                    recipient_sid TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (payload_id, recipient_sid)
                );
                CREATE TABLE IF NOT EXISTS aizu_meta (
                    key TEXT PRIMARY KEY NOT NULL,
                    value TEXT NOT NULL
                );
                -- Ensure Signal-Desktop's canonical send-log tables exist even on pre-Round-6
                -- upgraded standalone profiles (which skip `bootstrap_fresh_schema`).
                CREATE TABLE IF NOT EXISTS sendLogPayloads (
                    id INTEGER PRIMARY KEY ASC,
                    timestamp INTEGER NOT NULL,
                    contentHint INTEGER NOT NULL,
                    proto BLOB NOT NULL,
                    urgent INTEGER,
                    hasPniSignatureMessage INTEGER
                );
                CREATE INDEX IF NOT EXISTS sendLogPayloadsByTimestamp ON sendLogPayloads (timestamp);
                CREATE TABLE IF NOT EXISTS sendLogRecipients (
                    payloadId INTEGER NOT NULL,
                    recipientServiceId STRING NOT NULL,
                    deviceId INTEGER NOT NULL,
                    PRIMARY KEY (payloadId, recipientServiceId, deviceId),
                    CONSTRAINT sendLogRecipientsForeignKey
                        FOREIGN KEY (payloadId)
                        REFERENCES sendLogPayloads(id)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS sendLogRecipientsByRecipient ON sendLogRecipients (recipientServiceId, deviceId);
                CREATE TABLE IF NOT EXISTS sendLogMessageIds (
                    payloadId INTEGER NOT NULL,
                    messageId STRING NOT NULL,
                    PRIMARY KEY (payloadId, messageId),
                    CONSTRAINT sendLogMessageIdsForeignKey
                        FOREIGN KEY (payloadId)
                        REFERENCES sendLogPayloads(id)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS sendLogMessageIdsByMessage ON sendLogMessageIds (messageId);",
            )
            .map_err(|e| core_err(format!("ensure aizu aux tables: {e}")))?;

        // Install `messages_on_delete` trigger ONLY if the profile doesn't already have one
        // (preserving Signal-Desktop's own trigger on shared Desktop profiles!).
        let has_delete_trigger: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'messages_on_delete' LIMIT 1",
                [],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some();
        if !has_delete_trigger && table_exists(&self.conn, "messages") {
            let _ = self.conn.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS messages_on_delete AFTER DELETE ON messages BEGIN
                    DELETE FROM sendLogPayloads WHERE id IN (
                        SELECT payloadId FROM sendLogMessageIds WHERE messageId = old.id
                    );
                END;",
            );
        }

        // Upgrade existing `aizu_early_edits` tables to persist `was_sealed` and `sync_outcomes_json`.
        let ee_cols = table_columns(&self.conn, "aizu_early_edits");
        if !ee_cols.contains("was_sealed") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_early_edits ADD COLUMN was_sealed INTEGER NOT NULL DEFAULT 0",
                [],
            );
        }
        if !ee_cols.contains("sync_outcomes_json") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_early_edits ADD COLUMN sync_outcomes_json TEXT",
                [],
            );
        }

        // Upgrade `aizu_unfetchable_long_messages` from mutable `edit_history_index` to immutable
        // attachment signature `att_sig` so inserting edits never cross-contaminates revisions (R21 M9).
        let ulm_cols = table_columns(&self.conn, "aizu_unfetchable_long_messages");
        if !ulm_cols.is_empty() && !ulm_cols.contains("att_sig") {
            let _ = self.conn.execute_batch(
                "DROP TABLE aizu_unfetchable_long_messages;
                 CREATE TABLE aizu_unfetchable_long_messages (
                     message_id TEXT NOT NULL,
                     att_sig TEXT NOT NULL,
                     owner_aci TEXT NOT NULL,
                     PRIMARY KEY (message_id, att_sig)
                 );",
            );
        }

        // Upgrade existing `aizu_pending_submissions` tables to persist `mentions_json` (R21 M11).
        let ps_cols = table_columns(&self.conn, "aizu_pending_submissions");
        if !ps_cols.is_empty() && !ps_cols.contains("mentions_json") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_pending_submissions ADD COLUMN mentions_json TEXT NOT NULL DEFAULT '[]'",
                [],
            );
        }

        // Migrate any live (<24h) rows from legacy `aizu_send_log` belonging to the active account
        // into Desktop's canonical `sendLogPayloads` / `sendLogRecipients` / `sendLogMessageIds`
        // and DROP `aizu_send_log` inside ONE crash-atomic SQLite savepoint. Use `try_our_aci()?`
        // inside the savepoint so a transient read error on `items.uuid_id` rolls back instead of
        // skipping all rows and dropping `aizu_send_log`!
        if table_exists(&self.conn, "aizu_send_log") {
            let _ = self.in_savepoint("aizu_migrate_send_log_sp", || {
                let mig_owner = self.try_our_aci()?;
                if let Some(ref aci) = mig_owner {
                    let sl_cols = table_columns(&self.conn, "aizu_send_log");
                    let cutoff = now_ms().saturating_sub(24 * 3600 * 1000) as i64;
                    if sl_cols.contains("owner_aci")
                        && sl_cols.contains("message_id")
                        && sl_cols.contains("timestamp")
                        && sl_cols.contains("content_bytes")
                        && sl_cols.contains("content_hint")
                        && sl_cols.contains("recipients_json")
                    {
                        let legacy_rows = {
                            let mut stmt = self
                                .conn
                                .prepare(
                                    "SELECT message_id, timestamp, content_bytes, content_hint, recipients_json
                                     FROM aizu_send_log
                                     WHERE lower(owner_aci) = lower(?1) AND timestamp >= ?2 AND content_hint != 2",
                                )
                                .map_err(|e| core_err(format!("prepare legacy aizu_send_log: {e}")))?;
                            let rows = stmt
                                .query_map(params![aci, cutoff], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, i64>(1)?,
                                        r.get::<_, Vec<u8>>(2)?,
                                        r.get::<_, i64>(3)?,
                                        r.get::<_, String>(4)?,
                                    ))
                                })
                                .map_err(|e| core_err(format!("query legacy aizu_send_log: {e}")))?;
                            let mut out = Vec::new();
                            for row_res in rows {
                                out.push(row_res.map_err(|e| {
                                    core_err(format!("read legacy aizu_send_log row: {e}"))
                                })?);
                            }
                            out
                        };
                        for (mid, ts, bytes, hint, recips_json) in legacy_rows {
                            if let Ok(recips) = serde_json::from_str::<Vec<String>>(&recips_json) {
                                let pairs: Vec<(String, Vec<u32>)> =
                                    recips.into_iter().map(|s| (s, Vec::new())).collect();
                                if !pairs.is_empty() && ts > 0 {
                                    self.try_store_send_log_entry(
                                        aci,
                                        &mid,
                                        ts as u64,
                                        &bytes,
                                        hint as i32,
                                        &pairs,
                                    )?;
                                }
                            }
                        }
                    }
                }
                self.conn
                    .execute("DROP TABLE IF EXISTS aizu_send_log", [])
                    .map_err(|e| core_err(format!("drop legacy aizu_send_log: {e}")))?;
                Ok(())
            });
        }

        let active_owner = self.our_aci().map(|s| normalize_service_id(&s));
        let prev_meta_owner: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM aizu_meta WHERE key = 'owner_aci'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|s| normalize_service_id(&s));

        // If Desktop switched this shared profile from Account A to Account B, wipe ALL Aizu
        // auxiliary tables immediately so Account A's queued plaintexts/controls can NEVER leak!
        if let (Some(prev), Some(cur)) = (&prev_meta_owner, &active_owner)
            && !prev.eq_ignore_ascii_case(cur)
        {
            for tbl in [
                "aizu_pending_envelopes",
                "aizu_early_view_once_opens",
                "aizu_early_deletes",
                "aizu_early_read_syncs",
                "aizu_early_edits",
                "aizu_pending_sync_transcripts",
                "aizu_pending_body_attachments",
                "aizu_unfetchable_long_messages",
                "aizu_pending_submissions",
                "aizu_draft_voice_notes",
                "aizu_draft_attachments",
                "aizu_send_log_resends",
            ] {
                if table_exists(&self.conn, tbl) {
                    let _ = self.conn.execute(&format!("DELETE FROM {tbl}"), []);
                }
            }
        }

        let cols = table_columns(&self.conn, "aizu_pending_envelopes");
        if !cols.contains("attempts") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_pending_envelopes ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0", []);
        }
        if !cols.contains("next_retry_at") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_pending_envelopes ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0", []);
        }
        if !cols.contains("owner_aci") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_pending_envelopes ADD COLUMN owner_aci TEXT NOT NULL DEFAULT ''", []);
        }
        if !cols.contains("updated_pni") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_pending_envelopes ADD COLUMN updated_pni TEXT", []);
        }
        if !table_columns(&self.conn, "aizu_early_view_once_opens").contains("owner_aci") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_early_view_once_opens ADD COLUMN owner_aci TEXT NOT NULL DEFAULT ''",
                [],
            );
        }
        let ed_cols = table_columns(&self.conn, "aizu_early_deletes");
        if !ed_cols.contains("owner_aci") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_early_deletes ADD COLUMN owner_aci TEXT NOT NULL DEFAULT ''",
                [],
            );
        }
        if !ed_cols.contains("admin_sid") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_early_deletes ADD COLUMN admin_sid TEXT", []);
        }

        // Safely resolve ANY legacy rows with `owner_aci = ''` (both direct pre-R5 upgrades AND
        // intermediate R5 `7c69390` upgrades that added `DEFAULT ''`):
        // - Only backfill `owner_aci = active_owner` if we can PROVE the profile already belonged
        //   to `active_owner` at/before the oldest legacy row's `created_at` using TRUE wall-clock
        //   epoch milliseconds (`signedPreKeys.created_at` or `messages.received_at_ms`, NEVER
        //   Desktop's monotonic `messages.received_at` counter!).
        // - Otherwise (e.g. Desktop wiped A and linked B AFTER those rows were written), purge them
        //   so Account A's plaintext is NEVER replayed under Account B!
        if let Some(ref aci) = active_owner {
            let mut min_empty_created: Option<i64> = None;
            for tbl in [
                "aizu_pending_envelopes",
                "aizu_early_view_once_opens",
                "aizu_early_deletes",
            ] {
                if let Ok(Some(ts)) = self.conn.query_row(
                    &format!("SELECT MIN(created_at) FROM {tbl} WHERE owner_aci = ''"),
                    [],
                    |r| r.get::<_, Option<i64>>(0),
                ) {
                    min_empty_created = Some(match min_empty_created {
                        Some(cur) => cur.min(ts),
                        None => ts,
                    });
                }
            }
            if let Some(min_ts) = min_empty_created {
                let proven_same_account = prev_meta_owner
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(aci))
                    || self.profile_predates_timestamp(aci, min_ts);
                for tbl in [
                    "aizu_pending_envelopes",
                    "aizu_early_view_once_opens",
                    "aizu_early_deletes",
                ] {
                    if proven_same_account {
                        let _ = self.conn.execute(
                            &format!("UPDATE {tbl} SET owner_aci = ?1 WHERE owner_aci = ''"),
                            [aci],
                        );
                    } else {
                        let _ = self.conn.execute(
                            &format!("DELETE FROM {tbl} WHERE owner_aci = ''"),
                            [],
                        );
                    }
                }
            }
            let _ = self.conn.execute(
                "INSERT OR REPLACE INTO aizu_meta (key, value) VALUES ('owner_aci', ?1)",
                [aci],
            );
        }
        let pe_cols = table_columns(&self.conn, "aizu_pending_envelopes");
        if !pe_cols.contains("source_e164") {
            let _ = self
                .conn
                .execute("ALTER TABLE aizu_pending_envelopes ADD COLUMN source_e164 TEXT", []);
        }
        let pba_cols = table_columns(&self.conn, "aizu_pending_body_attachments");
        if !pba_cols.contains("attempts") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_pending_body_attachments ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
                [],
            );
        }
        if !pba_cols.contains("next_retry_at") {
            let _ = self.conn.execute(
                "ALTER TABLE aizu_pending_body_attachments ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0",
                [],
            );
        }
        self.prune_orphaned_pending_sync_transcripts();
        let _ = self.recover_pending_submissions_into_drafts();
        Ok(())
    }

    /// Check whether `active_aci` already had state in this profile at or before `ts_ms`
    /// using ONLY account-specific `signedPreKeys` keyed by `active_aci:%` with true wall-clock
    /// epoch milliseconds (> 2017-07-14) — NEVER `messages` (Desktop link-and-sync history backup
    /// imports historical `received_at_ms` for account B!) and NEVER `messages.received_at` counter!
    fn profile_predates_timestamp(&self, active_aci: &str, ts_ms: i64) -> bool {
        const MIN_WALL_CLOCK_MS: i64 = 1_500_000_000_000;
        if ts_ms < MIN_WALL_CLOCK_MS {
            return false;
        }
        if table_exists(&self.conn, "signedPreKeys") {
            let prefix = format!("{}:%", active_aci.to_lowercase());
            if let Ok(mut stmt) = self
                .conn
                .prepare("SELECT json FROM signedPreKeys WHERE lower(id) LIKE ?1")
                && let Ok(rows) = stmt.query_map([&prefix], |r| r.get::<_, String>(0))
            {
                for raw in rows.flatten() {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw)
                        && let Some(cat) = to_u64(v.get("created_at").or_else(|| v.get("createdAt")))
                        && (cat as i64) >= MIN_WALL_CLOCK_MS
                        && (cat as i64) <= ts_ms
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Durably persist a decrypted Signal `Content` protobuf tagged with `owner_aci` inside the
    /// caller's atomic decrypt savepoint so a crash or transient error NEVER loses the message,
    /// AND a Desktop account-change wipe can NEVER replay account A's rows into account B!
    #[allow(clippy::too_many_arguments)]
    pub fn store_pending_envelope(
        &self,
        owner_aci: &str,
        source_sid: Option<&str>,
        source_e164: Option<&str>,
        source_device: u32,
        timestamp: u64,
        server_timestamp: u64,
        was_sealed: bool,
        updated_pni: Option<&str>,
        content_bytes: &[u8],
    ) -> Result<String, CoreError> {
        let id = uuid::Uuid::new_v4().to_string();
        let owner_norm = normalize_service_id(owner_aci);
        let now = now_ms() as i64;
        self.conn
            .execute(
                "INSERT INTO aizu_pending_envelopes
                 (id, owner_aci, source_sid, source_e164, source_device, timestamp, server_timestamp, was_sealed, updated_pni, content_bytes, created_at, attempts, next_retry_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, 0)",
                params![
                    &id,
                    &owner_norm,
                    source_sid.map(normalize_service_id),
                    source_e164,
                    source_device as i64,
                    timestamp as i64,
                    server_timestamp as i64,
                    if was_sealed { 1i64 } else { 0i64 },
                    updated_pni,
                    content_bytes,
                    now,
                ],
            )
            .map_err(|e| core_err(format!("store_pending_envelope: {e}")))?;
        Ok(id)
    }

    pub fn pending_envelope_exists(&self, id: &str, owner_aci: &str) -> bool {
        if !table_exists(&self.conn, "aizu_pending_envelopes") {
            return false;
        }
        let owner_norm = normalize_service_id(owner_aci);
        self.conn
            .query_row(
                "SELECT 1 FROM aizu_pending_envelopes WHERE id = ?1 AND lower(owner_aci) = lower(?2)",
                params![id, &owner_norm],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn delete_pending_envelope(&self, id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_envelopes") {
            return;
        }
        let _ = self
            .conn
            .execute("DELETE FROM aizu_pending_envelopes WHERE id = ?1", [id]);
    }

    /// Record a transient replay failure with exponential backoff (5s -> 15s -> 60s -> 5m -> 15m -> 30m)
    /// so persistently failing rows move behind newer rows and NEVER starve unrelated messages!
    pub fn mark_pending_envelope_retry(&self, id: &str, now: u64) {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_envelopes") {
            return;
        }
        let prev_attempts: i64 = self
            .conn
            .query_row(
                "SELECT attempts FROM aizu_pending_envelopes WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let next_attempts = prev_attempts.saturating_add(1);
        let backoff_ms: u64 = match next_attempts {
            1 => 5_000,
            2 => 15_000,
            3 => 60_000,
            4 => 300_000,
            5 => 900_000,
            _ => 1_800_000,
        };
        let next_retry = now.saturating_add(backoff_ms) as i64;
        let _ = self.conn.execute(
            "UPDATE aizu_pending_envelopes SET attempts = ?2, next_retry_at = ?3 WHERE id = ?1",
            params![id, next_attempts, next_retry],
        );
    }

    /// Load up to `limit` due pending decrypted envelopes belonging strictly to `owner_aci`,
    /// pruning expired (>7d) rows AND immediately purging rows belonging to any OTHER account
    /// (defending against Signal-Desktop relinking a different account without wiping `aizu_*` tables!).
    pub fn load_due_pending_envelopes(
        &self,
        owner_aci: &str,
        now: u64,
        limit: usize,
    ) -> Vec<PendingEnvelopeRow> {
        if !table_exists(&self.conn, "aizu_pending_envelopes") || owner_aci.is_empty() {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        // CRITICAL (account-switch isolation): NEVER touch or prune another account's pending rows
        // if a stale drainer for account A runs after account B took ownership of the profile!
        if self
            .our_aci()
            .is_some_and(|active| !active.eq_ignore_ascii_case(&owner_norm))
        {
            return Vec::new();
        }
        let cutoff = now.saturating_sub(7 * 24 * 3600 * 1000) as i64;
        if !self.read_only {
            let _ = self.conn.execute(
                "DELETE FROM aizu_pending_envelopes WHERE created_at < ?1 OR lower(owner_aci) != lower(?2)",
                params![cutoff, &owner_norm],
            );
        }
        let mut out = Vec::new();
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, source_sid, source_e164, source_device, timestamp, server_timestamp, was_sealed, updated_pni, content_bytes
             FROM aizu_pending_envelopes
             WHERE lower(owner_aci) = lower(?1) AND next_retry_at <= ?2
             ORDER BY next_retry_at ASC, created_at ASC
             LIMIT ?3",
        ) && let Ok(rows) = stmt.query_map(params![&owner_norm, now as i64, limit as i64], |r| {
            Ok(PendingEnvelopeRow {
                id: r.get(0)?,
                source_sid: r.get(1)?,
                source_e164: r.get(2)?,
                source_device: r.get::<_, i64>(3)?.max(0) as u32,
                timestamp: r.get::<_, i64>(4)?.max(0) as u64,
                server_timestamp: r.get::<_, i64>(5)?.max(0) as u64,
                was_sealed: r.get::<_, i64>(6)? != 0,
                updated_pni: r.get(7)?,
                content_bytes: r.get(8)?,
            })
        }) {
            for row in rows.flatten() {
                out.push(row);
            }
        }
        out
    }

    /// Record an early delete-for-everyone (or group `adminDelete` with `admin_sid`) scoped to
    /// `owner_aci`, propagating SQLite write errors so the caller defers ACK on storage failures!
    pub fn record_early_delete(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        sender_sid: &str,
        target_sent_at: u64,
        deleted_at: u64,
        admin_sid: Option<&str>,
    ) -> Result<(), CoreError> {
        if self.read_only || target_sent_at == 0 || !table_exists(&self.conn, "aizu_early_deletes") {
            return Err(core_err("Cannot persist early delete".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before persisting early delete".into()));
        }
        let norm = normalize_service_id(sender_sid);
        let admin_norm = admin_sid.map(normalize_service_id);
        let cutoff = now_ms().saturating_sub(30 * 24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM aizu_early_deletes WHERE created_at < ?1 OR (owner_aci != '' AND lower(owner_aci) != lower(?2))",
            params![cutoff, &owner_norm],
        );
        self.conn
            .execute(
                "INSERT OR REPLACE INTO aizu_early_deletes
                 (owner_aci, conversation_id, sender_sid, target_sent_at, deleted_at, created_at, admin_sid)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &owner_norm,
                    conversation_id,
                    &norm,
                    target_sent_at as i64,
                    deleted_at as i64,
                    now_ms() as i64,
                    admin_norm.as_deref(),
                ],
            )
            .map_err(|e| core_err(format!("record_early_delete: {e}")))?;
        Ok(())
    }

    /// Check and consume a buffered early delete-for-everyone for `(owner_aci, conversation_id, sender_sid, sent_at)`,
    /// returning `(deleted_at, optional_admin_aci)`.
    pub fn consume_early_delete(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        sender_sid: &str,
        sent_at: u64,
    ) -> Option<(u64, Option<String>)> {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "aizu_early_deletes") {
            return None;
        }
        let owner_norm = normalize_service_id(owner_aci);
        let norm = normalize_service_id(sender_sid);
        let row: Option<(i64, Option<String>)> = self
            .conn
            .query_row(
                "SELECT deleted_at, admin_sid FROM aizu_early_deletes
                 WHERE lower(owner_aci) = lower(?1) AND conversation_id = ?2 AND lower(sender_sid) = lower(?3) AND target_sent_at = ?4",
                params![&owner_norm, conversation_id, &norm, sent_at as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        if let Some((ts, admin)) = row {
            let _ = self.conn.execute(
                "DELETE FROM aizu_early_deletes
                 WHERE lower(owner_aci) = lower(?1) AND conversation_id = ?2 AND lower(sender_sid) = lower(?3) AND target_sent_at = ?4",
                params![&owner_norm, conversation_id, &norm, sent_at as i64],
            );
            Some((ts.max(0) as u64, admin))
        } else {
            None
        }
    }

    /// Record an early `SyncMessage::ViewOnceOpen` scoped to `owner_aci`, propagating write errors.
    pub fn record_early_view_once_open(
        &self,
        owner_aci: &str,
        sender_sid: &str,
        sent_at: u64,
    ) -> Result<(), CoreError> {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "aizu_early_view_once_opens") {
            return Err(core_err("Cannot persist early view-once open".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before persisting early view-once open".into()));
        }
        let norm = normalize_service_id(sender_sid);
        let cutoff = now_ms().saturating_sub(30 * 24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM aizu_early_view_once_opens WHERE created_at < ?1 OR (owner_aci != '' AND lower(owner_aci) != lower(?2))",
            params![cutoff, &owner_norm],
        );
        self.conn
            .execute(
                "INSERT OR REPLACE INTO aizu_early_view_once_opens (owner_aci, sender_sid, sent_at, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&owner_norm, &norm, sent_at as i64, now_ms() as i64],
            )
            .map_err(|e| core_err(format!("record_early_view_once_open: {e}")))?;
        Ok(())
    }

    /// Check and consume a buffered early `ViewOnceOpen` for `(owner_aci, sender_sid, sent_at)`.
    pub fn consume_early_view_once_open(&self, owner_aci: &str, sender_sid: &str, sent_at: u64) -> bool {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "aizu_early_view_once_opens") {
            return false;
        }
        let owner_norm = normalize_service_id(owner_aci);
        let norm = normalize_service_id(sender_sid);
        self.conn
            .execute(
                "DELETE FROM aizu_early_view_once_opens
                 WHERE lower(owner_aci) = lower(?1) AND lower(sender_sid) = lower(?2) AND sent_at = ?3",
                params![&owner_norm, &norm, sent_at as i64],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    /// Record an early linked-device `SyncMessage::Read` whose target message hasn't been inserted yet
    /// (e.g. still pending group state refresh), matching Desktop `ReadSyncs.preload.ts:146`.
    pub fn record_early_read_sync(
        &self,
        owner_aci: &str,
        sender_sid: &str,
        sent_at: u64,
        read_at: u64,
    ) -> Result<(), CoreError> {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "aizu_early_read_syncs") {
            return Err(core_err("Cannot persist early read sync".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before persisting early read sync".into()));
        }
        let norm = normalize_service_id(sender_sid);
        let cutoff = now_ms().saturating_sub(30 * 24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM aizu_early_read_syncs WHERE created_at < ?1 OR lower(owner_aci) != lower(?2)",
            params![cutoff, &owner_norm],
        );
        // Keep the EARLIEST non-zero `read_at` across multiple linked-device read syncs for the
        // same message so a later read sync can NEVER extend a disappearing message's lifetime!
        self.conn
            .execute(
                "INSERT INTO aizu_early_read_syncs (owner_aci, sender_sid, sent_at, read_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(owner_aci, sender_sid, sent_at) DO UPDATE SET
                   read_at = CASE
                     WHEN excluded.read_at > 0
                          AND (aizu_early_read_syncs.read_at = 0 OR excluded.read_at < aizu_early_read_syncs.read_at)
                       THEN excluded.read_at
                     ELSE aizu_early_read_syncs.read_at
                   END,
                   created_at = excluded.created_at",
                params![&owner_norm, &norm, sent_at as i64, read_at as i64, now_ms() as i64],
            )
            .map_err(|e| core_err(format!("record_early_read_sync: {e}")))?;
        Ok(())
    }

    /// Check and consume a buffered early `SyncMessage::Read` for `(owner_aci, sender_sid, sent_at)`.
    pub fn consume_early_read_sync(&self, owner_aci: &str, sender_sid: &str, sent_at: u64) -> Option<u64> {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "aizu_early_read_syncs") {
            return None;
        }
        let owner_norm = normalize_service_id(owner_aci);
        let norm = normalize_service_id(sender_sid);
        let read_at: Option<i64> = self
            .conn
            .query_row(
                "SELECT read_at FROM aizu_early_read_syncs
                 WHERE lower(owner_aci) = lower(?1) AND lower(sender_sid) = lower(?2) AND sent_at = ?3",
                params![&owner_norm, &norm, sent_at as i64],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if let Some(ts) = read_at {
            let _ = self.conn.execute(
                "DELETE FROM aizu_early_read_syncs
                 WHERE lower(owner_aci) = lower(?1) AND lower(sender_sid) = lower(?2) AND sent_at = ?3",
                params![&owner_norm, &norm, sent_at as i64],
            );
            Some(ts.max(0) as u64)
        } else {
            None
        }
    }

    /// Buffer an out-of-order `EditMessage` arriving before its target message has been inserted
    /// (e.g. while the original group message is awaiting state refresh), matching Desktop
    /// `ts/messageModifiers/Edits.preload.ts:94`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_early_edit(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        sender_sid: &str,
        target_sent_at: u64,
        edit_ts: u64,
        server_ts: u64,
        is_outgoing_sync: bool,
        was_sealed: bool,
        sync_outcomes: Option<&[(String, bool)]>,
        dm_bytes: &[u8],
    ) -> Result<(), CoreError> {
        if self.read_only || target_sent_at == 0 || !table_exists(&self.conn, "aizu_early_edits") {
            return Err(core_err("Cannot persist early edit".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before persisting early edit".into()));
        }
        let norm = normalize_service_id(sender_sid);
        let cutoff = now_ms().saturating_sub(7 * 24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM aizu_early_edits WHERE created_at < ?1 OR lower(owner_aci) != lower(?2)",
            params![cutoff, &owner_norm],
        );
        let outcomes_json: Option<String> = sync_outcomes
            .filter(|s| !s.is_empty())
            .and_then(|s| serde_json::to_string(s).ok());
        self.conn
            .execute(
                "INSERT OR REPLACE INTO aizu_early_edits
                 (owner_aci, conversation_id, sender_sid, target_sent_at, edit_ts, server_ts, is_outgoing_sync, was_sealed, sync_outcomes_json, dm_bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    &owner_norm,
                    conversation_id,
                    &norm,
                    target_sent_at as i64,
                    edit_ts as i64,
                    server_ts as i64,
                    if is_outgoing_sync { 1i64 } else { 0i64 },
                    if was_sealed { 1i64 } else { 0i64 },
                    outcomes_json.as_deref(),
                    dm_bytes,
                    now_ms() as i64,
                ],
            )
            .map_err(|e| core_err(format!("record_early_edit: {e}")))?;
        Ok(())
    }

    /// Consume buffered early edits targeting `(owner_aci, conversation_id, sender_sid, target_ts)`
    /// in chronological order (`edit_ts ASC`).
    pub fn consume_early_edits(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        sender_sid: &str,
        target_ts: u64,
    ) -> Vec<EarlyEditRow> {
        if self.read_only || target_ts == 0 || !table_exists(&self.conn, "aizu_early_edits") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        let norm = normalize_service_id(sender_sid);
        let rows: Vec<EarlyEditRow> = self
            .conn
            .prepare(
                "SELECT edit_ts, server_ts, is_outgoing_sync, was_sealed, sync_outcomes_json, dm_bytes
                 FROM aizu_early_edits
                 WHERE lower(owner_aci) = lower(?1) AND conversation_id = ?2
                   AND lower(sender_sid) = lower(?3) AND target_sent_at = ?4
                 ORDER BY edit_ts ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![&owner_norm, conversation_id, &norm, target_ts as i64], |r| {
                    let outcomes_str: Option<String> = r.get(4)?;
                    let sync_outcomes = outcomes_str
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Vec<(String, bool)>>(s).ok());
                    Ok(EarlyEditRow {
                        edit_ts: r.get::<_, i64>(0)?.max(0) as u64,
                        server_ts: r.get::<_, i64>(1)?.max(0) as u64,
                        is_outgoing_sync: r.get::<_, i64>(2)? != 0,
                        was_sealed: r.get::<_, i64>(3)? != 0,
                        sync_outcomes,
                        dm_bytes: r.get(5)?,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        if !rows.is_empty() {
            let _ = self.conn.execute(
                "DELETE FROM aizu_early_edits
                 WHERE lower(owner_aci) = lower(?1) AND conversation_id = ?2
                   AND lower(sender_sid) = lower(?3) AND target_sent_at = ?4",
                params![&owner_norm, conversation_id, &norm, target_ts as i64],
            );
        }
        rows
    }

    /// Persist a 24-hour resendable outgoing payload in Signal-Desktop's canonical `sendLogPayloads`
    /// + `sendLogRecipients` + `sendLogMessageIds` tables so:
    /// - DEM recovery survives restarts AND Desktop <-> Aizu client handoffs bidirectionally!
    /// - Desktop's own message deletion & disappearing-message expiration automatically cascades
    ///   and deletes Aizu-written payloads (zero orphaned plaintext copies!).
    pub fn has_send_log_tables(&self) -> bool {
        table_exists(&self.conn, "sendLogPayloads") && table_exists(&self.conn, "sendLogRecipients")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_send_log_entry(
        &self,
        owner_aci: &str,
        message_id: &str,
        timestamp: u64,
        content_bytes: &[u8],
        content_hint: i32,
        recipients: &[(String, Vec<u32>)],
    ) {
        if let Err(e) = self.try_store_send_log_entry(
            owner_aci,
            message_id,
            timestamp,
            content_bytes,
            content_hint,
            recipients,
        ) {
            log::warn!("store_send_log_entry failed: {e}");
        }
    }

    /// Fallible version of `store_send_log_entry` that propagates every SQLite error so callers
    /// (such as atomic savepoints in `send_edit` and legacy `aizu_send_log` migration) can roll
    /// back atomically instead of committing a partial state!
    pub fn try_store_send_log_entry(
        &self,
        owner_aci: &str,
        message_id: &str,
        timestamp: u64,
        content_bytes: &[u8],
        content_hint: i32,
        recipients: &[(String, Vec<u32>)],
    ) -> Result<(), CoreError> {
        if self.read_only || !self.has_send_log_tables() {
            return Ok(());
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Ok(());
        }
        // Refuse to write send-log payloads for messages that were already deleted, erased, or
        // expired while the send/edit was in flight (prevents resurrected disappearing text!).
        if !message_id.is_empty() && !self.is_message_alive_for_media(message_id, now_ms()) {
            return Ok(());
        }
        let payload_cols = table_columns(&self.conn, "sendLogPayloads");
        let recip_cols = table_columns(&self.conn, "sendLogRecipients");
        let recip_col = if recip_cols.contains("recipientServiceId") {
            "recipientServiceId"
        } else {
            "recipientUuid"
        };
        let cutoff = now_ms().saturating_sub(24 * 3600 * 1000) as i64;
        self.in_savepoint("aizu_store_send_log_sp", || {
            self.conn
                .execute("DELETE FROM sendLogPayloads WHERE timestamp < ?1", [cutoff])
                .map_err(|e| core_err(format!("prune expired sendLogPayloads: {e}")))?;
            if table_exists(&self.conn, "aizu_send_log_resends") {
                self.conn
                    .execute(
                        "DELETE FROM aizu_send_log_resends WHERE payload_id NOT IN (SELECT id FROM sendLogPayloads)",
                        [],
                    )
                    .map_err(|e| core_err(format!("prune aizu_send_log_resends: {e}")))?;
            }
            let payload_id: i64 = if payload_cols.contains("urgent")
                && payload_cols.contains("hasPniSignatureMessage")
            {
                self.conn
                    .execute(
                        "INSERT INTO sendLogPayloads (contentHint, proto, timestamp, urgent, hasPniSignatureMessage)
                         VALUES (?1, ?2, ?3, 1, 0)",
                        params![content_hint as i64, content_bytes, timestamp as i64],
                    )
                    .map_err(|e| core_err(format!("insert sendLogPayloads: {e}")))?;
                self.conn.last_insert_rowid()
            } else if payload_cols.contains("urgent") {
                self.conn
                    .execute(
                        "INSERT INTO sendLogPayloads (contentHint, proto, timestamp, urgent)
                         VALUES (?1, ?2, ?3, 1)",
                        params![content_hint as i64, content_bytes, timestamp as i64],
                    )
                    .map_err(|e| core_err(format!("insert sendLogPayloads: {e}")))?;
                self.conn.last_insert_rowid()
            } else {
                self.conn
                    .execute(
                        "INSERT INTO sendLogPayloads (contentHint, proto, timestamp)
                         VALUES (?1, ?2, ?3)",
                        params![content_hint as i64, content_bytes, timestamp as i64],
                    )
                    .map_err(|e| core_err(format!("insert sendLogPayloads: {e}")))?;
                self.conn.last_insert_rowid()
            };

            let ins_recip = format!(
                "INSERT OR IGNORE INTO sendLogRecipients (payloadId, {recip_col}, deviceId) VALUES (?1, ?2, ?3)"
            );
            for (sid, dev_ids) in recipients {
                let norm = normalize_service_id(sid);
                if dev_ids.is_empty() {
                    // Fallback to all known active session device IDs for this peer (or [1] if none).
                    let known = self.device_ids_for_service_id(&owner_norm, &norm);
                    if known.is_empty() {
                        self.conn
                            .execute(&ins_recip, params![payload_id, &norm, 1i64])
                            .map_err(|e| core_err(format!("insert sendLogRecipients: {e}")))?;
                    } else {
                        for d in known {
                            self.conn
                                .execute(&ins_recip, params![payload_id, &norm, d as i64])
                                .map_err(|e| core_err(format!("insert sendLogRecipients: {e}")))?;
                        }
                    }
                } else {
                    for &d in dev_ids {
                        self.conn
                            .execute(&ins_recip, params![payload_id, &norm, d as i64])
                            .map_err(|e| core_err(format!("insert sendLogRecipients: {e}")))?;
                    }
                }
            }
            if !message_id.is_empty() && table_exists(&self.conn, "sendLogMessageIds") {
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO sendLogMessageIds (payloadId, messageId) VALUES (?1, ?2)",
                        params![payload_id, message_id],
                    )
                    .map_err(|e| core_err(format!("insert sendLogMessageIds: {e}")))?;
            }
            Ok(())
        })
    }

    /// Look up a recipient-bound 24-hour resend entry in Signal-Desktop's canonical `sendLogPayloads`
    /// + `sendLogRecipients` + `sendLogMessageIds` (recovering BOTH Aizu-sent and Desktop-sent
    /// messages!) and increment its metadata-only per-recipient resend counter (capped at 2).
    pub fn lookup_and_increment_send_log_entry(
        &self,
        owner_aci: &str,
        timestamp: u64,
        recipient_sid: &str,
    ) -> Option<PersistedSendLogEntry> {
        if self.read_only
            || !table_exists(&self.conn, "sendLogPayloads")
            || !table_exists(&self.conn, "sendLogRecipients")
        {
            return None;
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return None;
        }
        let recip_norm = normalize_service_id(recipient_sid);
        let cutoff = now_ms().saturating_sub(24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM sendLogPayloads WHERE timestamp < ?1",
            [cutoff],
        );
        let recip_cols = table_columns(&self.conn, "sendLogRecipients");
        let recip_col = if recip_cols.contains("recipientServiceId") {
            "recipientServiceId"
        } else {
            "recipientUuid"
        };
        let has_mids = table_exists(&self.conn, "sendLogMessageIds");
        let sql = if has_mids {
            format!(
                "SELECT p.id, p.proto, p.contentHint, MIN(m.messageId)
                 FROM sendLogPayloads p
                 INNER JOIN sendLogRecipients r ON r.payloadId = p.id
                 LEFT JOIN sendLogMessageIds m ON m.payloadId = p.id
                 WHERE p.timestamp = ?1 AND lower(r.{recip_col}) = lower(?2) AND p.contentHint != 2
                 GROUP BY p.id
                 ORDER BY p.id DESC LIMIT 1"
            )
        } else {
            format!(
                "SELECT p.id, p.proto, p.contentHint, NULL
                 FROM sendLogPayloads p
                 INNER JOIN sendLogRecipients r ON r.payloadId = p.id
                 WHERE p.timestamp = ?1 AND lower(r.{recip_col}) = lower(?2) AND p.contentHint != 2
                 GROUP BY p.id
                 ORDER BY p.id DESC LIMIT 1"
            )
        };
        let (payload_id, content_bytes, content_hint, message_id_opt): (i64, Vec<u8>, i64, Option<String>) = self
            .conn
            .query_row(&sql, params![timestamp as i64, &recip_norm], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .ok()??;

        if table_exists(&self.conn, "aizu_send_log_resends") {
            let cur_cnt: i64 = self
                .conn
                .query_row(
                    "SELECT count FROM aizu_send_log_resends WHERE payload_id = ?1 AND lower(recipient_sid) = lower(?2)",
                    params![payload_id, &recip_norm],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten()
                .unwrap_or(0);
            if cur_cnt >= 2 {
                return None;
            }
            let _ = self.conn.execute(
                "INSERT OR REPLACE INTO aizu_send_log_resends (payload_id, recipient_sid, count) VALUES (?1, ?2, ?3)",
                params![payload_id, &recip_norm, cur_cnt + 1],
            );
        }

        let message_id = message_id_opt.unwrap_or_default();
        let (conversation_id, group_id_bytes) = if !message_id.is_empty()
            && let Some(msg) = self.get_message_raw(&message_id)
            && let Some(cid) = msg.get("conversationId").and_then(Value::as_str)
        {
            let gid_bytes = self
                .get_conversation_raw(cid)
                .and_then(|c| c.get("groupId").and_then(Value::as_str).and_then(|s| B64.decode(s).ok()));
            (cid.to_owned(), gid_bytes)
        } else {
            (String::new(), None)
        };

        Some(PersistedSendLogEntry {
            message_id,
            timestamp,
            conversation_id,
            group_id_bytes,
            content_bytes,
            content_hint: content_hint as i32,
        })
    }

    pub fn delete_send_log_entries_for_message(&self, message_id: &str) {
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE message_id = ?1",
            [message_id],
        );
        self.delete_send_log_for_message(message_id);
    }

    /// Queue a linked-device `SyncMessage::Sent` transcript durably inside the SAME atomic
    /// savepoint as finalizing the outgoing message/edit so a crash between peer delivery and
    /// linked-device sync NEVER strands the message or edit on linked devices!
    /// Uses a deterministic primary key for full transcripts and a unique UUID key for
    /// `is_recipient_update` retries so successive partial group retries NEVER overwrite each other.
    /// Rows survive offline periods indefinitely until delivered or until the message expires/deletes.
    pub fn record_pending_sync_transcript(
        &self,
        owner_aci: &str,
        message_id: &str,
        timestamp: u64,
        is_edit: bool,
        is_recipient_update: bool,
        content_bytes: &[u8],
    ) -> Result<Option<String>, CoreError> {
        if self.read_only
            || content_bytes.is_empty()
            || !table_exists(&self.conn, "aizu_pending_sync_transcripts")
        {
            return Ok(None);
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Ok(None);
        }
        let now = now_ms();
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE lower(owner_aci) != lower(?1)",
            [&owner_norm],
        );
        let edit_flag = if is_edit { 1 } else { 0 };
        let kind = if is_recipient_update { "ru" } else { "full" };
        // Always assign a unique UUID primary key so an earlier in-flight transcript completion
        // can NEVER overwrite or delete a newer retry's queued transcript row!
        let id = format!(
            "{message_id}:{timestamp}:{edit_flag}:{kind}:{}",
            uuid::Uuid::new_v4()
        );
        self.conn
            .execute(
                "INSERT INTO aizu_pending_sync_transcripts
                 (id, owner_aci, message_id, timestamp, is_edit, content_bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &id,
                    &owner_norm,
                    message_id,
                    timestamp as i64,
                    if is_edit { 1i64 } else { 0i64 },
                    content_bytes,
                    now as i64,
                ],
            )
            .map_err(|e| core_err(format!("record_pending_sync_transcript: {e}")))?;
        Ok(Some(id))
    }

    pub fn has_pending_sync_transcript(&self, id: &str) -> bool {
        if !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return false;
        }
        self.conn
            .query_row(
                "SELECT 1 FROM aizu_pending_sync_transcripts WHERE id = ?1 LIMIT 1",
                [id],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// Check whether the initial full transcript for `message_id` (or edit revision `timestamp`)
    /// has already been marked synced in SQLCipher so a queued retry transcript upgrades to
    /// `is_recipient_update = true` instead of being dropped as a duplicate by linked Desktop!
    pub fn is_message_or_edit_synced(&self, message_id: &str, timestamp: u64, is_edit: bool) -> bool {
        let Some(raw) = self.get_message_raw(message_id) else {
            return false;
        };
        if !is_edit {
            return raw.get("synced").and_then(Value::as_bool).unwrap_or(false);
        }
        if raw.get("editMessageTimestamp").and_then(Value::as_u64) == Some(timestamp)
            && raw.get("editSynced").and_then(Value::as_bool).unwrap_or(false)
        {
            return true;
        }
        raw.get("editHistory")
            .and_then(Value::as_array)
            .is_some_and(|hist| {
                hist.iter().any(|rev| {
                    rev.get("timestamp").and_then(Value::as_u64) == Some(timestamp)
                        && rev.get("editSynced").and_then(Value::as_bool).unwrap_or(false)
                })
            })
    }

    /// Purge orphaned or deleted/erased/expired rows from `aizu_pending_sync_transcripts` (and
    /// `aizu_pending_body_attachments`) — e.g. when Signal-Desktop expired and deleted a
    /// disappearing message from `messages` while Aizu was closed! Runs on EVERY writable open
    /// and every expiry sweep (including `--offline`).
    pub fn prune_orphaned_pending_sync_transcripts(&self) {
        if self.read_only {
            return;
        }
        let now = now_ms() as i64;
        if table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            let expired_subquery = if self.has_expires_at {
                "OR message_id IN (SELECT id FROM messages WHERE expiresAt IS NOT NULL AND expiresAt <= ?1)"
            } else {
                "OR message_id IN (SELECT id FROM messages WHERE expireTimer > 0 AND expirationStartTimestamp > 0 AND (expirationStartTimestamp + (expireTimer * 1000)) <= ?1)"
            };
            let erased_col = if self.message_cols.contains("isErased") {
                "COALESCE(isErased, json_extract(json, '$.isErased'), 0) != 0"
            } else {
                "COALESCE(json_extract(json, '$.isErased'), 0) != 0"
            };
            let sql = format!(
                "DELETE FROM aizu_pending_sync_transcripts
                 WHERE message_id NOT LIKE 'verified:%'
                   AND message_id NOT LIKE 'delete:%'
                   AND message_id NOT LIKE 'delete_remote:%'
                   AND (
                       message_id NOT IN (SELECT id FROM messages)
                       OR message_id IN (
                           SELECT id FROM messages
                           WHERE {erased_col}
                              OR COALESCE(json_extract(json, '$.deletedForEveryone'), 0) != 0
                       )
                       {expired_subquery}
                   )"
            );
            let _ = self.conn.execute(&sql, [now]);
        }
        if table_exists(&self.conn, "aizu_pending_body_attachments") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_pending_body_attachments
                 WHERE message_id NOT IN (SELECT id FROM messages)",
                [],
            );
        }
        if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_unfetchable_long_messages
                 WHERE message_id NOT IN (SELECT id FROM messages)",
                [],
            );
        }
    }

    pub fn record_pending_body_attachment(&self, owner_aci: &str, message_id: &str) {
        if self.read_only
            || message_id.is_empty()
            || !table_exists(&self.conn, "aizu_pending_body_attachments")
        {
            return;
        }
        let owner_norm = normalize_service_id(owner_aci);
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO aizu_pending_body_attachments
             (message_id, owner_aci, created_at, attempts, next_retry_at)
             VALUES (?1, ?2, ?3, 0, 0)",
            params![message_id, &owner_norm, now_ms() as i64],
        );
    }

    /// Return ready `(message_id, attempts)` rows for `owner_aci` whose retry backoff has elapsed
    /// AND whose parent conversation is accepted (preventing unaccepted message requests from
    /// triggering CDN fetches or crowding out accepted chats!).
    pub fn list_ready_pending_body_attachments(
        &self,
        owner_aci: &str,
        limit: usize,
    ) -> Vec<(String, u32)> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_body_attachments") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_body_attachments WHERE lower(owner_aci) != lower(?1)",
            [&owner_norm],
        );
        let now = now_ms() as i64;
        // Backfill any Desktop-originated undownloaded `long-message` rows in normalized
        // `message_attachments` into `aizu_pending_body_attachments` so Aizu discovers and drains
        // them cleanly after a Desktop handoff — including rows queued by Desktop before
        // `AttachmentDownloadManager` set `pending = 1` (`path` empty + CDN pointer present, R19 M4)!
        if table_exists(&self.conn, "message_attachments")
            && table_exists(&self.conn, "aizu_pending_body_attachments")
        {
            let ma_cols = table_columns(&self.conn, "message_attachments");
            let has_path = ma_cols.contains("path");
            let has_cdn_key = ma_cols.contains("transitCdnKey");
            let has_cdn_id = ma_cols.contains("cdnId");
            let cond = if has_path && (has_cdn_key || has_cdn_id) {
                let cdn_expr = match (has_cdn_key, has_cdn_id) {
                    (true, true) => "(COALESCE(ma.transitCdnKey, '') != '' OR COALESCE(ma.cdnId, '') != '')",
                    (true, false) => "COALESCE(ma.transitCdnKey, '') != ''",
                    (false, true) => "COALESCE(ma.cdnId, '') != ''",
                    (false, false) => "0",
                };
                format!(
                    "ma.attachmentType = 'long-message' AND (COALESCE(ma.pending, 0) = 1 OR (COALESCE(ma.path, '') = '' AND {cdn_expr}))"
                )
            } else {
                "ma.attachmentType = 'long-message' AND COALESCE(ma.pending, 0) = 1".to_owned()
            };
            let unfetchable_filter = if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
                let sig_expr = long_message_att_sig_sql(&ma_cols, "ma");
                format!(
                    " AND NOT EXISTS (
                        SELECT 1 FROM aizu_unfetchable_long_messages u
                        WHERE u.message_id = ma.messageId AND u.att_sig = ({sig_expr})
                    )"
                )
            } else {
                String::new()
            };
            let backfill_sql = format!(
                "INSERT OR IGNORE INTO aizu_pending_body_attachments
                 (message_id, owner_aci, created_at, attempts, next_retry_at)
                 SELECT DISTINCT ma.messageId, ?1, ?2, 0, 0
                 FROM message_attachments ma
                 INNER JOIN messages m ON m.id = ma.messageId
                 WHERE {cond}{unfetchable_filter}"
            );
            let _ = self.conn.execute(&backfill_sql, params![&owner_norm, now]);
        }
        let mut ready = Vec::with_capacity(limit);
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT message_id, attempts FROM aizu_pending_body_attachments
             WHERE lower(owner_aci) = lower(?1) AND next_retry_at <= ?2
             ORDER BY next_retry_at ASC, created_at ASC",
        ) && let Ok(rows) = stmt.query_map(params![&owner_norm, now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u32))
        }) {
            for (mid, attempts) in rows.flatten() {
                if ready.len() >= limit {
                    break;
                }
                let accepted = self.get_message_raw(&mid).is_none_or(|raw| {
                    // Allow missing/expired rows through so the drainer immediately cleans them up,
                    // and allow outgoing synced messages; gate incoming messages on acceptance!
                    if raw.get("type").and_then(Value::as_str) == Some("outgoing") {
                        return true;
                    }
                    raw.get("conversationId")
                        .and_then(Value::as_str)
                        .is_some_and(|cid| self.is_conversation_accepted_for_receipt(cid, &owner_norm))
                });
                if accepted {
                    ready.push((mid, attempts));
                }
            }
        }
        ready
    }

    pub fn list_pending_body_attachments(&self, owner_aci: &str, limit: usize) -> Vec<String> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_body_attachments") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_body_attachments WHERE lower(owner_aci) != lower(?1)",
            [&owner_norm],
        );
        self.conn
            .prepare(
                "SELECT message_id FROM aizu_pending_body_attachments
                 WHERE lower(owner_aci) = lower(?1)
                 ORDER BY created_at ASC
                 LIMIT ?2",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![&owner_norm, limit as i64], |r| r.get::<_, String>(0))
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    pub fn defer_pending_body_attachment(
        &self,
        message_id: &str,
        next_attempts: u32,
        next_retry_at: u64,
    ) {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_body_attachments") {
            return;
        }
        let _ = self.conn.execute(
            "UPDATE aizu_pending_body_attachments
             SET attempts = ?2, next_retry_at = ?3
             WHERE message_id = ?1",
            params![message_id, next_attempts as i64, next_retry_at as i64],
        );
    }

    pub fn delete_pending_body_attachment(&self, message_id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_body_attachments") {
            return;
        }
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_body_attachments WHERE message_id = ?1",
            [message_id],
        );
    }

    /// Atomically persist an in-flight submitted caption + mention mappings into its OWN unique
    /// row in `aizu_pending_submissions`, optionally clear `conversations.json["draft"]`, AND
    /// delete any superseded `stale_submission_ids` from prior failed restores — all inside ONE
    /// savepoint (Round 21 M11)!
    pub fn begin_submission_draft_with_mentions_and_stale(
        &self,
        conversation_id: &str,
        body: &str,
        mentions: &[(String, String)],
        clear_convo_draft: bool,
        stale_submission_ids: &[String],
    ) -> Result<Option<String>, CoreError> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_submissions") {
            return Ok(None);
        }
        let Some(owner_aci) = self.our_aci() else {
            return Ok(None);
        };
        let owner_norm = normalize_service_id(&owner_aci);
        let sub_id = (!body.trim().is_empty()).then(|| uuid::Uuid::new_v4().to_string());
        let encoded_mentions: Vec<Value> = mentions
            .iter()
            .filter(|(n, a)| !n.is_empty() && !a.is_empty())
            .map(|(n, a)| json!([n, a.to_lowercase()]))
            .collect();
        let mentions_json =
            serde_json::to_string(&encoded_mentions).unwrap_or_else(|_| "[]".to_owned());
        self.in_savepoint("aizu_begin_submission_draft", || {
            for stale_id in stale_submission_ids {
                if !stale_id.is_empty() {
                    self.conn
                        .execute(
                            "DELETE FROM aizu_pending_submissions WHERE id = ?1",
                            [stale_id],
                        )
                        .map_err(|e| core_err(format!("delete stale submission: {e}")))?;
                }
            }
            if let Some(ref sid) = sub_id {
                self.conn
                    .execute(
                        "INSERT INTO aizu_pending_submissions
                         (id, owner_aci, conversation_id, body, mentions_json, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            sid,
                            &owner_norm,
                            conversation_id,
                            body,
                            &mentions_json,
                            now_ms() as i64
                        ],
                    )
                    .map_err(|e| core_err(format!("insert pending submission: {e}")))?;
            }
            if clear_convo_draft {
                let _ = self.set_conversation_draft(conversation_id, "")?;
            }
            Ok(())
        })?;
        Ok(sub_id)
    }

    pub fn begin_submission_draft_with_stale(
        &self,
        conversation_id: &str,
        body: &str,
        clear_convo_draft: bool,
        stale_submission_ids: &[String],
    ) -> Result<Option<String>, CoreError> {
        self.begin_submission_draft_with_mentions_and_stale(
            conversation_id,
            body,
            &[],
            clear_convo_draft,
            stale_submission_ids,
        )
    }

    pub fn begin_submission_draft(
        &self,
        conversation_id: &str,
        body: &str,
        clear_convo_draft: bool,
    ) -> Result<Option<String>, CoreError> {
        self.begin_submission_draft_with_stale(conversation_id, body, clear_convo_draft, &[])
    }

    /// Atomically persist `draft_text` + optional `mentions` into `conversations.json` AND delete all
    /// `submission_ids` from `aizu_pending_submissions` inside ONE SQLite savepoint — eliminating
    /// any crash window between restoring a failed submission and removing its journal row!
    pub fn set_conversation_draft_and_delete_submissions(
        &self,
        conversation_id: &str,
        draft_text: &str,
        submission_ids: &[String],
    ) -> Result<Option<u64>, CoreError> {
        self.set_conversation_draft_with_mentions_and_delete_submissions(
            conversation_id,
            draft_text,
            &[],
            submission_ids,
        )
    }

    pub fn set_conversation_draft_with_mentions_and_delete_submissions(
        &self,
        conversation_id: &str,
        draft_text: &str,
        mentions: &[(String, String)],
        submission_ids: &[String],
    ) -> Result<Option<u64>, CoreError> {
        self.in_savepoint("aizu_restore_submission_draft", || {
            let ts = self.set_conversation_draft_with_mentions(conversation_id, draft_text, mentions)?;
            if table_exists(&self.conn, "aizu_pending_submissions") {
                for sid in submission_ids {
                    if !sid.is_empty() {
                        self.conn
                            .execute("DELETE FROM aizu_pending_submissions WHERE id = ?1", [sid])
                            .map_err(|e| core_err(format!("delete restored submission: {e}")))?;
                    }
                }
            }
            Ok(ts)
        })
    }

    /// Return the maximum `sent_at` / `editMessageTimestamp` among OUR outgoing messages ONLY
    /// (never incoming peer edits!) so `SignalNet::next_outgoing_timestamp` stays monotonic even
    /// after a backward system clock jump without allowing a fast-clock peer to skew our clock!
    pub fn max_outgoing_timestamp(&self) -> u64 {
        if !table_exists(&self.conn, "messages") {
            return 0;
        }
        let max_sent: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(sent_at), 0) FROM messages
                 WHERE COALESCE(type, json_extract(json, '$.type')) = 'outgoing'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let max_edit: i64 = if table_exists(&self.conn, "edited_messages") {
            self.conn
                .query_row(
                    "SELECT COALESCE(MAX(e.sentAt), 0)
                     FROM edited_messages e
                     INNER JOIN messages m ON m.id = e.messageId
                     WHERE COALESCE(m.type, json_extract(m.json, '$.type')) = 'outgoing'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0)
        } else {
            0
        };
        (max_sent.max(max_edit)).max(0) as u64
    }

    /// Load a string item value (e.g. `accountEntropyPool`) from Signal-Desktop's `items`.
    pub fn load_item_string(&self, item_id: &str) -> Option<String> {
        let raw: String = self
            .conn
            .query_row("SELECT json FROM items WHERE id = ?1", [item_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        v.get("value")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Load a numeric item value (e.g. `storageManifestVersion` or `synced_at`) from `items`.
    pub fn load_item_u64(&self, item_id: &str) -> Option<u64> {
        let raw: String = self
            .conn
            .query_row("SELECT json FROM items WHERE id = ?1", [item_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        v.get("value").and_then(Value::as_u64)
    }

    /// Load a binary/base64 item value (e.g. `storageKey` or `masterKey`) from Signal-Desktop's `items`.
    pub fn load_item_bytes(&self, item_id: &str) -> Option<Vec<u8>> {
        let raw: String = self
            .conn
            .query_row("SELECT json FROM items WHERE id = ?1", [item_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        let val = v.get("value")?;
        if let Some(s) = val.as_str() {
            B64.decode(s.trim()).ok()
        } else if let Some(arr) = val.as_array() {
            let bytes: Option<Vec<u8>> = arr
                .iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            bytes
        } else {
            None
        }
    }

    /// Check whether a pending sync transcript row is currently queued for `message_id`
    /// (e.g. `"verified:<aci>"`). Used to prevent a Storage Service pull from overwriting an
    /// un-uploaded local offline verification change!
    pub fn has_pending_sync_transcript_for_message(&self, message_id: &str) -> bool {
        if message_id.is_empty() || !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return false;
        }
        self.conn
            .query_row(
                "SELECT 1 FROM aizu_pending_sync_transcripts WHERE message_id = ?1 LIMIT 1",
                [message_id],
                |_| Ok(()),
            )
            .is_ok()
    }

    /// Per-contact monotonic counter incremented on each local explicit verification change for
    /// `service_id`, so verifying Bob NEVER blocks applying a remote Storage Service verification
    /// update for Alice while still preventing stale pulls from overwriting Alice's own concurrent
    /// local edit (Round 21 H3)!
    pub fn contact_verify_seq(&self, service_id: &str) -> u64 {
        let sid = normalize_service_id(service_id);
        self.load_item_u64(&format!("aizuVerifySeq:{sid}")).unwrap_or(0)
    }

    /// Snapshot all per-contact `aizuVerifySeq:<sid>` counters before starting a Storage Service
    /// manifest pull.
    pub fn snapshot_contact_verify_seqs(&self) -> HashMap<String, u64> {
        let mut out = HashMap::new();
        if !table_exists(&self.conn, "items") {
            return out;
        }
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id, json FROM items WHERE id LIKE 'aizuVerifySeq:%'")
            && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for (id, raw) in rows.flatten() {
                if let Some(sid) = id.strip_prefix("aizuVerifySeq:")
                    && let Ok(v) = serde_json::from_str::<Value>(&raw)
                    && let Some(n) = to_u64(v.get("value"))
                {
                    out.insert(normalize_service_id(sid), n);
                }
            }
        }
        out
    }

    /// Record Aizu's own Storage Service lookup hint (`aizuStorageIdHint`, `aizuStorageVersionHint`)
    /// after uploading an updated `ContactRecord`.
    /// CRITICAL (Round 19 H3/H4): NEVER overwrite Desktop's `storageID`/`storageVersion` or clear
    /// `needsStorageServiceSync` from Aizu! Desktop diffs remote manifest IDs against
    /// `conversation.storageID` to decide which remote contact updates (`archived`, `mutedUntil`,
    /// `systemGivenName`, etc.) to download, and may have recorded offline changes while Aizu was
    /// closed. Leaving Desktop's own sync fields intact guarantees lossless Desktop handoff.
    pub fn update_conversation_storage_metadata(
        &self,
        service_id: &str,
        storage_id_b64: &str,
        storage_version: u64,
    ) -> Result<(), CoreError> {
        if self.read_only {
            return Ok(());
        }
        let sid = normalize_service_id(service_id);
        if let Some(cid) = self.find_conversation_id_by_service_id(&sid)
            && let Some(mut c) = self.get_conversation_raw(&cid)
            && let Some(obj) = c.as_object_mut()
        {
            let prev_vhint = obj
                .get("aizuStorageVersionHint")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if storage_version >= prev_vhint {
                obj.insert("aizuStorageIdHint".into(), json!(storage_id_b64));
                obj.insert("aizuStorageVersionHint".into(), json!(storage_version));
            }
            obj.remove("aizuStorageSyncOnly");
            self.upsert_conversation_raw(&cid, &c)?;
        }
        Ok(())
    }

    /// Apply a remote Signal Storage Service `ContactRecord`'s verification state (`0=DEFAULT`,
    /// `1=VERIFIED`, `2=UNVERIFIED`) matching Signal-Desktop `storageRecordOps.preload.ts:1747-1774`:
    /// updates local `identityKeys.verified` + `conversations.json["verified"]` whenever:
    /// - No local verification change occurred since `pull_start_verify_seq` (R20 H1), AND
    /// - No un-uploaded local verification change (`verified:<sid>`) is currently queued (R19 H2), AND
    /// - `storage_version` is NOT older than `aizuStorageVersionHint` (R20 H1), AND
    /// - We have no local identity key OR our stored `publicKey` matches `remote_pk` (never overwriting
    ///   a newer rotated identity key!).
    /// Stores Aizu's lookup hint in `aizuStorageIdHint` WITHOUT mutating Desktop's `storageID` or
    /// `storageVersion` (R19 H3) so Desktop still downloads any unapplied mute/archive/name updates!
    pub fn apply_contact_verification_from_storage_service(
        &self,
        service_id: &str,
        remote_pk: &[u8],
        remote_verified: u8,
        storage_id_b64: &str,
        storage_version: u64,
        pull_start_verify_seq: u64,
    ) -> Result<Option<WireConversation>, CoreError> {
        if self.read_only || remote_pk.is_empty() {
            return Ok(None);
        }
        let sid = normalize_service_id(service_id);
        if self.contact_verify_seq(&sid) != pull_start_verify_seq {
            return Ok(None);
        }
        // Never let a remote Storage Service pull clobber a local verification change that is
        // still queued for upload in `aizu_pending_sync_transcripts` (Round 19 H2)!
        if self.has_pending_sync_transcript_for_message(&format!("verified:{sid}")) {
            return Ok(None);
        }
        let convo_cid_and_raw = self
            .find_conversation_id_by_service_id(&sid)
            .and_then(|cid| self.get_conversation_raw(&cid).map(|c| (cid, c)));
        if let Some((_, ref c)) = convo_cid_and_raw
            && let Some(prev_vhint) = c.get("aizuStorageVersionHint").and_then(Value::as_u64)
            && storage_version < prev_vhint
        {
            // Reject stale older manifest version BEFORE touching identityKeys or conversations (R20 H1)!
            return Ok(None);
        }
        let existing_id = self.load_identity_key(&sid);
        let keys_match = existing_id
            .as_ref()
            .is_none_or(|row| row.public_key.as_slice() == remote_pk);
        if !keys_match {
            return Ok(None);
        }
        let prev_verified = existing_id.as_ref().map(|r| r.verified);
        let first_use = existing_id.as_ref().is_none_or(|r| r.first_use);
        let ts = existing_id
            .as_ref()
            .map(|r| r.timestamp.max(1))
            .unwrap_or_else(|| now_ms().max(1) as i64);
        let mut changed = false;
        self.in_savepoint("aizu_apply_storage_contact_verify", || {
            if prev_verified != Some(remote_verified as i64) {
                let mut val = json!({
                    "id": sid,
                    "publicKey": B64.encode(remote_pk),
                    "firstUse": first_use,
                    "timestamp": ts,
                    "verified": remote_verified,
                    "nonblockingApproval": true,
                });
                if let Some(ref ex) = existing_id
                    && !ex.prior_public_keys.is_empty()
                {
                    let priors: Vec<Value> = ex
                        .prior_public_keys
                        .iter()
                        .map(|k| Value::String(B64.encode(k)))
                        .collect();
                    val["aizuPriorPublicKeys"] = Value::Array(priors);
                }
                let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
                self.upsert_key_json_dedup("identityKeys", &sid, &raw)?;
                changed = true;
            }
            if let Some((ref cid, ref orig_c)) = convo_cid_and_raw {
                let mut c = orig_c.clone();
                if let Some(obj) = c.as_object_mut() {
                    let convo_prev_ver = obj.get("verified").and_then(Value::as_u64);
                    let convo_prev_hint = obj.get("aizuStorageIdHint").and_then(Value::as_str);
                    let convo_prev_vhint = obj.get("aizuStorageVersionHint").and_then(Value::as_u64);
                    if convo_prev_ver != Some(remote_verified as u64)
                        || convo_prev_hint != Some(storage_id_b64)
                        || convo_prev_vhint != Some(storage_version)
                    {
                        if convo_prev_ver != Some(remote_verified as u64) {
                            changed = true;
                        }
                        obj.insert("verified".into(), json!(remote_verified));
                        obj.insert("aizuStorageIdHint".into(), json!(storage_id_b64));
                        obj.insert("aizuStorageVersionHint".into(), json!(storage_version));
                        self.upsert_conversation_raw(cid, &c)?;
                    }
                }
            }
            Ok(())
        })?;
        if changed
            && let Some((ref cid, _)) = convo_cid_and_raw
            && let Ok(convo) = self.get_conversation(cid, false)
        {
            return Ok(Some(convo));
        }
        Ok(None)
    }

    pub fn delete_pending_submission(&self, submission_id: &str) {
        if self.read_only
            || submission_id.is_empty()
            || !table_exists(&self.conn, "aizu_pending_submissions")
        {
            return;
        }
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_submissions WHERE id = ?1",
            [submission_id],
        );
    }

    /// On writable startup, merge any surviving `aizu_pending_submissions` rows (from a crash or
    /// clean exit while attachment preparation was still running) back into each conversation's
    /// canonical `conversations.json["draft"]` in chronological order, prepending before any
    /// newer user draft inside ONE atomic savepoint!
    pub fn recover_pending_submissions_into_drafts(&self) -> Result<usize, CoreError> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_submissions") {
            return Ok(0);
        }
        let Some(owner_aci) = self.our_aci() else {
            return Ok(0);
        };
        let owner_norm = normalize_service_id(&owner_aci);
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_submissions WHERE lower(owner_aci) != lower(?1)",
            [&owner_norm],
        );
        let rows: Vec<(String, String, String, String)> = self
            .conn
            .prepare(
                "SELECT id, conversation_id, body, mentions_json FROM aizu_pending_submissions
                 WHERE lower(owner_aci) = lower(?1)
                 ORDER BY created_at ASC, rowid ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([&owner_norm], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3).unwrap_or_else(|_| "[]".into())))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        if rows.is_empty() {
            return Ok(0);
        }
        let count = rows.len();
        let parse_mentions_val = |arr: &[Value]| -> Vec<(String, String)> {
            let mut out = Vec::new();
            for pair in arr {
                if let Some(a) = pair.as_array()
                    && a.len() == 2
                    && let (Some(name), Some(aci)) = (a[0].as_str(), a[1].as_str())
                    && !name.is_empty()
                    && !aci.is_empty()
                {
                    let p = (name.to_owned(), aci.to_lowercase());
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
            out
        };
        let mut by_convo: HashMap<String, Vec<(String, Vec<(String, String)>)>> = HashMap::new();
        for (_, cid, body, mentions_json) in &rows {
            if !body.trim().is_empty() {
                let part_mentions = serde_json::from_str::<Vec<Value>>(mentions_json)
                    .map(|arr| parse_mentions_val(&arr))
                    .unwrap_or_default();
                by_convo
                    .entry(cid.clone())
                    .or_default()
                    .push((body.clone(), part_mentions));
            }
        }
        self.in_savepoint("aizu_recover_pending_submissions", || {
            for (cid, mut parts) in by_convo {
                if let Some(raw) = self.get_conversation_raw(&cid) {
                    let existing = raw
                        .get("draft")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !existing.is_empty() {
                        let existing_mentions = raw
                            .get("aizuDraftMentions")
                            .and_then(Value::as_array)
                            .map(|arr| parse_mentions_val(arr))
                            .unwrap_or_default();
                        parts.push((existing.to_owned(), existing_mentions));
                    }
                    // Disambiguate colliding `@DisplayName` labels targeting distinct ACIs across
                    // recovered submissions and newer drafts (Round 22 M4) so sending the merged
                    // draft never redirects one member's mention to another member!
                    let mut acis_by_name: HashMap<String, Vec<String>> = HashMap::new();
                    for (_, p_mentions) in &parts {
                        for (name, aci) in p_mentions {
                            let list = acis_by_name.entry(name.clone()).or_default();
                            if !list.iter().any(|a| a == aci) {
                                list.push(aci.clone());
                            }
                        }
                    }
                    let mut merged_bodies: Vec<String> = Vec::with_capacity(parts.len());
                    let mut merged_mentions: Vec<(String, String)> = Vec::new();
                    for (body_part, mut part_mentions) in parts {
                        // Rewrite ALL mentions in `body_part` in ONE single longest-label-first
                        // pass (Round 23 M7) so disambiguating `@Alex` -> `@Alex (2222)` can NEVER
                        // clobber the prefix of a sibling `@Alex Smith` mention in the same part!
                        part_mentions.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
                        let mut label_map: Vec<(String, String)> =
                            Vec::with_capacity(part_mentions.len());
                        for (name, aci) in part_mentions {
                            let effective_name = match acis_by_name.get(&name) {
                                Some(acis) if acis.len() > 1 => {
                                    let short4: String = aci.chars().take(4).collect();
                                    let collides4 = acis
                                        .iter()
                                        .filter(|a| a.chars().take(4).collect::<String>() == short4)
                                        .count()
                                        > 1;
                                    let tag: String = if collides4 {
                                        aci.chars().take(8).collect()
                                    } else {
                                        short4
                                    };
                                    format!("{name} ({tag})")
                                }
                                _ => name.clone(),
                            };
                            if !label_map.iter().any(|(orig, _)| orig == &name) {
                                label_map.push((name, effective_name.clone()));
                            }
                            let pair = (effective_name, aci);
                            if !merged_mentions.contains(&pair) {
                                merged_mentions.push(pair);
                            }
                        }
                        let rewritten = replace_mention_labels_single_pass(&body_part, &label_map);
                        merged_bodies.push(rewritten);
                    }
                    let merged = merged_bodies.join("\n");
                    let _ = self.set_conversation_draft_with_mentions(&cid, &merged, &merged_mentions)?;
                }
            }
            for (id, _, _, _) in &rows {
                self.conn
                    .execute("DELETE FROM aizu_pending_submissions WHERE id = ?1", [id])
                    .map_err(|e| core_err(format!("delete recovered submission: {e}")))?;
            }
            Ok(())
        })?;
        Ok(count)
    }

    pub fn list_pending_sync_transcripts(
        &self,
        owner_aci: &str,
        limit: usize,
        include_verified: bool,
    ) -> Vec<PendingSyncTranscript> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE lower(owner_aci) != lower(?1)",
            [&owner_norm],
        );
        // Filter out `verified:%` directly in SQL when no storage key is installed so >=16
        // deferred verifications can NEVER starve ordinary Sent transcripts behind `LIMIT` (R20 M1)!
        let sql = if include_verified {
            "SELECT id, message_id, timestamp, is_edit, content_bytes
             FROM aizu_pending_sync_transcripts
             WHERE lower(owner_aci) = lower(?1)
             ORDER BY created_at ASC, rowid ASC
             LIMIT ?2"
        } else {
            "SELECT id, message_id, timestamp, is_edit, content_bytes
             FROM aizu_pending_sync_transcripts
             WHERE lower(owner_aci) = lower(?1)
               AND message_id NOT LIKE 'verified:%'
             ORDER BY created_at ASC, rowid ASC
             LIMIT ?2"
        };
        self.conn
            .prepare(sql)
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![&owner_norm, limit as i64], |r| {
                    Ok(PendingSyncTranscript {
                        id: r.get(0)?,
                        message_id: r.get(1)?,
                        timestamp: r.get::<_, i64>(2)?.max(0) as u64,
                        is_edit: r.get::<_, i64>(3)? != 0,
                        content_bytes: r.get(4)?,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    /// List strictly linked-device self-sync rows (excluding `verified:%` AND `delete_remote:%`)
    /// so deferred verification uploads or stuck remote deletes can NEVER starve ordinary Sent or
    /// Delete transcripts behind `LIMIT` (Round 22 H4)!
    pub fn list_pending_self_sync_transcripts(
        &self,
        owner_aci: &str,
        limit: usize,
    ) -> Vec<PendingSyncTranscript> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        self.conn
            .prepare(
                "SELECT id, message_id, timestamp, is_edit, content_bytes
                 FROM aizu_pending_sync_transcripts
                 WHERE lower(owner_aci) = lower(?1)
                   AND message_id NOT LIKE 'verified:%'
                   AND message_id NOT LIKE 'delete_remote:%'
                 ORDER BY created_at ASC, rowid ASC
                 LIMIT ?2",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![&owner_norm, limit as i64], |r| {
                    Ok(PendingSyncTranscript {
                        id: r.get(0)?,
                        message_id: r.get(1)?,
                        timestamp: r.get::<_, i64>(2)?.max(0) as u64,
                        is_edit: r.get::<_, i64>(3)? != 0,
                        content_bytes: r.get(4)?,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    /// List pending `delete_remote:%` rows independently of `verified:%` rows so >=16 deferred
    /// Storage Service verification jobs can NEVER starve remote Delete-for-Everyone delivery
    /// behind `LIMIT` (Round 23 H2)!
    pub fn list_pending_remote_delete_transcripts(
        &self,
        owner_aci: &str,
        limit: usize,
    ) -> Vec<PendingSyncTranscript> {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return Vec::new();
        }
        let owner_norm = normalize_service_id(owner_aci);
        self.conn
            .prepare(
                "SELECT id, message_id, timestamp, is_edit, content_bytes
                 FROM aizu_pending_sync_transcripts
                 WHERE lower(owner_aci) = lower(?1)
                   AND message_id LIKE 'delete_remote:%'
                 ORDER BY created_at ASC, rowid ASC
                 LIMIT ?2",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(params![&owner_norm, limit as i64], |r| {
                    Ok(PendingSyncTranscript {
                        id: r.get(0)?,
                        message_id: r.get(1)?,
                        timestamp: r.get::<_, i64>(2)?.max(0) as u64,
                        is_edit: r.get::<_, i64>(3)? != 0,
                        content_bytes: r.get(4)?,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    pub fn delete_pending_sync_transcript(&self, id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            return;
        }
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE id = ?1",
            [id],
        );
    }

    /// Persist a recovered/failed voice note durably inside SQLCipher (`aizu_draft_voice_notes`)
    /// so it is encrypted at rest, survives clean exit and crash, preserves voice-note metadata
    /// (`duration_ms`), and is automatically wiped on account switch!
    pub fn save_draft_voice_note(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        duration_ms: u64,
        ogg_bytes: &[u8],
    ) -> Result<WireDraftVoiceNote, CoreError> {
        if self.read_only {
            return Err(core_err("Cannot save draft voice note on read-only DB".into()));
        }
        if ogg_bytes.is_empty() || !table_exists(&self.conn, "aizu_draft_voice_notes") {
            return Err(core_err("Draft voice note storage unavailable".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before saving draft voice note".into()));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO aizu_draft_voice_notes
                 (id, owner_aci, conversation_id, duration_ms, ogg_bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &id,
                    &owner_norm,
                    conversation_id,
                    duration_ms as i64,
                    ogg_bytes,
                    now as i64,
                ],
            )
            .map_err(|e| core_err(format!("save_draft_voice_note: {e}")))?;
        Ok(WireDraftVoiceNote {
            id,
            conversation_id: conversation_id.to_owned(),
            duration_ms,
            size_bytes: ogg_bytes.len() as u64,
        })
    }

    pub fn list_draft_voice_notes(&self) -> Vec<WireDraftVoiceNote> {
        if !table_exists(&self.conn, "aizu_draft_voice_notes") {
            return Vec::new();
        }
        let Some(owner) = self.our_aci() else {
            return Vec::new();
        };
        if !self.read_only {
            let _ = self.conn.execute(
                "DELETE FROM aizu_draft_voice_notes WHERE lower(owner_aci) != lower(?1)",
                [&owner],
            );
        }
        self.conn
            .prepare(
                "SELECT id, conversation_id, duration_ms, length(ogg_bytes)
                 FROM aizu_draft_voice_notes
                 WHERE lower(owner_aci) = lower(?1)
                 ORDER BY created_at ASC, rowid ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([&owner], |r| {
                    Ok(WireDraftVoiceNote {
                        id: r.get(0)?,
                        conversation_id: r.get(1)?,
                        duration_ms: r.get::<_, i64>(2)?.max(0) as u64,
                        size_bytes: r.get::<_, i64>(3)?.max(0) as u64,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    pub fn load_draft_voice_note_bytes(
        &self,
        id: &str,
    ) -> Result<Option<(String, u64, Vec<u8>)>, CoreError> {
        if !table_exists(&self.conn, "aizu_draft_voice_notes") {
            return Ok(None);
        }
        let Some(owner) = self.our_aci() else {
            return Ok(None);
        };
        self.conn
            .query_row(
                "SELECT conversation_id, duration_ms, ogg_bytes
                 FROM aizu_draft_voice_notes
                 WHERE id = ?1 AND lower(owner_aci) = lower(?2)",
                params![id, &owner],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| core_err(format!("load_draft_voice_note_bytes: {e}")))
    }

    pub fn delete_draft_voice_note(&self, id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_draft_voice_notes") {
            return;
        }
        let _ = self.conn.execute("DELETE FROM aizu_draft_voice_notes WHERE id = ?1", [id]);
    }

    /// Persist an unsent temporary attachment (e.g., pasted clipboard image after failed submit or
    /// before clean shutdown) durably inside SQLCipher (`aizu_draft_attachments`) so it is encrypted
    /// at rest, survives clean exit and crash, and is automatically wiped on account switch!
    pub fn save_draft_attachment(
        &self,
        owner_aci: &str,
        conversation_id: &str,
        file_name: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<WireDraftAttachment, CoreError> {
        if self.read_only {
            return Err(core_err("Cannot save draft attachment on read-only DB".into()));
        }
        if bytes.is_empty() || !table_exists(&self.conn, "aizu_draft_attachments") {
            return Err(core_err("Draft attachment storage unavailable".into()));
        }
        let owner_norm = normalize_service_id(owner_aci);
        if self.our_aci().is_some_and(|a| !a.eq_ignore_ascii_case(&owner_norm)) {
            return Err(core_err("Account changed before saving draft attachment".into()));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO aizu_draft_attachments
                 (id, owner_aci, conversation_id, file_name, content_type, bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &id,
                    &owner_norm,
                    conversation_id,
                    file_name,
                    content_type,
                    bytes,
                    now as i64,
                ],
            )
            .map_err(|e| core_err(format!("save_draft_attachment: {e}")))?;
        Ok(WireDraftAttachment {
            id,
            conversation_id: conversation_id.to_owned(),
            file_name: file_name.to_owned(),
            content_type: content_type.to_owned(),
            size_bytes: bytes.len() as u64,
        })
    }

    pub fn list_draft_attachments(&self) -> Vec<WireDraftAttachment> {
        if !table_exists(&self.conn, "aizu_draft_attachments") {
            return Vec::new();
        }
        let Some(owner) = self.our_aci() else {
            return Vec::new();
        };
        if !self.read_only {
            let _ = self.conn.execute(
                "DELETE FROM aizu_draft_attachments WHERE lower(owner_aci) != lower(?1)",
                [&owner],
            );
        }
        self.conn
            .prepare(
                "SELECT id, conversation_id, file_name, content_type, length(bytes)
                 FROM aizu_draft_attachments
                 WHERE lower(owner_aci) = lower(?1)
                 ORDER BY created_at ASC, rowid ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([&owner], |r| {
                    Ok(WireDraftAttachment {
                        id: r.get(0)?,
                        conversation_id: r.get(1)?,
                        file_name: r.get(2)?,
                        content_type: r.get(3)?,
                        size_bytes: r.get::<_, i64>(4)?.max(0) as u64,
                    })
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default()
    }

    pub fn load_draft_attachment_bytes(
        &self,
        id: &str,
    ) -> Result<Option<(String, String, String, Vec<u8>)>, CoreError> {
        if !table_exists(&self.conn, "aizu_draft_attachments") {
            return Ok(None);
        }
        let Some(owner) = self.our_aci() else {
            return Ok(None);
        };
        self.conn
            .query_row(
                "SELECT conversation_id, file_name, content_type, bytes
                 FROM aizu_draft_attachments
                 WHERE id = ?1 AND lower(owner_aci) = lower(?2)",
                params![id, &owner],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| core_err(format!("load_draft_attachment_bytes: {e}")))
    }

    pub fn delete_draft_attachment(&self, id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_draft_attachments") {
            return;
        }
        let _ = self.conn.execute("DELETE FROM aizu_draft_attachments WHERE id = ?1", [id]);
    }

    /// Clear a conversation's saved draft ONLY if its monotonic `draftTimestamp` still equals
    /// `expected_draft_ts` (inside `aizu_persist_outgoing_atomic` alongside `save_message`), so
    /// even typing identical text as a new draft while attachments encrypt is NEVER erased!
    pub fn clear_conversation_draft_if_matches_ts(
        &self,
        conversation_id: &str,
        expected_draft_ts: u64,
    ) -> Result<Option<WireConversation>, CoreError> {
        let Some(mut val) = self.get_conversation_raw(conversation_id) else {
            return Ok(None);
        };
        let cur_ts = val.get("draftTimestamp").and_then(Value::as_u64);
        if cur_ts != Some(expected_draft_ts) {
            return Ok(None);
        }
        if let Some(o) = val.as_object_mut() {
            o.remove("draft");
            o.remove("draftTimestamp");
        }
        self.upsert_conversation_raw(conversation_id, &val)?;
        Ok(self.get_conversation(conversation_id, false).ok())
    }

    /// Lightweight O(log N) indexed display-name + blocked resolver for group calls: uses ONLY
    /// exact indexed SQL column lookup (NEVER `lower(...)` scans and NEVER `ConvoIndex::load`!).
    pub fn resolve_member_display_and_blocked(&self, sid: &str) -> (String, bool) {
        let norm = normalize_service_id(sid);
        let convo_opt = self
            .find_conversation_id_by_service_id_indexed(&norm)
            .and_then(|cid| self.get_conversation_raw(&cid));
        let blocked = self.is_sender_blocked(&norm, convo_opt.as_ref());
        let name = Self::display_name_from_convo(convo_opt.as_ref(), &norm);
        (name, blocked)
    }

    fn display_name_from_convo(convo: Option<&Value>, fallback: &str) -> String {
        convo
            .map(|c| {
                for k in ["name", "profileFullName", "profileName", "e164", "username"] {
                    if let Some(s) = c.get(k).and_then(Value::as_str).map(str::trim)
                        && !s.is_empty()
                    {
                        return s.to_owned();
                    }
                }
                fallback.to_owned()
            })
            .unwrap_or_else(|| fallback.to_owned())
    }

    /// Batched O(M log N) group-call member display & blocked resolver: loads `blocked-uuids` and
    /// `blocked` items ONCE and reuses ONE exact indexed SQL statement (`WHERE serviceId = ?1`)
    /// so the 1-second group roster poll never scans `conversations` or re-queries `items` N times!
    pub fn resolve_group_members_display_and_blocked(
        &self,
        raw_sids: &[String],
    ) -> (Vec<(String, String)>, HashSet<String>) {
        let mut blocked_sids: HashSet<String> = HashSet::new();
        for key in ["blocked-uuids", "blockedUuids"] {
            if let Some(arr) = self.get_item(key).and_then(|v| v.as_array().cloned()) {
                for entry in arr {
                    if let Some(s) = entry
                        .get("serviceId")
                        .and_then(Value::as_str)
                        .or_else(|| entry.as_str())
                    {
                        blocked_sids.insert(normalize_service_id(s));
                    }
                }
            }
        }
        let mut blocked_e164s: HashSet<String> = HashSet::new();
        if let Some(arr) = self.get_item("blocked").and_then(|v| v.as_array().cloned()) {
            for entry in arr {
                if let Some(s) = entry
                    .get("e164")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str())
                    && !s.is_empty()
                {
                    blocked_e164s.insert(s.to_owned());
                }
            }
        }

        let mut sid_stmt = if self.convo_cols.contains("serviceId")
            && self.convo_indexed_cols.contains("serviceId")
        {
            self.conn
                .prepare("SELECT json FROM conversations WHERE serviceId = ?1 LIMIT 1")
                .ok()
        } else {
            None
        };
        let mut uuid_stmt = if self.convo_cols.contains("uuid")
            && self.convo_indexed_cols.contains("uuid")
        {
            self.conn
                .prepare("SELECT json FROM conversations WHERE uuid = ?1 LIMIT 1")
                .ok()
        } else {
            None
        };

        let mut members: Vec<(String, String)> = Vec::with_capacity(raw_sids.len());
        let mut blocked_members: HashSet<String> = HashSet::new();
        let mut seen: HashSet<String> = HashSet::with_capacity(raw_sids.len());

        for raw in raw_sids {
            let norm = normalize_service_id(raw);
            if norm.is_empty() || !seen.insert(norm.clone()) {
                continue;
            }
            let bare = norm.strip_prefix("PNI:").unwrap_or(&norm);
            let mut raw_json: Option<String> = None;
            if let Some(ref mut stmt) = sid_stmt {
                raw_json = stmt.query_row([&norm], |r| r.get(0)).optional().ok().flatten();
                if raw_json.is_none() && bare != norm {
                    raw_json = stmt.query_row([bare], |r| r.get(0)).optional().ok().flatten();
                }
            }
            if raw_json.is_none()
                && let Some(ref mut stmt) = uuid_stmt
            {
                raw_json = stmt.query_row([bare], |r| r.get(0)).optional().ok().flatten();
            }
            let convo_opt = raw_json.and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let is_blocked = blocked_sids.contains(&norm)
                || convo_opt
                    .as_ref()
                    .and_then(|c| c.get("isBlocked"))
                    .and_then(Value::as_bool)
                    == Some(true)
                || convo_opt
                    .as_ref()
                    .and_then(|c| c.get("e164"))
                    .and_then(Value::as_str)
                    .is_some_and(|e| blocked_e164s.contains(e));
            if is_blocked {
                blocked_members.insert(norm.clone());
            }
            let name = Self::display_name_from_convo(convo_opt.as_ref(), &norm);
            members.push((norm, name));
        }
        (members, blocked_members)
    }

    /// Prune send-log payloads older than 24 hours (also called periodically by the sweeper so
    /// an idle client never retains send-log content past 24 hours).
    pub fn prune_expired_send_log(&self, now: u64) {
        if self.read_only || !self.has_send_log_tables() {
            return;
        }
        let cutoff = now.saturating_sub(24 * 3600 * 1000) as i64;
        let _ = self.conn.execute(
            "DELETE FROM sendLogPayloads WHERE timestamp < ?1",
            [cutoff],
        );
        if table_exists(&self.conn, "aizu_send_log_resends") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_send_log_resends WHERE payload_id NOT IN (SELECT id FROM sendLogPayloads)",
                [],
            );
        }
    }

    /// Remove an acknowledged `(sender_sid, device_id)` from `sendLogRecipients` on delivery/read
    /// receipt and delete any `sendLogPayloads` row whose last recipient device has been cleared
    /// (matching Signal-Desktop `Server.node.ts:1738` + `MessageReceipts.preload.ts:559`)!
    /// Returns timestamps whose `sendLogPayloads` row was completely removed.
    pub fn delete_send_log_recipient_for_receipt(
        &self,
        sender_sid: &str,
        device_id: u32,
        timestamps: &[u64],
    ) -> Vec<u64> {
        let mut cleared_timestamps = Vec::new();
        if self.read_only || device_id == 0 || timestamps.is_empty() || !self.has_send_log_tables() {
            return cleared_timestamps;
        }
        let norm = normalize_service_id(sender_sid);
        let recip_cols = table_columns(&self.conn, "sendLogRecipients");
        let recip_col = if recip_cols.contains("recipientServiceId") {
            "recipientServiceId"
        } else {
            "recipientUuid"
        };
        let del_recip_sql = format!(
            "DELETE FROM sendLogRecipients
             WHERE lower({recip_col}) = lower(?1) AND deviceId = ?2
               AND payloadId IN (SELECT id FROM sendLogPayloads WHERE timestamp = ?3)"
        );
        let del_orphan_sql = "DELETE FROM sendLogPayloads
             WHERE timestamp = ?1
               AND id NOT IN (SELECT DISTINCT payloadId FROM sendLogRecipients)";
        for &ts in timestamps {
            let _ = self
                .conn
                .execute(&del_recip_sql, params![&norm, device_id as i64, ts as i64]);
            if self.conn.execute(del_orphan_sql, [ts as i64]).unwrap_or(0) > 0 {
                cleared_timestamps.push(ts);
            }
        }
        if table_exists(&self.conn, "aizu_send_log_resends") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_send_log_resends WHERE payload_id NOT IN (SELECT id FROM sendLogPayloads)",
                [],
            );
        }
        cleared_timestamps
    }

    pub fn find_conversation_id_by_group_id(&self, group_id_b64: &str) -> Option<String> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref()).ok()?;
        idx.by_group_id.get(group_id_b64).cloned()
    }

    pub fn find_conversation_id_by_e164(&self, e164: &str) -> Option<String> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref()).ok()?;
        let target = e164.trim();
        idx.by_id.iter().find_map(|(id, v)| {
            v.get("e164")
                .and_then(Value::as_str)
                .filter(|e| *e == target)
                .map(|_| id.clone())
        })
    }

    pub fn find_conversation_id_by_username(&self, username: &str) -> Option<String> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref()).ok()?;
        let target = username.trim().trim_start_matches('@').to_lowercase();
        idx.by_id.iter().find_map(|(id, v)| {
            v.get("username")
                .and_then(Value::as_str)
                .filter(|u| u.trim_start_matches('@').eq_ignore_ascii_case(&target))
                .map(|_| id.clone())
        })
    }

    /// Upsert a contact received from `SyncMessage::Contacts` (`ContactDetails`).
    /// Returns `(conversation_id, replaced_avatar_rel_path)` so callers can prune stale avatar files outside the DB lock.
    /// Matches Signal-Desktop `ts/services/contactSync.preload.ts:66-105`:
    /// - Sets/clears `name` and `inbox_position` from the contact sync entry.
    /// - Applies `expireTimer` ONLY during initial sync (respecting `expireTimerVersion`) so a
    ///   delayed non-initial contact sync can NEVER lengthen a newer disappearing-message timer!
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_contact_from_sync(
        &self,
        aci: Option<&str>,
        e164: Option<&str>,
        name: Option<&str>,
        expire_timer: Option<u32>,
        expire_timer_version: Option<u32>,
        is_initial_sync: bool,
        inbox_position: Option<u32>,
        avatar_rel_path: Option<&str>,
        avatar_local_key: Option<&str>,
        avatar_size: Option<u64>,
    ) -> Result<(Option<String>, Option<String>), CoreError> {
        let aci_norm = aci
            .filter(|a| !a.trim().is_empty())
            .map(normalize_service_id);
        let mut stolen_e164_cid: Option<String> = None;
        let existing_id = if let Some(ref a) = aci_norm {
            if let Some(cid_by_aci) = self.find_conversation_id_by_service_id(a) {
                if let Some(e) = e164.filter(|s| !s.is_empty())
                    && let Some(other_cid) = self.find_conversation_id_by_e164(e)
                    && other_cid != cid_by_aci
                {
                    stolen_e164_cid = Some(other_cid);
                }
                Some(cid_by_aci)
            } else if let Some(e) = e164.filter(|s| !s.is_empty())
                && let Some(cid_by_e164) = self.find_conversation_id_by_e164(e)
            {
                // Match Signal-Desktop `ConversationController.preload.ts:887-906`:
                // NEVER hijack an existing private conversation that already belongs to a
                // DIFFERENT non-PNI ACI when a phone number is recycled to a new person!
                let existing_other_aci = self
                    .get_conversation_raw(&cid_by_e164)
                    .and_then(|raw| {
                        let pni_norm = raw
                            .get("pni")
                            .and_then(Value::as_str)
                            .map(normalize_service_id);
                        raw.get("serviceId")
                            .or_else(|| raw.get("uuid"))
                            .and_then(Value::as_str)
                            .map(normalize_service_id)
                            .filter(|sid| {
                                !sid.is_empty()
                                    && !sid.to_ascii_uppercase().starts_with("PNI:")
                                    && pni_norm.as_deref() != Some(sid.as_str())
                            })
                    })
                    .is_some_and(|existing_aci| existing_aci != *a);
                if existing_other_aci {
                    stolen_e164_cid = Some(cid_by_e164);
                    None
                } else {
                    Some(cid_by_e164)
                }
            } else {
                None
            }
        } else {
            e164.and_then(|e| self.find_conversation_id_by_e164(e))
        };

        if existing_id.is_none() && aci_norm.is_none() && e164.is_none() {
            return Ok((None, None));
        }

        let is_new_convo = existing_id.is_none();
        let (cid, mut obj) = if let Some(id) = existing_id {
            let v = self.get_conversation_raw(&id).unwrap_or_else(|| json!({ "id": id, "type": "private" }));
            (id, v)
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            let now = now_ms();
            let v = json!({
                "id": id,
                "type": "private",
                "active_at": now,
                "timestamp": now,
                "color": "ultramarine",
                "unreadCount": 0,
            });
            (id, v)
        };

        let mut old_avatar: Option<String> = None;
        if let Some(m) = obj.as_object_mut() {
            if let Some(ref a) = aci_norm {
                m.insert("serviceId".into(), Value::String(a.clone()));
            }
            if let Some(e) = e164
                && !e.is_empty()
            {
                // Match Desktop `ConversationController.preload.ts:107`: changing a contact's
                // E.164 without an associated PNI MUST detach the old `pni` so a recycled number's
                // PNI cannot route transcripts back into this conversation (Round 21 H4)!
                let prev_e164 = m.get("e164").and_then(Value::as_str);
                if prev_e164 != Some(e) {
                    m.remove("pni");
                }
                m.insert("e164".into(), Value::String(e.to_owned()));
            }
            if let Some(n) = name
                && !n.is_empty()
            {
                m.insert("name".into(), Value::String(n.to_owned()));
            } else {
                m.remove("name");
            }
            // Match Desktop `contactSync.preload.ts:87-105` + `conversations.preload.ts:5128-5141`:
            // apply `expireTimer` during initial sync EVEN when omitted (`None` -> `0`, R21 M5),
            // unconditionally resetting stale local `expireTimerVersion` so same-account relinks
            // always adopt the primary's authoritative timer (including disabled = 0)!
            let _ = is_new_convo;
            if is_initial_sync {
                let t = expire_timer.unwrap_or(0);
                let incoming_ver = expire_timer_version.unwrap_or(1);
                m.insert("expireTimer".into(), json!(t));
                m.insert("expireTimerVersion".into(), json!(incoming_ver));
            }
            if let Some(pos) = inbox_position {
                if pos > 0 {
                    m.insert("inbox_position".into(), json!(pos));
                } else {
                    m.remove("inbox_position");
                }
            } else {
                m.remove("inbox_position");
            }
            if let Some(path) = avatar_rel_path {
                old_avatar = m
                    .get("avatar")
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .filter(|old| *old != path)
                    .map(ToOwned::to_owned);
                let mut av = json!({ "path": path, "version": 2 });
                if let Some(lk) = avatar_local_key {
                    av["localKey"] = Value::String(lk.to_owned());
                }
                if let Some(sz) = avatar_size {
                    // Signal-Desktop's `getLocalAttachmentUrl.std.ts:73` +
                    // `attachment_channel.main.ts:707` REQUIRE plaintext `size` for version-2
                    // encrypted avatars (omitting `size` causes HTTP 400 on Desktop, R22 M7)!
                    av["size"] = json!(sz);
                }
                m.insert("avatar".into(), av);
            } else if let Some(removed_av) = m.remove("avatar") {
                // Match Desktop `contactSync.preload.ts:72-82`: removing an address-book avatar on
                // the primary clears `avatar` locally (while preserving `profileAvatar`, R20 L1).
                old_avatar = removed_av
                    .get("path")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
        }
        self.in_savepoint("aizu_upsert_contact_from_sync", || {
            if let Some(ref stale_cid) = stolen_e164_cid
                && let Some(mut stale_obj) = self.get_conversation_raw(stale_cid)
                && let Some(stale_m) = stale_obj.as_object_mut()
            {
                // Match Desktop `ConversationController.preload.ts:107-130`: detach BOTH the
                // recycled phone number (`e164`) AND its associated `pni` from the previous
                // owner's conversation so PNI-addressed transcripts never land in the old chat
                // (R20 H7), without altering the old chat's ACI!
                stale_m.remove("e164");
                let old_pni = stale_m
                    .remove("pni")
                    .and_then(|v| v.as_str().map(normalize_service_id));
                if let Some(ref pni_val) = old_pni
                    && stale_m
                        .get("serviceId")
                        .and_then(Value::as_str)
                        .is_some_and(|s| normalize_service_id(s) == *pni_val)
                {
                    stale_m.remove("serviceId");
                }
                if stale_m
                    .get("serviceId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.to_ascii_uppercase().starts_with("PNI:"))
                {
                    stale_m.remove("serviceId");
                }
                self.upsert_conversation_raw(stale_cid, &stale_obj)?;
            }
            self.upsert_conversation_raw(&cid, &obj)?;
            Ok(())
        })?;
        Ok((Some(cid), old_avatar))
    }

    /// Match Signal-Desktop `ts/services/contactSync.preload.ts:240-262`:
    /// after a COMPLETE contact sync (`complete == true`), clear ONLY `name` and `inbox_position`
    /// on all non-self direct conversations omitted from the sync. NEVER erase `systemGivenName` /
    /// `systemFamilyName` / `systemFullName` here — those fields are owned by Storage Service
    /// (`storageRecordOps.preload.ts:1722`) and a complete contact sync legitimately omits
    /// contacts whose profile sharing is disabled (Round 19 M6)!
    /// Propagates any SQL write error so callers roll back the contacts sync savepoint instead of
    /// advancing `synced_at` after a failed cleanup (Round 21 M4).
    pub fn clear_omitted_contact_sync_names(
        &self,
        seen_cids: &HashSet<String>,
        our_aci: &str,
    ) -> Result<Vec<WireConversation>, CoreError> {
        if self.read_only {
            return Ok(Vec::new());
        }
        let our_norm = normalize_service_id(our_aci);
        let idx = ConvoIndex::load(&self.conn, Some(&our_norm))?;
        let mut updated = Vec::new();
        for (cid, raw) in idx.by_id {
            if seen_cids.contains(&cid) {
                continue;
            }
            if raw.get("type").and_then(Value::as_str) == Some("group") {
                continue;
            }
            let is_me = raw
                .get("serviceId")
                .or_else(|| raw.get("uuid"))
                .and_then(Value::as_str)
                .is_some_and(|s| normalize_service_id(s) == our_norm);
            if is_me {
                continue;
            }
            let has_contact_sync_fields = raw.get("name").is_some_and(|v| !v.is_null())
                || raw.get("inbox_position").is_some_and(|v| !v.is_null());
            if !has_contact_sync_fields {
                continue;
            }
            let mut next = raw;
            if let Some(obj) = next.as_object_mut() {
                obj.remove("name");
                obj.remove("inbox_position");
            }
            self.upsert_conversation_raw(&cid, &next)?;
            if let Ok(w) = self.get_conversation(&cid, false) {
                updated.push(w);
            }
        }
        Ok(updated)
    }

    pub fn set_blocked_status(&self, conversation_id: &str, blocked: bool) -> Result<Option<WireConversation>, CoreError> {
        let Some(mut convo) = self.get_conversation_raw(conversation_id) else {
            return Ok(None);
        };
        if let Some(obj) = convo.as_object_mut() {
            obj.insert("isBlocked".into(), json!(blocked));
        }
        self.upsert_conversation_raw(conversation_id, &convo)?;
        self.sync_blocked_items_for_convo(&convo, blocked);
        Ok(self.get_conversation(conversation_id, false).ok())
    }

    pub fn apply_message_request_action(
        &self,
        conversation_id: &str,
        action: &str,
    ) -> Result<Option<WireConversation>, CoreError> {
        let Some(mut convo) = self.get_conversation_raw(conversation_id) else {
            return Ok(None);
        };
        let mut blocked_change: Option<bool> = None;
        if let Some(obj) = convo.as_object_mut() {
            match action {
                "accept" => {
                    obj.insert("messageRequest".into(), json!(false));
                    obj.insert("messageRequestResponseType".into(), json!(1)); // ACCEPT
                    obj.insert("profileSharing".into(), json!(true));
                    obj.remove("removalStage");
                }
                "block" | "spam" => {
                    obj.insert("messageRequest".into(), json!(false));
                    obj.insert("isBlocked".into(), json!(true));
                    blocked_change = Some(true);
                }
                "delete" => {
                    obj.insert("messageRequest".into(), json!(false));
                    obj.insert("isArchived".into(), json!(true));
                    let paths = self.collect_conversation_attachment_paths(conversation_id);
                    let _ = self
                        .conn
                        .execute("DELETE FROM messages WHERE conversationId = ?1", [conversation_id]);
                    self.unlink_safe_attachment_paths(&paths, "");
                }
                "block_and_delete" | "block_and_spam" => {
                    obj.insert("messageRequest".into(), json!(false));
                    obj.insert("isBlocked".into(), json!(true));
                    obj.insert("isArchived".into(), json!(true));
                    blocked_change = Some(true);
                    let paths = self.collect_conversation_attachment_paths(conversation_id);
                    let _ = self
                        .conn
                        .execute("DELETE FROM messages WHERE conversationId = ?1", [conversation_id]);
                    self.unlink_safe_attachment_paths(&paths, "");
                }
                _ => {}
            }
        }
        self.upsert_conversation_raw(conversation_id, &convo)?;
        if let Some(b) = blocked_change {
            self.sync_blocked_items_for_convo(&convo, b);
        }
        Ok(self.get_conversation(conversation_id, false).ok())
    }

    fn sync_blocked_items_for_convo(&self, convo: &Value, blocked: bool) {
        if let Some(sid) = convo
            .get("serviceId")
            .or_else(|| convo.get("aci"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let norm = normalize_service_id(sid);
            let mut list = self
                .get_item("blocked-uuids")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            list.retain(|entry| {
                let s = entry
                    .get("serviceId")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str());
                !s.is_some_and(|v| v.eq_ignore_ascii_case(&norm))
            });
            if blocked {
                list.push(json!({ "serviceId": norm, "blockedAt": now_ms() }));
            }
            let _ = self.put_item("blocked-uuids", &Value::Array(list));
        }
        if let Some(e164) = convo.get("e164").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let mut list = self
                .get_item("blocked")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            list.retain(|entry| {
                let s = entry.get("e164").and_then(Value::as_str).or_else(|| entry.as_str());
                s != Some(e164)
            });
            if blocked {
                list.push(json!({ "e164": e164, "blockedAt": now_ms() }));
            }
            let _ = self.put_item("blocked", &Value::Array(list));
        }
        if let Some(gid) = convo.get("groupId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let mut list = self
                .get_item("blocked-groups")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            list.retain(|entry| {
                let s = entry.get("groupId").and_then(Value::as_str).or_else(|| entry.as_str());
                s != Some(gid)
            });
            if blocked {
                list.push(json!({ "groupId": gid, "blockedAt": now_ms() }));
            }
            let _ = self.put_item("blocked-groups", &Value::Array(list));
        }
    }

    /// Persist a full `SyncMessage::Blocked` snapshot (E164s, ACIs, and base64 Group IDs) into
    /// Signal-Desktop's `items["blocked"]` / `items["blocked-uuids"]` / `items["blocked-groups"]`
    /// and synchronize matching conversation `isBlocked` flags.
    pub fn apply_blocked_sync_list(
        &self,
        e164s: &[String],
        acis: &[String],
        group_ids_b64: &[String],
    ) {
        if self.read_only {
            return;
        }
        let now = now_ms();
        let e164_items: Vec<Value> = e164s
            .iter()
            .filter(|s| !s.is_empty())
            .map(|e| json!({ "e164": e, "blockedAt": now }))
            .collect();
        let uuid_items: Vec<Value> = acis
            .iter()
            .filter(|s| !s.is_empty())
            .map(|a| json!({ "serviceId": normalize_service_id(a), "blockedAt": now }))
            .collect();
        let group_items: Vec<Value> = group_ids_b64
            .iter()
            .filter(|s| !s.is_empty())
            .map(|g| json!({ "groupId": g, "blockedAt": now }))
            .collect();
        let _ = self.put_item("blocked", &Value::Array(e164_items));
        let _ = self.put_item("blocked-uuids", &Value::Array(uuid_items));
        let _ = self.put_item("blocked-groups", &Value::Array(group_items));
    }

    /// Check whether a Group v2 conversation is blocked via either its conversation `isBlocked`
    /// flag or Signal-Desktop's `items["blocked-groups"]`.
    pub fn is_group_blocked(&self, group_id_b64: &str, conversation_id: Option<&str>) -> bool {
        if let Some(cid) = conversation_id
            && let Some(convo) = self.get_conversation_raw(cid)
            && convo.get("isBlocked").and_then(Value::as_bool) == Some(true)
        {
            return true;
        }
        if !group_id_b64.is_empty() {
            if conversation_id.is_none()
                && let Some(cid) = self.find_conversation_id_by_group_id(group_id_b64)
                && let Some(convo) = self.get_conversation_raw(&cid)
                && convo.get("isBlocked").and_then(Value::as_bool) == Some(true)
            {
                return true;
            }
            for key in ["blocked-groups", "blockedGroups"] {
                if let Some(arr) = self.get_item(key).and_then(|v| v.as_array().cloned())
                    && arr.iter().any(|entry| {
                        entry
                            .get("groupId")
                            .and_then(Value::as_str)
                            .or_else(|| entry.as_str())
                            == Some(group_id_b64)
                    })
                {
                    return true;
                }
            }
        }
        false
    }

    /// Create a local Group v2 conversation entry with title, master key, and initial member ACIs.
    pub fn create_group_v2_conversation(
        &self,
        group_id_b64: &str,
        master_key_b64: &str,
        title: &str,
        member_acis: &[String],
        pending_member_acis: &[String],
    ) -> Result<String, CoreError> {
        if let Some(id) = self.find_conversation_id_by_group_id(group_id_b64) {
            return Ok(id);
        }
        let cid = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        let members_v2: Vec<Value> = member_acis
            .iter()
            .enumerate()
            .map(|(i, aci)| {
                json!({
                    "aci": aci.to_lowercase(),
                    "role": if i == 0 { 2 } else { 1 },
                })
            })
            .collect();
        let pending_members_v2: Vec<Value> = pending_member_acis
            .iter()
            .map(|aci| {
                json!({
                    "serviceId": aci.to_lowercase(),
                    "role": 1,
                })
            })
            .collect();
        let (secret_params_b64, public_params_b64) =
            derive_group_v2_params_b64(&json!(master_key_b64));
        let mut obj = json!({
            "id": cid,
            "type": "group",
            "groupId": group_id_b64,
            "groupVersion": 2,
            "revision": 0,
            "masterKey": master_key_b64,
            "name": title,
            "membersV2": members_v2,
            "pendingMembersV2": pending_members_v2,
            "profileSharing": true,
            "active_at": now,
            "timestamp": now,
            "color": "ultramarine",
            "unreadCount": 0,
        });
        if let (Some(sp), Some(pp)) = (secret_params_b64, public_params_b64)
            && let Some(m) = obj.as_object_mut()
        {
            m.insert("secretParams".into(), json!(sp));
            m.insert("publicParams".into(), json!(pp));
        }
        self.upsert_conversation_raw(&cid, &obj)?;
        Ok(cid)
    }

    pub fn update_group_name(
        &self,
        conversation_id: &str,
        title: &str,
        revision: u32,
    ) -> Result<WireConversation, CoreError> {
        let mut convo = self
            .get_conversation_raw(conversation_id)
            .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
        if let Some(obj) = convo.as_object_mut() {
            obj.insert("name".into(), Value::String(title.trim().to_owned()));
            obj.insert("revision".into(), json!(revision));
        }
        self.upsert_conversation_raw(conversation_id, &convo)?;
        self.get_conversation(conversation_id, true)
    }

    pub fn leave_group_conversation(
        &self,
        conversation_id: &str,
        our_aci: &str,
        revision: u32,
    ) -> Result<WireConversation, CoreError> {
        let mut convo = self
            .get_conversation_raw(conversation_id)
            .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
        if let Some(obj) = convo.as_object_mut() {
            obj.insert("left".into(), json!(true));
            obj.insert("isArchived".into(), json!(true));
            obj.insert("revision".into(), json!(revision));
            if let Some(arr) = obj.get_mut("membersV2").and_then(Value::as_array_mut) {
                arr.retain(|m| {
                    !m.get("aci")
                        .and_then(Value::as_str)
                        .is_some_and(|a| a.eq_ignore_ascii_case(our_aci))
                });
            }
        }
        self.upsert_conversation_raw(conversation_id, &convo)?;
        self.get_conversation(conversation_id, true)
    }

    /// Find any message across ALL conversations (1:1 or Group) matching `(sourceServiceId, sent_at)`,
    /// using strictly indexable queries (`messages.sent_at = ?` + `edited_messages.sentAt = ?`) so
    /// read syncs and view-once opens never full-scan `messages` on large Desktop profiles!
    pub fn find_message_by_sender_and_sent_at(
        &self,
        sender_sid: &str,
        sent_at: u64,
    ) -> Option<(String, String)> {
        // 1. Indexed lookup by `sent_at` (typically returns 1 row on `messages_sent_at`/`messages_receipt`).
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, conversationId, sourceServiceId FROM messages WHERE sent_at = ?1",
        ) && let Ok(rows) = stmt.query_map([sent_at as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        }) {
            for (mid, cid, src) in rows.flatten() {
                if src
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(sender_sid))
                {
                    return Some((mid, cid));
                }
            }
        }
        // 2. Indexed lookup by `edited_messages.sentAt` (`edited_messages_sent_at` index).
        if table_exists(&self.conn, "edited_messages")
            && let Ok(mut stmt) = self.conn.prepare(
                "SELECT m.id, m.conversationId, m.sourceServiceId
                 FROM edited_messages em
                 INNER JOIN messages m ON m.id = em.messageId
                 WHERE em.sentAt = ?1",
            )
            && let Ok(rows) = stmt.query_map([sent_at as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
        {
            for (mid, cid, src) in rows.flatten() {
                if src
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(sender_sid))
                {
                    return Some((mid, cid));
                }
            }
        }
        None
    }

    fn collect_paths_from_att_json(att: &Value, out: &mut HashSet<String>) {
        for key in ["path", "thumbnailPath", "screenshotPath", "backupThumbnailPath"] {
            if let Some(rel) = att.get(key).and_then(Value::as_str)
                && !rel.is_empty()
            {
                out.insert(rel.to_owned());
            }
        }
        for nested in ["thumbnail", "screenshot", "backupThumbnail"] {
            if let Some(rel) = att.get(nested).and_then(|v| v.get("path")).and_then(Value::as_str)
                && !rel.is_empty()
            {
                out.insert(rel.to_owned());
            }
        }
    }

    /// Collect EVERY local relative attachment path referenced by `msg` (JSON + ALL `message_attachments`
    /// rows including quote, preview, sticker, edit history, thumbnail, screenshot, and backupThumbnail).
    fn collect_message_attachment_paths(&self, msg: &Value) -> HashSet<String> {
        let mut paths: HashSet<String> = HashSet::new();
        let msg_id = msg.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some(arr) = msg.get("attachments").and_then(Value::as_array) {
            for att in arr {
                Self::collect_paths_from_att_json(att, &mut paths);
            }
        }
        if let Some(q_atts) = msg
            .get("quote")
            .and_then(|q| q.get("attachments"))
            .and_then(Value::as_array)
        {
            for qa in q_atts {
                Self::collect_paths_from_att_json(qa, &mut paths);
            }
        }
        if let Some(previews) = msg.get("preview").and_then(Value::as_array) {
            for pv in previews {
                if let Some(img) = pv.get("image") {
                    Self::collect_paths_from_att_json(img, &mut paths);
                }
            }
        }
        for single in ["bodyAttachment", "sticker"] {
            if let Some(v) = msg.get(single) {
                Self::collect_paths_from_att_json(v, &mut paths);
            }
        }
        if !msg_id.is_empty() && self.has_message_attachments {
            let mut cols = vec!["path"];
            for c in ["thumbnailPath", "screenshotPath", "backupThumbnailPath"] {
                if self.attachment_cols.contains(c) {
                    cols.push(c);
                }
            }
            let sql = format!(
                "SELECT {} FROM message_attachments WHERE messageId = ?1",
                cols.join(", ")
            );
            if let Ok(mut stmt) = self.conn.prepare(&sql)
                && let Ok(rows) = stmt.query_map([msg_id], |r| {
                    let mut row_paths = Vec::with_capacity(cols.len());
                    for i in 0..cols.len() {
                        if let Ok(Some(s)) = r.get::<_, Option<String>>(i)
                            && !s.is_empty()
                        {
                            row_paths.push(s);
                        }
                    }
                    Ok(row_paths)
                })
            {
                for rp in rows.flatten() {
                    paths.extend(rp);
                }
            }
        }
        paths
    }

    fn collect_conversation_attachment_paths(&self, conversation_id: &str) -> HashSet<String> {
        let mut paths = HashSet::new();
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id, json FROM messages WHERE conversationId = ?1")
            && let Ok(rows) = stmt.query_map([conversation_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
        {
            for (id, raw_json) in rows.flatten() {
                if let Ok(mut val) = serde_json::from_str::<Value>(&raw_json) {
                    if let Some(obj) = val.as_object_mut() {
                        obj.entry("id".to_owned()).or_insert_with(|| Value::String(id));
                    }
                    paths.extend(self.collect_message_attachment_paths(&val));
                }
            }
        }
        paths
    }

    fn unlink_safe_attachment_paths(&self, candidate_paths: &HashSet<String>, excluding_msg_id: &str) {
        let att_root = self.profile_dir().join("attachments.noindex");
        for rel in candidate_paths {
            if !self.is_attachment_path_safe_to_delete(excluding_msg_id, rel) {
                continue;
            }
            if let Some(full) = crate::crypto::safe_join_inside(&att_root, rel) {
                let _ = fs::remove_file(full);
            }
        }
    }

    /// Securely delete local encrypted attachment blobs referenced by `msg` from `attachments.noindex`,
    /// ONLY unlinking paths with ZERO surviving references (matching Signal-Desktop `isAttachmentSafeToDelete`).
    pub fn delete_message_attachment_files(&self, msg: &Value) {
        let msg_id = msg.get("id").and_then(Value::as_str).unwrap_or("");
        let paths = self.collect_message_attachment_paths(msg);
        self.unlink_safe_attachment_paths(&paths, msg_id);
    }

    /// Returns `true` iff no protected entry and no OTHER message references `rel_path`.
    /// Fails CLOSED (`false`) on any SQL error so a transient/schema error NEVER deletes a live blob!
    /// On normalized post-1360 databases, queries `message_attachments` directly (covering `path`,
    /// `thumbnailPath`, `screenshotPath`, `backupThumbnailPath`) without stalling on a full-table
    /// `messages.json` scan.
    fn is_attachment_path_safe_to_delete(&self, excluding_msg_id: &str, rel_path: &str) -> bool {
        if table_exists(&self.conn, "attachments_protected_from_deletion") {
            match self
                .conn
                .query_row(
                    "SELECT 1 FROM attachments_protected_from_deletion WHERE path = ?1 LIMIT 1",
                    [rel_path],
                    |_| Ok(true),
                )
                .optional()
            {
                Ok(Some(true)) => return false,
                Ok(_) => {}
                Err(_) => return false, // Fail closed!
            }
        }
        if self.has_message_attachments {
            let mut preds = vec!["path = ?2"];
            for col in ["thumbnailPath", "screenshotPath", "backupThumbnailPath"] {
                if self.attachment_cols.contains(col) {
                    preds.push(match col {
                        "thumbnailPath" => "thumbnailPath = ?2",
                        "screenshotPath" => "screenshotPath = ?2",
                        "backupThumbnailPath" => "backupThumbnailPath = ?2",
                        _ => continue,
                    });
                }
            }
            let sql = format!(
                "SELECT 1 FROM message_attachments WHERE messageId != ?1 AND ({}) LIMIT 1",
                preds.join(" OR ")
            );
            match self
                .conn
                .query_row(&sql, params![excluding_msg_id, rel_path], |_| Ok(true))
                .optional()
            {
                Ok(Some(true)) => false,
                Ok(_) => true,
                Err(_) => false, // Fail closed!
            }
        } else {
            // Legacy pre-migration-1360 database without `message_attachments`: scan `messages.json`.
            match self
                .conn
                .query_row(
                    "SELECT 1 FROM messages WHERE id != ?1 AND instr(json, ?2) > 0 LIMIT 1",
                    params![excluding_msg_id, rel_path],
                    |_| Ok(true),
                )
                .optional()
            {
                Ok(Some(true)) => false,
                Ok(_) => true,
                Err(_) => false, // Fail closed!
            }
        }
    }

    pub fn is_service_id_blocked(&self, service_id: &str) -> bool {
        let norm = normalize_service_id(service_id);
        let convo = self
            .find_conversation_id_by_service_id(&norm)
            .and_then(|cid| self.get_conversation_raw(&cid));
        self.is_sender_blocked(&norm, convo.as_ref())
    }

    /// Record Signal-Desktop's `discoveredUnregisteredAt` / `firstUnregisteredAt` on a contact
    /// conversation when the Signal server confirms HTTP 404 (`ServiceIdNotFound` / `unregistered_ids`).
    /// Expires automatically after 6 hours (matching Desktop `isConversationUnregistered.dom.ts`).
    pub fn mark_service_id_unregistered(&self, service_id: &str) {
        if self.read_only {
            return;
        }
        let norm = normalize_service_id(service_id);
        if let Some(cid) = self.find_conversation_id_by_service_id(&norm)
            && let Some(mut raw) = self.get_conversation_raw(&cid)
            && let Some(obj) = raw.as_object_mut()
        {
            let now = now_ms();
            obj.insert("discoveredUnregisteredAt".into(), json!(now));
            if obj.get("firstUnregisteredAt").and_then(Value::as_u64).unwrap_or(0) == 0 {
                obj.insert("firstUnregisteredAt".into(), json!(now));
            }
            obj.remove("unregisteredTimestamp");
            let _ = self.upsert_conversation_raw(&cid, &raw);
        }
    }

    /// Clear Signal-Desktop's unregistered markers (`discoveredUnregisteredAt` + `firstUnregisteredAt`
    /// + any legacy `unregisteredTimestamp`) when we receive traffic from or deliver to `service_id`.
    pub fn clear_service_id_unregistered(&self, service_id: &str) {
        if self.read_only {
            return;
        }
        let norm = normalize_service_id(service_id);
        if let Some(cid) = self.find_conversation_id_by_service_id(&norm)
            && let Some(mut raw) = self.get_conversation_raw(&cid)
            && (raw.get("discoveredUnregisteredAt").is_some()
                || raw.get("firstUnregisteredAt").is_some()
                || raw.get("unregisteredTimestamp").is_some())
            && let Some(obj) = raw.as_object_mut()
        {
            obj.remove("discoveredUnregisteredAt");
            obj.remove("firstUnregisteredAt");
            obj.remove("unregisteredTimestamp");
            let _ = self.upsert_conversation_raw(&cid, &raw);
        }
    }

    /// Check whether a contact conversation was marked unregistered within the last 6 hours
    /// (matching Signal-Desktop `ts/util/isConversationUnregistered.dom.ts:9-25`).
    pub fn is_service_id_unregistered(&self, service_id: &str) -> bool {
        const UNREGISTERED_TTL_MS: u64 = 6 * 3600 * 1000;
        let norm = normalize_service_id(service_id);
        self.find_conversation_id_by_service_id(&norm)
            .and_then(|cid| self.get_conversation_raw(&cid))
            .and_then(|c| {
                c.get("discoveredUnregisteredAt")
                    .or_else(|| c.get("unregisteredTimestamp"))
                    .and_then(Value::as_u64)
            })
            .is_some_and(|ts| ts > 0 && now_ms().saturating_sub(ts) < UNREGISTERED_TTL_MS)
    }

    /// Check whether `source_sid` (and optional conversation row) is blocked under either
    /// Signal-Desktop's `items["blocked-uuids"]` / `items["blocked"]` schema or Aizu's `isBlocked`.
    fn is_sender_blocked(&self, norm_sid: &str, convo: Option<&Value>) -> bool {
        if convo
            .and_then(|c| c.get("isBlocked"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            return true;
        }
        // Signal-Desktop stores blocked service IDs under `items["blocked-uuids"]` as
        // `[{ "serviceId": "...", "blockedAt": ... }]` (also accept legacy bare strings / `blockedUuids`).
        for key in ["blocked-uuids", "blockedUuids"] {
            if let Some(arr) = self.get_item(key).and_then(|v| v.as_array().cloned())
                && arr.iter().any(|entry| {
                    entry
                        .get("serviceId")
                        .and_then(Value::as_str)
                        .or_else(|| entry.as_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case(norm_sid))
                })
            {
                return true;
            }
        }
        // Signal-Desktop stores blocked phone numbers under `items["blocked"]` as
        // `[{ "e164": "...", "blockedAt": ... }]`.
        if let Some(e164) = convo
            .and_then(|c| c.get("e164"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            && let Some(arr) = self.get_item("blocked").and_then(|v| v.as_array().cloned())
            && arr.iter().any(|entry| {
                entry
                    .get("e164")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str())
                    == Some(e164)
            })
        {
            return true;
        }
        false
    }

    /// Faithful port of Signal-Desktop `isConversationAccepted(attrs, { ignoreEmptyConvo: true })`
    /// (`ts/util/isConversationAccepted.preload.ts` + `ts/util/isInSystemContacts.std.ts`).
    fn is_direct_conversation_accepted(&self, cid: &str, convo: &Value, norm_sid: &str) -> bool {
        if self.our_aci().is_some_and(|me| me.eq_ignore_ascii_case(norm_sid)) {
            return true;
        }
        if convo.get("removalStage").is_some_and(|v| !v.is_null()) {
            return false;
        }
        // Explicit Signal-Desktop ACCEPT (Proto.SyncMessage.MessageRequestResponse.Type.ACCEPT = 1).
        if convo.get("messageRequestResponseType").and_then(Value::as_i64) == Some(1) {
            return true;
        }
        // Explicit Aizu messageRequest flag (when not accepted above).
        if convo.get("messageRequest").and_then(Value::as_bool) == Some(true) {
            return false;
        }
        if convo.get("profileSharing").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        // isInSystemContacts: direct/private conversation with `name`, `systemGivenName`, or `systemFamilyName`.
        let ctype = convo.get("type").and_then(Value::as_str).unwrap_or("private");
        if (ctype == "private" || ctype == "direct")
            && (convo.get("name").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                || convo
                    .get("systemGivenName")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                || convo
                    .get("systemFamilyName")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()))
        {
            return true;
        }
        if convo.get("sentMessageCount").and_then(Value::as_u64).unwrap_or(0) > 0 {
            return true;
        }
        if convo
            .get("messageCountBeforeMessageRequests")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
        {
            return true;
        }
        // Fallback: if we have any outgoing message stored in this conversation, it is accepted.
        self.conn
            .query_row(
                "SELECT 1 FROM messages WHERE conversationId = ?1 AND type = 'outgoing' LIMIT 1",
                [cid],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// Exact match of Signal-Desktop `ts/util/getSignalConnections.preload.ts:13-30` (`isSignalConnection`),
    /// used to drive 1:1 call IP hiding (`calling.preload.ts:4433`).
    /// Note: unlike `is_conversation_accepted` / `incoming_call_policy`, legacy
    /// `messageCountBeforeMessageRequests > 0` alone does NOT qualify a peer as a trusted Signal
    /// connection when `profileSharing` is false and they are absent from system contacts.
    pub fn is_signal_connection(&self, source_sid: &str) -> bool {
        let norm = normalize_service_id(source_sid);
        if self
            .our_aci()
            .is_some_and(|a| a.eq_ignore_ascii_case(&norm))
        {
            return false;
        }
        let Some(cid) = self.find_conversation_id_by_service_id(&norm) else {
            return false;
        };
        let Some(convo) = self.get_conversation_raw(&cid) else {
            return false;
        };
        let ctype = convo.get("type").and_then(Value::as_str).unwrap_or("private");
        if ctype != "private" && ctype != "direct" {
            return false;
        }
        let has_sid = convo
            .get("serviceId")
            .or_else(|| convo.get("aci"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !has_sid {
            return false;
        }
        if convo.get("removalStage").is_some_and(|v| !v.is_null()) {
            return false;
        }
        // Match Desktop `ts/util/isConversationEverUnregistered.std.ts:13`: ANY non-null
        // `discoveredUnregisteredAt` (regardless of age!) disqualifies direct calling!
        let ever_unregistered = convo
            .get("discoveredUnregisteredAt")
            .is_some_and(|v| !v.is_null() && v.as_u64() != Some(0));
        if self.is_sender_blocked(&norm, Some(&convo)) || ever_unregistered {
            return false;
        }
        if self.load_identity_key(&norm).is_some_and(|id| id.verified == 2) {
            return false;
        }
        let profile_sharing = convo
            .get("profileSharing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let in_system_contacts = convo
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
            || convo
                .get("systemGivenName")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            || convo
                .get("systemFamilyName")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
        profile_sharing || in_system_contacts
    }

    /// Check whether an E.164 phone number (e.g. extracted directly from a validated sealed-sender
    /// certificate) is in Signal-Desktop's `items["blocked"]` phone-number blocklist!
    pub fn is_e164_blocked(&self, e164: &str) -> bool {
        let trimmed = e164.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.get_item("blocked")
            .and_then(|v| v.as_array().cloned())
            .is_some_and(|arr| {
                arr.iter().any(|entry| {
                    entry
                        .get("e164")
                        .and_then(Value::as_str)
                        .or_else(|| entry.as_str())
                        == Some(trimmed)
                })
            })
    }

    pub fn incoming_call_policy(&self, source_sid: &str) -> IncomingCallPolicy {
        self.incoming_call_policy_with_e164(source_sid, None)
    }

    pub fn incoming_call_policy_with_e164(
        &self,
        source_sid: &str,
        source_e164: Option<&str>,
    ) -> IncomingCallPolicy {
        let norm = normalize_service_id(source_sid);
        if source_e164.is_some_and(|e| self.is_e164_blocked(e)) {
            return IncomingCallPolicy::Blocked;
        }
        let cid_opt = self.find_conversation_id_by_service_id(&norm);
        let convo_opt = cid_opt.as_deref().and_then(|cid| self.get_conversation_raw(cid));

        if self.is_sender_blocked(&norm, convo_opt.as_ref()) {
            return IncomingCallPolicy::Blocked;
        }
        // Reject incoming calls when a previously verified contact's identity key changed (verified == 2)
        // until the user explicitly approves the safety number (matching Signal-Desktop).
        if self.load_identity_key(&norm).is_some_and(|id| id.verified == 2) {
            return IncomingCallPolicy::Ignore;
        }
        let (Some(cid), Some(convo)) = (cid_opt, convo_opt) else {
            // Missing local conversation (e.g. fresh link before full sync): silently ignore
            // instead of sending HANGUP_NEED_PERMISSION, which would kill the call on the user's phone!
            return IncomingCallPolicy::Ignore;
        };
        if !self.is_direct_conversation_accepted(&cid, &convo, &norm) {
            return IncomingCallPolicy::NeedsPermission;
        }
        IncomingCallPolicy::Allow
    }

    pub fn ensure_direct_conversation(&self, service_id: &str, e164: Option<&str>) -> Result<String, CoreError> {
        if let Some(id) = self.find_conversation_id_by_service_id(service_id) {
            return Ok(id);
        }
        let cid = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        let obj = json!({
            "id": cid,
            "type": "private",
            "serviceId": normalize_service_id(service_id),
            "e164": e164,
            "active_at": now,
            "timestamp": now,
            "color": "ultramarine",
            "unreadCount": 0,
        });
        self.upsert_conversation_raw(&cid, &obj)?;
        Ok(cid)
    }

    pub fn ensure_group_conversation(&self, group_id_b64: &str, master_key_b64: Option<&str>) -> Result<String, CoreError> {
        if let Some(id) = self.find_conversation_id_by_group_id(group_id_b64) {
            return Ok(id);
        }
        let cid = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        let mut obj = json!({
            "id": cid,
            "type": "group",
            "groupId": group_id_b64,
            "groupVersion": 2,
            "masterKey": master_key_b64,
            "name": "Group",
            "active_at": now,
            "timestamp": now,
            "color": "ultramarine",
            "unreadCount": 0,
        });
        if let Some(mk_str) = master_key_b64 {
            let (sp, pp) = derive_group_v2_params_b64(&json!(mk_str));
            if let (Some(sp), Some(pp)) = (sp, pp)
                && let Some(m) = obj.as_object_mut()
            {
                m.insert("secretParams".into(), json!(sp));
                m.insert("publicParams".into(), json!(pp));
            }
        }
        self.upsert_conversation_raw(&cid, &obj)?;
        Ok(cid)
    }

    pub fn upsert_conversation_raw(&self, id: &str, val: &Value) -> Result<(), CoreError> {
        let raw = serde_json::to_string(val).map_err(|e| core_err(e.to_string()))?;
        let active_at = val.get("active_at").and_then(Value::as_i64);
        let ctype = val.get("type").and_then(Value::as_str);
        let name = val.get("name").and_then(Value::as_str);
        let profile_name = val.get("profileName").and_then(Value::as_str);
        // Keep Signal-Desktop's denormalized space-separated `members` column in sync when present.
        let members_col: Option<String> = if ctype == Some("group") && self.convo_cols.contains("members") {
            let mut list: Vec<String> = val
                .get("membersV2")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| {
                    m.get("aci")
                        .or_else(|| m.get("serviceId"))
                        .and_then(Value::as_str)
                        .map(normalize_service_id)
                })
                .collect();
            if list.is_empty() {
                list = val
                    .get("members")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(normalize_service_id)
                    .collect();
            }
            (!list.is_empty()).then(|| list.join(" "))
        } else {
            None
        };

        let has_etv = self.convo_cols.contains("expireTimerVersion");
        let expire_timer_ver = val.get("expireTimerVersion").and_then(Value::as_i64);
        // Signal-Desktop writes `expireTimerVersion` into its dedicated SQL column and strips it
        // from `conversations.json` (`ts/sql/Server.node.ts:2062-2075`).
        let raw = if has_etv {
            let mut stripped = val.clone();
            if let Some(obj) = stripped.as_object_mut() {
                obj.remove("expireTimerVersion");
            }
            serde_json::to_string(&stripped).map_err(|e| core_err(e.to_string()))?
        } else {
            raw
        };

        let mut set_cols: Vec<String> = vec![
            "json = ?2".into(),
            "active_at = ?3".into(),
            "type = ?4".into(),
            "name = ?5".into(),
            "profileName = ?6".into(),
        ];
        let mut ins_cols: Vec<&str> = vec!["id", "json", "active_at", "type", "name", "profileName"];
        let mut upd_vals: Vec<rusqlite::types::Value> = vec![
            id.to_owned().into(),
            raw.clone().into(),
            opt_i64_val(active_at),
            opt_str_val(ctype),
            opt_str_val(name),
            opt_str_val(profile_name),
        ];
        let mut ins_vals: Vec<rusqlite::types::Value> = upd_vals.clone();
        if self.convo_cols.contains("members") {
            upd_vals.push(opt_str_val(members_col.as_deref()));
            set_cols.push(format!("members = COALESCE(?{}, members)", upd_vals.len()));
            ins_cols.push("members");
            ins_vals.push(opt_str_val(members_col.as_deref()));
        }
        // Populate Desktop's indexed `serviceId`, `e164`, and `groupId` SQL columns directly (NO
        // `COALESCE`! Round 21 H4: removing `serviceId`/`e164`/`groupId` from JSON MUST clear the
        // indexed SQL column to NULL so displaced recycled phone/PNI rows are never matched first!).
        if self.convo_cols.contains("serviceId") {
            let sid_col = val
                .get("serviceId")
                .or_else(|| val.get("aci"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(normalize_service_id);
            upd_vals.push(opt_str_val(sid_col.as_deref()));
            set_cols.push(format!("serviceId = ?{}", upd_vals.len()));
            ins_cols.push("serviceId");
            ins_vals.push(opt_str_val(sid_col.as_deref()));
        }
        if self.convo_cols.contains("uuid") {
            let uuid_col = val
                .get("uuid")
                .or_else(|| val.get("serviceId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(normalize_service_id);
            upd_vals.push(opt_str_val(uuid_col.as_deref()));
            set_cols.push(format!("uuid = ?{}", upd_vals.len()));
            ins_cols.push("uuid");
            ins_vals.push(opt_str_val(uuid_col.as_deref()));
        }
        if self.convo_cols.contains("e164") {
            let e164_col = val
                .get("e164")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            upd_vals.push(opt_str_val(e164_col));
            set_cols.push(format!("e164 = ?{}", upd_vals.len()));
            ins_cols.push("e164");
            ins_vals.push(opt_str_val(e164_col));
        }
        if self.convo_cols.contains("groupId") {
            let gid_col = val
                .get("groupId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            upd_vals.push(opt_str_val(gid_col));
            set_cols.push(format!("groupId = ?{}", upd_vals.len()));
            ins_cols.push("groupId");
            ins_vals.push(opt_str_val(gid_col));
        }
        if has_etv {
            if let Some(etv) = expire_timer_ver {
                upd_vals.push(etv.into());
                set_cols.push(format!("expireTimerVersion = ?{}", upd_vals.len()));
                ins_cols.push("expireTimerVersion");
                ins_vals.push(etv.into());
            }
            // When `expire_timer_ver` is `None`, OMIT `expireTimerVersion` from INSERT so
            // Signal-Desktop's `INTEGER NOT NULL DEFAULT 1` constraint takes its default value!
        }
        let upd_sql = format!("UPDATE conversations SET {} WHERE id = ?1", set_cols.join(", "));
        let updated = self
            .conn
            .execute(&upd_sql, rusqlite::params_from_iter(upd_vals.iter()))
            .map_err(|e| core_err(format!("update conversation: {e}")))?;
        if updated == 0 {
            let placeholders: Vec<String> = (1..=ins_cols.len()).map(|i| format!("?{i}")).collect();
            let ins_sql = format!(
                "INSERT INTO conversations ({}) VALUES ({})",
                ins_cols.join(", "),
                placeholders.join(", ")
            );
            self.conn
                .execute(&ins_sql, rusqlite::params_from_iter(ins_vals.iter()))
                .map_err(|e| core_err(format!("insert conversation: {e}")))?;
        }
        Ok(())
    }

    pub fn set_conversation_state(&self, id: &str, patch: &Value) -> Result<WireConversation, CoreError> {
        let mut val = self
            .get_conversation_raw(id)
            .ok_or_else(|| core_err(format!("Conversation not found: {id}")))?;
        let obj = val
            .as_object_mut()
            .ok_or_else(|| core_err("conversation JSON is not an object".into()))?;

        if let Some(pinned) = patch.get("pinned").and_then(Value::as_bool) {
            if pinned {
                obj.insert("inbox_position".into(), json!(1));
            } else {
                obj.remove("inbox_position");
            }
        }
        if let Some(archived) = patch.get("archived").and_then(Value::as_bool) {
            obj.insert("isArchived".into(), json!(archived));
        }
        if let Some(muted_until) = patch.get("mutedUntil").and_then(Value::as_u64) {
            if muted_until == 0 {
                obj.remove("muteExpiresAt");
            } else {
                obj.insert("muteExpiresAt".into(), json!(muted_until));
            }
        }
        if let Some(marked_unread) = patch.get("markedUnread").and_then(Value::as_bool) {
            if !marked_unread {
                let _ = self.mark_read(id);
                // Re-read only unreadCount/markedUnread state without clobbering
                // earlier fields in this patch (pinned, archived, mutedUntil).
                obj.insert("unreadCount".into(), json!(0));
            }
            obj.insert("markedUnread".into(), json!(marked_unread));
        }
        if let Some(expire_timer) = patch.get("expireTimer").and_then(Value::as_u64) {
            if let Some(o) = val.as_object_mut() {
                o.insert("expireTimer".into(), json!(expire_timer));
            }
        }
        if let Some(draft) = patch.get("draft").and_then(Value::as_str) {
            if let Some(o) = val.as_object_mut() {
                if draft.is_empty() {
                    o.remove("draft");
                    o.remove("draftTimestamp");
                } else {
                    let prev_ts = o.get("draftTimestamp").and_then(Value::as_u64).unwrap_or(0);
                    let next_ts = patch
                        .get("draftTimestamp")
                        .and_then(Value::as_u64)
                        .unwrap_or_else(|| now_ms().max(prev_ts.saturating_add(1)));
                    o.insert("draft".into(), Value::String(draft.to_owned()));
                    o.insert("draftTimestamp".into(), json!(next_ts));
                }
            }
        }

        self.upsert_conversation_raw(id, &val)?;
        self.get_conversation(id, true)
    }

    /// Lightweight draft-only persistence returning the monotonic `draftTimestamp` (or `None` when
    /// cleared) WITHOUT building `ConvoIndex` or emitting `ConversationsUpdated`.
    pub fn set_conversation_draft(&self, id: &str, draft: &str) -> Result<Option<u64>, CoreError> {
        self.set_conversation_draft_with_mentions(id, draft, &[])
    }

    /// Persist a conversation's crash-recovery draft text AND selected mention `(display_name, aci)`
    /// mappings into `conversations.json` so clean restarts preserve `@mention` recipients (R20 M8)!
    pub fn set_conversation_draft_with_mentions(
        &self,
        id: &str,
        draft: &str,
        mentions: &[(String, String)],
    ) -> Result<Option<u64>, CoreError> {
        let mut val = self
            .get_conversation_raw(id)
            .ok_or_else(|| core_err(format!("Conversation not found: {id}")))?;
        let obj = val
            .as_object_mut()
            .ok_or_else(|| core_err("conversation JSON is not an object".into()))?;
        let ts_out = if draft.is_empty() {
            obj.remove("draft");
            obj.remove("draftTimestamp");
            obj.remove("aizuDraftMentions");
            None
        } else {
            let prev_ts = obj.get("draftTimestamp").and_then(Value::as_u64).unwrap_or(0);
            let next_ts = now_ms().max(prev_ts.saturating_add(1));
            obj.insert("draft".into(), Value::String(draft.to_owned()));
            obj.insert("draftTimestamp".into(), json!(next_ts));
            if mentions.is_empty() {
                obj.remove("aizuDraftMentions");
            } else {
                let encoded: Vec<Value> = mentions
                    .iter()
                    .filter(|(n, a)| !n.is_empty() && !a.is_empty())
                    .map(|(n, a)| json!([n, a.to_lowercase()]))
                    .collect();
                if encoded.is_empty() {
                    obj.remove("aizuDraftMentions");
                } else {
                    obj.insert("aizuDraftMentions".into(), Value::Array(encoded));
                }
            }
            Some(next_ts)
        };
        self.upsert_conversation_raw(id, &val)?;
        Ok(ts_out)
    }

    /// Marks unread messages in `conversation_id` as read in SQLite (strictly transitioning
    /// `readStatus = 1 (Unread)` -> `0 (Read)` without downgrading `2 (Viewed)`!), clears
    /// `markedUnread` and sets `unreadCount = 0`, returning `(sender_service_id, sent_at)` pairs
    /// for sending Signal read receipts / read sync messages.
    pub fn mark_read(&self, conversation_id: &str) -> Result<Vec<(String, u64)>, CoreError> {
        let mut newly_read = Vec::new();
        let has_read_status = self.message_cols.contains("readStatus");
        let has_seen_status = self.message_cols.contains("seenStatus");
        let has_unread = self.message_cols.contains("unread");

        if has_read_status {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT sourceServiceId, sent_at FROM messages
                     WHERE conversationId = ?1 AND readStatus = 1 AND type = 'incoming'",
                )
                .map_err(|e| core_err(format!("query unread messages: {e}")))?;
            let rows = stmt
                .query_map([conversation_id], |r| {
                    Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?))
                })
                .map_err(|e| core_err(format!("iter unread: {e}")))?;
            for row in rows.flatten() {
                if let (Some(sid), Some(sent)) = row
                    && sent > 0
                {
                    newly_read.push((sid, sent as u64));
                }
            }
            if has_seen_status {
                self.conn
                    .execute(
                        "UPDATE messages
                         SET readStatus = CASE WHEN readStatus = 1 THEN 0 ELSE readStatus END,
                             seenStatus = CASE WHEN seenStatus = 1 THEN 2 ELSE seenStatus END
                         WHERE conversationId = ?1 AND (readStatus = 1 OR seenStatus = 1)",
                        [conversation_id],
                    )
                    .map_err(|e| core_err(format!("mark readStatus=0/seenStatus=2: {e}")))?;
            } else {
                self.conn
                    .execute(
                        "UPDATE messages SET readStatus = 0 WHERE conversationId = ?1 AND readStatus = 1",
                        [conversation_id],
                    )
                    .map_err(|e| core_err(format!("mark readStatus=0: {e}")))?;
            }
        }
        if has_unread {
            let _ = self.conn.execute(
                "UPDATE messages SET unread = NULL WHERE conversationId = ?1 AND unread IS NOT NULL",
                [conversation_id],
            );
        }

        // Also collect and mark unread `edited_messages` rows as read (`readStatus = 0`),
        // matching Desktop `Server.node.ts:9752-9788` so edit revisions get read receipts and
        // don't stay unread when switching back to Desktop!
        if table_exists(&self.conn, "edited_messages") {
            let em_cols = table_columns(&self.conn, "edited_messages");
            if em_cols.contains("conversationId") && em_cols.contains("readStatus") {
                let mut seen: HashSet<(String, u64)> = newly_read
                    .iter()
                    .map(|(s, t)| (normalize_service_id(s), *t))
                    .collect();
                if let Ok(mut stmt) = self.conn.prepare(
                    "SELECT m.sourceServiceId, em.sentAt
                     FROM edited_messages em
                     JOIN messages m ON m.id = em.messageId
                     WHERE em.conversationId = ?1 AND em.readStatus = 1
                       AND COALESCE(m.type, json_extract(m.json, '$.type')) != 'outgoing'",
                ) && let Ok(rows) = stmt.query_map([conversation_id], |r| {
                    Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?))
                }) {
                    for row in rows.flatten() {
                        if let (Some(sid), Some(sent)) = row
                            && sent > 0
                        {
                            let norm = normalize_service_id(&sid);
                            if seen.insert((norm, sent as u64)) {
                                newly_read.push((sid, sent as u64));
                            }
                        }
                    }
                }
                self.conn
                    .execute(
                        "UPDATE edited_messages SET readStatus = 0 WHERE conversationId = ?1 AND readStatus = 1",
                        [conversation_id],
                    )
                    .map_err(|e| core_err(format!("mark edited_messages read: {e}")))?;
            }
        }

        if let Some(mut convo) = self.get_conversation_raw(conversation_id)
            && let Some(obj) = convo.as_object_mut()
        {
            obj.insert("unreadCount".into(), json!(0));
            obj.insert("unreadMentionsCount".into(), json!(0));
            obj.insert("markedUnread".into(), json!(false));
            self.upsert_conversation_raw(conversation_id, &convo)?;
        }

        // Start disappearing-message countdowns for any read incoming messages with expireTimer > 0.
        self.start_expiring_in_conversation(conversation_id, now_ms());

        Ok(newly_read)
    }

    /// Sets `expirationStartTimestamp = now` for any INCOMING message in `conversation_id` that has
    /// `expireTimer > 0` and hasn't started its countdown yet. Explicitly excludes outgoing messages
    /// so opening a conversation never expires staged or failed outgoing drafts before delivery!
    pub fn start_expiring_in_conversation(&self, conversation_id: &str, now: u64) {
        if !self.message_cols.contains("expireTimer")
            || !self.message_cols.contains("expirationStartTimestamp")
        {
            return;
        }
        let mut ids = Vec::new();
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id FROM messages
             WHERE conversationId = ?1
               AND COALESCE(type, json_extract(json, '$.type')) != 'outgoing'
               AND expireTimer > 0
               AND (expirationStartTimestamp IS NULL OR expirationStartTimestamp = 0)",
        ) && let Ok(rows) = stmt.query_map([conversation_id], |r| r.get::<_, String>(0))
        {
            for id in rows.flatten() {
                ids.push(id);
            }
        }
        for id in ids {
            if let Some(mut raw) = self.get_message_raw(&id)
                && let Some(obj) = raw.as_object_mut()
            {
                obj.insert("expirationStartTimestamp".into(), json!(now));
                let _ = self.update_message_json(&id, &raw, false);
            }
        }
    }

    /// Apply a linked-device `SyncMessage::Read` entry strictly to the exact target message
    /// identified by `(sender_sid, sent_at)` across ALL conversations (groups AND 1:1 DMs!),
    /// marking ONLY unread incoming messages in that same conversation at or before the target's
    /// `received_at` read (matching Desktop `Server.node.ts:3833`), starting only their disappearing
    /// timers, never downgrading `Viewed (2)` -> `Read (0)`, and recomputing actual remaining `unreadCount`.
    pub fn mark_read_by_sync_entry(
        &self,
        sender_sid: &str,
        sent_at: u64,
        read_at: u64,
    ) -> Result<Option<String>, CoreError> {
        if self.read_only || sent_at == 0 {
            return Ok(None);
        }
        let norm_sender = normalize_service_id(sender_sid);
        let Some((target_id, cid)) = self.find_message_by_sender_and_sent_at(&norm_sender, sent_at) else {
            return Ok(None);
        };
        let has_read_status = self.message_cols.contains("readStatus");
        let has_seen_status = self.message_cols.contains("seenStatus");
        let has_unread = self.message_cols.contains("unread");
        let has_exp = self.message_cols.contains("expireTimer")
            && self.message_cols.contains("expirationStartTimestamp");

        let target_received_at: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(received_at, sent_at, 0) FROM messages WHERE id = ?1",
                [&target_id],
                |r| r.get(0),
            )
            .unwrap_or(sent_at as i64);

        // Select using ONLY columns present in this schema (Desktop renamed `unread` -> `readStatus`).
        let unread_pred = match (has_read_status, has_unread) {
            (true, true) => "(readStatus = 1 OR unread = 1)",
            (true, false) => "readStatus = 1",
            (false, true) => "unread = 1",
            (false, false) => "0",
        };
        let select_sql = format!(
            "SELECT id FROM messages
             WHERE conversationId = ?1
               AND COALESCE(type, json_extract(json, '$.type')) != 'outgoing'
               AND (id = ?2 OR (COALESCE(received_at, sent_at, 0) <= ?3 AND {unread_pred}))"
        );
        let mut target_ids: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(&select_sql)
                .map_err(|e| core_err(format!("mark_read_by_sync_entry prepare: {e}")))?;
            let rows = stmt
                .query_map(params![&cid, &target_id, target_received_at], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(|e| core_err(format!("mark_read_by_sync_entry query: {e}")))?;
            for id in rows.flatten() {
                target_ids.push(id);
            }
        }
        if target_ids.is_empty() {
            target_ids.push(target_id.clone());
        }

        self.in_savepoint("aizu_read_sync_sp", || {
            for id in &target_ids {
                if has_read_status {
                    if has_seen_status {
                        self.conn
                            .execute(
                                "UPDATE messages
                                 SET readStatus = CASE WHEN readStatus = 1 THEN 0 ELSE readStatus END,
                                     seenStatus = CASE WHEN seenStatus = 1 THEN 2 ELSE seenStatus END
                                 WHERE id = ?1 AND (readStatus = 1 OR seenStatus = 1)",
                                [id],
                            )
                            .map_err(|e| core_err(format!("mark_read_by_sync_entry update status: {e}")))?;
                    } else {
                        self.conn
                            .execute(
                                "UPDATE messages SET readStatus = 0 WHERE id = ?1 AND readStatus = 1",
                                [id],
                            )
                            .map_err(|e| core_err(format!("mark_read_by_sync_entry update readStatus: {e}")))?;
                    }
                }
                if has_unread {
                    self.conn
                        .execute("UPDATE messages SET unread = NULL WHERE id = ?1", [id])
                        .map_err(|e| core_err(format!("mark_read_by_sync_entry clear unread: {e}")))?;
                }
                if has_exp
                    && let Some(mut raw) = self.get_message_raw(id)
                    && raw.get("expireTimer").and_then(Value::as_u64).unwrap_or(0) > 0
                    && let Some(obj) = raw.as_object_mut()
                {
                    // Match Signal-Desktop `ReadSyncs.preload.ts:243`: take the earliest of
                    // existing `expirationStartTimestamp`, synced `read_at`, and `now_ms()` so a
                    // late linked-device read sync pulls forward an offline-started timer!
                    let now = now_ms();
                    let clamped_read = if read_at > 0 { read_at.min(now) } else { now };
                    let existing_start = obj
                        .get("expirationStartTimestamp")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if existing_start == 0 || clamped_read < existing_start {
                        obj.insert("expirationStartTimestamp".into(), json!(clamped_read));
                        self.update_message_json(id, &raw, false)?;
                    }
                }
            }

            if table_exists(&self.conn, "edited_messages") {
                let em_cols = table_columns(&self.conn, "edited_messages");
                if em_cols.contains("conversationId") && em_cols.contains("readStatus") {
                    // Match Signal-Desktop `Server.node.ts:9783`: ONLY mark edits at or before
                    // `sent_at` so reading the original never clears a later unseen edit!
                    self.conn
                        .execute(
                            "UPDATE edited_messages SET readStatus = 0
                             WHERE conversationId = ?1 AND readStatus = 1 AND sentAt <= ?2",
                            params![&cid, sent_at as i64],
                        )
                        .map_err(|e| core_err(format!("mark_read_by_sync_entry edited_messages: {e}")))?;
                }
            }

            // Recompute actual remaining unread count for ONLY this target conversation.
            let remaining_unread: u64 = if has_read_status {
                self.conn
                    .query_row(
                        "SELECT count(*) FROM messages
                         WHERE conversationId = ?1
                           AND COALESCE(type, json_extract(json, '$.type')) != 'outgoing'
                           AND readStatus = 1",
                        [&cid],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64
            } else if has_unread {
                self.conn
                    .query_row(
                        "SELECT count(*) FROM messages
                         WHERE conversationId = ?1
                           AND COALESCE(type, json_extract(json, '$.type')) != 'outgoing'
                           AND unread = 1",
                        [&cid],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64
            } else {
                0
            };
            if let Some(mut convo) = self.get_conversation_raw(&cid)
                && let Some(obj) = convo.as_object_mut()
            {
                obj.insert("unreadCount".into(), json!(remaining_unread));
                if remaining_unread == 0 {
                    obj.insert("unreadMentionsCount".into(), json!(0));
                    obj.insert("markedUnread".into(), json!(false));
                }
                self.upsert_conversation_raw(&cid, &convo)?;
            }
            Ok(())
        })?;

        Ok(Some(cid))
    }

    /// Deletes all locally expired disappearing messages (`expireTimer > 0` and
    /// `expirationStartTimestamp + expireTimer * 1000 <= now`).
    /// Returns `(message_id, conversation_id)` for every purged message.
    pub fn purge_expired_messages(&self, now: u64) -> Result<Vec<(String, String)>, CoreError> {
        if self.read_only {
            return Ok(Vec::new());
        }
        // Keep `sendLogPayloads` bounded to 24 hours even when the client is idle.
        self.prune_expired_send_log(now);

        if !self.message_cols.contains("expireTimer")
            || !self.message_cols.contains("expirationStartTimestamp")
        {
            return Ok(Vec::new());
        }
        // Prefer Signal-Desktop's indexed generated column `expiresAt` (`messages_expires_at` index,
        // detected via `PRAGMA table_xinfo` since `PRAGMA table_info` omits generated columns!)
        // so the 5-second sweeper is O(log N) instead of a full-table scan!
        let query_sql = if self.has_expires_at {
            "SELECT id, conversationId FROM messages
             WHERE expiresAt <= ?1
               AND expireTimer > 0
               AND expirationStartTimestamp IS NOT NULL
               AND expirationStartTimestamp > 0"
        } else {
            "SELECT id, conversationId FROM messages
             WHERE expireTimer > 0
               AND expirationStartTimestamp IS NOT NULL
               AND expirationStartTimestamp > 0
               AND (expirationStartTimestamp + (expireTimer * 1000)) <= ?1"
        };
        let mut stmt = self
            .conn
            .prepare(query_sql)
            .map_err(|e| core_err(format!("query expired messages: {e}")))?;
        let expired: Vec<(String, String)> = stmt
            .query_map([now as i64], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| core_err(format!("iter expired messages: {e}")))?
            .flatten()
            .collect();

        if expired.is_empty() {
            // Even when no rows in `messages` just expired, Signal-Desktop may have expired and
            // deleted a disappearing message while Aizu was closed — always prune orphaned pending
            // sync transcripts on every sweep (including `--offline`)!
            self.prune_orphaned_pending_sync_transcripts();
            return Ok(Vec::new());
        }

        let mut purged = Vec::new();
        let mut touched_convos = HashSet::new();
        for (mid, cid) in expired {
            let paths = self
                .get_message_raw(&mid)
                .map(|raw| self.collect_message_attachment_paths(&raw))
                .unwrap_or_default();
            // Only unlink files AFTER SQLite confirms the message row was actually deleted
            // (prevents unlinking files if DB became `query_only` during shutdown!).
            match self.conn.execute("DELETE FROM messages WHERE id = ?1", [&mid]) {
                Ok(changed) if changed > 0 => {
                    self.delete_send_log_for_message(&mid);
                    self.unlink_safe_attachment_paths(&paths, &mid);
                    self.unlink_temp_media_for_message(&mid);
                    touched_convos.insert(cid.clone());
                    purged.push((mid, cid));
                }
                Ok(_) => {}
                Err(e) => {
                    log::warn!("purge_expired_messages DELETE failed for {mid}: {e}");
                }
            }
        }

        self.prune_orphaned_pending_sync_transcripts();

        // Refresh lastMessage preview on touched conversations so deleted disappearing texts don't linger.
        for cid in touched_convos {
            self.refresh_conversation_last_message(&cid);
        }

        Ok(purged)
    }

    /// Recompute `conversations.json["lastMessage"]` from the latest surviving visible message
    /// (preventing deleted/expired/erased/view-once text from lingering in the sidebar preview!).
    pub fn refresh_conversation_last_message(&self, cid: &str) {
        if self.read_only {
            return;
        }
        let Some(mut convo) = self.get_conversation_raw(cid) else {
            return;
        };
        let Some(obj) = convo.as_object_mut() else {
            return;
        };
        let latest_sql = format!(
            "SELECT id FROM messages
             WHERE conversationId = ?1
               AND {SHOULD_AFFECT_PREVIEW_SQL}
             ORDER BY received_at DESC, rowid DESC LIMIT 1"
        );
        let latest_id: Option<String> = self
            .conn
            .query_row(&latest_sql, [cid], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        let (preview, preview_ranges) = latest_id
            .and_then(|mid| self.get_message_raw(&mid))
            .map(|msg| {
                if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                    || msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                {
                    (String::new(), None)
                } else if is_view_once_message_json(&msg) {
                    ("View-once media".to_owned(), None)
                } else if let Some(b) = msg.get("body").and_then(Value::as_str)
                    && !b.is_empty()
                {
                    let br = msg
                        .get("bodyRanges")
                        .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                        .cloned();
                    (b.to_owned(), br)
                } else if msg.get("sticker").is_some_and(|v| !v.is_null()) {
                    ("Sticker".to_owned(), None)
                } else if msg
                    .get("contact")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                {
                    ("Contact".to_owned(), None)
                } else if !self.load_message_attachments_json(
                    msg.get("id").and_then(Value::as_str).unwrap_or(""),
                    &msg,
                ).is_empty()
                {
                    ("Attachment".to_owned(), None)
                } else {
                    (String::new(), None)
                }
            })
            .unwrap_or_default();
        obj.insert("lastMessage".into(), Value::String(preview));
        if let Some(br) = preview_ranges {
            obj.insert("lastMessageBodyRanges".into(), br);
        } else {
            obj.remove("lastMessageBodyRanges");
        }
        let _ = self.upsert_conversation_raw(cid, &convo);
    }

    /// Erase unopened view-once messages older than Signal's 30-day message queue retention window
    /// (`tapToViewMessagesDeletionService.preload.ts` / `getMessageQueueTime()`), returning all
    /// newly erased `WireMessage` rows so UI and sidebar previews update cleanly.
    pub fn purge_aged_view_once_messages(&self, now: u64) -> Result<Vec<WireMessage>, CoreError> {
        if self.read_only || !self.message_cols.contains("isViewOnce") {
            return Ok(Vec::new());
        }
        const VIEW_ONCE_RETENTION_MS: u64 = 30 * 24 * 3600 * 1000;
        let cutoff = now.saturating_sub(VIEW_ONCE_RETENTION_MS) as i64;
        let ts_expr = if self.message_cols.contains("received_at_ms") {
            "COALESCE(received_at_ms, received_at, sent_at, 0)"
        } else {
            "COALESCE(received_at, sent_at, 0)"
        };
        let erased_pred = if self.message_cols.contains("isErased") {
            "COALESCE(isErased, 0) = 0 AND COALESCE(json_extract(json, '$.isErased'), 0) = 0"
        } else {
            "COALESCE(json_extract(json, '$.isErased'), 0) = 0"
        };
        let sql = format!(
            "SELECT id FROM messages
             WHERE isViewOnce = 1 AND {erased_pred} AND {ts_expr} > 0 AND {ts_expr} <= ?1
             LIMIT 100"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| core_err(format!("query aged view-once messages: {e}")))?;
        let ids: Vec<String> = stmt
            .query_map([cutoff], |r| r.get(0))
            .map_err(|e| core_err(format!("iter aged view-once messages: {e}")))?
            .flatten()
            .collect();
        drop(stmt);

        let mut erased = Vec::new();
        for mid in ids {
            if let Ok(Some(w)) =
                self.erase_message_contents(&mid, true, &[("isViewOnce", json!(true))])
            {
                erased.push(w);
            }
        }
        Ok(erased)
    }

    // -------------------------------------------------------------------------
    // Messages & Attachments
    // -------------------------------------------------------------------------

    pub fn get_messages(
        &self,
        conversation_id: &str,
        before_timestamp: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<WireMessage>, bool), CoreError> {
        self.get_messages_before_cursor(conversation_id, before_timestamp, None, limit)
    }

    /// Paginate conversation history using a deterministic `(received_at, id)` cursor so two
    /// messages sharing the same `received_at` millisecond across a page boundary are NEVER skipped!
    pub fn get_messages_before_cursor(
        &self,
        conversation_id: &str,
        before_timestamp: Option<u64>,
        before_id: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<WireMessage>, bool), CoreError> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref())?;
        let limit = limit.clamp(1, 200);

        let select_cols = self.message_select_columns();
        let now_i = now_ms() as i64;
        let has_expires_col = self.message_cols.contains("expires_at");

        let mut sql = format!(
            "SELECT {select_cols} FROM messages WHERE conversationId = ?1 AND (storyId IS NULL OR storyId = '')"
        );
        let mut vals: Vec<rusqlite::types::Value> = vec![conversation_id.to_owned().into()];
        if let Some(before) = before_timestamp {
            vals.push((before as i64).into());
            let ts_param = vals.len();
            if let Some(bid) = before_id.filter(|s| !s.is_empty()) {
                vals.push(bid.to_owned().into());
                let id_param = vals.len();
                sql.push_str(&format!(
                    " AND (received_at < ?{ts_param} OR (received_at = ?{ts_param} AND id < ?{id_param}))"
                ));
            } else {
                sql.push_str(&format!(" AND received_at < ?{ts_param}"));
            }
        }
        if has_expires_col {
            vals.push(now_i.into());
            let exp_param = vals.len();
            sql.push_str(&format!(
                " AND (expires_at IS NULL OR expires_at <= 0 OR expires_at > ?{exp_param})"
            ));
        }
        vals.push((limit as i64).into());
        let lim_param = vals.len();
        sql.push_str(&format!(" ORDER BY received_at DESC, id DESC LIMIT ?{lim_param}"));

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| core_err(format!("prepare get_messages: {e}")))?;
        let raw_rows: Vec<Value> = stmt
            .query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(self.hydrate_message_row(r))
            })
            .map_err(|e| core_err(format!("query get_messages: {e}")))?
            .flatten()
            .collect();

        let has_more = raw_rows.len() >= limit;
        let ids: Vec<String> = raw_rows
            .iter()
            .filter_map(|v| v.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
            .collect();
        let att_map = self.load_attachments_for_messages(&ids);

        let mut messages: Vec<WireMessage> = raw_rows
            .into_iter()
            .map(|mut msg| {
                if let Some(id) = msg.get("id").and_then(Value::as_str)
                    && let Some(atts) = att_map.get(id)
                    && !atts.is_empty()
                    && let Some(obj) = msg.as_object_mut()
                {
                    obj.insert("attachments".into(), Value::Array(atts.clone()));
                }
                let mut w = serialize_message(&msg, &idx);
                w.body_incomplete = self.is_message_root_body_incomplete(&w.id, Some(&msg));
                w
            })
            .collect();

        messages.sort_by(|a, b| a.received_at.cmp(&b.received_at).then_with(|| a.id.cmp(&b.id)));
        Ok((messages, has_more))
    }

    pub fn get_message_by_id(&self, message_id: &str) -> Result<Option<WireMessage>, CoreError> {
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref())?;
        let Some(mut msg) = self.get_message_raw(message_id) else {
            return Ok(None);
        };
        let att_map = self.load_attachments_for_messages(&[message_id.to_owned()]);
        if let Some(atts) = att_map.get(message_id)
            && !atts.is_empty()
            && let Some(obj) = msg.as_object_mut()
        {
            obj.insert("attachments".into(), Value::Array(atts.clone()));
        }
        let mut w = serialize_message(&msg, &idx);
        w.body_incomplete = self.is_message_root_body_incomplete(message_id, Some(&msg));
        Ok(Some(w))
    }

    pub fn get_message_raw(&self, message_id: &str) -> Option<Value> {
        let select_cols = self.message_select_columns();
        let sql = format!("SELECT {select_cols} FROM messages WHERE id = ?1");
        self.conn
            .query_row(&sql, [message_id], |r| Ok(self.hydrate_message_row(r)))
            .optional()
            .ok()?
    }

    pub fn find_message_id_by_sent_at(&self, conversation_id: &str, sent_at: u64) -> Option<String> {
        self.conn
            .query_row(
                "SELECT id FROM messages WHERE conversationId = ?1 AND sent_at = ?2 LIMIT 1",
                params![conversation_id, sent_at as i64],
                |r| r.get(0),
            )
            .optional()
            .ok()?
    }

    /// Deduplicate incoming/synced messages by `(conversationId, sent_at, author)` so two
    /// different group members sending in the exact same millisecond NEVER collide!
    pub fn find_message_id_by_convo_sender_and_sent_at(
        &self,
        conversation_id: &str,
        sent_at: u64,
        source_sid: Option<&str>,
        is_outgoing: bool,
    ) -> Option<String> {
        if is_outgoing {
            return self
                .conn
                .query_row(
                    "SELECT id FROM messages
                     WHERE conversationId = ?1 AND sent_at = ?2
                       AND COALESCE(type, json_extract(json, '$.type')) = 'outgoing'
                     LIMIT 1",
                    params![conversation_id, sent_at as i64],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;
        }
        if let Some(sid) = source_sid.filter(|s| !s.is_empty()) {
            let norm = normalize_service_id(sid);
            self.conn
                .query_row(
                    "SELECT id FROM messages
                     WHERE conversationId = ?1 AND sent_at = ?2
                       AND lower(COALESCE(sourceServiceId, json_extract(json, '$.sourceServiceId'), json_extract(json, '$.sourceUuid'), '')) = lower(?3)
                     LIMIT 1",
                    params![conversation_id, sent_at as i64, norm],
                    |r| r.get(0),
                )
                .optional()
                .ok()?
        } else {
            self.find_message_id_by_sent_at(conversation_id, sent_at)
        }
    }

    /// Resolve the target message for an incoming/synced `EditMessage` across ALL Signal-Desktop
    /// edit targeting paths (`sent_at`, `editMessageTimestamp`, `edited_messages.sentAt`, and
    /// `editHistory[].timestamp`) so 2nd, 3rd, and subsequent edits always resolve cleanly!
    pub fn find_message_id_for_edit_target(
        &self,
        conversation_id: &str,
        target_ts: u64,
        source_sid: Option<&str>,
        is_outgoing: bool,
    ) -> Option<String> {
        // 1. Direct match on original `sent_at` + author.
        if let Some(mid) =
            self.find_message_id_by_convo_sender_and_sent_at(conversation_id, target_ts, source_sid, is_outgoing)
        {
            return Some(mid);
        }
        let author_matches = |msg_type: Option<&str>, src_sid: Option<&str>| -> bool {
            if is_outgoing {
                msg_type == Some("outgoing")
            } else if let Some(expected) = source_sid.filter(|s| !s.is_empty()) {
                let norm = normalize_service_id(expected);
                src_sid.is_some_and(|s| normalize_service_id(s) == norm)
            } else {
                true
            }
        };
        // 2. Match latest revision timestamp (`json.editMessageTimestamp`) in this conversation.
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, COALESCE(type, json_extract(json, '$.type')),
                    COALESCE(sourceServiceId, json_extract(json, '$.sourceServiceId'), json_extract(json, '$.sourceUuid'))
             FROM messages
             WHERE conversationId = ?1 AND json_extract(json, '$.editMessageTimestamp') = ?2",
        ) && let Ok(rows) = stmt.query_map(params![conversation_id, target_ts as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        }) {
            for (id, mtype, src) in rows.flatten() {
                if author_matches(mtype.as_deref(), src.as_deref()) {
                    return Some(id);
                }
            }
        }
        // 3. Match Signal-Desktop's `edited_messages` index table if present.
        if table_exists(&self.conn, "edited_messages")
            && let Ok(mut stmt) = self.conn.prepare(
                "SELECT m.id, COALESCE(m.type, json_extract(m.json, '$.type')),
                        COALESCE(m.sourceServiceId, json_extract(m.json, '$.sourceServiceId'), json_extract(m.json, '$.sourceUuid'))
                 FROM edited_messages em
                 INNER JOIN messages m ON m.id = em.messageId
                 WHERE m.conversationId = ?1 AND em.sentAt = ?2",
            )
            && let Ok(rows) = stmt.query_map(params![conversation_id, target_ts as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
        {
            for (id, mtype, src) in rows.flatten() {
                if author_matches(mtype.as_deref(), src.as_deref()) {
                    return Some(id);
                }
            }
        }
        // 4. Fallback scan of recent edited rows in this conversation (`editHistory[].timestamp`).
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, json FROM messages
             WHERE conversationId = ?1 AND json_extract(json, '$.editHistory') IS NOT NULL
             ORDER BY received_at DESC LIMIT 200",
        ) && let Ok(rows) = stmt.query_map([conversation_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for (id, raw) in rows.flatten() {
                let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                let mtype = val.get("type").and_then(Value::as_str);
                let src = val
                    .get("sourceServiceId")
                    .or_else(|| val.get("sourceUuid"))
                    .and_then(Value::as_str);
                if !author_matches(mtype, src) {
                    continue;
                }
                if val
                    .get("editHistory")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|e| e.get("timestamp").and_then(Value::as_u64) == Some(target_ts))
                    })
                {
                    return Some(id);
                }
            }
        }
        None
    }

    /// Insert a revision pointer row into Signal-Desktop's `edited_messages` table (if present)
    /// using post-migration-82 `conversationId` (or legacy `fromId` on older schemas) so
    /// Signal-Desktop's revision-timestamp and unread-edit queries resolve Aizu-applied edits!
    pub fn record_edited_message_row(
        &self,
        message_id: &str,
        conversation_id: &str,
        sent_at: u64,
        read_status: i64,
    ) -> Result<(), CoreError> {
        if self.read_only || sent_at == 0 || !table_exists(&self.conn, "edited_messages") {
            return Ok(());
        }
        let exists: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM edited_messages WHERE messageId = ?1 AND sentAt = ?2 LIMIT 1",
                params![message_id, sent_at as i64],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| core_err(format!("query edited_messages: {e}")))?
            .is_some();
        if !exists {
            let cols = table_columns(&self.conn, "edited_messages");
            if cols.contains("conversationId") {
                self.conn
                    .execute(
                        "INSERT INTO edited_messages (conversationId, messageId, sentAt, readStatus) VALUES (?1, ?2, ?3, ?4)",
                        params![conversation_id, message_id, sent_at as i64, read_status],
                    )
                    .map_err(|e| core_err(format!("insert edited_messages(conversationId): {e}")))?;
            } else if cols.contains("fromId") {
                self.conn
                    .execute(
                        "INSERT INTO edited_messages (fromId, messageId, sentAt, readStatus) VALUES (?1, ?2, ?3, ?4)",
                        params![conversation_id, message_id, sent_at as i64, read_status],
                    )
                    .map_err(|e| core_err(format!("insert edited_messages(fromId): {e}")))?;
            }
        }
        Ok(())
    }

    /// Shift `message_attachments.editHistoryIndex` up by +1 for all history rows at or after
    /// `min_index` (`>= 0`, preserving Desktop's `ROOT_MESSAGE_ATTACHMENT_EDIT_HISTORY_INDEX = -1`
    /// and any newer history rows `< min_index` when inserting an out-of-order middle revision!).
    pub fn shift_edit_history_attachment_indices_from(
        &self,
        message_id: &str,
        min_index: i64,
    ) -> Result<(), CoreError> {
        if self.read_only || !table_exists(&self.conn, "message_attachments") {
            return Ok(());
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !cols.contains("editHistoryIndex") {
            return Ok(());
        }
        let min_idx = min_index.max(0);
        // Two-phase negative flip avoids PRIMARY KEY (messageId, editHistoryIndex, ...) collisions.
        self.conn
            .execute(
                "UPDATE message_attachments
                 SET editHistoryIndex = -(editHistoryIndex + 2)
                 WHERE messageId = ?1 AND editHistoryIndex >= ?2",
                params![message_id, min_idx],
            )
            .map_err(|e| core_err(format!("shift editHistoryIndex phase1: {e}")))?;
        self.conn
            .execute(
                "UPDATE message_attachments
                 SET editHistoryIndex = (-editHistoryIndex) - 1
                 WHERE messageId = ?1 AND editHistoryIndex <= -2",
                [message_id],
            )
            .map_err(|e| core_err(format!("shift editHistoryIndex phase2: {e}")))?;
        Ok(())
    }

    /// Shift all `message_attachments.editHistoryIndex >= 0` up by +1 when prepending a new latest
    /// revision to `editHistory`.
    pub fn shift_edit_history_attachment_indices(&self, message_id: &str) -> Result<(), CoreError> {
        self.shift_edit_history_attachment_indices_from(message_id, 0)
    }

    /// Return `(digest_b64, transit_cdn_key)` for normalized root (`editHistoryIndex = -1`) link
    /// preview attachment at `order_in_message` so `apply_edit_to_existing_message` matches
    /// Desktop's `cacheAttachmentBySignature` (`handleEditMessage.preload.ts:161-187`) even when
    /// Desktop stripped `preview.image` from `messages.json`!
    pub fn root_preview_attachment_signature(
        &self,
        message_id: &str,
        order_in_message: usize,
    ) -> Option<(Option<String>, Option<String>)> {
        if !table_exists(&self.conn, "message_attachments") {
            return None;
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex")
            && cols.contains("attachmentType")
            && cols.contains("orderInMessage"))
        {
            return None;
        }
        let has_dig = cols.contains("digest");
        let has_cdn = cols.contains("transitCdnKey");
        let dig_expr = if has_dig { "digest" } else { "NULL" };
        let cdn_expr = if has_cdn { "transitCdnKey" } else { "NULL" };
        let sql = format!(
            "SELECT {dig_expr}, {cdn_expr} FROM message_attachments
             WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'preview' AND orderInMessage = ?2
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![message_id, order_in_message as i64], |r| {
                let dig = match r.get_ref(0)? {
                    rusqlite::types::ValueRef::Text(b) => {
                        std::str::from_utf8(b).ok().filter(|s| !s.is_empty()).map(ToOwned::to_owned)
                    }
                    rusqlite::types::ValueRef::Blob(b) if !b.is_empty() => Some(B64.encode(b)),
                    _ => None,
                };
                let cdn = r
                    .get::<_, Option<String>>(1)?
                    .filter(|s| !s.is_empty());
                Ok((dig, cdn))
            })
            .optional()
            .ok()
            .flatten()
    }

    /// Maintain normalized `message_attachments` link-preview rows across message edits:
    /// - On the FIRST edit (`is_first_edit`), copy the original root (`editHistoryIndex = -1`)
    ///   preview thumbnail rows to `editHistoryIndex = 1` (the original revision's new index in
    ///   `editHistory = [edited (0), original (1)]`) so Desktop preserves the original revision's
    ///   thumbnail in history!
    /// - When `!keep_root_preview` (preview URL changed or removed), clear stale root `-1`
    ///   preview rows so Desktop never hydrates URL A's old thumbnail onto URL B (`hydration.std.ts:306`).
    /// - When `keep_root_preview` (same-URL edit), retain the downloaded root `-1` thumbnail!
    pub fn prepare_edit_preview_attachments(
        &self,
        message_id: &str,
        is_first_edit: bool,
        keep_root_preview: bool,
    ) -> Result<(), CoreError> {
        if self.read_only || !table_exists(&self.conn, "message_attachments") {
            return Ok(());
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return Ok(());
        }
        if is_first_edit {
            let mut col_names: Vec<String> = cols.into_iter().collect();
            col_names.sort();
            let select_exprs: Vec<String> = col_names
                .iter()
                .map(|c| {
                    if c == "editHistoryIndex" {
                        "1".to_owned()
                    } else {
                        c.clone()
                    }
                })
                .collect();
            let copy_sql = format!(
                "INSERT OR IGNORE INTO message_attachments ({})
                 SELECT {} FROM message_attachments
                 WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'preview'",
                col_names.join(", "),
                select_exprs.join(", "),
            );
            self.conn
                .execute(&copy_sql, [message_id])
                .map_err(|e| core_err(format!("preserve original edit preview attachments: {e}")))?;
        }
        if !keep_root_preview {
            self.conn
                .execute(
                    "DELETE FROM message_attachments
                     WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'preview'",
                    [message_id],
                )
                .map_err(|e| core_err(format!("clear root preview attachments: {e}")))?;
        }
        Ok(())
    }

    /// Load ALL normalized Signal-Desktop `long-message` (`bodyAttachment`) rows for `message_id`
    /// keyed by `editHistoryIndex` (`-1` = root, `0..N` = `editHistory[idx]`) so deferred hydration
    /// still finds pending pointers even after Signal-Desktop strips `bodyAttachment` from JSON!
    pub fn load_all_long_message_attachments_json(&self, message_id: &str) -> HashMap<i64, Value> {
        let mut out = HashMap::new();
        if !self.has_message_attachments || !table_exists(&self.conn, "message_attachments") {
            return out;
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return out;
        }
        let cdn_key_col = if cols.contains("transitCdnKey") {
            "transitCdnKey"
        } else {
            "NULL"
        };
        let cdn_num_col = if cols.contains("transitCdnNumber") {
            "transitCdnNumber"
        } else {
            "NULL"
        };
        let path_col = if cols.contains("path") { "path" } else { "NULL" };
        let cdn_id_col = if cols.contains("cdnId") { "cdnId" } else { "NULL" };
        let local_key_col = if cols.contains("localKey") {
            "localKey"
        } else {
            "NULL"
        };
        let version_col = if cols.contains("version") {
            "version"
        } else {
            "NULL"
        };
        let local_backup_col = if cols.contains("localBackupPath") {
            "localBackupPath"
        } else {
            "NULL"
        };
        let unfetchable_filter = if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            let sig_expr = long_message_att_sig_sql(&cols, "message_attachments");
            format!(
                " AND NOT EXISTS (
                    SELECT 1 FROM aizu_unfetchable_long_messages u
                    WHERE u.message_id = message_attachments.messageId
                      AND u.att_sig = ({sig_expr})
                )"
            )
        } else {
            String::new()
        };
        let sql = format!(
            "SELECT editHistoryIndex, contentType, size, key, digest, pending, {cdn_key_col}, {cdn_num_col}, {path_col}, {cdn_id_col}, {local_key_col}, {version_col}, {local_backup_col}
             FROM message_attachments
             WHERE messageId = ?1 AND attachmentType = 'long-message'{unfetchable_filter}
             ORDER BY editHistoryIndex ASC, orderInMessage ASC"
        );
        if let Ok(mut stmt) = self.conn.prepare(&sql)
            && let Ok(rows) = stmt.query_map([message_id], |r| {
                let idx: i64 = r.get(0)?;
                let ct: Option<String> = r.get(1)?;
                let size: Option<i64> = r.get(2)?;
                let key: Option<String> = r.get(3)?;
                let digest: Option<String> = r.get(4)?;
                let pending: Option<i64> = r.get(5)?;
                let cdn_key: Option<String> = r.get(6)?;
                let cdn_num: Option<i64> = r.get(7)?;
                let path: Option<String> = r.get(8)?;
                let cdn_id: Option<String> = r.get(9)?;
                let local_key: Option<String> = r.get(10)?;
                let version: Option<i64> = r.get(11)?;
                let local_backup_path: Option<String> = r.get(12)?;
                // Desktop queues undownloaded `long-message` rows BEFORE `AttachmentDownloadManager`
                // sets `pending = 1`, so treat any row with empty `path` and a CDN key/id as pending!
                let is_undownloaded = pending.unwrap_or(0) != 0
                    || (path.as_deref().unwrap_or("").is_empty()
                        && (cdn_key.as_deref().is_some_and(|k| !k.is_empty())
                            || cdn_id.as_deref().is_some_and(|k| !k.is_empty())));
                Ok((
                    idx,
                    json!({
                        "contentType": ct.unwrap_or_else(|| "text/x-signal-plain".into()),
                        "size": size.map(|s| s.max(0) as u64),
                        "key": key,
                        "digest": digest,
                        "cdnKey": cdn_key,
                        "cdnId": cdn_id,
                        "cdnNumber": cdn_num.map(|n| n.max(0) as u32).unwrap_or(0),
                        "path": path,
                        "localKey": local_key,
                        "version": version.map(|v| v.max(0) as u32),
                        "localBackupPath": local_backup_path,
                        "pending": is_undownloaded,
                    }),
                ))
            })
        {
            for (idx, val) in rows.flatten() {
                out.entry(idx).or_insert(val);
            }
        }
        out
    }

    /// Resolve a normalized `message_attachments` `long-message` row at `edit_history_index`
    /// (`-1` for root, `>= 0` for `editHistory[idx]`):
    /// - When `hydrated == true` (full text was downloaded and committed into `messages.json`),
    ///   delete the normalized `long-message` row cleanly (matching Desktop).
    /// - When `hydrated == false` (transit CDN permanently failed, e.g. HTTP 404), check whether
    ///   Desktop's row carries a remote/local Backup recovery locator (`plaintextHash` + `key`/`localKey`,
    ///   `backupMediaName`, `backupCdnNumber`, or `localBackupPath`, R20 H8). If so, PRESERVE
    ///   Desktop's `message_attachments` row untouched for handoff and record it in
    ///   `aizu_unfetchable_long_messages` so Aizu stops retrying the dead transit pointer!
    pub fn clear_long_message_attachment_row(
        &self,
        message_id: &str,
        edit_history_index: i64,
        hydrated: bool,
        owner_aci: &str,
    ) {
        if self.read_only
            || !self.has_message_attachments
            || !table_exists(&self.conn, "message_attachments")
        {
            return;
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return;
        }
        let sig_expr = long_message_att_sig_sql(&cols, "message_attachments");
        if !hydrated {
            let mut backup_preds: Vec<&str> = Vec::new();
            if cols.contains("backupMediaName") {
                backup_preds.push("COALESCE(backupMediaName, '') != ''");
            }
            if cols.contains("backupCdnNumber") {
                backup_preds.push("backupCdnNumber IS NOT NULL");
            }
            if cols.contains("localBackupPath") {
                backup_preds.push("COALESCE(localBackupPath, '') != ''");
            }
            if cols.contains("plaintextHash") && cols.contains("key") {
                backup_preds.push("(COALESCE(plaintextHash, '') != '' AND COALESCE(key, '') != '')");
            }
            if cols.contains("plaintextHash") && cols.contains("localKey") {
                backup_preds.push("(COALESCE(plaintextHash, '') != '' AND COALESCE(localKey, '') != '')");
            }
            if !backup_preds.is_empty() {
                let check_sql = format!(
                    "SELECT ({sig_expr}) FROM message_attachments
                     WHERE messageId = ?1 AND editHistoryIndex = ?2 AND attachmentType = 'long-message'
                       AND ({})",
                    backup_preds.join(" OR ")
                );
                let backup_sigs: Vec<String> = self
                    .conn
                    .prepare(&check_sql)
                    .ok()
                    .and_then(|mut stmt| {
                        stmt.query_map(params![message_id, edit_history_index], |r| {
                            r.get::<_, String>(0)
                        })
                        .ok()
                        .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                if !backup_sigs.is_empty() {
                    if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
                        let owner_norm = normalize_service_id(owner_aci);
                        for sig in backup_sigs {
                            let _ = self.conn.execute(
                                "INSERT OR IGNORE INTO aizu_unfetchable_long_messages
                                 (message_id, att_sig, owner_aci)
                                 VALUES (?1, ?2, ?3)",
                                params![message_id, &sig, &owner_norm],
                            );
                        }
                    }
                    return;
                }
            }
        }
        let existing_sigs: Vec<String> = if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            let sig_q = format!(
                "SELECT ({sig_expr}) FROM message_attachments
                 WHERE messageId = ?1 AND editHistoryIndex = ?2 AND attachmentType = 'long-message'"
            );
            self.conn
                .prepare(&sig_q)
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map(params![message_id, edit_history_index], |r| r.get::<_, String>(0))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = self.conn.execute(
            "DELETE FROM message_attachments
             WHERE messageId = ?1 AND editHistoryIndex = ?2 AND attachmentType = 'long-message'",
            params![message_id, edit_history_index],
        );
        if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            for sig in existing_sigs {
                let _ = self.conn.execute(
                    "DELETE FROM aizu_unfetchable_long_messages
                     WHERE message_id = ?1 AND att_sig = ?2",
                    params![message_id, &sig],
                );
            }
            if edit_history_index == -1 {
                if hydrated {
                    let _ = self.conn.execute(
                        "DELETE FROM aizu_unfetchable_long_messages
                         WHERE message_id = ?1 AND att_sig = '__root_truncated__'",
                        [message_id],
                    );
                } else {
                    // Record that this message's root `long-message` transit pointer failed
                    // permanently without a backup locator so `forward_message` refuses to
                    // silently forward its truncated inline prefix (Round 22 M5)!
                    let _ = self.conn.execute(
                        "INSERT OR IGNORE INTO aizu_unfetchable_long_messages
                         (message_id, att_sig, owner_aci)
                         VALUES (?1, '__root_truncated__', ?2)",
                        params![message_id, normalize_service_id(owner_aci)],
                    );
                }
            }
        }
    }

    /// Returns true if a message's root `long-message` row previously failed permanently without a
    /// backup locator (leaving only a truncated inline prefix in `messages.body`, Round 22 M5).
    pub fn is_root_long_message_truncated(&self, message_id: &str) -> bool {
        if !table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            return false;
        }
        self.conn
            .query_row(
                "SELECT 1 FROM aizu_unfetchable_long_messages
                 WHERE message_id = ?1 AND att_sig = '__root_truncated__' LIMIT 1",
                [message_id],
                |_| Ok(()),
            )
            .is_ok()
    }

    /// Explicitly mark a message's current root revision as permanently truncated (Round 23 M1).
    pub fn mark_root_long_message_truncated(&self, message_id: &str, owner_aci: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            return;
        }
        let _ = self.conn.execute(
            "INSERT OR IGNORE INTO aizu_unfetchable_long_messages
             (message_id, att_sig, owner_aci)
             VALUES (?1, '__root_truncated__', ?2)",
            params![message_id, normalize_service_id(owner_aci)],
        );
    }

    /// Clear `__root_truncated__` when a newer complete edit replaces the root revision (Round 23 M2).
    pub fn clear_root_long_message_truncated(&self, message_id: &str) {
        if self.read_only || !table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            return;
        }
        let _ = self.conn.execute(
            "DELETE FROM aizu_unfetchable_long_messages
             WHERE message_id = ?1 AND att_sig = '__root_truncated__'",
            [message_id],
        );
    }

    /// Returns true if the message's current root text is still an incomplete/truncated long-message
    /// prefix (pending download or permanently unfetchable) so Edit MUST NOT open or overwrite it
    /// (Round 23 H4).
    pub fn is_message_root_body_incomplete(&self, message_id: &str, msg_opt: Option<&Value>) -> bool {
        if self.is_root_long_message_truncated(message_id) {
            return true;
        }
        let loaded_msg;
        let msg = match msg_opt {
            Some(m) => Some(m),
            None => {
                loaded_msg = self.get_message_raw(message_id);
                loaded_msg.as_ref()
            }
        };
        if let Some(ba) = msg.and_then(|m| m.get("bodyAttachment")).filter(|v| v.is_object()) {
            let pending = ba.get("pending").and_then(Value::as_bool) == Some(true);
            let perm_fail = ba.get("aizuPermanentFailure").and_then(Value::as_bool) == Some(true);
            let has_path = ba
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let has_cdn = ba
                .get("cdnKey")
                .or_else(|| ba.get("transitCdnKey"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                || ba
                    .get("cdnId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                || ba.get("id").and_then(Value::as_u64).is_some_and(|id| id > 0);
            if pending || perm_fail || (!has_path && has_cdn && ba.get("pending").is_none()) {
                return true;
            }
        }
        if let Some((ba, unfetchable)) = self.load_root_long_message_attachment_for_forward(message_id) {
            let pending = ba.get("pending").and_then(Value::as_bool) == Some(true);
            let has_path = ba
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let has_backup = ba
                .get("localBackupPath")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let has_cdn = ba
                .get("cdnKey")
                .or_else(|| ba.get("transitCdnKey"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                || ba
                    .get("cdnId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
            if unfetchable || pending || (!has_path && !has_backup && has_cdn) {
                return true;
            }
        }
        false
    }

    /// Load a normalized Signal-Desktop root `long-message` (`bodyAttachment`) row from
    /// `message_attachments` (which Desktop strips from `messages.json` per `Server.node.ts:2792`
    /// and hydrates back at `hydration.std.ts:289`) as JSON so edits preserve the original pointer!
    pub fn load_root_long_message_attachment_json(&self, message_id: &str) -> Option<Value> {
        self.load_all_long_message_attachments_json(message_id)
            .remove(&-1)
    }

    /// Load the normalized root `long-message` row WITHOUT excluding `aizu_unfetchable_long_messages`,
    /// returning `(json, is_marked_unfetchable)` so `forward_message` can still recover full text
    /// from `path`/`localBackupPath` or reject forwarding an unhydrated truncated prefix (R21 M8)!
    pub fn load_root_long_message_attachment_for_forward(
        &self,
        message_id: &str,
    ) -> Option<(Value, bool)> {
        if !self.has_message_attachments || !table_exists(&self.conn, "message_attachments") {
            return None;
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return None;
        }
        let col_or_null = |name: &'static str| -> &'static str {
            if cols.contains(name) { name } else { "NULL" }
        };
        let unfetchable_expr = if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            let sig_expr = long_message_att_sig_sql(&cols, "message_attachments");
            format!(
                "EXISTS (SELECT 1 FROM aizu_unfetchable_long_messages u WHERE u.message_id = message_attachments.messageId AND u.att_sig = ({sig_expr}))"
            )
        } else {
            "0".to_owned()
        };
        let sql = format!(
            "SELECT contentType, size, key, digest, pending, {cdn_key}, {cdn_num}, {path}, {cdn_id}, {local_key}, {version}, {local_backup}, ({unfetchable_expr})
             FROM message_attachments
             WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'long-message'
             ORDER BY orderInMessage ASC
             LIMIT 1",
            cdn_key = col_or_null("transitCdnKey"),
            cdn_num = col_or_null("transitCdnNumber"),
            path = col_or_null("path"),
            cdn_id = col_or_null("cdnId"),
            local_key = col_or_null("localKey"),
            version = col_or_null("version"),
            local_backup = col_or_null("localBackupPath"),
        );
        self.conn
            .query_row(&sql, [message_id], |r| {
                let ct: Option<String> = r.get(0)?;
                let size: Option<i64> = r.get(1)?;
                let key: Option<String> = r.get(2)?;
                let digest: Option<String> = r.get(3)?;
                let pending: Option<i64> = r.get(4)?;
                let cdn_key: Option<String> = r.get(5)?;
                let cdn_num: Option<i64> = r.get(6)?;
                let path: Option<String> = r.get(7)?;
                let cdn_id: Option<String> = r.get(8)?;
                let local_key: Option<String> = r.get(9)?;
                let version: Option<i64> = r.get(10)?;
                let local_backup_path: Option<String> = r.get(11)?;
                let unfetchable: i64 = r.get(12)?;
                Ok((
                    json!({
                        "contentType": ct.unwrap_or_else(|| "text/x-signal-plain".into()),
                        "size": size.map(|s| s.max(0) as u64),
                        "key": key,
                        "digest": digest,
                        "cdnKey": cdn_key,
                        "cdnId": cdn_id,
                        "cdnNumber": cdn_num.map(|n| n.max(0) as u32).unwrap_or(0),
                        "path": path,
                        "localKey": local_key,
                        "version": version.map(|v| v.max(0) as u32),
                        "localBackupPath": local_backup_path,
                        "pending": pending.unwrap_or(0) != 0,
                    }),
                    unfetchable != 0,
                ))
            })
            .optional()
            .ok()
            .flatten()
    }

    /// Maintain normalized `message_attachments` `long-message` rows across edits (matching
    /// Signal-Desktop `Server.node.ts:2792` + `hydration.std.ts:289`):
    /// - On the first edit (`is_first_edit`), copy any root `-1` `long-message` row to
    ///   `editHistoryIndex = 1` (the original revision's new index in `editHistory`).
    /// - Always delete the stale root `-1` `long-message` row when a newer edit replaces root so
    ///   Signal-Desktop never hydrates the original revision's `bodyAttachment` onto a short edit!
    pub fn prepare_edit_long_message_attachments(
        &self,
        message_id: &str,
        is_first_edit: bool,
    ) -> Result<(), CoreError> {
        if self.read_only || !table_exists(&self.conn, "message_attachments") {
            return Ok(());
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return Ok(());
        }
        if is_first_edit {
            let mut col_names: Vec<String> = cols.into_iter().collect();
            col_names.sort();
            let select_exprs: Vec<String> = col_names
                .iter()
                .map(|c| {
                    if c == "editHistoryIndex" {
                        "1".to_owned()
                    } else {
                        c.clone()
                    }
                })
                .collect();
            let copy_sql = format!(
                "INSERT OR IGNORE INTO message_attachments ({})
                 SELECT {} FROM message_attachments
                 WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'long-message'",
                col_names.join(", "),
                select_exprs.join(", "),
            );
            self.conn
                .execute(&copy_sql, [message_id])
                .map_err(|e| core_err(format!("preserve original edit long-message attachment: {e}")))?;
        }
        self.conn
            .execute(
                "DELETE FROM message_attachments
                 WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'long-message'",
                [message_id],
            )
            .map_err(|e| core_err(format!("clear root long-message attachment: {e}")))?;
        Ok(())
    }

    /// Erase a message's contents strictly using Signal-Desktop's allowlist (`ts/types/Message.std.ts`),
    /// stripping body, attachments, quotes, previews, editHistory, stickers, bodyRanges, and legacy
    /// `messageTimer`, clearing ALL `message_attachments` rows, and then safely unlinking any
    /// unreferenced attachment blobs.
    pub fn erase_message_contents(
        &self,
        message_id: &str,
        preserve_reactions: bool,
        extra_attrs: &[(&str, Value)],
    ) -> Result<Option<WireMessage>, CoreError> {
        let Some((updated, paths)) =
            self.erase_message_contents_sql_only(message_id, preserve_reactions, extra_attrs)?
        else {
            return Ok(None);
        };
        self.unlink_erased_message_files(&paths, message_id);
        Ok(Some(updated))
    }

    /// Perform ONLY the SQLite portion of `erase_message_contents` and return `(updated_msg, paths)`
    /// WITHOUT touching the filesystem — so multi-step savepoints (such as Delete for Everyone,
    /// Round 21 C2) NEVER unlink encrypted attachment blobs before the savepoint commits!
    pub fn erase_message_contents_sql_only(
        &self,
        message_id: &str,
        preserve_reactions: bool,
        extra_attrs: &[(&str, Value)],
    ) -> Result<Option<(WireMessage, HashSet<String>)>, CoreError> {
        const PRESERVE_KEYS: &[&str] = &[
            "id",
            "timestamp",
            "conversationId",
            "type",
            "sent_at",
            "received_at",
            "received_at_ms",
            "canReplyToStory",
            "deletedForEveryone",
            "deletedForEveryoneByAdminAci",
            "deletedForEveryoneFailed",
            "deletedForEveryoneSendStatus",
            "deletedForEveryoneTimestamp",
            "editMessageReceivedAt",
            "editMessageReceivedAtMs",
            "editMessageTimestamp",
            "errors",
            "expirationStartTimestamp",
            "expireTimer",
            "isErased",
            "isTapToViewInvalid",
            "isViewOnce",
            "readAt",
            "readStatus",
            "requiredProtocolVersion",
            "schemaMigrationAttempts",
            "schemaVersion",
            "seenStatus",
            "sendStateByConversationId",
            "serverGuid",
            "serverTimestamp",
            "source",
            "sourceDevice",
            "sourceServiceId",
            "sourceUuid",
            "storyId",
            "synced",
            "sent",
            "sent_to",
            "unidentifiedDeliveries",
        ];
        let Some(orig) = self.get_message_raw(message_id) else {
            return Ok(None);
        };
        let paths = self.collect_message_attachment_paths(&orig);
        let mut next = serde_json::Map::new();
        if let Some(orig_obj) = orig.as_object() {
            for &k in PRESERVE_KEYS {
                if let Some(v) = orig_obj.get(k) {
                    next.insert(k.to_owned(), v.clone());
                }
            }
            if preserve_reactions
                && let Some(r) = orig_obj.get("reactions")
            {
                next.insert("reactions".into(), r.clone());
            }
        }
        next.insert("isErased".into(), json!(true));
        for (k, v) in extra_attrs {
            next.insert((*k).to_owned(), v.clone());
        }
        let updated = self.update_message_json(message_id, &Value::Object(next), true)?;
        // Delete Signal-Desktop persistent resend payload so erased content can never be resent.
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE message_id = ?1",
            [message_id],
        );
        self.delete_send_log_for_message(message_id);
        // Refresh cached sidebar preview if this erased row is the conversation's latest visible
        // preview-eligible message (matching Desktop `shouldAffectPreview = 1`, Round 23 H6!).
        if let Some(cid) = orig.get("conversationId").and_then(Value::as_str) {
            let latest_sql = format!(
                "SELECT id FROM messages
                 WHERE conversationId = ?1
                   AND {SHOULD_AFFECT_PREVIEW_SQL}
                 ORDER BY received_at DESC, rowid DESC LIMIT 1"
            );
            let latest_id: Option<String> = self
                .conn
                .query_row(&latest_sql, [cid], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
            if latest_id.as_deref() == Some(message_id)
                && let Some(mut convo) = self.get_conversation_raw(cid)
                && let Some(obj) = convo.as_object_mut()
            {
                obj.insert("lastMessage".into(), Value::String(String::new()));
                obj.remove("lastMessageBodyRanges");
                let _ = self.upsert_conversation_raw(cid, &convo);
            }
        }
        Ok(Some((updated, paths)))
    }

    /// Unlink attachment blobs & temp media returned by `erase_message_contents_sql_only` AFTER the
    /// enclosing SQLite transaction/savepoint has committed cleanly (Round 21 C2).
    pub fn unlink_erased_message_files(&self, paths: &HashSet<String>, message_id: &str) {
        self.unlink_safe_attachment_paths(paths, message_id);
        self.unlink_temp_media_for_message(message_id);
    }

    fn delete_send_log_for_message(&self, message_id: &str) {
        if self.read_only || message_id.is_empty() {
            return;
        }
        // Always purge any queued linked-device sync transcripts for expired, erased, or deleted
        // messages so disappearing-message content never lingers in `aizu_pending_sync_transcripts`!
        if table_exists(&self.conn, "aizu_pending_sync_transcripts") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_pending_sync_transcripts WHERE message_id = ?1",
                [message_id],
            );
        }
        if table_exists(&self.conn, "aizu_pending_body_attachments") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_pending_body_attachments WHERE message_id = ?1",
                [message_id],
            );
        }
        if table_exists(&self.conn, "aizu_unfetchable_long_messages") {
            let _ = self.conn.execute(
                "DELETE FROM aizu_unfetchable_long_messages WHERE message_id = ?1",
                [message_id],
            );
        }
        if table_exists(&self.conn, "sendLogMessageIds") {
            if table_exists(&self.conn, "aizu_send_log_resends") {
                let _ = self.conn.execute(
                    "DELETE FROM aizu_send_log_resends WHERE payload_id IN (
                        SELECT payloadId FROM sendLogMessageIds WHERE messageId = ?1
                     )",
                    [message_id],
                );
            }
            if table_exists(&self.conn, "sendLogPayloads") {
                let _ = self.conn.execute(
                    "DELETE FROM sendLogPayloads WHERE id IN (
                        SELECT payloadId FROM sendLogMessageIds WHERE messageId = ?1
                     )",
                    [message_id],
                );
            }
            let _ = self.conn.execute(
                "DELETE FROM sendLogMessageIds WHERE messageId = ?1",
                [message_id],
            );
        }
    }

    pub fn find_outgoing_message_id_by_sent_at(&self, sent_at: u64) -> Option<(String, String)> {
        self.find_outgoing_messages_by_sent_at(sent_at).into_iter().next()
    }

    /// Return ALL outgoing `(message_id, conversation_id)` rows matching `sent_at`, using strictly
    /// indexable queries (`messages.sent_at = ?` via `messages_receipt`/`messages_sent_at` and
    /// `edited_messages.sentAt = ?` via `edited_messages_sent_at`) so group receipts never full-scan!
    pub fn find_outgoing_messages_by_sent_at(&self, sent_at: u64) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, conversationId FROM messages
             WHERE sent_at = ?1
               AND COALESCE(type, json_extract(json, '$.type')) = 'outgoing'",
        ) && let Ok(rows) = stmt.query_map(params![sent_at as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for (mid, cid) in rows.flatten() {
                if seen.insert(mid.clone()) {
                    out.push((mid, cid));
                }
            }
        }
        if table_exists(&self.conn, "edited_messages")
            && let Ok(mut stmt) = self.conn.prepare(
                "SELECT m.id, m.conversationId FROM edited_messages em
                 INNER JOIN messages m ON m.id = em.messageId
                 WHERE em.sentAt = ?1 AND COALESCE(m.type, json_extract(m.json, '$.type')) = 'outgoing'",
            )
            && let Ok(rows) = stmt.query_map(params![sent_at as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
        {
            for (mid, cid) in rows.flatten() {
                if seen.insert(mid.clone()) {
                    out.push((mid, cid));
                }
            }
        }
        out
    }

    /// Check whether `sender_sid` is a valid recipient of outgoing message `msg` in `cid`
    /// (for 1:1 DMs, the peer's serviceId; for groups, listed in `sent_to`, `aizuRetryAudience`,
    /// `sendStateByConversationId`, or current group `membersV2` / `members`).
    pub fn outgoing_message_includes_recipient(&self, cid: &str, msg: &Value, sender_sid: &str) -> bool {
        let norm = normalize_service_id(sender_sid);
        let sender_cid = self.find_conversation_id_by_service_id(&norm);
        if let Some(convo) = self.get_conversation_raw(cid) {
            let is_group = convo.get("type").and_then(Value::as_str) == Some("group");
            if !is_group {
                if let Some(peer) = convo
                    .get("serviceId")
                    .or_else(|| convo.get("aci"))
                    .and_then(Value::as_str)
                    && normalize_service_id(peer) == norm
                {
                    return true;
                }
                if sender_cid.as_deref() == Some(cid) {
                    return true;
                }
                return false;
            }
            // Group conversation: check message send state / sent_to / audience OR current group membership.
            if msg
                .get("sent_to")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|s| normalize_service_id(s) == norm)
                })
            {
                return true;
            }
            if msg
                .get("aizuRetryAudience")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|s| normalize_service_id(s) == norm)
                })
            {
                return true;
            }
            if let Some(ss) = msg.get("sendStateByConversationId").and_then(Value::as_object) {
                if ss.contains_key(&norm) || sender_cid.as_deref().is_some_and(|k| ss.contains_key(k)) {
                    return true;
                }
            }
            if convo
                .get("membersV2")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|m| {
                        m.get("aci")
                            .or_else(|| m.get("serviceId"))
                            .and_then(Value::as_str)
                            .is_some_and(|s| normalize_service_id(s) == norm)
                    })
                })
            {
                return true;
            }
            if convo
                .get("members")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|s| normalize_service_id(s) == norm)
                })
            {
                return true;
            }
        }
        false
    }

    /// Apply a delivery (`receipt_type = 0`), read (`1`), or viewed (`2`) receipt from `sender_sid`
    /// for specific `receipt_sent_at` revision timestamp to outgoing message `msg_id`, matching
    /// Signal-Desktop (`MessageReceipts.preload.ts:460-533`):
    /// - Updates the matching `editHistory` revision entry's `sendStateByConversationId`.
    /// - Updates the root `delivered_to` / `read_by` / `viewed_by` / `sendStateByConversationId`
    ///   ONLY when `receipt_sent_at` matches the latest revision (`editMessageTimestamp`, or
    ///   `sent_at` when unedited), so a delayed read receipt for revision 1 NEVER marks revision 2
    ///   as `Read`!
    pub fn apply_delivery_or_read_receipt(
        &self,
        msg_id: &str,
        sender_sid: &str,
        receipt_sent_at: u64,
        receipt_type: i32,
        now: u64,
    ) -> Result<Option<WireMessage>, CoreError> {
        let Some(mut msg) = self.get_message_raw(msg_id) else {
            return Ok(None);
        };
        let norm = normalize_service_id(sender_sid);
        let sender_cid = self.find_conversation_id_by_service_id(&norm);
        let Some(obj) = msg.as_object_mut() else {
            return Ok(None);
        };
        let mut changed = false;

        let msg_sent_at = obj
            .get("sent_at")
            .or_else(|| obj.get("timestamp"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let edit_ts = obj
            .get("editMessageTimestamp")
            .and_then(Value::as_u64)
            .filter(|&t| t > 0);
        let targets_root = match edit_ts {
            Some(ets) => receipt_sent_at == 0 || receipt_sent_at == ets,
            None => receipt_sent_at == 0 || receipt_sent_at == msg_sent_at,
        };
        let status_label = match receipt_type {
            2 => "Viewed",
            1 => "Read",
            _ => "Delivered",
        };

        let update_send_states = |send_states: &mut serde_json::Map<String, Value>| -> bool {
            let target_key = sender_cid
                .as_deref()
                .filter(|k| send_states.contains_key(*k))
                .or_else(|| send_states.contains_key(&norm).then_some(norm.as_str()))
                .map(ToOwned::to_owned);
            if let Some(key) = target_key {
                if let Some(eobj) = send_states.get_mut(&key).and_then(Value::as_object_mut) {
                    let cur = eobj.get("status").and_then(Value::as_str).unwrap_or("");
                    let next_status = match receipt_type {
                        2 => (cur != "Viewed").then_some("Viewed"),
                        1 => (cur != "Read" && cur != "Viewed").then_some("Read"),
                        _ => (cur != "Delivered" && cur != "Read" && cur != "Viewed")
                            .then_some("Delivered"),
                    };
                    if let Some(st) = next_status {
                        eobj.insert("status".into(), json!(st));
                        eobj.insert("updatedAt".into(), json!(now));
                        eobj.remove("error");
                        return true;
                    }
                }
            } else {
                // Match Desktop `getNewSendStateByConversationId` (`MessageReceipts.preload.ts:463`):
                // populate the recipient's send state if missing so Viewed/Read/Delivered never drops.
                let key = sender_cid.clone().unwrap_or_else(|| norm.clone());
                send_states.insert(key, json!({ "status": status_label, "updatedAt": now }));
                return true;
            }
            false
        };

        // Update matching revision inside `editHistory` (matches Desktop `MessageReceipts.preload.ts:500`).
        if receipt_sent_at > 0
            && let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut)
        {
            for rev in hist.iter_mut() {
                if rev.get("timestamp").and_then(Value::as_u64) != Some(receipt_sent_at) {
                    continue;
                }
                if let Some(rev_obj) = rev.as_object_mut() {
                    if let Some(rev_states) = rev_obj
                        .get_mut("sendStateByConversationId")
                        .and_then(Value::as_object_mut)
                    {
                        if update_send_states(rev_states) {
                            changed = true;
                        }
                    } else if let Some(key) = sender_cid.as_deref().or(Some(norm.as_str())) {
                        rev_obj.insert(
                            "sendStateByConversationId".into(),
                            json!({ key: { "status": status_label, "updatedAt": now } }),
                        );
                        changed = true;
                    }
                }
            }
        }

        // Update ROOT arrays & `sendStateByConversationId` ONLY when receipt targets the latest revision!
        if targets_root {
            let mut delivered_to: Vec<String> = obj
                .get("delivered_to")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                .unwrap_or_default();
            if !delivered_to.iter().any(|x| normalize_service_id(x) == norm) {
                delivered_to.push(norm.clone());
                obj.insert("delivered_to".into(), json!(delivered_to));
                obj.insert("delivered".into(), json!(delivered_to.len()));
                changed = true;
            }
            if receipt_type == 1 || receipt_type == 2 {
                let mut read_by: Vec<String> = obj
                    .get("read_by")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                    .unwrap_or_default();
                if !read_by.iter().any(|x| normalize_service_id(x) == norm) {
                    read_by.push(norm.clone());
                    obj.insert("read_by".into(), json!(read_by));
                    changed = true;
                }
            }
            if receipt_type == 2 {
                let mut viewed_by: Vec<String> = obj
                    .get("viewed_by")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                    .unwrap_or_default();
                if !viewed_by.iter().any(|x| normalize_service_id(x) == norm) {
                    viewed_by.push(norm.clone());
                    obj.insert("viewed_by".into(), json!(viewed_by));
                    changed = true;
                }
            }
            if let Some(send_states) = obj
                .get_mut("sendStateByConversationId")
                .and_then(Value::as_object_mut)
            {
                if update_send_states(send_states) {
                    changed = true;
                }
            } else if let Some(key) = sender_cid.as_deref().or(Some(norm.as_str())) {
                obj.insert(
                    "sendStateByConversationId".into(),
                    json!({ key: { "status": status_label, "updatedAt": now } }),
                );
                changed = true;
            }
        }

        if !changed {
            return Ok(None);
        }
        Ok(Some(self.update_message_json(msg_id, &msg, false)?))
    }

    /// Merge a linked-device `SyncMessage::Sent` with `is_recipient_update == true` into an
    /// existing outgoing message row (matching Desktop `handleDataMessage.preload.ts:176-227`).
    /// For edits (`edit_ts = Some(ets)`), returns `Ok(None)` if this device does not yet have
    /// revision `ets` so the caller falls through to `handle_edit_message` and applies the edit body!
    /// For ordinary sends, returns `Ok(None)` when target is absent (e.g. locally deleted).
    pub fn merge_recipient_update_transcript(
        &self,
        cid: &str,
        sent_at: u64,
        edit_ts: Option<u64>,
        delivered_outcomes: &[(String, bool)],
        now: u64,
    ) -> Result<Option<WireMessage>, CoreError> {
        let existing_id = self
            .find_message_id_by_convo_sender_and_sent_at(cid, sent_at, None, true)
            .or_else(|| self.find_message_id_for_edit_target(cid, sent_at, None, true));
        let Some(existing_id) = existing_id else {
            return Ok(None);
        };
        let Some(mut msg) = self.get_message_raw(&existing_id) else {
            return Ok(None);
        };
        // Recognize both wrapped edit updates (`edit_ts == Some(ets)`) AND Desktop-compatible
        // unwrapped edit recipient-update transcripts (`edit_ts == None`, where `sent_at` matches
        // `editMessageTimestamp` or an `editHistory` revision timestamp via `edited_messages.sentAt`).
        let orig_msg_ts = msg
            .get("sent_at")
            .or_else(|| msg.get("timestamp"))
            .and_then(Value::as_u64);
        let effective_edit_ts = edit_ts.or_else(|| {
            if orig_msg_ts == Some(sent_at) {
                None
            } else if msg.get("editMessageTimestamp").and_then(Value::as_u64) == Some(sent_at)
                || msg
                    .get("editHistory")
                    .and_then(Value::as_array)
                    .is_some_and(|h| h.iter().any(|r| r.get("timestamp").and_then(Value::as_u64) == Some(sent_at)))
            {
                Some(sent_at)
            } else {
                None
            }
        });
        if let Some(ets) = effective_edit_ts {
            let has_rev = msg.get("editMessageTimestamp").and_then(Value::as_u64) == Some(ets)
                || msg
                    .get("editHistory")
                    .and_then(Value::as_array)
                    .is_some_and(|h| h.iter().any(|r| r.get("timestamp").and_then(Value::as_u64) == Some(ets)));
            if !has_rev {
                return Ok(None);
            }
        }
        if let Some(obj) = msg.as_object_mut() {
            let has_later_edit = obj
                .get("editMessageTimestamp")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0;
            // A delayed recipient update for the ORIGINAL message (`effective_edit_ts == None`) after the
            // message has already been edited (`has_later_edit`) belongs ONLY to the original
            // entry in `editHistory` — NEVER overwrite the latest edit's root `sendStateByConversationId`
            // or clear the latest edit's `errors`!
            let is_latest_rev = match effective_edit_ts {
                None => !has_later_edit,
                Some(ets) => obj.get("editMessageTimestamp").and_then(Value::as_u64) == Some(ets),
            };
            if !delivered_outcomes.is_empty() {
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
                    for (sid, is_unid) in delivered_outcomes {
                        let norm = normalize_service_id(sid);
                        if !sent_to.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                            sent_to.push(norm.clone());
                        }
                        if *is_unid && !unid.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                            unid.push(norm);
                        }
                    }
                    obj.insert("sent_to".into(), json!(sent_to));
                    if !unid.is_empty() {
                        obj.insert("unidentifiedDeliveries".into(), json!(unid));
                    }
                }
                // Match Desktop `handleDataMessage.preload.ts:196`: update existing entries AND
                // insert missing `"Sent"` entries so Desktop handoff never rejects receipts for
                // recipients first reached on a linked device's retry!
                let upsert_send_states = |states: &mut serde_json::Map<String, Value>| {
                    let mut delivered_keys: HashSet<String> = HashSet::new();
                    for (sid, _) in delivered_outcomes {
                        let norm = normalize_service_id(sid);
                        let rcid_opt = self.find_conversation_id_by_service_id(&norm);
                        let target_key = rcid_opt
                            .as_deref()
                            .filter(|k| states.contains_key(*k))
                            .or_else(|| states.contains_key(&norm).then_some(norm.as_str()))
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| rcid_opt.clone().unwrap_or_else(|| norm.clone()));
                        if let Some(rcid) = rcid_opt {
                            delivered_keys.insert(rcid);
                        }
                        delivered_keys.insert(norm);
                        let entry = states
                            .entry(target_key)
                            .or_insert_with(|| json!({ "status": "Sent", "updatedAt": now }));
                        if let Some(eobj) = entry.as_object_mut() {
                            let cur = eobj.get("status").and_then(Value::as_str).unwrap_or("");
                            if cur != "Delivered" && cur != "Read" && cur != "Viewed" {
                                eobj.insert("status".into(), json!("Sent"));
                                eobj.insert("updatedAt".into(), json!(now));
                                eobj.remove("error");
                            }
                        }
                    }
                    for (k, entry) in states.iter_mut() {
                        if delivered_keys.contains(k)
                            && let Some(eobj) = entry.as_object_mut()
                        {
                            let cur = eobj.get("status").and_then(Value::as_str).unwrap_or("");
                            if cur != "Delivered" && cur != "Read" && cur != "Viewed" {
                                eobj.insert("status".into(), json!("Sent"));
                                eobj.insert("updatedAt".into(), json!(now));
                                eobj.remove("error");
                            }
                        }
                    }
                };
                if is_latest_rev {
                    let mut send_states = obj
                        .get("sendStateByConversationId")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    upsert_send_states(&mut send_states);
                    if !send_states.is_empty() {
                        obj.insert("sendStateByConversationId".into(), Value::Object(send_states));
                    }
                }
                let hist_target_ts = effective_edit_ts.unwrap_or(sent_at);
                if let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut) {
                    for rev in hist.iter_mut() {
                        if rev.get("timestamp").and_then(Value::as_u64) == Some(hist_target_ts)
                            && let Some(robj) = rev.as_object_mut()
                        {
                            let mut rstates = robj
                                .get("sendStateByConversationId")
                                .and_then(Value::as_object)
                                .cloned()
                                .unwrap_or_default();
                            upsert_send_states(&mut rstates);
                            if !rstates.is_empty() {
                                robj.insert("sendStateByConversationId".into(), Value::Object(rstates));
                            }
                        }
                    }
                }
            }
            if is_latest_rev {
                obj.insert("synced".into(), json!(true));
                let has_remaining_failed = obj
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                    .is_some_and(|m| {
                        m.values().any(|v| {
                            matches!(v.get("status").and_then(Value::as_str), Some("Failed" | "Pending"))
                        })
                    });
                if !has_remaining_failed && !delivered_outcomes.is_empty() {
                    obj.insert("sent".into(), json!(true));
                    obj.remove("errors");
                }
            }
        }
        Ok(Some(self.update_message_json(&existing_id, &msg, false)?))
    }

    /// Persist `"synced": true` on an outgoing message ONLY after a `SyncMessage::Sent` transcript
    /// was actually delivered to our linked devices, so future retries know whether to set
    /// `is_recipient_update = true` (Desktop drops `is_recipient_update` when no initial transcript arrived).
    pub fn mark_message_synced(&self, id: &str) -> Result<(), CoreError> {
        let Some(mut msg) = self.get_message_raw(id) else {
            return Ok(());
        };
        if msg.get("synced").and_then(Value::as_bool) == Some(true) {
            return Ok(());
        }
        if let Some(obj) = msg.as_object_mut() {
            obj.insert("synced".into(), json!(true));
        }
        let _ = self.update_message_json(id, &msg, false)?;
        Ok(())
    }

    /// Update an existing message row **in place** without deleting/replacing the row.
    ///
    /// Critical on real Signal-Desktop databases where `PRAGMA foreign_keys = ON` and
    /// `message_attachments(messageId) REFERENCES messages(id) ON DELETE CASCADE`: using
    /// `INSERT OR REPLACE` would delete the row first and permanently wipe attachments,
    /// reset `readStatus`/`unread`, drop unknown columns, and shift `rowid` (desyncing FTS5).
    pub fn update_message_json(
        &self,
        id: &str,
        msg: &Value,
        clear_attachments: bool,
    ) -> Result<WireMessage, CoreError> {
        let raw_json = serde_json::to_string(msg).map_err(|e| core_err(e.to_string()))?;
        let body = msg.get("body").and_then(Value::as_str);
        let exp_start = msg.get("expirationStartTimestamp").and_then(Value::as_i64);
        let expire_timer = msg.get("expireTimer").and_then(Value::as_i64).unwrap_or(0);
        let expires_at = match exp_start {
            Some(s) if s > 0 && expire_timer > 0 => Some(s.saturating_add(expire_timer.saturating_mul(1000))),
            _ => None,
        };
        let is_view_once: i64 = if is_view_once_message_json(msg) { 1 } else { 0 };
        let is_erased: i64 = if msg.get("isErased").and_then(Value::as_bool).unwrap_or(false) {
            1
        } else {
            0
        };
        let has_errors: i64 = if msg
            .get("errors")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            1
        } else {
            0
        };

        let mut sets: Vec<String> = vec!["json = ?2".into(), "body = ?3".into()];
        let mut vals: Vec<rusqlite::types::Value> = vec![
            id.to_owned().into(),
            raw_json.into(),
            opt_str_val(body),
        ];
        if self.message_cols.contains("expirationStartTimestamp") {
            vals.push(opt_i64_val(exp_start));
            sets.push(format!("expirationStartTimestamp = ?{}", vals.len()));
        }
        if self.message_cols.contains("expires_at") {
            vals.push(opt_i64_val(expires_at));
            sets.push(format!("expires_at = ?{}", vals.len()));
        }
        if self.message_cols.contains("isViewOnce") {
            vals.push(is_view_once.into());
            sets.push(format!("isViewOnce = ?{}", vals.len()));
        }
        if self.message_cols.contains("isErased") && is_erased == 1 {
            vals.push(1i64.into());
            sets.push(format!("isErased = ?{}", vals.len()));
        }
        if self.message_cols.contains("hasErrors") {
            vals.push(has_errors.into());
            sets.push(format!("hasErrors = ?{}", vals.len()));
        }
        if clear_attachments {
            if self.message_cols.contains("hasAttachments") {
                sets.push("hasAttachments = 0".into());
            }
            if self.message_cols.contains("hasVisualMediaAttachments") {
                sets.push("hasVisualMediaAttachments = 0".into());
            }
            if self.message_cols.contains("hasFileAttachments") {
                sets.push("hasFileAttachments = 0".into());
            }
        }
        let sql = format!("UPDATE messages SET {} WHERE id = ?1", sets.join(", "));
        self.conn
            .execute(&sql, rusqlite::params_from_iter(vals.iter()))
            .map_err(|e| core_err(format!("update_message_json: {e}")))?;

        if clear_attachments && self.has_message_attachments {
            let _ = self.conn.execute(
                "DELETE FROM message_attachments WHERE messageId = ?1",
                [id],
            );
        }

        // Keep sidebar `lastMessage`, `lastMessageBodyRanges`, and `lastMessageStatus` in sync
        // whenever the conversation's latest preview-eligible message is updated (matching Desktop
        // `shouldAffectPreview = 1`, Round 22 H7 / Round 23 H6)!
        let self_cid = self.our_conversation_id();
        let self_aci = self.our_aci();
        if message_affects_preview_json(msg)
            && let Some(cid) = msg.get("conversationId").and_then(Value::as_str)
        {
            let latest_sql = format!(
                "SELECT id FROM messages
                 WHERE conversationId = ?1
                   AND {SHOULD_AFFECT_PREVIEW_SQL}
                 ORDER BY received_at DESC, rowid DESC LIMIT 1"
            );
            let latest_id: Option<String> = self
                .conn
                .query_row(&latest_sql, [cid], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
            if latest_id.as_deref() == Some(id)
                && let Some(mut convo) = self.get_conversation_raw(cid)
                && let Some(obj) = convo.as_object_mut()
            {
                let mut convo_changed = false;
                let (preview, preview_ranges) = if msg
                    .get("deletedForEveryone")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                {
                    (String::new(), None)
                } else if is_view_once_message_json(msg) {
                    ("View-once media".to_owned(), None)
                } else if let Some(b) = msg.get("body").and_then(Value::as_str)
                    && !b.is_empty()
                {
                    let br = msg
                        .get("bodyRanges")
                        .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                        .cloned();
                    (b.to_owned(), br)
                } else if msg.get("sticker").is_some_and(|v| !v.is_null()) {
                    ("Sticker".to_owned(), None)
                } else if msg
                    .get("contact")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                {
                    ("Contact".to_owned(), None)
                } else if !self.load_message_attachments_json(id, msg).is_empty() {
                    ("Attachment".to_owned(), None)
                } else {
                    (String::new(), None)
                };
                if obj.get("lastMessage").and_then(Value::as_str) != Some(preview.as_str()) {
                    obj.insert("lastMessage".into(), Value::String(preview));
                    convo_changed = true;
                }
                if obj.get("lastMessageBodyRanges") != preview_ranges.as_ref() {
                    if let Some(br) = preview_ranges {
                        obj.insert("lastMessageBodyRanges".into(), br);
                    } else {
                        obj.remove("lastMessageBodyRanges");
                    }
                    convo_changed = true;
                }
                if msg.get("type").and_then(Value::as_str) == Some("outgoing")
                    && let Some(new_status) = compute_message_status_for_self(
                        msg,
                        self_cid.as_deref(),
                        self_aci.as_deref(),
                    )
                {
                    let status_str = status_to_str(new_status);
                    if obj.get("lastMessageStatus").and_then(Value::as_str) != Some(status_str) {
                        obj.insert("lastMessageStatus".into(), Value::String(status_str.into()));
                        convo_changed = true;
                    }
                }
                if convo_changed {
                    let _ = self.upsert_conversation_raw(cid, &convo);
                }
            }
        }

        // Return freshly parsed WireMessage (preserving real `message_attachments` rows).
        self.get_message_by_id(id)?
            .ok_or_else(|| core_err(format!("update_message_json: message {id} disappeared")))
    }

    /// Merge send completion (`sent` or `errors`, plus `expirationStartTimestamp` on success)
    /// into the **latest** persisted DB row so concurrent delivery/read receipts are never clobbered.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_outgoing_message_send(
        &self,
        id: &str,
        sent_ok: bool,
        err_text: Option<&str>,
        delivered_outcomes: &[(String, bool)],
        live_eligible_sids: Option<&HashSet<String>>,
        expire_timer: u32,
        now: u64,
    ) -> Result<WireMessage, CoreError> {
        let mut msg = self
            .get_message_raw(id)
            .ok_or_else(|| core_err(format!("finalize_outgoing_message_send: missing {id}")))?;
        if let Some(obj) = msg.as_object_mut() {
            let mut sent_to: Vec<String> = obj
                .get("sent_to")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(normalize_service_id)
                        .collect()
                })
                .unwrap_or_default();
            if !delivered_outcomes.is_empty() {
                let mut unid: Vec<String> = obj
                    .get("unidentifiedDeliveries")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(normalize_service_id)
                            .collect()
                    })
                    .unwrap_or_default();
                for (sid, is_unid) in delivered_outcomes {
                    let norm = normalize_service_id(sid);
                    if !sent_to.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                        sent_to.push(norm.clone());
                    }
                    if *is_unid && !unid.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                        unid.push(norm);
                    }
                }
                obj.insert("sent_to".into(), json!(sent_to));
                if !unid.is_empty() {
                    obj.insert("unidentifiedDeliveries".into(), json!(unid));
                }
            }
            // Populate/update Signal-Desktop's canonical `sendStateByConversationId` for EVERY
            // recipient (both delivered -> Sent, undelivered audience -> Failed on error, and
            // pruning departed/blocked/unregistered Failed entries on retry even when
            // `delivered_outcomes` is empty!).
            let has_existing_map = obj
                .get("sendStateByConversationId")
                .and_then(Value::as_object)
                .is_some();
            if !delivered_outcomes.is_empty() || has_existing_map || !sent_ok {
                let mut delivered_keys: HashSet<String> = HashSet::new();
                let mut delivered_sids: HashSet<String> = HashSet::new();
                let mut send_states = obj
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (sid, _) in delivered_outcomes {
                    let norm = normalize_service_id(sid);
                    delivered_sids.insert(norm.clone());
                    let rcid_opt = self.find_conversation_id_by_service_id(&norm);
                    let target_key = rcid_opt
                        .as_deref()
                        .filter(|k| send_states.contains_key(*k))
                        .or_else(|| send_states.contains_key(&norm).then_some(norm.as_str()))
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| rcid_opt.clone().unwrap_or_else(|| norm.clone()));
                    if let Some(rcid) = rcid_opt {
                        delivered_keys.insert(rcid);
                    }
                    delivered_keys.insert(norm);
                    let entry = send_states
                        .entry(target_key)
                        .or_insert_with(|| json!({ "status": "Sent", "updatedAt": now }));
                    if let Some(eobj) = entry.as_object_mut() {
                        let cur = eobj.get("status").and_then(Value::as_str).unwrap_or("");
                        if cur != "Delivered" && cur != "Read" && cur != "Viewed" {
                            eobj.insert("status".into(), json!("Sent"));
                            eobj.insert("updatedAt".into(), json!(now));
                            eobj.remove("error");
                        }
                    }
                }
                for (k, entry) in send_states.iter_mut() {
                    if delivered_keys.contains(k)
                        && let Some(eobj) = entry.as_object_mut()
                    {
                        let cur = eobj.get("status").and_then(Value::as_str).unwrap_or("");
                        if cur != "Delivered" && cur != "Read" && cur != "Viewed" {
                            eobj.insert("status".into(), json!("Sent"));
                            eobj.insert("updatedAt".into(), json!(now));
                            eobj.remove("error");
                        }
                    }
                }
                // On retry, prune any `Failed`/`Pending` recipient who is no longer in
                // `live_eligible_sids` (e.g. left the group, was blocked, or unregistered) so a
                // departed group member never permanently wedges the message in `Error` status!
                if let Some(live_sids) = live_eligible_sids {
                    let departed_keys: Vec<String> = send_states
                        .iter()
                        .filter_map(|(k, v)| {
                            let status = v.get("status").and_then(Value::as_str).unwrap_or("");
                            if !matches!(status, "Failed" | "Pending") {
                                return None;
                            }
                            let resolved_sid = self
                                .get_conversation_raw(k)
                                .and_then(|rc| {
                                    rc.get("serviceId")
                                        .or_else(|| rc.get("aci"))
                                        .and_then(Value::as_str)
                                        .map(normalize_service_id)
                                })
                                .unwrap_or_else(|| normalize_service_id(k));
                            (!live_sids.contains(&resolved_sid)).then(|| k.clone())
                        })
                        .collect();
                    for dk in departed_keys {
                        send_states.remove(&dk);
                    }
                }
                if !sent_ok
                    && let Some(aud) = obj.get("aizuRetryAudience").and_then(Value::as_array)
                {
                    for sid in aud.iter().filter_map(Value::as_str) {
                        let norm = normalize_service_id(sid);
                        if delivered_sids.contains(&norm)
                            || sent_to.iter().any(|s| s.eq_ignore_ascii_case(&norm))
                            || live_eligible_sids.is_some_and(|live| !live.contains(&norm))
                        {
                            continue;
                        }
                        let rcid_opt = self.find_conversation_id_by_service_id(&norm);
                        let key = rcid_opt
                            .as_deref()
                            .filter(|k| send_states.contains_key(*k))
                            .or_else(|| send_states.contains_key(&norm).then_some(norm.as_str()))
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| rcid_opt.unwrap_or(norm));
                        let cur = send_states
                            .get(&key)
                            .and_then(|v| v.get("status"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !matches!(cur, "Sent" | "Delivered" | "Read" | "Viewed") {
                            send_states.insert(key, json!({ "status": "Failed", "updatedAt": now }));
                        }
                    }
                }
                if !send_states.is_empty() {
                    obj.insert("sendStateByConversationId".into(), Value::Object(send_states));
                } else if has_existing_map {
                    obj.remove("sendStateByConversationId");
                }
            }
            // Start disappearing timer on first successful delivery (even partial) and NEVER
            // overwrite an already-started `expirationStartTimestamp` on later retries!
            let already_started = obj
                .get("expirationStartTimestamp")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0;
            if expire_timer > 0 && !already_started && (sent_ok || !delivered_outcomes.is_empty()) {
                obj.insert("expirationStartTimestamp".into(), json!(now));
            }
            obj.remove("aizuPendingViewOnceSync");
            if sent_ok {
                obj.insert("sent".into(), json!(true));
                obj.remove("errors");
                obj.remove("aizuRetryAudience");
            } else {
                let text = err_text.unwrap_or("Message failed to send");
                obj.insert("sent".into(), json!(false));
                obj.insert("errors".into(), json!([{ "message": text }]));
            }
        }
        self.update_message_json(id, &msg, false)
    }

    /// Convert stale outgoing messages left in `MessageStatus::Sending` by a previous interrupted
    /// session (e.g., crash or kill mid-send) into retryable `Error` messages so they never remain
    /// permanently stuck with a clock icon. Queries only unsent outgoing rows, paginates, hydrates
    /// SQL columns, and leaves Signal-Desktop's own `sendStateByConversationId` queued rows alone.
    pub fn mark_interrupted_sending_messages_as_failed(&self, min_age_ms: u64) -> Result<usize, CoreError> {
        if self.read_only {
            return Ok(0);
        }
        // When `min_age_ms == 0` (process startup — zero active workers exist!), recover ALL
        // interrupted outgoing `Sending` rows regardless of timestamp so backward system clock
        // rollbacks can never strand future-stamped rows without a Retry button!
        let cutoff = if min_age_ms == 0 {
            i64::MAX
        } else {
            now_ms().saturating_sub(min_age_ms) as i64
        };
        let select_cols = self.message_select_columns();
        let sql = format!(
            "SELECT {select_cols} FROM messages \
             WHERE COALESCE(type, json_extract(json, '$.type')) = 'outgoing' \
               AND COALESCE(json_extract(json, '$.sent'), 0) = 0 \
               AND received_at IS NOT NULL AND received_at <= ?1 \
               AND (received_at < ?2 OR (received_at = ?2 AND id < ?3)) \
             ORDER BY received_at DESC, id DESC LIMIT 200"
        );
        let mut cursor_ts = i64::MAX;
        let mut cursor_id = String::from("\u{10ffff}");
        let mut recovered = 0usize;

        loop {
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(|e| core_err(format!("scan interrupted sending: {e}")))?;
            let batch: Vec<Value> = stmt
                .query_map(params![cutoff, cursor_ts, cursor_id], |r| Ok(self.hydrate_message_row(r)))
                .map_err(|e| core_err(format!("query interrupted sending: {e}")))?
                .flatten()
                .collect();
            drop(stmt);
            if batch.is_empty() {
                break;
            }
            for mut msg in batch {
                let id = msg.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                let ts = msg.get("received_at").and_then(Value::as_i64).unwrap_or(0);
                cursor_ts = ts;
                cursor_id = id.clone();
                if id.is_empty() {
                    continue;
                }
                let has_errors = msg
                    .get("errors")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let is_pending_vo_sync = msg
                    .get("aizuPendingViewOnceSync")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let has_desktop_pending_send_state = msg
                    .get("sendStateByConversationId")
                    .and_then(Value::as_object)
                    .is_some_and(|m| {
                        m.values()
                            .any(|v| v.get("status").and_then(Value::as_str) == Some("Pending"))
                    });
                // Also recover unerased outgoing view-once rows whose sync-only retry crashed
                // while awaiting linked-device delivery (Round 23 H3): their `sent_to` /
                // `sendStateByConversationId` already mark the peer `"Sent"`, so
                // `compute_message_status_for_self` would otherwise skip them and strand Retry!
                let is_interrupted_view_once_sync = is_view_once_message_json(&msg)
                    && !msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                    && !msg
                        .get("deletedForEveryone")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    && !msg.get("sent").and_then(Value::as_bool).unwrap_or(false)
                    && !has_errors
                    && (is_pending_vo_sync || !has_desktop_pending_send_state);
                let is_sending = compute_message_status_for_self(
                    &msg,
                    self.our_conversation_id().as_deref(),
                    self.our_aci().as_deref(),
                ) == Some(MessageStatus::Sending);
                if !is_sending && !is_interrupted_view_once_sync {
                    continue;
                }
                // Do not flag Signal-Desktop's own queued `sendStateByConversationId` pending rows
                // (unless Aizu explicitly marked this row with `aizuPendingViewOnceSync`).
                if !is_interrupted_view_once_sync
                    && msg
                        .get("sendStateByConversationId")
                        .and_then(Value::as_object)
                        .is_some_and(|m| !m.is_empty())
                {
                    continue;
                }
                if let Some(obj) = msg.as_object_mut() {
                    obj.remove("aizuPendingViewOnceSync");
                    let err_msg = if is_interrupted_view_once_sync {
                        "Delivered to recipient, but sync to linked devices was interrupted — click Retry to finish"
                    } else {
                        "Send was interrupted before completion — click Retry to resend"
                    };
                    obj.insert("errors".into(), json!([{ "message": err_msg }]));
                }
                if self.update_message_json(&id, &msg, false).is_ok() {
                    recovered += 1;
                }
            }
        }

        // Also recover ALL Aizu-initiated edits that crashed mid-delivery (`aizuPendingEdit: true`,
        // paginated with keyset cursor so >200 crashed edits all recover in a single launch,
        // leaving Signal-Desktop's own queued edits untouched!), converting remaining `"Pending"`
        // recipients to `"Failed"` so the user can immediately Retry the interrupted revision!
        let edit_sql = format!(
            "SELECT {select_cols} FROM messages \
             WHERE COALESCE(type, json_extract(json, '$.type')) = 'outgoing' \
               AND COALESCE(json_extract(json, '$.aizuPendingEdit'), 0) != 0 \
               AND id > ?1 \
             ORDER BY id ASC LIMIT 200"
        );
        let mut edit_cursor_id = String::new();
        loop {
            let pending_edits: Vec<Value> = match self.conn.prepare(&edit_sql) {
                Ok(mut stmt) => stmt
                    .query_map([&edit_cursor_id], |r| Ok(self.hydrate_message_row(r)))
                    .ok()
                    .map(|it| it.flatten().collect())
                    .unwrap_or_default(),
                Err(_) => break,
            };
            if pending_edits.is_empty() {
                break;
            }
            for mut msg in pending_edits {
                let id = msg.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                if id.is_empty() {
                    continue;
                }
                edit_cursor_id = id.clone();
                let edit_ts = msg.get("editMessageTimestamp").and_then(Value::as_u64);
                let flip_pending = |states: &mut serde_json::Map<String, Value>| {
                    for v in states.values_mut() {
                        if v.get("status").and_then(Value::as_str) == Some("Pending")
                            && let Some(sobj) = v.as_object_mut()
                        {
                            sobj.insert("status".into(), json!("Failed"));
                        }
                    }
                };
                if let Some(obj) = msg.as_object_mut() {
                    obj.remove("aizuPendingEdit");
                    if let Some(states) = obj
                        .get_mut("sendStateByConversationId")
                        .and_then(Value::as_object_mut)
                    {
                        flip_pending(states);
                    }
                    if let Some(ets) = edit_ts
                        && let Some(hist) = obj.get_mut("editHistory").and_then(Value::as_array_mut)
                    {
                        for rev in hist.iter_mut() {
                            if rev.get("timestamp").and_then(Value::as_u64) == Some(ets)
                                && let Some(rstates) = rev
                                    .get_mut("sendStateByConversationId")
                                    .and_then(Value::as_object_mut)
                            {
                                flip_pending(rstates);
                            }
                        }
                    }
                    obj.insert(
                        "errors".into(),
                        json!([{ "message": "Edit was interrupted before completion — click Retry to resend" }]),
                    );
                }
                if self.update_message_json(&id, &msg, false).is_ok() {
                    recovered += 1;
                }
            }
        }
        Ok(recovered)
    }

    /// Insert a new message in Signal-Desktop's `messages` (and `message_attachments`)
    /// and update the parent conversation's preview & `active_at`.
    pub fn save_message(&self, msg: &Value, bump_unread: bool) -> Result<WireMessage, CoreError> {
        let id = msg
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("save_message: missing id".into()))?;
        let cid = msg
            .get("conversationId")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("save_message: missing conversationId".into()))?;
        let raw_json = serde_json::to_string(msg).map_err(|e| core_err(e.to_string()))?;

        let body = msg.get("body").and_then(Value::as_str);
        let msg_type = msg.get("type").and_then(Value::as_str);
        let sent_at = msg.get("sent_at").or_else(|| msg.get("timestamp")).and_then(Value::as_i64);
        let received_at = msg.get("received_at").and_then(Value::as_i64).or(sent_at);
        let received_at_ms = msg.get("received_at_ms").and_then(Value::as_i64).or(received_at);
        let timestamp = msg.get("timestamp").and_then(Value::as_i64).or(sent_at);
        let source = msg.get("source").and_then(Value::as_str);
        let source_sid = msg.get("sourceServiceId").and_then(Value::as_str);
        let source_dev = msg.get("sourceDevice").and_then(Value::as_i64);
        let expire_timer = msg.get("expireTimer").and_then(Value::as_i64);
        let exp_start = msg.get("expirationStartTimestamp").and_then(Value::as_i64);
        let server_ts = msg.get("serverTimestamp").and_then(Value::as_i64);
        let server_guid = msg.get("serverGuid").and_then(Value::as_str);
        let read_status: i64 = if bump_unread { 1 } else { 0 };
        // Match Signal-Desktop `MessageSeenStatus`: NotApplicable = 0, Unseen = 1, Seen = 2.
        let seen_status: i64 = if bump_unread {
            1
        } else if msg_type == Some("incoming") {
            2
        } else {
            0
        };
        let atts = msg.get("attachments").and_then(Value::as_array);
        let has_atts: i64 = if atts.is_some_and(|a| !a.is_empty()) { 1 } else { 0 };
        let has_visual: i64 = if atts.is_some_and(|a| {
            a.iter().any(|x| {
                let ct = x.get("contentType").and_then(Value::as_str).unwrap_or("");
                ct.starts_with("image/") || ct.starts_with("video/")
            })
        }) {
            1
        } else {
            0
        };
        let has_file: i64 = if has_atts == 1 && has_visual == 0 { 1 } else { 0 };

        let is_view_once: i64 = if is_view_once_message_json(msg) { 1 } else { 0 };
        let has_errors: i64 = if msg
            .get("errors")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            1
        } else {
            0
        };
        let expires_at = match (exp_start, expire_timer) {
            (Some(s), Some(t)) if s > 0 && t > 0 => Some(s.saturating_add(t.saturating_mul(1000))),
            _ => None,
        };

        // Build dynamic INSERT OR REPLACE using only columns that exist on this DB.
        let candidates: Vec<(&str, rusqlite::types::Value)> = vec![
            ("id", id.to_owned().into()),
            ("json", raw_json.into()),
            ("body", opt_str_val(body)),
            ("conversationId", cid.to_owned().into()),
            ("type", opt_str_val(msg_type)),
            ("sent_at", opt_i64_val(sent_at)),
            ("received_at", opt_i64_val(received_at)),
            ("received_at_ms", opt_i64_val(received_at_ms)),
            ("timestamp", opt_i64_val(timestamp)),
            ("source", opt_str_val(source)),
            ("sourceServiceId", opt_str_val(source_sid)),
            ("sourceDevice", opt_i64_val(source_dev)),
            ("expireTimer", opt_i64_val(expire_timer)),
            ("expirationStartTimestamp", opt_i64_val(exp_start)),
            ("expires_at", opt_i64_val(expires_at)),
            ("isViewOnce", is_view_once.into()),
            ("hasErrors", has_errors.into()),
            ("serverTimestamp", opt_i64_val(server_ts)),
            ("serverGuid", opt_str_val(server_guid)),
            ("readStatus", read_status.into()),
            ("seenStatus", seen_status.into()),
            ("unread", if bump_unread { 1i64.into() } else { rusqlite::types::Value::Null }),
            ("hasAttachments", has_atts.into()),
            ("hasVisualMediaAttachments", has_visual.into()),
            ("hasFileAttachments", has_file.into()),
            ("schemaVersion", 10i64.into()),
        ];

        let mut col_names = Vec::new();
        let mut col_vals: Vec<rusqlite::types::Value> = Vec::new();
        for (name, v) in candidates {
            if self.message_cols.contains(name) {
                col_names.push(name);
                col_vals.push(v);
            }
        }
        let placeholders: Vec<String> = (1..=col_names.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "INSERT OR REPLACE INTO messages ({}) VALUES ({})",
            col_names.join(", "),
            placeholders.join(", ")
        );
        self.conn
            .execute(&sql, rusqlite::params_from_iter(col_vals.iter()))
            .map_err(|e| core_err(format!("save_message: {e}")))?;

        // Sync message_attachments rows (including Desktop gallery columns `messageType`,
        // `receivedAt`, `receivedAtMs`, `isViewOnce`) if the table exists.
        self.sync_message_attachments(id, cid, msg);

        // Update parent conversation summary (skip bumping `active_at` or blanking `lastMessage`
        // for preview-excluded system notices matching Desktop `shouldAffectPreview = 1`, R23 H6).
        if message_affects_preview_json(msg)
            && let Some(mut convo) = self.get_conversation_raw(cid)
            && let Some(obj) = convo.as_object_mut()
        {
            let ts = received_at.or(sent_at).unwrap_or_else(|| now_ms() as i64);
            let prev_active = obj.get("active_at").and_then(Value::as_i64).unwrap_or(0);
            if ts >= prev_active {
                obj.insert("active_at".into(), json!(ts));
                obj.insert("timestamp".into(), json!(ts));
                let (preview, preview_ranges) = if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
                    || msg.get("isErased").and_then(Value::as_bool).unwrap_or(false)
                {
                    (String::new(), None)
                } else if is_view_once_message_json(msg) {
                    ("View-once media".to_owned(), None)
                } else if let Some(b) = body
                    && !b.is_empty()
                {
                    let br = msg
                        .get("bodyRanges")
                        .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                        .cloned();
                    (b.to_owned(), br)
                } else if msg.get("sticker").is_some_and(|v| !v.is_null()) {
                    ("Sticker".to_owned(), None)
                } else if msg
                    .get("contact")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                {
                    ("Contact".to_owned(), None)
                } else if has_atts == 1 {
                    ("Attachment".to_owned(), None)
                } else {
                    (String::new(), None)
                };
                obj.insert("lastMessage".into(), Value::String(preview));
                if let Some(br) = preview_ranges {
                    obj.insert("lastMessageBodyRanges".into(), br);
                } else {
                    obj.remove("lastMessageBodyRanges");
                }
                if msg_type == Some("outgoing") {
                    obj.insert("lastMessageAuthor".into(), Value::String("You".into()));
                    if let Some(st) = compute_message_status_for_self(
                        msg,
                        self.our_conversation_id().as_deref(),
                        self.our_aci().as_deref(),
                    ) {
                        obj.insert("lastMessageStatus".into(), Value::String(status_to_str(st).into()));
                    }
                } else {
                    obj.remove("lastMessageStatus");
                    if let Some(sid) = source_sid {
                        let our_aci = self.our_aci();
                        if let Ok(idx) = ConvoIndex::load(&self.conn, our_aci.as_deref())
                            && let Some(sender_c) = idx.lookup(sid)
                        {
                            obj.insert(
                                "lastMessageAuthor".into(),
                                Value::String(resolve_conversation_title(sender_c)),
                            );
                        }
                    }
                }
            }
            if bump_unread {
                let prev = obj.get("unreadCount").and_then(Value::as_u64).unwrap_or(0);
                obj.insert("unreadCount".into(), json!(prev + 1));
            }
            let _ = self.upsert_conversation_raw(cid, &convo);
        }

        self.get_message_by_id(id)?
            .ok_or_else(|| core_err(format!("saved message missing: {id}")))
    }

    /// Upsert normalized `message_attachments` rows for `msg`, dynamically populating
    /// Signal-Desktop's gallery columns (`messageType`, `receivedAt`, `receivedAtMs`, `isViewOnce`)
    /// as well as CDN pointers (`transitCdnKey`, `transitCdnNumber`, `key`, `digest`).
    pub fn sync_message_attachments(&self, id: &str, cid: &str, msg: &Value) {
        if self.read_only || !self.has_message_attachments {
            return;
        }
        let Some(arr) = msg.get("attachments").and_then(Value::as_array) else {
            return;
        };
        let sent_at = msg
            .get("sent_at")
            .or_else(|| msg.get("timestamp"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let received_at = msg
            .get("received_at")
            .and_then(Value::as_i64)
            .unwrap_or(sent_at);
        let received_at_ms = msg
            .get("received_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(received_at);
        let msg_type = msg.get("type").and_then(Value::as_str);
        let is_view_once: i64 = if is_view_once_message_json(msg) { 1 } else { 0 };

        let _ = self.conn.execute(
            "DELETE FROM message_attachments WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'attachment'",
            [id],
        );
        for (idx_i, att) in arr.iter().enumerate() {
            let candidates: Vec<(&str, rusqlite::types::Value)> = vec![
                ("messageId", id.to_owned().into()),
                ("editHistoryIndex", (-1i64).into()),
                ("attachmentType", "attachment".to_owned().into()),
                ("orderInMessage", (idx_i as i64).into()),
                ("conversationId", cid.to_owned().into()),
                ("sentAt", sent_at.into()),
                // Always write a non-negative integer to `message_attachments.size` (`INTEGER NOT NULL`
                // and Desktop `AttachmentDownloadManager` rejects negative sizes with `AttachmentSizeError`!).
                // Absent wire sizes remain `null` in `messages.json` so `get_all_attachment_records`
                // still distinguishes explicit `Some(0)` from absent `None` cleanly.
                (
                    "size",
                    att.get("size")
                        .and_then(Value::as_i64)
                        .filter(|&s| s >= 0)
                        .unwrap_or(0)
                        .into(),
                ),
                (
                    "contentType",
                    att.get("contentType")
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream")
                        .to_owned()
                        .into(),
                ),
                ("path", opt_str_val(att.get("path").and_then(Value::as_str))),
                (
                    "plaintextHash",
                    opt_str_val(att.get("plaintextHash").and_then(Value::as_str)),
                ),
                ("localKey", opt_str_val(att.get("localKey").and_then(Value::as_str))),
                ("caption", opt_str_val(att.get("caption").and_then(Value::as_str))),
                ("fileName", opt_str_val(att.get("fileName").and_then(Value::as_str))),
                ("blurHash", opt_str_val(att.get("blurHash").and_then(Value::as_str))),
                ("height", opt_i64_val(att.get("height").and_then(Value::as_i64))),
                ("width", opt_i64_val(att.get("width").and_then(Value::as_i64))),
                ("digest", opt_str_val(att.get("digest").and_then(Value::as_str))),
                ("key", opt_str_val(att.get("key").and_then(Value::as_str))),
                ("version", opt_i64_val(att.get("version").and_then(Value::as_i64))),
                (
                    "transitCdnKey",
                    opt_str_val(
                        att.get("cdnKey")
                            .or_else(|| att.get("transitCdnKey"))
                            .and_then(Value::as_str),
                    ),
                ),
                (
                    "transitCdnNumber",
                    opt_i64_val(
                        att.get("cdnNumber")
                            .or_else(|| att.get("transitCdnNumber"))
                            .and_then(Value::as_i64),
                    ),
                ),
                ("messageType", opt_str_val(msg_type)),
                ("receivedAt", received_at.into()),
                ("receivedAtMs", received_at_ms.into()),
                ("isViewOnce", is_view_once.into()),
                ("flags", opt_i64_val(att.get("flags").and_then(Value::as_i64))),
            ];
            let mut cols = Vec::with_capacity(candidates.len());
            let mut vals = Vec::with_capacity(candidates.len());
            for (name, val) in candidates {
                if self.attachment_cols.contains(name) {
                    cols.push(name);
                    vals.push(val);
                }
            }
            if cols.is_empty() {
                continue;
            }
            let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
            let sql = format!(
                "INSERT OR REPLACE INTO message_attachments ({}) VALUES ({})",
                cols.join(", "),
                placeholders.join(", ")
            );
            let _ = self
                .conn
                .execute(&sql, rusqlite::params_from_iter(vals.iter()));
        }
    }

    pub fn delete_message_local(&self, message_id: &str) -> Result<Option<String>, CoreError> {
        let cid: Option<String> = self
            .conn
            .query_row("SELECT conversationId FROM messages WHERE id = ?1", [message_id], |r| r.get(0))
            .optional()
            .map_err(|e| core_err(e.to_string()))?;
        let paths = self
            .get_message_raw(message_id)
            .map(|raw| self.collect_message_attachment_paths(&raw))
            .unwrap_or_default();
        let _ = self.conn.execute(
            "DELETE FROM aizu_pending_sync_transcripts WHERE message_id = ?1",
            [message_id],
        );
        self.delete_send_log_for_message(message_id);
        self.conn
            .execute("DELETE FROM messages WHERE id = ?1", [message_id])
            .map_err(|e| core_err(format!("delete_message: {e}")))?;
        if let Some(ref c) = cid {
            self.refresh_conversation_last_message(c);
        }
        self.unlink_safe_attachment_paths(&paths, message_id);
        self.unlink_temp_media_for_message(message_id);
        Ok(cid)
    }

    pub fn search_messages(
        &self,
        query: &str,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WireSearchResult>, CoreError> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let limit = limit.clamp(1, 150);
        let our_aci = self.our_aci();
        let idx = ConvoIndex::load(&self.conn, our_aci.as_deref())?;

        // Prefer FTS5 if available, otherwise fall back cleanly to LIKE.
        fn map_search_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, String, String)> {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }

        let mut rows: Vec<(String, String, String)> = Vec::new();
        let mut used_fts = false;
        if self.has_messages_fts {
            let fts_query = q
                .split_whitespace()
                .map(|w| format!("\"{}\"*", w.replace('"', "")))
                .collect::<Vec<_>>()
                .join(" ");
            let sql = if conversation_id.is_some() {
                "SELECT m.id, m.conversationId, COALESCE(m.body, '')
                 FROM messages_fts f
                 JOIN messages m ON m.rowid = f.rowid
                 WHERE messages_fts MATCH ?1 AND m.conversationId = ?2
                 ORDER BY m.received_at DESC LIMIT ?3"
            } else {
                "SELECT m.id, m.conversationId, COALESCE(m.body, '')
                 FROM messages_fts f
                 JOIN messages m ON m.rowid = f.rowid
                 WHERE messages_fts MATCH ?1
                 ORDER BY m.received_at DESC LIMIT ?2"
            };
            if let Ok(mut stmt) = self.conn.prepare(sql) {
                let mapped = if let Some(cid) = conversation_id {
                    stmt.query_map(params![fts_query, cid, limit as i64], map_search_row)
                } else {
                    stmt.query_map(params![fts_query, limit as i64], map_search_row)
                };
                if let Ok(iter) = mapped {
                    rows = iter.flatten().collect();
                    used_fts = true;
                }
            }
        }

        if !used_fts {
            let like = format!("%{q}%");
            let sql = if conversation_id.is_some() {
                "SELECT id, conversationId, COALESCE(body, '')
                 FROM messages WHERE body LIKE ?1 AND conversationId = ?2
                 ORDER BY received_at DESC LIMIT ?3"
            } else {
                "SELECT id, conversationId, COALESCE(body, '')
                 FROM messages WHERE body LIKE ?1
                 ORDER BY received_at DESC LIMIT ?2"
            };
            let mut stmt = self
                .conn
                .prepare(sql)
                .map_err(|e| core_err(format!("prepare search LIKE: {e}")))?;
            let iter = if let Some(cid) = conversation_id {
                stmt.query_map(params![like, cid, limit as i64], map_search_row)
            } else {
                stmt.query_map(params![like, limit as i64], map_search_row)
            }
            .map_err(|e| core_err(format!("exec search LIKE: {e}")))?;
            rows = iter.flatten().collect();
        }

        let mut results = Vec::with_capacity(rows.len());
        let now = now_ms();
        for (message_id, cid, snippet) in rows {
            if let Some(raw) = self.get_message_raw(&message_id)
                && is_message_expired_json(&raw, now)
            {
                continue;
            }
            let Ok(Some(message)) = self.get_message_by_id(&message_id) else {
                continue;
            };
            // Match Signal-Desktop `MessageSearchResult.dom.tsx:177` (Round 22 H8): redact
            // spoiler spans (`■■■■`) and expand `@mentions` in search snippets so search results
            // NEVER expose hidden spoiler text without an explicit reveal action!
            let safe_snippet = if message.body_ranges.is_empty() {
                snippet
            } else {
                crate::rich_text::format_notification_body(&message.body, &message.body_ranges)
            };
            let title = idx
                .by_id
                .get(&cid)
                .map(resolve_conversation_title)
                .unwrap_or_else(|| "Conversation".into());
            results.push(WireSearchResult {
                message,
                conversation_title: title,
                snippet: safe_snippet,
            });
        }
        Ok(results)
    }

    pub fn get_conversation_media(
        &self,
        conversation_id: &str,
        kind: &str,
        limit: usize,
    ) -> Result<Vec<MediaGalleryItem>, CoreError> {
        let (msgs, _) = self.get_messages(conversation_id, None, 200)?;
        let mut items = Vec::new();
        for msg in msgs.into_iter().rev() {
            if kind == "links" {
                for lp in msg.link_previews {
                    items.push(MediaGalleryItem {
                        message_id: msg.id.clone(),
                        timestamp: msg.timestamp,
                        author_name: msg.author_name.clone(),
                        attachment: None,
                        link: Some(lp),
                    });
                }
            } else {
                for att in msg.attachments {
                    let is_media = att.content_type.starts_with("image/") || att.content_type.starts_with("video/");
                    if (kind == "media" && is_media) || (kind == "documents" && !is_media) {
                        items.push(MediaGalleryItem {
                            message_id: msg.id.clone(),
                            timestamp: msg.timestamp,
                            author_name: msg.author_name.clone(),
                            attachment: Some(att),
                            link: None,
                        });
                    }
                }
            }
            if items.len() >= limit {
                break;
            }
        }
        Ok(items)
    }

    /// Hydrate attachment JSON objects for a message, preferring Signal-Desktop's normalized
    /// `message_attachments` table (when present) and falling back to legacy inline `msg["attachments"]`.
    pub fn load_message_attachments_json(&self, message_id: &str, msg: &Value) -> Vec<Value> {
        let att_map = self.load_attachments_for_messages(&[message_id.to_owned()]);
        match att_map.get(message_id) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => msg
                .get("attachments")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Verify a message still exists, is not deleted/erased/view-once, and has not expired
    /// (used under `db.lock()` right before publishing downloaded incoming media to disk!).
    pub fn is_message_alive_for_media(&self, message_id: &str, now: u64) -> bool {
        let Some(raw) = self.get_message_raw(message_id) else {
            return false;
        };
        if raw.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
            || raw.get("isErased").and_then(Value::as_bool).unwrap_or(false)
            || is_view_once_message_json(&raw)
            || is_message_expired_json(&raw, now)
        {
            return false;
        }
        true
    }

    /// Verify an outgoing message is still eligible for initial transmission or retry:
    /// exists, not deleted for everyone, not erased, and not expired — while ALLOWING unerased
    /// outgoing view-once messages (whose attachment stays intact until delivery succeeds, R20 M3)!
    pub fn is_outgoing_message_alive_for_send(&self, message_id: &str, now: u64) -> bool {
        let Some(raw) = self.get_message_raw(message_id) else {
            return false;
        };
        if raw.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
            || raw.get("isErased").and_then(Value::as_bool).unwrap_or(false)
            || is_message_expired_json(&raw, now)
        {
            return false;
        }
        true
    }

    /// Evaluate Signal-Desktop's `isConversationAccepted` predicate (`ts/util/isConversationAccepted.preload.ts`)
    /// for gating Sealed Sender delivery receipts on groups and direct chats.
    pub fn is_conversation_accepted_for_receipt(&self, conversation_id: &str, our_aci: &str) -> bool {
        let Some(raw) = self.get_conversation_raw(conversation_id) else {
            return false;
        };
        if raw.get("removalStage").is_some_and(|v| !v.is_null())
            || raw.get("left").and_then(Value::as_bool).unwrap_or(false)
            || raw.get("terminated").and_then(Value::as_bool).unwrap_or(false)
            || raw.get("isBlocked").and_then(Value::as_bool).unwrap_or(false)
        {
            return false;
        }
        // Match Signal-Desktop `ts/util/isInSystemContacts.std.ts:4-19` +
        // `ts/util/isConversationAccepted.preload.ts:95`: system address-book contacts are trusted!
        let is_in_system_contacts = |c: &Value| -> bool {
            let direct = matches!(
                c.get("type").and_then(Value::as_str),
                Some("private" | "direct")
            );
            direct
                && (c.get("name").and_then(Value::as_str).is_some()
                    || c.get("systemGivenName")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    || c.get("systemFamilyName")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty()))
        };
        let is_group = raw.get("type").and_then(Value::as_str) == Some("group");
        if !is_group
            && (raw
                .get("serviceId")
                .or_else(|| raw.get("uuid"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(our_aci))
                || is_in_system_contacts(&raw))
        {
            return true;
        }
        // `messageRequestResponseType === ACCEPT (1)`
        if raw.get("messageRequestResponseType").and_then(Value::as_i64) == Some(1) {
            return true;
        }
        if raw.get("profileSharing").and_then(Value::as_bool).unwrap_or(false) {
            return true;
        }
        if raw.get("sentMessageCount").and_then(Value::as_u64).unwrap_or(0) > 0
            || raw
                .get("messageCountBeforeMessageRequests")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        {
            return true;
        }
        if is_group {
            // Accepted if we requested to join (`pendingAdminApprovalV2` includes our ACI) or were
            // added by a trusted contact (`addedBy` is us, in system contacts, or `profileSharing`).
            if raw
                .get("pendingAdminApprovalV2")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|p| {
                        p.get("aci")
                            .and_then(Value::as_str)
                            .is_some_and(|a| a.eq_ignore_ascii_case(our_aci))
                    })
                })
            {
                return true;
            }
            if let Some(adder) = raw.get("addedBy").and_then(Value::as_str) {
                if adder.eq_ignore_ascii_case(our_aci) {
                    return true;
                }
                if let Some(adder_cid) = self.find_conversation_id_by_service_id(adder)
                    && let Some(adder_raw) = self.get_conversation_raw(&adder_cid)
                    && (adder_raw
                        .get("profileSharing")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || is_in_system_contacts(&adder_raw))
                {
                    return true;
                }
            }
            // Also check if we have actually sent any outgoing message in this group
            // (covers profiles where `sentMessageCount` wasn't incremented by older writes).
            let has_outgoing: bool = self
                .conn
                .query_row(
                    "SELECT 1 FROM messages WHERE conversationId = ?1 AND COALESCE(type, json_extract(json, '$.type')) = 'outgoing' LIMIT 1",
                    [conversation_id],
                    |_| Ok(()),
                )
                .optional()
                .ok()
                .flatten()
                .is_some();
            if has_outgoing {
                return true;
            }
        }
        false
    }

    pub fn get_attachment_record(&self, message_id: &str, index: usize) -> Option<AttachmentRecord> {
        self.get_all_attachment_records(message_id)
            .into_iter()
            .nth(index)
    }

    /// Return all attachment records for `message_id`, preferring Signal-Desktop's normalized
    /// `message_attachments` table (when present) and falling back to legacy JSON `attachments`.
    pub fn get_all_attachment_records(&self, message_id: &str) -> Vec<AttachmentRecord> {
        let Some(msg) = self.get_message_raw(message_id) else {
            return Vec::new();
        };
        let Some(cid) = msg.get("conversationId").and_then(Value::as_str).map(ToOwned::to_owned) else {
            return Vec::new();
        };
        let json_atts = msg.get("attachments").and_then(Value::as_array);
        let att_map = self.load_attachments_for_messages(&[message_id.to_owned()]);
        let list: Vec<Value> = match att_map.get(message_id) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => json_atts.cloned().unwrap_or_default(),
        };
        list.iter()
            .enumerate()
            .map(|(index, att_val)| {
                let raw_sz = to_u64(att_val.get("size"));
                // When `message_attachments.size` is 0 because `size INTEGER NOT NULL` had to
                // store 0 for an absent wire size, check `messages.json`'s `attachments[index].size`:
                // if JSON explicitly has `null` or omits `size`, preserve `declared_size = None`!
                let declared_size = match raw_sz {
                    Some(0) => {
                        if let Some(j_att) = json_atts.and_then(|a| a.get(index)) {
                            to_u64(j_att.get("size"))
                        } else {
                            Some(0)
                        }
                    }
                    other => other,
                };
                AttachmentRecord {
                message_id: message_id.to_owned(),
                conversation_id: cid.clone(),
                index,
                order_in_message: att_val
                    .get("orderInMessage")
                    .and_then(Value::as_i64)
                    .unwrap_or(index as i64),
                content_type: att_val
                    .get("contentType")
                    .and_then(Value::as_str)
                    .unwrap_or("application/octet-stream")
                    .to_owned(),
                file_name: att_val.get("fileName").and_then(Value::as_str).map(ToOwned::to_owned),
                size: raw_sz.unwrap_or(0),
                declared_size,
                flags: to_u32(att_val.get("flags")).unwrap_or(0),
                path: att_val.get("path").and_then(Value::as_str).map(ToOwned::to_owned),
                local_key: att_val.get("localKey").and_then(Value::as_str).map(ToOwned::to_owned),
                version: to_u32(att_val.get("version")),
                thumbnail_path: att_val
                    .get("thumbnail")
                    .and_then(|t| t.get("path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                thumbnail_local_key: att_val
                    .get("thumbnail")
                    .and_then(|t| t.get("localKey"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                thumbnail_version: att_val.get("thumbnail").and_then(|t| to_u32(t.get("version"))),
                thumbnail_size: att_val.get("thumbnail").and_then(|t| to_u64(t.get("size"))),
                cdn_key: att_val
                    .get("cdnKey")
                    .or_else(|| att_val.get("transitCdnKey"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                cdn_number: to_u32(att_val.get("cdnNumber").or_else(|| att_val.get("transitCdnNumber"))),
                key_b64: att_val.get("key").and_then(Value::as_str).map(ToOwned::to_owned),
                digest_b64: att_val.get("digest").and_then(Value::as_str).map(ToOwned::to_owned),
                pending: att_val.get("pending").and_then(Value::as_bool).unwrap_or(false),
            }})
            .collect()
    }

    /// Load normalized Signal-Desktop `message_attachments` rows of a specific `attachmentType`
    /// (e.g. `'sticker'` or `'contact'`) keyed by `orderInMessage` (`editHistoryIndex = -1`) so
    /// forwarding Desktop-normalized stickers and shared contacts preserves their blobs (Round 23 M3).
    pub fn load_typed_attachment_records(
        &self,
        message_id: &str,
        att_type: &str,
    ) -> HashMap<usize, AttachmentRecord> {
        let mut out = HashMap::new();
        if !self.has_message_attachments || !table_exists(&self.conn, "message_attachments") {
            return out;
        }
        let cols = table_columns(&self.conn, "message_attachments");
        if !(cols.contains("editHistoryIndex") && cols.contains("attachmentType")) {
            return out;
        }
        let cid = self
            .get_message_raw(message_id)
            .and_then(|m| m.get("conversationId").and_then(Value::as_str).map(ToOwned::to_owned))
            .unwrap_or_default();
        let col_or_null = |name: &'static str| -> &'static str {
            if cols.contains(name) { name } else { "NULL" }
        };
        let sql = format!(
            "SELECT orderInMessage, size, contentType, {path}, {local_key}, {file_name}, {version}, {digest}, {key}, {cdn_key}, {cdn_num}, {flags}
             FROM message_attachments
             WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = ?2
             ORDER BY orderInMessage ASC",
            path = col_or_null("path"),
            local_key = col_or_null("localKey"),
            file_name = col_or_null("fileName"),
            version = col_or_null("version"),
            digest = col_or_null("digest"),
            key = col_or_null("key"),
            cdn_key = col_or_null("transitCdnKey"),
            cdn_num = col_or_null("transitCdnNumber"),
            flags = col_or_null("flags"),
        );
        let Ok(mut stmt) = self.conn.prepare(&sql) else {
            return out;
        };
        let Ok(rows) = stmt.query_map(params![message_id, att_type], |r| {
            let order: i64 = r.get(0).unwrap_or(0);
            let raw_sz: Option<u64> = r.get::<_, Option<i64>>(1).ok().flatten().filter(|&s| s >= 0).map(|s| s as u64);
            let ct: String = r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_else(|| "application/octet-stream".into());
            let path: Option<String> = r.get(3).ok().flatten();
            let local_key: Option<String> = r.get(4).ok().flatten();
            let file_name: Option<String> = r.get(5).ok().flatten();
            let version: Option<u32> = r.get::<_, Option<i64>>(6).ok().flatten().filter(|&v| v >= 0).map(|v| v as u32);
            let digest_b64: Option<String> = r.get(7).ok().flatten();
            let key_b64: Option<String> = r.get(8).ok().flatten();
            let cdn_key: Option<String> = r.get(9).ok().flatten();
            let cdn_number: Option<u32> = r.get::<_, Option<i64>>(10).ok().flatten().filter(|&v| v >= 0).map(|v| v as u32);
            let flags: u32 = r.get::<_, Option<i64>>(11).ok().flatten().filter(|&v| v >= 0).map(|v| v as u32).unwrap_or(0);
            let pending = path.is_none() && cdn_key.is_some();
            Ok((
                order.max(0) as usize,
                AttachmentRecord {
                    message_id: message_id.to_owned(),
                    conversation_id: cid.clone(),
                    index: order.max(0) as usize,
                    order_in_message: order,
                    content_type: ct,
                    file_name,
                    size: raw_sz.unwrap_or(0),
                    declared_size: raw_sz.filter(|&s| s > 0),
                    flags,
                    path,
                    local_key,
                    version,
                    thumbnail_path: None,
                    thumbnail_local_key: None,
                    thumbnail_version: None,
                    thumbnail_size: None,
                    cdn_key,
                    cdn_number,
                    key_b64,
                    digest_b64,
                    pending,
                },
            ))
        }) else {
            return out;
        };
        for (idx, rec) in rows.flatten() {
            out.insert(idx, rec);
        }
        out
    }

    pub fn update_attachment_local(
        &self,
        message_id: &str,
        index: usize,
        order_in_message: i64,
        rel_path: &str,
        local_key_b64: &str,
        plaintext_hash_b64: &str,
        size: u64,
    ) -> Result<bool, CoreError> {
        if self.read_only || !self.is_message_alive_for_media(message_id, now_ms()) {
            return Ok(false);
        }
        let mut updated_any = false;
        if self.has_message_attachments {
            let n = self
                .conn
                .execute(
                    "UPDATE message_attachments
                     SET path = ?3, localKey = ?4, plaintextHash = ?5, version = 2, size = ?6, pending = 0
                     WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'attachment' AND orderInMessage = ?2",
                    params![message_id, order_in_message, rel_path, local_key_b64, plaintext_hash_b64, size as i64],
                )
                .map_err(|e| core_err(format!("update_attachment_local SQL failed: {e}")))?;
            if n > 0 {
                updated_any = true;
            }
        }
        if let Some(mut msg) = self.get_message_raw(message_id)
            && let Some(arr) = msg.get_mut("attachments").and_then(Value::as_array_mut)
            && let Some(att) = arr.get_mut(index).and_then(Value::as_object_mut)
        {
            att.insert("path".into(), Value::String(rel_path.to_owned()));
            att.insert("localKey".into(), Value::String(local_key_b64.to_owned()));
            att.insert("plaintextHash".into(), Value::String(plaintext_hash_b64.to_owned()));
            att.insert("version".into(), json!(2));
            att.insert("pending".into(), json!(false));
            att.insert("size".into(), json!(size));
            self.update_message_json(message_id, &msg, false)?;
            updated_any = true;
        }
        Ok(updated_any)
    }

    /// Persist fresh CDN pointer metadata after re-uploading an attachment on retry, updating
    /// Signal-Desktop's canonical `message_attachments` table directly (even when `messages.json`
    /// has no legacy inline `attachments` array) as well as any legacy JSON array.
    #[allow(clippy::too_many_arguments)]
    pub fn update_attachment_cdn_pointer(
        &self,
        message_id: &str,
        index: usize,
        order_in_message: i64,
        cdn_num: u32,
        cdn_key: &str,
        key_b64: &str,
        digest_b64: &str,
        size: u64,
        plaintext_hash_hex: &str,
    ) -> Result<(), CoreError> {
        if self.read_only {
            return Ok(());
        }
        if self.has_message_attachments {
            let mut sets: Vec<String> = Vec::new();
            let mut vals: Vec<rusqlite::types::Value> = vec![
                message_id.to_owned().into(),
                order_in_message.into(),
            ];
            let candidates: [(&str, rusqlite::types::Value); 6] = [
                ("transitCdnNumber", (cdn_num as i64).into()),
                ("transitCdnKey", cdn_key.to_owned().into()),
                ("key", key_b64.to_owned().into()),
                ("digest", digest_b64.to_owned().into()),
                ("size", (size as i64).into()),
                ("plaintextHash", plaintext_hash_hex.to_owned().into()),
            ];
            for (col, v) in candidates {
                if self.attachment_cols.contains(col) {
                    vals.push(v);
                    sets.push(format!("{col} = ?{}", vals.len()));
                }
            }
            if !sets.is_empty() {
                let sql = format!(
                    "UPDATE message_attachments SET {} WHERE messageId = ?1 AND editHistoryIndex = -1 AND attachmentType = 'attachment' AND orderInMessage = ?2",
                    sets.join(", ")
                );
                if let Err(e) = self.conn.execute(&sql, rusqlite::params_from_iter(vals.iter())) {
                    log::warn!("update_attachment_cdn_pointer SQL update failed for {message_id}[{order_in_message}]: {e}");
                }
            }
        }
        if let Some(mut msg) = self.get_message_raw(message_id)
            && let Some(arr) = msg.get_mut("attachments").and_then(Value::as_array_mut)
            && let Some(att) = arr.get_mut(index).and_then(Value::as_object_mut)
        {
            att.insert("cdnNumber".into(), json!(cdn_num));
            att.insert("cdnKey".into(), Value::String(cdn_key.to_owned()));
            att.insert("key".into(), Value::String(key_b64.to_owned()));
            att.insert("digest".into(), Value::String(digest_b64.to_owned()));
            att.insert("size".into(), json!(size));
            att.insert("plaintextHash".into(), Value::String(plaintext_hash_hex.to_owned()));
            let _ = self.update_message_json(message_id, &msg, false);
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Signal Protocol Crypto Tables (compatible with Signal-Desktop 8.37)
    // -------------------------------------------------------------------------

    /// Query a session row while distinguishing genuine absence (`Ok(None)`) from transient
    /// SQLite I/O or lock errors (`Err(...)`) so receive-loop ACK never drops valid ciphertext!
    pub fn try_load_session(
        &self,
        our_sid: &str,
        remote_sid: &str,
        device_id: u32,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let rem_norm = normalize_service_id(remote_sid);
        let is_pni = our_norm.starts_with("PNI:");
        let canonical = format!("{our_norm}:{rem_norm}.{device_id}");
        let legacy_dot = format!("{our_norm}.{rem_norm}.{device_id}");
        if is_pni {
            // Unqualified `peer.device` legacy rows belong strictly to the ACI store — NEVER
            // match or collide across the ACI/PNI boundary!
            self.conn
                .query_row(
                    "SELECT record FROM sessions \
                     WHERE lower(id) = lower(?1) OR lower(id) = lower(?2) \
                        OR (lower(ourServiceId) = lower(?3) AND lower(serviceId) = lower(?4) AND deviceId = ?5) \
                     ORDER BY rowid DESC LIMIT 1",
                    params![canonical, legacy_dot, our_norm, rem_norm, device_id as i64],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_session: {e}")))
        } else {
            let legacy_short = format!("{rem_norm}.{device_id}");
            self.conn
                .query_row(
                    "SELECT record FROM sessions \
                     WHERE lower(id) = lower(?1) OR lower(id) = lower(?2) OR lower(id) = lower(?3) \
                        OR (lower(ourServiceId) = lower(?4) AND lower(serviceId) = lower(?5) AND deviceId = ?6) \
                     ORDER BY rowid DESC LIMIT 1",
                    params![canonical, legacy_dot, legacy_short, our_norm, rem_norm, device_id as i64],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_session: {e}")))
        }
    }

    pub fn load_session(&self, our_sid: &str, remote_sid: &str, device_id: u32) -> Option<Vec<u8>> {
        self.try_load_session(our_sid, remote_sid, device_id).ok().flatten()
    }

    pub fn store_session(
        &self,
        our_sid: &str,
        remote_sid: &str,
        device_id: u32,
        record: &[u8],
    ) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let rem_norm = normalize_service_id(remote_sid);
        let is_pni = our_norm.starts_with("PNI:");
        // Match Signal-Desktop's canonical primary key (`${ourServiceId}:${theirServiceId}.${deviceId}`,
        // preserving uppercase `PNI:`) and atomically purge any legacy/wrong-case duplicates in a SAVEPOINT.
        let qid = format!("{our_norm}:{rem_norm}.{device_id}");
        let legacy_dot = format!("{our_norm}.{rem_norm}.{device_id}");
        let legacy_short = format!("{rem_norm}.{device_id}");
        let cid = self
            .find_conversation_id_by_service_id(&rem_norm)
            .unwrap_or_else(|| rem_norm.clone());

        self.conn
            .execute_batch("SAVEPOINT store_session_sp")
            .map_err(|e| core_err(format!("store_session savepoint: {e}")))?;
        let res: Result<(), rusqlite::Error> = (|| {
            if is_pni {
                self.conn.execute(
                    "DELETE FROM sessions \
                     WHERE ((lower(ourServiceId) = lower(?1) AND lower(serviceId) = lower(?2) AND deviceId = ?3) \
                            OR lower(id) = lower(?4) OR lower(id) = lower(?5)) \
                       AND id != ?4",
                    params![our_norm, rem_norm, device_id as i64, qid, legacy_dot],
                )?;
            } else {
                self.conn.execute(
                    "DELETE FROM sessions \
                     WHERE ((lower(ourServiceId) = lower(?1) AND lower(serviceId) = lower(?2) AND deviceId = ?3) \
                            OR lower(id) = lower(?4) OR lower(id) = lower(?5) OR lower(id) = lower(?6)) \
                       AND id != ?4",
                    params![our_norm, rem_norm, device_id as i64, qid, legacy_dot, legacy_short],
                )?;
            }
            self.conn.execute(
                "INSERT OR REPLACE INTO sessions (id, ourServiceId, serviceId, conversationId, deviceId, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![qid, our_norm, rem_norm, cid, device_id as i64, record],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT store_session_sp")
                    .map_err(|e| core_err(format!("store_session release: {e}")))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT store_session_sp; RELEASE SAVEPOINT store_session_sp",
                );
                Err(core_err(format!("store_session: {e}")))
            }
        }
    }

    pub fn delete_session(&self, our_sid: &str, remote_sid: &str, device_id: u32) -> Result<(), CoreError> {
        let _ = self.conn.execute(
            "DELETE FROM sessions WHERE lower(ourServiceId) = lower(?1) AND lower(serviceId) = lower(?2) AND deviceId = ?3",
            params![our_sid, remote_sid, device_id as i64],
        );
        Ok(())
    }

    pub fn device_ids_for_service_id(&self, our_sid: &str, remote_sid: &str) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT DISTINCT deviceId FROM sessions WHERE lower(ourServiceId) = lower(?1) AND lower(serviceId) = lower(?2)",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![our_sid, remote_sid], |r| r.get::<_, i64>(0)) else {
            return Vec::new();
        };
        rows.flatten().filter(|&d| d > 0).map(|d| d as u32).collect()
    }

    fn upsert_key_json_dedup(&self, table: &str, id: &str, raw: &str) -> Result<(), CoreError> {
        self.conn
            .execute_batch("SAVEPOINT upsert_key_dedup_sp")
            .map_err(|e| core_err(format!("{table} savepoint: {e}")))?;
        let res: Result<(), rusqlite::Error> = (|| {
            if table == "kyberPreKeys" && table_exists(&self.conn, "kyberPreKey_triples") {
                // Insert canonical parent row first so reparenting kyberPreKey_triples never trips FK checks.
                self.conn.execute(
                    "INSERT OR REPLACE INTO kyberPreKeys (id, json) VALUES (?1, ?2)",
                    params![id, raw],
                )?;
                self.conn.execute(
                    "UPDATE OR IGNORE kyberPreKey_triples SET id = ?1 WHERE lower(id) = lower(?1) AND id != ?1",
                    [id],
                )?;
                self.conn.execute(
                    "DELETE FROM kyberPreKey_triples WHERE lower(id) = lower(?1) AND id != ?1",
                    [id],
                )?;
                self.conn.execute(
                    "DELETE FROM kyberPreKeys WHERE lower(id) = lower(?1) AND id != ?1",
                    [id],
                )?;
            } else {
                let del_sql = format!("DELETE FROM {table} WHERE lower(id) = lower(?1) AND id != ?1");
                let ins_sql = format!("INSERT OR REPLACE INTO {table} (id, json) VALUES (?1, ?2)");
                self.conn.execute(&del_sql, [id])?;
                self.conn.execute(&ins_sql, params![id, raw])?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT upsert_key_dedup_sp")
                    .map_err(|e| core_err(format!("{table} release: {e}")))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT upsert_key_dedup_sp; RELEASE SAVEPOINT upsert_key_dedup_sp",
                );
                Err(core_err(format!("{table} upsert: {e}")))
            }
        }
    }

    /// Query an identity key row while distinguishing absent rows (`Ok(None)`) from SQLite read
    /// failures (`Err(...)`) so unreadable `UNVERIFIED` rows can NEVER pass outbound trust checks!
    pub fn try_load_identity_key(&self, service_id: &str) -> Result<Option<StoredIdentityRow>, CoreError> {
        let parse_row = |raw: &str, canonical_id: &str| -> Result<StoredIdentityRow, CoreError> {
            let val: Value = serde_json::from_str(raw)
                .map_err(|e| core_err(format!("corrupt identityKeys JSON for {canonical_id}: {e}")))?;
            let pub_key = val
                .get("publicKey")
                .and_then(decode_bytes_value)
                .ok_or_else(|| {
                    core_err(format!("corrupt identityKeys publicKey for {canonical_id}"))
                })?;
            let prior_public_keys: Vec<Vec<u8>> = val
                .get("aizuPriorPublicKeys")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(decode_bytes_value).collect())
                .unwrap_or_default();
            Ok(StoredIdentityRow {
                id: canonical_id.to_owned(),
                public_key: pub_key,
                verified: val.get("verified").and_then(Value::as_i64).unwrap_or(0),
                first_use: val.get("firstUse").and_then(Value::as_bool).unwrap_or(true),
                timestamp: val.get("timestamp").and_then(Value::as_i64).unwrap_or(1),
                nonblocking_approval: val.get("nonblockingApproval").and_then(Value::as_bool).unwrap_or(false),
                prior_public_keys,
            })
        };

        let norm = normalize_service_id(service_id);
        if let Some(raw) = self
            .conn
            .query_row(
                "SELECT json FROM identityKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                [&norm],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| core_err(format!("load_identity_key: {e}")))?
        {
            return Ok(Some(parse_row(&raw, &norm)?));
        }

        // Legacy Signal-Desktop compatibility (`ts/SignalProtocolStore.preload.ts:1901-1925`):
        // verified identities from older Desktop profiles may still live under `conversation:<cid>`.
        if !norm.starts_with("conversation:")
            && let Some(cid) = self.find_conversation_id_by_service_id(&norm)
        {
            let legacy_id = format!("conversation:{cid}");
            if let Some(raw) = self
                .conn
                .query_row(
                    "SELECT json FROM identityKeys WHERE id = ?1 ORDER BY rowid DESC LIMIT 1",
                    [&legacy_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_identity_key(legacy): {e}")))?
            {
                let row = parse_row(&raw, &norm)?;
                if !self.read_only {
                    // Migrate legacy `conversation:<cid>` row to canonical serviceId preserving all trust state.
                    let migrated = json!({
                        "id": norm,
                        "publicKey": B64.encode(&row.public_key),
                        "firstUse": row.first_use,
                        "timestamp": row.timestamp,
                        "verified": row.verified,
                        "nonblockingApproval": row.nonblocking_approval,
                    });
                    if let Ok(mig_raw) = serde_json::to_string(&migrated) {
                        let _ = self.in_savepoint("migrate_legacy_id_sp", || {
                            self.upsert_key_json_dedup("identityKeys", &norm, &mig_raw)?;
                            let _ = self.conn.execute(
                                "DELETE FROM identityKeys WHERE id = ?1",
                                [&legacy_id],
                            );
                            Ok(())
                        });
                    }
                }
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub fn load_identity_key(&self, service_id: &str) -> Option<StoredIdentityRow> {
        self.try_load_identity_key(service_id).ok().flatten()
    }

    /// Return Signal-Desktop's `conversation.previousIdentityKey`, distinguishing SQL errors
    /// (`Err(...)`) from absent rows (`Ok(None)`).
    pub fn try_load_conversation_previous_identity_key(
        &self,
        service_id: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let norm = normalize_service_id(service_id);
        let bare = norm.strip_prefix("PNI:").unwrap_or(&norm);
        let raw_opt: Option<String> = if self.convo_cols.contains("serviceId") {
            let sql = if self.convo_cols.contains("uuid") {
                "SELECT json FROM conversations WHERE lower(serviceId) = lower(?1) OR lower(uuid) = lower(?2) LIMIT 1"
            } else {
                "SELECT json FROM conversations WHERE lower(serviceId) = lower(?1) OR lower(serviceId) = lower(?2) LIMIT 1"
            };
            self.conn
                .query_row(sql, params![&norm, bare], |r| r.get(0))
                .optional()
                .map_err(|e| core_err(format!("load_previous_identity_key: {e}")))?
        } else {
            self.find_conversation_id_by_service_id(&norm)
                .and_then(|cid| {
                    self.conn
                        .query_row("SELECT json FROM conversations WHERE id = ?1", [&cid], |r| r.get(0))
                        .optional()
                        .transpose()
                })
                .transpose()
                .map_err(|e| core_err(format!("load_previous_identity_key: {e}")))?
        };
        Ok(raw_opt
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("previousIdentityKey").and_then(decode_bytes_value)))
    }

    pub fn load_conversation_previous_identity_key(&self, service_id: &str) -> Option<Vec<u8>> {
        self.try_load_conversation_previous_identity_key(service_id).ok().flatten()
    }

    pub fn save_identity_key(&self, service_id: &str, public_key: &[u8]) -> Result<bool, CoreError> {
        let sid = normalize_service_id(service_id);
        let existing = self.load_identity_key(&sid);
        // CRITICAL (Desktop `SignalProtocolStore.preload.ts:2193-2202` + libsignal `storage/traits.rs:67-70`):
        // libsignal calls `save_identity` after EVERY encrypt and decrypt, even when the key is unchanged.
        // Leaving an unchanged key untouched preserves `firstUse`, `timestamp`, and `nonblockingApproval`
        // so the 5-second non-blocking approval check NEVER breaks multi-device or rapid sends!
        if existing.as_ref().is_some_and(|e| e.public_key == public_key) {
            return Ok(false);
        }
        let prev_convo_key = if existing.is_none() {
            self.load_conversation_previous_identity_key(&sid)
        } else {
            None
        };
        let replaced = existing.is_some()
            || prev_convo_key
                .as_deref()
                .is_some_and(|pk| pk != public_key);
        let prev_verified = existing.as_ref().map(|e| e.verified).unwrap_or(0);
        // Match Signal-Desktop `SignalProtocolStore.preload.ts:2150-2159`:
        // Only transition to UNVERIFIED (2) if the previous key was VERIFIED (1) or UNVERIFIED (2);
        // a never-verified contact (DEFAULT = 0) replacing their key stays DEFAULT (0) so reinstalls
        // don't permanently brick every shared group!
        let next_verified = if replaced {
            if matches!(prev_verified, 1 | 2) { 2 } else { 0 }
        } else {
            prev_verified
        };
        let now = now_ms() as i64;
        // Record superseded identity keys in `aizuPriorPublicKeys` (bounded to last 8 unique keys)
        // so Storage Service verification upload can prove OUR local key is a newer rotation when
        // Storage Service still holds an older key (Round 23 M6)!
        let mut prior_keys: Vec<Vec<u8>> = Vec::new();
        if let Some(ref ex) = existing {
            if ex.public_key.as_slice() != public_key {
                prior_keys.push(ex.public_key.clone());
            }
            for old in &ex.prior_public_keys {
                if old.as_slice() != public_key && !prior_keys.iter().any(|k| k == old) {
                    prior_keys.push(old.clone());
                }
            }
        }
        if let Some(ref prev_pk) = prev_convo_key
            && prev_pk.as_slice() != public_key
            && !prior_keys.iter().any(|k| k == prev_pk)
        {
            prior_keys.push(prev_pk.clone());
        }
        prior_keys.truncate(8);
        let mut row = json!({
            "id": sid,
            "publicKey": B64.encode(public_key),
            "firstUse": !replaced,
            "timestamp": now,
            "verified": next_verified,
            "nonblockingApproval": false,
        });
        if !prior_keys.is_empty() {
            row["aizuPriorPublicKeys"] = Value::Array(
                prior_keys
                    .iter()
                    .map(|k| Value::String(B64.encode(k)))
                    .collect(),
            );
        }
        let raw = serde_json::to_string(&row).map_err(|e| core_err(e.to_string()))?;
        self.upsert_key_json_dedup("identityKeys", &sid, &raw)?;
        if (replaced || prev_convo_key.is_some())
            && let Some(cid) = self.find_conversation_id_by_service_id(&sid)
            && let Some(mut c) = self.get_conversation_raw(&cid)
            && let Some(obj) = c.as_object_mut()
        {
            if replaced {
                obj.insert("verified".into(), json!(next_verified));
            }
            obj.remove("previousIdentityKey");
            let _ = self.upsert_conversation_raw(&cid, &c);
        }
        Ok(replaced)
    }

    /// Record a safety-number change (`keychange` timeline rows in direct + active shared groups),
    /// prune `peer_sid` from all groups' `senderKeyInfo.memberDevices` so our next group send
    /// re-distributes SKDM, and archive sibling sessions for `peer_sid` (matching Signal-Desktop
    /// `SignalProtocolStore.saveIdentity` `:2170-2189` and `conversations.ts:addKeyChange`).
    /// Returns every created `keychange` `WireMessage` so callers can emit `CoreEvent::MessageAdded`.
    pub fn record_identity_key_change(
        &self,
        our_sid: &str,
        peer_sid: &str,
        active_device_id: u32,
    ) -> Vec<WireMessage> {
        let mut created = Vec::new();
        if self.read_only {
            return created;
        }
        let norm_peer = normalize_service_id(peer_sid);
        // 1. Archive sibling sessions (all other devices of `peer_sid`).
        for (dev_id, raw_blob) in self.load_all_sessions_for_service_id(our_sid, &norm_peer) {
            if dev_id == active_device_id {
                continue;
            }
            if let Ok(mut rec) = libsignal_protocol::SessionRecord::deserialize(&raw_blob)
                && rec.archive_current_state().is_ok()
                && let Ok(updated) = rec.serialize()
            {
                let _ = self.store_session(our_sid, &norm_peer, dev_id, &updated);
            }
        }
        // 2. Remove ALL devices of `norm_peer` from `senderKeyInfo.memberDevices` across all groups
        //    AND collect active shared groups for `keychange` timeline fan-out.
        let mut shared_group_cids: Vec<String> = Vec::new();
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id, json FROM conversations WHERE type = 'group'")
        {
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .collect();
            drop(stmt);
            for (cid, raw_str) in rows {
                let Ok(mut convo) = serde_json::from_str::<Value>(&raw_str) else {
                    continue;
                };
                if let Some(sk_val) = convo.get("senderKeyInfo")
                    && let Ok(mut info) = serde_json::from_value::<SenderKeyInfo>(sk_val.clone())
                {
                    let before = info.member_devices.len();
                    info.member_devices
                        .retain(|d| normalize_service_id(&d.service_id) != norm_peer);
                    if info.member_devices.len() != before
                        && let Ok(new_val) = serde_json::to_value(&info)
                        && let Some(obj) = convo.as_object_mut()
                    {
                        obj.insert("senderKeyInfo".into(), new_val);
                        let _ = self.upsert_conversation_raw(&cid, &convo);
                    }
                }
                let is_left = convo.get("left").and_then(Value::as_bool).unwrap_or(false);
                if !is_left {
                    let has_peer = convo
                        .get("membersV2")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter().any(|m| {
                                m.get("aci")
                                    .or_else(|| m.get("serviceId"))
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| normalize_service_id(s) == norm_peer)
                            })
                        });
                    if has_peer {
                        shared_group_cids.push(cid);
                    }
                }
            }
        }
        // 3. Insert visible `keychange` timeline rows into direct conversation + active shared groups.
        let now = now_ms();
        let mut target_cids: Vec<String> = Vec::new();
        if let Some(cid) = self.find_conversation_id_by_service_id(&norm_peer) {
            target_cids.push(cid);
        }
        target_cids.extend(shared_group_cids);
        for cid in target_cids {
            let kc_msg = json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "conversationId": cid,
                "type": "keychange",
                "sent_at": now,
                "timestamp": now,
                "received_at": now,
                "key_changed": norm_peer,
                "sourceServiceId": norm_peer,
            });
            if let Ok(wire) = self.save_message(&kc_msg, false) {
                created.push(wire);
            }
        }
        created
    }

    /// Persist a contact's 32-byte `profileKey` (received in an incoming `DataMessage`) and
    /// reset `sealedSender = Disabled` -> `Unknown` when the profile key is newly learned or changed
    /// so Sealed Sender can engage with the fresh access key.
    pub fn set_contact_profile_key(&self, service_id: &str, profile_key: &[u8]) {
        if self.read_only || profile_key.len() != 32 {
            return;
        }
        let norm = normalize_service_id(service_id);
        let pk_b64 = B64.encode(profile_key);
        if let Some(cid) = self.find_conversation_id_by_service_id(&norm)
            && let Some(mut raw) = self.get_conversation_raw(&cid)
        {
            let existing_pk = raw
                .get("profileKey")
                .and_then(decode_fixed_bytes::<32>);
            if existing_pk.as_ref().map(|a| a.as_slice()) == Some(profile_key) {
                return;
            }
            if let Some(obj) = raw.as_object_mut() {
                obj.insert("profileKey".into(), Value::String(pk_b64));
                if obj.get("sealedSender").and_then(Value::as_i64) == Some(2) {
                    obj.insert("sealedSender".into(), json!(0)); // Reset Disabled -> Unknown
                }
            }
            let _ = self.upsert_conversation_raw(&cid, &raw);
        }
    }

    /// Explicitly set verified state (`true` -> VERIFIED=1, `false` -> DEFAULT=0) ONLY IF the
    /// stored identity key STILL matches `expected_public_key`, preventing a stale "Clear
    /// Verification" click from accidentally verifying a brand-new replacement identity key!
    /// When `verified_sync` is provided as `(owner_aci, timestamp, encoded_content_bytes)`,
    /// atomically queues `SyncMessage::Verified` inside the same savepoint so linked devices
    /// receive the change even if toggled while offline!
    pub fn set_verified_explicit_with_sync(
        &self,
        service_id: &str,
        expected_public_key: &[u8],
        desired_verified: bool,
        verified_sync: Option<(&str, u64, &[u8])>,
    ) -> Result<(bool, Option<String>), CoreError> {
        let sid = normalize_service_id(service_id);
        let mut row = self
            .load_identity_key(&sid)
            .ok_or_else(|| core_err(format!("No identity key stored for {sid}")))?;
        if row.public_key.as_slice() != expected_public_key {
            return Err(core_err(
                "Contact's safety number changed — review the updated safety number before changing verification."
                    .into(),
            ));
        }
        row.verified = if desired_verified { 1 } else { 0 };
        let mut val = json!({
            "id": sid,
            "publicKey": B64.encode(&row.public_key),
            "firstUse": row.first_use,
            "timestamp": row.timestamp.max(1),
            "verified": row.verified,
            "nonblockingApproval": true,
        });
        if !row.prior_public_keys.is_empty() {
            val["aizuPriorPublicKeys"] = Value::Array(
                row.prior_public_keys
                    .iter()
                    .map(|k| Value::String(B64.encode(k)))
                    .collect(),
            );
        }
        let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
        self.in_savepoint("aizu_set_verified_explicit", || {
            let seq_key = format!("aizuVerifySeq:{sid}");
            let next_verify_seq = self.contact_verify_seq(&sid).saturating_add(1);
            self.put_item(&seq_key, &json!(next_verify_seq))?;
            self.upsert_key_json_dedup("identityKeys", &sid, &raw)?;
            if let Some(cid) = self.find_conversation_id_by_service_id(&sid)
                && let Some(mut c) = self.get_conversation_raw(&cid)
                && let Some(obj) = c.as_object_mut()
            {
                // Match Signal-Desktop `VerifiedStatus`: DEFAULT=0, VERIFIED=1, UNVERIFIED=2, and mark
                // `needsStorageServiceSync: true` (`conversations.preload.ts:3169,5926`) so shared
                // Desktop profiles reconcile any offline changes on handoff (R19 H4: never write or
                // clear `needsStorageServiceSync` via a private `aizuStorageSyncOnly` flag).
                obj.insert("verified".into(), json!(row.verified));
                obj.insert("needsStorageServiceSync".into(), json!(true));
                obj.remove("aizuStorageSyncOnly");
                self.upsert_conversation_raw(&cid, &c)?;
            }
            let queued_id = if let Some((owner_aci, ts, content_bytes)) = verified_sync {
                let sync_key = format!("verified:{sid}");
                if table_exists(&self.conn, "aizu_pending_sync_transcripts") {
                    let _ = self.conn.execute(
                        "DELETE FROM aizu_pending_sync_transcripts WHERE message_id = ?1",
                        [&sync_key],
                    );
                }
                self.record_pending_sync_transcript(
                    owner_aci,
                    &sync_key,
                    ts,
                    false,
                    false,
                    content_bytes,
                )?
            } else {
                None
            };
            Ok((desired_verified, queued_id))
        })
    }

    pub fn set_verified_explicit(
        &self,
        service_id: &str,
        expected_public_key: &[u8],
        desired_verified: bool,
    ) -> Result<bool, CoreError> {
        let (v, _) = self.set_verified_explicit_with_sync(
            service_id,
            expected_public_key,
            desired_verified,
            None,
        )?;
        Ok(v)
    }

    pub fn toggle_verified(&self, service_id: &str) -> Result<bool, CoreError> {
        let sid = normalize_service_id(service_id);
        let row = self
            .load_identity_key(&sid)
            .ok_or_else(|| core_err(format!("No identity key stored for {sid}")))?;
        self.set_verified_explicit(&sid, &row.public_key, row.verified != 1)
    }

    /// Set explicit verified state (0=Default, 1=Verified, 2=Unverified).
    /// NEVER overwrites a different stored `public_key` (preventing stale/delayed verification
    /// updates from reverting a safety-number change back to an older key!).
    pub fn set_verified_state(
        &self,
        service_id: &str,
        identity_key: Option<&[u8]>,
        state: i32,
    ) -> Result<Option<String>, CoreError> {
        let sid = normalize_service_id(service_id);
        let existing = self.load_identity_key(&sid);
        if let (Some(ex), Some(ik)) = (
            existing.as_ref(),
            identity_key.filter(|b| !b.is_empty()),
        ) && ex.public_key.as_slice() != ik
        {
            log::warn!(
                "Refusing set_verified_state for {sid}: provided identity key does not match stored key"
            );
            return Ok(None);
        }
        let pub_bytes = identity_key
            .filter(|b| !b.is_empty())
            .map(|b| b.to_vec())
            .or_else(|| existing.as_ref().map(|r| r.public_key.clone()));
        let Some(pub_bytes) = pub_bytes else {
            return Ok(None);
        };
        let verified_num = match state {
            1 => 1, // Verified
            2 => 2, // Unverified
            _ => 0, // Default
        };
        let mut val = json!({
            "id": sid,
            "publicKey": B64.encode(&pub_bytes),
            "firstUse": existing.as_ref().is_some_and(|r| r.first_use),
            "timestamp": existing.as_ref().map(|r| r.timestamp.max(1)).unwrap_or_else(|| now_ms() as i64),
            "verified": verified_num,
            "nonblockingApproval": verified_num != 2,
        });
        if let Some(ref ex) = existing
            && !ex.prior_public_keys.is_empty()
        {
            val["aizuPriorPublicKeys"] = Value::Array(
                ex.prior_public_keys
                    .iter()
                    .map(|k| Value::String(B64.encode(k)))
                    .collect(),
            );
        }
        let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
        self.upsert_key_json_dedup("identityKeys", &sid, &raw)?;
        let cid = self.find_conversation_id_by_service_id(&sid);
        if let Some(ref cid) = cid
            && let Some(mut c) = self.get_conversation_raw(cid)
            && let Some(obj) = c.as_object_mut()
        {
            // Match Signal-Desktop `VerifiedStatus`: DEFAULT=0, VERIFIED=1, UNVERIFIED=2.
            obj.insert("verified".into(), json!(verified_num));
            let _ = self.upsert_conversation_raw(cid, &c);
        }
        Ok(cid)
    }

    pub fn max_pre_key_id(&self, our_sid: &str) -> u32 {
        let prefix = format!("{}:", our_sid.to_lowercase());
        let mut max_id = 0u32;
        if let Ok(mut stmt) = self.conn.prepare("SELECT id FROM preKeys")
            && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0))
        {
            for id in rows.flatten() {
                let tail = id.to_lowercase();
                let num = tail
                    .strip_prefix(&prefix)
                    .unwrap_or(&tail)
                    .parse::<u32>()
                    .ok();
                if let Some(n) = num {
                    max_id = max_id.max(n);
                }
            }
        }
        max_id
    }

    pub fn max_kyber_pre_key_id(&self, our_sid: &str) -> u32 {
        let prefix = format!("{}:", our_sid.to_lowercase());
        let mut max_id = 0u32;
        if let Ok(mut stmt) = self.conn.prepare("SELECT id FROM kyberPreKeys")
            && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0))
        {
            for id in rows.flatten() {
                let tail = id.to_lowercase();
                let num = tail
                    .strip_prefix(&prefix)
                    .unwrap_or(&tail)
                    .parse::<u32>()
                    .ok();
                if let Some(n) = num {
                    max_id = max_id.max(n);
                }
            }
        }
        max_id
    }

    /// Next one-time EC prekey ID honoring Signal-Desktop's persisted counter (`maxPreKeyId` / `maxPreKeyIdPNI`)
    /// so returning to Desktop NEVER hits `prekey ... already exists` collisions!
    pub fn next_pre_key_id(&self, is_pni: bool, our_sid: &str) -> u32 {
        let item_key = if is_pni { "maxPreKeyIdPNI" } else { "maxPreKeyId" };
        let stored = self
            .get_item(item_key)
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .unwrap_or(1);
        let table_next = self.max_pre_key_id(our_sid).saturating_add(1).max(1);
        stored.max(table_next).min(0x00ff_ffff)
    }

    pub fn advance_pre_key_id(&self, is_pni: bool, next_id: u32) -> Result<(), CoreError> {
        let item_key = if is_pni { "maxPreKeyIdPNI" } else { "maxPreKeyId" };
        let wrapped = ((next_id.saturating_sub(1)) % 0x00ff_ffff) + 1;
        self.put_item(item_key, &json!(wrapped))
    }

    /// Next one-time Kyber prekey ID honoring Signal-Desktop's persisted counter (`maxKyberPreKeyId` / `maxKyberPreKeyIdPNI`).
    pub fn next_kyber_pre_key_id(&self, is_pni: bool, our_sid: &str) -> u32 {
        let item_key = if is_pni { "maxKyberPreKeyIdPNI" } else { "maxKyberPreKeyId" };
        let stored = self
            .get_item(item_key)
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .unwrap_or(2);
        let table_next = self.max_kyber_pre_key_id(our_sid).saturating_add(1).max(2);
        stored.max(table_next).min(0x00ff_ffff)
    }

    pub fn advance_kyber_pre_key_id(&self, is_pni: bool, next_id: u32) -> Result<(), CoreError> {
        let item_key = if is_pni { "maxKyberPreKeyIdPNI" } else { "maxKyberPreKeyId" };
        let wrapped = ((next_id.saturating_sub(1)) % 0x00ff_ffff) + 1;
        self.put_item(item_key, &json!(wrapped))
    }

    pub fn next_signed_pre_key_id(&self, is_pni: bool, our_sid: &str) -> u32 {
        let item_key = if is_pni { "signedKeyIdPNI" } else { "signedKeyId" };
        let stored = self
            .get_item(item_key)
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .unwrap_or(1);
        let prefix = format!("{}:%", normalize_service_id(our_sid).to_lowercase());
        let mut table_max: u32 = 0;
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id FROM signedPreKeys WHERE lower(id) LIKE ?1")
            && let Ok(rows) = stmt.query_map([&prefix], |r| r.get::<_, String>(0))
        {
            for id in rows.flatten() {
                if let Some(n) = id.rsplit(':').next().and_then(|s| s.parse::<u32>().ok()) {
                    table_max = table_max.max(n);
                }
            }
        }
        let table_next = table_max.saturating_add(1).max(1);
        stored.max(table_next).min(0x00ff_ffff)
    }

    pub fn advance_signed_pre_key_id(&self, is_pni: bool, next_id: u32) -> Result<(), CoreError> {
        let item_key = if is_pni { "signedKeyIdPNI" } else { "signedKeyId" };
        let wrapped = ((next_id.saturating_sub(1)) % 0x00ff_ffff) + 1;
        self.put_item(item_key, &json!(wrapped))
    }

    pub fn try_load_pre_key(&self, our_sid: &str, key_id: u32) -> Result<Option<(Vec<u8>, Vec<u8>)>, CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let is_pni = our_norm.starts_with("PNI:");
        let id = format!("{our_norm}:{key_id}");
        let raw_opt: Option<String> = if is_pni {
            // Bare numeric legacy preKey rows belong strictly to the ACI store (never cross ACI/PNI!).
            self.conn
                .query_row(
                    "SELECT json FROM preKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_pre_key: {e}")))?
        } else {
            self.conn
                .query_row(
                    "SELECT json FROM preKeys WHERE lower(id) = lower(?1) OR id = ?2 ORDER BY rowid DESC LIMIT 1",
                    params![id, key_id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_pre_key: {e}")))?
        };
        let Some(raw) = raw_opt else {
            return Ok(None);
        };
        let v = serde_json::from_str::<Value>(&raw)
            .map_err(|e| core_err(format!("corrupt preKeys JSON for {id}: {e}")))?;
        let (Some(pubk), Some(privk)) = (
            v.get("publicKey").and_then(decode_bytes_value),
            v.get("privateKey").and_then(decode_bytes_value),
        ) else {
            return Err(core_err(format!("corrupt preKeys key bytes for {id}")));
        };
        Ok(Some((pubk, privk)))
    }

    pub fn load_pre_key(&self, our_sid: &str, key_id: u32) -> Option<(Vec<u8>, Vec<u8>)> {
        self.try_load_pre_key(our_sid, key_id).ok().flatten()
    }

    pub fn save_pre_key(&self, our_sid: &str, key_id: u32, pubk: &[u8], privk: &[u8]) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let id = format!("{our_norm}:{key_id}");
        // Include Signal-Desktop's canonical `ourServiceId` (`ts/sql/migrations/91-clean-keys.std.ts:26`)
        // alongside `ourUuid` so Desktop's generated index and key cleanup see all Aizu-generated keys!
        let val = json!({
            "id": id,
            "keyId": key_id,
            "ourServiceId": our_norm,
            "ourUuid": our_norm,
            "publicKey": B64.encode(pubk),
            "privateKey": B64.encode(privk),
            "createdAt": now_ms(),
        });
        let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
        self.upsert_key_json_dedup("preKeys", &id, &raw)
    }

    pub fn remove_pre_key(&self, our_sid: &str, key_id: u32) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let is_pni = our_norm.starts_with("PNI:");
        let id = format!("{our_norm}:{key_id}");
        if is_pni {
            self.conn
                .execute("DELETE FROM preKeys WHERE lower(id) = lower(?1)", [&id])
                .map_err(|e| core_err(format!("remove_pre_key: {e}")))?;
        } else {
            self.conn
                .execute(
                    "DELETE FROM preKeys WHERE lower(id) = lower(?1) OR id = ?2",
                    params![id, key_id.to_string()],
                )
                .map_err(|e| core_err(format!("remove_pre_key: {e}")))?;
        }
        Ok(())
    }

    pub fn try_load_signed_pre_key(
        &self,
        our_sid: &str,
        key_id: u32,
    ) -> Result<Option<(u64, Vec<u8>, Vec<u8>, Vec<u8>)>, CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let is_pni = our_norm.starts_with("PNI:");
        let id = format!("{our_norm}:{key_id}");
        let raw_opt: Option<String> = if is_pni {
            self.conn
                .query_row(
                    "SELECT json FROM signedPreKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_signed_pre_key: {e}")))?
        } else {
            self.conn
                .query_row(
                    "SELECT json FROM signedPreKeys WHERE lower(id) = lower(?1) OR id = ?2 ORDER BY rowid DESC LIMIT 1",
                    params![id, key_id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| core_err(format!("load_signed_pre_key: {e}")))?
        };
        let Some(raw) = raw_opt else {
            return Ok(None);
        };
        let v = serde_json::from_str::<Value>(&raw)
            .map_err(|e| core_err(format!("corrupt signedPreKeys JSON for {id}: {e}")))?;
        let created_at = to_u64(v.get("created_at").or_else(|| v.get("createdAt"))).unwrap_or(0);
        let (Some(pubk), Some(privk)) = (
            v.get("publicKey").and_then(decode_bytes_value),
            v.get("privateKey").and_then(decode_bytes_value),
        ) else {
            return Err(core_err(format!("corrupt signedPreKeys key bytes for {id}")));
        };
        let sig = v.get("signature").and_then(decode_bytes_value).unwrap_or_default();
        Ok(Some((created_at, pubk, privk, sig)))
    }

    /// Return the newest `created_at` (epoch ms) among CONFIRMED `signedPreKeys` for `our_sid`
    /// (ignoring unconfirmed rows saved prior to a failed upload so rotation retries promptly!).
    pub fn latest_signed_pre_key_created_at(&self, our_sid: &str) -> Option<u64> {
        let prefix = format!("{}:%", normalize_service_id(our_sid).to_lowercase());
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM signedPreKeys WHERE lower(id) LIKE ?1")
            .ok()?;
        let rows = stmt.query_map([&prefix], |r| r.get::<_, String>(0)).ok()?;
        let mut newest: Option<u64> = None;
        for raw in rows.flatten() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw)
                && v.get("confirmed").and_then(Value::as_bool) != Some(false)
                && let Some(ts) = to_u64(v.get("created_at").or_else(|| v.get("createdAt")))
                && ts > 0
            {
                newest = Some(newest.map_or(ts, |cur| cur.max(ts)));
            }
        }
        newest
    }

    /// Return the newest `createdAt` (epoch ms) among CONFIRMED last-resort `kyberPreKeys` for
    /// `our_sid` (ignoring unconfirmed rows saved prior to a failed upload so rotation retries!).
    pub fn latest_last_resort_kyber_created_at(&self, our_sid: &str) -> Option<u64> {
        let prefix = format!("{}:%", normalize_service_id(our_sid).to_lowercase());
        let mut stmt = self
            .conn
            .prepare("SELECT json FROM kyberPreKeys WHERE lower(id) LIKE ?1")
            .ok()?;
        let rows = stmt.query_map([&prefix], |r| r.get::<_, String>(0)).ok()?;
        let mut newest: Option<u64> = None;
        for raw in rows.flatten() {
            if let Ok(v) = serde_json::from_str::<Value>(&raw)
                && v.get("isLastResort").and_then(Value::as_bool).unwrap_or(false)
                && v.get("isConfirmed").and_then(Value::as_bool) != Some(false)
                && let Some(ts) = to_u64(v.get("createdAt").or_else(|| v.get("created_at")))
                && ts > 0
            {
                newest = Some(newest.map_or(ts, |cur| cur.max(ts)));
            }
        }
        newest
    }

    /// Return active `(device_id, aci_registration_id)` from SQLite `items` (`uuid_id` +
    /// `registrationIdMap` / legacy `registrationId`) so protocol stores and prekey maintenance
    /// detect same-account relinks even when `our_aci` is unchanged!
    pub fn our_device_and_reg_id(&self) -> (Option<u32>, Option<u32>) {
        let uuid_id = self
            .get_item("uuid_id")
            .and_then(|v| v.as_str().map(ToOwned::to_owned));
        let (aci_opt, dev) = match uuid_id.as_deref() {
            Some(s) => match s.rsplit_once('.') {
                Some((aci, d)) => (
                    Some(normalize_service_id(aci)),
                    d.parse::<u32>().ok(),
                ),
                None => (Some(normalize_service_id(s)), None),
            },
            None => (None, None),
        };
        let dev = dev.or_else(|| {
            self.get_item("number_id")
                .and_then(|v| v.as_str().and_then(|s| s.rsplit_once('.')).and_then(|(_, d)| d.parse::<u32>().ok()))
        });
        let reg = aci_opt
            .as_deref()
            .and_then(|aci| {
                self.get_item("registrationIdMap").and_then(|m| {
                    m.as_object().and_then(|obj| {
                        obj.iter()
                            .find(|(k, _)| normalize_service_id(k).eq_ignore_ascii_case(aci))
                            .and_then(|(_, v)| to_u64(Some(v)))
                            .map(|n| n as u32)
                    })
                })
            })
            .or_else(|| {
                self.get_item("registrationId")
                    .and_then(|v| to_u64(Some(&v)))
                    .map(|n| n as u32)
            });
        (dev, reg)
    }

    pub fn load_signed_pre_key(&self, our_sid: &str, key_id: u32) -> Option<(u64, Vec<u8>, Vec<u8>, Vec<u8>)> {
        self.try_load_signed_pre_key(our_sid, key_id).ok().flatten()
    }

    pub fn save_signed_pre_key(
        &self,
        our_sid: &str,
        key_id: u32,
        created_at: u64,
        pubk: &[u8],
        privk: &[u8],
        sig: &[u8],
    ) -> Result<(), CoreError> {
        self.save_signed_pre_key_with_confirmed(our_sid, key_id, created_at, pubk, privk, sig, true)
    }

    pub fn save_signed_pre_key_with_confirmed(
        &self,
        our_sid: &str,
        key_id: u32,
        created_at: u64,
        pubk: &[u8],
        privk: &[u8],
        sig: &[u8],
        confirmed: bool,
    ) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let id = format!("{our_norm}:{key_id}");
        // Include `ourServiceId` (`ts/SignalProtocolStore.preload.ts:797` + `91-clean-keys.std.ts:49`)
        // alongside `ourUuid` and `created_at` for full Desktop signed-prekey enumeration parity.
        let val = json!({
            "id": id,
            "keyId": key_id,
            "ourServiceId": our_norm,
            "ourUuid": our_norm,
            "created_at": created_at,
            "publicKey": B64.encode(pubk),
            "privateKey": B64.encode(privk),
            "signature": B64.encode(sig),
            "confirmed": confirmed,
        });
        let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
        self.upsert_key_json_dedup("signedPreKeys", &id, &raw)
    }

    /// Mark an already-saved signed EC prekey `confirmed: true` AFTER Signal accepts its upload
    /// (`ts/textsecure/AccountManager.preload.ts:621`) using an in-place `UPDATE` (never `REPLACE`).
    pub fn confirm_signed_pre_key(&self, our_sid: &str, key_id: u32) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let id = format!("{our_norm}:{key_id}");
        let row_opt: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT id, json FROM signedPreKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| core_err(format!("confirm_signed_pre_key load: {e}")))?;
        if let Some((stored_id, raw)) = row_opt
            && let Ok(mut v) = serde_json::from_str::<Value>(&raw)
            && let Some(obj) = v.as_object_mut()
        {
            obj.insert("confirmed".into(), json!(true));
            let updated = serde_json::to_string(&v).map_err(|e| core_err(e.to_string()))?;
            self.conn
                .execute(
                    "UPDATE signedPreKeys SET json = ?2 WHERE id = ?1",
                    params![stored_id, updated],
                )
                .map_err(|e| core_err(format!("confirm_signed_pre_key update: {e}")))?;
        }
        Ok(())
    }

    fn try_load_kyber_pre_key_with_id(
        &self,
        our_sid: &str,
        key_id: u32,
    ) -> Result<Option<(String, Vec<u8>, bool)>, CoreError> {
        let id = format!("{}:{key_id}", normalize_service_id(our_sid));
        let Some((stored_id, raw)): Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT id, json FROM kyberPreKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| core_err(format!("load_kyber_pre_key: {e}")))?
        else {
            return Ok(None);
        };
        let v = serde_json::from_str::<Value>(&raw)
            .map_err(|e| core_err(format!("corrupt kyberPreKeys JSON for {id}: {e}")))?;
        let serialized = v
            .get("data")
            .or_else(|| v.get("serialized"))
            .or_else(|| v.get("record"))
            .and_then(decode_bytes_value)
            .ok_or_else(|| core_err(format!("corrupt kyberPreKeys data bytes for {id}")))?;
        let is_last_resort = v.get("isLastResort").and_then(Value::as_bool).unwrap_or(false);
        Ok(Some((stored_id, serialized, is_last_resort)))
    }

    pub fn try_load_kyber_pre_key(&self, our_sid: &str, key_id: u32) -> Result<Option<(Vec<u8>, bool)>, CoreError> {
        Ok(self
            .try_load_kyber_pre_key_with_id(our_sid, key_id)?
            .map(|(_, ser, lr)| (ser, lr)))
    }

    pub fn load_kyber_pre_key(&self, our_sid: &str, key_id: u32) -> Option<(Vec<u8>, bool)> {
        self.try_load_kyber_pre_key(our_sid, key_id).ok().flatten()
    }

    pub fn save_kyber_pre_key(
        &self,
        our_sid: &str,
        key_id: u32,
        serialized: &[u8],
        is_last_resort: bool,
    ) -> Result<(), CoreError> {
        self.save_kyber_pre_key_with_confirmed(our_sid, key_id, serialized, is_last_resort, true)
    }

    pub fn save_kyber_pre_key_with_confirmed(
        &self,
        our_sid: &str,
        key_id: u32,
        serialized: &[u8],
        is_last_resort: bool,
        confirmed: bool,
    ) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let id = format!("{our_norm}:{key_id}");
        // Write Signal-Desktop's canonical schema (`data` + `ourServiceId`) for full bidirectional
        // profile compatibility (`ts/SignalProtocolStore.preload.ts:512-521`).
        let val = json!({
            "id": id,
            "keyId": key_id,
            "ourServiceId": our_norm,
            "data": B64.encode(serialized),
            "isLastResort": is_last_resort,
            "isConfirmed": confirmed,
            "createdAt": now_ms(),
        });
        let raw = serde_json::to_string(&val).map_err(|e| core_err(e.to_string()))?;
        self.upsert_key_json_dedup("kyberPreKeys", &id, &raw)
    }

    /// Mark an already-saved Kyber prekey `isConfirmed: true` AFTER Signal accepts its upload
    /// (`ts/textsecure/AccountManager.preload.ts:621`) using an in-place `UPDATE` — NEVER
    /// `INSERT OR REPLACE`, which triggers `ON DELETE CASCADE` on `kyberPreKey_triples` and
    /// would erase replay-detection triples recorded between upload and confirmation!
    pub fn confirm_kyber_pre_key(&self, our_sid: &str, key_id: u32) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let id = format!("{our_norm}:{key_id}");
        let row_opt: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT id, json FROM kyberPreKeys WHERE lower(id) = lower(?1) ORDER BY rowid DESC LIMIT 1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| core_err(format!("confirm_kyber_pre_key load: {e}")))?;
        if let Some((stored_id, raw)) = row_opt
            && let Ok(mut v) = serde_json::from_str::<Value>(&raw)
            && let Some(obj) = v.as_object_mut()
        {
            obj.insert("isConfirmed".into(), json!(true));
            let updated = serde_json::to_string(&v).map_err(|e| core_err(e.to_string()))?;
            self.conn
                .execute(
                    "UPDATE kyberPreKeys SET json = ?2 WHERE id = ?1",
                    params![stored_id, updated],
                )
                .map_err(|e| core_err(format!("confirm_kyber_pre_key update: {e}")))?;
        }
        Ok(())
    }

    pub fn mark_kyber_pre_key_used(
        &self,
        our_sid: &str,
        key_id: u32,
        ec_prekey_id: u32,
        base_key: &[u8],
    ) -> Result<(), CoreError> {
        if let Some((stored_id, _, is_last_resort)) = self.try_load_kyber_pre_key_with_id(our_sid, key_id)? {
            if is_last_resort {
                if table_exists(&self.conn, "kyberPreKey_triples") {
                    self.conn
                        .execute(
                            "INSERT INTO kyberPreKey_triples (id, signedPreKeyId, baseKey) VALUES (?1, ?2, ?3)",
                            params![stored_id, ec_prekey_id as i64, base_key],
                        )
                        .map_err(|e| core_err(format!("kyber replay detected: {e}")))?;
                }
            } else {
                self.conn
                    .execute("DELETE FROM kyberPreKeys WHERE lower(id) = lower(?1)", [&stored_id])
                    .map_err(|e| core_err(format!("delete used one-time kyber prekey: {e}")))?;
            }
        }
        Ok(())
    }

    pub fn load_all_sessions_for_service_id(&self, our_sid: &str, remote_sid: &str) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        for dev in self.device_ids_for_service_id(our_sid, remote_sid) {
            if let Some(blob) = self.load_session(our_sid, remote_sid, dev) {
                out.push((dev, blob));
            }
        }
        out
    }

    /// Resolve a contact's Signal-Desktop `SealedSenderMode` (`0=UNKNOWN, 1=ENABLED, 2=DISABLED,
    /// 3=UNRESTRICTED`) and optional 16-byte `UnidentifiedAccessKey` (`accessKey` or derived from
    /// 32-byte `profileKey` via `zkgroup::profiles::ProfileKey::derive_access_key`).
    pub fn contact_sealed_sender_info(&self, service_id: &str) -> (SealedSenderMode, Option<[u8; 16]>) {
        let Some(cid) = self.find_conversation_id_by_service_id(service_id) else {
            return (SealedSenderMode::Unknown, None);
        };
        let Some(convo) = self.get_conversation_raw(&cid) else {
            return (SealedSenderMode::Unknown, None);
        };
        let mode = convo
            .get("sealedSender")
            .and_then(Value::as_i64)
            .map(SealedSenderMode::from_i64)
            .unwrap_or(SealedSenderMode::Unknown);
        if mode == SealedSenderMode::Disabled {
            return (mode, None);
        }
        if let Some(ak_val) = convo.get("accessKey")
            && let Some(arr) = decode_fixed_bytes::<16>(ak_val)
        {
            return (mode, Some(arr));
        }
        if let Some(pk_val) = convo.get("profileKey")
            && let Some(pk_arr) = decode_fixed_bytes::<32>(pk_val)
        {
            let pk = zkgroup::profiles::ProfileKey::create(pk_arr);
            return (mode, Some(pk.derive_access_key()));
        }
        (mode, None)
    }

    /// Resolve a contact's 16-byte Sealed Sender `UnidentifiedAccessKey` (returns `None` if
    /// `sealedSender == 2` (`DISABLED`) or no key material is present).
    pub fn contact_access_key(&self, service_id: &str) -> Option<[u8; 16]> {
        let (mode, ak) = self.contact_sealed_sender_info(service_id);
        if mode == SealedSenderMode::Disabled {
            None
        } else {
            ak
        }
    }

    pub fn set_contact_sealed_sender_mode(
        &self,
        service_id: &str,
        mode: SealedSenderMode,
    ) -> Result<(), CoreError> {
        if self.read_only {
            return Ok(());
        }
        let Some(cid) = self.find_conversation_id_by_service_id(service_id) else {
            return Ok(());
        };
        let Some(mut convo) = self.get_conversation_raw(&cid) else {
            return Ok(());
        };
        let new_val = mode as i64;
        if convo.get("sealedSender").and_then(Value::as_i64) == Some(new_val) {
            return Ok(());
        }
        if let Some(obj) = convo.as_object_mut() {
            obj.insert("sealedSender".into(), json!(new_val));
        }
        self.upsert_conversation_raw(&cid, &convo)
    }

    pub fn load_sender_key_info(&self, conversation_id: &str) -> Option<SenderKeyInfo> {
        let convo = self.get_conversation_raw(conversation_id)?;
        let raw = convo.get("senderKeyInfo")?;
        serde_json::from_value(raw.clone()).ok()
    }

    pub fn save_sender_key_info(&self, conversation_id: &str, info: &SenderKeyInfo) -> Result<(), CoreError> {
        let mut convo = self
            .get_conversation_raw(conversation_id)
            .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
        if let Some(obj) = convo.as_object_mut() {
            obj.insert(
                "senderKeyInfo".into(),
                serde_json::to_value(info).map_err(|e| core_err(e.to_string()))?,
            );
        }
        self.upsert_conversation_raw(conversation_id, &convo)
    }

    /// Remove `(service_id, device_id)` from `senderKeyInfo.memberDevices` on every group
    /// conversation that contains that device, forcing our next group send to re-distribute SKDM
    /// (called on incoming `DecryptionErrorMessage` or session archive).
    pub fn remove_device_from_group_sender_key_info(
        &self,
        service_id: &str,
        device_id: u32,
    ) -> usize {
        if self.read_only {
            return 0;
        }
        let norm = normalize_service_id(service_id);
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id, json FROM conversations WHERE type = 'group'")
        else {
            return 0;
        };
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        drop(stmt);

        let mut updated = 0usize;
        for (cid, raw_str) in rows {
            let Ok(mut convo) = serde_json::from_str::<Value>(&raw_str) else {
                continue;
            };
            let Some(sk_val) = convo.get("senderKeyInfo") else {
                continue;
            };
            let Ok(mut info) = serde_json::from_value::<SenderKeyInfo>(sk_val.clone()) else {
                continue;
            };
            let before = info.member_devices.len();
            info.member_devices
                .retain(|d| !(d.id == device_id && normalize_service_id(&d.service_id) == norm));
            if info.member_devices.len() != before
                && let Ok(new_val) = serde_json::to_value(&info)
                && let Some(obj) = convo.as_object_mut()
            {
                obj.insert("senderKeyInfo".into(), new_val);
                if self.upsert_conversation_raw(&cid, &convo).is_ok() {
                    updated += 1;
                }
            }
        }
        updated
    }

    pub fn load_group_send_endorsements(&self, group_id_b64: &str) -> Option<StoredGroupEndorsements> {
        if !table_exists(&self.conn, "groupSendCombinedEndorsement")
            || !table_exists(&self.conn, "groupSendMemberEndorsement")
        {
            return None;
        }
        // Read combined + member rows from one consistent SQLite snapshot and verify matching expirations.
        let use_tx = self.conn.execute_batch("BEGIN DEFERRED").is_ok();
        let result = (|| -> Option<StoredGroupEndorsements> {
            let (expiration, combined): (i64, Vec<u8>) = self
                .conn
                .query_row(
                    "SELECT expiration, endorsement FROM groupSendCombinedEndorsement WHERE groupId = ?1 LIMIT 1",
                    [group_id_b64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .ok()??;
            if expiration <= 0 || combined.is_empty() {
                return None;
            }
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT memberAci, expiration, endorsement FROM groupSendMemberEndorsement WHERE groupId = ?1",
                )
                .ok()?;
            let rows = stmt
                .query_map([group_id_b64], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?))
                })
                .ok()?;
            let mut member_endorsements = HashMap::new();
            for row in rows {
                let (aci, m_exp, blob) = row.ok()?;
                if m_exp != expiration || blob.is_empty() {
                    return None;
                }
                member_endorsements.insert(normalize_service_id(&aci), blob);
            }
            if member_endorsements.is_empty() {
                return None;
            }
            Some(StoredGroupEndorsements {
                group_id: group_id_b64.to_owned(),
                expiration: expiration as u64,
                combined_endorsement: combined,
                member_endorsements,
            })
        })();
        if use_tx {
            let _ = self.conn.execute_batch("COMMIT");
        }
        result
    }

    pub fn clear_group_send_endorsements(&self, group_id_b64: &str) -> Result<(), CoreError> {
        if self.read_only {
            return Ok(());
        }
        if table_exists(&self.conn, "groupSendCombinedEndorsement") {
            self.conn
                .execute(
                    "DELETE FROM groupSendCombinedEndorsement WHERE groupId = ?1",
                    [group_id_b64],
                )
                .map_err(|e| core_err(format!("clear combined endorsement: {e}")))?;
        }
        if table_exists(&self.conn, "groupSendMemberEndorsement") {
            self.conn
                .execute(
                    "DELETE FROM groupSendMemberEndorsement WHERE groupId = ?1",
                    [group_id_b64],
                )
                .map_err(|e| core_err(format!("clear member endorsements: {e}")))?;
        }
        Ok(())
    }

    pub fn replace_group_send_endorsements(
        &self,
        group_id_b64: &str,
        expiration_secs: u64,
        combined: &[u8],
        members: &[(String, Vec<u8>)],
    ) -> Result<(), CoreError> {
        ensure_group_send_endorsement_tables(&self.conn)?;
        self.conn
            .execute_batch("SAVEPOINT replace_gse_sp")
            .map_err(|e| core_err(format!("replace_gse savepoint: {e}")))?;
        let res: Result<(), rusqlite::Error> = (|| {
            self.conn.execute(
                "DELETE FROM groupSendCombinedEndorsement WHERE groupId = ?1",
                [group_id_b64],
            )?;
            self.conn.execute(
                "DELETE FROM groupSendMemberEndorsement WHERE groupId = ?1",
                [group_id_b64],
            )?;
            self.conn.execute(
                "INSERT OR REPLACE INTO groupSendCombinedEndorsement (groupId, expiration, endorsement)
                 VALUES (?1, ?2, ?3)",
                params![group_id_b64, expiration_secs as i64, combined],
            )?;
            let mut ins = self.conn.prepare(
                "INSERT OR REPLACE INTO groupSendMemberEndorsement (groupId, memberAci, expiration, endorsement)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (member_aci, blob) in members {
                let norm_aci = normalize_service_id(member_aci);
                ins.execute(params![group_id_b64, norm_aci, expiration_secs as i64, blob])?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT replace_gse_sp")
                    .map_err(|e| core_err(format!("replace_gse release: {e}")))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT replace_gse_sp; RELEASE SAVEPOINT replace_gse_sp",
                );
                Err(core_err(format!("replace_group_send_endorsements: {e}")))
            }
        }
    }

    /// Load a SenderKey record while distinguishing genuine absence (`Ok(None)`) from transient
    /// SQLite I/O or lock errors (`Err(...)`).
    pub fn try_load_sender_key(
        &self,
        our_sid: &str,
        sender_sid: &str,
        device_id: u32,
        distribution_id: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let sender_norm = normalize_service_id(sender_sid);
        let dist_norm = distribution_id.trim().to_lowercase();
        let canonical_id = format!("{our_norm}:{sender_norm}.{device_id}--{dist_norm}");
        let legacy_id = format!("{sender_norm}.{device_id}--{dist_norm}");

        let canonical: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT data, COALESCE(lastUpdatedDate, 0) FROM senderKeys WHERE id = ?1 LIMIT 1",
                [&canonical_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| core_err(format!("load_sender_key(canonical): {e}")))?;
        let legacy: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT data, COALESCE(lastUpdatedDate, 0) FROM senderKeys WHERE id = ?1 LIMIT 1",
                [&legacy_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| core_err(format!("load_sender_key(legacy): {e}")))?;

        Ok(match (canonical, legacy) {
            (Some((c_data, c_ts)), Some((l_data, l_ts))) => {
                if l_ts > c_ts {
                    Some(l_data)
                } else {
                    Some(c_data)
                }
            }
            (Some((c_data, _)), None) => Some(c_data),
            (None, Some((l_data, _))) => Some(l_data),
            (None, None) => None,
        })
    }

    pub fn load_sender_key(
        &self,
        our_sid: &str,
        sender_sid: &str,
        device_id: u32,
        distribution_id: &str,
    ) -> Option<Vec<u8>> {
        self.try_load_sender_key(our_sid, sender_sid, device_id, distribution_id)
            .ok()
            .flatten()
    }

    pub fn store_sender_key(
        &self,
        our_sid: &str,
        sender_sid: &str,
        device_id: u32,
        distribution_id: &str,
        data: &[u8],
    ) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let sender_norm = normalize_service_id(sender_sid);
        let dist_norm = distribution_id.trim().to_lowercase();
        let canonical_sender = format!("{our_norm}:{sender_norm}.{device_id}");
        let canonical_id = format!("{canonical_sender}--{dist_norm}");
        let legacy_id = format!("{sender_norm}.{device_id}--{dist_norm}");

        self.conn
            .execute_batch("SAVEPOINT store_sk_sp")
            .map_err(|e| core_err(format!("store_sender_key savepoint: {e}")))?;
        let res: Result<(), rusqlite::Error> = (|| {
            self.conn
                .execute("DELETE FROM senderKeys WHERE id = ?1", [&legacy_id])?;
            self.conn.execute(
                "INSERT OR REPLACE INTO senderKeys (id, senderId, distributionId, data, lastUpdatedDate)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![canonical_id, canonical_sender, dist_norm, data, now_ms() as i64],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT store_sk_sp")
                    .map_err(|e| core_err(format!("store_sender_key release: {e}")))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT store_sk_sp; RELEASE SAVEPOINT store_sk_sp",
                );
                Err(core_err(format!("store_sender_key: {e}")))
            }
        }
    }

    pub fn remove_sender_key(
        &self,
        our_sid: &str,
        sender_sid: &str,
        device_id: u32,
        distribution_id: &str,
    ) -> Result<(), CoreError> {
        let our_norm = normalize_service_id(our_sid);
        let sender_norm = normalize_service_id(sender_sid);
        let dist_norm = distribution_id.trim().to_lowercase();
        let canonical_id = format!("{our_norm}:{sender_norm}.{device_id}--{dist_norm}");
        let legacy_id = format!("{sender_norm}.{device_id}--{dist_norm}");
        self.conn
            .execute(
                "DELETE FROM senderKeys WHERE id = ?1 OR id = ?2",
                params![canonical_id, legacy_id],
            )
            .map_err(|e| core_err(format!("remove_sender_key: {e}")))?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Internal row hydration helpers
    // -------------------------------------------------------------------------

    fn message_select_columns(&self) -> String {
        let wanted = [
            "id",
            "json",
            "body",
            "conversationId",
            "type",
            "sent_at",
            "received_at",
            "timestamp",
            "serverTimestamp",
            "source",
            "sourceServiceId",
            "sourceDevice",
            "expireTimer",
            "expirationStartTimestamp",
            "isViewOnce",
            "isErased",
            "readStatus",
            "storyId",
        ];
        wanted
            .iter()
            .map(|c| {
                if self.message_cols.contains(*c) {
                    (*c).to_owned()
                } else {
                    format!("NULL AS {c}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn hydrate_message_row(&self, row: &rusqlite::Row<'_>) -> Value {
        let id: String = row.get(0).unwrap_or_default();
        let raw_json: String = row.get(1).unwrap_or_else(|_| "{}".into());
        let mut val: Value = serde_json::from_str(&raw_json).unwrap_or_else(|_| json!({}));
        let Some(obj) = val.as_object_mut() else {
            return json!({ "id": id });
        };
        obj.insert("id".into(), Value::String(id));

        if let Ok(Some(s)) = row.get::<_, Option<String>>(2) {
            obj.insert("body".into(), Value::String(s));
        }
        if let Ok(Some(s)) = row.get::<_, Option<String>>(3) {
            obj.insert("conversationId".into(), Value::String(s));
        }
        if let Ok(Some(s)) = row.get::<_, Option<String>>(4) {
            obj.insert("type".into(), Value::String(s));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(5) {
            obj.insert("sent_at".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(6) {
            obj.insert("received_at".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(7) {
            obj.insert("timestamp".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(8) {
            obj.insert("serverTimestamp".into(), json!(n));
        }
        if let Ok(Some(s)) = row.get::<_, Option<String>>(9) {
            obj.insert("source".into(), Value::String(s));
        }
        if let Ok(Some(s)) = row.get::<_, Option<String>>(10) {
            obj.insert("sourceServiceId".into(), Value::String(s));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(11) {
            obj.insert("sourceDevice".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(12) {
            obj.insert("expireTimer".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(13) {
            obj.insert("expirationStartTimestamp".into(), json!(n));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(14) {
            obj.insert("isViewOnce".into(), json!(n == 1));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(15) {
            obj.insert("isErased".into(), json!(n == 1));
        }
        if let Ok(Some(n)) = row.get::<_, Option<i64>>(16) {
            obj.insert("readStatus".into(), json!(n));
        }
        if let Ok(Some(s)) = row.get::<_, Option<String>>(17) {
            obj.insert("storyId".into(), Value::String(s));
        }
        val
    }

    fn load_attachments_for_messages(&self, message_ids: &[String]) -> HashMap<String, Vec<Value>> {
        let mut map: HashMap<String, Vec<Value>> = HashMap::new();
        if !self.has_message_attachments || message_ids.is_empty() {
            return map;
        }
        let has_flags = self.attachment_cols.contains("flags");
        for chunk in message_ids.chunks(80) {
            let placeholders: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
            let flags_col = if has_flags { ", flags" } else { "" };
            let sql = format!(
                "SELECT messageId, orderInMessage, size, contentType, path, localKey, caption,
                        fileName, blurHash, height, width, version, digest, key,
                        transitCdnKey, transitCdnNumber,
                        thumbnailPath, thumbnailLocalKey, thumbnailVersion, thumbnailSize{flags_col}
                 FROM message_attachments
                 WHERE messageId IN ({}) AND editHistoryIndex = -1 AND attachmentType = 'attachment'
                 ORDER BY orderInMessage ASC",
                placeholders.join(", ")
            );
            let Ok(mut stmt) = self.conn.prepare(&sql) else {
                continue;
            };
            let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
                let mid: String = r.get(0)?;
                let order_in_msg: i64 = r.get(1).unwrap_or(0);
                let size: Option<i64> = r.get::<_, Option<i64>>(2).ok().flatten().filter(|&s| s >= 0);
                let ct: String = r.get(3).unwrap_or_else(|_| "application/octet-stream".into());
                let path: Option<String> = r.get(4).ok().flatten();
                let local_key: Option<String> = r.get(5).ok().flatten();
                let caption: Option<String> = r.get(6).ok().flatten();
                let file_name: Option<String> = r.get(7).ok().flatten();
                let blur_hash: Option<String> = r.get(8).ok().flatten();
                let height: Option<i64> = r.get(9).ok().flatten();
                let width: Option<i64> = r.get(10).ok().flatten();
                let version: Option<i64> = r.get(11).ok().flatten();
                let digest: Option<String> = r.get(12).ok().flatten();
                let key: Option<String> = r.get(13).ok().flatten();
                let cdn_key: Option<String> = r.get(14).ok().flatten();
                let cdn_num: Option<i64> = r.get(15).ok().flatten();
                let thumb_path: Option<String> = r.get(16).ok().flatten();
                let thumb_key: Option<String> = r.get(17).ok().flatten();
                let thumb_ver: Option<i64> = r.get(18).ok().flatten();
                let thumb_sz: Option<i64> = r.get(19).ok().flatten();
                let flags: Option<i64> = if has_flags { r.get(20).ok().flatten() } else { None };

                let pending = path.is_none() && cdn_key.is_some();
                let mut att = json!({
                    "orderInMessage": order_in_msg,
                    "size": size,
                    "contentType": ct,
                    "path": path,
                    "localKey": local_key,
                    "caption": caption,
                    "fileName": file_name,
                    "blurHash": blur_hash,
                    "height": height,
                    "width": width,
                    "version": version,
                    "digest": digest,
                    "key": key,
                    "cdnKey": cdn_key,
                    "cdnNumber": cdn_num,
                    "flags": flags,
                    "pending": pending,
                });
                if let Some(tp) = thumb_path {
                    att["thumbnail"] = json!({
                        "path": tp,
                        "localKey": thumb_key,
                        "version": thumb_ver,
                        "size": thumb_sz,
                    });
                }
                Ok((mid, att))
            }) else {
                continue;
            };
            for item in rows.flatten() {
                map.entry(item.0).or_default().push(item.1);
            }
        }
        map
    }
}

// =============================================================================
// Schema bootstrap for fresh databases (QR linking & unit tests)
// =============================================================================

fn bootstrap_fresh_schema(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS items (
            id STRING PRIMARY KEY ASC,
            json TEXT
        );
        CREATE TABLE IF NOT EXISTS conversations (
            id STRING PRIMARY KEY ASC,
            json TEXT,
            active_at INTEGER,
            type STRING,
            members TEXT,
            name TEXT,
            profileName TEXT,
            e164 TEXT,
            serviceId TEXT,
            groupId TEXT,
            expireTimerVersion INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS conversations_active ON conversations (active_at) WHERE active_at IS NOT NULL;
        CREATE INDEX IF NOT EXISTS conversations_e164 ON conversations (e164);
        CREATE INDEX IF NOT EXISTS conversations_serviceId ON conversations (serviceId);
        CREATE INDEX IF NOT EXISTS conversations_groupId ON conversations (groupId);
        CREATE TABLE IF NOT EXISTS messages (
            id STRING PRIMARY KEY ASC,
            json TEXT,
            body TEXT,
            conversationId STRING,
            type STRING,
            sent_at INTEGER,
            received_at INTEGER,
            received_at_ms INTEGER,
            timestamp INTEGER,
            serverTimestamp INTEGER,
            serverGuid STRING,
            source STRING,
            sourceServiceId STRING,
            sourceDevice INTEGER,
            expireTimer INTEGER,
            expirationStartTimestamp INTEGER,
            expiresAt INT GENERATED ALWAYS AS (ifnull(expirationStartTimestamp + (expireTimer * 1000), 9007199254740991)),
            isViewOnce INTEGER,
            isErased INTEGER,
            readStatus INTEGER DEFAULT 0,
            seenStatus INTEGER DEFAULT 0,
            unread INTEGER,
            storyId STRING,
            hasAttachments INTEGER DEFAULT 0,
            hasFileAttachments INTEGER DEFAULT 0,
            hasVisualMediaAttachments INTEGER DEFAULT 0,
            schemaVersion INTEGER DEFAULT 10
        );
        CREATE INDEX IF NOT EXISTS messages_conversation ON messages (conversationId, received_at);
        CREATE INDEX IF NOT EXISTS messages_sent_at ON messages (sent_at);
        CREATE INDEX IF NOT EXISTS messages_expires_at ON messages (expiresAt);
        CREATE TABLE IF NOT EXISTS message_attachments (
            messageId TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            editHistoryIndex INTEGER NOT NULL,
            attachmentType TEXT NOT NULL,
            orderInMessage INTEGER NOT NULL,
            conversationId TEXT NOT NULL,
            sentAt INTEGER NOT NULL,
            size INTEGER NOT NULL,
            contentType TEXT NOT NULL,
            path TEXT,
            plaintextHash TEXT,
            localKey TEXT,
            caption TEXT,
            fileName TEXT,
            blurHash TEXT,
            height INTEGER,
            width INTEGER,
            digest TEXT,
            key TEXT,
            version INTEGER,
            pending INTEGER DEFAULT 0,
            transitCdnKey TEXT,
            transitCdnNumber INTEGER,
            thumbnailPath TEXT,
            thumbnailLocalKey TEXT,
            thumbnailVersion INTEGER,
            thumbnailSize INTEGER,
            messageType TEXT,
            receivedAt INTEGER,
            receivedAtMs INTEGER,
            isViewOnce INTEGER,
            flags INTEGER,
            PRIMARY KEY (messageId, editHistoryIndex, attachmentType, orderInMessage)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT NOT NULL PRIMARY KEY,
            ourServiceId TEXT NOT NULL,
            serviceId TEXT NOT NULL,
            conversationId TEXT NOT NULL,
            deviceId INTEGER NOT NULL,
            record BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identityKeys (
            id STRING PRIMARY KEY ASC,
            json TEXT
        );
        CREATE TABLE IF NOT EXISTS preKeys (
            id STRING PRIMARY KEY ASC,
            json TEXT
        );
        CREATE TABLE IF NOT EXISTS signedPreKeys (
            id STRING PRIMARY KEY ASC,
            json TEXT
        );
        CREATE TABLE IF NOT EXISTS kyberPreKeys (
            id STRING PRIMARY KEY NOT NULL,
            json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS kyberPreKey_triples (
            id TEXT NOT NULL REFERENCES kyberPreKeys(id) ON DELETE CASCADE,
            signedPreKeyId INTEGER NOT NULL,
            baseKey BLOB NOT NULL,
            UNIQUE(id, signedPreKeyId, baseKey) ON CONFLICT FAIL
        );
        CREATE TABLE IF NOT EXISTS edited_messages (
            conversationId STRING,
            messageId STRING REFERENCES messages(id) ON DELETE CASCADE,
            sentAt INTEGER,
            readStatus INTEGER
        );
        CREATE INDEX IF NOT EXISTS edited_messages_sent_at ON edited_messages (sentAt);
        CREATE INDEX IF NOT EXISTS edited_messages_sent_at ON edited_messages (sentAt);
        CREATE INDEX IF NOT EXISTS edited_messages_unread ON edited_messages (readStatus, conversationId);
        CREATE TABLE IF NOT EXISTS sendLogPayloads (
            id INTEGER PRIMARY KEY ASC,
            timestamp INTEGER NOT NULL,
            contentHint INTEGER NOT NULL,
            proto BLOB NOT NULL,
            urgent INTEGER,
            hasPniSignatureMessage INTEGER
        );
        CREATE INDEX IF NOT EXISTS sendLogPayloadsByTimestamp ON sendLogPayloads (timestamp);
        CREATE TABLE IF NOT EXISTS sendLogRecipients (
            payloadId INTEGER NOT NULL,
            recipientServiceId STRING NOT NULL,
            deviceId INTEGER NOT NULL,
            PRIMARY KEY (payloadId, recipientServiceId, deviceId),
            CONSTRAINT sendLogRecipientsForeignKey
                FOREIGN KEY (payloadId)
                REFERENCES sendLogPayloads(id)
                ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS sendLogRecipientsByRecipient ON sendLogRecipients (recipientServiceId, deviceId);
        CREATE TABLE IF NOT EXISTS sendLogMessageIds (
            payloadId INTEGER NOT NULL,
            messageId STRING NOT NULL,
            PRIMARY KEY (payloadId, messageId),
            CONSTRAINT sendLogMessageIdsForeignKey
                FOREIGN KEY (payloadId)
                REFERENCES sendLogPayloads(id)
                ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS sendLogMessageIdsByMessage ON sendLogMessageIds (messageId);
        CREATE TRIGGER IF NOT EXISTS messages_on_delete AFTER DELETE ON messages BEGIN
            DELETE FROM sendLogPayloads WHERE id IN (
                SELECT payloadId FROM sendLogMessageIds WHERE messageId = old.id
            );
        END;
        CREATE TABLE IF NOT EXISTS senderKeys (
            id TEXT PRIMARY KEY NOT NULL,
            senderId TEXT NOT NULL,
            distributionId TEXT NOT NULL,
            data BLOB NOT NULL,
            lastUpdatedDate INTEGER NOT NULL
        );
        -- Standalone Aizu profiles live under `~/.config/aizome/aizu-profile` (separate from
        -- Signal-Desktop's `~/.config/Signal`). Mark user_version above Desktop's forward migrator
        -- so mistakenly pointing Signal-Desktop at an Aizu-bootstrapped DB fails cleanly upfront
        -- (`DBVersionFromFutureError`) instead of attempting partial v16->v17 schema migrations.
        PRAGMA user_version = 999999;",
    )
    .map_err(|e| core_err(format!("bootstrap fresh schema: {e}")))?;
    ensure_group_send_endorsement_tables(conn)?;
    Ok(())
}

fn ensure_group_send_endorsement_tables(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS groupSendCombinedEndorsement (
            groupId TEXT NOT NULL PRIMARY KEY,
            expiration INTEGER NOT NULL,
            endorsement BLOB NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS groupSendMemberEndorsement (
            groupId TEXT NOT NULL,
            memberAci TEXT NOT NULL,
            expiration INTEGER NOT NULL,
            endorsement BLOB NOT NULL,
            PRIMARY KEY (groupId, memberAci)
        ) STRICT;",
    )
    .map_err(|e| core_err(format!("ensure groupSendEndorsement tables: {e}")))?;
    Ok(())
}

/// Normalize any pre-existing lowercase `pni:` primary keys written by earlier Aizu builds
/// to canonical uppercase `PNI:` across key and session tables (respecting `kyberPreKey_triples` FK).
fn normalize_lowercase_pni_keys(conn: &Connection) -> Result<(), CoreError> {
    let rewrite_json_pni = |raw: &str, new_id: &str| -> String {
        let Ok(mut v) = serde_json::from_str::<Value>(raw) else {
            return raw.to_owned();
        };
        if let Some(obj) = v.as_object_mut() {
            if obj.get("id").and_then(Value::as_str).is_some() {
                obj.insert("id".into(), Value::String(new_id.to_owned()));
            }
            if let Some(our) = obj.get("ourUuid").and_then(Value::as_str).map(normalize_service_id) {
                obj.insert("ourUuid".into(), Value::String(our));
            }
            if let Some(our) = obj.get("ourServiceId").and_then(Value::as_str).map(normalize_service_id) {
                obj.insert("ourServiceId".into(), Value::String(our));
            }
        }
        serde_json::to_string(&v).unwrap_or_else(|_| raw.to_owned())
    };

    conn.execute_batch("SAVEPOINT normalize_pni_sp")
        .map_err(|e| core_err(format!("normalize_pni savepoint: {e}")))?;

    let res: Result<(), rusqlite::Error> = (|| {
        // 1. kyberPreKeys (+ reparent kyberPreKey_triples before deleting old parent row)
        if table_exists(conn, "kyberPreKeys") {
            let has_triples = table_exists(conn, "kyberPreKey_triples");
            let mut stmt = conn.prepare("SELECT id, json FROM kyberPreKeys WHERE id GLOB 'pni:*'")?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .flatten()
                .collect();
            drop(stmt);
            for (old_id, raw) in rows {
                let new_id = format!("PNI:{}", &old_id[4..]);
                let exists: bool = conn
                    .query_row("SELECT 1 FROM kyberPreKeys WHERE id = ?1", [&new_id], |_| Ok(()))
                    .optional()?
                    .is_some();
                if !exists {
                    let fixed_json = rewrite_json_pni(&raw, &new_id);
                    conn.execute(
                        "INSERT INTO kyberPreKeys (id, json) VALUES (?1, ?2)",
                        params![new_id, fixed_json],
                    )?;
                }
                if has_triples {
                    conn.execute(
                        "UPDATE OR IGNORE kyberPreKey_triples SET id = ?1 WHERE id = ?2",
                        params![new_id, old_id],
                    )?;
                    conn.execute("DELETE FROM kyberPreKey_triples WHERE id = ?1", [&old_id])?;
                }
                conn.execute("DELETE FROM kyberPreKeys WHERE id = ?1", [&old_id])?;
            }
        }

        // 2. identityKeys, preKeys, signedPreKeys
        for table in ["identityKeys", "preKeys", "signedPreKeys"] {
            if !table_exists(conn, table) {
                continue;
            }
            let sel_sql = format!("SELECT id, json FROM {table} WHERE id GLOB 'pni:*' ORDER BY rowid DESC");
            let mut stmt = conn.prepare(&sel_sql)?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .flatten()
                .collect();
            drop(stmt);
            let exists_sql = format!("SELECT 1 FROM {table} WHERE id = ?1");
            let ins_sql = format!("INSERT INTO {table} (id, json) VALUES (?1, ?2)");
            let del_sql = format!("DELETE FROM {table} WHERE id = ?1");
            for (old_id, raw) in rows {
                let new_id = format!("PNI:{}", &old_id[4..]);
                let exists: bool = conn
                    .query_row(&exists_sql, [&new_id], |_| Ok(()))
                    .optional()?
                    .is_some();
                if !exists {
                    let fixed_json = rewrite_json_pni(&raw, &new_id);
                    conn.execute(&ins_sql, params![new_id, fixed_json])?;
                }
                conn.execute(&del_sql, [&old_id])?;
            }
        }

        // 3. sessions (`ourServiceId` or `serviceId` or `id` with lowercase `pni:`)
        if table_exists(conn, "sessions") {
            let mut stmt = conn.prepare(
                "SELECT id, ourServiceId, serviceId, conversationId, deviceId, record \
                 FROM sessions \
                 WHERE id GLOB '*pni:*' OR ourServiceId GLOB 'pni:*' OR serviceId GLOB 'pni:*' \
                 ORDER BY rowid DESC",
            )?;
            let rows: Vec<(String, String, String, String, i64, Vec<u8>)> = stmt
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                })?
                .flatten()
                .collect();
            drop(stmt);
            for (old_id, our_s, rem_s, cid, dev, rec) in rows {
                let our_norm = normalize_service_id(&our_s);
                let rem_norm = normalize_service_id(&rem_s);
                let new_id = format!("{our_norm}:{rem_norm}.{dev}");
                let exists: bool = conn
                    .query_row("SELECT 1 FROM sessions WHERE id = ?1", [&new_id], |_| Ok(()))
                    .optional()?
                    .is_some();
                if !exists {
                    conn.execute(
                        "INSERT INTO sessions (id, ourServiceId, serviceId, conversationId, deviceId, record) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![new_id, our_norm, rem_norm, cid, dev, rec],
                    )?;
                }
                if old_id != new_id {
                    conn.execute("DELETE FROM sessions WHERE id = ?1", [&old_id])?;
                }
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("RELEASE SAVEPOINT normalize_pni_sp")
                .map_err(|e| core_err(format!("normalize_pni release: {e}")))?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT normalize_pni_sp; RELEASE SAVEPOINT normalize_pni_sp",
            );
            Err(core_err(format!("normalize_pni: {e}")))
        }
    }
}

// =============================================================================
// Wire serialization helpers (matching bridge.ts semantics with safe integers)
// =============================================================================

fn resolve_conversation_title(attrs: &Value) -> String {
    if attrs.get("type").and_then(Value::as_str) == Some("group") {
        if let Some(name) = attrs.get("name").and_then(Value::as_str)
            && !name.trim().is_empty()
        {
            return name.trim().to_owned();
        }
        return "Unnamed Group".into();
    }
    if let Some(name) = attrs.get("name").and_then(Value::as_str)
        && !name.trim().is_empty()
    {
        return name.trim().to_owned();
    }
    if let Some(full) = attrs.get("profileFullName").and_then(Value::as_str)
        && !full.trim().is_empty()
    {
        return full.trim().to_owned();
    }
    let first = attrs.get("profileName").and_then(Value::as_str).unwrap_or("").trim();
    let family = attrs.get("profileFamilyName").and_then(Value::as_str).unwrap_or("").trim();
    if !first.is_empty() && !family.is_empty() {
        return format!("{first} {family}");
    }
    if !first.is_empty() {
        return first.to_owned();
    }
    if let Some(u) = attrs.get("username").and_then(Value::as_str)
        && !u.trim().is_empty()
    {
        return u.trim().to_owned();
    }
    if let Some(e164) = attrs.get("e164").and_then(Value::as_str)
        && !e164.trim().is_empty()
    {
        return e164.trim().to_owned();
    }
    if let Some(sid) = attrs
        .get("serviceId")
        .or_else(|| attrs.get("aci"))
        .or_else(|| attrs.get("id"))
        .and_then(Value::as_str)
    {
        return sid.to_owned();
    }
    "Unknown".into()
}

fn serialize_conversation(attrs: &Value, idx: &ConvoIndex, include_members: bool) -> Option<WireConversation> {
    let id = attrs.get("id")?.as_str()?.to_owned();
    let is_group = attrs.get("type").and_then(Value::as_str) == Some("group");
    let aci = attrs
        .get("serviceId")
        .or_else(|| attrs.get("aci"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let is_note_to_self = !is_group
        && (idx.our_id.as_deref() == Some(id.as_str())
            || aci.as_deref().is_some_and(|a| idx.is_self_id(a)));

    let now = now_ms();
    let mute_expires_at = to_u64(attrs.get("muteExpiresAt"));
    let is_muted = attrs.get("muteExpiresAt").is_some_and(|v| {
        v.as_f64().is_some_and(|f| f.is_infinite() || (f as u64) > now)
    });

    let avatar = attrs.get("profileAvatar").or_else(|| attrs.get("avatar"));
    let members_v2 = attrs.get("membersV2").and_then(Value::as_array);
    let member_count = if is_group {
        members_v2
            .map(|a| a.len() as u32)
            .or_else(|| attrs.get("members").and_then(Value::as_array).map(|a| a.len() as u32))
            .unwrap_or(0)
    } else {
        2
    };

    let members = if include_members && is_group {
        let list: Vec<WireGroupMember> = members_v2
            .into_iter()
            .flatten()
            .filter_map(|m| {
                let m_aci = m
                    .get("aci")
                    .or_else(|| m.get("serviceId"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let c = m_aci.as_deref().and_then(|a| idx.lookup(a));
                let mid = c
                    .and_then(|v| v.get("id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| m_aci.clone())?;
                let role = match m.get("role") {
                    Some(v) if v.as_i64() == Some(2) || v.as_str() == Some("ADMINISTRATOR") => "admin",
                    _ => "member",
                };
                Some(WireGroupMember {
                    id: mid,
                    name: c
                        .map(resolve_conversation_title)
                        .or_else(|| m_aci.clone())
                        .unwrap_or_else(|| "Member".into()),
                    role: role.into(),
                    aci: m_aci,
                    e164: c.and_then(|v| v.get("e164")).and_then(Value::as_str).map(ToOwned::to_owned),
                    color: c
                        .and_then(|v| v.get("color"))
                        .and_then(Value::as_str)
                        .unwrap_or("ultramarine")
                        .to_owned(),
                    avatar_path: c
                        .and_then(|v| v.get("profileAvatar").or_else(|| v.get("avatar")))
                        .and_then(|a| a.get("path"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                })
            })
            .collect();
        Some(list)
    } else {
        None
    };

    let title = if is_note_to_self {
        "Note to Self".into()
    } else {
        resolve_conversation_title(attrs)
    };

    Some(WireConversation {
        id,
        kind: if is_group { ConversationKind::Group } else { ConversationKind::Private },
        title,
        profile_name: attrs
            .get("profileFullName")
            .or_else(|| attrs.get("profileName"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        username: attrs.get("username").and_then(Value::as_str).map(ToOwned::to_owned),
        e164: attrs.get("e164").and_then(Value::as_str).map(ToOwned::to_owned),
        aci,
        color: attrs.get("color").and_then(Value::as_str).unwrap_or("ultramarine").to_owned(),
        avatar_path: avatar.and_then(|a| a.get("path")).and_then(Value::as_str).map(ToOwned::to_owned),
        avatar_key: avatar.and_then(|a| a.get("localKey")).and_then(Value::as_str).map(ToOwned::to_owned),
        avatar_size: avatar.and_then(|a| to_u64(a.get("size"))),
        avatar_version: avatar.and_then(|a| to_u32(a.get("version"))),
        unread_count: to_u32(attrs.get("unreadCount")).unwrap_or(0),
        marked_unread: attrs.get("markedUnread").and_then(Value::as_bool).unwrap_or(false),
        is_pinned: attrs.get("inbox_position").and_then(Value::as_i64).is_some_and(|p| p > 0),
        is_archived: attrs.get("isArchived").and_then(Value::as_bool).unwrap_or(false),
        is_muted,
        mute_expires_at,
        is_blocked: attrs.get("isBlocked").and_then(Value::as_bool).unwrap_or(false),
        // Match Signal-Desktop `VerifiedStatus`: DEFAULT=0, VERIFIED=1, UNVERIFIED=2.
        is_verified: attrs.get("verified").and_then(Value::as_i64) == Some(1),
        is_note_to_self,
        is_message_request: attrs.get("messageRequest").and_then(Value::as_bool).unwrap_or(false),
        expire_timer: to_u64(attrs.get("expireTimer")).unwrap_or(0),
        last_message: attrs.get("lastMessage").and_then(Value::as_str).map(|raw| {
            let lm_ranges = parse_wire_body_ranges_json(attrs.get("lastMessageBodyRanges"), idx);
            if lm_ranges.is_empty() {
                raw.to_owned()
            } else {
                crate::rich_text::format_notification_body(raw, &lm_ranges)
            }
        }),
        last_message_timestamp: to_u64(attrs.get("timestamp")).or_else(|| to_u64(attrs.get("active_at"))),
        last_message_status: attrs.get("lastMessageStatus").and_then(Value::as_str).map(ToOwned::to_owned),
        last_message_author: attrs.get("lastMessageAuthor").and_then(Value::as_str).map(ToOwned::to_owned),
        draft: attrs.get("draft").and_then(Value::as_str).map(ToOwned::to_owned),
        draft_timestamp: to_u64(attrs.get("draftTimestamp")),
        draft_mentions: attrs
            .get("aizuDraftMentions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|pair| {
                        let a = pair.as_array()?;
                        if a.len() == 2 {
                            let name = a[0].as_str()?.to_owned();
                            let aci = a[1].as_str()?.to_lowercase();
                            if !name.is_empty() && !aci.is_empty() {
                                return Some((name, aci));
                            }
                        }
                        None
                    })
                    .collect()
            })
            .unwrap_or_default(),
        active_at: to_u64(attrs.get("active_at")),
        member_count,
        about: attrs.get("about").and_then(Value::as_str).map(ToOwned::to_owned),
        about_emoji: attrs.get("aboutEmoji").and_then(Value::as_str).map(ToOwned::to_owned),
        members,
        typing_users: Vec::new(),
    })
}

fn serialize_message(msg: &Value, idx: &ConvoIndex) -> WireMessage {
    let id = msg.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
    let cid = msg.get("conversationId").and_then(Value::as_str).unwrap_or("").to_owned();
    let mtype = msg.get("type").and_then(Value::as_str).unwrap_or("system");

    let kind = match mtype {
        "incoming" => MessageKind::Incoming,
        "outgoing" => MessageKind::Outgoing,
        "group-v2-change" => MessageKind::GroupV2Change,
        "call-history" => MessageKind::CallHistory,
        "profile-change" => MessageKind::ProfileChange,
        "keychange" => MessageKind::Keychange,
        "verified-change" => MessageKind::VerifiedChange,
        "timer-notification" => MessageKind::TimerNotification,
        _ => MessageKind::System,
    };

    let (author_id, author_name, author_color) = if mtype == "outgoing" {
        (
            idx.our_id.clone().unwrap_or_else(|| "me".into()),
            "You".into(),
            "ultramarine".into(),
        )
    } else {
        let sid = msg
            .get("sourceServiceId")
            .or_else(|| msg.get("sourceUuid"))
            .or_else(|| msg.get("sourceAci"))
            .and_then(Value::as_str);
        let src = msg.get("source").and_then(Value::as_str);
        let direct = sid.and_then(|s| idx.lookup(s)).or_else(|| src.and_then(|s| idx.lookup(s)));
        if let Some(c) = direct {
            (
                c.get("id").and_then(Value::as_str).unwrap_or("unknown").to_owned(),
                resolve_conversation_title(c),
                c.get("color").and_then(Value::as_str).unwrap_or("ultramarine").to_owned(),
            )
        } else if let Some(c) = idx.by_id.get(&cid)
            && c.get("type").and_then(Value::as_str) != Some("group")
        {
            (
                c.get("id").and_then(Value::as_str).unwrap_or("unknown").to_owned(),
                resolve_conversation_title(c),
                c.get("color").and_then(Value::as_str).unwrap_or("ultramarine").to_owned(),
            )
        } else {
            (
                sid.or(src).unwrap_or("unknown").to_owned(),
                src.unwrap_or("Unknown").to_owned(),
                "ultramarine".into(),
            )
        }
    };

    let is_deleted = msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false)
        || mtype == "deleted";
    let mut body = if is_deleted {
        String::new()
    } else {
        msg.get("body").and_then(Value::as_str).unwrap_or("").to_owned()
    };
    if body.is_empty() && !is_deleted {
        match kind {
            MessageKind::GroupV2Change => body = "Group updated".into(),
            MessageKind::CallHistory => {
                let incoming = msg
                    .get("callHistoryDetails")
                    .and_then(|d| d.get("wasIncoming"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                body = if incoming { "Incoming call" } else { "Outgoing call" }.into();
            }
            MessageKind::Keychange => body = "Safety number changed".into(),
            MessageKind::TimerNotification => {
                let secs = msg
                    .get("expirationTimerUpdate")
                    .and_then(|u| to_u64(u.get("expireTimer")))
                    .unwrap_or(0);
                body = if secs > 0 {
                    format!("Disappearing messages set to {}s", secs)
                } else {
                    "Disappearing messages turned off".into()
                };
            }
            MessageKind::VerifiedChange => {
                let v = msg.get("verified").and_then(Value::as_bool).unwrap_or(false);
                body = if v { "Marked as verified" } else { "Marked as unverified" }.into();
            }
            _ => {}
        }
    }

    let attachments: Vec<WireAttachment> = msg
        .get("attachments")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, att)| {
            let flags = att.get("flags").and_then(Value::as_u64).unwrap_or(0);
            let dur_ms = att
                .get("duration")
                .and_then(Value::as_f64)
                .filter(|d| d.is_finite() && *d >= 0.0)
                .map(|secs| (secs * 1000.0).round() as u64);
            WireAttachment {
                index: i,
                content_type: att
                    .get("contentType")
                    .and_then(Value::as_str)
                    .unwrap_or("application/octet-stream")
                    .to_owned(),
                file_name: att.get("fileName").and_then(Value::as_str).map(ToOwned::to_owned),
                size: to_u64(att.get("size")).unwrap_or(0),
                width: to_u32(att.get("width")),
                height: to_u32(att.get("height")),
                caption: att.get("caption").and_then(Value::as_str).map(ToOwned::to_owned),
                is_voice_note: (flags & 1) != 0,
                duration_ms: dur_ms,
                path: att.get("path").and_then(Value::as_str).map(ToOwned::to_owned),
                thumbnail_path: att
                    .get("thumbnail")
                    .and_then(|t| t.get("path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                local_key: att.get("localKey").and_then(Value::as_str).map(ToOwned::to_owned),
                version: to_u32(att.get("version")),
                pending: att.get("pending").and_then(Value::as_bool).unwrap_or(false),
                blur_hash: att.get("blurHash").and_then(Value::as_str).map(ToOwned::to_owned),
            }
        })
        .collect();

    let reactions: Vec<WireReaction> = msg
        .get("reactions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|r| {
            let from_id = r.get("fromId").and_then(Value::as_str).unwrap_or("").to_owned();
            let is_me = idx.is_self_id(&from_id);
            let from_name = if is_me {
                "You".into()
            } else {
                idx.lookup(&from_id).map(resolve_conversation_title).unwrap_or_else(|| from_id.clone())
            };
            WireReaction {
                emoji: r.get("emoji").and_then(Value::as_str).unwrap_or("").to_owned(),
                from_id,
                from_name,
                timestamp: to_u64(r.get("timestamp")).unwrap_or(0),
                is_me,
            }
        })
        .collect();

    let quote = msg.get("quote").and_then(|q| {
        if q.is_null() {
            return None;
        }
        let qa = q
            .get("authorAci")
            .or_else(|| q.get("author"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let qc = idx.lookup(qa);
        let qname = if idx.is_self_id(qa) {
            "You".into()
        } else {
            qc.map(resolve_conversation_title)
                .unwrap_or_else(|| if qa.is_empty() { "Unknown".into() } else { qa.to_owned() })
        };
        let raw_q_text = q.get("text").and_then(Value::as_str).unwrap_or("");
        let q_ranges = parse_wire_body_ranges_json(q.get("bodyRanges"), idx);
        let q_text = if q_ranges.is_empty() {
            raw_q_text.to_owned()
        } else {
            crate::rich_text::format_notification_body(raw_q_text, &q_ranges)
        };
        Some(WireQuote {
            id: to_u64(q.get("id")).unwrap_or(0),
            author_id: qc
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
                .unwrap_or(qa)
                .to_owned(),
            author_name: qname,
            text: q_text,
            has_attachment: q.get("attachments").and_then(Value::as_array).is_some_and(|a| !a.is_empty()),
            referenced_message_not_found: q
                .get("referencedMessageNotFound")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    });

    let link_previews: Vec<WireLinkPreview> = msg
        .get("preview")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|p| WireLinkPreview {
            url: p.get("url").and_then(Value::as_str).unwrap_or("").to_owned(),
            title: p.get("title").and_then(Value::as_str).map(ToOwned::to_owned),
            description: p.get("description").and_then(Value::as_str).map(ToOwned::to_owned),
            has_image: p.get("image").and_then(|i| i.get("path")).and_then(Value::as_str).is_some(),
        })
        .collect();

    let timestamp = to_u64(msg.get("sent_at"))
        .or_else(|| to_u64(msg.get("timestamp")))
        .or_else(|| to_u64(msg.get("received_at")))
        .unwrap_or(0);
    let received_at = to_u64(msg.get("received_at")).unwrap_or(timestamp);

    let body_ranges: Vec<WireBodyRange> = parse_wire_body_ranges_json(msg.get("bodyRanges"), idx);

    WireMessage {
        id,
        conversation_id: cid,
        timestamp,
        received_at,
        server_timestamp: to_u64(msg.get("serverTimestamp")),
        kind,
        author_id,
        author_name,
        author_color,
        body,
        body_incomplete: false,
        body_ranges,
        is_edited: msg.get("editHistory").and_then(Value::as_array).is_some_and(|a| !a.is_empty()),
        edit_timestamp: to_u64(msg.get("editMessageTimestamp")).filter(|&t| t > 0),
        is_deleted,
        is_view_once: is_view_once_message_json(msg),
        expire_timer: to_u64(msg.get("expireTimer")).unwrap_or(0),
        expiration_start_timestamp: to_u64(msg.get("expirationStartTimestamp")),
        status: compute_message_status_for_self(msg, idx.our_id.as_deref(), idx.our_aci.as_deref()),
        error_text: msg
            .get("errors")
            .and_then(Value::as_array)
            .and_then(|e| e.first())
            .and_then(|e| e.get("message").or_else(|| e.get("name")))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        quote,
        reactions,
        attachments,
        link_previews,
        sticker_emoji: msg
            .get("sticker")
            .and_then(|s| {
                s.get("data")
                    .and_then(|d| d.get("emoji"))
                    .or_else(|| s.get("emoji"))
            })
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        is_sticker: msg.get("sticker").is_some_and(|s| !s.is_null()),
        has_story_reply: msg.get("storyId").and_then(Value::as_str).is_some_and(|s| !s.is_empty()),
    }
}

fn compute_message_status_for_self(
    msg: &Value,
    self_convo_id: Option<&str>,
    self_aci: Option<&str>,
) -> Option<MessageStatus> {
    if msg.get("type").and_then(Value::as_str) != Some("outgoing") {
        return None;
    }
    if msg.get("errors").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        return Some(MessageStatus::Error);
    }
    if msg
        .get("aizuPendingViewOnceSync")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Some(MessageStatus::Sending);
    }
    if let Some(map) = msg.get("sendStateByConversationId").and_then(Value::as_object) {
        let msg_cid = msg.get("conversationId").and_then(Value::as_str);
        let is_note_to_self = msg_cid.is_some()
            && self_convo_id.is_some()
            && msg_cid == self_convo_id;
        let is_self_key = |k: &str| {
            self_convo_id.is_some_and(|sid| sid == k)
                || self_aci.is_some_and(|aci| aci.eq_ignore_ascii_case(k))
        };
        // On non-Note-to-Self conversations, ignore our own self-sync entry in
        // `sendStateByConversationId` so a failed linked-device sync never makes a delivered
        // message appear as `MessageStatus::Error` or block Edit in the UI!
        let peer_vals: Vec<&str> = map
            .iter()
            .filter(|(k, _)| is_note_to_self || !is_self_key(k))
            .filter_map(|(_, v)| v.get("status").and_then(Value::as_str))
            .collect();
        let vals: Vec<&str> = if !peer_vals.is_empty() || !is_note_to_self {
            peer_vals
        } else {
            map.values()
                .filter_map(|v| v.get("status").and_then(Value::as_str))
                .collect()
        };
        if vals.contains(&"Failed") {
            return Some(MessageStatus::Error);
        }
        if vals.contains(&"Viewed") {
            return Some(MessageStatus::Viewed);
        }
        if vals.contains(&"Read") {
            return Some(MessageStatus::Read);
        }
        if vals.contains(&"Delivered") {
            return Some(MessageStatus::Delivered);
        }
        if vals.contains(&"Sent") {
            return Some(MessageStatus::Sent);
        }
        if vals.contains(&"Pending") {
            return Some(MessageStatus::Sending);
        }
    }
    if msg.get("viewed_by").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        return Some(MessageStatus::Viewed);
    }
    if msg.get("read_by").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        return Some(MessageStatus::Read);
    }
    if msg.get("delivered_to").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
        || msg.get("delivered").and_then(Value::as_u64).unwrap_or(0) > 0
    {
        return Some(MessageStatus::Delivered);
    }
    if msg.get("sent_to").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
        || msg.get("sent").and_then(Value::as_bool).unwrap_or(false)
    {
        return Some(MessageStatus::Sent);
    }
    Some(MessageStatus::Sending)
}

/// Signal-Desktop canonical view-once predicate: recognizes both modern `isViewOnce: true`
/// and legacy `messageTimer > 0` rows (`ts/state/selectors/message.preload.ts:2115`).
pub fn is_view_once_message_json(msg: &Value) -> bool {
    msg.get("isViewOnce").and_then(Value::as_bool).unwrap_or(false)
        || to_u64(msg.get("messageTimer")).is_some_and(|t| t > 0)
}

/// Return `true` when a disappearing message has passed its expiration timestamp.
pub fn is_message_expired_json(msg: &Value, now: u64) -> bool {
    if let Some(exp_at) = to_u64(msg.get("expires_at"))
        && exp_at > 0
        && exp_at <= now
    {
        return true;
    }
    let timer = to_u64(msg.get("expireTimer")).unwrap_or(0);
    let start = to_u64(msg.get("expirationStartTimestamp")).unwrap_or(0);
    timer > 0 && start > 0 && start.saturating_add(timer.saturating_mul(1000)) <= now
}

/// Derive base64 `(secretParams, publicParams)` from a Group v2 `masterKey` JSON value
/// (matching Signal-Desktop `ts/util/groupSendEndorsements.preload.ts:380-382`).
pub(crate) fn derive_group_v2_params_b64(mk_val: &Value) -> (Option<String>, Option<String>) {
    let Some(mk) = decode_fixed_bytes::<32>(mk_val) else {
        return (None, None);
    };
    let sp = zkgroup::groups::GroupSecretParams::derive_from_master_key(
        zkgroup::groups::GroupMasterKey::new(mk),
    );
    let pp = sp.get_public_params();
    (
        Some(B64.encode(zkgroup::serialize(&sp))),
        Some(B64.encode(zkgroup::serialize(&pp))),
    )
}

fn status_to_str(s: MessageStatus) -> &'static str {
    match s {
        MessageStatus::Sending => "sending",
        MessageStatus::Sent => "sent",
        MessageStatus::Delivered => "delivered",
        MessageStatus::Read => "read",
        MessageStatus::Viewed => "viewed",
        MessageStatus::Error => "error",
    }
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE name = ?1 LIMIT 1", [name], |r| r.get::<_, i64>(0))
        .optional()
        .ok()
        .flatten()
        .is_some()
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return cols;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return cols;
    };
    for c in rows.flatten() {
        cols.insert(c);
    }
    cols
}

/// Return the leading column name of every non-partial plain B-tree index on `table`.
fn table_indexed_leading_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA index_list('{table}')")) else {
        return cols;
    };
    let indexes: Vec<(String, i64)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(4)?)))
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    drop(stmt);
    for (idx_name, partial) in indexes {
        if partial != 0 {
            continue;
        }
        let escaped = idx_name.replace('\'', "''");
        if let Ok(mut istmt) = conn.prepare(&format!("PRAGMA index_info('{escaped}')"))
            && let Ok(Some(col)) = istmt
                .query_row([], |r| r.get::<_, Option<String>>(2))
                .optional()
                .map(Option::flatten)
        {
            cols.insert(col);
        }
    }
    cols
}

/// Check whether `table` contains column `col` INCLUDING SQLite generated columns (`PRAGMA table_xinfo`),
/// which `PRAGMA table_info` intentionally omits!
fn table_has_column_including_generated(conn: &Connection, table: &str, col: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_xinfo({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    rows.flatten().any(|c| c == col)
}

fn split_encoded_id(encoded: &str) -> (&str, Option<u32>) {
    if let Some((head, tail)) = encoded.rsplit_once('.')
        && let Ok(dev) = tail.parse::<u32>()
    {
        return (head, Some(dev));
    }
    (encoded, None)
}

fn lookup_map_ci<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = map.as_object()?;
    if let Some(v) = obj.get(key) {
        return Some(v);
    }
    obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)
}

pub fn decode_bytes_value(v: &Value) -> Option<Vec<u8>> {
    if let Some(s) = v.as_str() {
        return B64.decode(s.trim()).ok();
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(item.as_u64()? as u8);
        }
        return Some(out);
    }
    if let Some(obj) = v.as_object()
        && let Some(data) = obj.get("data").and_then(Value::as_array)
    {
        let mut out = Vec::with_capacity(data.len());
        for item in data {
            out.push(item.as_u64()? as u8);
        }
        return Some(out);
    }
    None
}

/// Decode a fixed-length byte array (`N` bytes) from base64, JSON byte array, Node Buffer object,
/// or hex string — validating length BEFORE accepting base64 so 2*N-char hex strings (which also
/// happen to be valid base64 of length 3*N/2) correctly fall through to hex decoding!
pub fn decode_fixed_bytes<const N: usize>(v: &Value) -> Option<[u8; N]> {
    if let Some(bytes) = decode_bytes_value(v)
        && let Ok(arr) = <[u8; N]>::try_from(bytes.as_slice())
    {
        return Some(arr);
    }
    if let Some(s) = v.as_str()
        && let Ok(bytes) = hex::decode(s.trim())
        && let Ok(arr) = <[u8; N]>::try_from(bytes.as_slice())
    {
        return Some(arr);
    }
    None
}

/// Rewrite `@label` mention tokens in ONE single left-to-right pass matching longest `orig_label`
/// first (Round 23 M7), so disambiguating `@Alex` -> `@Alex (2222)` can NEVER clobber the prefix
/// of a sibling `@Alex Smith` mention in the same draft part!
fn replace_mention_labels_single_pass(text: &str, label_map: &[(String, String)]) -> String {
    if !label_map.iter().any(|(orig, eff)| !orig.is_empty() && orig != eff) {
        return text.to_owned();
    }
    let mut sorted: Vec<(&str, &str)> = label_map
        .iter()
        .filter(|(orig, _)| !orig.is_empty())
        .map(|(orig, eff)| (orig.as_str(), eff.as_str()))
        .collect();
    sorted.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        let rest = &text[i..];
        if rest.starts_with('@') {
            let after_at = &rest[1..];
            if let Some(&(orig_label, eff_label)) = sorted.iter().find(|(orig, _)| {
                if !after_at.starts_with(*orig) {
                    return false;
                }
                let next_ch = after_at[orig.len()..].chars().next();
                next_ch.is_none_or(|c| !c.is_alphanumeric() && c != '_')
            }) {
                out.push('@');
                out.push_str(eff_label);
                i += 1 + orig_label.len();
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Compute an immutable SQL expression identifying a `message_attachments` `long-message` row
/// across `editHistoryIndex` shifts when edits are inserted (Round 21 M9).
fn long_message_att_sig_sql(cols: &HashSet<String>, alias: &str) -> String {
    let col_or_empty = |name: &str| {
        if cols.contains(name) {
            format!("COALESCE(CAST({alias}.{name} AS TEXT), '')")
        } else {
            "''".to_owned()
        }
    };
    format!(
        "{} || '|' || {} || '|' || {} || '|' || {} || '|' || {} || '|' || {}",
        col_or_empty("transitCdnKey"),
        col_or_empty("cdnId"),
        col_or_empty("key"),
        col_or_empty("digest"),
        col_or_empty("plaintextHash"),
        col_or_empty("backupMediaName"),
    )
}

fn parse_wire_body_ranges_json(val: Option<&Value>, idx: &ConvoIndex) -> Vec<WireBodyRange> {
    val.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let start = to_u32(r.get("start")).unwrap_or(0);
            let length = to_u32(r.get("length")).filter(|&l| l > 0)?;
            if let Some(aci) = r.get("mentionAci").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let name = if idx.is_self_id(aci) {
                    "You".to_owned()
                } else {
                    idx.lookup(aci)
                        .map(resolve_conversation_title)
                        .unwrap_or_else(|| aci.to_owned())
                };
                return Some(WireBodyRange {
                    start,
                    length,
                    kind: BodyRangeKind::Mention,
                    mention_aci: Some(aci.to_lowercase()),
                    mention_name: Some(name),
                });
            }
            let style_kind = match r.get("style") {
                Some(Value::Number(n)) => match n.as_u64() {
                    Some(1) => Some(BodyRangeKind::Bold),
                    Some(2) => Some(BodyRangeKind::Italic),
                    Some(3) => Some(BodyRangeKind::Spoiler),
                    Some(4) => Some(BodyRangeKind::Strikethrough),
                    Some(5) => Some(BodyRangeKind::Monospace),
                    _ => None,
                },
                Some(Value::String(s)) => match s.to_ascii_uppercase().as_str() {
                    "BOLD" => Some(BodyRangeKind::Bold),
                    "ITALIC" => Some(BodyRangeKind::Italic),
                    "SPOILER" => Some(BodyRangeKind::Spoiler),
                    "STRIKETHROUGH" => Some(BodyRangeKind::Strikethrough),
                    "MONOSPACE" => Some(BodyRangeKind::Monospace),
                    _ => None,
                },
                _ => None,
            }?;
            Some(WireBodyRange {
                start,
                length,
                kind: style_kind,
                mention_aci: None,
                mention_name: None,
            })
        })
        .collect()
}

fn to_u64(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
    {
        return Some(f.trunc() as u64);
    }
    None
}

fn to_u32(v: Option<&Value>) -> Option<u32> {
    to_u64(v).and_then(|n| u32::try_from(n).ok())
}

fn opt_str_val(s: Option<&str>) -> rusqlite::types::Value {
    match s {
        Some(v) => v.to_owned().into(),
        None => rusqlite::types::Value::Null,
    }
}

fn opt_i64_val(n: Option<i64>) -> rusqlite::types::Value {
    match n {
        Some(v) => v.into(),
        None => rusqlite::types::Value::Null,
    }
}

pub fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disappearing_messages_sweeper_contacts_sync_and_message_requests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("ab".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        // 1. Contact sync upsert
        let (cid, _) = db
            .upsert_contact_from_sync(
                Some("11111111-1111-4111-8111-111111111111"),
                Some("+15551234567"),
                Some("Alice Sync"),
                Some(30),
                Some(1),
                true,
                Some(1),
                None,
                None,
                None,
            )
            .expect("upsert contact");
        let cid = cid.expect("cid");
        let convo = db.get_conversation(&cid, false).expect("get convo");
        assert_eq!(convo.title, "Alice Sync");
        assert_eq!(convo.expire_timer, 30);
        assert!(convo.is_pinned);

        // 2. Disappearing message starts countdown on mark_read and is purged once elapsed
        let msg = json!({
            "id": "exp-msg-1",
            "conversationId": cid,
            "type": "incoming",
            "body": "burn after reading",
            "sent_at": 1_000_000u64,
            "received_at": 1_000_000u64,
            "sourceServiceId": "11111111-1111-4111-8111-111111111111",
            "expireTimer": 30u64,
            "expirationStartTimestamp": 1_000_000u64,
        });
        db.save_message(&msg, true).expect("save expiring msg");
        assert!(db.purge_expired_messages(1_020_000).expect("not yet expired").is_empty());
        let purged = db.purge_expired_messages(1_035_000).expect("purge expired");
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0].0, "exp-msg-1");
        assert!(db.get_message_by_id("exp-msg-1").expect("lookup").is_none());

        // 3. Message request accept / block actions
        let mut raw = db.get_conversation_raw(&cid).expect("raw");
        raw["messageRequest"] = json!(true);
        db.upsert_conversation_raw(&cid, &raw).expect("mark request");
        let accepted = db
            .apply_message_request_action(&cid, "accept")
            .expect("accept")
            .expect("convo");
        assert!(!accepted.is_message_request);
        let blocked = db
            .apply_message_request_action(&cid, "block")
            .expect("block")
            .expect("convo");
        assert!(blocked.is_blocked);
    }

    #[test]
    fn session_store_uses_canonical_colon_id_and_deduplicates_legacy_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("cd".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        let our = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let canonical = format!("{our}:{peer}.1");
        let legacy_dot = format!("{our}.{peer}.1");

        // Simulate Signal Desktop's older colon row followed by an older Aizu dot-key row.
        db.conn
            .execute(
                "INSERT INTO sessions (id, ourServiceId, serviceId, conversationId, deviceId, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![canonical, our, peer, peer, b"older-desktop".as_slice()],
            )
            .expect("insert canonical");
        db.conn
            .execute(
                "INSERT INTO sessions (id, ourServiceId, serviceId, conversationId, deviceId, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![legacy_dot, our, peer, peer, b"newer-legacy-dot".as_slice()],
            )
            .expect("insert legacy dot");

        // Loading before consolidation must prefer the newest rowid rather than the stale row.
        assert_eq!(db.load_session(our, peer, 1).as_deref(), Some(b"newer-legacy-dot".as_slice()));

        // Storing a session writes only the canonical colon ID and purges the legacy duplicate.
        db.store_session(our, peer, 1, b"fresh-ratchet").expect("store session");
        assert_eq!(db.load_session(our, peer, 1).as_deref(), Some(b"fresh-ratchet".as_slice()));

        let ids: Vec<String> = db
            .conn
            .prepare("SELECT id FROM sessions WHERE lower(serviceId) = lower(?1)")
            .expect("prepare")
            .query_map([peer], |r| r.get(0))
            .expect("query")
            .flatten()
            .collect();
        assert_eq!(ids, vec![canonical]);
    }

    #[test]
    fn pni_prefix_preserved_across_sessions_and_incoming_call_policy() {
        assert_eq!(
            normalize_service_id("pni:AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
            "PNI:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        );
        assert_eq!(
            normalize_service_id("PNI:BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"),
            "PNI:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        );
        assert_eq!(
            normalize_service_id("CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC"),
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("ef".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        let pni_upper = "PNI:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let pni_lower = "pni:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

        // Seed an old wrong-case lowercase pni session row.
        db.conn
            .execute(
                "INSERT INTO sessions (id, ourServiceId, serviceId, conversationId, deviceId, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![format!("{pni_lower}:{peer}.1"), pni_lower, peer, peer, b"stale-pni".as_slice()],
            )
            .expect("insert lowercase pni");

        // Storing normalizes to canonical uppercase PNI: and removes the wrong-case duplicate.
        db.store_session(pni_lower, peer, 1, b"fresh-pni").expect("store pni session");
        assert_eq!(db.load_session(pni_upper, peer, 1).as_deref(), Some(b"fresh-pni".as_slice()));

        let stored_rows: Vec<(String, String)> = db
            .conn
            .prepare("SELECT id, ourServiceId FROM sessions WHERE lower(serviceId) = lower(?1)")
            .expect("prepare")
            .query_map([peer], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .flatten()
            .collect();
        assert_eq!(stored_rows, vec![(format!("{pni_upper}:{peer}.1"), pni_upper.to_owned())]);

        // Incoming call policy (Signal-Desktop schema compatibility — C1 & M6):
        // 1. Missing local conversation -> Ignore (never send HANGUP_NEED_PERMISSION).
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Ignore);

        // 2. Stranger who texted once (`active_at` set, no name/profileSharing/messageRequestResponseType) -> NeedsPermission.
        let cid = db.ensure_direct_conversation(peer, Some("+15550001111")).expect("ensure convo");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::NeedsPermission);

        // 3. System contact (`name` set, `profileSharing: false`, `active_at: null`) -> Allow.
        let mut raw = db.get_conversation_raw(&cid).expect("raw");
        raw["active_at"] = Value::Null;
        raw["profileSharing"] = json!(false);
        raw["name"] = json!("Alice Contact");
        db.upsert_conversation_raw(&cid, &raw).expect("mark system contact");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Allow);

        // 4. Explicit messageRequestResponseType == 1 (ACCEPT) -> Allow even without name/profileSharing.
        raw.as_object_mut().unwrap().remove("name");
        raw["messageRequestResponseType"] = json!(1);
        db.upsert_conversation_raw(&cid, &raw).expect("mark accepted");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Allow);

        // 5. Signal-Desktop `items["blocked-uuids"]` object array blocks caller even if `isBlocked` is absent.
        db.put_item("blocked-uuids", &json!([{ "serviceId": peer, "blockedAt": 123456 }]))
            .expect("set blocked-uuids");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Blocked);
        db.put_item("blocked-uuids", &json!([])).expect("clear blocked-uuids");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Allow);

        // 6. Signal-Desktop `items["blocked"]` e164 object array blocks caller by phone number.
        db.put_item("blocked", &json!([{ "e164": "+15550001111", "blockedAt": 123456 }]))
            .expect("set blocked e164");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Blocked);
        db.put_item("blocked", &json!([])).expect("clear blocked e164");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Allow);

        // 7. Verified identity key changed (`verified == 2` UNVERIFIED) -> Ignore until approved.
        db.save_identity_key(peer, &[0x05; 33]).expect("save id k1");
        db.set_verified_state(peer, None, 1).expect("verify k1");
        let changed = db.save_identity_key(peer, &[0x06; 33]).expect("save id k2");
        assert!(changed);
        assert_eq!(db.load_identity_key(peer).unwrap().verified, 2);
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Ignore);

        // 8. Legacy Aizu `isBlocked` flag also yields Blocked.
        db.set_verified_state(peer, None, 0).expect("reset verified");
        raw["isBlocked"] = json!(true);
        db.upsert_conversation_raw(&cid, &raw).expect("mark blocked");
        assert_eq!(db.incoming_call_policy(peer), IncomingCallPolicy::Blocked);
    }

    #[test]
    fn lowercase_pni_migration_and_kyber_fk_safety() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("12".repeat(32)).expect("hex key");

        let pni_lower = "pni:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let pni_upper = "PNI:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let kyber_lower_id = format!("{pni_lower}:1");
        let kyber_upper_id = format!("{pni_upper}:1");

        // 1. Seed a pre-upgrade DB with legacy lowercase `pni:` rows across key tables.
        {
            let db = SignalDb::open(dir.path(), &hex_key).expect("open db 1");
            let k_json = json!({
                "id": kyber_lower_id,
                "keyId": 1,
                "serviceId": pni_lower,
                "isLastResort": true,
                "record": B64.encode(b"kyber-rec-v1"),
            })
            .to_string();
            db.conn
                .execute(
                    "INSERT INTO kyberPreKeys (id, json) VALUES (?1, ?2)",
                    params![kyber_lower_id, k_json],
                )
                .expect("seed lowercase kyberPreKeys");
            db.conn
                .execute(
                    "INSERT INTO kyberPreKey_triples (id, signedPreKeyId, baseKey) VALUES (?1, 7, ?2)",
                    params![kyber_lower_id, b"existing-triple".as_slice()],
                )
                .expect("seed lowercase kyberPreKey_triples");

            let id_json = json!({
                "id": pni_lower,
                "publicKey": B64.encode([0x11u8; 33]),
                "verified": 0,
            })
            .to_string();
            db.conn
                .execute(
                    "INSERT INTO identityKeys (id, json) VALUES (?1, ?2)",
                    params![pni_lower, id_json],
                )
                .expect("seed lowercase identityKeys");

            let pk_json = json!({
                "id": format!("{pni_lower}:5"),
                "keyId": 5,
                "serviceId": pni_lower,
                "publicKey": B64.encode([0x22u8; 33]),
                "privateKey": B64.encode([0x33u8; 32]),
            })
            .to_string();
            db.conn
                .execute(
                    "INSERT INTO preKeys (id, json) VALUES (?1, ?2)",
                    params![format!("{pni_lower}:5"), pk_json],
                )
                .expect("seed lowercase preKeys");
        }

        // 2. Re-opening SignalDb runs startup normalization with PRAGMA foreign_keys = ON.
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db 2");

        // Existing triple must survive reparenting to canonical uppercase `PNI:...`,
        // and inserting a new last-resort triple MUST succeed without FOREIGN KEY failure!
        db.mark_kyber_pre_key_used(pni_upper, 1, 8, b"new-base-key")
            .expect("mark_kyber_pre_key_used must succeed under foreign_keys=ON");

        let stored_kyber_ids: Vec<String> = db
            .conn
            .prepare("SELECT id FROM kyberPreKeys")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(stored_kyber_ids, vec![kyber_upper_id.clone()]);

        let triple_count: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM kyberPreKey_triples WHERE id = ?1",
                [&kyber_upper_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(triple_count, 2);

        // 3. Re-saving identity key and preKey must replace without stale lowercase shadowing.
        db.save_identity_key(pni_upper, &[0x44u8; 33]).expect("save identity");
        assert_eq!(db.load_identity_key(pni_lower).unwrap().public_key, vec![0x44u8; 33]);

        db.save_pre_key(pni_upper, 5, &[0x55u8; 33], &[0x66u8; 32]).expect("save prekey");
        let (pub_k, priv_k) = db.load_pre_key(pni_lower, 5).expect("load prekey");
        assert_eq!(pub_k, vec![0x55u8; 33]);
        assert_eq!(priv_k, vec![0x66u8; 32]);
    }

    #[test]
    fn sender_keys_qualified_address_endorsements_and_access_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("56".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        let our = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let dist = "11111111-2222-4333-8444-555555555555";

        // 1. Legacy unprefixed Aizu senderKeys row is still readable as fallback.
        db.conn
            .execute(
                "INSERT INTO senderKeys (id, senderId, distributionId, data, lastUpdatedDate)
                 VALUES (?1, ?2, ?3, ?4, 100)",
                params![format!("{peer}.1--{dist}"), format!("{peer}.1"), dist, b"legacy-sk".as_slice()],
            )
            .expect("insert legacy sk");
        assert_eq!(
            db.load_sender_key(our, peer, 1, dist).as_deref(),
            Some(b"legacy-sk".as_slice())
        );

        // 2. Storing writes Signal-Desktop's canonical `{our}:{sender}.{dev}--{dist}` and removes legacy row.
        db.store_sender_key(our, peer, 1, dist, b"canonical-sk")
            .expect("store canonical sk");
        assert_eq!(
            db.load_sender_key(our, peer, 1, dist).as_deref(),
            Some(b"canonical-sk".as_slice())
        );
        let sk_ids: Vec<String> = db
            .conn
            .prepare("SELECT id FROM senderKeys")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(sk_ids, vec![format!("{our}:{peer}.1--{dist}")]);

        // 2b. When both canonical and legacy rows exist with different timestamps, load_sender_key picks newer.
        db.conn
            .execute(
                "INSERT OR REPLACE INTO senderKeys (id, senderId, distributionId, data, lastUpdatedDate)
                 VALUES (?1, ?2, ?3, ?4, 100)",
                params![format!("{our}:{peer}.1--{dist}"), format!("{our}:{peer}.1"), dist, b"older-canonical".as_slice()],
            )
            .expect("insert older canonical");
        db.conn
            .execute(
                "INSERT OR REPLACE INTO senderKeys (id, senderId, distributionId, data, lastUpdatedDate)
                 VALUES (?1, ?2, ?3, ?4, 999)",
                params![format!("{peer}.1--{dist}"), format!("{peer}.1"), dist, b"newer-legacy".as_slice()],
            )
            .expect("insert newer legacy");
        assert_eq!(
            db.load_sender_key(our, peer, 1, dist).as_deref(),
            Some(b"newer-legacy".as_slice())
        );

        db.remove_sender_key(our, peer, 1, dist).expect("remove sk");
        assert!(db.load_sender_key(our, peer, 1, dist).is_none());

        // 3. GroupSendEndorsements table roundtrip & mismatched-member-expiration rejection.
        let gid = B64.encode([0x77u8; 32]);
        db.replace_group_send_endorsements(
            &gid,
            1_800_000_000,
            &[0x01; 33],
            &[(our.to_owned(), vec![0x02; 33]), (peer.to_owned(), vec![0x03; 33])],
        )
        .expect("replace endorsements");
        let loaded = db.load_group_send_endorsements(&gid).expect("load endorsements");
        assert_eq!(loaded.expiration, 1_800_000_000);
        assert_eq!(loaded.combined_endorsement, vec![0x01; 33]);
        assert_eq!(loaded.member_endorsements.get(peer).map(Vec::as_slice), Some([0x03; 33].as_slice()));

        // 4. contact_sealed_sender_info / contact_access_key:
        //    Signal-Desktop enum: 0=UNKNOWN (allowed!), 1=ENABLED, 2=DISABLED (blocked!), 3=UNRESTRICTED.
        //    Also verifies 64-char hex profileKey fallback works despite also being valid 48B base64.
        let cid = db.ensure_direct_conversation(peer, None).expect("convo");
        let mut raw = db.get_conversation_raw(&cid).expect("raw");
        let pk_bytes = [0x42u8; 32];
        raw["profileKey"] = json!(hex::encode(pk_bytes));
        raw["sealedSender"] = json!(0); // UNKNOWN -> must STILL derive access key!
        db.upsert_conversation_raw(&cid, &raw).expect("save hex pk + unknown");
        let expected_ak = zkgroup::profiles::ProfileKey::create(pk_bytes).derive_access_key();
        assert_eq!(db.contact_sealed_sender_info(peer), (SealedSenderMode::Unknown, Some(expected_ak)));
        assert_eq!(db.contact_access_key(peer), Some(expected_ak));
        db.set_contact_sealed_sender_mode(peer, SealedSenderMode::Disabled).expect("disable sealed sender");
        assert_eq!(db.contact_sealed_sender_info(peer), (SealedSenderMode::Disabled, None));
        assert_eq!(db.contact_access_key(peer), None);

        // 5. Exclusive writer lock rejects a second writable open, while open_read_only succeeds!
        assert!(SignalDb::open(dir.path(), &hex_key).is_err());
        let ro = SignalDb::open_read_only(dir.path(), &hex_key).expect("open read-only alongside writer");
        assert!(ro.is_read_only());
        assert!(ro.load_group_send_endorsements(&gid).is_some());
    }

    #[test]
    fn interrupted_sending_messages_recover_to_retryable_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = SecretHexKey::parse("ee".repeat(32)).expect("key");
        let db = SignalDb::open(dir.path(), &key).expect("open fresh db");
        let cid = db.ensure_direct_conversation("11111111-1111-1111-1111-111111111111", None).expect("convo");

        let old_ts = now_ms().saturating_sub(120_000);
        let fresh_ts = now_ms();
        // 1. Stale stuck Sending row -> should become Error with retryable text.
        db.save_message(
            &json!({
                "id": "stuck-1",
                "conversationId": cid,
                "type": "outgoing",
                "body": "test",
                "sent_at": old_ts,
                "timestamp": old_ts,
                "received_at": old_ts,
                "sent": false,
            }),
            false,
        )
        .expect("save stuck");
        // 2. Fresh in-flight Sending row (<60s old) -> must NOT be touched.
        db.save_message(
            &json!({
                "id": "inflight-1",
                "conversationId": cid,
                "type": "outgoing",
                "body": "sending now",
                "sent_at": fresh_ts,
                "timestamp": fresh_ts,
                "received_at": fresh_ts,
                "sent": false,
            }),
            false,
        )
        .expect("save inflight");
        // 3. Signal-Desktop sent message (sendStateByConversationId = Sent, sent omitted) -> must NOT be touched.
        db.save_message(
            &json!({
                "id": "desktop-sent-1",
                "conversationId": cid,
                "type": "outgoing",
                "body": "already sent",
                "sent_at": old_ts,
                "timestamp": old_ts,
                "received_at": old_ts,
                "sendStateByConversationId": {
                    "c1": { "status": "Sent", "updatedTimestamp": old_ts }
                }
            }),
            false,
        )
        .expect("save desktop sent");

        let recovered = db
            .mark_interrupted_sending_messages_as_failed(60_000)
            .expect("recover");
        assert_eq!(recovered, 1);

        let m_stuck = db.get_message_by_id("stuck-1").unwrap().unwrap();
        assert_eq!(m_stuck.status, Some(MessageStatus::Error));
        assert!(m_stuck.error_text.as_deref().unwrap_or("").contains("interrupted"));

        let m_inflight = db.get_message_by_id("inflight-1").unwrap().unwrap();
        assert_eq!(m_inflight.status, Some(MessageStatus::Sending));

        let m_sent = db.get_message_by_id("desktop-sent-1").unwrap().unwrap();
        assert_eq!(m_sent.status, Some(MessageStatus::Sent));
    }

    #[test]
    fn round2_refcounted_attachments_singleton_lock_and_read_sync_isolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("9a".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        // 1. Bidirectional Electron SingletonLock symlink created while SignalDb is open!
        #[cfg(unix)]
        {
            let singleton = dir.path().join("SingletonLock");
            let target = fs::read_link(&singleton).expect("SingletonLock symlink must exist");
            assert!(target.to_string_lossy().ends_with(&format!("-{}", std::process::id())));
            assert!(is_profile_locked_by_another_process(dir.path()));
        }

        // 2. Shared attachment file between two messages: deleting/expiring msg1 MUST NOT unlink shared blob!
        let att_root = dir.path().join("attachments.noindex");
        let (rel_path, local_key, pt_hash) =
            crate::crypto::write_local_attachment(&att_root, b"shared-media-bytes")
                .expect("stage attachment");
        let full_path = crate::crypto::safe_join_inside(&att_root, &rel_path).expect("safe join");
        assert!(full_path.is_file());

        let alice = "11111111-1111-4111-8111-111111111111";
        let dm_cid = db.ensure_direct_conversation(alice, None).expect("dm convo");
        let grp_cid = db
            .ensure_group_conversation("dGVzdGdyb3Vw", None)
            .expect("grp convo");
        let now = now_ms();

        let att_json = json!([{
            "contentType": "image/png",
            "fileName": "pic.png",
            "size": 18,
            "path": rel_path,
            "localKey": local_key,
            "plaintextHash": pt_hash,
            "version": 2,
        }]);
        db.save_message(
            &json!({
                "id": "m-shared-1",
                "conversationId": dm_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now - 10_000,
                "received_at": now - 10_000,
                "expireTimer": 5,
                "expirationStartTimestamp": now - 9_000,
                "attachments": att_json,
            }),
            false,
        )
        .expect("save m1");
        db.save_message(
            &json!({
                "id": "m-shared-2",
                "conversationId": grp_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now - 5_000,
                "received_at": now - 5_000,
                "attachments": att_json,
            }),
            true,
        )
        .expect("save m2");

        // Verify normalized message_attachments populated `messageType` for Desktop gallery compatibility!
        let mtype: Option<String> = db
            .conn
            .query_row(
                "SELECT messageType FROM message_attachments WHERE messageId = 'm-shared-2'",
                [],
                |r| r.get(0),
            )
            .expect("query messageType");
        assert_eq!(mtype.as_deref(), Some("incoming"));

        // Expiring m-shared-1 MUST preserve the shared file because m-shared-2 still references it!
        let purged = db.purge_expired_messages(now).expect("purge");
        assert_eq!(purged.len(), 1);
        assert!(full_path.is_file(), "shared attachment must survive expiry of m1");

        // Deleting m-shared-2 now has zero remaining references -> file is unlinked!
        let m2_raw = db.get_message_raw("m-shared-2").unwrap();
        db.delete_message_attachment_files(&m2_raw);
        assert!(!full_path.is_file(), "unreferenced attachment must be deleted");

        // 3. `mark_conversation_read` MUST NOT start disappearing timer on an unsent outgoing message!
        db.save_message(
            &json!({
                "id": "m-unsent-out",
                "conversationId": dm_cid,
                "type": "outgoing",
                "body": "pending secret",
                "sent_at": now,
                "received_at": now,
                "expireTimer": 30,
                "sent": false,
            }),
            false,
        )
        .expect("save unsent outgoing");
        db.mark_read(&dm_cid).expect("mark read");
        let out_raw = db.get_message_raw("m-unsent-out").unwrap();
        assert!(
            out_raw.get("expirationStartTimestamp").and_then(Value::as_u64).unwrap_or(0) == 0,
            "mark_read must never start timer on unsent outgoing message"
        );

        // 4. Linked-device Read Sync for Alice's GROUP message must NOT touch Alice's unread DM!
        let dm_ts = now - 3_000;
        let grp_ts = now - 2_000;
        db.save_message(
            &json!({
                "id": "m-dm-unread",
                "conversationId": dm_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": dm_ts,
                "received_at": dm_ts,
                "expireTimer": 60,
            }),
            true,
        )
        .expect("save dm unread");
        db.save_message(
            &json!({
                "id": "m-grp-unread",
                "conversationId": grp_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": grp_ts,
                "received_at": grp_ts,
                "expireTimer": 60,
            }),
            true,
        )
        .expect("save grp unread");
        let affected = db.mark_read_by_sync_entry(alice, grp_ts, now).unwrap();
        assert_eq!(affected.as_deref(), Some(grp_cid.as_str()));
        let dm_after = db.get_message_raw("m-dm-unread").unwrap();
        let grp_after = db.get_message_raw("m-grp-unread").unwrap();
        assert_eq!(
            dm_after.get("expirationStartTimestamp").and_then(Value::as_u64).unwrap_or(0),
            0,
            "reading Alice's group message must NOT start disappearing timer in Alice's 1:1 DM"
        );
        assert_eq!(
            grp_after.get("expirationStartTimestamp").and_then(Value::as_u64),
            Some(now),
            "reading Alice's group message MUST start its own disappearing timer"
        );

        // 5. Never-verified contact identity key change stays DEFAULT (0), not UNVERIFIED (2)!
        let bob = "22222222-2222-4222-8222-222222222222";
        db.save_identity_key(bob, &[1u8; 33]).expect("k1");
        assert_eq!(db.load_identity_key(bob).unwrap().verified, 0);
        assert!(db.save_identity_key(bob, &[2u8; 33]).expect("k2"));
        assert_eq!(
            db.load_identity_key(bob).unwrap().verified,
            0,
            "never-verified key replacement must stay DEFAULT (0)"
        );

        // 6. Legacy `messageTimer` recognized as view-once!
        assert!(is_view_once_message_json(&json!({ "messageTimer": 1 })));
        assert!(is_view_once_message_json(&json!({ "isViewOnce": true })));
        assert!(!is_view_once_message_json(&json!({ "isViewOnce": false })));

        // 7. Dropping SignalDb cleans up our SingletonLock/Cookie/Socket symlinks!
        drop(db);
        #[cfg(unix)]
        {
            assert!(dir.path().join("SingletonLock").symlink_metadata().is_err());
            assert!(dir.path().join("SingletonCookie").symlink_metadata().is_err());
            assert!(dir.path().join("SingletonSocket").symlink_metadata().is_err());
        }
    }

    #[test]
    fn round3_chromium_singleton_erase_allowlist_and_desktop_schema_compat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("9a".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");

        // 1. Simulate Chromium/Electron `ProcessSingleton` connecting to our SingletonSocket:
        //    verifies SingletonCookie matches remote dir cookie, sends START\0..., receives exact "ACK"!
        #[cfg(unix)]
        {
            use std::io::{Read as _, Write as _};
            let sock_target = fs::read_link(dir.path().join("SingletonSocket")).expect("SingletonSocket");
            let profile_cookie = fs::read_link(dir.path().join("SingletonCookie")).expect("SingletonCookie");
            let remote_cookie =
                fs::read_link(sock_target.parent().unwrap().join("SingletonCookie")).expect("remote cookie");
            assert_eq!(profile_cookie, remote_cookie);
            let mut stream = std::os::unix::net::UnixStream::connect(&sock_target).expect("connect socket");
            stream.write_all(b"START\0/tmp\0signal-desktop").expect("send START");
            stream.flush().unwrap();
            let mut resp = [0u8; 16];
            let n = stream.read(&mut resp).expect("read ACK");
            assert_eq!(&resp[..n], b"ACK", "SingletonSocket must reply with Chromium kACKToken");
        }

        // 2. Verification badge enum matches Desktop (`VERIFIED = 1`, `UNVERIFIED = 2`, `DEFAULT = 0`).
        let alice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let bob = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let alice_cid = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        db.save_identity_key(alice, &[7u8; 33]).unwrap();
        assert!(db.toggle_verified(alice).unwrap());
        assert_eq!(db.load_identity_key(alice).unwrap().verified, 1);
        assert!(db.get_conversation(&alice_cid, false).unwrap().is_verified);
        // Set UNVERIFIED (2): must NOT show verified badge!
        db.set_verified_state(alice, None, 2).unwrap();
        assert_eq!(db.load_identity_key(alice).unwrap().verified, 2);
        assert!(!db.get_conversation(&alice_cid, false).unwrap().is_verified);

        // 3. `erase_message_contents` strips body, quote, preview, editHistory & attachments.
        let now = now_ms();
        db.save_message(
            &json!({
                "id": "m-erase",
                "conversationId": alice_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now,
                "received_at": now,
                "body": "secret",
                "quote": { "text": "quoted secret", "id": now - 10 },
                "preview": [{ "url": "https://example.com", "title": "Secret" }],
                "editHistory": [{ "body": "earlier secret" }],
                "attachments": [{ "path": "aa/bb", "size": 10, "contentType": "image/png" }],
            }),
            true,
        )
        .unwrap();
        let erased = db
            .erase_message_contents("m-erase", false, &[("deletedForEveryone", json!(true))])
            .unwrap()
            .expect("erased wire msg");
        assert!(erased.is_deleted);
        let erased_raw = db.get_message_raw("m-erase").unwrap();
        assert_eq!(erased_raw.get("isErased").and_then(Value::as_bool), Some(true));
        assert!(erased_raw.get("body").is_none());
        assert!(erased_raw.get("quote").is_none());
        assert!(erased_raw.get("preview").is_none());
        assert!(erased_raw.get("editHistory").is_none());
        assert!(erased_raw.get("attachments").is_none());

        // 4. Same-millisecond group dedup distinguishes different authors.
        let grp_cid = db
            .create_group_v2_conversation("gid-r3", &B64.encode([3u8; 32]), "G", &[alice.into(), bob.into()], &[])
            .unwrap();
        let same_ts = now + 10;
        db.save_message(
            &json!({
                "id": "m-alice-ms",
                "conversationId": grp_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": same_ts,
                "received_at": same_ts,
                "body": "from alice",
            }),
            true,
        )
        .unwrap();
        assert!(db.find_message_id_by_convo_sender_and_sent_at(&grp_cid, same_ts, Some(alice), false).is_some());
        assert!(
            db.find_message_id_by_convo_sender_and_sent_at(&grp_cid, same_ts, Some(bob), false).is_none(),
            "different author in the same millisecond must NOT deduplicate"
        );

        // 5. Read-sync preserves remaining unread count for newer messages!
        let older_ts = now + 100;
        let newer_ts = now + 200;
        db.save_message(
            &json!({
                "id": "m-grp-older",
                "conversationId": grp_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": older_ts,
                "received_at": older_ts,
                "body": "first",
            }),
            true,
        )
        .unwrap();
        db.save_message(
            &json!({
                "id": "m-grp-newer",
                "conversationId": grp_cid,
                "type": "incoming",
                "sourceServiceId": bob,
                "sent_at": newer_ts,
                "received_at": newer_ts,
                "body": "second",
            }),
            true,
        )
        .unwrap();
        assert_eq!(db.mark_read_by_sync_entry(alice, older_ts, now + 300).unwrap().as_deref(), Some(grp_cid.as_str()));
        assert_eq!(
            db.get_conversation(&grp_cid, false).unwrap().unread_count,
            1,
            "unreadCount must reflect remaining newer unread message, not blindly zero"
        );

        // 6. Desktop-compatible `discoveredUnregisteredAt` / `firstUnregisteredAt` & pending/early-open tables.
        db.mark_service_id_unregistered(alice);
        let a_raw = db.get_conversation_raw(&alice_cid).unwrap();
        assert!(a_raw.get("discoveredUnregisteredAt").and_then(Value::as_u64).is_some());
        assert!(a_raw.get("firstUnregisteredAt").and_then(Value::as_u64).is_some());
        assert!(db.is_service_id_unregistered(alice));
        db.clear_service_id_unregistered(alice);
        assert!(!db.is_service_id_unregistered(alice));

        let pid = db.store_pending_envelope(alice, Some(alice), None, 1, now, now, true, None, b"proto").unwrap();
        assert_eq!(db.load_due_pending_envelopes(alice, now, 10).len(), 1);
        db.delete_pending_envelope(&pid);
        assert!(db.load_due_pending_envelopes(alice, now, 10).is_empty());

        db.record_early_view_once_open(alice, alice, 12345).unwrap();
        assert!(db.consume_early_view_once_open(alice, alice, 12345));
        assert!(!db.consume_early_view_once_open(alice, alice, 12345));

        // 7. Account-change full wipe clears prior account history and conversations!
        db.clear_all_account_data_for_account_change().unwrap();
        assert!(db.list_conversations().unwrap().is_empty());
        assert!(db.load_identity_key(alice).is_none());
    }

    #[test]
    fn round4_desktop_kyber_seen_status_legacy_identity_unlinked_wipe_and_early_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("7c".repeat(32)).expect("hex key");
        let db = SignalDb::open(dir.path(), &hex_key).expect("open db");
        let now = now_ms();

        // 1. Desktop Kyber prekey schema (`data` + `ourServiceId`) bidirectional compatibility.
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let payload = b"kyber-record-bytes";
        db.save_kyber_pre_key(our_aci, 42, payload, true).unwrap();
        let raw_kpk: String = db
            .conn
            .query_row(
                "SELECT json FROM kyberPreKeys WHERE id = ?1",
                [format!("{our_aci}:42")],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&raw_kpk).unwrap();
        assert_eq!(v.get("ourServiceId").and_then(Value::as_str), Some(our_aci));
        assert_eq!(v.get("data").and_then(Value::as_str), Some(B64.encode(payload).as_str()));
        let (loaded, lr) = db.load_kyber_pre_key(our_aci, 42).unwrap();
        assert_eq!(loaded, payload);
        assert!(lr);

        // 2. `seenStatus` Desktop contract: Unseen (1) on unread insert -> Seen (2) on mark_read!
        let alice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let alice_cid = db.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        db.save_message(
            &json!({
                "id": "m-seen-test",
                "conversationId": alice_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now,
                "received_at": now,
                "body": "hi",
            }),
            true,
        )
        .unwrap();
        let seen_before: i64 = db
            .conn
            .query_row("SELECT seenStatus FROM messages WHERE id = 'm-seen-test'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen_before, 1, "unread row must insert seenStatus = 1 (Unseen)");
        db.mark_read(&alice_cid).unwrap();
        let seen_after: i64 = db
            .conn
            .query_row("SELECT seenStatus FROM messages WHERE id = 'm-seen-test'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen_after, 2, "mark_read must set seenStatus = 2 (Seen)");

        // 3. Legacy `conversation:<cid>` verified identity key lookup + migration & unchanged-key no-op.
        let bob = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let bob_cid = db.ensure_direct_conversation(bob, Some("Bob")).unwrap();
        let bob_key = [9u8; 33];
        let legacy_row = json!({
            "id": format!("conversation:{bob_cid}"),
            "publicKey": B64.encode(bob_key),
            "firstUse": false,
            "timestamp": 12345,
            "verified": 1,
            "nonblockingApproval": true,
        });
        db.conn
            .execute(
                "INSERT INTO identityKeys (id, json) VALUES (?1, ?2)",
                params![format!("conversation:{bob_cid}"), legacy_row.to_string()],
            )
            .unwrap();
        let migrated = db.load_identity_key(bob).expect("legacy conversation:<cid> must resolve");
        assert_eq!(migrated.verified, 1);
        assert_eq!(migrated.timestamp, 12345);
        assert!(migrated.nonblocking_approval);
        // Unchanged save must be a complete no-op preserving timestamp & nonblockingApproval!
        assert!(!db.save_identity_key(bob, &bob_key).unwrap());
        let after_noop = db.load_identity_key(bob).unwrap();
        assert_eq!(after_noop.timestamp, 12345);
        assert!(after_noop.nonblocking_approval);

        // 4. Non-starving pending envelope exponential backoff + early delete buffer + cross-account isolation!
        let p1 = db.store_pending_envelope(our_aci, Some(alice), None, 1, now, now, true, None, b"p1").unwrap();
        let p2 = db.store_pending_envelope(our_aci, Some(alice), None, 1, now + 1, now + 1, true, None, b"p2").unwrap();
        db.mark_pending_envelope_retry(&p1, now);
        let due = db.load_due_pending_envelopes(our_aci, now, 1);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, p2, "backed-off row must not starve newer due row");
        // Another account (after Desktop relink wipe that skipped aizu_pending_envelopes) MUST NEVER see account A's rows!
        let other_aci = "99999999-9999-4999-8999-999999999999";
        assert!(
            db.load_due_pending_envelopes(other_aci, now, 10).is_empty(),
            "cross-account pending rows MUST be purged and never replayed under another account"
        );

        db.record_early_delete(our_aci, &alice_cid, alice, 9999, now, None).unwrap();
        assert_eq!(
            db.consume_early_delete(our_aci, &alice_cid, alice, 9999),
            Some((now, None))
        );
        assert!(db.consume_early_delete(our_aci, &alice_cid, alice, 9999).is_none());

        // Early read sync buffer + canonical Desktop sendLogPayloads + missing attachment size preservation!
        db.record_early_read_sync(our_aci, alice, 7777, now).unwrap();
        assert_eq!(db.consume_early_read_sync(our_aci, alice, 7777), Some(now));
        assert!(db.consume_early_read_sync(our_aci, alice, 7777).is_none());

        db.store_send_log_entry(our_aci, "", now, b"proto-bytes", 1, &[(alice.to_owned(), vec![1, 2])]);
        assert!(db.lookup_and_increment_send_log_entry(our_aci, now, alice).is_some());
        assert!(db.lookup_and_increment_send_log_entry(our_aci, now, alice).is_some());
        assert!(db.lookup_and_increment_send_log_entry(our_aci, now, alice).is_none(), "send log capped at 2 resends");

        // Multi-edit lookup across editMessageTimestamp & edited_messages + missing attachment size = None (not Some(0))!
        db.save_message(
            &json!({
                "id": "m-multi-edit",
                "conversationId": alice_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": 1000,
                "received_at": 1000,
                "received_at_ms": 1000,
                "body": "v2",
                "editMessageTimestamp": 2000,
                "attachments": [{ "contentType": "image/png", "cdnKey": "k1", "cdnNumber": 2 }],
            }),
            false,
        )
        .unwrap();
        db.record_edited_message_row("m-multi-edit", &alice_cid, 1500, 0).unwrap();
        assert_eq!(
            db.find_message_id_for_edit_target(&alice_cid, 2000, Some(alice), false).as_deref(),
            Some("m-multi-edit"),
            "2nd edit targeting editMessageTimestamp MUST resolve"
        );
        assert_eq!(
            db.find_message_id_for_edit_target(&alice_cid, 1500, Some(alice), false).as_deref(),
            Some("m-multi-edit"),
            "edit targeting edited_messages.sentAt MUST resolve"
        );
        let att_recs = db.get_all_attachment_records("m-multi-edit");
        assert_eq!(att_recs.len(), 1);
        assert_eq!(
            att_recs[0].declared_size, None,
            "absent attachment size must remain None (not Some(0)) so download never truncates to 0 bytes"
        );
        // Verify message_attachments.size is strictly non-negative (Desktop AttachmentDownloadManager parity)!
        let stored_att_sz: i64 = db
            .conn
            .query_row(
                "SELECT size FROM message_attachments WHERE messageId = 'm-multi-edit' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(stored_att_sz >= 0, "message_attachments.size must never be negative for Desktop");

        // Aged unopened view-once (31 days old) MUST be erased by purge_aged_view_once_messages!
        let old_vo_ts = now.saturating_sub(31 * 24 * 3600 * 1000);
        db.save_message(
            &json!({
                "id": "m-old-vo",
                "conversationId": alice_cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": old_vo_ts,
                "received_at": old_vo_ts,
                "received_at_ms": old_vo_ts,
                "isViewOnce": true,
                "body": "secret-vo",
            }),
            false,
        )
        .unwrap();
        let aged = db.purge_aged_view_once_messages(now).unwrap();
        assert!(aged.iter().any(|m| m.id == "m-old-vo"));
        assert_eq!(
            db.get_message_raw("m-old-vo").unwrap().get("isErased").and_then(Value::as_bool),
            Some(true)
        );

        // 5. `previous_account_identifiers` detects Desktop-unlinked profile (uuid_id only, no password).
        db.put_item("uuid_id", &json!(our_aci)).unwrap();
        assert!(db.account_credentials().is_none());
        let (prev_aci, _, _) = db.previous_account_identifiers();
        assert_eq!(prev_aci.as_deref(), Some(our_aci));

        // 6. `erase_message_contents` refreshes conversation `lastMessage` and deletes `sendLogPayloads`.
        db.store_send_log_entry(our_aci, "m-seen-test", now + 1, b"deadbeef", 1, &[(alice.to_owned(), vec![1])]);
        db.erase_message_contents("m-seen-test", false, &[("deletedForEveryone", json!(true))])
            .unwrap();
        let sl_cnt: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM sendLogMessageIds WHERE messageId = 'm-seen-test'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sl_cnt, 0, "erase must delete persistent Desktop sendLogPayloads");
        let convo_after = db.get_conversation_raw(&alice_cid).unwrap();
        assert_eq!(
            convo_after.get("lastMessage").and_then(Value::as_str),
            Some(""),
            "erase must clear sidebar lastMessage preview"
        );

        // 7. Atomic account-change wipe also clears Desktop `unprocessed` and `callsHistory` if present.
        db.conn
            .execute_batch(
                "CREATE TABLE unprocessed (id TEXT PRIMARY KEY, envelope TEXT);
                 INSERT INTO unprocessed VALUES ('u1', 'secret');
                 CREATE TABLE callsHistory (callId TEXT PRIMARY KEY);
                 INSERT INTO callsHistory VALUES ('c1');",
            )
            .unwrap();
        db.clear_all_account_data_for_account_change().unwrap();
        let u_cnt: i64 = db.conn.query_row("SELECT count(*) FROM unprocessed", [], |r| r.get(0)).unwrap();
        let c_cnt: i64 = db.conn.query_row("SELECT count(*) FROM callsHistory", [], |r| r.get(0)).unwrap();
        assert_eq!(u_cnt, 0);
        assert_eq!(c_cnt, 0);
    }

    #[test]
    fn round8_regression_indexes_migration_receipts_prekeys_and_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SecretHexKey::parse("88".repeat(32)).unwrap();
        let db = SignalDb::open(tmp.path(), &key).unwrap();
        let our_aci = "11111111-1111-4111-8111-111111111111";
        let alice = "22222222-2222-4222-8222-222222222222";
        let admin_aci = "33333333-3333-4333-8333-333333333333";
        let now = now_ms();
        db.put_item("uuid_id", &json!(format!("{our_aci}.2"))).unwrap();

        // 1. Claude R8 M1: `has_expires_at` MUST detect generated column via `PRAGMA table_xinfo`,
        //    and ALL THREE hot-path SQL queries MUST use indexes (NEVER full-table `SCAN messages`)!
        assert!(db.has_expires_at, "PRAGMA table_xinfo must detect generated expiresAt column");
        let explain = |sql: &str| -> String {
            let mut stmt = db.conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let lines: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .flatten()
                .collect();
            lines.join(" | ")
        };
        let eqp_out = explain(
            "SELECT id, conversationId FROM messages WHERE sent_at = 12345 AND COALESCE(type, json_extract(json, '$.type')) = 'outgoing'",
        );
        assert!(eqp_out.contains("USING INDEX"), "receipt lookup must use index, got: {eqp_out}");
        assert!(!eqp_out.contains("SCAN messages"), "receipt lookup must not full-scan: {eqp_out}");

        let eqp_sync = explain("SELECT id, conversationId, sourceServiceId FROM messages WHERE sent_at = 12345");
        assert!(eqp_sync.contains("USING INDEX"), "read-sync lookup must use index, got: {eqp_sync}");

        let eqp_edit = explain(
            "SELECT m.id, m.conversationId, m.sourceServiceId FROM edited_messages em INNER JOIN messages m ON m.id = em.messageId WHERE em.sentAt = 12345",
        );
        assert!(eqp_edit.contains("USING INDEX"), "edited_messages lookup must use index, got: {eqp_edit}");

        let eqp_exp = explain(
            "SELECT id, conversationId FROM messages WHERE expiresAt <= 12345 AND expireTimer > 0 AND expirationStartTimestamp IS NOT NULL AND expirationStartTimestamp > 0",
        );
        assert!(
            eqp_exp.contains("USING INDEX messages_expires_at"),
            "expiry sweeper must use messages_expires_at index, got: {eqp_exp}"
        );

        // 2. Claude R8 L6: `upsert_conversation_raw` MUST populate Desktop's `serviceId`/`e164`/`groupId` columns!
        let cid = db.ensure_direct_conversation(alice, Some("+15551234567")).unwrap();
        let (sql_sid, sql_e164): (Option<String>, Option<String>) = db
            .conn
            .query_row(
                "SELECT serviceId, e164 FROM conversations WHERE id = ?1",
                [&cid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sql_sid.as_deref(), Some(alice));
        assert_eq!(sql_e164.as_deref(), Some("+15551234567"));

        // 3. GPT R8 C1 + GPT R9 C1 / Claude L1: `profile_predates_timestamp` MUST ONLY trust
        //    account-specific `signedPreKeys` (NEVER Desktop monotonic `received_at` counter AND
        //    NEVER `messages.received_at_ms` which Desktop history transfer restores for account B!).
        db.save_message(
            &json!({
                "id": "m-desktop-counter",
                "conversationId": cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now,
                "received_at": 5,
                "received_at_ms": now + 60_000,
                "body": "post-relink B message",
            }),
            false,
        )
        .unwrap();
        assert!(
            !db.profile_predates_timestamp(our_aci, now as i64),
            "Desktop monotonic counter received_at=5 must NEVER prove ownership predating wall-clock ts"
        );
        db.save_message(
            &json!({
                "id": "m-restored-backup",
                "conversationId": cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now - 10_000,
                "received_at": 4,
                "received_at_ms": now - 10_000,
                "body": "restored history transfer message for account B",
            }),
            false,
        )
        .unwrap();
        assert!(
            !db.profile_predates_timestamp(our_aci, now as i64),
            "historical messages.received_at_ms from backup transfer MUST NOT prove profile ownership"
        );

        // 4. GPT R8 H2 & M3: late linked-device `SyncMessage::Read` MUST pull `expirationStartTimestamp`
        //    earlier to `min(existing, read_at, now)` AND MUST NOT mark a later unseen edit read!
        let t_orig = now - 600_000; // 10 min ago
        let t_read_phone = now - 480_000; // phone read 8 min ago
        let t_read_local = now - 120_000; // offline Aizu read 2 min ago
        let t_later_edit = now - 60_000; // later unseen edit 1 min ago
        db.save_message(
            &json!({
                "id": "m-disappear-sync",
                "conversationId": cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": t_orig,
                "received_at": 6,
                "received_at_ms": t_orig,
                "expireTimer": 600,
                "expirationStartTimestamp": t_read_local,
                "readStatus": 0,
                "body": "ephemeral",
            }),
            false,
        )
        .unwrap();
        db.record_edited_message_row("m-disappear-sync", &cid, t_later_edit, 1)
            .unwrap();
        db.mark_read_by_sync_entry(alice, t_orig, t_read_phone)
            .unwrap();
        let after_sync = db.get_message_raw("m-disappear-sync").unwrap();
        assert_eq!(
            after_sync.get("expirationStartTimestamp").and_then(Value::as_u64),
            Some(t_read_phone),
            "late read sync must pull expirationStartTimestamp earlier to phone's read_at"
        );
        let edit_unread: i64 = db
            .conn
            .query_row(
                "SELECT readStatus FROM edited_messages WHERE messageId = 'm-disappear-sync' AND sentAt = ?1",
                [t_later_edit as i64],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            edit_unread, 1,
            "read sync for original message MUST NOT mark a later unseen edit as read"
        );

        // 5. GPT R8 M2 & H3: delivery/read receipts prune `sendLogRecipients` per device and
        //    delete `sendLogPayloads` once the last device clears; erased/expired messages are
        //    refused by `store_send_log_entry`!
        let send_ts = now - 5_000;
        db.save_message(
            &json!({
                "id": "m-out-sl",
                "conversationId": cid,
                "type": "outgoing",
                "sent_at": send_ts,
                "received_at": 7,
                "received_at_ms": send_ts,
                "body": "hello",
            }),
            false,
        )
        .unwrap();
        db.store_send_log_entry(
            our_aci,
            "m-out-sl",
            send_ts,
            b"payload-1",
            1,
            &[(alice.to_owned(), vec![1, 2])],
        );
        // Receipt from device 1 leaves device 2 intact.
        let cleared_1 = db.delete_send_log_recipient_for_receipt(alice, 1, &[send_ts]);
        assert!(cleared_1.is_empty());
        assert!(db.lookup_and_increment_send_log_entry(our_aci, send_ts, alice).is_some());
        // Receipt from device 2 deletes the last recipient AND removes the payload row.
        let cleared_2 = db.delete_send_log_recipient_for_receipt(alice, 2, &[send_ts]);
        assert_eq!(cleared_2, vec![send_ts]);
        assert!(db.lookup_and_increment_send_log_entry(our_aci, send_ts, alice).is_none());

        // Erasing the message makes future `store_send_log_entry` calls refuse writes (GPT R8 H3).
        db.erase_message_contents("m-out-sl", false, &[("deletedForEveryone", json!(true))])
            .unwrap();
        db.store_send_log_entry(
            our_aci,
            "m-out-sl",
            send_ts + 100,
            b"late-edit-payload",
            1,
            &[(alice.to_owned(), vec![1])],
        );
        assert!(
            db.lookup_and_increment_send_log_entry(our_aci, send_ts + 100, alice)
                .is_none(),
            "erased/expired message must never resurrect in sendLogPayloads"
        );

        // 6. GPT R8 M1 / Claude R8 L3: unconfirmed rotated signed/last-resort Kyber prekeys MUST
        //    NOT advance `latest_*_created_at` until confirmed after server upload!
        let old_ts = now - 72 * 3600 * 1000;
        db.save_signed_pre_key_with_confirmed(our_aci, 1, old_ts, &[1; 33], &[2; 32], &[3; 64], true)
            .unwrap();
        db.save_signed_pre_key_with_confirmed(our_aci, 2, now, &[4; 33], &[5; 32], &[6; 64], false)
            .unwrap();
        assert_eq!(
            db.latest_signed_pre_key_created_at(our_aci),
            Some(old_ts),
            "unconfirmed rotated signed prekey must not suppress retry for 48h"
        );
        db.confirm_signed_pre_key(our_aci, 2).unwrap();
        assert_eq!(db.latest_signed_pre_key_created_at(our_aci), Some(now));

        db.save_kyber_pre_key_with_confirmed(our_aci, 10, b"lr-unconfirmed", true, false)
            .unwrap();
        // GPT R9 H3: record a replay-detection triple BEFORE confirmation — confirming the
        // last-resort Kyber prekey via in-place UPDATE MUST NOT cascade-delete the triple!
        db.mark_kyber_pre_key_used(our_aci, 10, 1, b"base-key-r9").unwrap();
        assert_eq!(
            db.latest_last_resort_kyber_created_at(our_aci),
            None,
            "unconfirmed last-resort kyber prekey must not suppress retry"
        );
        db.confirm_kyber_pre_key(our_aci, 10).unwrap();
        assert!(db.latest_last_resort_kyber_created_at(our_aci).is_some());
        let triple_cnt: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM kyberPreKey_triples WHERE baseKey = ?1",
                [b"base-key-r9".as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            triple_cnt, 1,
            "confirm_kyber_pre_key MUST use in-place UPDATE so kyberPreKey_triples survives!"
        );
        // And now `signedPreKeys` for `our_aci` created at `old_ts` DOES prove `our_aci` predates `now`!
        assert!(db.profile_predates_timestamp(our_aci, now as i64));

        // 7. GPT R8 M5 / Claude R8 L1: early adminDelete preserves `admin_sid`!
        db.record_early_delete(our_aci, &cid, alice, 55555, now, Some(admin_aci))
            .unwrap();
        assert_eq!(
            db.consume_early_delete(our_aci, &cid, alice, 55555),
            Some((now, Some(admin_aci.to_owned())))
        );

        // 8. GPT R8 M4 + GPT R9 M7 / Claude R9 L2: first edit moves original root preview
        //    thumbnail to `editHistoryIndex = 1` AND clears `-1` when URL changed (or keeps `-1` on same URL)!
        db.save_message(
            &json!({
                "id": "m-prev",
                "conversationId": cid,
                "type": "incoming",
                "sourceServiceId": alice,
                "sent_at": now - 1000,
                "received_at": 8,
                "received_at_ms": now - 1000,
                "body": "https://a.example",
            }),
            false,
        )
        .unwrap();
        db.conn
            .execute(
                "INSERT INTO message_attachments (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, digest)
                 VALUES ('m-prev', -1, 'preview', 0, ?1, ?2, 100, 'image/jpeg', 'dig-a')",
                params![&cid, (now - 1000) as i64],
            )
            .unwrap();
        db.prepare_edit_preview_attachments("m-prev", true, false)
            .unwrap();
        let root_prev_cnt: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM message_attachments WHERE messageId = 'm-prev' AND editHistoryIndex = -1 AND attachmentType = 'preview'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let hist_prev_cnt: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM message_attachments WHERE messageId = 'm-prev' AND editHistoryIndex = 1 AND attachmentType = 'preview'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(root_prev_cnt, 0);
        assert_eq!(hist_prev_cnt, 1, "first edit must preserve original root preview at editHistoryIndex=1");

        // 9. GPT R8 H4: upgrading from `7c69390` migrates live `<24h` `aizu_send_log` rows for
        //    `active_owner` into canonical `sendLogPayloads` and drops `aizu_send_log`!
        let mig_ts = now - 2_000;
        db.conn
            .execute_batch(
                "CREATE TABLE aizu_send_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_aci TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    conversation_id TEXT NOT NULL,
                    content_bytes BLOB NOT NULL,
                    content_hint INTEGER NOT NULL,
                    recipients_json TEXT NOT NULL
                );",
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO aizu_send_log (owner_aci, message_id, timestamp, conversation_id, content_bytes, content_hint, recipients_json)
                 VALUES (?1, 'm-prev', ?2, ?3, ?4, 1, ?5),
                        ('99999999-9999-4999-8999-999999999999', '', ?2, ?3, ?6, 1, ?5)",
                params![
                    our_aci,
                    mig_ts as i64,
                    &cid,
                    b"migrated-live-payload".as_slice(),
                    serde_json::to_string(&vec![alice]).unwrap(),
                    b"other-account-secret".as_slice(),
                ],
            )
            .unwrap();
        db.ensure_aizu_aux_tables().unwrap();
        assert!(!table_exists(&db.conn, "aizu_send_log"));
        let migrated = db
            .lookup_and_increment_send_log_entry(our_aci, mig_ts, alice)
            .expect("live <24h aizu_send_log row for active account must migrate to sendLogPayloads");
        assert_eq!(migrated.content_bytes, b"migrated-live-payload");

        // 10. GPT R9 M4: buffered early read sync keeps EARLIEST `read_at` across linked devices!
        db.record_early_read_sync(our_aci, alice, 88888, now - 600_000)
            .unwrap();
        db.record_early_read_sync(our_aci, alice, 88888, now - 60_000)
            .unwrap();
        assert_eq!(
            db.consume_early_read_sync(our_aci, alice, 88888),
            Some(now - 600_000),
            "later early read sync must NEVER overwrite an earlier buffered read_at"
        );

        // 11. GPT R9 M10: `(received_at, id)` pagination cursor MUST NOT skip messages sharing
        //     the exact same `received_at` millisecond across page boundaries!
        let page_cid = db.ensure_direct_conversation("44444444-4444-4444-8444-444444444444", None).unwrap();
        let same_ms = now + 50_000;
        for id in ["m-pg-1", "m-pg-2", "m-pg-3", "m-pg-4"] {
            db.save_message(
                &json!({
                    "id": id,
                    "conversationId": page_cid,
                    "type": "incoming",
                    "sourceServiceId": "44444444-4444-4444-8444-444444444444",
                    "sent_at": same_ms,
                    "received_at": same_ms,
                    "received_at_ms": same_ms,
                    "body": id,
                }),
                false,
            )
            .unwrap();
        }
        let (p1, more1) = db.get_messages_before_cursor(&page_cid, None, None, 2).unwrap();
        assert!(more1);
        assert_eq!(p1.len(), 2);
        let (p2, _) = db
            .get_messages_before_cursor(&page_cid, Some(p1[0].received_at), Some(&p1[0].id), 2)
            .unwrap();
        let mut seen_ids: Vec<String> = p1.iter().chain(p2.iter()).map(|m| m.id.clone()).collect();
        seen_ids.sort();
        assert_eq!(seen_ids, vec!["m-pg-1", "m-pg-2", "m-pg-3", "m-pg-4"]);

        // 12. GPT R9 M8: `remove_account_media_dirs` deletes decrypted media while preserving `.aizu-media.lock`!
        let td = tempfile::tempdir().unwrap();
        let lock_f = td.path().join(".aizu-media.lock");
        let photo_f = td.path().join("att-secret-0-full.jpg");
        fs::write(&lock_f, b"").unwrap();
        fs::write(&photo_f, b"secret-jpg").unwrap();
        let mut db_mut = db;
        db_mut.set_temp_attachment_dir(td.path().to_path_buf());
        db_mut.remove_account_media_dirs();
        assert!(lock_f.exists(), ".aizu-media.lock must survive relink media cleanup");
        assert!(!photo_f.exists(), "decrypted temp photo must be deleted on relink");

        // 13. GPT R9 M3: pre-Round-8 standalone profile lacking `expiresAt` is upgraded on `open`!
        drop(db_mut);
        let upg_tmp = tempfile::tempdir().unwrap();
        {
            let db_pre = SignalDb::open(upg_tmp.path(), &key).unwrap();
            db_pre
                .conn
                .execute_batch(
                    "DROP INDEX IF EXISTS messages_expires_at;
                     ALTER TABLE messages DROP COLUMN expiresAt;",
                )
                .unwrap();
            assert!(!table_has_column_including_generated(&db_pre.conn, "messages", "expiresAt"));
        }
        let db_post = SignalDb::open(upg_tmp.path(), &key).unwrap();
        assert!(
            db_post.has_expires_at,
            "reopening pre-Round-8 standalone profile must add generated expiresAt + index"
        );

        // 14. Round 10 GPT L1: interrupted upgrade (expiresAt present, index missing) recreates index on open!
        db_post
            .conn
            .execute("DROP INDEX IF EXISTS messages_expires_at", [])
            .unwrap();
        drop(db_post);
        let db_idx = SignalDb::open(upg_tmp.path(), &key).unwrap();
        let plan: String = db_idx
            .conn
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id FROM messages WHERE expiresAt <= 12345",
                [],
                |r| r.get::<_, String>(3),
            )
            .unwrap();
        assert!(
            plan.contains("messages_expires_at"),
            "missing messages_expires_at index must be recreated even when expiresAt column already exists: {plan}"
        );

        // 15. Round 10 GPT H7: `unlink_temp_media_for_message` removes BOTH `att-*` and partial `.stage-*` files!
        let td2 = tempfile::tempdir().unwrap();
        let stage_f = td2.path().join(".stage-msg_exp-0-full-deadbeef.jpg");
        let att_f = td2.path().join("att-msg_exp-0-full.jpg");
        let other_f = td2.path().join("att-other-0-full.jpg");
        fs::write(&stage_f, b"partial-plaintext").unwrap();
        fs::write(&att_f, b"full-plaintext").unwrap();
        fs::write(&other_f, b"keep-me").unwrap();
        let mut db_idx = db_idx;
        db_idx.set_temp_attachment_dir(td2.path().to_path_buf());
        db_idx.unlink_temp_media_for_message("msg_exp");
        assert!(!stage_f.exists(), "partial .stage-* file must be removed on message expiry/erasure");
        assert!(!att_f.exists(), "att-* file must be removed on message expiry/erasure");
        assert!(other_f.exists(), "unrelated message temp media must be untouched");

        // 16. Round 10 GPT M7: `shift_edit_history_attachment_indices_from` shifts only >= min_index!
        let shift_cid = db_idx.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        db_idx
            .save_message(
                &json!({
                    "id": "m-shift",
                    "conversationId": shift_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "sent_at": 1000,
                    "received_at": 1000,
                    "received_at_ms": 1000,
                    "body": "shift test",
                }),
                false,
            )
            .unwrap();
        db_idx
            .conn
            .execute(
                "INSERT INTO message_attachments (conversationId, messageId, editHistoryIndex, attachmentType, orderInMessage, sentAt, size, path, contentType)
                 VALUES (?1, 'm-shift', -1, 'preview', 0, 1000, 100, 'root.jpg', 'image/jpeg'),
                        (?1, 'm-shift', 0, 'preview', 0, 1000, 100, 'rev2.jpg', 'image/jpeg'),
                        (?1, 'm-shift', 1, 'preview', 0, 1000, 100, 'rev0.jpg', 'image/jpeg')",
                [&shift_cid],
            )
            .unwrap();
        db_idx.shift_edit_history_attachment_indices_from("m-shift", 1).unwrap();
        let indices: Vec<(i64, String)> = {
            let mut stmt = db_idx
                .conn
                .prepare("SELECT editHistoryIndex, path FROM message_attachments WHERE messageId = 'm-shift' ORDER BY editHistoryIndex ASC")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            indices,
            vec![
                (-1, "root.jpg".to_owned()),
                (0, "rev2.jpg".to_owned()),
                (2, "rev0.jpg".to_owned()),
            ],
            "middle-revision insert at index 1 must keep -1 and 0 fixed and shift 1 -> 2"
        );

        // 17. Round 11 GPT M3: `finalize_outgoing_message_send` populates `sendStateByConversationId`
        //     for BOTH delivered ("Sent") and failed ("Failed" from `aizuRetryAudience`) recipients!
        let bob = "33333333-3333-4333-8333-333333333333";
        let alice_cid = db_idx.ensure_direct_conversation(alice, Some("Alice")).unwrap();
        let bob_cid = db_idx.ensure_direct_conversation(bob, Some("Bob")).unwrap();
        let grp_cid = db_idx
            .ensure_group_conversation("grp-r11-sendstate", Some(&B64.encode([0x55u8; 32])))
            .unwrap();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r11-ss",
                    "conversationId": grp_cid,
                    "type": "outgoing",
                    "sent_at": 2000,
                    "timestamp": 2000,
                    "received_at": 2000,
                    "received_at_ms": 2000,
                    "body": "group send state check",
                    "aizuRetryAudience": [alice, bob],
                }),
                false,
            )
            .unwrap();
        db_idx
            .finalize_outgoing_message_send(
                "m-r11-ss",
                false,
                Some("partial failure"),
                &[(alice.to_owned(), true)],
                None,
                0,
                2500,
            )
            .unwrap();
        let raw_ss = db_idx.get_message_raw("m-r11-ss").unwrap();
        let ss_map = raw_ss["sendStateByConversationId"]
            .as_object()
            .expect("sendStateByConversationId must be initialized on new Aizu sends");
        assert_eq!(ss_map.get(&alice_cid).and_then(|v| v["status"].as_str()), Some("Sent"));
        assert_eq!(ss_map.get(&bob_cid).and_then(|v| v["status"].as_str()), Some("Failed"));

        // 18. Round 11 GPT M2: `aizu_early_edits` persists & returns `was_sealed` and `sync_outcomes`.
        let outcomes = vec![(alice.to_owned(), true), (bob.to_owned(), false)];
        db_idx
            .record_early_edit(
                our_aci,
                &grp_cid,
                our_aci,
                3000,
                3100,
                3100,
                true,
                true,
                Some(&outcomes),
                b"dm-bytes",
            )
            .unwrap();
        let rows = db_idx.consume_early_edits(our_aci, &grp_cid, our_aci, 3000);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].was_sealed);
        assert_eq!(rows[0].sync_outcomes.as_deref(), Some(outcomes.as_slice()));

        // 19. Round 13 H5: `is_signal_connection` MUST return false whenever `discoveredUnregisteredAt`
        //     is set, regardless of age (>6h), matching Desktop `isConversationEverUnregistered.std.ts:13`.
        let mut alice_raw = db_idx.get_conversation_raw(&alice_cid).unwrap();
        alice_raw["profileSharing"] = json!(true);
        alice_raw["discoveredUnregisteredAt"] = json!(now_ms().saturating_sub(48 * 3600 * 1000));
        db_idx.upsert_conversation_raw(&alice_cid, &alice_raw).unwrap();
        assert!(
            !db_idx.is_signal_connection(alice),
            "discoveredUnregisteredAt older than 6h must still force relay / hide IP"
        );
        db_idx.clear_service_id_unregistered(alice);
        assert!(
            db_idx.is_signal_connection(alice),
            "clearing discoveredUnregisteredAt restores trusted Signal connection"
        );

        // 20. Round 13 H10: An original-message recipient update (`edit_ts = None`) arriving AFTER
        //     the message was edited MUST NOT overwrite root `sendStateByConversationId` or clear root `errors`.
        db_idx
            .save_message(
                &json!({
                    "id": "m-r13-edit-ru",
                    "conversationId": grp_cid,
                    "type": "outgoing",
                    "sent_at": 4000,
                    "timestamp": 4000,
                    "received_at": 4000,
                    "received_at_ms": 4000,
                    "body": "edited v2",
                    "editMessageTimestamp": 4500,
                    "sent_to": [alice],
                    "errors": [{ "message": "bob failed edit" }],
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Sent", "updatedAt": 4500 },
                        &bob_cid: { "status": "Failed", "updatedAt": 4500 }
                    },
                    "editHistory": [
                        {
                            "timestamp": 4500,
                            "body": "edited v2",
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Sent", "updatedAt": 4500 },
                                &bob_cid: { "status": "Failed", "updatedAt": 4500 }
                            }
                        },
                        {
                            "timestamp": 4000,
                            "body": "orig v1",
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Sent", "updatedAt": 4000 }
                            }
                        }
                    ]
                }),
                false,
            )
            .unwrap();
        db_idx
            .merge_recipient_update_transcript(
                &grp_cid,
                4000,
                None,
                &[(bob.to_owned(), true)],
                4600,
            )
            .unwrap()
            .expect("original recipient update should still update historical entry");
        let after_orig_ru = db_idx.get_message_raw("m-r13-edit-ru").unwrap();
        assert_eq!(
            after_orig_ru["sendStateByConversationId"][&bob_cid]["status"].as_str(),
            Some("Failed"),
            "delayed original recipient update must NOT turn later edit's Failed status into Sent"
        );
        assert!(
            after_orig_ru["errors"].as_array().is_some_and(|a| !a.is_empty()),
            "delayed original recipient update must NOT clear later edit's root errors"
        );
        assert_eq!(
            after_orig_ru["editHistory"][1]["sendStateByConversationId"][&bob_cid]["status"].as_str(),
            Some("Sent"),
            "original revision in editHistory should record Bob's delayed original delivery"
        );

        // 21. Round 14 C2 + H9: `clear_conversation_draft_if_matches_ts` clears ONLY when monotonic
        //     `draftTimestamp` matches — even typing IDENTICAL text as a newer draft is preserved!
        let saved_d1 = db_idx
            .set_conversation_state(&alice_cid, &json!({ "draft": "hello draft" }))
            .unwrap();
        let ts1 = saved_d1.draft_timestamp.expect("draftTimestamp set");
        let saved_d2 = db_idx
            .set_conversation_state(&alice_cid, &json!({ "draft": "hello draft" }))
            .unwrap();
        let ts2 = saved_d2.draft_timestamp.expect("second draftTimestamp set");
        assert!(ts2 > ts1, "subsequent draft writes must have strictly increasing draftTimestamp");
        assert!(
            db_idx
                .clear_conversation_draft_if_matches_ts(&alice_cid, ts1)
                .unwrap()
                .is_none(),
            "stale draftTimestamp must NOT clear a newer saved draft even with identical text"
        );
        let cleared = db_idx
            .clear_conversation_draft_if_matches_ts(&alice_cid, ts2)
            .unwrap()
            .expect("exact matching draftTimestamp must clear draft");
        assert!(cleared.draft.is_none());

        // 22. Round 14 H6 + H11 + M1: `aizu_pending_sync_transcripts` preserves successive
        //     `is_recipient_update` rows with distinct keys, survives >7d offline, and purges on
        //     local delete AND disappearing-message expiry!
        let ru1 = db_idx
            .record_pending_sync_transcript(our_aci, "m-r13-edit-ru", 4500, true, true, b"sync-bob")
            .unwrap()
            .expect("ru1 id");
        let ru2 = db_idx
            .record_pending_sync_transcript(our_aci, "m-r13-edit-ru", 4500, true, true, b"sync-charlie")
            .unwrap()
            .expect("ru2 id");
        assert_ne!(ru1, ru2, "successive recipient updates must not overwrite each other");
        // Backdate created_at by 10 days -> must NOT be discarded while message is alive (H11).
        let ten_days_ago = now_ms().saturating_sub(10 * 24 * 3600 * 1000) as i64;
        db_idx
            .conn
            .execute(
                "UPDATE aizu_pending_sync_transcripts SET created_at = ?1 WHERE id = ?2",
                params![ten_days_ago, &ru1],
            )
            .unwrap();
        let pending = db_idx.list_pending_sync_transcripts(our_aci, 10, true);
        assert_eq!(pending.len(), 2, "live transcripts older than 7 days must be retained");
        db_idx.delete_message_local("m-r13-edit-ru").unwrap();
        assert!(
            db_idx.list_pending_sync_transcripts(our_aci, 10, true).is_empty(),
            "local delete must purge queued sync transcripts for deleted message"
        );
        // Expiring disappearing message MUST also purge `aizu_pending_sync_transcripts` (H6).
        let exp_ts = now_ms().saturating_sub(60_000);
        db_idx
            .save_message(
                &json!({
                    "id": "m-r14-exp-sync",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "disappearing secret",
                    "sent_at": exp_ts,
                    "timestamp": exp_ts,
                    "received_at": exp_ts,
                    "expireTimer": 10,
                    "expirationStartTimestamp": exp_ts,
                    "expires_at": exp_ts + 10_000,
                }),
                false,
            )
            .unwrap();
        db_idx
            .record_pending_sync_transcript(our_aci, "m-r14-exp-sync", exp_ts, false, false, b"exp-sync")
            .unwrap();
        assert_eq!(db_idx.list_pending_sync_transcripts(our_aci, 10, true).len(), 1);
        let purged_exp = db_idx.purge_expired_messages(now_ms()).unwrap();
        assert!(purged_exp.iter().any(|(m, _)| m == "m-r14-exp-sync"));
        assert!(
            db_idx.list_pending_sync_transcripts(our_aci, 10, true).is_empty(),
            "expired disappearing message must purge its queued sync transcript"
        );

        // 23. Round 14 C1: `set_verified_explicit` rejects stale identity key (never verifying a
        //     replacement key when "Clear Verification" races with a key change!).
        let old_pk = vec![0x05; 33];
        let new_pk = vec![0x06; 33];
        db_idx.save_identity_key(alice, &old_pk).unwrap();
        assert!(db_idx.set_verified_explicit(alice, &old_pk, true).unwrap());
        db_idx.save_identity_key(alice, &new_pk).unwrap();
        assert!(
            db_idx.set_verified_explicit(alice, &old_pk, false).is_err(),
            "set_verified_explicit must reject key mismatch after identity rotation"
        );
        assert!(
            db_idx.set_verified_explicit(alice, &old_pk, true).is_err(),
            "stale verification request must never approve replacement key"
        );
        assert_eq!(db_idx.load_identity_key(alice).unwrap().verified, 2);

        // 24. Round 14 C4: Durable SQLCipher `aizu_draft_voice_notes` roundtrip & deletion.
        db_idx
            .conn
            .execute(
                "INSERT OR REPLACE INTO items (id, json) VALUES ('uuid_id', ?1)",
                [serde_json::to_string(&json!({ "id": "uuid_id", "value": our_aci })).unwrap()],
            )
            .unwrap();
        let vn = db_idx
            .save_draft_voice_note(our_aci, &alice_cid, 4200, b"OggS-test-voice-bytes")
            .unwrap();
        assert_eq!(vn.duration_ms, 4200);
        assert_eq!(db_idx.list_draft_voice_notes().len(), 1);
        let loaded_vn = db_idx.load_draft_voice_note_bytes(&vn.id).unwrap().unwrap();
        assert_eq!(loaded_vn.1, 4200);
        assert_eq!(loaded_vn.2, b"OggS-test-voice-bytes");
        db_idx.delete_draft_voice_note(&vn.id);
        assert!(db_idx.list_draft_voice_notes().is_empty());

        // 25. Round 15 C1: `set_verified_state` refuses to overwrite a different stored public key.
        assert!(
            db_idx
                .set_verified_state(alice, Some(&old_pk), 0)
                .unwrap()
                .is_none(),
            "stale verification update with old_pk must not overwrite rotated new_pk"
        );
        let id_after_stale = db_idx.load_identity_key(alice).unwrap();
        assert_eq!(id_after_stale.public_key, new_pk);
        assert_eq!(id_after_stale.verified, 2);

        // 26. Round 15 C2: `set_conversation_draft` produces strictly monotonic `draftTimestamp`.
        let dt1 = db_idx.set_conversation_draft(&alice_cid, "caption").unwrap().unwrap();
        let dt2 = db_idx.set_conversation_draft(&alice_cid, "caption").unwrap().unwrap();
        assert!(dt2 > dt1, "retyping identical caption must bump monotonic draftTimestamp");
        assert!(db_idx.set_conversation_draft(&alice_cid, "").unwrap().is_none());

        // 27. Round 15 H4: Concurrent full sync transcripts get distinct UUID IDs so an older
        //     completion can never overwrite or delete a retry's replacement transcript.
        let full_id_1 = db_idx
            .record_pending_sync_transcript(our_aci, "m-r15-race", 9001, false, false, b"full-1")
            .unwrap()
            .unwrap();
        let full_id_2 = db_idx
            .record_pending_sync_transcript(our_aci, "m-r15-race", 9001, false, false, b"full-2")
            .unwrap()
            .unwrap();
        assert_ne!(full_id_1, full_id_2);
        db_idx.delete_pending_sync_transcript(&full_id_1);
        assert!(
            db_idx.has_pending_sync_transcript(&full_id_2),
            "deleting older full transcript must NOT remove newer queued transcript"
        );

        // 28. Round 15 H8: Orphaned `aizu_pending_sync_transcripts` (e.g. Desktop deleted an
        //     expired message while Aizu was closed) are purged even when `expired.is_empty()`!
        let _ = db_idx.purge_expired_messages(now_ms()).unwrap();
        assert!(
            !db_idx.has_pending_sync_transcript(&full_id_2),
            "purge_expired_messages must prune orphaned pending sync transcripts for missing messages"
        );

        // 29. Round 15 M1: Failed self-sync on a 1:1 DM must NOT turn a Delivered message into Error.
        let self_cid_r15 = db_idx.ensure_direct_conversation(our_aci, Some("Me")).unwrap();
        let m1_ts = now_ms();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r15-self-failed",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "delivered to alice, self sync failed",
                    "sent_at": m1_ts,
                    "timestamp": m1_ts,
                    "received_at": m1_ts,
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Delivered", "updatedAt": m1_ts },
                        &self_cid_r15: { "status": "Failed", "updatedAt": m1_ts }
                    }
                }),
                false,
            )
            .unwrap();
        let m1_wire = db_idx.get_message_by_id("m-r15-self-failed").unwrap().unwrap();
        assert_eq!(
            m1_wire.status,
            Some(aizu_protocol::MessageStatus::Delivered),
            "failed self-sync must not mark a delivered 1:1 message as Error"
        );

        // 30. Round 15 M2: `conversations(serviceId)` lookup uses exact B-tree index (NO SCAN!),
        //     and batched `resolve_group_members_display_and_blocked` resolves names & blocks.
        let plan: Vec<String> = db_idx
            .conn
            .prepare("EXPLAIN QUERY PLAN SELECT json FROM conversations WHERE serviceId = ?1 LIMIT 1")
            .unwrap()
            .query_map([alice], |r| r.get::<_, String>(3))
            .unwrap()
            .flatten()
            .collect();
        let plan_str = plan.join(" | ");
        assert!(
            plan_str.contains("USING INDEX conversations_serviceId"),
            "expected B-tree index lookup on conversations_serviceId, got: {plan_str}"
        );
        assert!(
            !plan_str.contains("SCAN"),
            "exact serviceId query must NOT scan conversations: {plan_str}"
        );
        let (resolved_members, resolved_blocked) = db_idx.resolve_group_members_display_and_blocked(
            &[alice.to_owned(), "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_owned()],
        );
        assert_eq!(resolved_members.len(), 2);
        assert!(resolved_blocked.is_empty());

        // 31. Round 16 C2: Per-submission `aizu_pending_submissions` preserves TWO concurrent
        //     captions in the same chat AND merges them cleanly with any newer draft on recovery!
        let sub_a = db_idx
            .begin_submission_draft(&alice_cid, "caption A", true)
            .unwrap()
            .expect("sub_a id");
        let sub_b = db_idx
            .begin_submission_draft(&alice_cid, "caption B", true)
            .unwrap()
            .expect("sub_b id");
        assert_ne!(sub_a, sub_b);
        assert!(
            db_idx
                .get_conversation_raw(&alice_cid)
                .unwrap()
                .get("draft")
                .is_none(),
            "begin_submission_draft must clear conversations.json draft atomically"
        );
        let _ = db_idx.set_conversation_draft(&alice_cid, "typed later").unwrap();
        let recovered = db_idx.recover_pending_submissions_into_drafts().unwrap();
        assert_eq!(recovered, 2);
        assert_eq!(
            db_idx
                .get_conversation_raw(&alice_cid)
                .unwrap()
                .get("draft")
                .and_then(Value::as_str),
            Some("caption A\ncaption B\ntyped later"),
            "crash recovery must merge all surviving submissions + newer draft in order"
        );
        let _ = db_idx.set_conversation_draft(&alice_cid, "").unwrap();

        // 32. Round 16 C3: `mark_interrupted_sending_messages_as_failed` recovers crashed
        //     `aizuPendingEdit` revisions into Retryable `"Failed"` state without touching Desktop jobs!
        let edit_crash_ts = now_ms();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r16-crashed-edit",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "crashed revision 1",
                    "sent_at": edit_crash_ts - 5000,
                    "timestamp": edit_crash_ts - 5000,
                    "received_at": edit_crash_ts - 5000,
                    "editMessageTimestamp": edit_crash_ts,
                    "aizuPendingEdit": true,
                    "sent": true,
                    "sendStateByConversationId": {
                        &alice_cid: { "status": "Pending", "updatedAt": edit_crash_ts }
                    },
                    "editHistory": [
                        {
                            "body": "crashed revision 1",
                            "timestamp": edit_crash_ts,
                            "sendStateByConversationId": {
                                &alice_cid: { "status": "Pending", "updatedAt": edit_crash_ts }
                            }
                        }
                    ]
                }),
                false,
            )
            .unwrap();
        let crashed_recovered = db_idx.mark_interrupted_sending_messages_as_failed(0).unwrap();
        assert!(crashed_recovered >= 1);
        let rec_edit = db_idx.get_message_raw("m-r16-crashed-edit").unwrap();
        assert!(rec_edit.get("aizuPendingEdit").is_none());
        assert_eq!(
            rec_edit["sendStateByConversationId"][&alice_cid]["status"].as_str(),
            Some("Failed")
        );
        assert_eq!(
            rec_edit["editHistory"][0]["sendStateByConversationId"][&alice_cid]["status"].as_str(),
            Some("Failed")
        );
        assert!(
            rec_edit["errors"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "recovered crashed edit must carry retryable errors"
        );

        // 33. Round 16 H4: `prepare_edit_long_message_attachments` moves root `-1` `long-message`
        //     row to `editHistoryIndex = 1` on first edit and deletes stale root `-1`!
        let long_norm_ts = now_ms();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r16-long-norm",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "desktop long prefix",
                    "sent_at": long_norm_ts,
                    "timestamp": long_norm_ts,
                    "received_at": long_norm_ts,
                }),
                false,
            )
            .unwrap();
        db_idx
            .conn
            .execute(
                "INSERT INTO message_attachments
                 (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId,
                  sentAt, size, contentType, transitCdnKey, transitCdnNumber, pending)
                 VALUES ('m-r16-long-norm', -1, 'long-message', 0, ?1, ?2, 3000,
                         'text/x-signal-plain', 'desktop-orig-long', 0, 1)",
                params![&alice_cid, long_norm_ts as i64],
            )
            .unwrap();
        assert_eq!(
            db_idx
                .load_root_long_message_attachment_json("m-r16-long-norm")
                .unwrap()["cdnKey"]
                .as_str(),
            Some("desktop-orig-long")
        );
        db_idx
            .prepare_edit_long_message_attachments("m-r16-long-norm", true)
            .unwrap();
        assert!(
            db_idx
                .load_root_long_message_attachment_json("m-r16-long-norm")
                .is_none(),
            "stale root -1 long-message row must be removed after short edit"
        );
        let hist_long_cnt: i64 = db_idx
            .conn
            .query_row(
                "SELECT COUNT(*) FROM message_attachments
                 WHERE messageId = 'm-r16-long-norm' AND attachmentType = 'long-message' AND editHistoryIndex = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hist_long_cnt, 1, "original long-message row must be archived at editHistoryIndex = 1");

        // 34. Round 16 H6: Blocked E.164 blocks incoming call signaling for an ACI-only contact when
        //     sealed sender certificate supplies the blocked E.164!
        let e164_blocked = "+15551234567";
        let aci_only_peer = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
        db_idx
            .conn
            .execute(
                "INSERT OR REPLACE INTO items (id, json) VALUES ('blocked', ?1)",
                [json!({ "id": "blocked", "value": [e164_blocked] }).to_string()],
            )
            .unwrap();
        assert!(db_idx.is_e164_blocked(e164_blocked));
        assert_eq!(
            db_idx.incoming_call_policy_with_e164(aci_only_peer, Some(e164_blocked)),
            IncomingCallPolicy::Blocked
        );

        // 35. Round 16 H7 + M1: `list_ready_pending_body_attachments` skips unaccepted message
        //     requests AND skips deferred backoff rows so later accepted chats are NEVER blocked!
        let req_peer = "f0f0f0f0-f0f0-4f0f-8f0f-f0f0f0f0f0f0";
        let req_cid = db_idx.ensure_direct_conversation(req_peer, Some("Stranger")).unwrap();
        // Ensure Alice is accepted (profileSharing = true), while Stranger is NOT accepted.
        {
            let mut araw = db_idx.get_conversation_raw(&alice_cid).unwrap();
            araw["profileSharing"] = json!(true);
            db_idx.upsert_conversation_raw(&alice_cid, &araw).unwrap();
            let mut rraw = db_idx.get_conversation_raw(&req_cid).unwrap();
            rraw["profileSharing"] = json!(false);
            rraw["active_at"] = json!(now_ms());
            db_idx.upsert_conversation_raw(&req_cid, &rraw).unwrap();
        }
        let m_req_ts = now_ms();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r16-unaccepted-long",
                    "conversationId": req_cid,
                    "type": "incoming",
                    "sourceServiceId": req_peer,
                    "body": "stranger prefix",
                    "sent_at": m_req_ts,
                    "timestamp": m_req_ts,
                    "received_at": m_req_ts,
                }),
                false,
            )
            .unwrap();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r16-accepted-1",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "alice 1",
                    "sent_at": m_req_ts + 1,
                    "timestamp": m_req_ts + 1,
                    "received_at": m_req_ts + 1,
                }),
                false,
            )
            .unwrap();
        db_idx
            .save_message(
                &json!({
                    "id": "m-r16-accepted-2",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "alice 2",
                    "sent_at": m_req_ts + 2,
                    "timestamp": m_req_ts + 2,
                    "received_at": m_req_ts + 2,
                }),
                false,
            )
            .unwrap();
        db_idx.record_pending_body_attachment(our_aci, "m-r16-unaccepted-long");
        db_idx.record_pending_body_attachment(our_aci, "m-r16-accepted-1");
        db_idx.record_pending_body_attachment(our_aci, "m-r16-accepted-2");
        let ready_before = db_idx.list_ready_pending_body_attachments(our_aci, 10);
        assert!(
            !ready_before.iter().any(|(id, _)| id == "m-r16-unaccepted-long"),
            "unaccepted message request must NOT be returned as ready for CDN fetch"
        );
        assert!(ready_before.iter().any(|(id, _)| id == "m-r16-accepted-1"));
        // Defer first accepted row into the future; second accepted row MUST remain ready!
        db_idx.defer_pending_body_attachment("m-r16-accepted-1", 1, now_ms() + 60_000);
        let ready_after_defer = db_idx.list_ready_pending_body_attachments(our_aci, 10);
        assert!(!ready_after_defer.iter().any(|(id, _)| id == "m-r16-accepted-1"));
        assert!(
            ready_after_defer.iter().any(|(id, _)| id == "m-r16-accepted-2"),
            "deferring one failing row must not block later queued rows"
        );

        // 36. Round 16 M5: `set_verified_explicit_with_sync` sets `needsStorageServiceSync: true`
        //     and durably queues `SyncMessage::Verified` without being pruned as orphaned!
        let r16_pk = vec![0x33u8; 33];
        db_idx.save_identity_key(alice, &r16_pk).unwrap();
        let (_, ver_qid) = db_idx
            .set_verified_explicit_with_sync(
                alice,
                &r16_pk,
                true,
                Some((our_aci, now_ms(), b"ver-sync-bytes")),
            )
            .unwrap();
        let ver_qid = ver_qid.expect("queued verified sync id");
        assert_eq!(
            db_idx
                .get_conversation_raw(&alice_cid)
                .unwrap()
                .get("needsStorageServiceSync")
                .and_then(Value::as_bool),
            Some(true)
        );
        let _ = db_idx.purge_expired_messages(now_ms()).unwrap();
        assert!(
            db_idx.has_pending_sync_transcript(&ver_qid),
            "verified:<aci> sync rows must NOT be pruned as orphaned message transcripts"
        );

        // 37. Round 17 C1: `normalize_service_id` NEVER panics on multibyte UTF-8 at byte 4!
        assert_eq!(normalize_service_id("a🔥bc"), "a🔥bc");
        assert_eq!(normalize_service_id("🔥"), "🔥");
        assert_eq!(normalize_service_id("ABCD-EF"), "abcd-ef");
        assert_eq!(normalize_service_id("pni:ABCD"), "PNI:abcd");

        // 38. Round 17 H1: `store_pending_envelope` durably persists `source_e164` for replay!
        let pend_id = db_idx
            .store_pending_envelope(
                our_aci,
                Some("e164-only-peer-aci"),
                Some("+15559990001"),
                1,
                now_ms(),
                now_ms(),
                false,
                None,
                b"dummy-plaintext",
            )
            .unwrap();
        let due_rows = db_idx.load_due_pending_envelopes(our_aci, now_ms() + 10_000, 50);
        let found_pend = due_rows
            .iter()
            .find(|r| r.id == pend_id)
            .expect("pending envelope must be returned");
        assert_eq!(found_pend.source_e164.as_deref(), Some("+15559990001"));
        db_idx.delete_pending_envelope(&pend_id);

        // 39. Round 17 M1: Atomic draft restore + submission deletion AND stale submission cleanup!
        let sub_a = db_idx
            .begin_submission_draft(&alice_cid, "caption A", true)
            .unwrap()
            .expect("submission A id");
        let _ = db_idx
            .set_conversation_draft_and_delete_submissions(
                &alice_cid,
                "caption A restored",
                &[sub_a.clone()],
            )
            .unwrap();
        assert_eq!(
            db_idx.get_conversation_raw(&alice_cid).unwrap()["draft"].as_str(),
            Some("caption A restored")
        );
        let sub_b = db_idx
            .begin_submission_draft(&alice_cid, "stale caption", true)
            .unwrap()
            .expect("submission B id");
        let sub_c = db_idx
            .begin_submission_draft_with_stale(&alice_cid, "new caption", true, &[sub_b.clone()])
            .unwrap()
            .expect("submission C id");
        let pending_subs: Vec<String> = db_idx
            .conn
            .prepare("SELECT id FROM aizu_pending_submissions WHERE conversation_id = ?1")
            .unwrap()
            .query_map([&alice_cid], |r| r.get(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert!(!pending_subs.contains(&sub_a), "restored sub_a must be atomically deleted");
        assert!(!pending_subs.contains(&sub_b), "stale sub_b must be atomically deleted");
        assert!(pending_subs.contains(&sub_c), "new sub_c must be present");
        db_idx.delete_pending_submission(&sub_c);

        // 40. Round 17 M3: `load_all_long_message_attachments_json` reads normalized
        //     `message_attachments` rows (editHistoryIndex -1 and >=0) and clears them cleanly!
        let long_norm_ts = now_ms() + 50;
        db_idx
            .save_message(
                &json!({
                    "id": "m-r17-norm-long",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "truncated prefix",
                    "sent_at": long_norm_ts,
                    "timestamp": long_norm_ts,
                    "received_at": long_norm_ts,
                }),
                false,
            )
            .unwrap();
        db_idx
            .conn
            .execute(
                "INSERT INTO message_attachments
                 (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, transitCdnKey, transitCdnNumber, pending)
                 VALUES ('m-r17-norm-long', -1, 'long-message', 0, ?1, ?2, 4096, 'text/x-signal-plain', 'cdn-long-key-1', 2, 1)",
                params![&alice_cid, long_norm_ts as i64],
            )
            .unwrap();
        let long_map = db_idx.load_all_long_message_attachments_json("m-r17-norm-long");
        assert_eq!(
            long_map.get(&-1).and_then(|v| v.get("cdnKey")).and_then(Value::as_str),
            Some("cdn-long-key-1")
        );
        db_idx.clear_long_message_attachment_row("m-r17-norm-long", -1, true, our_aci);
        assert!(db_idx.load_all_long_message_attachments_json("m-r17-norm-long").is_empty());

        // 41. Round 17 M4: `is_conversation_accepted_for_receipt` treats system address-book
        //     contacts (`name` / `systemGivenName`) as trusted even before profile sharing!
        let sys_peer = "abababab-abab-4aba-8aba-abababababab";
        let sys_cid = db_idx.ensure_direct_conversation(sys_peer, None).unwrap();
        {
            let mut sraw = db_idx.get_conversation_raw(&sys_cid).unwrap();
            sraw["profileSharing"] = json!(false);
            sraw["systemGivenName"] = json!("Mom");
            db_idx.upsert_conversation_raw(&sys_cid, &sraw).unwrap();
        }
        assert!(
            db_idx.is_conversation_accepted_for_receipt(&sys_cid, our_aci),
            "system address-book contact must be accepted for long-message fetch / receipts"
        );

        // 42. Round 17 L1: `mark_interrupted_sending_messages_as_failed` paginates past 200
        //     pending edit rows so all 205 interrupted edits recover on a single launch!
        let base_l1_ts = now_ms() + 1000;
        for i in 0..205u64 {
            let mid = format!("m-r17-l1-edit-{i:03}");
            let ts = base_l1_ts + i;
            db_idx
                .save_message(
                    &json!({
                        "id": mid,
                        "conversationId": alice_cid,
                        "type": "outgoing",
                        "body": "pending edit",
                        "sent_at": ts,
                        "timestamp": ts,
                        "received_at": ts,
                        "editMessageTimestamp": ts + 10,
                        "aizuPendingEdit": true,
                        "sendStateByConversationId": {
                            &alice_cid: { "status": "Pending", "updatedAt": ts + 10 }
                        },
                        "editHistory": [
                            { "body": "old", "timestamp": ts },
                            {
                                "body": "pending edit",
                                "timestamp": ts + 10,
                                "sendStateByConversationId": {
                                    &alice_cid: { "status": "Pending", "updatedAt": ts + 10 }
                                }
                            }
                        ]
                    }),
                    false,
                )
                .unwrap();
        }
        let recovered_l1 = db_idx.mark_interrupted_sending_messages_as_failed(0).unwrap();
        assert!(
            recovered_l1 >= 205,
            "all 205 interrupted pending edits must recover in one startup pass (got {recovered_l1})"
        );
        let last_l1 = db_idx.get_message_raw("m-r17-l1-edit-204").unwrap();
        assert!(last_l1.get("aizuPendingEdit").is_none());
        assert_eq!(
            last_l1["sendStateByConversationId"][&alice_cid]["status"].as_str(),
            Some("Failed")
        );

        // 43. Round 18 C2: Durable SQLCipher `aizu_draft_attachments` roundtrip & deletion.
        let saved_att = db_idx
            .save_draft_attachment(our_aci, &alice_cid, "clip.png", "image/png", b"\x89PNG-test")
            .unwrap();
        assert_eq!(db_idx.list_draft_attachments().len(), 1);
        let loaded_att = db_idx
            .load_draft_attachment_bytes(&saved_att.id)
            .unwrap()
            .expect("saved draft attachment must load");
        assert_eq!(loaded_att.1, "clip.png");
        assert_eq!(loaded_att.3, b"\x89PNG-test");
        db_idx.delete_draft_attachment(&saved_att.id);
        assert!(db_idx.list_draft_attachments().is_empty());

        // 44. Round 18 M1: `max_outgoing_timestamp` ignores fast-clock INCOMING peer edits!
        let before_max = db_idx.max_outgoing_timestamp();
        let peer_fast_ts = before_max + 9_000_000_000;
        db_idx
            .save_message(
                &json!({
                    "id": "m-r18-incoming-fast",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "fast clock peer",
                    "sent_at": peer_fast_ts,
                    "timestamp": peer_fast_ts,
                    "received_at": now_ms(),
                }),
                false,
            )
            .unwrap();
        db_idx
            .record_edited_message_row("m-r18-incoming-fast", &alice_cid, peer_fast_ts + 500, 0)
            .unwrap();
        assert_eq!(
            db_idx.max_outgoing_timestamp(),
            before_max,
            "incoming peer edit timestamp must NEVER skew our outgoing clock!"
        );

        // 45. Round 18 M2: `mark_interrupted_sending_messages_as_failed(0)` recovers a future-stamped
        //     outgoing `Sending` row after backward clock rollback!
        let rollback_future_ts = now_ms() + 86_400_000;
        db_idx
            .save_message(
                &json!({
                    "id": "m-r18-future-sending",
                    "conversationId": alice_cid,
                    "type": "outgoing",
                    "body": "stuck after clock rollback",
                    "sent": false,
                    "sent_at": rollback_future_ts,
                    "timestamp": rollback_future_ts,
                    "received_at": rollback_future_ts,
                }),
                false,
            )
            .unwrap();
        let rec_future = db_idx.mark_interrupted_sending_messages_as_failed(0).unwrap();
        assert!(rec_future >= 1, "future-stamped interrupted send must recover on startup");
        let after_future = db_idx.get_message_raw("m-r18-future-sending").unwrap();
        assert!(
            after_future["errors"].as_array().is_some_and(|a| !a.is_empty()),
            "future-stamped interrupted send must gain retryable errors"
        );

        // 46. Round 18 M4: `list_ready_pending_body_attachments` discovers Desktop-originated
        //     normalized `message_attachments` (`long-message`, `pending = 1`) not yet in
        //     `aizu_pending_body_attachments`!
        let desk_long_ts = now_ms() + 200;
        db_idx
            .save_message(
                &json!({
                    "id": "m-r18-desktop-norm-long",
                    "conversationId": alice_cid,
                    "type": "incoming",
                    "sourceServiceId": alice,
                    "body": "desktop prefix",
                    "sent_at": desk_long_ts,
                    "timestamp": desk_long_ts,
                    "received_at": desk_long_ts,
                }),
                false,
            )
            .unwrap();
        db_idx
            .conn
            .execute(
                "INSERT INTO message_attachments
                 (messageId, editHistoryIndex, attachmentType, orderInMessage, conversationId, sentAt, size, contentType, transitCdnKey, transitCdnNumber, pending)
                 VALUES ('m-r18-desktop-norm-long', -1, 'long-message', 0, ?1, ?2, 5000, 'text/x-signal-plain', 'desk-cdn-key', 2, 1)",
                params![&alice_cid, desk_long_ts as i64],
            )
            .unwrap();
        let ready_m4 = db_idx.list_ready_pending_body_attachments(our_aci, 20);
        assert!(
            ready_m4.iter().any(|(id, _)| id == "m-r18-desktop-norm-long"),
            "Desktop-originated pending normalized long-message row must be discovered automatically"
        );

        // 47. Round 18 M8 + H2: `update_conversation_storage_metadata` preserves pre-existing
        //     Desktop `needsStorageServiceSync: true` (e.g. offline mute), AND
        //     `apply_contact_verification_from_storage_service` clears a verified badge!
        let m8_peer = "cdcdcdcd-cdcd-4cdc-8cdc-cdcdcdcdcdcd";
        let m8_cid = db_idx.ensure_direct_conversation(m8_peer, Some("M8Peer")).unwrap();
        let m8_pk = vec![0x44u8; 33];
        db_idx.save_identity_key(m8_peer, &m8_pk).unwrap();
        {
            let mut raw = db_idx.get_conversation_raw(&m8_cid).unwrap();
            raw["needsStorageServiceSync"] = json!(true); // Pre-existing Desktop mute!
            db_idx.upsert_conversation_raw(&m8_cid, &raw).unwrap();
        }
        let _ = db_idx
            .set_verified_explicit_with_sync(m8_peer, &m8_pk, true, None)
            .unwrap();
        db_idx
            .update_conversation_storage_metadata(m8_peer, "c3RvcmFnZS1pZA==", 42)
            .unwrap();
        assert_eq!(
            db_idx
                .get_conversation_raw(&m8_cid)
                .unwrap()
                .get("needsStorageServiceSync")
                .and_then(Value::as_bool),
            Some(true),
            "pre-existing Desktop needsStorageServiceSync must NOT be cleared by Aizu verify upload"
        );
        let m8_seq = db_idx.contact_verify_seq(m8_peer);
        let cleared_convo = db_idx
            .apply_contact_verification_from_storage_service(
                m8_peer,
                &m8_pk,
                0,
                "c3RvcmFnZS1pZDI=",
                43,
                m8_seq,
            )
            .unwrap();
        assert!(cleared_convo.is_some());
        assert_eq!(db_idx.load_identity_key(m8_peer).unwrap().verified, 0);

        // 48. Round 18 H8 + H9: Complete contact sync clears removed address-book names (restoring
        //     strict call IP privacy!), and non-initial contact sync does NOT lengthen expireTimer!
        let h8_peer = "dededede-dede-4ded-8ded-dededededede";
        let (h8_cid_opt, _) = db_idx
            .upsert_contact_from_sync(
                Some(h8_peer),
                Some("+15558889999"),
                Some("Removed Friend"),
                Some(3600),
                Some(2),
                true,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let h8_cid = h8_cid_opt.unwrap();
        assert!(db_idx.is_signal_connection(h8_peer));
        // Non-initial contact sync attempting to lengthen timer from 3600 -> 604800 must be ignored!
        let _ = db_idx
            .upsert_contact_from_sync(
                Some(h8_peer),
                Some("+15558889999"),
                Some("Removed Friend"),
                Some(604_800),
                Some(1),
                false,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            db_idx.get_conversation_raw(&h8_cid).unwrap()["expireTimer"].as_u64(),
            Some(3600),
            "delayed non-initial contact sync must NOT lengthen an existing disappearing timer"
        );
        // Complete contact sync omitting h8_peer clears its address-book name!
        let cleared_h8 = db_idx
            .clear_omitted_contact_sync_names(&HashSet::new(), our_aci)
            .unwrap();
        assert!(cleared_h8.iter().any(|c| c.id == h8_cid));
        assert!(
            db_idx.get_conversation_raw(&h8_cid).unwrap().get("name").is_none(),
            "omitted contact must have address-book name cleared after complete sync"
        );
        assert!(
            !db_idx.is_signal_connection(h8_peer),
            "removed address-book contact with no other trust signal must NOT qualify as direct-call Signal Connection"
        );
    }

    #[cfg(unix)]
    #[test]
    fn singleton_process_detection_ignores_launcher_wrappers_and_matches_real_clients() {
        // Sekka / Aizome launcher shell wrapper (`/bin/sh -c ... aizome-launch /path/to/aizome-aizu`)
        // MUST NOT be misclassified as another running Aizu process!
        assert!(!cmdline_is_signal_client(
            b"/bin/sh\0-c\0exec 2>&1; \"$@\" & wait \"$!\"\0aizome-launch\0/home/callen/.local/bin/aizome-aizu\0",
            Some(Path::new("/run/current-system/sw/bin/bash")),
        ));
        // Read-only `--verify-core` and `--demo` Aizu processes never contend for the live profile.
        assert!(!cmdline_is_signal_client(
            b"/home/callen/.local/bin/aizome-aizu\0--verify-core\0",
            Some(Path::new("/home/callen/.local/bin/aizome-aizu")),
        ));
        assert!(!cmdline_is_signal_client(
            b"/home/callen/.local/bin/aizome-aizu\0--demo\0",
            Some(Path::new("/home/callen/.local/bin/aizome-aizu")),
        ));
        // Unrelated processes mentioning signal/aizu in arguments must NOT trigger false positives.
        assert!(!cmdline_is_signal_client(
            b"/usr/bin/steam-runtime-supervisor\0--terminate-when-signaled\0",
            Some(Path::new("/usr/bin/steam-runtime-supervisor")),
        ));
        assert!(!cmdline_is_signal_client(
            b"grep\0aizome-aizu\0/tmp/log\0",
            Some(Path::new("/usr/bin/grep")),
        ));
        // Real Aizu (including atomically replaced `(deleted)` binary) and Signal-Desktop processes MUST match!
        assert!(cmdline_is_signal_client(
            b"/home/callen/.local/bin/aizome-aizu\0",
            Some(Path::new("/home/callen/.local/bin/aizome-aizu")),
        ));
        assert!(cmdline_is_signal_client(
            b"/home/callen/.local/bin/aizome-aizu\0",
            Some(Path::new("/home/callen/.local/bin/aizome-aizu (deleted)")),
        ));
        assert!(cmdline_is_signal_client(
            b"/nix/store/abc-signal-desktop/bin/.signal-desktop-wrapped\0--use-tray-icon\0",
            Some(Path::new("/nix/store/abc-signal-desktop/bin/.signal-desktop-wrapped")),
        ));
        assert!(cmdline_is_signal_client(
            b"/usr/bin/electron\0/usr/lib/signal-desktop/resources/app.asar\0",
            Some(Path::new("/usr/lib/electron/electron")),
        ));
    }
}
