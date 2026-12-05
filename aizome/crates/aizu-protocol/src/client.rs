//! Process supervisor and typed JSON-RPC client over a private `0600` Unix socket.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use aizu_keyring::os_crypt::SecretHexKey;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use thiserror::Error;

use crate::{
    CoreEvent, CoreMetrics, InitResult, MediaGalleryItem, NotificationEvent, ResolvedMedia, SocketStatusSnapshot,
    WireConversation, WireLinkingState, WireMessage, WireSafetyNumber, WireSearchResult,
};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("failed to locate Signal headless core: {0}")]
    MissingBinary(String),
    #[error("I/O error communicating with Signal core: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON protocol error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database key rejected ({code}): {message}")]
    BadDatabaseKey { code: String, message: String },
    #[error("Signal core RPC error ({code}): {message}")]
    Rpc { code: String, message: String },
    #[error("Signal core timed out waiting for {0}")]
    Timeout(&'static str),
    #[error("Signal core disconnected unexpectedly")]
    Disconnected,
}

/// Resolved executable & bundle paths for launching the headless Signal-Desktop core.
#[derive(Clone, Debug)]
pub struct CoreLaunchPaths {
    pub node_bin: PathBuf,
    pub core_script: PathBuf,
    pub assets_root: PathBuf,
}

impl CoreLaunchPaths {
    /// Discovers Node 24 + `aizome/core/dist/core.cjs` from explicit env vars,
    /// adjacent to the running executable (packaged install), or the source checkout.
    pub fn discover(override_core_dir: Option<&Path>) -> Result<Self, CoreError> {
        let node_bin = find_node_bin()?;

        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(dir) = override_core_dir {
            candidates.push(dir.to_path_buf());
        }
        if let Ok(env_dir) = std::env::var("AIZU_CORE_DIR") {
            candidates.push(PathBuf::from(env_dir));
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(bin_dir) = exe.parent()
        {
            candidates.push(bin_dir.join("../share/aizu/core"));
            candidates.push(bin_dir.join("../lib/aizu/core"));
            candidates.push(bin_dir.join("core"));
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("aizome/core/dist"));
            candidates.push(cwd.join("core/dist"));
            candidates.push(cwd.join("../core/dist"));
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join(".local/share/aizu/core/dist"));
            candidates.push(home.join("work/Signal-Desktop/aizome/core/dist"));
        }

        for dir in candidates {
            let script = if dir.ends_with("core.cjs") { dir.clone() } else { dir.join("core.cjs") };
            if script.is_file() {
                let assets_root = find_assets_root(script.parent().unwrap_or(Path::new(".")));
                return Ok(Self { node_bin, core_script: script, assets_root });
            }
        }

        Err(CoreError::MissingBinary(
            "could not find aizome/core/dist/core.cjs (set AIZU_CORE_DIR or pass --core-dir)".into(),
        ))
    }
}

fn find_assets_root(dist_dir: &Path) -> PathBuf {
    if let Ok(env) = std::env::var("AIZU_ASSETS_ROOT") {
        let p = PathBuf::from(env);
        if p.join("package.json").is_file() {
            return p;
        }
    }
    for ancestor in dist_dir.ancestors() {
        if ancestor.join("package.json").is_file() && ancestor.join("config").is_dir() {
            return ancestor.to_path_buf();
        }
    }
    dist_dir.to_path_buf()
}

fn find_node_bin() -> Result<PathBuf, CoreError> {
    if let Ok(env) = std::env::var("AIZU_NODE_BIN") {
        let p = PathBuf::from(env);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("node");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    // Fall back to Nix store nodejs-24 on Sekka systems where node is not globally on PATH.
    if let Ok(rd) = fs::read_dir("/nix/store") {
        let mut matches: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                if s.contains("-nodejs-24.") && !s.ends_with(".drv") && !s.ends_with("-source") {
                    let bin = e.path().join("bin/node");
                    bin.is_file().then_some(bin)
                } else {
                    None
                }
            })
            .collect();
        matches.sort();
        if let Some(best) = matches.pop() {
            return Ok(best);
        }
    }
    Err(CoreError::MissingBinary("Node.js 24 executable not found (set AIZU_NODE_BIN)".into()))
}

#[derive(Clone, Debug)]
pub struct CoreConfig {
    pub paths: CoreLaunchPaths,
    pub offline_only: bool,
}

#[derive(Deserialize)]
struct RawEnvelope {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<RawError>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    data: Option<Value>,
}

#[derive(Deserialize)]
struct RawError {
    code: String,
    message: String,
}

type PendingMap = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, CoreError>>>>>;

struct CoreInner {
    writer: Mutex<UnixStream>,
    pending: PendingMap,
    next_id: AtomicU64,
    child: Mutex<Option<Child>>,
    sock_dir: PathBuf,
}

impl Drop for CoreInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.sock_dir);
    }
}

/// Thread-safe handle to a running headless Signal-Desktop core process.
#[derive(Clone)]
pub struct CoreHandle {
    inner: Arc<CoreInner>,
}

impl std::fmt::Debug for CoreHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreHandle").field("sock_dir", &self.inner.sock_dir).finish_non_exhaustive()
    }
}

impl CoreHandle {
    /// Spawns the headless Signal-Desktop core, binds a private `0600` Unix socket,
    /// waits for the `hello` handshake, and starts forwarding push events via `on_event`.
    pub fn spawn(config: CoreConfig, on_event: impl Fn(CoreEvent) + Send + Sync + 'static) -> Result<Self, CoreError> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let nonce: u64 = rand::random();
        let sock_dir = base.join(format!("aizu-core-{}-{nonce:016x}", std::process::id()));
        fs::create_dir_all(&sock_dir)?;
        let _ = fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700));
        let sock_path = sock_dir.join("core.sock");

        let listener = UnixListener::bind(&sock_path)?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;

        let mut cmd = Command::new(&config.paths.node_bin);
        cmd.arg(&config.paths.core_script)
            .arg("--socket")
            .arg(&sock_path)
            .arg("--assets-root")
            .arg(&config.paths.assets_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Set NODE_PATH so native addons (@signalapp/libsignal-client, @signalapp/sqlcipher) resolve cleanly
        let nm = config.paths.assets_root.join("node_modules");
        if nm.is_dir() {
            cmd.env("NODE_PATH", &nm);
        }

        let mut child = cmd.spawn()?;

        // Drain stdout/stderr cleanly in background threads so buffers never stall.
        if let Some(stdout) = child.stdout.take() {
            thread::Builder::new().name("aizu-core-stdout".into()).spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    log::debug!("[signal-core:out] {line}");
                }
            })?;
        }
        if let Some(stderr) = child.stderr.take() {
            thread::Builder::new().name("aizu-core-stderr".into()).spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    log::warn!("[signal-core:err] {line}");
                }
            })?;
        }

        // Wait for the core process to connect (up to 12 seconds).
        let deadline = Instant::now() + Duration::from_secs(12);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let _ = fs::remove_dir_all(&sock_dir);
                        return Err(CoreError::Rpc {
                            code: "EARLY_EXIT".into(),
                            message: format!("Signal core exited before connecting ({status})"),
                        });
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = fs::remove_dir_all(&sock_dir);
                        return Err(CoreError::Timeout("core socket connect"));
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = fs::remove_dir_all(&sock_dir);
                    return Err(CoreError::Io(e));
                }
            }
        };

        // Immediately unlink socket path once accepted so no other process can connect.
        let _ = fs::remove_file(&sock_path);
        stream.set_nonblocking(false)?;
        let reader_stream = stream.try_clone()?;

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (hello_tx, hello_rx) = mpsc::channel::<()>();

        let inner = Arc::new(CoreInner {
            writer: Mutex::new(stream),
            pending: pending.clone(),
            next_id: AtomicU64::new(1),
            child: Mutex::new(Some(child)),
            sock_dir,
        });

        let inner_weak = Arc::downgrade(&inner);
        let on_event = Arc::new(on_event);
        let on_event_reader = on_event.clone();

        thread::Builder::new().name("aizu-core-ipc".into()).spawn(move || {
            let mut hello_tx = Some(hello_tx);
            let reader = BufReader::new(reader_stream);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                if line.trim().is_empty() {
                    continue;
                }
                let env: RawEnvelope = match serde_json::from_str(&line) {
                    Ok(e) => e,
                    Err(err) => {
                        log::warn!("ignoring malformed core JSON: {err}");
                        continue;
                    }
                };
                if let Some(ev_name) = env.event {
                    if ev_name == "hello" {
                        if let Some(tx) = hello_tx.take() {
                            let _ = tx.send(());
                        }
                        continue;
                    }
                    if let Some(ev) = parse_event(&ev_name, env.data.unwrap_or(Value::Null)) {
                        on_event_reader(ev);
                    }
                } else if let Some(id) = env.id {
                    let tx = pending.lock().ok().and_then(|mut m| m.remove(&id));
                    if let Some(tx) = tx {
                        let res = if env.ok.unwrap_or(false) {
                            Ok(env.result.unwrap_or(Value::Null))
                        } else {
                            let err = env.error.unwrap_or(RawError {
                                code: "UNKNOWN".into(),
                                message: "unknown Signal core error".into(),
                            });
                            if err.code == "SQLITE_NOTADB" {
                                Err(CoreError::BadDatabaseKey { code: err.code, message: err.message })
                            } else {
                                Err(CoreError::Rpc { code: err.code, message: err.message })
                            }
                        };
                        let _ = tx.send(res);
                    }
                }
            }
            // Fail all pending callers if the core disconnects.
            if let Ok(mut map) = pending.lock() {
                for (_, tx) in map.drain() {
                    let _ = tx.send(Err(CoreError::Disconnected));
                }
            }
            let exit_code = inner_weak
                .upgrade()
                .and_then(|i| {
                    i.child.lock().ok().and_then(|mut c| c.as_mut().and_then(|ch| ch.try_wait().ok().flatten()))
                })
                .and_then(|s| s.code());
            on_event_reader(CoreEvent::Exited(exit_code));
        })?;

        hello_rx.recv_timeout(Duration::from_secs(10)).map_err(|_| CoreError::Timeout("core hello"))?;

        Ok(Self { inner })
    }

    fn call<T: DeserializeOwned>(&self, method: &str, params: Value, timeout: Duration) -> Result<T, CoreError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.inner.pending.lock().map_err(|_| CoreError::Disconnected)?.insert(id, tx);

        let payload = serde_json::to_string(&json!({
            "id": id,
            "method": method,
            "params": params,
        }))?;

        {
            let mut w = self.inner.writer.lock().map_err(|_| CoreError::Disconnected)?;
            w.write_all(payload.as_bytes())?;
            w.write_all(b"\n")?;
            w.flush()?;
        }

        let val = match rx.recv_timeout(timeout) {
            Ok(res) => res?,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut m) = self.inner.pending.lock() {
                    m.remove(&id);
                }
                return Err(CoreError::Timeout("RPC response"));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(CoreError::Disconnected),
        };
        Ok(serde_json::from_value(val)?)
    }

    pub fn init(&self, profile_dir: &Path, key: &SecretHexKey, offline_only: bool) -> Result<InitResult, CoreError> {
        self.call(
            "init",
            json!({
                "profileDir": profile_dir.to_string_lossy(),
                "hexKey": key.as_str(),
                "offlineOnly": offline_only,
            }),
            Duration::from_secs(60),
        )
    }

    pub fn list_conversations(&self) -> Result<Vec<WireConversation>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            conversations: Vec<WireConversation>,
        }
        let r: Resp = self.call("listConversations", json!({}), Duration::from_secs(20))?;
        Ok(r.conversations)
    }

    pub fn get_conversation(&self, id: &str) -> Result<WireConversation, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            conversation: WireConversation,
        }
        let r: Resp = self.call("getConversation", json!({ "id": id }), Duration::from_secs(15))?;
        Ok(r.conversation)
    }

    pub fn get_messages(
        &self,
        conversation_id: &str,
        before_timestamp: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<WireMessage>, bool), CoreError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Resp {
            messages: Vec<WireMessage>,
            has_more: bool,
        }
        let mut params = json!({ "conversationId": conversation_id, "limit": limit });
        if let Some(ts) = before_timestamp {
            params["beforeTimestamp"] = json!(ts);
        }
        let r: Resp = self.call("getMessages", params, Duration::from_secs(20))?;
        Ok((r.messages, r.has_more))
    }

    pub fn send_message(
        &self,
        conversation_id: &str,
        body: &str,
        quote_message_id: Option<&str>,
        attachment_paths: &[PathBuf],
    ) -> Result<Option<WireMessage>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            message: Option<WireMessage>,
        }
        let paths: Vec<String> = attachment_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let r: Resp = self.call(
            "sendMessage",
            json!({
                "conversationId": conversation_id,
                "body": body,
                "quoteMessageId": quote_message_id,
                "attachmentPaths": paths,
            }),
            Duration::from_secs(30),
        )?;
        Ok(r.message)
    }

    pub fn edit_message(&self, conversation_id: &str, message_id: &str, body: &str) -> Result<(), CoreError> {
        let _: Value = self.call(
            "editMessage",
            json!({ "conversationId": conversation_id, "messageId": message_id, "body": body }),
            Duration::from_secs(20),
        )?;
        Ok(())
    }

    pub fn delete_message(&self, message_id: &str, for_everyone: bool) -> Result<(), CoreError> {
        let _: Value = self.call(
            "deleteMessage",
            json!({ "messageId": message_id, "forEveryone": for_everyone }),
            Duration::from_secs(20),
        )?;
        Ok(())
    }

    pub fn send_reaction(&self, message_id: &str, emoji: &str, remove: bool) -> Result<(), CoreError> {
        let _: Value = self.call(
            "sendReaction",
            json!({ "messageId": message_id, "emoji": emoji, "remove": remove }),
            Duration::from_secs(15),
        )?;
        Ok(())
    }

    pub fn mark_read(&self, conversation_id: &str) -> Result<(), CoreError> {
        let _: Value = self.call("markRead", json!({ "conversationId": conversation_id }), Duration::from_secs(15))?;
        Ok(())
    }

    pub fn send_typing(&self, conversation_id: &str, started: bool) -> Result<(), CoreError> {
        let _: Value = self.call(
            "sendTyping",
            json!({ "conversationId": conversation_id, "started": started }),
            Duration::from_secs(10),
        )?;
        Ok(())
    }

    pub fn set_conversation_state(&self, id: &str, patch: Value) -> Result<WireConversation, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            conversation: WireConversation,
        }
        let mut params = patch;
        params["id"] = json!(id);
        let r: Resp = self.call("setConversationState", params, Duration::from_secs(15))?;
        Ok(r.conversation)
    }

    pub fn search_messages(
        &self,
        query: &str,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WireSearchResult>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            results: Vec<WireSearchResult>,
        }
        let r: Resp = self.call(
            "searchMessages",
            json!({ "query": query, "conversationId": conversation_id, "limit": limit }),
            Duration::from_secs(20),
        )?;
        Ok(r.results)
    }

    pub fn get_conversation_media(
        &self,
        conversation_id: &str,
        kind: &str,
        limit: usize,
    ) -> Result<Vec<MediaGalleryItem>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            items: Vec<MediaGalleryItem>,
        }
        let r: Resp = self.call(
            "getConversationMedia",
            json!({ "conversationId": conversation_id, "kind": kind, "limit": limit }),
            Duration::from_secs(20),
        )?;
        Ok(r.items)
    }

    pub fn resolve_attachment(
        &self,
        message_id: &str,
        attachment_index: usize,
        thumbnail: bool,
    ) -> Result<ResolvedMedia, CoreError> {
        self.call(
            "resolveAttachment",
            json!({ "messageId": message_id, "attachmentIndex": attachment_index, "thumbnail": thumbnail }),
            Duration::from_secs(30),
        )
    }

    pub fn resolve_avatar(&self, conversation_id: &str) -> Result<Option<PathBuf>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            path: Option<String>,
        }
        let r: Resp =
            self.call("resolveAvatar", json!({ "conversationId": conversation_id }), Duration::from_secs(15))?;
        Ok(r.path.map(PathBuf::from))
    }

    pub fn get_safety_number(&self, conversation_id: &str) -> Result<WireSafetyNumber, CoreError> {
        self.call("getSafetyNumber", json!({ "conversationId": conversation_id }), Duration::from_secs(15))
    }

    pub fn set_verified(&self, conversation_id: &str) -> Result<bool, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            verified: bool,
        }
        let r: Resp =
            self.call("setVerified", json!({ "conversationId": conversation_id }), Duration::from_secs(15))?;
        Ok(r.verified)
    }

    pub fn retry_message(&self, message_id: &str) -> Result<(), CoreError> {
        let _: Value = self.call("retryMessage", json!({ "messageId": message_id }), Duration::from_secs(20))?;
        Ok(())
    }

    pub fn start_linking(&self) -> Result<WireLinkingState, CoreError> {
        self.call("startLinking", json!({}), Duration::from_secs(20))
    }

    pub fn cancel_linking(&self) -> Result<(), CoreError> {
        let _: Value = self.call("cancelLinking", json!({}), Duration::from_secs(10))?;
        Ok(())
    }

    pub fn set_window_focus(&self, focused: bool) -> Result<(), CoreError> {
        let _: Value = self.call("setWindowFocus", json!({ "focused": focused }), Duration::from_secs(5))?;
        Ok(())
    }

    pub fn get_metrics(&self) -> Result<CoreMetrics, CoreError> {
        self.call("getMetrics", json!({}), Duration::from_secs(5))
    }

    pub fn shutdown(&self) {
        let _: Result<Value, _> = self.call("shutdown", json!({}), Duration::from_secs(4));
        if let Ok(mut guard) = self.inner.child.lock()
            && let Some(mut child) = guard.take()
        {
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn parse_event(name: &str, data: Value) -> Option<CoreEvent> {
    match name {
        "socketStatus" => serde_json::from_value::<SocketStatusSnapshot>(data).ok().map(CoreEvent::SocketStatus),
        "conversationsUpdated" => {
            #[derive(Deserialize)]
            struct P {
                conversations: Vec<WireConversation>,
            }
            serde_json::from_value::<P>(data).ok().map(|p| CoreEvent::ConversationsUpdated(p.conversations))
        }
        "messageAdded" => {
            #[derive(Deserialize)]
            struct P {
                message: WireMessage,
            }
            serde_json::from_value::<P>(data).ok().map(|p| CoreEvent::MessageAdded(p.message))
        }
        "messageUpdated" => {
            #[derive(Deserialize)]
            struct P {
                message: WireMessage,
            }
            serde_json::from_value::<P>(data).ok().map(|p| CoreEvent::MessageUpdated(p.message))
        }
        "messageRemoved" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                id: String,
                conversation_id: String,
            }
            serde_json::from_value::<P>(data)
                .ok()
                .map(|p| CoreEvent::MessageRemoved { id: p.id, conversation_id: p.conversation_id })
        }
        "notification" => serde_json::from_value::<NotificationEvent>(data).ok().map(CoreEvent::Notification),
        "badgeCount" => data.get("count").and_then(Value::as_u64).map(|c| CoreEvent::BadgeCount(c as u32)),
        "linkingState" => serde_json::from_value::<WireLinkingState>(data).ok().map(CoreEvent::LinkingState),
        "coreError" => data.get("message").and_then(Value::as_str).map(|s| CoreEvent::CoreError(s.to_owned())),
        _ => None,
    }
}
