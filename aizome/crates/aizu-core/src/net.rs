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
    CiphertextMessage, CiphertextMessageType, ContentHint, IdentityKey, PlaintextContent,
    PreKeyBundle, PreKeyId, PreKeySignalMessage, ProtocolAddress, PublicKey, SenderCertificate,
    SessionRecord, SignalMessage, SignalProtocolError, SignedPreKeyId, Timestamp,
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
use crate::store::SignalDbStore;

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
    slot: Arc<RwLock<Option<Arc<UnauthenticatedChatConnection>>>>,
    conn_weak: std::sync::Weak<UnauthenticatedChatConnection>,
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
        let slot = Arc::clone(&self.slot);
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

/// Attachment descriptor passed to `SignalNet::send_text_message` (preserves original filenames on forward).
#[derive(Clone, Debug)]
pub struct OutboundAttachment {
    pub path: String,
    pub file_name: Option<String>,
    pub content_type: Option<String>,
}

pub struct SignalNet {
    cm: Arc<ConnectionManager>,
    http: reqwest::Client,
    db: Arc<Mutex<SignalDb>>,
    creds: Arc<RwLock<Option<AccountCredentials>>>,
    auth_conn: Arc<RwLock<Option<Arc<AuthenticatedChatConnection>>>>,
    /// Persistent unauthenticated chat connection for Sealed Sender 1:1, Group Send Endorsements,
    /// unauthenticated prekey fetches, and Multi-Recipient Sender Key group sends.
    unauth_conn: Arc<RwLock<Option<Arc<UnauthenticatedChatConnection>>>>,
    unauth_connect_lock: tokio::sync::Mutex<()>,
    sender_cert_lock: tokio::sync::Mutex<()>,
    socket_status: Arc<Mutex<SocketStatusSnapshot>>,
    on_event: EventCallback,
    calls: Arc<CallManager>,
    shutdown_tx: watch::Sender<bool>,
    creds_notify: tokio::sync::Notify,
    link_cancel_tx: Mutex<Option<watch::Sender<bool>>>,
    dem_rate_limit: Mutex<HashMap<(String, u32), Instant>>,
    send_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    group_send_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Synchronous per-peer lock (never held across `.await`) serializing Double Ratchet
    /// SessionRecord read-modify-write between incoming WebSocket decrypt and outgoing encrypt/prekeys.
    session_rmw_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    prekey_upload_lock: tokio::sync::Mutex<()>,
    last_prekey_upload: Mutex<Option<Instant>>,
}

impl SignalNet {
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
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::HeaderName::from_static("x-signal-agent"),
            reqwest::header::HeaderValue::from_static("OWD"),
        );
        let mut http_builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .default_headers(default_headers)
            .user_agent(USER_AGENT);
        if let libsignal_net::certs::RootCertificates::FromStaticDers(ders) =
            libsignal_net::certs::SIGNAL_ROOT_CERTIFICATES
        {
            for der in ders {
                if let Ok(cert) = reqwest::Certificate::from_der(der) {
                    http_builder = http_builder.add_root_certificate(cert);
                }
            }
        }
        let http = http_builder.build().expect("build reqwest client");
        let (shutdown_tx, _) = watch::channel(false);
        let calls = CallManager::new(Arc::clone(&on_event));

        Arc::new(Self {
            cm,
            http,
            db,
            creds: Arc::new(RwLock::new(creds)),
            auth_conn: Arc::new(RwLock::new(None)),
            unauth_conn: Arc::new(RwLock::new(None)),
            unauth_connect_lock: tokio::sync::Mutex::new(()),
            sender_cert_lock: tokio::sync::Mutex::new(()),
            socket_status: Arc::new(Mutex::new(SocketStatusSnapshot::default())),
            on_event,
            calls,
            shutdown_tx,
            creds_notify: tokio::sync::Notify::new(),
            link_cancel_tx: Mutex::new(None),
            dem_rate_limit: Mutex::new(HashMap::new()),
            send_locks: Mutex::new(HashMap::new()),
            group_send_locks: Mutex::new(HashMap::new()),
            session_rmw_locks: Mutex::new(HashMap::new()),
            prekey_upload_lock: tokio::sync::Mutex::new(()),
            last_prekey_upload: Mutex::new(None),
        })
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
        if let Some(existing) = self.unauth_conn.read().await.clone() {
            return Ok(existing);
        }
        let _guard = self.unauth_connect_lock.lock().await;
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
        // `UnauthenticatedChatConnection::connect` returns `WaitingForListener` and panics on
        // `as_typed()` unless `init_listener` is called first. Use `spawn_blocking` because
        // `init_listener` calls `blocking_write()` and `get_unauth_conn` can be polled inside
        // `rt.block_on(...)` from external `aizome-kit` worker threads where `block_in_place` panics.
        let conn_for_init = Arc::clone(&arc);
        let slot = Arc::clone(&self.unauth_conn);
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let conn_weak = Arc::downgrade(&conn_for_init);
            conn_for_init.init_listener(Box::new(UnauthChatListener {
                slot,
                conn_weak,
                rt,
            }));
        })
        .await
        .map_err(|e| core_err(format!("Unauthenticated chat listener init failed: {e}")))?;
        *self.unauth_conn.write().await = Some(Arc::clone(&arc));
        Ok(arc)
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

    pub fn incoming_call_policy(&self, source_sid: &str) -> IncomingCallPolicy {
        let Ok(db) = self.db.lock() else {
            return IncomingCallPolicy::NeedsPermission;
        };
        db.incoming_call_policy(source_sid)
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
        let mk_b64 = convo
            .get("masterKey")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("Group missing Group v2 masterKey".into()))?;
        let mk_vec = B64
            .decode(mk_b64)
            .or_else(|_| hex::decode(mk_b64))
            .map_err(|e| core_err(format!("Decode group masterKey: {e}")))?;
        let master_key: [u8; 32] = mk_vec
            .try_into()
            .map_err(|_| core_err("Group masterKey must be 32 bytes".into()))?;

        let gmk = zkgroup::groups::GroupMasterKey::new(master_key);
        let group_id_bytes = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk)
            .get_group_identifier()
            .to_vec();

        let revision = convo.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
        let wire = db.get_conversation(conversation_id, true)?;
        let members: Vec<(String, String)> = wire
            .members
            .unwrap_or_default()
            .into_iter()
            .filter_map(|m| {
                let sid = m.aci.filter(|s| !s.is_empty())?;
                Some((normalize_service_id(&sid), m.name))
            })
            .collect();

        Ok(crate::call::group::GroupCallContext {
            conversation_id: conversation_id.to_owned(),
            group_name: wire.title,
            group_id_bytes,
            master_key,
            revision,
            members,
        })
    }

    pub(crate) async fn fetch_today_group_auth_credential(
        &self,
        creds: &AccountCredentials,
        server_pub: &zkgroup::ServerPublicParams,
    ) -> Result<zkgroup::auth::AuthCredentialWithPni, CoreError> {
        use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse};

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
        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not connected to Signal".into()))?;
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

        let aci = Aci::parse_from_service_id_string(&creds.aci)
            .ok_or_else(|| core_err("Invalid local ACI".into()))?;
        let resolved_pni: Option<libsignal_core::Pni> = parsed
            .pni
            .as_deref()
            .or(creds.pni.as_deref())
            .and_then(|s| {
                let trimmed = s.trim();
                libsignal_core::Pni::parse_from_service_id_string(trimmed).or_else(|| {
                    libsignal_core::Pni::parse_from_service_id_string(&format!("PNI:{trimmed}"))
                })
            });
        let stored_salt: Option<Vec<u8>> = if resolved_pni.is_none() {
            parsed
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
        } else {
            None
        };

        let mut verified_cache: Vec<Value> = Vec::with_capacity(parsed.credentials.len());
        let mut today_cred: Option<AuthCredentialWithPni> = None;
        let mut fallback_cred: Option<AuthCredentialWithPni> = None;

        for item in &parsed.credentials {
            let Ok(raw_resp) = B64.decode(item.credential.trim()) else {
                continue;
            };
            let Ok(cred_resp) = AuthCredentialWithPniResponse::new(&raw_resp) else {
                continue;
            };
            let ts = zkgroup::Timestamp::from_epoch_seconds(item.redemption_time);
            let received = if let Some(pni) = resolved_pni {
                cred_resp.receive(server_pub, aci, pni, ts)
            } else {
                let salt = stored_salt.as_deref().unwrap_or(&[]);
                cred_resp.receive_without_pni(server_pub, aci, salt, ts)
            };
            if let Ok(cred) = received {
                verified_cache.push(json!({
                    "redemptionTime": item.redemption_time.saturating_mul(1000),
                    "credential": B64.encode(zkgroup::serialize(&cred)),
                }));
                if item.redemption_time == today_start_secs {
                    today_cred = Some(cred);
                } else if fallback_cred.is_none() {
                    fallback_cred = Some(cred);
                }
            }
        }

        if !verified_cache.is_empty()
            && let Ok(db) = self.db.lock()
        {
            let _ = db.put_item("groupCredentials", &Value::Array(verified_cache));
        }

        today_cred
            .or(fallback_cred)
            .ok_or_else(|| core_err("Verify zkgroup AuthCredentialWithPni failed".into()))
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
            .map_err(|e| core_err(format!("GET {url} failed: {e}")))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read {url} response: {e}")))?;
        if !status.is_success() {
            return Err(core_err(format!("GET {url} returned HTTP {}", status.as_u16())));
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
            .map_err(|e| core_err(format!("PUT {url} failed: {e}")))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read SFU response: {e}")))?;
        if !status.is_success() {
            let snippet = String::from_utf8_lossy(&bytes);
            return Err(core_err(format!(
                "SFU rejected join (HTTP {}): {}",
                status.as_u16(),
                snippet.chars().take(180).collect::<String>()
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
        if let Ok(res) = self.resolve_call_peer(conversation_id) {
            return Ok(res);
        }
        let sid_opt = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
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
        if let Some(sid) = sid_opt
            && let Some(conn) = self.auth_conn.read().await.clone()
            && let Some(target_sid) = ServiceId::parse_from_service_id_string(&sid)
        {
            let send_lock = self.peer_send_lock(&sid);
            let _send_guard = send_lock.lock().await;
            let _ = self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await;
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
        if let Ok(res) = self.resolve_call_peer_by_sid(sid) {
            return Ok(res);
        }
        // Identity key wasn't cached in SQLite yet (e.g. fresh link or first call from contact);
        // fetch their prekey bundle under `peer_send_lock` so it cannot race with active sends.
        if let Some(conn) = self.auth_conn.read().await.clone()
            && let Some(target_sid) = ServiceId::parse_from_service_id_string(sid)
        {
            let send_lock = self.peer_send_lock(sid);
            let _send_guard = send_lock.lock().await;
            let _ = self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await;
        }
        self.resolve_call_peer_by_sid(sid)
    }

    pub async fn fetch_ice_relays(&self) -> Vec<IceRelay> {
        #[derive(Deserialize)]
        struct RelaysResp {
            #[serde(default)]
            relays: Vec<IceRelay>,
        }
        let Some(conn) = self.auth_conn.read().await.clone() else {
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

    /// Spawn the persistent authenticated WebSocket receive loop with automatic reconnect,
    /// plus the background disappearing-messages expiry sweeper and periodic prekey replenishment.
    pub fn start_receive_loop(self: &Arc<Self>, rt: &tokio::runtime::Handle) {
        // Background disappearing-messages sweeper (every 5 seconds).
        {
            let this = Arc::clone(self);
            let mut sweep_shutdown = self.shutdown_tx.subscribe();
            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = sweep_shutdown.changed() => break,
                        _ = tick.tick() => {
                            let purged = this
                                .db
                                .lock()
                                .ok()
                                .and_then(|db| db.purge_expired_messages(now_ms()).ok())
                                .unwrap_or_default();
                            if !purged.is_empty() {
                                let mut touched = std::collections::HashSet::new();
                                for (mid, cid) in purged {
                                    touched.insert(cid.clone());
                                    (this.on_event)(CoreEvent::MessageRemoved {
                                        id: mid,
                                        conversation_id: cid,
                                    });
                                }
                                let updated_convos: Vec<WireConversation> = this
                                    .db
                                    .lock()
                                    .ok()
                                    .map(|db| {
                                        touched
                                            .iter()
                                            .filter_map(|cid| db.get_conversation(cid, false).ok())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                if !updated_convos.is_empty() {
                                    (this.on_event)(CoreEvent::ConversationsUpdated(updated_convos));
                                }
                            }
                        }
                    }
                }
            });
        }

        let this = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        rt.spawn(async move {
            let mut backoff = Duration::from_secs(1);
            let mut connected_once = false;

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let creds_opt = this.creds.read().await.clone();
                let Some(creds) = creds_opt else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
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
                    res = connect_fut => res,
                };

                let conn = match conn_res {
                    Ok(c) => Arc::new(c),
                    Err(err) => {
                        log::warn!("Signal WebSocket connect failed: {err:?}; retrying in {backoff:?}");
                        this.set_socket_status(3, connected_once); // Closed
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };

                let (tx, mut rx) = mpsc::unbounded_channel();
                tokio::task::block_in_place(|| {
                    conn.init_listener(Box::new(BridgeChatListener { tx }));
                });
                *this.auth_conn.write().await = Some(Arc::clone(&conn));
                connected_once = true;
                backoff = Duration::from_secs(1);
                this.set_socket_status(1, true); // Open

                // Check server prekey counts shortly after connecting and replenish if low
                // (serialized against standalone linking's initial prekey upload via prekey_upload_lock).
                {
                    let this_c = Arc::clone(&this);
                    let conn_c = Arc::clone(&conn);
                    let creds_c = creds.clone();
                    tokio::spawn(async move {
                        this_c.maybe_replenish_prekeys(&conn_c, &creds_c).await;
                    });
                }

                let mut prekey_tick = tokio::time::interval(Duration::from_secs(6 * 3600));
                prekey_tick.reset();

                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            let _ = conn.disconnect().await;
                            *this.auth_conn.write().await = None;
                            this.set_socket_status(3, connected_once);
                            return;
                        }
                        _ = prekey_tick.tick() => {
                            let this_c = Arc::clone(&this);
                            let conn_c = Arc::clone(&conn);
                            let creds_c = creds.clone();
                            tokio::spawn(async move {
                                this_c.maybe_replenish_prekeys(&conn_c, &creds_c).await;
                            });
                        }
                        item = rx.recv() => {
                            match item {
                                Some(IncomingItem::Envelope { bytes, server_ts, ack }) => {
                                    this.handle_incoming_envelope(&creds, bytes, server_ts);
                                    if let Some(send_ack) = ack.take() {
                                        let _ = send_ack(http::StatusCode::OK);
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

                *this.auth_conn.write().await = None;
                this.set_socket_status(3, connected_once);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        });
    }

    /// Signal background tasks to stop and disconnect WebSocket cleanly.
    pub async fn stop(&self) {
        if self.calls.stop_all() {
            // Give the active call session a brief moment to send CallMessage::Hangup
            // over `auth_conn` before tearing down the authenticated WebSocket.
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut g) = self.link_cancel_tx.lock()
            && let Some(tx) = g.take()
        {
            let _ = tx.send(true);
        }
        let conn = self.auth_conn.write().await.take();
        if let Some(c) = conn {
            let _ = tokio::time::timeout(Duration::from_millis(150), c.disconnect()).await;
        }
        let uconn = self.unauth_conn.write().await.take();
        if let Some(uc) = uconn {
            let _ = tokio::time::timeout(Duration::from_millis(150), uc.disconnect()).await;
        }
    }

    // =========================================================================
    // Incoming Envelope Decryption & Dispatch
    // =========================================================================

    fn handle_incoming_envelope(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        envelope_bytes: Bytes,
        server_delivery_ts: u64,
    ) {
        let Ok(env) = Envelope::decode(envelope_bytes.as_ref()) else {
            log::warn!("failed to decode incoming Signal Envelope protobuf");
            return;
        };
        if env.story.unwrap_or(false) {
            return;
        }
        let env_type = env.r#type.unwrap_or(0);
        let Some(ciphertext) = env.content.as_deref() else {
            return;
        };
        let env_ts = env.client_timestamp.or(env.server_timestamp).unwrap_or(server_delivery_ts);
        let server_ts = env.server_timestamp.unwrap_or(server_delivery_ts);
        let server_guid = env.server_guid.clone().or_else(|| {
            env.server_guid_binary
                .as_deref()
                .and_then(|b| uuid::Uuid::from_slice(b).ok())
                .map(|u| u.to_string())
        });

        let dest_sid = extract_service_id(
            env.destination_service_id.as_deref(),
            env.destination_service_id_binary.as_deref(),
        );
        let is_pni_dest = dest_sid.as_deref().is_some_and(|d| {
            creds
                .pni
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(d) || p.strip_prefix("PNI:").is_some_and(|u| u.eq_ignore_ascii_case(d)))
        });

        let (mut store, local_sid) = if is_pni_dest {
            match SignalDbStore::for_pni(Arc::clone(&self.db), creds) {
                Some(Ok(s)) => (s, creds.pni.clone().unwrap_or_else(|| creds.aci.clone())),
                _ => match SignalDbStore::for_aci(Arc::clone(&self.db), creds) {
                    Ok(s) => (s, creds.aci.clone()),
                    Err(_) => return,
                },
            }
        } else {
            match SignalDbStore::for_aci(Arc::clone(&self.db), creds) {
                Ok(s) => (s, creds.aci.clone()),
                Err(_) => return,
            }
        };

        let mut source_sid = extract_service_id(env.source_service_id.as_deref(), env.source_service_id_binary.as_deref());
        let mut source_device = env.source_device_id.unwrap_or(1);

        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(local_sid, local_dev);

        let mut failed_whisper_bytes: Option<Vec<u8>> = None;
        let mut is_plaintext_content = env_type == 8;
        let mut sealed_sender_cert_key: Option<(String, Vec<u8>)> = None;
        let plaintext_res: Result<Vec<u8>, String> = match env_type {
            // Envelope.Type.UNIDENTIFIED_SENDER = 6 (supports Whisper, PreKey, SenderKey/Group v2, Plaintext)
            6 => {
                let mut id_s = store.clone();
                match poll_ready_now(sealed_sender_decrypt_to_usmc(ciphertext, &id_s)) {
                    Ok(usmc) => {
                        let trust_roots: Vec<PublicKey> = PROD_TRUST_ROOTS_B64
                            .iter()
                            .filter_map(|b| B64.decode(b).ok())
                            .filter_map(|bytes| PublicKey::deserialize(&bytes).ok())
                            .collect();
                        let sender_cert = usmc.sender().map_err(|e| format!("usmc sender: {e}"));
                        match sender_cert {
                            Err(e) => Err(e),
                            Ok(cert) => {
                                // Validate certificate against server_ts (never attacker-controlled client_timestamp).
                                let valid = cert
                                    .validate_with_trust_roots(
                                        &trust_roots,
                                        Timestamp::from_epoch_millis(server_ts),
                                    )
                                    .unwrap_or(false);
                                if !valid {
                                    Err("sealed sender certificate failed trust root validation".into())
                                } else {
                                    let sender_uuid = normalize_service_id(
                                        &cert.sender_uuid().unwrap_or_default(),
                                    );
                                    let sender_dev = cert.sender_device_id().unwrap_or(DeviceId::new(1).unwrap());
                                    if sender_uuid.eq_ignore_ascii_case(&creds.aci)
                                        && u32::from(sender_dev) == creds.device_id
                                    {
                                        return;
                                    }
                                    source_sid = Some(sender_uuid.clone());
                                    source_device = u32::from(sender_dev);
                                    // Defer TOFU persistence of the certified identity key until AFTER
                                    // inner cryptographic decryption succeeds (never for Plaintext).
                                    if let Ok(sender_key) = cert.key() {
                                        sealed_sender_cert_key =
                                            Some((sender_uuid.clone(), sender_key.serialize().to_vec()));
                                    }
                                    let rmw_lock = self.peer_session_lock(&sender_uuid);
                                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                                    let remote_addr = ProtocolAddress::new(sender_uuid, sender_dev);
                                    let mut sess_s = store.clone();
                                    let mut pk_s = store.clone();
                                    let mut spk_s = store.clone();
                                    let mut kpk_s = store.clone();
                                    let mut sk_s = store.clone();
                                    let mut rng = rand::rng();
                                    let contents = usmc.contents().unwrap_or(&[]);
                                    match usmc.msg_type() {
                                        Ok(CiphertextMessageType::Whisper) => {
                                            SignalMessage::try_from(contents)
                                                .map_err(|e| format!("SignalMessage parse: {e}"))
                                                .and_then(|msg| {
                                                    let res = poll_ready_now(message_decrypt_signal(
                                                        &msg,
                                                        &remote_addr,
                                                        &local_addr,
                                                        &mut sess_s,
                                                        &mut id_s,
                                                        &mut rng,
                                                    ))
                                                    .map_err(|e| format!("message_decrypt_signal: {e}"));
                                                    if res.is_err() {
                                                        failed_whisper_bytes = Some(contents.to_vec());
                                                    }
                                                    res
                                                })
                                        }
                                        Ok(CiphertextMessageType::PreKey) => {
                                            PreKeySignalMessage::try_from(contents)
                                                .map_err(|e| format!("PreKeySignalMessage parse: {e}"))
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
                                                    .map_err(|e| format!("message_decrypt_prekey: {e}"))
                                                })
                                        }
                                        Ok(CiphertextMessageType::SenderKey) => {
                                            poll_ready_now(group_decrypt(contents, &mut sk_s, &remote_addr))
                                                .map_err(|e| format!("group_decrypt: {e}"))
                                        }
                                        Ok(CiphertextMessageType::Plaintext) => {
                                            is_plaintext_content = true;
                                            PlaintextContent::try_from(contents)
                                                .map(|p| p.body().to_vec())
                                                .map_err(|e| format!("PlaintextContent parse: {e}"))
                                        }
                                        Err(e) => Err(format!("usmc msg_type: {e}")),
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => Err(format!("sealed_sender_decrypt_to_usmc: {e}")),
                }
            }
            // Envelope.Type.CIPHERTEXT = 1
            1 => {
                if let Some(sid) = source_sid.as_deref()
                    && let Ok(dev) = DeviceId::try_from(source_device as u8)
                {
                    let rmw_lock = self.peer_session_lock(sid);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let addr = ProtocolAddress::new(sid.to_owned(), dev);
                    let mut sess_s = store.clone();
                    let mut id_s = store.clone();
                    let mut rng = rand::rng();
                    match SignalMessage::try_from(ciphertext) {
                        Ok(msg) => {
                            let res = poll_ready_now(message_decrypt_signal(
                                &msg,
                                &addr,
                                &local_addr,
                                &mut sess_s,
                                &mut id_s,
                                &mut rng,
                            ))
                            .map_err(|e| format!("message_decrypt_signal: {e}"));
                            if res.is_err() {
                                failed_whisper_bytes = Some(ciphertext.to_vec());
                            }
                            res
                        }
                        Err(e) => Err(format!("SignalMessage parse: {e}")),
                    }
                } else {
                    Err("missing sourceServiceId on CIPHERTEXT envelope".into())
                }
            }
            // Envelope.Type.PREKEY_BUNDLE = 3
            3 => {
                if let Some(sid) = source_sid.as_deref()
                    && let Ok(dev) = DeviceId::try_from(source_device as u8)
                {
                    let rmw_lock = self.peer_session_lock(sid);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let addr = ProtocolAddress::new(sid.to_owned(), dev);
                    let mut sess_s = store.clone();
                    let mut id_s = store.clone();
                    let mut pk_s = store.clone();
                    let mut spk_s = store.clone();
                    let mut kpk_s = store.clone();
                    let mut rng = rand::rng();
                    match PreKeySignalMessage::try_from(ciphertext) {
                        Ok(msg) => poll_ready_now(message_decrypt_prekey(
                            &msg,
                            &addr,
                            &local_addr,
                            &mut sess_s,
                            &mut id_s,
                            &mut pk_s,
                            &mut spk_s,
                            &mut kpk_s,
                            &mut rng,
                        ))
                        .map(|r| r.plaintext)
                        .map_err(|e| format!("message_decrypt_prekey: {e}")),
                        Err(e) => Err(format!("PreKeySignalMessage parse: {e}")),
                    }
                } else {
                    Err("missing sourceServiceId on PREKEY_BUNDLE envelope".into())
                }
            }
            // Envelope.Type.PLAINTEXT_CONTENT = 8 (strictly limited to DecryptionErrorMessage)
            8 => PlaintextContent::try_from(ciphertext)
                .map(|p| p.body().to_vec())
                .map_err(|e| format!("invalid PlaintextContent: {e}")),
            // Envelope.Type.RECEIPT = 5 (legacy server delivery receipt)
            5 => {
                if let Some(sid) = source_sid.as_deref() {
                    self.apply_receipt(sid, &[env_ts], false);
                }
                return;
            }
            other => {
                log::debug!("ignoring envelope type {other}");
                return;
            }
        };

        let plaintext = match plaintext_res {
            Ok(p) => p,
            Err(err) => {
                log::warn!("decrypt envelope (type={env_type}) failed: {err}");
                // Send rate-limited PlaintextContent DecryptionErrorMessage back to the exact sender device
                // per Signal protocol (`device_id` = original sender device, wrapped in PlaintextContent).
                if let (Some(sid), Some(raw_whisper)) = (source_sid.as_deref(), failed_whisper_bytes)
                    && source_device > 0
                {
                    let allow = self
                        .dem_rate_limit
                        .lock()
                        .ok()
                        .map(|mut map| {
                            let key = (sid.to_lowercase(), source_device);
                            let now = Instant::now();
                            if map.get(&key).is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60)) {
                                false
                            } else {
                                map.insert(key, now);
                                true
                            }
                        })
                        .unwrap_or(false);
                    if allow
                        && let Ok(dem) = libsignal_protocol::DecryptionErrorMessage::for_original(
                            &raw_whisper,
                            CiphertextMessageType::Whisper,
                            Timestamp::from_epoch_millis(env_ts),
                            source_device,
                        )
                    {
                        let pt = PlaintextContent::from(dem);
                        let this = Arc::clone(self);
                        let sid_owned = sid.to_owned();
                        tokio::spawn(async move {
                            let _ = this
                                .send_plaintext_content_to_device(&sid_owned, source_device, pt, now_ms())
                                .await;
                        });
                    }
                }
                return;
            }
        };

        // PlaintextContent (`env_type == 8` OR USMC `CiphertextMessageType::Plaintext`) is unpadded
        // and unencrypted; never run `unpad_message` on it and strictly restrict it to DecryptionErrorMessage.
        let payload_bytes: &[u8] = if is_plaintext_content {
            &plaintext
        } else {
            unpad_message(&plaintext)
        };
        let Ok(content) = Content::decode(payload_bytes) else {
            log::warn!("failed to decode Signal Content protobuf (len={})", payload_bytes.len());
            return;
        };

        if is_plaintext_content {
            if let Some(signalservice::content::Content::DecryptionErrorMessage(dem)) = content.content {
                self.handle_decryption_error_message(creds, source_sid.as_deref(), source_device, dem);
            } else {
                log::warn!(
                    "rejecting non-DecryptionErrorMessage payload inside PlaintextContent envelope (env_type={env_type})"
                );
            }
            return;
        }

        // Persist the Sealed Sender certificate's identity key only AFTER inner decryption succeeded.
        if let Some((sender_uuid, key_bytes)) = sealed_sender_cert_key
            && let Ok(db) = self.db.lock()
            && db.load_identity_key(&sender_uuid).is_none()
        {
            let _ = db.save_identity_key(&sender_uuid, &key_bytes);
        }

        // Process SenderKeyDistributionMessage if present (for Group v2 sender keys).
        if let Some(skdm_bytes) = content.sender_key_distribution_message.as_deref()
            && let Some(sid) = source_sid.as_deref()
            && let Ok(dev) = DeviceId::try_from(source_device as u8)
            && let Ok(skdm) = libsignal_protocol::SenderKeyDistributionMessage::try_from(skdm_bytes)
        {
            let addr = ProtocolAddress::new(sid.to_owned(), dev);
            let _ = poll_ready_now(libsignal_protocol::process_sender_key_distribution_message(
                &addr,
                &skdm,
                &mut store,
            ));
        }

        match content.content {
            Some(signalservice::content::Content::DataMessage(data_msg)) => {
                self.handle_data_message(
                    creds,
                    data_msg,
                    source_sid.as_deref(),
                    source_device,
                    env_ts,
                    server_ts,
                    server_guid.as_deref(),
                    false,
                    None,
                );
            }
            Some(signalservice::content::Content::EditMessage(edit_msg)) => {
                if let Some(dm) = edit_msg.data_message
                    && let Some(target_ts) = edit_msg.target_sent_timestamp
                {
                    self.handle_edit_message(creds, source_sid.as_deref(), dm, target_ts, false, None);
                }
            }
            Some(signalservice::content::Content::ReceiptMessage(receipt)) => {
                if let Some(sid) = source_sid.as_deref() {
                    let is_read = receipt.r#type == Some(1) || receipt.r#type == Some(2);
                    self.apply_receipt(sid, &receipt.timestamp, is_read);
                }
            }
            Some(signalservice::content::Content::SyncMessage(sync)) => {
                // Security: SyncMessages are ONLY valid when sent by our own account (ACI).
                if source_sid.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(&creds.aci)) {
                    self.handle_sync_message(creds, sync, server_ts, server_guid.as_deref());
                } else {
                    log::warn!("rejecting forged SyncMessage from non-self sender {:?}", source_sid);
                }
            }
            Some(signalservice::content::Content::DecryptionErrorMessage(dem)) => {
                self.handle_decryption_error_message(creds, source_sid.as_deref(), source_device, dem);
            }
            Some(signalservice::content::Content::CallMessage(call_msg)) => {
                if let Some(sid) = source_sid {
                    let age_ms = server_delivery_ts.saturating_sub(server_ts);
                    // Synchronously enqueue/mutate call state in exact WebSocket arrival order
                    // so burst IceUpdate / Hangup messages can never overtake Offer.
                    self.calls.enqueue_incoming_call_message(
                        Arc::clone(self),
                        creds.clone(),
                        sid,
                        source_device,
                        call_msg,
                        age_ms,
                        is_pni_dest,
                    );
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_data_message(
        &self,
        creds: &AccountCredentials,
        dm: DataMessage,
        source_sid: Option<&str>,
        source_device: u32,
        sent_at: u64,
        server_ts: u64,
        server_guid: Option<&str>,
        is_outgoing_sync: bool,
        sync_destination_sid: Option<&str>,
    ) {
        let Ok(db) = self.db.lock() else { return };

        // Resolve target conversation (Group v2 or Direct 1:1).
        let conversation_id = if let Some(gv2) = &dm.group_v2 {
            if let Some(mk) = gv2.master_key.as_deref()
                && let Ok(gid_b64) = derive_group_v2_id_b64(mk)
            {
                let mk_b64 = B64.encode(mk);
                match db.ensure_group_conversation(&gid_b64, Some(&mk_b64)) {
                    Ok(id) => id,
                    Err(_) => return,
                }
            } else {
                return;
            }
        } else if is_outgoing_sync {
            let dest = sync_destination_sid.unwrap_or(&creds.aci);
            match db.ensure_direct_conversation(dest, None) {
                Ok(id) => id,
                Err(_) => return,
            }
        } else if let Some(sid) = source_sid {
            match db.ensure_direct_conversation(sid, None) {
                Ok(id) => id,
                Err(_) => return,
            }
        } else {
            return;
        };

        // 0. Group Call Update banner notification (`DataMessage.groupCallUpdate`)
        if let Some(gcu) = dm.group_call_update {
            let era = gcu.era_id.filter(|s| !s.is_empty());
            (self.on_event)(CoreEvent::GroupCallActive {
                conversation_id: conversation_id.clone(),
                era_id: era,
            });
            if dm.body.as_deref().unwrap_or("").is_empty() && dm.attachments.is_empty() {
                return;
            }
        }

        // 1. Reaction update
        if let Some(reaction) = dm.reaction {
            if let Some(target_ts) = reaction.target_sent_timestamp
                && let Some(mid) = db.find_message_id_by_sent_at(&conversation_id, target_ts)
                && let Some(mut msg) = db.get_message_raw(&mid)
            {
                let from_id = if is_outgoing_sync {
                    creds.aci.clone()
                } else {
                    source_sid.unwrap_or("unknown").to_lowercase()
                };
                let emoji = reaction.emoji.unwrap_or_default();
                let remove = reaction.remove.unwrap_or(false);
                let arr = msg
                    .as_object_mut()
                    .unwrap()
                    .entry("reactions")
                    .or_insert_with(|| json!([]))
                    .as_array_mut();
                if let Some(list) = arr {
                    list.retain(|r| r.get("fromId").and_then(Value::as_str) != Some(from_id.as_str()));
                    if !remove && !emoji.is_empty() {
                        list.push(json!({
                            "emoji": emoji,
                            "fromId": from_id,
                            "timestamp": sent_at,
                        }));
                    }
                }
                if let Ok(updated) = db.update_message_json(&mid, &msg, false) {
                    (self.on_event)(CoreEvent::MessageUpdated(updated));
                }
            }
            return;
        }

        // 2. Delete-for-everyone (verify sender owns the target message!)
        if let Some(del) = dm.delete {
            if let Some(target_ts) = del.target_sent_timestamp
                && let Some(mid) = db.find_message_id_by_sent_at(&conversation_id, target_ts)
                && let Some(mut msg) = db.get_message_raw(&mid)
            {
                let authorized = is_sender_authorized_for_message(&msg, creds, source_sid, is_outgoing_sync);
                if !authorized {
                    log::warn!("rejecting unauthorized delete-for-everyone from {:?} for message {mid}", source_sid);
                    return;
                }
                if let Some(obj) = msg.as_object_mut() {
                    obj.insert("deletedForEveryone".into(), json!(true));
                    obj.insert("body".into(), Value::String(String::new()));
                    obj.insert("attachments".into(), json!([]));
                }
                if let Ok(updated) = db.update_message_json(&mid, &msg, true) {
                    (self.on_event)(CoreEvent::MessageUpdated(updated));
                    if let Ok(convo) = db.get_conversation(&conversation_id, false) {
                        (self.on_event)(CoreEvent::ConversationsUpdated(vec![convo]));
                    }
                }
            }
            return;
        }

        // Skip empty control-only messages unless it's an EXPIRATION_TIMER_UPDATE flag (bit 1 = 2).
        let flags = dm.flags.unwrap_or(0);
        if (flags & 2) != 0 {
            let new_timer = dm.expire_timer.unwrap_or(0);
            if let Some(mut convo) = db.get_conversation_raw(&conversation_id)
                && let Some(obj) = convo.as_object_mut()
            {
                obj.insert("expireTimer".into(), json!(new_timer));
                let _ = db.upsert_conversation_raw(&conversation_id, &convo);
            }
            let timer_msg = json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "conversationId": conversation_id,
                "type": "timer-notification",
                "sent_at": sent_at,
                "timestamp": sent_at,
                "received_at": now_ms(),
                "sourceServiceId": if is_outgoing_sync { creds.aci.clone() } else { source_sid.unwrap_or("").to_lowercase() },
                "expirationTimerUpdate": {
                    "expireTimer": new_timer,
                    "fromSync": is_outgoing_sync,
                },
            });
            if let Ok(saved) = db.save_message(&timer_msg, false) {
                (self.on_event)(CoreEvent::MessageAdded(saved));
            }
            if let Ok(convo) = db.get_conversation(&conversation_id, false) {
                (self.on_event)(CoreEvent::ConversationsUpdated(vec![convo]));
            }
            return;
        }

        let body = dm.body.unwrap_or_default();
        if body.is_empty() && dm.attachments.is_empty() && dm.sticker.is_none() {
            return;
        }

        // Deduplicate by (conversationId, sent_at).
        if db.find_message_id_by_sent_at(&conversation_id, sent_at).is_some() {
            return;
        }

        let wire_atts: Vec<Value> = dm
            .attachments
            .iter()
            .map(|a| {
                let cdn_key = match &a.attachment_identifier {
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => Some(k.clone()),
                    Some(signalservice::attachment_pointer::AttachmentIdentifier::CdnId(id)) => Some(id.to_string()),
                    None => None,
                };
                json!({
                    "contentType": a.content_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
                    "fileName": a.file_name,
                    "size": a.size.unwrap_or(0),
                    "width": a.width,
                    "height": a.height,
                    "caption": a.caption,
                    "flags": a.flags.unwrap_or(0),
                    "blurHash": a.blur_hash,
                    "cdnKey": cdn_key,
                    "cdnNumber": a.cdn_number.unwrap_or(2),
                    "key": a.key.as_deref().map(|k| B64.encode(k)),
                    "digest": a.digest.as_deref().map(|d| B64.encode(d)),
                    "pending": true,
                })
            })
            .collect();

        let quote_val = dm.quote.map(|q| {
            let qa = extract_service_id(q.author_aci.as_deref(), q.author_aci_binary.as_deref());
            json!({
                "id": q.id.unwrap_or(0),
                "authorAci": qa,
                "text": q.text.unwrap_or_default(),
                "attachments": [],
            })
        });

        let preview_val: Vec<Value> = dm
            .preview
            .into_iter()
            .map(|p| {
                json!({
                    "url": p.url.unwrap_or_default(),
                    "title": p.title,
                    "description": p.description,
                })
            })
            .collect();

        let body_ranges_json = proto_body_ranges_to_json(&dm.body_ranges);
        let msg_id = uuid::Uuid::new_v4().to_string();
        let received_at = now_ms();
        let mtype = if is_outgoing_sync { "outgoing" } else { "incoming" };
        let expire_timer = dm.expire_timer.unwrap_or(0);
        let mut msg_obj = json!({
            "id": msg_id,
            "conversationId": conversation_id,
            "type": mtype,
            "body": body,
            "bodyRanges": body_ranges_json,
            "sent_at": sent_at,
            "timestamp": sent_at,
            "received_at": received_at,
            "serverTimestamp": server_ts,
            "serverGuid": server_guid,
            "sourceServiceId": if is_outgoing_sync { creds.aci.clone() } else { source_sid.unwrap_or("").to_lowercase() },
            "sourceDevice": source_device,
            "expireTimer": expire_timer,
            "isViewOnce": dm.is_view_once.unwrap_or(false),
            "attachments": wire_atts,
            "preview": preview_val,
        });
        if is_outgoing_sync && expire_timer > 0 {
            msg_obj["expirationStartTimestamp"] = json!(sent_at);
        }
        if let Some(q) = quote_val {
            msg_obj["quote"] = q;
        }
        if is_outgoing_sync {
            msg_obj["sent"] = json!(true);
        }

        if let Ok(saved) = db.save_message(&msg_obj, !is_outgoing_sync) {
            let convo_opt = db.get_conversation(&conversation_id, false).ok();
            let title = convo_opt
                .as_ref()
                .map(|c| c.title.clone())
                .unwrap_or_else(|| saved.author_name.clone());
            let muted = convo_opt.as_ref().is_some_and(|c| c.is_muted);
            let notif_body = if !saved.body.is_empty() {
                Some(saved.body.clone())
            } else {
                Some("New attachment".into())
            };
            (self.on_event)(CoreEvent::MessageAdded(saved));
            if let Some(c) = convo_opt {
                (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
            }
            if !is_outgoing_sync {
                (self.on_event)(CoreEvent::Notification(NotificationEvent {
                    title,
                    body: notif_body,
                    tag: Some(conversation_id),
                    silent: muted,
                }));
            }
        }
    }

    fn handle_edit_message(
        &self,
        creds: &AccountCredentials,
        source_sid: Option<&str>,
        dm: DataMessage,
        target_ts: u64,
        is_outgoing_sync: bool,
        sync_dest_sid: Option<&str>,
    ) {
        let Ok(db) = self.db.lock() else { return };
        let cid = if let Some(gv2) = &dm.group_v2 {
            gv2.master_key
                .as_deref()
                .and_then(|mk| derive_group_v2_id_b64(mk).ok())
                .and_then(|gid| db.find_conversation_id_by_group_id(&gid))
        } else if is_outgoing_sync {
            let dest = sync_dest_sid.unwrap_or(&creds.aci);
            db.find_conversation_id_by_service_id(dest)
        } else {
            source_sid.and_then(|s| db.find_conversation_id_by_service_id(s))
        };
        let Some(cid) = cid else { return };
        let Some(mid) = db.find_message_id_by_sent_at(&cid, target_ts) else { return };
        let Some(mut msg) = db.get_message_raw(&mid) else { return };
        if !is_sender_authorized_for_message(&msg, creds, source_sid, is_outgoing_sync) {
            log::warn!("rejecting unauthorized edit from {:?} for message {mid}", source_sid);
            return;
        }
        if let Some(obj) = msg.as_object_mut() {
            let prev_body = obj.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let hist = obj.entry("editHistory").or_insert_with(|| json!([]));
            if let Some(arr) = hist.as_array_mut() {
                arr.push(json!({ "body": prev_body, "timestamp": now_ms() }));
            }
            if let Some(new_body) = dm.body {
                obj.insert("body".into(), Value::String(new_body));
            }
        }
        if let Ok(updated) = db.update_message_json(&mid, &msg, false) {
            (self.on_event)(CoreEvent::MessageUpdated(updated));
        }
    }

    fn handle_decryption_error_message(
        &self,
        creds: &AccountCredentials,
        source_sid: Option<&str>,
        source_device: u32,
        dem_bytes: Vec<u8>,
    ) {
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
        // Security: verify `dem.ratchet_key` matches the active session's current ratchet key before
        // archiving, so spoofed/replayed unencrypted PLAINTEXT_CONTENT DEMs cannot DoS-wipe sessions.
        let Some(rk_bytes) = dem.ratchet_key.as_deref() else {
            log::warn!("Ignoring DecryptionErrorMessage without ratchet_key from {sid}.{source_device}");
            return;
        };
        let Ok(rk_pub) = PublicKey::deserialize(rk_bytes) else {
            log::warn!("Ignoring DecryptionErrorMessage with invalid ratchet_key from {sid}.{source_device}");
            return;
        };
        let rmw_lock = self.peer_session_lock(sid);
        let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(db) = self.db.lock()
            && let Some(raw_session) = db.load_session(&creds.aci, sid, source_device)
            && let Ok(mut session) = SessionRecord::deserialize(&raw_session)
        {
            match session.current_ratchet_key_matches(&rk_pub) {
                Ok(true) => {
                    if session.archive_current_state().is_ok()
                        && let Ok(serialized) = session.serialize()
                    {
                        log::info!(
                            "Verified DecryptionErrorMessage from {sid}.{source_device} (ts={:?}); archived session state",
                            dem.timestamp
                        );
                        let _ = db.store_session(&creds.aci, sid, source_device, &serialized);
                    }
                }
                _ => {
                    log::debug!(
                        "Ignoring DecryptionErrorMessage from {sid}.{source_device}: ratchet_key does not match current session"
                    );
                }
            }
        }
    }

    fn handle_sync_message(
        self: &Arc<Self>,
        creds: &AccountCredentials,
        sync: signalservice::SyncMessage,
        server_ts: u64,
        server_guid: Option<&str>,
    ) {
        match sync.content {
            Some(signalservice::sync_message::Content::Sent(sent)) => {
                let dest_sid = extract_service_id(
                    sent.destination_service_id.as_deref(),
                    sent.destination_service_id_binary.as_deref(),
                );
                let ts = sent.timestamp.unwrap_or(server_ts);
                if let Some(dm) = sent.message {
                    self.handle_data_message(
                        creds,
                        dm,
                        Some(&creds.aci),
                        creds.device_id,
                        ts,
                        server_ts,
                        server_guid,
                        true,
                        dest_sid.as_deref(),
                    );
                }
                if let Some(edit) = sent.edit_message
                    && let Some(dm) = edit.data_message
                    && let Some(target_ts) = edit.target_sent_timestamp
                {
                    self.handle_edit_message(creds, Some(&creds.aci), dm, target_ts, true, dest_sid.as_deref());
                }
            }
            Some(signalservice::sync_message::Content::Contacts(contacts)) => {
                if let Some(blob) = contacts.blob {
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        match this.download_attachment_pointer(&blob).await {
                            Ok(bytes) => {
                                let entries = parse_contacts_sync_stream(&bytes);
                                let att_root = this
                                    .db
                                    .lock()
                                    .ok()
                                    .map(|db| db.profile_dir().join("attachments.noindex"));
                                let Some(att_root) = att_root else { return };

                                // Write avatar blobs to disk OUTSIDE self.db.lock() so we never stall DB readers.
                                let staged: Vec<_> = entries
                                    .into_iter()
                                    .map(|entry| {
                                        let av = entry.avatar_bytes.as_deref().and_then(|raw| {
                                            write_local_attachment(&att_root, raw)
                                                .ok()
                                                .map(|(rel, lk, _)| (rel, lk))
                                        });
                                        (entry.details, av)
                                    })
                                    .collect();

                                let mut updated = Vec::new();
                                let mut old_avatars = Vec::new();
                                if let Ok(db) = this.db.lock() {
                                    for (details, av) in staged {
                                        let aci = extract_service_id(
                                            details.aci.as_deref(),
                                            details.aci_binary.as_deref(),
                                        );
                                        let (av_rel, av_key) = match &av {
                                            Some((r, k)) => (Some(r.as_str()), Some(k.as_str())),
                                            None => (None, None),
                                        };
                                        if let Ok((Some(cid), replaced)) = db.upsert_contact_from_sync(
                                            aci.as_deref(),
                                            details.number.as_deref(),
                                            details.name.as_deref(),
                                            details.expire_timer,
                                            details.inbox_position,
                                            av_rel,
                                            av_key,
                                        ) {
                                            if let Some(old_rel) = replaced {
                                                old_avatars.push(old_rel);
                                            }
                                            if let Ok(c) = db.get_conversation(&cid, false) {
                                                updated.push(c);
                                            }
                                        }
                                    }
                                }
                                // Prune superseded avatar files outside the DB lock.
                                for old_rel in old_avatars {
                                    if let Some(full) = crate::crypto::safe_join_inside(&att_root, &old_rel) {
                                        let _ = fs::remove_file(full);
                                    }
                                }
                                if !updated.is_empty() {
                                    (this.on_event)(CoreEvent::ConversationsUpdated(updated));
                                }
                            }
                            Err(e) => log::warn!("SyncMessage::Contacts blob download failed: {e}"),
                        }
                    });
                }
            }
            Some(signalservice::sync_message::Content::Blocked(blocked)) => {
                if let Ok(db) = self.db.lock() {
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
                    let now_ts = now_ms();
                    let sid_entries: Vec<Value> = blocked_sids
                        .into_iter()
                        .map(|s| json!({ "serviceId": s, "blockedAt": now_ts }))
                        .collect();
                    let _ = db.put_item("blocked-uuids", &Value::Array(sid_entries));
                    let e164_entries: Vec<Value> = blocked_e164s
                        .into_iter()
                        .map(|e| json!({ "e164": e, "blockedAt": now_ts }))
                        .collect();
                    let _ = db.put_item("blocked", &Value::Array(e164_entries));
                    for gid in &blocked.group_ids {
                        let gid_b64 = B64.encode(gid);
                        if let Some(cid) = db.find_conversation_id_by_group_id(&gid_b64) {
                            blocked_cids.insert(cid);
                        }
                    }
                    for bg in &blocked.blocked_groups {
                        if let Some(gid) = bg.group_id.as_deref() {
                            let gid_b64 = B64.encode(gid);
                            if let Some(cid) = db.find_conversation_id_by_group_id(&gid_b64) {
                                blocked_cids.insert(cid);
                            }
                        }
                    }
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
                        (self.on_event)(CoreEvent::ConversationsUpdated(touched));
                    }
                }
            }
            Some(signalservice::sync_message::Content::Configuration(cfg)) => {
                if let Ok(db) = self.db.lock() {
                    if let Some(v) = cfg.read_receipts {
                        let _ = db.set_setting_bool("read-receipt-setting", v);
                    }
                    if let Some(v) = cfg.typing_indicators {
                        let _ = db.set_setting_bool("typing-indicators-setting", v);
                    }
                    if let Some(v) = cfg.link_previews {
                        let _ = db.set_setting_bool("link-previews-setting", v);
                    }
                    if let Some(v) = cfg.unidentified_delivery_indicators {
                        let _ = db.set_setting_bool("unidentified-delivery-indicators", v);
                    }
                }
            }
            Some(signalservice::sync_message::Content::Verified(ver)) => {
                if let Some(aci) = extract_service_id(
                    ver.destination_aci.as_deref(),
                    ver.destination_aci_binary.as_deref(),
                ) && let Ok(db) = self.db.lock()
                    && let Ok(Some(cid)) =
                        db.set_verified_state(&aci, ver.identity_key.as_deref(), ver.state.unwrap_or(0))
                    && let Ok(c) = db.get_conversation(&cid, false)
                {
                    (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
                }
            }
            Some(signalservice::sync_message::Content::MessageRequestResponse(mrr)) => {
                if let Ok(db) = self.db.lock() {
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
                            (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
                        }
                    }
                }
            }
            Some(signalservice::sync_message::Content::ViewOnceOpen(vo)) => {
                if let (Some(sender), Some(ts)) = (
                    extract_service_id(vo.sender_aci.as_deref(), vo.sender_aci_binary.as_deref()),
                    vo.timestamp,
                ) && let Ok(db) = self.db.lock()
                    && let Some((mid, _cid)) = db.find_message_by_sender_and_sent_at(&sender, ts)
                    && let Some(mut msg) = db.get_message_raw(&mid)
                {
                    // Remove encrypted attachment blobs from disk before clearing DB metadata.
                    db.delete_message_attachment_files(&msg);
                    if let Some(obj) = msg.as_object_mut() {
                        obj.insert("isViewOnce".into(), json!(true));
                        obj.insert("attachments".into(), json!([]));
                        obj.insert("body".into(), Value::String(String::new()));
                    }
                    if let Ok(updated) = db.update_message_json(&mid, &msg, false) {
                        (self.on_event)(CoreEvent::MessageUpdated(updated));
                    }
                }
            }
            _ => {}
        }

        // Sync read receipts from our phone/other devices -> clear unread badges here too!
        if !sync.read.is_empty()
            && let Ok(db) = self.db.lock()
        {
            let mut touched = Vec::new();
            for r in &sync.read {
                if let Some(sender) = extract_service_id(r.sender_aci.as_deref(), r.sender_aci_binary.as_deref())
                    && let Some(cid) = db.find_conversation_id_by_service_id(&sender)
                {
                    let _ = db.mark_read(&cid);
                    if let Ok(c) = db.get_conversation(&cid, false) {
                        touched.push(c);
                    }
                }
            }
            if !touched.is_empty() {
                (self.on_event)(CoreEvent::ConversationsUpdated(touched));
            }
        }
    }

    fn apply_receipt(&self, sender_sid: &str, timestamps: &[u64], is_read: bool) {
        let Ok(db) = self.db.lock() else { return };
        for &ts in timestamps {
            if let Some((mid, cid)) = db.find_outgoing_message_id_by_sent_at(ts)
                && let Some(mut msg) = db.get_message_raw(&mid)
                && let Some(obj) = msg.as_object_mut()
            {
                let field = if is_read { "read_by" } else { "delivered_to" };
                let arr = obj.entry(field).or_insert_with(|| json!([]));
                if let Some(list) = arr.as_array_mut()
                    && !list.iter().any(|v| v.as_str() == Some(sender_sid))
                {
                    list.push(Value::String(sender_sid.to_owned()));
                }
                if !is_read {
                    let prev = obj.get("delivered").and_then(Value::as_u64).unwrap_or(0);
                    obj.insert("delivered".into(), json!(prev + 1));
                }
                if let Ok(updated) = db.update_message_json(&mid, &msg, false) {
                    (self.on_event)(CoreEvent::MessageUpdated(updated));
                    if let Ok(c) = db.get_conversation(&cid, false) {
                        (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
                    }
                }
            }
        }
    }

    // =========================================================================
    // Outgoing Send Pipeline (1:1 Direct, Group v2 Fanout, Sync, Receipts)
    // =========================================================================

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
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };

        let timestamp = now_ms();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");

        // Stage & upload attachments to Signal CDN if provided.
        let mut proto_atts = Vec::new();
        let mut db_atts = Vec::new();
        for att in attachments {
            let fp = att.path.as_str();
            let bytes = fs::read(fp).map_err(|e| core_err(format!("read {fp}: {e}")))?;
            let att_root = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                db.profile_dir().join("attachments.noindex")
            };
            let (rel_path, local_key, pt_hash) = write_local_attachment(&att_root, &bytes)
                .map_err(|e| core_err(format!("stage local attachment: {e}")))?;
            let file_name = att
                .file_name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| {
                    Path::new(fp)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into())
                });
            let content_type = if is_voice_note {
                "audio/ogg; codecs=opus".to_owned()
            } else {
                att.content_type
                    .clone()
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| mime_for_path(fp).to_owned())
            };

            let enc = encrypt_attachment_v2(&bytes);
            let (cdn_num, cdn_key) = self.upload_attachment_to_cdn(&enc.ciphertext).await?;

            proto_atts.push(AttachmentPointer {
                content_type: Some(content_type.clone()),
                key: Some(enc.keys.to_vec()),
                size: Some(bytes.len() as u32),
                digest: Some(enc.digest.to_vec()),
                file_name: Some(file_name.clone()),
                flags: is_voice_note.then_some(1),
                cdn_number: Some(cdn_num),
                attachment_identifier: Some(
                    signalservice::attachment_pointer::AttachmentIdentifier::CdnKey(cdn_key.clone()),
                ),
                ..Default::default()
            });
            let mut att_json = json!({
                "contentType": content_type,
                "fileName": file_name,
                "size": bytes.len(),
                "path": rel_path,
                "localKey": local_key,
                "plaintextHash": pt_hash,
                "version": 2,
                "cdnKey": cdn_key,
                "cdnNumber": cdn_num,
                "key": B64.encode(enc.keys),
                "digest": B64.encode(enc.digest),
                "pending": false,
                "flags": if is_voice_note { 1 } else { 0 },
            });
            if let Some(dur_ms) = voice_duration_ms {
                att_json["duration"] = json!((dur_ms as f64) / 1000.0);
            }
            db_atts.push(att_json);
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
                proto_quote = Some(signalservice::data_message::Quote {
                    id: Some(qid),
                    author_aci: Some(qauthor.clone()),
                    text: Some(qtext.clone()),
                    ..Default::default()
                });
                db_quote = Some(json!({
                    "id": qid,
                    "authorAci": qauthor,
                    "text": qtext,
                    "attachments": [],
                }));
            }
        }

        let expire_timer = convo_raw.get("expireTimer").and_then(Value::as_u64).unwrap_or(0) as u32;
        let group_v2 = if is_group {
            let mk_b64 = convo_raw.get("masterKey").and_then(Value::as_str);
            let mk = mk_b64.and_then(|s| B64.decode(s).ok());
            let rev = convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
            Some(signalservice::GroupContextV2 {
                master_key: mk,
                revision: Some(rev),
                group_change: None,
            })
        } else {
            None
        };

        let (wire_body, proto_body_ranges, db_body_ranges) = match pre_encoded_body_ranges {
            Some(ranges) => {
                let json_ranges = proto_body_ranges_to_json(&ranges);
                (body.to_owned(), ranges, json_ranges)
            }
            None => encode_outbound_rich_text(body, mentions),
        };

        let dm = DataMessage {
            body: (!wire_body.is_empty()).then(|| wire_body.clone()),
            body_ranges: proto_body_ranges,
            attachments: proto_atts,
            group_v2,
            expire_timer: (expire_timer > 0).then_some(expire_timer),
            profile_key: creds.profile_key.clone(),
            timestamp: Some(timestamp),
            quote: proto_quote,
            ..Default::default()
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
            "sourceServiceId": creds.aci,
            "sourceDevice": creds.device_id,
            "expireTimer": expire_timer,
            "attachments": db_atts,
            "sent": false,
        });
        if expire_timer > 0 {
            msg_obj["expirationStartTimestamp"] = json!(timestamp);
        }
        if let Some(q) = db_quote {
            msg_obj["quote"] = q;
        }

        // Persist immediately as Sending so UI feels instant.
        let pending_wire = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.save_message(&msg_obj, false)?
        };
        (self.on_event)(CoreEvent::MessageAdded(pending_wire.clone()));

        // Encrypt & transmit to recipient(s) (Multi-Recipient Sender Key for groups,
        // Sealed Sender -> Unsealed fallback for 1:1) + sync to our own other devices.
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        let send_err = self
            .send_content_to_conversation(
                &creds,
                conversation_id,
                &convo_raw,
                &content,
                timestamp,
                false,
                true,
            )
            .await
            .err();

        // Sync message to our own linked devices (e.g. phone) only when send succeeded.
        if send_err.is_none() {
            let sync_dest = if !is_group { recipients.first().cloned() } else { None };
            let sync_content = Content {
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
            if let Err(e) = self.send_sync_content(&creds, &sync_content, timestamp).await {
                log::warn!("send_sync_content after send_text_message failed: {e}");
            }
        }

        // Mark sent or error in DB and emit live status update!
        if let Some(ref err) = send_err {
            let err_str = err.to_string();
            msg_obj["errors"] = json!([{ "message": err_str }]);
            (self.on_event)(CoreEvent::CoreError(format!("Message failed to send: {err_str}")));
        } else {
            msg_obj["sent"] = json!(true);
        }
        let final_wire = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let w = db.update_message_json(&msg_id, &msg_obj, false)?;
            if let Ok(c) = db.get_conversation(conversation_id, false) {
                (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
            }
            w
        };
        (self.on_event)(CoreEvent::MessageUpdated(final_wire.clone()));
        Ok(Some(final_wire))
    }

    pub async fn send_edit(
        &self,
        conversation_id: &str,
        message_id: &str,
        new_body: &str,
    ) -> Result<(), CoreError> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (convo_raw, target_ts) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let c = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let m = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err("Message not found".into()))?;
            let ts = m
                .get("sent_at")
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .ok_or_else(|| core_err("Target message missing timestamp".into()))?;
            (c, ts)
        };

        let now = now_ms();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: convo_raw
                .get("masterKey")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let dm = DataMessage {
            body: Some(new_body.to_owned()),
            group_v2,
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
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        self.send_content_to_conversation(
            &creds,
            conversation_id,
            &convo_raw,
            &content,
            now,
            false,
            true,
        )
        .await?;
        // Sync edit to our own linked devices (e.g. phone).
        let sync_dest = if !is_group { recipients.first().cloned() } else { None };
        let sync_content = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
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
        let _ = self.send_sync_content(&creds, &sync_content, now).await;

        // Apply locally immediately (in-place UPDATE to preserve attachments & rowid).
        if let Ok(db) = self.db.lock()
            && let Some(mut msg) = db.get_message_raw(message_id)
        {
            if let Some(obj) = msg.as_object_mut() {
                let prev = obj.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
                let hist = obj.entry("editHistory").or_insert_with(|| json!([]));
                if let Some(arr) = hist.as_array_mut() {
                    arr.push(json!({ "body": prev, "timestamp": now }));
                }
                obj.insert("body".into(), Value::String(new_body.to_owned()));
            }
            if let Ok(updated) = db.update_message_json(message_id, &msg, false) {
                (self.on_event)(CoreEvent::MessageUpdated(updated));
            }
        }
        Ok(())
    }

    pub async fn delete_message(&self, message_id: &str, for_everyone: bool) -> Result<(), CoreError> {
        if !for_everyone {
            let cid = self
                .db
                .lock()
                .map_err(|_| core_err("db poisoned".into()))?
                .delete_message_local(message_id)?;
            if let Some(conversation_id) = cid {
                (self.on_event)(CoreEvent::MessageRemoved {
                    id: message_id.to_owned(),
                    conversation_id,
                });
            }
            return Ok(());
        }
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (cid, convo_raw, target_ts) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let m = db
                .get_message_raw(message_id)
                .ok_or_else(|| core_err("Message not found".into()))?;
            let cid = m
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("missing conversationId".into()))?
                .to_owned();
            let c = db
                .get_conversation_raw(&cid)
                .ok_or_else(|| core_err("Conversation not found".into()))?;
            let ts = m
                .get("sent_at")
                .or_else(|| m.get("timestamp"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            (cid, c, ts)
        };
        let now = now_ms();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: convo_raw
                .get("masterKey")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok()),
            revision: Some(convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32),
            group_change: None,
        });
        let del_dm = DataMessage {
            group_v2,
            delete: Some(signalservice::data_message::Delete {
                target_sent_timestamp: Some(target_ts),
            }),
            timestamp: Some(now),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(del_dm.clone())),
            ..Default::default()
        };
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        self.send_content_to_conversation(&creds, &cid, &convo_raw, &content, now, false, true)
            .await?;
        // Sync delete-for-everyone to our own linked devices.
        let sync_dest = if !is_group { recipients.first().cloned() } else { None };
        let sync_content = Content {
            content: Some(signalservice::content::Content::SyncMessage(
                signalservice::SyncMessage {
                    content: Some(signalservice::sync_message::Content::Sent(
                        signalservice::sync_message::Sent {
                            destination_service_id: sync_dest,
                            timestamp: Some(now),
                            message: Some(del_dm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let _ = self.send_sync_content(&creds, &sync_content, now).await;

        if let Ok(db) = self.db.lock()
            && let Some(mut msg) = db.get_message_raw(message_id)
            && let Some(obj) = msg.as_object_mut()
        {
            obj.insert("deletedForEveryone".into(), json!(true));
            obj.insert("body".into(), Value::String(String::new()));
            obj.insert("attachments".into(), json!([]));
            if let Ok(updated) = db.update_message_json(message_id, &msg, true) {
                (self.on_event)(CoreEvent::MessageUpdated(updated));
                if let Ok(c) = db.get_conversation(&cid, false) {
                    (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
                }
            }
        }
        Ok(())
    }

    pub async fn send_reaction(&self, message_id: &str, emoji: &str, remove: bool) -> Result<(), CoreError> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked".into()))?;
        let (cid, convo_raw, target_ts, target_author) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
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
            let ts = m.get("sent_at").or_else(|| m.get("timestamp")).and_then(Value::as_u64).unwrap_or(0);
            let author = if m.get("type").and_then(Value::as_str) == Some("outgoing") {
                creds.aci.clone()
            } else {
                m.get("sourceServiceId").and_then(Value::as_str).unwrap_or(&creds.aci).to_owned()
            };
            (cid, c, ts, author)
        };

        let now = now_ms();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");
        let group_v2 = is_group.then(|| signalservice::GroupContextV2 {
            master_key: convo_raw
                .get("masterKey")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok()),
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
        self.send_content_to_conversation(&creds, &cid, &convo_raw, &content, now, false, false)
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

        // Apply locally immediately (in-place UPDATE to preserve attachments).
        if let Ok(db) = self.db.lock()
            && let Some(mut msg) = db.get_message_raw(message_id)
        {
            if let Some(obj) = msg.as_object_mut() {
                let arr = obj.entry("reactions").or_insert_with(|| json!([]));
                if let Some(list) = arr.as_array_mut() {
                    list.retain(|r| r.get("fromId").and_then(Value::as_str) != Some(creds.aci.as_str()));
                    if !remove {
                        list.push(json!({
                            "emoji": emoji,
                            "fromId": creds.aci,
                            "timestamp": now,
                        }));
                    }
                }
            }
            if let Ok(updated) = db.update_message_json(message_id, &msg, false) {
                (self.on_event)(CoreEvent::MessageUpdated(updated));
                if let Ok(c) = db.get_conversation(&cid, false) {
                    (self.on_event)(CoreEvent::ConversationsUpdated(vec![c]));
                }
            }
        }
        Ok(())
    }

    pub async fn send_read_receipts(&self, newly_read: Vec<(String, u64)>) {
        if newly_read.is_empty() {
            return;
        }
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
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

        // Group timestamps by sender and send ReceiptMessage(READ) if enabled in synced config.
        let read_receipts_enabled = self
            .db
            .lock()
            .map(|db| db.get_setting_bool("read-receipt-setting", true))
            .unwrap_or(true);
        if !read_receipts_enabled {
            return;
        }
        let mut by_sender: HashMap<String, Vec<u64>> = HashMap::new();
        for (sid, ts) in newly_read {
            by_sender.entry(sid).or_default().push(ts);
        }
        let sender_cert_opt = self.get_sender_certificate(&creds).await.ok();
        for (sid, timestamps) in by_sender {
            let receipt = Content {
                content: Some(signalservice::content::Content::ReceiptMessage(
                    signalservice::ReceiptMessage {
                        r#type: Some(1), // READ
                        timestamp: timestamps,
                    },
                )),
                ..Default::default()
            };
            let ak = self.db.lock().ok().and_then(|db| db.contact_access_key(&sid));
            if let (Some(cert), Some(ak)) = (sender_cert_opt.as_ref(), ak)
                && matches!(
                    self.send_content_sealed_to_service_id(
                        &creds,
                        &sid,
                        &receipt,
                        now,
                        false,
                        false,
                        cert,
                        None,
                        SealedAuth::AccessKey(ak),
                    )
                    .await,
                    Ok(SealedSendOutcome::Sent | SealedSendOutcome::Unregistered)
                )
            {
                continue;
            }
            if let Err(e) = self
                .send_content_to_service_id(&creds, &sid, &receipt, now, false, false)
                .await
                && is_rate_limit_err(&e)
            {
                break;
            }
        }
    }

    pub async fn send_typing(&self, conversation_id: &str, started: bool) {
        let Some(creds) = self.creds.read().await.clone() else {
            return;
        };
        let typing_enabled = self
            .db
            .lock()
            .map(|db| db.get_setting_bool("typing-indicators-setting", true))
            .unwrap_or(true);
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
            .send_content_to_conversation(&creds, conversation_id, &convo_raw, &content, now, true, false)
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
        let gmk = zkgroup::groups::GroupMasterKey::new(*master_key);
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(gmk);
        let public_params = secret_params.get_public_params();

        let server_pub_bytes = B64
            .decode(crate::call::group::PROD_SERVER_PUBLIC_PARAMS_B64)
            .map_err(|e| core_err(format!("Decode serverPublicParams: {e}")))?;
        let server_pub: zkgroup::ServerPublicParams = zkgroup::deserialize(&server_pub_bytes)
            .map_err(|_| core_err("Invalid Signal zkgroup serverPublicParams".into()))?;

        let auth_cred = self.fetch_today_group_auth_credential(creds, &server_pub).await?;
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
        let mk_b64 = convo_raw
            .get("masterKey")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("Group missing masterKey".into()))?;
        let mk_vec = B64
            .decode(mk_b64)
            .map_err(|e| core_err(format!("Invalid group masterKey: {e}")))?;
        let master_key: [u8; 32] = mk_vec
            .try_into()
            .map_err(|_| core_err("Group masterKey must be 32 bytes".into()))?;
        let cur_rev = convo_raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
        let next_rev = cur_rev.saturating_add(1);
        actions.version = next_rev;

        let (_secret_params, _server_pub, auth_header) =
            self.group_v2_auth_header(creds, &master_key).await?;

        let resp = self
            .http
            .patch(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(actions.encode_to_vec())
            .send()
            .await
            .map_err(|e| core_err(format!("PATCH /v2/groups failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(core_err(format!("Signal group update rejected (HTTP {status}): {detail}")));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read GroupChangeResponse: {e}")))?;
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
        let timestamp = now_ms();
        let dm = DataMessage {
            group_v2: Some(signalservice::GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(server_rev),
                group_change: Some(signed_bytes.clone()),
            }),
            profile_key: creds.profile_key.clone(),
            timestamp: Some(timestamp),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let convo_id = convo_raw.get("id").and_then(Value::as_str).unwrap_or("");
        if let Err(e) = self
            .send_content_to_conversation(creds, convo_id, convo_raw, &content, timestamp, false, false)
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
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let timestamp = now_ms();
        let is_group = convo_raw.get("type").and_then(Value::as_str) == Some("group");

        if is_group {
            let mk_b64 = convo_raw
                .get("masterKey")
                .and_then(Value::as_str)
                .ok_or_else(|| core_err("Group missing masterKey".into()))?;
            let master_key: [u8; 32] = B64
                .decode(mk_b64)
                .map_err(|e| core_err(format!("Invalid group masterKey: {e}")))?
                .try_into()
                .map_err(|_| core_err("Group masterKey must be 32 bytes".into()))?;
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
                let mut raw = db
                    .get_conversation_raw(conversation_id)
                    .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
                if let Some(obj) = raw.as_object_mut() {
                    obj.insert("expireTimer".into(), json!(expire_seconds));
                    obj.insert("revision".into(), json!(server_rev));
                }
                db.upsert_conversation_raw(conversation_id, &raw)?;
                let timer_msg = json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "conversationId": conversation_id,
                    "type": "timer-notification",
                    "sent_at": timestamp,
                    "timestamp": timestamp,
                    "received_at": timestamp,
                    "sourceServiceId": creds.aci,
                    "expirationTimerUpdate": {
                        "expireTimer": expire_seconds,
                        "fromSync": false,
                    },
                });
                if let Ok(saved) = db.save_message(&timer_msg, false) {
                    (self.on_event)(CoreEvent::MessageAdded(saved));
                }
                db.get_conversation(conversation_id, true)?
            };
            (self.on_event)(CoreEvent::ConversationsUpdated(vec![updated.clone()]));
            return Ok(updated);
        }

        // 1:1 conversation: update DB + send EXPIRATION_TIMER_UPDATE DataMessage.
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let mut raw = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
            if let Some(obj) = raw.as_object_mut() {
                obj.insert("expireTimer".into(), json!(expire_seconds));
            }
            db.upsert_conversation_raw(conversation_id, &raw)?;
        }

        let dm = DataMessage {
            flags: Some(2), // EXPIRATION_TIMER_UPDATE
            expire_timer: Some(expire_seconds),
            timestamp: Some(timestamp),
            profile_key: creds.profile_key.clone(),
            ..Default::default()
        };
        let content = Content {
            content: Some(signalservice::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let recipients = extract_recipients(&convo_raw, &creds.aci);
        let _ = self
            .send_content_to_conversation(
                &creds,
                conversation_id,
                &convo_raw,
                &content,
                timestamp,
                false,
                false,
            )
            .await;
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
        let _ = self.send_sync_content(&creds, &sync, timestamp).await;

        let updated = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let timer_msg = json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "conversationId": conversation_id,
                "type": "timer-notification",
                "sent_at": timestamp,
                "timestamp": timestamp,
                "received_at": timestamp,
                "sourceServiceId": creds.aci,
                "expirationTimerUpdate": {
                    "expireTimer": expire_seconds,
                    "fromSync": false,
                },
            });
            if let Ok(saved) = db.save_message(&timer_msg, false) {
                (self.on_event)(CoreEvent::MessageAdded(saved));
            }
            db.get_conversation(conversation_id, true)?
        };
        (self.on_event)(CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Start or locate a direct conversation by `@username.01`, ACI UUID, or E.164 phone number.
    pub async fn start_dm_conversation(&self, query: &str) -> Result<WireConversation, CoreError> {
        let q = query.trim();
        if q.is_empty() {
            return Err(core_err("Enter a Signal username (name.01), ACI UUID, or phone number".into()));
        }

        // 1. Check existing conversations first.
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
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
                let cid = db.ensure_direct_conversation(&aci, None)?;
                db.get_conversation(&cid, true)?
            };
            (self.on_event)(CoreEvent::ConversationsUpdated(vec![convo.clone()]));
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
                        last_err = Some(core_err(format!("Username lookup failed: {e:?}")));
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
                let cid = db.ensure_direct_conversation(&aci_str, None)?;
                if let Some(mut raw) = db.get_conversation_raw(&cid)
                    && let Some(obj) = raw.as_object_mut()
                {
                    obj.insert("username".into(), Value::String(trimmed.to_owned()));
                    let _ = db.upsert_conversation_raw(&cid, &raw);
                }
                db.get_conversation(&cid, true)?
            };
            (self.on_event)(CoreEvent::ConversationsUpdated(vec![convo.clone()]));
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
        let title = title.trim();
        if title.is_empty() {
            return Err(core_err("Group name cannot be empty".into()));
        }
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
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
                        .and_then(Value::as_str)
                        .and_then(|s| B64.decode(s.trim()).ok().or_else(|| hex::decode(s.trim()).ok()))
                        .and_then(|b| b.try_into().ok());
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
        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not connected to Signal".into()))?;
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

        for &(m_aci, m_pk) in &selected_members {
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
            }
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

        let resp = self
            .http
            .put(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .body(group_proto.encode_to_vec())
            .send()
            .await
            .map_err(|e| core_err(format!("PUT /v2/groups failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(core_err(format!("Signal server rejected group creation (HTTP {status}): {detail}")));
        }

        // Persist locally ONLY AFTER Signal's server accepts PUT /v2/groups!
        let mut member_acis = vec![creds.aci.to_lowercase()];
        for (a, _) in &selected_members {
            member_acis.push(a.service_id_string().to_lowercase());
        }
        let convo = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let cid = db.create_group_v2_conversation(&group_id_b64, &mk_b64, title, &member_acis)?;
            db.get_conversation(&cid, true)?
        };

        // Notify members of the newly created Group v2 revision 0.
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
        if let Some(created_raw) = self.db.lock().ok().and_then(|db| db.get_conversation_raw(&convo.id))
            && let Err(e) = self
                .send_content_to_conversation(&creds, &convo.id, &created_raw, &content, now_ts, false, true)
                .await
        {
            log::warn!("initial group create broadcast failed: {e}");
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

        (self.on_event)(CoreEvent::ConversationsUpdated(vec![convo.clone()]));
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
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not linked to a Signal account".into()))?;
        let convo_raw = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let mk_b64 = convo_raw
            .get("masterKey")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("Group missing masterKey".into()))?;
        let master_key: [u8; 32] = B64
            .decode(mk_b64)
            .map_err(|e| core_err(format!("Invalid group masterKey: {e}")))?
            .try_into()
            .map_err(|_| core_err("Group masterKey must be 32 bytes".into()))?;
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
            db.update_group_name(conversation_id, title, server_rev)?
        };
        (self.on_event)(CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    pub async fn leave_group(&self, conversation_id: &str) -> Result<WireConversation, CoreError> {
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
            db.get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?
        };
        let mk_b64 = convo_raw
            .get("masterKey")
            .and_then(Value::as_str)
            .ok_or_else(|| core_err("Group missing masterKey".into()))?;
        let master_key: [u8; 32] = B64
            .decode(mk_b64)
            .map_err(|e| core_err(format!("Invalid group masterKey: {e}")))?
            .try_into()
            .map_err(|_| core_err("Group masterKey must be 32 bytes".into()))?;
        let secret_params = zkgroup::groups::GroupSecretParams::derive_from_master_key(
            zkgroup::groups::GroupMasterKey::new(master_key),
        );
        let self_uid_ct = zkgroup::serialize(&secret_params.encrypt_service_id(our_aci.into()));
        let actions = signalservice::group_change::Actions {
            delete_members: vec![signalservice::group_change::actions::DeleteMemberAction {
                deleted_user_id: self_uid_ct,
            }],
            ..Default::default()
        };
        let (server_rev, _) = self.patch_group_v2(&creds, &convo_raw, actions).await?;

        let updated = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            db.leave_group_conversation(conversation_id, &creds.aci, server_rev)?
        };
        (self.on_event)(CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Respond to a message request (`accept`, `delete`, `block`, `block_and_delete`) and sync to linked devices.
    pub async fn respond_message_request(
        &self,
        conversation_id: &str,
        action: &str,
    ) -> Result<WireConversation, CoreError> {
        let creds = self.creds.read().await.clone();
        let (convo_raw, updated) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let raw = db
                .get_conversation_raw(conversation_id)
                .ok_or_else(|| core_err(format!("Conversation not found: {conversation_id}")))?;
            let upd = db
                .apply_message_request_action(conversation_id, action)?
                .ok_or_else(|| core_err("Conversation vanished".into()))?;
            (raw, upd)
        };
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
            let _ = self.send_sync_content(&creds, &sync, now_ms()).await;
        }
        (self.on_event)(CoreEvent::ConversationsUpdated(vec![updated.clone()]));
        Ok(updated)
    }

    /// Forward an existing message (preserving body, BodyRanges/mentions, and original attachment filenames)
    /// to `target_conversation_id`. Rejects view-once messages and validates attachment paths inside `attachments.noindex`.
    pub async fn forward_message(
        &self,
        source_message_id: &str,
        target_conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        self.resend_or_forward_message(source_message_id, target_conversation_id, false)
            .await
    }

    pub async fn retry_message(
        &self,
        source_message_id: &str,
        target_conversation_id: &str,
    ) -> Result<Option<WireMessage>, CoreError> {
        self.resend_or_forward_message(source_message_id, target_conversation_id, true)
            .await
    }

    async fn resend_or_forward_message(
        &self,
        source_message_id: &str,
        target_conversation_id: &str,
        preserve_quote: bool,
    ) -> Result<Option<WireMessage>, CoreError> {
        let (body, proto_body_ranges, att_records, att_root, quote_msg_id, is_voice_note, voice_dur_ms) = {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            let msg = db
                .get_message_raw(source_message_id)
                .ok_or_else(|| core_err(format!("Message not found: {source_message_id}")))?;
            if msg.get("isViewOnce").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("View-once messages cannot be forwarded".into()));
            }
            if msg.get("deletedForEveryone").and_then(Value::as_bool).unwrap_or(false) {
                return Err(core_err("Deleted messages cannot be forwarded".into()));
            }
            let body = msg.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let proto_ranges: Vec<signalservice::BodyRange> = msg
                .get("bodyRanges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    let start = r.get("start").and_then(Value::as_u64)? as u32;
                    let length = r.get("length").and_then(Value::as_u64)? as u32;
                    let assoc = if let Some(aci) = r.get("mentionAci").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        Some(signalservice::body_range::AssociatedValue::MentionAci(aci.to_lowercase()))
                    } else if let Some(style) = r.get("style").and_then(Value::as_i64) {
                        Some(signalservice::body_range::AssociatedValue::Style(style as i32))
                    } else {
                        None
                    }?;
                    Some(signalservice::BodyRange {
                        start: Some(start),
                        length: Some(length),
                        associated_value: Some(assoc),
                    })
                })
                .collect();
            let quote_msg_id = if preserve_quote {
                msg.get("quote")
                    .and_then(|q| q.get("id"))
                    .and_then(Value::as_u64)
                    .and_then(|qid| db.find_message_id_by_sent_at(target_conversation_id, qid))
            } else {
                None
            };
            let first_att = msg
                .get("attachments")
                .and_then(Value::as_array)
                .and_then(|a| a.first());
            let is_voice_note = preserve_quote
                && first_att
                    .and_then(|a| a.get("flags"))
                    .and_then(Value::as_u64)
                    .is_some_and(|f| (f & 1) != 0);
            let voice_dur_ms = if is_voice_note {
                first_att
                    .and_then(|a| a.get("duration"))
                    .and_then(Value::as_f64)
                    .map(|secs| (secs * 1000.0).round().max(0.0) as u64)
            } else {
                None
            };
            let att_count = msg
                .get("attachments")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            let mut recs = Vec::new();
            for i in 0..att_count {
                if let Some(rec) = db.get_attachment_record(source_message_id, i) {
                    recs.push(rec);
                }
            }
            (
                body,
                proto_ranges,
                recs,
                db.profile_dir().join("attachments.noindex"),
                quote_msg_id,
                is_voice_note,
                voice_dur_ms,
            )
        };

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
            // Sanitize temp file extension (alphanumeric, max 12 chars) so untrusted file names cannot cause ENAMETOOLONG.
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
            });
            temp_files.push(tf);
        }

        let res = self
            .send_text_message(
                target_conversation_id,
                &body,
                quote_msg_id.as_deref(),
                &outbound_atts,
                &[],
                Some(proto_body_ranges),
                is_voice_note,
                voice_dur_ms,
            )
            .await;
        drop(temp_files);
        res
    }

    // -------------------------------------------------------------------------
    // Low-level Per-Device Encryption + MismatchedDevice PreKey Recovery
    // -------------------------------------------------------------------------

    /// Send an unencrypted `PlaintextContent` (strictly for `DecryptionErrorMessage`) directly
    /// to a single peer device so session recovery succeeds even when our ratchet is desynced.
    async fn send_plaintext_content_to_device(
        &self,
        target_sid_str: &str,
        target_device_id: u32,
        pt: PlaintextContent,
        timestamp: u64,
    ) -> Result<(), CoreError> {
        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Signal WebSocket is not connected".into()))?;
        let target_sid = ServiceId::parse_from_service_id_string(target_sid_str)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_sid_str}")))?;
        let dev = DeviceId::try_from(target_device_id as u8)
            .map_err(|_| core_err(format!("invalid target device_id: {target_device_id}")))?;
        let reg_id = {
            let db = self.db.lock().ok();
            let our_aci = db.as_ref().and_then(|d| d.our_aci());
            if let (Some(d), Some(aci)) = (db.as_ref(), our_aci.as_deref())
                && let Some(raw) = d.load_session(aci, target_sid_str, target_device_id)
                && let Ok(rec) = SessionRecord::deserialize(&raw)
                && let Ok(r) = rec.remote_registration_id()
            {
                r
            } else {
                0
            }
        };
        let messages = vec![SingleOutboundUnsealedMessage {
            device_id: dev,
            registration_id: reg_id,
            contents: CiphertextMessage::PlaintextContent(pt),
        }];
        let ts = Timestamp::from_epoch_millis(timestamp);
        let _ = conn
            .as_typed(|c| Box::pin(async move { c.send_message(target_sid, ts, &messages, false, false).await }))
            .await;
        Ok(())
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

    pub(crate) async fn send_content_to_service_id(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
    ) -> Result<(), CoreError> {
        let target_norm = normalize_service_id(target_sid_str);
        // Serialize encrypt -> send -> MismatchedDevices reconciliation per recipient so
        // concurrent messages/ICE sends can never clobber each other's Double Ratchet or PreKey sessions.
        let send_lock = self.peer_send_lock(&target_norm);
        let _send_guard = send_lock.lock().await;

        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Signal WebSocket is not connected".into()))?;
        let target_sid = ServiceId::parse_from_service_id_string(&target_norm)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_norm}")))?;

        let padded = pad_message(&content.encode_to_vec());

        let is_self = target_norm.eq_ignore_ascii_case(&creds.aci);

        // Up to 3 attempts to reconcile MismatchedDeviceError (missing/stale/extra devices)
        // or refresh archived/unusable sessions that fail encryption.
        for _attempt in 0..3 {
            let mut device_ids = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                db.device_ids_for_service_id(&creds.aci, &target_norm)
            };
            if is_self {
                device_ids.retain(|&d| d != creds.device_id);
            }
            if device_ids.is_empty() {
                self.fetch_and_process_prekeys(&conn, creds, target_sid, "*").await?;
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                device_ids = db.device_ids_for_service_id(&creds.aci, &target_norm);
                if is_self {
                    device_ids.retain(|&d| d != creds.device_id);
                }
            }
            if device_ids.is_empty() {
                if is_self {
                    return Ok(());
                }
                return Err(core_err(format!("No active Signal devices found for {target_norm}")));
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
                            log::warn!("prekey refresh for {target_norm}.{dev_u32} failed: {e}");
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
                    return Ok(());
                }
                return Err(core_err(format!(
                    "Failed to encrypt Signal message for any device of {target_norm}"
                )));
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
                Ok(()) => return Ok(()),
                Err(RequestError::Other(UnsealedSendFailure::MismatchedDevices(mm))) => {
                    self.reconcile_mismatched_devices(&conn, creds, target_sid, mm).await?;
                }
                Err(RequestError::Other(UnsealedSendFailure::ServiceIdNotFound)) => {
                    return Err(core_err(format!("Recipient account not found ({target_norm})")));
                }
                Err(RequestError::Challenge(ch)) => {
                    return Err(core_err(format!(
                        "RateLimitChallenge: Signal rate-limited direct sends ({ch}) — open Signal on your phone to clear verification"
                    )));
                }
                Err(RequestError::RetryLater(rl)) => {
                    return Err(core_err(format!("RateLimited: Signal rate-limited sends ({rl})")));
                }
                Err(err) => return Err(core_err(format!("send_message error: {err:?}"))),
            }
        }

        Err(core_err("exceeded device reconciliation retries".into()))
    }

    // -------------------------------------------------------------------------
    // Sealed Sender, Group Send Endorsements, & Multi-Recipient Sender Key Send
    // -------------------------------------------------------------------------

    /// Public entry point for sending a `Content` proto to a group conversation by ID
    /// (used by `call/group.rs::broadcast_group_call_update`).
    pub(crate) async fn send_content_to_group_conversation(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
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
        )
        .await
    }

    /// Unified conversation send chokepoint:
    /// - Group v2 conversations -> Single-RPC Sealed-Sender Multi-Recipient Sender Key (`PUT /v1/messages/multi_recipient`)
    ///   authorized via zkgroup Group Send Endorsements over `UnauthenticatedChatConnection` (zero rate-limit spam!).
    /// - 1:1 conversations -> Sealed Sender over `UnauthenticatedChatConnection` (`AccessKey` from `profileKey`)
    ///   with automatic fallback to authenticated unsealed `send_message` only when unavailable/unauthorized.
    #[allow(clippy::too_many_arguments)]
    async fn send_content_to_conversation(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
    ) -> Result<(), CoreError> {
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
                )
                .await;
        }

        // 1:1 conversation (or legacy group without masterKey):
        let recipients = extract_recipients(convo_raw, &creds.aci);
        let sender_cert_opt = self.get_sender_certificate(creds).await.ok();
        let mut last_err = None;
        for target_sid in &recipients {
            let access_key = self
                .db
                .lock()
                .ok()
                .and_then(|db| db.contact_access_key(target_sid));
            if let (Some(cert), Some(ak)) = (sender_cert_opt.as_ref(), access_key) {
                match self
                    .send_content_sealed_to_service_id(
                        creds,
                        target_sid,
                        content,
                        timestamp,
                        online_only,
                        urgent,
                        cert,
                        None,
                        SealedAuth::AccessKey(ak),
                    )
                    .await
                {
                    Ok(SealedSendOutcome::Sent | SealedSendOutcome::Unregistered) => continue,
                    Ok(SealedSendOutcome::Unauthorized) => {
                        log::debug!("sealed sender 1:1 unauthorized for {target_sid}; falling back to authenticated send");
                    }
                    Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => {
                        return Err(e);
                    }
                    Err(e) => {
                        log::warn!("sealed sender 1:1 to {target_sid} failed ({e}); falling back to authenticated send");
                    }
                }
            }
            if let Err(e) = self
                .send_content_to_service_id(creds, target_sid, content, timestamp, online_only, urgent)
                .await
            {
                log::warn!("send to {target_sid} failed: {e}");
                if is_rate_limit_err(&e) || is_untrusted_identity_err(&e) {
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
        if let Some(e) = last_err {
            Err(e)
        } else {
            Ok(())
        }
    }

    /// Fetch or return a cached Signal delivery `SenderCertificate` (without E164),
    /// compatible with Signal-Desktop's `items["senderCertificateNoE164"]`.
    async fn get_sender_certificate(&self, creds: &AccountCredentials) -> Result<SenderCertificate, CoreError> {
        const EXPIRATION_BUFFER_MS: u64 = 3_600_000; // 1 hour (matches Signal-Desktop)
        let now = now_ms();

        // Fast path: check cached certificate in SQLite before locking.
        if let Ok(db) = self.db.lock()
            && let Some(cert) = load_cached_sender_cert(&db, now, EXPIRATION_BUFFER_MS)
        {
            return Ok(cert);
        }

        let _guard = self.sender_cert_lock.lock().await;
        if let Ok(db) = self.db.lock()
            && let Some(cert) = load_cached_sender_cert(&db, now_ms(), EXPIRATION_BUFFER_MS)
        {
            return Ok(cert);
        }

        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Signal WebSocket is not connected".into()))?;
        let mut cert_bytes_opt = None;
        for path_str in [
            "/v1/certificate/delivery?includeE164=false",
            "/v1/certificate/delivery",
        ] {
            let path: http::uri::PathAndQuery = path_str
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
                .map_err(|e| core_err(format!("GET {path_str}: {e:?}")))?;
            if resp.status.is_success() {
                let body = resp.body.unwrap_or_default();
                let parsed: Value = serde_json::from_slice(&body)
                    .map_err(|e| core_err(format!("parse delivery cert JSON: {e}")))?;
                if let Some(b64) = parsed.get("certificate").and_then(Value::as_str)
                    && let Ok(raw) = B64.decode(b64.trim())
                {
                    cert_bytes_opt = Some(raw);
                    break;
                }
            }
        }
        let cert_bytes = cert_bytes_opt
            .or_else(|| creds.sender_certificate.clone())
            .ok_or_else(|| core_err("Failed to fetch Signal Sealed Sender delivery certificate".into()))?;
        let cert = SenderCertificate::deserialize(&cert_bytes)
            .map_err(|e| core_err(format!("Invalid Signal SenderCertificate: {e}")))?;
        let expires_ms = cert
            .expiration()
            .map(|t| t.epoch_millis())
            .unwrap_or_else(|_| now_ms() + 86_400_000);
        if let Ok(db) = self.db.lock() {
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

    /// Load cached zkgroup Group Send Endorsements from Signal-Desktop's SQLite tables, or fetch
    /// fresh endorsements via `GET https://storage.signal.org/v2/groups` when missing/expired/stale.
    async fn get_or_fetch_group_send_endorsements(
        &self,
        creds: &AccountCredentials,
        conversation_id: &str,
        convo_raw: &Value,
        force_refresh: bool,
    ) -> Result<GroupSendEndorsementState, CoreError> {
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
            let all_present = expected_members
                .iter()
                .all(|m| stored.member_endorsements.contains_key(&normalize_service_id(m)));
            if all_present
                && let Ok(state) = GroupSendEndorsementState::from_stored(
                    stored,
                    secret_params,
                    our_aci_norm.clone(),
                )
            {
                return Ok(state);
            }
        }

        // Fetch fresh group state & GroupSendEndorsementsResponse from Signal Group v2 server.
        let (secret_params, server_pub, auth_header) =
            self.group_v2_auth_header(creds, &master_key).await?;
        let resp = self
            .http
            .get(format!("{}/v2/groups", crate::call::group::SIGNAL_STORAGE_URL))
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .send()
            .await
            .map_err(|e| core_err(format!("GET /v2/groups failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(core_err(format!(
                "GET /v2/groups rejected (HTTP {status}): {detail}"
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read GroupResponse body: {e}")))?;
        let group_resp = signalservice::GroupResponse::decode(body.as_ref())
            .map_err(|e| core_err(format!("Decode GroupResponse: {e}")))?;
        let group = group_resp
            .group
            .ok_or_else(|| core_err("GroupResponse missing group state".into()))?;
        if group_resp.group_send_endorsements_response.is_empty() {
            return Err(core_err(
                "GroupResponse omitted group_send_endorsements_response".into(),
            ));
        }

        let gser: zkgroup::groups::GroupSendEndorsementsResponse =
            zkgroup::deserialize(&group_resp.group_send_endorsements_response)
                .map_err(|_| core_err("Invalid GroupSendEndorsementsResponse bytes".into()))?;
        let exp_secs = gser.expiration().epoch_seconds();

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

        let received = gser
            .receive_with_ciphertexts(
                ciphertexts,
                zkgroup::Timestamp::from_epoch_seconds(now_secs),
                &server_pub,
            )
            .map_err(|_| core_err("GroupSendEndorsementsResponse verification failed".into()))?;
        if received.len() != member_acis.len() {
            return Err(core_err(
                "GroupSendEndorsementsResponse count mismatch against group members".into(),
            ));
        }

        let local_idx = member_acis
            .iter()
            .position(|a| a.eq_ignore_ascii_case(&our_aci_norm))
            .ok_or_else(|| core_err("Local account is no longer a member of this group".into()))?;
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

        if let Ok(db) = self.db.lock() {
            if let Err(e) = db.replace_group_send_endorsements(
                &group_id_b64,
                exp_secs,
                &combined_bytes,
                &member_blobs,
            ) {
                log::warn!("failed to cache group send endorsements: {e}");
            }
            // Refresh local `membersV2` & `revision` if server reports newer revision or changed roster.
            if !conversation_id.is_empty()
                && let Some(mut raw) = db.get_conversation_raw(conversation_id)
            {
                let cur_rev = raw.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
                let cur_count = raw
                    .get("membersV2")
                    .and_then(Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                if group.version > cur_rev || cur_count != member_acis.len() {
                    if let Some(obj) = raw.as_object_mut() {
                        obj.insert("revision".into(), json!(group.version));
                        let members_v2: Vec<Value> = member_acis
                            .iter()
                            .zip(group.members.iter())
                            .map(|(aci, m)| {
                                json!({
                                    "aci": aci,
                                    "role": m.role,
                                    "joinedAtVersion": m.joined_at_version,
                                })
                            })
                            .collect();
                        obj.insert("membersV2".into(), Value::Array(members_v2));
                    }
                    let _ = db.upsert_conversation_raw(conversation_id, &raw);
                }
            }
        }

        Ok(GroupSendEndorsementState {
            group_id_b64,
            expiration: exp_secs,
            combined,
            members: member_map,
            secret_params,
            our_aci: our_aci_norm,
        })
    }

    /// Fetch and process prekey bundles over `UnauthenticatedChatConnection` using Sealed Sender
    /// authorization (`GroupSendFullToken` or `AccessKey`), avoiding authenticated rate-limit challenges.
    async fn fetch_and_process_prekeys_unauth(
        &self,
        creds: &AccountCredentials,
        auth: &SealedAuth,
        target_sid: ServiceId,
        device_spec: DeviceSpecifier,
    ) -> Result<PreKeyFetchOutcome, CoreError> {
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
                    let store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
                    let local_dev =
                        DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
                    let local_addr = ProtocolAddress::new(normalize_service_id(&creds.aci), local_dev);
                    let mut rng = rand::rng();
                    let rmw_lock = self.peer_session_lock(&sid_str);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    for bundle in bundles {
                        let Ok(dev_id) = bundle.device_id() else {
                            continue;
                        };
                        if sid_str.eq_ignore_ascii_case(&creds.aci) && u32::from(dev_id) == creds.device_id {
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
                                return Err(core_err(format!(
                                    "UntrustedIdentity: safety number changed for {} — verify identity before sending",
                                    id_addr.name()
                                )));
                            }
                            Err(e) => {
                                log::warn!(
                                    "unauth process_prekey_bundle failed for {sid_str}.{}: {e}",
                                    u32::from(dev_id)
                                );
                            }
                        }
                    }
                    return Ok(PreKeyFetchOutcome::Ok);
                }
                Err(RequestError::Other(GetPreKeysFailure::NotFound)) => {
                    if let DeviceSpecifier::Specific(dev) = device_spec
                        && let Ok(db) = self.db.lock()
                    {
                        let _ = db.delete_session(&creds.aci, &sid_str, u32::from(dev));
                    }
                    return Ok(PreKeyFetchOutcome::NotFound);
                }
                Err(RequestError::Other(GetPreKeysFailure::Unauthorized)) => {
                    return Ok(PreKeyFetchOutcome::Unauthorized);
                }
                Err(RequestError::Disconnected(_) | RequestError::Timeout) if attempt == 0 => {
                    self.reset_unauth_conn(&uconn).await;
                }
                Err(RequestError::RetryLater(rl)) => {
                    return Err(core_err(format!("RateLimited: get_pre_keys ({rl})")));
                }
                Err(e) => {
                    return Err(core_err(format!("unauth get_pre_keys({sid_str}): {e:?}")));
                }
            }
        }
        Err(core_err(format!("unauth get_pre_keys({sid_str}) failed after reconnect")))
    }

    async fn reconcile_mismatched_devices_unauth(
        &self,
        creds: &AccountCredentials,
        auth: &SealedAuth,
        target_sid: ServiceId,
        mm: &MismatchedDeviceError,
    ) -> Result<(), CoreError> {
        let sid_str = normalize_service_id(&target_sid.service_id_string());
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            for dev in mm.extra_devices.iter().chain(mm.stale_devices.iter()) {
                let _ = db.delete_session(&creds.aci, &sid_str, u32::from(*dev));
            }
        }
        for &dev in mm.missing_devices.iter().chain(mm.stale_devices.iter()) {
            match self
                .fetch_and_process_prekeys_unauth(creds, auth, target_sid, DeviceSpecifier::Specific(dev))
                .await
            {
                Ok(PreKeyFetchOutcome::Ok | PreKeyFetchOutcome::NotFound) => {}
                Ok(PreKeyFetchOutcome::Unauthorized) => {
                    if let Some(conn) = self.auth_conn.read().await.clone() {
                        let _ = self
                            .fetch_and_process_prekeys(&conn, creds, target_sid, &u32::from(dev).to_string())
                            .await;
                    }
                }
                Err(e) if is_untrusted_identity_err(&e) || is_rate_limit_err(&e) => return Err(e),
                Err(e) => log::warn!(
                    "unauth reconcile prekeys for {sid_str}.{} failed: {e}",
                    u32::from(dev)
                ),
            }
        }
        Ok(())
    }

    /// Send a single-recipient Sealed Sender message over `UnauthenticatedChatConnection`
    /// (`ALLOW_RATE_LIMIT_CHALLENGES = No`), used for SKDMs, 1:1 messages, and 2-member groups.
    #[allow(clippy::too_many_arguments)]
    async fn send_content_sealed_to_service_id(
        &self,
        creds: &AccountCredentials,
        target_sid_str: &str,
        content: &Content,
        timestamp: u64,
        online_only: bool,
        urgent: bool,
        sender_cert: &SenderCertificate,
        group_id_bytes: Option<&[u8]>,
        auth: SealedAuth,
    ) -> Result<SealedSendOutcome, CoreError> {
        let target_norm = normalize_service_id(target_sid_str);
        let send_lock = self.peer_send_lock(&target_norm);
        let _send_guard = send_lock.lock().await;

        let target_sid = ServiceId::parse_from_service_id_string(&target_norm)
            .ok_or_else(|| core_err(format!("invalid target ServiceId: {target_norm}")))?;
        let padded = pad_message(&content.encode_to_vec());
        let is_self = target_norm.eq_ignore_ascii_case(&creds.aci);
        let group_id_vec = group_id_bytes.map(|b| b.to_vec());

        for _attempt in 0..4 {
            let mut device_ids = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                db.device_ids_for_service_id(&creds.aci, &target_norm)
            };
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
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                device_ids = db.device_ids_for_service_id(&creds.aci, &target_norm);
                if is_self {
                    device_ids.retain(|&d| d != creds.device_id);
                }
            }
            if device_ids.is_empty() {
                return Ok(if is_self {
                    SealedSendOutcome::Sent
                } else {
                    SealedSendOutcome::Unregistered
                });
            }

            let (mut unsealed_msgs, failed_devs) =
                self.encrypt_for_devices_checked(creds, &target_norm, &device_ids, &padded, timestamp)?;
            if !failed_devs.is_empty() {
                let mut retry_devs = Vec::new();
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
                        Err(e) => log::warn!("unauth prekey refresh for {target_norm}.{dev_u32} failed: {e}"),
                    }
                }
                if !retry_devs.is_empty() {
                    let (retry_msgs, _) =
                        self.encrypt_for_devices_checked(creds, &target_norm, &retry_devs, &padded, timestamp)?;
                    unsealed_msgs.extend(retry_msgs);
                }
            }
            if unsealed_msgs.is_empty() {
                return Ok(if is_self {
                    SealedSendOutcome::Sent
                } else {
                    SealedSendOutcome::Unregistered
                });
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
                        ContentHint::Resendable,
                        group_id_vec.clone(),
                    )
                    .map_err(|e| core_err(format!("build USMC: {e}")))?;
                    let sealed = poll_ready_now(sealed_sender_encrypt_from_usmc(
                        &addr,
                        &usmc,
                        &store,
                        &mut rng,
                    ))
                    .map_err(|e| core_err(format!("sealed_sender_encrypt({target_norm}): {e}")))?;
                    out.push((msg.device_id, msg.registration_id, sealed));
                }
                out
            };

            let uconn = self.get_unauth_conn().await?;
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
                Ok(()) => return Ok(SealedSendOutcome::Sent),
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
                Err(RequestError::RetryLater(rl)) => {
                    return Err(core_err(format!("RateLimited: sealed send ({rl})")));
                }
                Err(err) => {
                    return Err(core_err(format!("sealed send_message error: {err:?}")));
                }
            }
        }

        Err(core_err(format!(
            "exceeded sealed device reconciliation retries for {target_norm}"
        )))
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
    ) -> Result<(), CoreError> {
        const SENDER_KEY_MAX_AGE_MS: u64 = 90 * 24 * 60 * 60 * 1000;
        const VALID_REG_ID_MASK: u32 = 0x3FFF;

        let master_key = decode_group_v2_master_key(initial_convo_raw)
            .ok_or_else(|| core_err("Group missing 32-byte Group v2 masterKey".into()))?;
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

        let sender_cert = self.get_sender_certificate(creds).await?;
        let mut endorsements = self
            .get_or_fetch_group_send_endorsements(creds, conversation_id, initial_convo_raw, false)
            .await?;
        let mut refreshed_endorsements = false;

        // Re-read convo_raw in case endorsement refresh updated `membersV2`.
        let convo_raw = self
            .db
            .lock()
            .ok()
            .and_then(|db| (!conversation_id.is_empty()).then(|| db.get_conversation_raw(conversation_id)).flatten())
            .unwrap_or_else(|| initial_convo_raw.clone());
        let recipients: Vec<String> = extract_recipients(&convo_raw, &creds.aci)
            .into_iter()
            .map(|s| normalize_service_id(&s))
            .collect();
        if recipients.is_empty() {
            return Ok(());
        }
        let recipient_set: HashSet<String> = recipients.iter().cloned().collect();
        let padded = pad_message(&content.encode_to_vec());

        let mut skipped_sids: HashSet<String> = HashSet::new();
        let mut fetched_empty_sids: HashSet<String> = HashSet::new();

        for _attempt in 0..8 {
            // 1. Load / initialize / expire / reset `senderKeyInfo` (matching Signal-Desktop).
            let mut sk_info = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                let existing = (!conversation_id.is_empty())
                    .then(|| db.load_sender_key_info(conversation_id))
                    .flatten();
                let mut info = match existing {
                    Some(i) if now_ms().saturating_sub(i.created_at_date) < SENDER_KEY_MAX_AGE_MS => i,
                    Some(old) => {
                        let _ = db.remove_sender_key(
                            &our_norm,
                            &our_norm,
                            creds.device_id,
                            &old.distribution_id,
                        );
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
                // If any previously distributed member left the group, rotate our Sender Key!
                // Ignore entries for our own ACI (Signal-Desktop may track linked self devices).
                let member_removed = info.member_devices.iter().any(|d| {
                    let norm = normalize_service_id(&d.service_id);
                    norm != our_norm && !recipient_set.contains(&norm)
                });
                // Also if our own SenderKeyRecord is missing from `senderKeys`, re-distribute.
                let missing_own_key = db
                    .load_sender_key(&our_norm, &our_norm, creds.device_id, &info.distribution_id)
                    .is_none();
                if member_removed || (missing_own_key && !info.member_devices.is_empty()) {
                    let _ = db.remove_sender_key(
                        &our_norm,
                        &our_norm,
                        creds.device_id,
                        &info.distribution_id,
                    );
                    info.created_at_date = now_ms();
                    info.member_devices.clear();
                }
                if !conversation_id.is_empty() {
                    let _ = db.save_sender_key_info(conversation_id, &info);
                }
                info
            };

            let dist_uuid = uuid::Uuid::parse_str(&sk_info.distribution_id)
                .unwrap_or_else(|_| uuid::Uuid::new_v4());
            sk_info.distribution_id = dist_uuid.to_string();

            // 2. Gather valid open sessions for all endorsed group members.
            let mut devices: Vec<(String, u32, u32, SessionRecord)> = Vec::new();
            let mut empty_sids: Vec<String> = Vec::new();
            {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                for sid in &recipients {
                    if skipped_sids.contains(sid) || !endorsements.has_member(sid) {
                        continue;
                    }
                    // Skip contacts whose previously verified safety number changed (verified == 2).
                    if db.load_identity_key(sid).is_some_and(|id| id.verified == 2) {
                        log::warn!("skipping group recipient {sid} with unverified safety number change");
                        skipped_sids.insert(sid.clone());
                        continue;
                    }
                    let has_identity = db.load_identity_key(sid).is_some();
                    let raw_sessions = db.load_all_sessions_for_service_id(&our_norm, sid);
                    let mut usable_for_sid = 0usize;
                    if has_identity {
                        for (dev_id, blob) in raw_sessions {
                            if let Ok(rec) = SessionRecord::deserialize(&blob)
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
                    }
                }
            }

            // 3. Fetch prekey bundles for members with no open sessions using unauthenticated
            //    per-member `GroupSendFullToken` (zero authenticated rate-limit cost).
            if !empty_sids.is_empty() {
                let mut fetched_any = false;
                for sid in empty_sids {
                    fetched_empty_sids.insert(sid.clone());
                    let Some(target_sid) = ServiceId::parse_from_service_id_string(&sid) else {
                        skipped_sids.insert(sid);
                        continue;
                    };
                    let Ok(member_tok) = endorsements.build_token(std::slice::from_ref(&sid)) else {
                        skipped_sids.insert(sid);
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
                        Ok(PreKeyFetchOutcome::Ok) => fetched_any = true,
                        Ok(PreKeyFetchOutcome::NotFound) => {
                            skipped_sids.insert(sid);
                        }
                        Ok(PreKeyFetchOutcome::Unauthorized) => {
                            if !refreshed_endorsements {
                                endorsements = self
                                    .get_or_fetch_group_send_endorsements(
                                        creds,
                                        conversation_id,
                                        &convo_raw,
                                        true,
                                    )
                                    .await?;
                                refreshed_endorsements = true;
                                fetched_empty_sids.remove(&sid);
                                fetched_any = true;
                                break;
                            }
                            skipped_sids.insert(sid);
                        }
                        Err(e) if is_rate_limit_err(&e) => return Err(e),
                        Err(e) => {
                            log::warn!("group unauth prekey fetch for {sid} failed: {e}");
                            skipped_sids.insert(sid);
                        }
                    }
                }
                if fetched_any {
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
            if ready_sids.is_empty() {
                return Err(core_err(
                    "No reachable Signal group members with valid sessions/endorsements".into(),
                ));
            }

            // 4. For 1-recipient groups (2-person group), use single-recipient Sealed Sender directly.
            if ready_sids.len() < 2 {
                let target_sid = &ready_sids[0];
                let member_tok = endorsements.build_token(std::slice::from_ref(target_sid))?;
                match self
                    .send_content_sealed_to_service_id(
                        creds,
                        target_sid,
                        content,
                        timestamp,
                        online_only,
                        urgent,
                        &sender_cert,
                        Some(&group_id_bytes),
                        SealedAuth::Group(member_tok),
                    )
                    .await?
                {
                    SealedSendOutcome::Sent | SealedSendOutcome::Unregistered => return Ok(()),
                    SealedSendOutcome::Unauthorized if !refreshed_endorsements => {
                        endorsements = self
                            .get_or_fetch_group_send_endorsements(
                                creds,
                                conversation_id,
                                &convo_raw,
                                true,
                            )
                            .await?;
                        refreshed_endorsements = true;
                        continue;
                    }
                    SealedSendOutcome::Unauthorized => {
                        return Err(core_err("Group send endorsement rejected by Signal server".into()));
                    }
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
                    "Group {group_id_b64}: distributing Sender Key (dist={dist_uuid}) via Sealed Sender to {} member(s)",
                    new_sids.len()
                );

                // Ensure our SenderKeyRecord exists and create SKDM under session lock.
                let skdm_bytes = {
                    let rmw_lock = self.peer_session_lock(&our_norm);
                    let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let mut store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
                    let mut rng = rand::rng();
                    let skdm = poll_ready_now(create_sender_key_distribution_message(
                        &local_addr,
                        dist_uuid,
                        &mut store,
                        &mut rng,
                    ))
                    .map_err(|e| core_err(format!("create SKDM: {e}")))?;
                    skdm.serialized().to_vec()
                };
                let skdm_content = Content {
                    sender_key_distribution_message: Some(skdm_bytes),
                    ..Default::default()
                };

                let mut need_endorsement_refresh = false;
                for target_sid in &new_sids {
                    let Ok(member_tok) = endorsements.build_token(std::slice::from_ref(target_sid)) else {
                        skipped_sids.insert(target_sid.clone());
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
                            &sender_cert,
                            Some(&group_id_bytes),
                            SealedAuth::Group(member_tok),
                        )
                        .await
                    {
                        Ok(SealedSendOutcome::Sent) => {
                            // Record all current devices of this member as having received our sender key.
                            let latest_devs: Vec<SenderKeyDevice> = {
                                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                                db.load_all_sessions_for_service_id(&our_norm, target_sid)
                                    .into_iter()
                                    .filter_map(|(dev_id, blob)| {
                                        let rec = SessionRecord::deserialize(&blob).ok()?;
                                        let reg_id = rec.remote_registration_id().ok()?;
                                        (reg_id > 0 && (reg_id & VALID_REG_ID_MASK) == reg_id).then_some(
                                            SenderKeyDevice {
                                                id: dev_id,
                                                service_id: target_sid.clone(),
                                                registration_id: reg_id,
                                            },
                                        )
                                    })
                                    .collect()
                            };
                            sk_info
                                .member_devices
                                .retain(|d| !d.service_id.eq_ignore_ascii_case(target_sid));
                            sk_info.member_devices.extend(latest_devs);
                        }
                        Ok(SealedSendOutcome::Unregistered) => {
                            skipped_sids.insert(target_sid.clone());
                        }
                        Ok(SealedSendOutcome::Unauthorized) => {
                            if !refreshed_endorsements {
                                need_endorsement_refresh = true;
                                break;
                            }
                            skipped_sids.insert(target_sid.clone());
                        }
                        Err(e) if is_rate_limit_err(&e) => return Err(e),
                        Err(e) => {
                            log::warn!("sealed SKDM to {target_sid} failed: {e}");
                            skipped_sids.insert(target_sid.clone());
                        }
                    }
                }
                if !conversation_id.is_empty()
                    && let Ok(db) = self.db.lock()
                {
                    let _ = db.save_sender_key_info(conversation_id, &sk_info);
                }
                if need_endorsement_refresh {
                    endorsements = self
                        .get_or_fetch_group_send_endorsements(
                            creds,
                            conversation_id,
                            &convo_raw,
                            true,
                        )
                        .await?;
                    refreshed_endorsements = true;
                }
                // Restart loop so multi-recipient send uses freshly reconciled device lists!
                continue;
            }

            // Prune any unlinked devices from `senderKeyInfo.member_devices` without resetting key.
            let prev_len = sk_info.member_devices.len();
            sk_info.member_devices.retain(|known| {
                devices.iter().any(|(sid, dev_id, reg_id, _)| {
                    known.id == *dev_id
                        && known.registration_id == *reg_id
                        && known.service_id.eq_ignore_ascii_case(sid)
                })
            });
            if sk_info.member_devices.len() != prev_len
                && !conversation_id.is_empty()
                && let Ok(db) = self.db.lock()
            {
                let _ = db.save_sender_key_info(conversation_id, &sk_info);
            }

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
                let mut store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
                let mut rng = rand::rng();
                let skm = poll_ready_now(group_encrypt(
                    &mut store,
                    &local_addr,
                    dist_uuid,
                    &padded,
                    &mut rng,
                ))
                .map_err(|e| core_err(format!("group_encrypt: {e}")))?;
                let usmc = UnidentifiedSenderMessageContent::new(
                    CiphertextMessageType::SenderKey,
                    sender_cert.clone(),
                    skm.serialized().to_vec(),
                    ContentHint::Resendable,
                    Some(group_id_bytes.clone()),
                )
                .map_err(|e| core_err(format!("build multi-recipient USMC: {e}")))?;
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
                .map_err(|e| core_err(format!("sealed_sender_multi_recipient_encrypt: {e}")))?
            };

            let full_token = endorsements.build_token(&unique_sids)?;
            let uconn = self.get_unauth_conn().await?;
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
                    if !resp.unregistered_ids.is_empty() {
                        log::debug!(
                            "Group {group_id_b64}: multi-recipient send succeeded ({} unregistered IDs skipped)",
                            resp.unregistered_ids.len()
                        );
                    }
                    return Ok(());
                }
                Err(RequestError::Other(MultiRecipientSendFailure::MismatchedDevices(entries))) => {
                    log::info!(
                        "Group {group_id_b64}: reconciling MismatchedDevices for {} account(s)",
                        entries.len()
                    );
                    for mm in &entries {
                        let sid_str = normalize_service_id(&mm.account.service_id_string());
                        // Drop stale devices from `senderKeyInfo.member_devices` so they receive our SKDM.
                        if !mm.stale_devices.is_empty() {
                            sk_info.member_devices.retain(|d| {
                                !(d.service_id.eq_ignore_ascii_case(&sid_str)
                                    && mm.stale_devices.iter().any(|sd| u32::from(*sd) == d.id))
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
                                if is_rate_limit_err(&e) {
                                    return Err(e);
                                }
                                log::warn!("reconcile group member {sid_str} failed: {e}");
                                skipped_sids.insert(sid_str);
                            }
                        } else {
                            skipped_sids.insert(sid_str);
                        }
                    }
                    if !conversation_id.is_empty()
                        && let Ok(db) = self.db.lock()
                    {
                        let _ = db.save_sender_key_info(conversation_id, &sk_info);
                    }
                    continue;
                }
                Err(RequestError::Other(MultiRecipientSendFailure::Unauthorized)) => {
                    if !refreshed_endorsements {
                        log::info!("Group {group_id_b64}: multi-recipient 401; refreshing Group Send Endorsements");
                        endorsements = self
                            .get_or_fetch_group_send_endorsements(
                                creds,
                                conversation_id,
                                &convo_raw,
                                true,
                            )
                            .await?;
                        refreshed_endorsements = true;
                        continue;
                    }
                    return Err(core_err(
                        "Signal rejected Group Send Endorsement (HTTP 401)".into(),
                    ));
                }
                Err(RequestError::Disconnected(_) | RequestError::Timeout) => {
                    self.reset_unauth_conn(&uconn).await;
                    continue;
                }
                Err(RequestError::RetryLater(rl)) => {
                    return Err(core_err(format!("RateLimited: group send ({rl})")));
                }
                Err(err) => {
                    return Err(core_err(format!("send_multi_recipient_message error: {err:?}")));
                }
            }
        }

        Err(core_err(
            "Group message exceeded multi-recipient reconciliation retries".into(),
        ))
    }

    /// Live read-only readiness probe for `--verify-core` (sends ZERO messages to any peer/group):
    /// exercises `UnauthenticatedChatConnection` (including listener init via `spawn_blocking`
    /// from `rt.block_on`), Sealed Sender `SenderCertificate`, daily zkgroup `AuthCredentialWithPni`,
    /// and Group v2 Send Endorsements + `GroupSendFullToken` construction.
    pub async fn probe_sealed_sender_and_groups(&self) -> Result<String, CoreError> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("not linked".into()))?;

        // 1. Live unauthenticated chat connection + harmless read-only RPC (`look_up_username_hash`).
        let dummy_hash = [0u8; 32];
        let uconn = self.get_unauth_conn().await?;
        uconn
            .as_typed(|c| Box::pin(async move { c.look_up_username_hash(&dummy_hash).await }))
            .await
            .map_err(|e| core_err(format!("unauth RPC probe failed: {e:?}")))?;

        // 2. Live/cached Sealed Sender delivery certificate.
        let _cert = self.get_sender_certificate(&creds).await?;

        // 3. Live/cached daily zkgroup auth credential.
        let server_pub_bytes = B64
            .decode(crate::call::group::PROD_SERVER_PUBLIC_PARAMS_B64)
            .map_err(|e| core_err(format!("Decode serverPublicParams: {e}")))?;
        let server_pub: zkgroup::ServerPublicParams = zkgroup::deserialize(&server_pub_bytes)
            .map_err(|_| core_err("Invalid Signal zkgroup serverPublicParams".into()))?;
        let _auth_cred = self.fetch_today_group_auth_credential(&creds, &server_pub).await?;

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
            let mut last_err = None;
            for (cid, raw) in candidate_groups {
                match self
                    .get_or_fetch_group_send_endorsements(&creds, &cid, &raw, false)
                    .await
                {
                    Ok(state) => {
                        let endorsed_others: Vec<String> = extract_recipients(&raw, &creds.aci)
                            .into_iter()
                            .map(|s| normalize_service_id(&s))
                            .filter(|s| state.has_member(s))
                            .collect();
                        if !endorsed_others.is_empty() {
                            let _tok = state.build_token(&endorsed_others)?;
                        }
                        endorsement_status = format!("ok({}m)", state.members.len());
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(core_err(format!("group send endorsements probe failed: {err}")));
            }
        }

        Ok(format!(
            "unauth=ok cert=ok group_auth=ok endorsements={endorsement_status}"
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
        let self_norm = normalize_service_id(&creds.aci);
        let send_lock = self.peer_send_lock(&self_norm);
        let _send_guard = send_lock.lock().await;

        let Some(conn) = self.auth_conn.read().await.clone() else {
            return Ok(());
        };
        let Some(self_sid) = ServiceId::parse_from_service_id_string(&self_norm) else {
            return Ok(());
        };
        let padded = pad_message(&content.encode_to_vec());

        for _attempt in 0..3 {
            let mut device_ids = {
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                db.device_ids_for_service_id(&creds.aci, &self_norm)
            };
            device_ids.retain(|&d| d != creds.device_id);
            if device_ids.is_empty() {
                let _ = self.fetch_and_process_prekeys(&conn, creds, self_sid, "*").await;
                let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
                device_ids = db.device_ids_for_service_id(&creds.aci, &self_norm);
                device_ids.retain(|&d| d != creds.device_id);
            }
            if device_ids.is_empty() {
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
                return Ok(());
            }
            let ts = Timestamp::from_epoch_millis(timestamp);
            let res = conn
                .as_typed(|c| Box::pin(async move { c.send_sync_message(ts, &messages, urgent).await }))
                .await;
            match res {
                Ok(()) => return Ok(()),
                Err(RequestError::Other(mm)) => {
                    self.reconcile_mismatched_devices(&conn, creds, self_sid, mm).await?;
                }
                Err(err) => return Err(core_err(format!("send_sync_message: {err:?}"))),
            }
        }
        Ok(())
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
                    log::warn!("message_encrypt failed for {target_norm}.{dev_u32}: {e}");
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
        let sid_str = target_sid.service_id_string();
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            for dev in mm.extra_devices.iter().chain(mm.stale_devices.iter()) {
                let _ = db.delete_session(&creds.aci, &sid_str, u32::from(*dev));
            }
        }
        for dev in mm.missing_devices.iter().chain(mm.stale_devices.iter()) {
            let dev_str = u32::from(*dev).to_string();
            match self.fetch_and_process_prekeys(conn, creds, target_sid, &dev_str).await {
                Ok(()) => {}
                Err(e) if is_untrusted_identity_err(&e) => return Err(e),
                Err(e) => log::warn!("reconcile prekeys for {sid_str}.{dev_str} failed: {e}"),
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
            .map_err(|e| core_err(format!("GET {path}: {e:?}")))?;
        if resp.status == http::StatusCode::NOT_FOUND {
            // Device was unlinked on the peer's account — prune our stale local session row
            // so future sends don't repeatedly hit 404.
            if let Ok(dev_id) = device_spec.parse::<u32>()
                && let Ok(db) = self.db.lock()
            {
                let _ = db.delete_session(&creds.aci, &sid_str, dev_id);
            }
            return Err(core_err(format!("GET {path} returned HTTP 404")));
        }
        if !resp.status.is_success() {
            return Err(core_err(format!("GET {path} returned HTTP {}", resp.status)));
        }
        let body = resp.body.unwrap_or_default();
        let parsed: PreKeyResp =
            serde_json::from_slice(&body).map_err(|e| core_err(format!("parse prekeys JSON: {e}")))?;

        let id_bytes = B64
            .decode(parsed.identity_key.trim())
            .map_err(|e| core_err(format!("decode identity_key: {e}")))?;
        let identity_key = IdentityKey::try_from(id_bytes.as_slice())
            .map_err(|e| core_err(format!("invalid identity_key: {e}")))?;

        let store = SignalDbStore::for_aci(Arc::clone(&self.db), creds).map_err(core_err)?;
        let local_dev = DeviceId::try_from(creds.device_id as u8).unwrap_or(DeviceId::new(1).unwrap());
        let local_addr = ProtocolAddress::new(normalize_service_id(&creds.aci), local_dev);
        let mut rng = rand::rng();

        let rmw_lock = self.peer_session_lock(&sid_str);
        let _rmw_guard = rmw_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                    return Err(core_err(format!(
                        "UntrustedIdentity: safety number changed for {} — verify identity before sending",
                        id_addr.name()
                    )));
                }
                Err(e) => {
                    log::warn!("process_prekey_bundle failed for {sid_str}.{}: {e}", dev.device_id);
                }
            }
        }
        Ok(())
    }

    // =========================================================================
    // Signal CDN2/CDN3 Attachment Download & Upload
    // =========================================================================

    /// Download and decrypt an arbitrary Signal `AttachmentPointer` (e.g. `SyncMessage::Contacts` blob).
    pub async fn download_attachment_pointer(
        &self,
        ptr: &AttachmentPointer,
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
        let base_url = match ptr.cdn_number.unwrap_or(2) {
            0 => "https://cdn.signal.org",
            3 => "https://cdn3.signal.org",
            _ => "https://cdn2.signal.org",
        };
        let encoded_key = url_encode_simple(&cdn_key);
        let url = format!("{base_url}/attachments/{encoded_key}");
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| core_err(format!("CDN pointer download failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(core_err(format!("CDN pointer download HTTP {}", resp.status())));
        }
        let ct = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("read CDN pointer body: {e}")))?;
        let expected_size = ptr.size.filter(|&s| s > 0).map(|s| s as usize);
        decrypt_attachment_v2(&ct, keys, digest, expected_size)
            .map_err(|e| core_err(format!("decrypt CDN pointer: {e}")))
    }

    pub async fn download_attachment(&self, rec: &AttachmentRecord) -> Result<Vec<u8>, CoreError> {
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
            .map_err(|e| core_err(format!("CDN download failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(core_err(format!("CDN download HTTP {}", resp.status())));
        }
        let ct = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("read CDN body: {e}")))?;
        let expected_size = (rec.size > 0).then_some(rec.size as usize);
        let plain = decrypt_attachment_v2(&ct, &keys, digest.as_deref(), expected_size)
            .map_err(|e| core_err(format!("decrypt CDN attachment: {e}")))?;

        // Persist encrypted copy locally in attachments.noindex/ so future opens are instant.
        if let Ok(db) = self.db.lock() {
            let att_root = db.profile_dir().join("attachments.noindex");
            if let Ok((rel, local_key, pt_hash)) = write_local_attachment(&att_root, &plain) {
                let _ = db.update_attachment_local(
                    &rec.message_id,
                    rec.index,
                    rec.order_in_message,
                    &rel,
                    &local_key,
                    &pt_hash,
                    plain.len() as u64,
                );
                if let Ok(Some(updated)) = db.get_message_by_id(&rec.message_id) {
                    (self.on_event)(CoreEvent::MessageUpdated(updated));
                }
            }
        }
        Ok(plain)
    }

    async fn upload_attachment_to_cdn(&self, ciphertext: &[u8]) -> Result<(u32, String), CoreError> {
        let conn = self
            .auth_conn
            .read()
            .await
            .clone()
            .ok_or_else(|| core_err("Not connected to Signal".into()))?;
        let upload_size = ciphertext.len() as u64;
        let form = conn
            .as_typed(|c| Box::pin(async move { c.get_upload_form(upload_size).await }))
            .await
            .map_err(|e| core_err(format!("get_upload_form: {e:?}")))?;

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
                .map_err(|e| core_err(format!("CDN3 TUS POST failed: {e}")))?;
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
                .map_err(|e| core_err(format!("invalid CDN3 Location URL: {e}")))?;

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
                .map_err(|e| core_err(format!("CDN3 TUS PATCH failed: {e}")))?;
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
                .map_err(|e| core_err(format!("CDN2 upload init POST failed: {e}")))?;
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
                .map_err(|e| core_err(format!("invalid CDN2 Location URL: {e}")))?;

            let put_resp = self
                .http
                .put(put_url)
                .header("Content-Type", "application/octet-stream")
                .body(ciphertext.to_vec())
                .send()
                .await
                .map_err(|e| core_err(format!("CDN2 upload PUT failed: {e}")))?;
            if !put_resp.status().is_success() {
                return Err(core_err(format!("CDN2 upload PUT HTTP {}", put_resp.status())));
            }
        }
        Ok((form.cdn, form.key))
    }

    // =========================================================================
    // QR Device Linking (ProvisioningChatConnection)
    // =========================================================================

    pub fn start_qr_linking(self: &Arc<Self>, rt: &tokio::runtime::Handle) -> WireLinkingState {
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
                            match this.finish_standalone_linking(&prov_state, &env_bytes).await {
                                Ok(()) => {
                                    (this.on_event)(CoreEvent::LinkingState(WireLinkingState {
                                        step: "Done".into(),
                                        qr_code_uri: None,
                                        error: None,
                                    }));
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
    ) -> Result<(), CoreError> {
        use crate::provisioning;

        let emit_step = |step: &str| {
            (self.on_event)(CoreEvent::LinkingState(WireLinkingState {
                step: step.into(),
                qr_code_uri: None,
                error: None,
            }));
        };

        emit_step("Decrypting device provisioning envelope…");
        let prov = provisioning::decrypt_and_parse_provision_envelope(prov_state, env_bytes)?;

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
        let resp = self
            .http
            .put("https://chat.signal.org/v1/devices/link")
            .basic_auth(&prov.aci, Some(&new_password))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(req_bytes)
            .send()
            .await
            .map_err(|e| core_err(format!("PUT /v1/devices/link failed: {e}")))?;

        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| core_err(format!("Read link response failed: {e}")))?;
        if !status.is_success() {
            let snippet = String::from_utf8_lossy(&body_bytes);
            return Err(core_err(format!(
                "Signal rejected device link (HTTP {}): {}",
                status.as_u16(),
                snippet.chars().take(240).collect::<String>()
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

        emit_step("Saving encrypted account keys to SQLCipher…");
        {
            let db = self.db.lock().map_err(|_| core_err("db poisoned".into()))?;
            provisioning::persist_linked_account(&db, &creds, &aci_keys, pni_keys.as_ref())?;
            if let Ok(convos) = db.list_conversations() {
                (self.on_event)(CoreEvent::ConversationsUpdated(convos));
            }
        }

        // Hold prekey_upload_lock across credential activation + initial prekey upload so
        // start_receive_loop's connect hook cannot race with a duplicate 100-key upload!
        let _prekey_guard = self.prekey_upload_lock.lock().await;
        *self.creds.write().await = Some(creds.clone());
        self.creds_notify.notify_waiters();

        emit_step("Connecting and uploading one-time prekeys…");
        let mut live_conn = None;
        for _ in 0..75 {
            if let Some(c) = self.auth_conn.read().await.clone() {
                live_conn = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Some(auth_conn) = live_conn {
            let mut uploaded_any = false;
            match provisioning::upload_one_time_prekeys(
                &auth_conn,
                libsignal_core::ServiceIdKind::Aci,
                &aci_keys,
            )
            .await
            {
                Ok(()) => uploaded_any = true,
                Err(e) => {
                    log::warn!("ACI one-time prekey upload after link failed (will retry later): {e}");
                }
            }
            if let Some(pk) = pni_keys.as_ref() {
                match provisioning::upload_one_time_prekeys(
                    &auth_conn,
                    libsignal_core::ServiceIdKind::Pni,
                    pk,
                )
                .await
                {
                    Ok(()) => uploaded_any = true,
                    Err(e) => {
                        log::warn!("PNI one-time prekey upload after link failed: {e}");
                    }
                }
            }
            if uploaded_any && let Ok(mut last) = self.last_prekey_upload.lock() {
                *last = Some(Instant::now());
            }
            drop(_prekey_guard);

            // Ask primary device to sync contacts, blocked list, and configuration.
            emit_step("Requesting initial sync from primary device…");
            let now = now_ms();
            for req_type in [
                signalservice::sync_message::request::Type::Contacts as i32,
                signalservice::sync_message::request::Type::Blocked as i32,
                signalservice::sync_message::request::Type::Configuration as i32,
            ] {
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
                if let Err(e) = self.send_sync_content(&creds, &content, now).await {
                    log::warn!("initial sync request {req_type} failed: {e}");
                }
            }
        } else {
            log::warn!("authenticated Signal WebSocket did not come up within 15s after link");
        }

        Ok(())
    }

    pub fn cancel_qr_linking(&self) {
        if let Ok(mut g) = self.link_cancel_tx.lock()
            && let Some(tx) = g.take()
        {
            let _ = tx.send(true);
        }
    }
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

enum SealedAuth {
    AccessKey([u8; zkgroup::ACCESS_KEY_LEN]),
    Group(zkgroup::groups::GroupSendFullToken),
}

impl SealedAuth {
    fn to_user_based(&self) -> UserBasedAuthorization {
        match self {
            Self::AccessKey(ak) => UserBasedAuthorization::AccessKey(*ak),
            Self::Group(tok) => UserBasedAuthorization::Group(tok.clone()),
        }
    }
}

enum PreKeyFetchOutcome {
    Ok,
    NotFound,
    Unauthorized,
}

enum SealedSendOutcome {
    Sent,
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

    pub(crate) fn from_stored(
        stored: crate::db::StoredGroupEndorsements,
        secret_params: zkgroup::groups::GroupSecretParams,
        our_aci: String,
    ) -> Result<Self, CoreError> {
        let combined: zkgroup::groups::GroupSendEndorsement =
            zkgroup::deserialize(&stored.combined_endorsement)
                .map_err(|_| core_err("invalid cached combined group send endorsement".into()))?;
        let mut members = HashMap::with_capacity(stored.member_endorsements.len());
        for (aci, bytes) in stored.member_endorsements {
            let end: zkgroup::groups::GroupSendEndorsement = zkgroup::deserialize(&bytes)
                .map_err(|_| core_err("invalid cached member group send endorsement".into()))?;
            members.insert(normalize_service_id(&aci), end);
        }
        Ok(Self {
            group_id_b64: stored.group_id,
            expiration: stored.expiration,
            combined,
            members,
            secret_params,
            our_aci: normalize_service_id(&our_aci),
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
            return Err(core_err("cannot build GroupSendFullToken for empty recipient set".into()));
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

fn load_cached_sender_cert(
    db: &SignalDb,
    now_millis: u64,
    buffer_ms: u64,
) -> Option<SenderCertificate> {
    let val = db.get_item("senderCertificateNoE164")?;
    let bytes = val
        .get("serialized")
        .and_then(decode_bytes_value)
        .or_else(|| decode_bytes_value(&val))?;
    let cert = SenderCertificate::deserialize(&bytes).ok()?;
    let exp = cert.expiration().ok()?.epoch_millis();
    if exp > now_millis.saturating_add(buffer_ms) {
        Some(cert)
    } else {
        None
    }
}

fn decode_group_v2_master_key(convo_raw: &Value) -> Option<[u8; 32]> {
    let mk_val = convo_raw.get("masterKey")?;
    let bytes = decode_bytes_value(mk_val)
        .or_else(|| mk_val.as_str().and_then(|s| hex::decode(s.trim()).ok()))?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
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
        let tok_all = state.build_token(&aci_strs[1..]).expect("token all");
        tok_all
            .verify(acis[1..].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies all-member token");

        // 2. Single member (SKDM / prekey fetch path)
        let tok_one = state.build_token(&aci_strs[2..3]).expect("token one");
        tok_one
            .verify([ServiceId::from(acis[2])], now_ts, &derived_kp)
            .expect("server verifies single-member token");

        // 3. Majority subset (subtraction strategy: 3 of 4 others)
        let tok_sub = state.build_token(&aci_strs[1..4]).expect("token subtract");
        tok_sub
            .verify(acis[1..4].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies subtracted subset token");

        // 4. Minority subset (combine strategy: 2 of 4 others)
        let tok_comb = state.build_token(&aci_strs[1..3]).expect("token combine");
        tok_comb
            .verify(acis[1..3].iter().copied().map(ServiceId::from), now_ts, &derived_kp)
            .expect("server verifies combined subset token");

        // 5. Rate-limit error classification
        assert!(is_rate_limit_err(&core_err("RateLimitChallenge: retry later".into())));
        assert!(is_rate_limit_err(&core_err("RateLimited: 429".into())));
        assert!(!is_rate_limit_err(&core_err("UntrustedIdentity: changed".into())));
    }
}
