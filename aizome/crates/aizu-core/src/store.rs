//! Implements all six `libsignal_protocol` storage traits directly over
//! Signal-Desktop's SQLCipher database (`SignalDb`), plus Signal safety number
//! (`Fingerprint`) computation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aizu_protocol::WireMessage;
use async_trait::async_trait;
use libsignal_core::ServiceId;
use libsignal_protocol::{
    Direction, Fingerprint, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId,
    PreKeyRecord, PreKeyStore, PrivateKey, ProtocolAddress, ProtocolStore, PublicKey,
    SenderKeyRecord, SenderKeyStore, SessionRecord, SessionStore, SignalProtocolError,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use uuid::Uuid;

use crate::db::{AccountCredentials, SignalDb, normalize_service_id};

#[derive(Clone)]
enum DbHandle<'a> {
    Locked(Arc<Mutex<SignalDb>>),
    Borrowed(&'a SignalDb),
}

/// Signal Protocol store bound to one local service ID (ACI or PNI) backed by either a shared
/// `Arc<Mutex<SignalDb>>` or a borrowed `&'a SignalDb` (for atomic SQLite savepoint transactions).
#[derive(Clone)]
pub struct SignalDbStoreRef<'a> {
    db: DbHandle<'a>,
    our_service_id: String,
    our_aci: String,
    our_aci_pub: Vec<u8>,
    our_pni: Option<String>,
    our_pni_pub: Option<Vec<u8>>,
    our_device_id: u32,
    our_aci_reg_id: u32,
    identity_pair: IdentityKeyPair,
    registration_id: u32,
    /// Set to `true` whenever a SQLite / DB storage failure occurred during a store trait call so
    /// the receive path distinguishes transient storage errors (defer ACK) from invalid ciphertext!
    storage_error: Arc<AtomicBool>,
    /// Collects `keychange` timeline rows created inside `save_identity` so callers can emit
    /// `CoreEvent::MessageAdded` after the atomic receive savepoint commits!
    keychange_events: Arc<Mutex<Vec<WireMessage>>>,
}

/// Owned `'static` Signal Protocol store backed by `Arc<Mutex<SignalDb>>`.
pub type SignalDbStore = SignalDbStoreRef<'static>;

impl SignalDbStoreRef<'static> {
    pub fn for_aci(db: Arc<Mutex<SignalDb>>, creds: &AccountCredentials) -> Result<Self, String> {
        Self::build(
            DbHandle::Locked(db),
            &creds.aci,
            &creds.aci_identity_pub,
            &creds.aci_identity_priv,
            creds.aci_registration_id,
            creds,
        )
    }

    pub fn for_pni(db: Arc<Mutex<SignalDb>>, creds: &AccountCredentials) -> Option<Result<Self, String>> {
        let pni = creds.pni.as_ref()?;
        let pub_bytes = creds.pni_identity_pub.as_ref()?;
        let priv_bytes = creds.pni_identity_priv.as_ref()?;
        let reg_id = creds.pni_registration_id?;
        Some(Self::build(
            DbHandle::Locked(db),
            pni,
            pub_bytes,
            priv_bytes,
            reg_id,
            creds,
        ))
    }
}

impl<'a> SignalDbStoreRef<'a> {
    pub fn for_aci_borrowed(db: &'a SignalDb, creds: &AccountCredentials) -> Result<Self, String> {
        Self::build(
            DbHandle::Borrowed(db),
            &creds.aci,
            &creds.aci_identity_pub,
            &creds.aci_identity_priv,
            creds.aci_registration_id,
            creds,
        )
    }

    pub fn for_pni_borrowed(db: &'a SignalDb, creds: &AccountCredentials) -> Option<Result<Self, String>> {
        let pni = creds.pni.as_ref()?;
        let pub_bytes = creds.pni_identity_pub.as_ref()?;
        let priv_bytes = creds.pni_identity_priv.as_ref()?;
        let reg_id = creds.pni_registration_id?;
        Some(Self::build(
            DbHandle::Borrowed(db),
            pni,
            pub_bytes,
            priv_bytes,
            reg_id,
            creds,
        ))
    }

    fn build(
        db: DbHandle<'a>,
        service_id: &str,
        pub_bytes: &[u8],
        priv_bytes: &[u8],
        registration_id: u32,
        creds: &AccountCredentials,
    ) -> Result<Self, String> {
        let pub_key = PublicKey::deserialize(pub_bytes)
            .map_err(|e| format!("deserialize identity public key: {e}"))?;
        let priv_key = PrivateKey::deserialize(priv_bytes)
            .map_err(|e| format!("deserialize identity private key: {e}"))?;
        let aci_pub_ser = PublicKey::deserialize(&creds.aci_identity_pub)
            .map(|k| IdentityKey::new(k).serialize().to_vec())
            .unwrap_or_else(|_| creds.aci_identity_pub.clone());
        let pni_pub_ser = creds.pni_identity_pub.as_deref().map(|b| {
            PublicKey::deserialize(b)
                .map(|k| IdentityKey::new(k).serialize().to_vec())
                .unwrap_or_else(|_| b.to_vec())
        });
        Ok(Self {
            db,
            our_service_id: normalize_service_id(service_id),
            our_aci: normalize_service_id(&creds.aci),
            our_aci_pub: aci_pub_ser,
            our_pni: creds.pni.as_deref().map(normalize_service_id),
            our_pni_pub: pni_pub_ser,
            our_device_id: creds.device_id,
            our_aci_reg_id: creds.aci_registration_id,
            identity_pair: IdentityKeyPair::new(IdentityKey::new(pub_key), priv_key),
            registration_id,
            storage_error: Arc::new(AtomicBool::new(false)),
            keychange_events: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Verify whether `remote_name` refers to EITHER our own ACI or our own PNI (matching Desktop
    /// `isOurServiceId` in `SignalProtocolStore.preload.ts:1941-1957`), returning `Some(true)` if
    /// `candidate_serialized` matches our true local keypair or `Some(false)` on a spoofed key!
    fn check_our_identity_key(&self, remote_name: &str, candidate_serialized: &[u8]) -> Option<bool> {
        let norm = normalize_service_id(remote_name);
        if norm.eq_ignore_ascii_case(&self.our_aci) {
            return Some(self.our_aci_pub.as_slice() == candidate_serialized);
        }
        if let Some(ref pni) = self.our_pni
            && norm.eq_ignore_ascii_case(pni)
        {
            return Some(self.our_pni_pub.as_deref() == Some(candidate_serialized));
        }
        if norm.eq_ignore_ascii_case(&self.our_service_id) {
            return Some(self.identity_pair.identity_key().serialize().as_ref() == candidate_serialized);
        }
        None
    }

    pub fn had_storage_error(&self) -> bool {
        self.storage_error.load(Ordering::Acquire)
    }

    pub fn take_keychange_events(&self) -> Vec<WireMessage> {
        self.keychange_events
            .lock()
            .ok()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default()
    }

    fn note_storage_error(&self, op: &'static str, err: impl std::fmt::Display) -> SignalProtocolError {
        self.storage_error.store(true, Ordering::Release);
        SignalProtocolError::InvalidState(op, err.to_string())
    }

    fn with_db<T>(
        &self,
        f: impl FnOnce(&SignalDb) -> Result<T, SignalProtocolError>,
    ) -> Result<T, SignalProtocolError> {
        let check_owner = |db: &SignalDb| -> Result<(), SignalProtocolError> {
            if db
                .our_aci()
                .is_some_and(|active| !active.eq_ignore_ascii_case(&self.our_aci))
            {
                return Err(SignalProtocolError::InvalidState(
                    "SignalDbStore",
                    "active account switched".into(),
                ));
            }
            // Also detect same-account relinks (new `deviceId` or `registrationId`) so a late
            // send/prekey fetch carrying stale device credentials NEVER writes sessions!
            let (cur_dev, cur_reg) = db.our_device_and_reg_id();
            if cur_dev.is_some_and(|d| d != self.our_device_id)
                || cur_reg.is_some_and(|r| r != self.our_aci_reg_id)
            {
                return Err(SignalProtocolError::InvalidState(
                    "SignalDbStore",
                    "active device registration changed".into(),
                ));
            }
            Ok(())
        };
        match &self.db {
            DbHandle::Locked(arc) => {
                let guard = arc
                    .lock()
                    .map_err(|_| self.note_storage_error("db", "mutex poisoned"))?;
                check_owner(&guard)?;
                f(&guard)
            }
            DbHandle::Borrowed(db) => {
                check_owner(db)?;
                f(db)
            }
        }
    }

    /// Compute Signal's official 60-digit safety number (`Fingerprint`, v2 ACI-based).
    pub fn compute_safety_number(
        &self,
        local_service_id: &ServiceId,
        remote_service_id: &ServiceId,
        remote_identity_bytes: &[u8],
    ) -> Result<(String, Vec<u8>), String> {
        let remote_pub = PublicKey::deserialize(remote_identity_bytes)
            .map_err(|e| format!("invalid remote identity key: {e}"))?;
        let remote_id_key = IdentityKey::new(remote_pub);
        let fp = Fingerprint::new(
            2,
            5200,
            &local_service_id.service_id_binary(),
            self.identity_pair.identity_key(),
            &remote_service_id.service_id_binary(),
            &remote_id_key,
        )
        .map_err(|e| format!("fingerprint computation failed: {e}"))?;
        let display = fp.display_string().map_err(|e| e.to_string())?;
        let scannable = fp.scannable.serialize().map_err(|e| e.to_string())?;
        Ok((display, scannable))
    }
}

#[async_trait(?Send)]
impl<'a> IdentityKeyStore for SignalDbStoreRef<'a> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        Ok(self.identity_pair)
    }

    async fn get_local_registration_id(&self) -> Result<u32, SignalProtocolError> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange, SignalProtocolError> {
        let serialized = identity.serialize();
        if let Some(matches_ours) = self.check_our_identity_key(address.name(), serialized.as_ref()) {
            if !matches_ours {
                log::warn!("save_identity: ignoring conflicting identity key for local ACI/PNI");
                return Ok(IdentityChange::NewOrUnchanged);
            }
        }
        self.with_db(|db| {
            let replaced = db
                .save_identity_key(address.name(), &serialized)
                .map_err(|e| self.note_storage_error("save_identity", e))?;
            if replaced {
                let created = db.record_identity_key_change(
                    &self.our_service_id,
                    address.name(),
                    u32::from(address.device_id()),
                );
                if !created.is_empty()
                    && let Ok(mut buf) = self.keychange_events.lock()
                {
                    buf.extend(created);
                }
            }
            Ok(IdentityChange::from_changed(replaced))
        })
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool, SignalProtocolError> {
        const NONBLOCKING_APPROVAL_WINDOW_MS: u64 = 5_000;

        // Match Signal-Desktop `SignalProtocolStore.isTrustedIdentity` (:1941-1957):
        // ALWAYS verify BOTH our own ACI AND our own PNI identity keys in BOTH Receiving and
        // Sending directions (even inside a PNI store!), so a spoofed self-originated session
        // delivered to our PNI can NEVER forge SyncMessages or poison our ACI identity row!
        if let Some(matches_ours) = self.check_our_identity_key(address.name(), identity.serialize().as_ref()) {
            return Ok(matches_ours);
        }

        if direction == Direction::Receiving {
            // Signal clients always accept incoming peer identity keys (TOFU / key change notice).
            return Ok(true);
        }

        self.with_db(|db| match db.try_load_identity_key(address.name()) {
            Err(e) => Err(self.note_storage_error("is_trusted_identity(load_identity_key)", e)),
            Ok(None) => {
                // Match Signal-Desktop `SignalProtocolStore.isTrustedForSending` (:1979-1995):
                // When a contact's PNI changes without an identity row, Desktop stores the prior
                // key in `conversation.previousIdentityKey` and rejects mismatches!
                match db.try_load_conversation_previous_identity_key(address.name()) {
                    Err(e) => Err(self.note_storage_error("is_trusted_identity(previousIdentityKey)", e)),
                    Ok(Some(prev_key)) if prev_key.as_slice() != identity.serialize().as_ref() => {
                        Ok(false)
                    }
                    Ok(_) => Ok(true),
                }
            }
            Ok(Some(existing)) => {
                // Match Signal-Desktop `SignalProtocolStore.isTrustedForSending` (:2009-2022):
                // 1. Always reject candidate key mismatches regardless of `verified` state.
                if existing.public_key.as_slice() != identity.serialize().as_ref() {
                    return Ok(false);
                }
                // 2. Reject explicitly UNVERIFIED (verified == 2) until the user approves.
                if existing.verified == 2 {
                    return Ok(false);
                }
                // 3. Enforce 5-second non-blocking approval window after a genuine key replacement.
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                if !existing.first_use
                    && !existing.nonblocking_approval
                    && existing.timestamp > 0
                    && now_ms.saturating_sub(existing.timestamp as u64) < NONBLOCKING_APPROVAL_WINDOW_MS
                {
                    return Ok(false);
                }
                Ok(true)
            }
        })
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, SignalProtocolError> {
        self.with_db(|db| {
            let Some(row) = db
                .try_load_identity_key(address.name())
                .map_err(|e| self.note_storage_error("get_identity", e))?
            else {
                return Ok(None);
            };
            let pub_key = PublicKey::deserialize(&row.public_key)
                .map_err(|e| self.note_storage_error("get_identity(deserialize)", e))?;
            Ok(Some(IdentityKey::new(pub_key)))
        })
    }
}

#[async_trait(?Send)]
impl<'a> SessionStore for SignalDbStoreRef<'a> {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        self.with_db(|db| {
            let Some(blob) = db
                .try_load_session(&self.our_service_id, address.name(), u32::from(address.device_id()))
                .map_err(|e| self.note_storage_error("load_session", e))?
            else {
                return Ok(None);
            };
            let rec = SessionRecord::deserialize(&blob)
                .map_err(|e| self.note_storage_error("load_session(deserialize)", e))?;
            Ok(Some(rec))
        })
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        let blob = record.serialize()?;
        self.with_db(|db| {
            db.store_session(&self.our_service_id, address.name(), u32::from(address.device_id()), &blob)
                .map_err(|e| self.note_storage_error("store_session", e))?;
            Ok(())
        })
    }
}

#[async_trait(?Send)]
impl<'a> PreKeyStore for SignalDbStoreRef<'a> {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        self.with_db(|db| {
            let (pub_b, priv_b) = db
                .try_load_pre_key(&self.our_service_id, u32::from(prekey_id))
                .map_err(|e| self.note_storage_error("get_pre_key", e))?
                .ok_or(SignalProtocolError::InvalidPreKeyId)?;
            let pub_k = PublicKey::deserialize(&pub_b)
                .map_err(|e| self.note_storage_error("get_pre_key(pub)", e))?;
            let priv_k = PrivateKey::deserialize(&priv_b)
                .map_err(|e| self.note_storage_error("get_pre_key(priv)", e))?;
            let kp = KeyPair::new(pub_k, priv_k);
            Ok(PreKeyRecord::new(prekey_id, &kp))
        })
    }

    async fn save_pre_key(
        &mut self,
        prekey_id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let pub_b = record.public_key()?.serialize();
        let priv_b = record.private_key()?.serialize();
        self.with_db(|db| {
            db.save_pre_key(&self.our_service_id, u32::from(prekey_id), &pub_b, &priv_b)
                .map_err(|e| self.note_storage_error("save_pre_key", e))?;
            Ok(())
        })
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<(), SignalProtocolError> {
        self.with_db(|db| {
            db.remove_pre_key(&self.our_service_id, u32::from(prekey_id))
                .map_err(|e| self.note_storage_error("remove_pre_key", e))?;
            Ok(())
        })
    }
}

#[async_trait(?Send)]
impl<'a> SignedPreKeyStore for SignalDbStoreRef<'a> {
    async fn get_signed_pre_key(
        &self,
        signed_prekey_id: SignedPreKeyId,
    ) -> Result<SignedPreKeyRecord, SignalProtocolError> {
        self.with_db(|db| {
            let (created_at, pub_b, priv_b, sig) = db
                .try_load_signed_pre_key(&self.our_service_id, u32::from(signed_prekey_id))
                .map_err(|e| self.note_storage_error("get_signed_pre_key", e))?
                .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
            let pub_k = PublicKey::deserialize(&pub_b)
                .map_err(|e| self.note_storage_error("get_signed_pre_key(pub)", e))?;
            let priv_k = PrivateKey::deserialize(&priv_b)
                .map_err(|e| self.note_storage_error("get_signed_pre_key(priv)", e))?;
            let kp = KeyPair::new(pub_k, priv_k);
            Ok(SignedPreKeyRecord::new(
                signed_prekey_id,
                Timestamp::from_epoch_millis(created_at),
                &kp,
                &sig,
            ))
        })
    }

    async fn save_signed_pre_key(
        &mut self,
        signed_prekey_id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let pub_b = record.public_key()?.serialize();
        let priv_b = record.private_key()?.serialize();
        let sig = record.signature()?;
        let ts = record.timestamp()?.epoch_millis();
        self.with_db(|db| {
            db.save_signed_pre_key(&self.our_service_id, u32::from(signed_prekey_id), ts, &pub_b, &priv_b, &sig)
                .map_err(|e| self.note_storage_error("save_signed_pre_key", e))?;
            Ok(())
        })
    }
}

#[async_trait(?Send)]
impl<'a> KyberPreKeyStore for SignalDbStoreRef<'a> {
    async fn get_kyber_pre_key(
        &self,
        kyber_prekey_id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        self.with_db(|db| {
            let (serialized, _) = db
                .try_load_kyber_pre_key(&self.our_service_id, u32::from(kyber_prekey_id))
                .map_err(|e| self.note_storage_error("get_kyber_pre_key", e))?
                .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
            KyberPreKeyRecord::deserialize(&serialized)
                .map_err(|e| self.note_storage_error("get_kyber_pre_key(deserialize)", e))
        })
    }

    async fn save_kyber_pre_key(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let serialized = record.serialize()?;
        self.with_db(|db| {
            db.save_kyber_pre_key(&self.our_service_id, u32::from(kyber_prekey_id), &serialized, false)
                .map_err(|e| self.note_storage_error("save_kyber_pre_key", e))?;
            Ok(())
        })
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        self.with_db(|db| {
            db.mark_kyber_pre_key_used(
                &self.our_service_id,
                u32::from(kyber_prekey_id),
                u32::from(ec_prekey_id),
                &base_key.serialize(),
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE constraint") {
                    // Genuine Kyber replay rejection (NOT a transient SQLite failure).
                    SignalProtocolError::InvalidState("mark_kyber_pre_key_used", msg)
                } else {
                    self.note_storage_error("mark_kyber_pre_key_used", msg)
                }
            })?;
            Ok(())
        })
    }
}

#[async_trait(?Send)]
impl<'a> SenderKeyStore for SignalDbStoreRef<'a> {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let data = record.serialize()?;
        self.with_db(|db| {
            db.store_sender_key(
                &self.our_service_id,
                sender.name(),
                u32::from(sender.device_id()),
                &distribution_id.to_string(),
                &data,
            )
            .map_err(|e| self.note_storage_error("store_sender_key", e))?;
            Ok(())
        })
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>, SignalProtocolError> {
        self.with_db(|db| {
            let Some(data) = db
                .try_load_sender_key(
                    &self.our_service_id,
                    sender.name(),
                    u32::from(sender.device_id()),
                    &distribution_id.to_string(),
                )
                .map_err(|e| self.note_storage_error("load_sender_key", e))?
            else {
                return Ok(None);
            };
            let rec = SenderKeyRecord::deserialize(&data)
                .map_err(|e| self.note_storage_error("load_sender_key(deserialize)", e))?;
            Ok(Some(rec))
        })
    }
}

impl<'a> ProtocolStore for SignalDbStoreRef<'a> {}

#[cfg(test)]
mod tests {
    use super::*;
    use aizu_keyring::os_crypt::SecretHexKey;
    use libsignal_core::DeviceId;

    #[tokio::test]
    async fn is_trusted_identity_rejects_unverified_key_change_on_send() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hex_key = SecretHexKey::parse("34".repeat(32)).expect("hex key");
        let db = Arc::new(Mutex::new(SignalDb::open(dir.path(), &hex_key).expect("open db")));

        let local_pair = IdentityKeyPair::generate(&mut rand::rng());
        let peer_k1 = IdentityKeyPair::generate(&mut rand::rng());
        let peer_k2 = IdentityKeyPair::generate(&mut rand::rng());
        let peer_sid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let our_sid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let addr = ProtocolAddress::new(peer_sid.to_owned(), DeviceId::new(1).unwrap());
        let our_addr = ProtocolAddress::new(our_sid.to_owned(), DeviceId::new(1).unwrap());

        let our_pni = "PNI:cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let our_pni_pair = IdentityKeyPair::generate(&mut rand::rng());
        let mut store = SignalDbStore {
            db: DbHandle::Locked(Arc::clone(&db)),
            our_service_id: our_sid.into(),
            our_aci: our_sid.into(),
            our_aci_pub: local_pair.identity_key().serialize().to_vec(),
            our_pni: Some(our_pni.into()),
            our_pni_pub: Some(our_pni_pair.identity_key().serialize().to_vec()),
            our_device_id: 1,
            our_aci_reg_id: 1,
            identity_pair: local_pair,
            registration_id: 1,
            storage_error: Arc::new(AtomicBool::new(false)),
            keychange_events: Arc::new(Mutex::new(Vec::new())),
        };
        let pni_store = SignalDbStore {
            db: DbHandle::Locked(Arc::clone(&db)),
            our_service_id: our_pni.into(),
            our_aci: our_sid.into(),
            our_aci_pub: local_pair.identity_key().serialize().to_vec(),
            our_pni: Some(our_pni.into()),
            our_pni_pub: Some(our_pni_pair.identity_key().serialize().to_vec()),
            our_device_id: 1,
            our_aci_reg_id: 1,
            identity_pair: our_pni_pair,
            registration_id: 2,
            storage_error: Arc::new(AtomicBool::new(false)),
            keychange_events: Arc::new(Mutex::new(Vec::new())),
        };

        // Self identity check in BOTH directions rejects spoofed self ACI AND self PNI keys,
        // even when invoked through the PNI store (Claude R6 H1)!
        assert!(store.is_trusted_identity(&our_addr, local_pair.identity_key(), Direction::Receiving).await.unwrap());
        assert!(
            !pni_store.is_trusted_identity(&our_addr, peer_k1.identity_key(), Direction::Receiving).await.unwrap(),
            "PNI store MUST reject a spoofed self-ACI identity key on Receiving"
        );
        assert!(
            pni_store.is_trusted_identity(&our_addr, local_pair.identity_key(), Direction::Receiving).await.unwrap(),
            "PNI store must trust our genuine self-ACI identity key"
        );
        assert!(
            !store.is_trusted_identity(&our_addr, peer_k1.identity_key(), Direction::Receiving).await.unwrap(),
            "spoofed self identity key MUST be rejected even on Receiving"
        );
        assert!(
            !store.is_trusted_identity(&our_addr, peer_k1.identity_key(), Direction::Sending).await.unwrap(),
            "spoofed self identity key MUST be rejected on Sending"
        );

        // TOFU: unknown peer is trusted on send and receive.
        assert!(store.is_trusted_identity(&addr, peer_k1.identity_key(), Direction::Sending).await.unwrap());

        // Regression test (R4 C1 / H5): saving the SAME unchanged key repeatedly (e.g. multi-device
        // encrypt or rapid back-to-back sends) MUST remain a no-op and MUST NOT trigger 5s rejection!
        store.save_identity(&addr, peer_k1.identity_key()).await.unwrap();
        store.save_identity(&addr, peer_k1.identity_key()).await.unwrap();
        assert!(
            store.is_trusted_identity(&addr, peer_k1.identity_key(), Direction::Sending).await.unwrap(),
            "saving an unchanged identity key must NEVER trigger 5-second nonblocking rejection"
        );

        // Mark verified == 1.
        db.lock().unwrap().set_verified_state(peer_sid, None, 1).unwrap();
        assert!(store.is_trusted_identity(&addr, peer_k1.identity_key(), Direction::Sending).await.unwrap());
        assert!(!store.is_trusted_identity(&addr, peer_k2.identity_key(), Direction::Sending).await.unwrap());

        // Receiving a message from peer's new key K2 saves K2 with verified == 2 (UNVERIFIED).
        assert!(store.is_trusted_identity(&addr, peer_k2.identity_key(), Direction::Receiving).await.unwrap());
        store.save_identity(&addr, peer_k2.identity_key()).await.unwrap();
        assert_eq!(db.lock().unwrap().load_identity_key(peer_sid).unwrap().verified, 2);

        // Sending to K2 MUST still be rejected until the user approves the changed safety number!
        assert!(!store.is_trusted_identity(&addr, peer_k2.identity_key(), Direction::Sending).await.unwrap());

        // Once user resets/approves (verified == 0), sending succeeds again.
        db.lock().unwrap().set_verified_state(peer_sid, None, 0).unwrap();
        assert!(store.is_trusted_identity(&addr, peer_k2.identity_key(), Direction::Sending).await.unwrap());

        // Never-verified (DEFAULT = 0) peer: candidate key mismatch on outbound send MUST still be rejected!
        let default_sid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let default_addr = ProtocolAddress::new(default_sid.to_owned(), DeviceId::new(1).unwrap());
        let dk1 = IdentityKeyPair::generate(&mut rand::rng());
        let dk2 = IdentityKeyPair::generate(&mut rand::rng());
        store.save_identity(&default_addr, dk1.identity_key()).await.unwrap();
        assert_eq!(db.lock().unwrap().load_identity_key(default_sid).unwrap().verified, 0);
        assert!(store.is_trusted_identity(&default_addr, dk1.identity_key(), Direction::Sending).await.unwrap());
        assert!(
            !store.is_trusted_identity(&default_addr, dk2.identity_key(), Direction::Sending).await.unwrap(),
            "outbound candidate key mismatch must be rejected even when verified == DEFAULT (0)"
        );
        // Incoming replacement on DEFAULT keeps verified == 0, triggers 5s nonblocking window, and writes keychange!
        let cid = db.lock().unwrap().ensure_direct_conversation(default_sid, None).unwrap();
        store.save_identity(&default_addr, dk2.identity_key()).await.unwrap();
        let row = db.lock().unwrap().load_identity_key(default_sid).unwrap();
        assert_eq!(row.verified, 0);
        assert!(!row.first_use);
        assert!(!row.nonblocking_approval);
        assert!(
            !store.is_trusted_identity(&default_addr, dk2.identity_key(), Direction::Sending).await.unwrap(),
            "5-second nonblocking approval window must reject immediate send after replacement"
        );
        let (msgs, _) = db.lock().unwrap().get_messages(&cid, None, 10).unwrap();
        assert!(
            msgs.iter().any(|m| m.body.contains("Safety number changed")),
            "identity key replacement must persist a keychange timeline row"
        );
        assert!(
            !store.take_keychange_events().is_empty(),
            "save_identity must buffer keychange WireMessage events for UI notification"
        );

        // Round 5 (GPT H2): conversation.previousIdentityKey must reject mismatched candidate key on first send!
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        let pni_sid = "PNI:dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        let pni_addr = ProtocolAddress::new(pni_sid.to_owned(), DeviceId::new(1).unwrap());
        let pk1 = IdentityKeyPair::generate(&mut rand::rng());
        let pk2 = IdentityKeyPair::generate(&mut rand::rng());
        {
            let guard = db.lock().unwrap();
            let pni_cid = guard.ensure_direct_conversation(pni_sid, None).unwrap();
            let mut raw = guard.get_conversation_raw(&pni_cid).unwrap();
            raw["previousIdentityKey"] = serde_json::json!(B64.encode(pk1.identity_key().serialize()));
            guard.upsert_conversation_raw(&pni_cid, &raw).unwrap();
        }
        assert!(
            store.is_trusted_identity(&pni_addr, pk1.identity_key(), Direction::Sending).await.unwrap(),
            "matching previousIdentityKey must be trusted"
        );
        assert!(
            !store.is_trusted_identity(&pni_addr, pk2.identity_key(), Direction::Sending).await.unwrap(),
            "mismatched conversation.previousIdentityKey MUST be rejected on Sending"
        );
    }
}
