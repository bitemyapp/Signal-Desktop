//! Implements all six `libsignal_protocol` storage traits directly over
//! Signal-Desktop's SQLCipher database (`SignalDb`), plus Signal safety number
//! (`Fingerprint`) computation.

use std::sync::{Arc, Mutex};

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

/// Signal Protocol store bound to one local service ID (ACI or PNI) backed by `SignalDb`.
#[derive(Clone)]
pub struct SignalDbStore {
    db: Arc<Mutex<SignalDb>>,
    our_service_id: String,
    identity_pair: IdentityKeyPair,
    registration_id: u32,
}

impl SignalDbStore {
    pub fn for_aci(db: Arc<Mutex<SignalDb>>, creds: &AccountCredentials) -> Result<Self, String> {
        let pub_key = PublicKey::deserialize(&creds.aci_identity_pub)
            .map_err(|e| format!("deserialize ACI identity public key: {e}"))?;
        let priv_key = PrivateKey::deserialize(&creds.aci_identity_priv)
            .map_err(|e| format!("deserialize ACI identity private key: {e}"))?;
        Ok(Self {
            db,
            our_service_id: normalize_service_id(&creds.aci),
            identity_pair: IdentityKeyPair::new(IdentityKey::new(pub_key), priv_key),
            registration_id: creds.aci_registration_id,
        })
    }

    pub fn for_pni(db: Arc<Mutex<SignalDb>>, creds: &AccountCredentials) -> Option<Result<Self, String>> {
        let pni = creds.pni.as_ref()?;
        let pub_bytes = creds.pni_identity_pub.as_ref()?;
        let priv_bytes = creds.pni_identity_priv.as_ref()?;
        let reg_id = creds.pni_registration_id?;
        let res = (|| -> Result<Self, String> {
            let pub_key = PublicKey::deserialize(pub_bytes)
                .map_err(|e| format!("deserialize PNI identity public key: {e}"))?;
            let priv_key = PrivateKey::deserialize(priv_bytes)
                .map_err(|e| format!("deserialize PNI identity private key: {e}"))?;
            Ok(Self {
                db,
                our_service_id: normalize_service_id(pni),
                identity_pair: IdentityKeyPair::new(IdentityKey::new(pub_key), priv_key),
                registration_id: reg_id,
            })
        })();
        Some(res)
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
impl IdentityKeyStore for SignalDbStore {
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
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let serialized = identity.serialize();
        if address.name().eq_ignore_ascii_case(&self.our_service_id)
            && let Some(existing) = db.load_identity_key(address.name())
            && existing.public_key.as_slice() != serialized.as_ref()
        {
            log::warn!("save_identity: ignoring conflicting identity key for local account");
            return Ok(IdentityChange::NewOrUnchanged);
        }
        let replaced = db
            .save_identity_key(address.name(), &serialized)
            .map_err(|e| SignalProtocolError::InvalidState("save_identity", e.to_string()))?;
        if replaced {
            db.record_identity_key_change(&self.our_service_id, address.name(), u32::from(address.device_id()));
        }
        Ok(IdentityChange::from_changed(replaced))
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool, SignalProtocolError> {
        const NONBLOCKING_APPROVAL_WINDOW_MS: u64 = 5_000;

        if direction == Direction::Receiving {
            // Signal clients always accept incoming identity keys (TOFU / key change notice).
            return Ok(true);
        }
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        match db.load_identity_key(address.name()) {
            None => Ok(true),
            Some(existing) => {
                // Match Signal-Desktop `SignalProtocolStore.isTrustedIdentity` (:2009-2022):
                // 1. Always reject candidate key mismatches regardless of `verified` state.
                if existing.public_key.as_slice() != identity.serialize().as_ref() {
                    return Ok(false);
                }
                // 2. Reject explicitly UNVERIFIED (verified == 2) until the user approves.
                if existing.verified == 2 {
                    return Ok(false);
                }
                // 3. Enforce 5-second non-blocking approval window after a key replacement.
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
        }
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let Some(row) = db.load_identity_key(address.name()) else {
            return Ok(None);
        };
        let pub_key = PublicKey::deserialize(&row.public_key)?;
        Ok(Some(IdentityKey::new(pub_key)))
    }
}

#[async_trait(?Send)]
impl SessionStore for SignalDbStore {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let Some(blob) = db.load_session(&self.our_service_id, address.name(), u32::from(address.device_id())) else {
            return Ok(None);
        };
        Ok(Some(SessionRecord::deserialize(&blob)?))
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        let blob = record.serialize()?;
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.store_session(&self.our_service_id, address.name(), u32::from(address.device_id()), &blob)
            .map_err(|e| SignalProtocolError::InvalidState("store_session", e.to_string()))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl PreKeyStore for SignalDbStore {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let (pub_b, priv_b) = db
            .load_pre_key(&self.our_service_id, u32::from(prekey_id))
            .ok_or(SignalProtocolError::InvalidPreKeyId)?;
        let kp = KeyPair::new(PublicKey::deserialize(&pub_b)?, PrivateKey::deserialize(&priv_b)?);
        Ok(PreKeyRecord::new(prekey_id, &kp))
    }

    async fn save_pre_key(
        &mut self,
        prekey_id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let pub_b = record.public_key()?.serialize();
        let priv_b = record.private_key()?.serialize();
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.save_pre_key(&self.our_service_id, u32::from(prekey_id), &pub_b, &priv_b)
            .map_err(|e| SignalProtocolError::InvalidState("save_pre_key", e.to_string()))?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<(), SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let _ = db.remove_pre_key(&self.our_service_id, u32::from(prekey_id));
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SignalDbStore {
    async fn get_signed_pre_key(
        &self,
        signed_prekey_id: SignedPreKeyId,
    ) -> Result<SignedPreKeyRecord, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let (created_at, pub_b, priv_b, sig) = db
            .load_signed_pre_key(&self.our_service_id, u32::from(signed_prekey_id))
            .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        let kp = KeyPair::new(PublicKey::deserialize(&pub_b)?, PrivateKey::deserialize(&priv_b)?);
        Ok(SignedPreKeyRecord::new(
            signed_prekey_id,
            Timestamp::from_epoch_millis(created_at),
            &kp,
            &sig,
        ))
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
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.save_signed_pre_key(&self.our_service_id, u32::from(signed_prekey_id), ts, &pub_b, &priv_b, &sig)
            .map_err(|e| SignalProtocolError::InvalidState("save_signed_pre_key", e.to_string()))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for SignalDbStore {
    async fn get_kyber_pre_key(
        &self,
        kyber_prekey_id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let (serialized, _) = db
            .load_kyber_pre_key(&self.our_service_id, u32::from(kyber_prekey_id))
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(&serialized)
    }

    async fn save_kyber_pre_key(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let serialized = record.serialize()?;
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.save_kyber_pre_key(&self.our_service_id, u32::from(kyber_prekey_id), &serialized, false)
            .map_err(|e| SignalProtocolError::InvalidState("save_kyber_pre_key", e.to_string()))?;
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.mark_kyber_pre_key_used(
            &self.our_service_id,
            u32::from(kyber_prekey_id),
            u32::from(ec_prekey_id),
            &base_key.serialize(),
        )
        .map_err(|e| SignalProtocolError::InvalidState("mark_kyber_pre_key_used", e.to_string()))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for SignalDbStore {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        let data = record.serialize()?;
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        db.store_sender_key(
            &self.our_service_id,
            sender.name(),
            u32::from(sender.device_id()),
            &distribution_id.to_string(),
            &data,
        )
        .map_err(|e| SignalProtocolError::InvalidState("store_sender_key", e.to_string()))?;
        Ok(())
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>, SignalProtocolError> {
        let db = self.db.lock().map_err(|_| SignalProtocolError::InvalidState("db", "mutex poisoned".into()))?;
        let Some(data) = db.load_sender_key(
            &self.our_service_id,
            sender.name(),
            u32::from(sender.device_id()),
            &distribution_id.to_string(),
        ) else {
            return Ok(None);
        };
        Ok(Some(SenderKeyRecord::deserialize(&data)?))
    }
}

impl ProtocolStore for SignalDbStore {}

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
        let addr = ProtocolAddress::new(peer_sid.to_owned(), DeviceId::new(1).unwrap());

        let mut store = SignalDbStore {
            db: Arc::clone(&db),
            our_service_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            identity_pair: local_pair,
            registration_id: 1,
        };

        // TOFU: unknown peer is trusted on send and receive.
        assert!(store.is_trusted_identity(&addr, peer_k1.identity_key(), Direction::Sending).await.unwrap());

        // Save K1 and mark verified == 1.
        store.save_identity(&addr, peer_k1.identity_key()).await.unwrap();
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
    }
}
