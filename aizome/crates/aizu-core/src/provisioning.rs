//! Standalone Signal QR device linking & account bootstrap:
//! - Decrypts `ProvisionEnvelope` via official `libsignal-provisioning`
//! - Parses `ProvisionMessage` (ACI/PNI identity keys, UUIDs, profile key, code)
//! - Generates EC signed prekey, Kyber-1024 last-resort prekey, and one-time EC & Kyber-1024 prekeys
//! - Builds Signal v8.37 `PUT /v1/devices/link` payload with encrypted `DeviceName`
//! - Persists credentials + prekey material into SQLCipher (`SignalDb`)

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use libsignal_core::ServiceIdKind;
use libsignal_net_chat::grpc::keys::{PublicEcPreKey, PublicKemPreKey, PublicSignedEcPreKey};
use libsignal_protocol::{
    GenericSignedPreKey, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyId, PreKeyRecord,
    PrivateKey, PublicKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use prost::Message as _;
use rand::RngCore as _;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::encrypt_device_name;
use crate::db::{AccountCredentials, SignalDb, core_err, now_ms};
use crate::proto::signalservice::ProvisionMessage;
use aizu_protocol::CoreError;

pub const ONE_TIME_PREKEY_COUNT: u32 = 100;
pub const PREKEY_LOW_WATERMARK: u32 = 25;

/// Parsed fields extracted from a decrypted `ProvisionMessage`.
pub struct ParsedProvisioning {
    pub aci: String,
    pub aci_identity_pub: Vec<u8>,
    pub aci_identity_priv: Vec<u8>,
    pub pni: Option<String>,
    pub pni_identity_pub: Option<Vec<u8>>,
    pub pni_identity_priv: Option<Vec<u8>>,
    pub e164: Option<String>,
    pub profile_key: Option<Vec<u8>>,
    pub auth_credential_salt: Option<Vec<u8>>,
    pub master_key: Option<Vec<u8>>,
    pub account_entropy_pool: Option<String>,
    pub media_root_backup_key: Option<Vec<u8>>,
    pub read_receipts: Option<bool>,
    pub provisioning_code: String,
}

/// Derive the 32-byte SVR master key (`masterKey`) from Signal's 64-character `AccountEntropyPool`
/// (`HKDF-SHA256(salt=0^32, ikm=aep.as_bytes(), info="20240801_SIGNAL_SVR_MASTER_KEY") -> 32 B`),
/// matching official `libsignal-account-keys::AccountEntropyPool::derive_svr_key` and
/// Signal-Desktop `ts/Crypto.node.ts:219`.
pub fn derive_master_key_from_aep(account_entropy_pool: &str) -> [u8; 32] {
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;
    // RFC 5869 HKDF-Extract with None salt == 32 zero bytes for SHA-256.
    let mut extract =
        Hmac::<Sha256>::new_from_slice(&[0u8; 32]).expect("HMAC-SHA256 accepts 32-byte key");
    extract.update(account_entropy_pool.as_bytes());
    let prk = extract.finalize().into_bytes();
    // RFC 5869 HKDF-Expand for L=32 (1 block: info || 0x01).
    let mut expand =
        Hmac::<Sha256>::new_from_slice(&prk).expect("HMAC-SHA256 accepts 32-byte PRK");
    expand.update(b"20240801_SIGNAL_SVR_MASTER_KEY");
    expand.update(&[1u8]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&expand.finalize().into_bytes());
    out
}

/// Complete generated prekey set for one identity (ACI or PNI).
pub struct GeneratedIdentityPreKeys {
    pub registration_id: u32,
    pub signed_pre_key: SignedPreKeyRecord,
    pub last_resort_kyber_key: KyberPreKeyRecord,
    pub one_time_ec_keys: Vec<PreKeyRecord>,
    pub one_time_kyber_keys: Vec<KyberPreKeyRecord>,
}

/// Response returned by `PUT /v1/devices/link`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkDeviceResponse {
    pub uuid: String,
    pub pni: Option<String>,
    pub device_id: u32,
}

/// Generate a random 14-bit Signal registration ID in `[1, 16380]`.
pub fn generate_registration_id() -> u32 {
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    (u32::from_be_bytes(b) % 16380) + 1
}

/// Generate a random 24-character base64 Signal device password (18 random bytes).
pub fn generate_device_password() -> String {
    let mut b = [0u8; 18];
    rand::rng().fill_bytes(&mut b);
    B64.encode(b)
}

/// Decrypt a `ProvisionEnvelope` with `state` and parse its `ProvisionMessage`.
pub fn decrypt_and_parse_provision_envelope(
    state: &libsignal_provisioning::RecvProvisionCiphertextState,
    envelope_bytes: &[u8],
) -> Result<ParsedProvisioning, CoreError> {
    let plaintext = state
        .decrypt_envelope(envelope_bytes)
        .map_err(|e| core_err(format!("Failed to decrypt ProvisionEnvelope: {e:?}")))?;
    let msg = ProvisionMessage::decode(plaintext.as_slice())
        .map_err(|e| core_err(format!("Malformed ProvisionMessage protobuf: {e}")))?;

    let aci = if let Some(bin) = msg.aci_binary.as_deref()
        && bin.len() == 16
    {
        Uuid::from_slice(bin)
            .map(|u| u.hyphenated().to_string())
            .map_err(|e| core_err(format!("Invalid aciBinary UUID: {e}")))?
    } else if let Some(s) = msg.aci.as_deref()
        && !s.is_empty()
    {
        s.to_lowercase()
    } else {
        return Err(core_err("ProvisionMessage missing ACI".into()));
    };

    let aci_priv_raw = msg
        .aci_identity_key_private
        .as_deref()
        .filter(|b| !b.is_empty())
        .ok_or_else(|| core_err("ProvisionMessage missing aciIdentityKeyPrivate".into()))?;
    let aci_priv = PrivateKey::deserialize(aci_priv_raw)
        .map_err(|e| core_err(format!("Invalid ACI private key: {e}")))?;
    let aci_pub = aci_priv
        .public_key()
        .map_err(|e| core_err(format!("Derive ACI public key: {e}")))?;

    let pni = if let Some(bin) = msg.pni_binary.as_deref()
        && bin.len() == 16
    {
        let u = Uuid::from_slice(bin)
            .map_err(|e| core_err(format!("Invalid pniBinary UUID: {e}")))?;
        Some(format!("PNI:{}", u.hyphenated()))
    } else if let Some(s) = msg.pni.as_deref()
        && !s.is_empty()
    {
        let trimmed = s.strip_prefix("PNI:").or_else(|| s.strip_prefix("pni:")).unwrap_or(s);
        Some(format!("PNI:{}", trimmed.to_lowercase()))
    } else {
        None
    };

    let (pni_identity_pub, pni_identity_priv) = if pni.is_some() {
        let raw = msg
            .pni_identity_key_private
            .as_deref()
            .filter(|b| !b.is_empty())
            .ok_or_else(|| core_err("ProvisionMessage has PNI but missing pniIdentityKeyPrivate".into()))?;
        let pk = PrivateKey::deserialize(raw)
            .map_err(|e| core_err(format!("Invalid PNI private key: {e}")))?;
        let pubk = pk
            .public_key()
            .map_err(|e| core_err(format!("Derive PNI public key: {e}")))?;
        (Some(pubk.serialize().into_vec()), Some(pk.serialize()))
    } else {
        (None, None)
    };

    let provisioning_code = msg
        .provisioning_code
        .filter(|s| !s.is_empty())
        .ok_or_else(|| core_err("ProvisionMessage missing provisioningCode".into()))?;

    let e164 = msg.number.filter(|s| !s.is_empty());
    let profile_key = msg.profile_key.filter(|b| !b.is_empty());
    let auth_credential_salt = msg.auth_credential_salt.filter(|b| !b.is_empty());
    let master_key = msg.master_key.filter(|b| b.len() == 32);
    let account_entropy_pool = msg
        .account_entropy_pool
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let media_root_backup_key = msg.media_root_backup_key.filter(|b| !b.is_empty());
    let read_receipts = msg.read_receipts;

    Ok(ParsedProvisioning {
        aci,
        aci_identity_pub: aci_pub.serialize().into_vec(),
        aci_identity_priv: aci_priv.serialize(),
        pni,
        pni_identity_pub,
        pni_identity_priv,
        e164,
        profile_key,
        auth_credential_salt,
        master_key,
        account_entropy_pool,
        media_root_backup_key,
        read_receipts,
        provisioning_code,
    })
}

/// Generate a fresh signed EC prekey, last-resort Kyber-1024 prekey, and `one_time_count`
/// one-time EC + Kyber-1024 prekeys signed with `identity_priv_bytes`.
pub fn generate_identity_prekeys(
    identity_priv_bytes: &[u8],
    one_time_count: u32,
) -> Result<GeneratedIdentityPreKeys, CoreError> {
    let mut rng = rand::rng();
    let id_priv = PrivateKey::deserialize(identity_priv_bytes)
        .map_err(|e| core_err(format!("Deserialize identity private key: {e}")))?;
    let registration_id = generate_registration_id();

    let spk_kp = KeyPair::generate(&mut rng);
    let spk_sig = id_priv
        .calculate_signature(&spk_kp.public_key.serialize(), &mut rng)
        .map_err(|e| core_err(format!("Sign EC prekey: {e}")))?;
    let signed_pre_key = SignedPreKeyRecord::new(
        SignedPreKeyId::from(1u32),
        Timestamp::from_epoch_millis(now_ms()),
        &spk_kp,
        &spk_sig,
    );

    let last_resort_kyber_key = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(1u32),
        &id_priv,
    )
    .map_err(|e| core_err(format!("Generate last-resort Kyber-1024 prekey: {e}")))?;

    let mut one_time_ec_keys = Vec::with_capacity(one_time_count as usize);
    let mut one_time_kyber_keys = Vec::with_capacity(one_time_count as usize);
    for i in 1..=one_time_count {
        let kp = KeyPair::generate(&mut rng);
        one_time_ec_keys.push(PreKeyRecord::new(PreKeyId::from(i), &kp));

        let kyber_id = KyberPreKeyId::from(i + 1);
        let kpk = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, kyber_id, &id_priv)
            .map_err(|e| core_err(format!("Generate one-time Kyber-1024 prekey {i}: {e}")))?;
        one_time_kyber_keys.push(kpk);
    }

    Ok(GeneratedIdentityPreKeys {
        registration_id,
        signed_pre_key,
        last_resort_kyber_key,
        one_time_ec_keys,
        one_time_kyber_keys,
    })
}

fn serialize_ec_signed_prekey_json(rec: &SignedPreKeyRecord) -> Result<Value, CoreError> {
    let key_id: u32 = rec.id().map_err(|e| core_err(e.to_string()))?.into();
    let pub_key = rec.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
    let sig = rec.signature().map_err(|e| core_err(e.to_string()))?;
    Ok(json!({
        "keyId": key_id,
        "publicKey": B64.encode(pub_key),
        "signature": B64.encode(sig),
    }))
}

fn serialize_kyber_signed_prekey_json(rec: &KyberPreKeyRecord) -> Result<Value, CoreError> {
    let key_id: u32 = rec.id().map_err(|e| core_err(e.to_string()))?.into();
    let pub_key = rec.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
    let sig = rec.signature().map_err(|e| core_err(e.to_string()))?;
    Ok(json!({
        "keyId": key_id,
        "publicKey": B64.encode(pub_key),
        "signature": B64.encode(sig),
    }))
}

/// Build the Signal v8.37 `PUT /v1/devices/link` JSON request payload.
pub fn build_link_device_request_json(
    prov: &ParsedProvisioning,
    device_name: &str,
    aci_keys: &GeneratedIdentityPreKeys,
    pni_keys: Option<&GeneratedIdentityPreKeys>,
) -> Result<Value, CoreError> {
    let aci_pub = PublicKey::deserialize(&prov.aci_identity_pub)
        .map_err(|e| core_err(format!("Deserialize ACI public key: {e}")))?;
    let trimmed_name: String = device_name.chars().take(50).collect();
    let encrypted_name_b64 = if trimmed_name.is_empty() {
        None
    } else {
        let bytes = encrypt_device_name(&trimmed_name, &aci_pub)
            .map_err(|e| core_err(format!("Encrypt device name: {e}")))?;
        Some(B64.encode(bytes))
    };

    let has_e164 = prov.e164.is_some();
    let mut attrs = serde_json::Map::new();
    attrs.insert("fetchesMessages".into(), json!(true));
    if let Some(name) = encrypted_name_b64 {
        attrs.insert("name".into(), json!(name));
    }
    attrs.insert("registrationId".into(), json!(aci_keys.registration_id));
    if has_e164 && let Some(pk) = pni_keys {
        attrs.insert("pniRegistrationId".into(), json!(pk.registration_id));
    }
    attrs.insert(
        "capabilities".into(),
        json!({
            "attachmentBackfill": false,
            "spqr": true,
            "usernameChangeSyncMessage": true,
            "optionalPhoneNumber": !has_e164,
            "storage": true,
        }),
    );

    let mut body = serde_json::Map::new();
    body.insert("verificationCode".into(), json!(prov.provisioning_code));
    body.insert("accountAttributes".into(), Value::Object(attrs));
    body.insert(
        "aciSignedPreKey".into(),
        serialize_ec_signed_prekey_json(&aci_keys.signed_pre_key)?,
    );
    body.insert(
        "aciPqLastResortPreKey".into(),
        serialize_kyber_signed_prekey_json(&aci_keys.last_resort_kyber_key)?,
    );
    if has_e164 && let Some(pk) = pni_keys {
        body.insert(
            "pniSignedPreKey".into(),
            serialize_ec_signed_prekey_json(&pk.signed_pre_key)?,
        );
        body.insert(
            "pniPqLastResortPreKey".into(),
            serialize_kyber_signed_prekey_json(&pk.last_resort_kyber_key)?,
        );
    }

    Ok(Value::Object(body))
}

/// Persist the newly linked account credentials and all generated EC & Kyber-1024 prekeys
/// into SQLCipher (`SignalDb`).
///
/// Matches Signal-Desktop `AccountManager.createAccount`:
/// - Same-account relink (or fresh profile): clears protocol sessions/prekeys/sender keys/endorsements
///   while preserving conversation & message history.
/// - Different-account link: wipes ALL prior account history, conversations, attachments, identities,
///   and protocol state before saving the new account!
#[allow(clippy::too_many_arguments)]
pub fn persist_linked_account(
    db: &SignalDb,
    creds: &AccountCredentials,
    aci_keys: &GeneratedIdentityPreKeys,
    pni_keys: Option<&GeneratedIdentityPreKeys>,
    auth_credential_salt: Option<&[u8]>,
    master_key: Option<&[u8]>,
    account_entropy_pool: Option<&str>,
    media_root_backup_key: Option<&[u8]>,
    read_receipts: Option<bool>,
) -> Result<bool, CoreError> {
    // Wrap the ENTIRE account-switch/relink persistence (wipe or protocol clear + credentials +
    // salt + masterKey/accountEntropyPool/backupMediaRootKey + read-receipt preference +
    // initial-sync & storage-sync markers + ACI/PNI signed, last-resort, and one-time prekeys +
    // Desktop next-ID counters) in ONE crash-atomic SQLite SAVEPOINT so a crash can NEVER leave
    // a registered device with credentials committed but advertised private prekeys missing!
    let wiped_different_account = db.in_savepoint("aizu_persist_link_atomic", || {
        // Match Signal-Desktop `ts/util/isRelinkingToSameAccount.std.ts` (`AccountManager.createAccount`):
        // Read previous ACI / E164 independently of `account_credentials()` (which returns None on
        // Desktop-unlinked profiles that kept `uuid_id`/`number_id` after removing password/keys!).
        let (prev_aci, prev_e164, has_existing_history) = db.previous_account_identifiers();
        let is_same_account = if let Some(ref paci) = prev_aci {
            paci.eq_ignore_ascii_case(&creds.aci)
        } else if let Some(ref pe164) = prev_e164 {
            creds.e164.as_deref() == Some(pe164.as_str())
        } else {
            !has_existing_history
        };
        if !is_same_account {
            log::warn!("Linking to a different Signal account — atomically wiping previous account data");
            db.clear_all_account_data_sql_only()?;
        } else {
            db.clear_protocol_state_for_relink()?;
        }
        db.save_account_credentials(creds)?;
        if let Some(salt) = auth_credential_salt.filter(|s| !s.is_empty()) {
            db.put_item("authCredentialSalt", &serde_json::json!(B64.encode(salt)))?;
        } else {
            let _ = db.remove_item("authCredentialSalt");
        }
        // Persist `accountEntropyPool`, `masterKey` (deriving `masterKey` from AEP when
        // `ProvisionMessage.masterKey` is omitted, matching Desktop `background.preload.ts:3750`),
        // and `backupMediaRootKey` (matching Desktop `AccountManager.preload.ts:1353` &
        // `Client.preload.ts:485`, base64-encoded bytes in `items.value`) so freshly QR-linked
        // profiles have full Storage Service & Desktop backup-media key compatibility!
        let derived_mk: Option<Vec<u8>> = master_key
            .filter(|k| k.len() == 32)
            .map(|k| k.to_vec())
            .or_else(|| {
                account_entropy_pool
                    .filter(|s| !s.is_empty())
                    .map(|aep| derive_master_key_from_aep(aep).to_vec())
            });
        if let Some(aep) = account_entropy_pool.filter(|s| !s.is_empty()) {
            db.put_item("accountEntropyPool", &serde_json::json!(aep))?;
        }
        if let Some(mk) = derived_mk {
            db.put_item("masterKey", &serde_json::json!(B64.encode(&mk)))?;
            let _ = db.remove_item("storageKey");
        }
        if let Some(mrbk) = media_root_backup_key.filter(|k| !k.is_empty()) {
            db.put_item("backupMediaRootKey", &serde_json::json!(B64.encode(mrbk)))?;
        }
        // Match Signal-Desktop `ProvisioningCipher.node.ts:151` + `AccountManager.preload.ts:1361`:
        // an absent `ProvisionMessage.readReceipts` explicitly defaults to `false` (even on
        // same-account relink where an older local setting may have been `true`).
        db.set_setting_bool("read-receipt-setting", read_receipts.unwrap_or(false))?;
        // Persist explicit initial-sync, initial-contact-sync, and Storage Service pull markers so:
        // - `aizuNeedsInitialSync`: requests Contacts, Blocked, and Configuration on first connect
        // - `aizuAwaitingInitialContactSync`: stays true UNTIL the Contacts sync response actually
        //   arrives and is applied (so same-account relinks apply updated disappearing-message timers!)
        // - `aizuNeedsStorageSync`: pulls pre-existing Storage Service contact verifications on
        //   first connection (matching Desktop `background.preload.ts:1970`)!
        db.put_item("aizuNeedsInitialSync", &serde_json::json!(true))?;
        db.put_item("aizuAwaitingInitialContactSync", &serde_json::json!(true))?;
        db.put_item("aizuNeedsStorageSync", &serde_json::json!(true))?;
        let _ = db.remove_item("senderCertificateNoE164");
        let _ = db.remove_item("senderCertificate");
        let _ = db.remove_item("groupCredentials");
        persist_identity_prekeys(db, &creds.aci.to_lowercase(), false, aci_keys)?;
        if let (Some(pni), Some(pk)) = (&creds.pni, pni_keys) {
            persist_identity_prekeys(db, pni, true, pk)?;
        }
        Ok(!is_same_account)
    })?;
    if wiped_different_account {
        db.remove_account_media_dirs();
    }
    Ok(wiped_different_account)
}

fn persist_identity_prekeys(
    db: &SignalDb,
    service_id: &str,
    is_pni: bool,
    keys: &GeneratedIdentityPreKeys,
) -> Result<(), CoreError> {
    let spk_id: u32 = keys.signed_pre_key.id().map_err(|e| core_err(e.to_string()))?.into();
    let spk_ts = keys
        .signed_pre_key
        .timestamp()
        .map_err(|e| core_err(e.to_string()))?
        .epoch_millis();
    let spk_pub = keys.signed_pre_key.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
    let spk_priv = keys.signed_pre_key.private_key().map_err(|e| core_err(e.to_string()))?.serialize();
    let spk_sig = keys.signed_pre_key.signature().map_err(|e| core_err(e.to_string()))?;
    db.save_signed_pre_key(service_id, spk_id, spk_ts, &spk_pub, &spk_priv, &spk_sig)?;
    db.advance_signed_pre_key_id(is_pni, spk_id.saturating_add(1))?;

    let lr_id: u32 = keys.last_resort_kyber_key.id().map_err(|e| core_err(e.to_string()))?.into();
    let lr_ser = keys.last_resort_kyber_key.serialize().map_err(|e| core_err(e.to_string()))?;
    db.save_kyber_pre_key(service_id, lr_id, &lr_ser, true)?;

    let mut max_ec = 0u32;
    for pk in &keys.one_time_ec_keys {
        let id: u32 = pk.id().map_err(|e| core_err(e.to_string()))?.into();
        let pub_b = pk.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
        let priv_b = pk.private_key().map_err(|e| core_err(e.to_string()))?.serialize();
        db.save_pre_key(service_id, id, &pub_b, &priv_b)?;
        max_ec = max_ec.max(id);
    }
    if max_ec > 0 {
        db.advance_pre_key_id(is_pni, max_ec.saturating_add(1))?;
    }

    let mut max_kpk = lr_id;
    for kpk in &keys.one_time_kyber_keys {
        let id: u32 = kpk.id().map_err(|e| core_err(e.to_string()))?.into();
        let ser = kpk.serialize().map_err(|e| core_err(e.to_string()))?;
        db.save_kyber_pre_key(service_id, id, &ser, false)?;
        max_kpk = max_kpk.max(id);
    }
    db.advance_kyber_pre_key_id(is_pni, max_kpk.saturating_add(1))?;
    Ok(())
}

/// Upload one-time EC and Kyber-1024 prekeys for one identity over an authenticated
/// Signal chat gRPC connection (`libsignal-net-chat`).
pub async fn upload_one_time_prekeys(
    conn: &libsignal_bridge_types::net::chat::AuthenticatedChatConnection,
    kind: ServiceIdKind,
    keys: &GeneratedIdentityPreKeys,
) -> Result<(), CoreError> {
    let ec_owned: Vec<(PreKeyId, PublicKey)> = keys
        .one_time_ec_keys
        .iter()
        .map(|k| Ok((k.id()?, k.public_key()?)))
        .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
        .map_err(|e| core_err(format!("Extract EC prekeys: {e}")))?;

    let ec_refs: Vec<PublicEcPreKey<'_>> = ec_owned
        .iter()
        .map(|(id, pk)| PublicEcPreKey {
            key_id: *id,
            public_key: pk,
        })
        .collect();

    conn.require_grpc()
        .await
        .set_one_time_ec_pre_keys(kind, ec_refs)
        .await
        .map_err(|e| core_err(format!("Upload {kind:?} one-time EC prekeys failed: {e:?}")))?;

    let kem_owned: Vec<(KyberPreKeyId, kem::PublicKey, Vec<u8>)> = keys
        .one_time_kyber_keys
        .iter()
        .map(|k| Ok((k.id()?, k.public_key()?, k.signature()?)))
        .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
        .map_err(|e| core_err(format!("Extract Kyber prekeys: {e}")))?;

    let kem_refs: Vec<PublicKemPreKey<'_>> = kem_owned
        .iter()
        .map(|(id, pk, sig)| PublicKemPreKey {
            key_id: *id,
            public_key: pk,
            signature: std::borrow::Cow::Borrowed(sig.as_slice()),
        })
        .collect();

    conn.require_grpc()
        .await
        .set_one_time_kem_pre_keys(kind, kem_refs)
        .await
        .map_err(|e| core_err(format!("Upload {kind:?} one-time Kyber prekeys failed: {e:?}")))?;

    Ok(())
}

/// Generate `count` fresh one-time EC prekeys starting at `start_id` (wrapping safely within 24-bit IDs).
pub fn generate_one_time_ec_batch(start_id: u32, count: u32) -> Vec<PreKeyRecord> {
    let mut rng = rand::rng();
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let id = ((start_id.wrapping_add(i)) % 0x00FF_FFE0) + 1;
        out.push(PreKeyRecord::new(PreKeyId::from(id), &KeyPair::generate(&mut rng)));
    }
    out
}

/// Generate `count` fresh signed one-time Kyber-1024 prekeys starting at `start_id`.
/// IDs wrap strictly within `[2, 0x00FF_FFE0]` so reserved last-resort `KyberPreKeyId(1)` is never overwritten.
pub fn generate_one_time_kyber_batch(
    identity_priv_bytes: &[u8],
    start_id: u32,
    count: u32,
) -> Result<Vec<KyberPreKeyRecord>, CoreError> {
    let id_priv = PrivateKey::deserialize(identity_priv_bytes)
        .map_err(|e| core_err(format!("Invalid identity private key: {e}")))?;
    let base = start_id.max(2);
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let id = ((base.wrapping_sub(2).wrapping_add(i)) % 0x00FF_FFDE) + 2;
        let rec = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, KyberPreKeyId::from(id), &id_priv)
            .map_err(|e| core_err(format!("Generate Kyber prekey: {e}")))?;
        out.push(rec);
    }
    Ok(out)
}

/// Query server prekey counts over gRPC and automatically replenish any EC or Kyber-1024
/// bucket that has fallen below `PREKEY_LOW_WATERMARK`, AND rotate signed EC + last-resort
/// Kyber-1024 prekeys every 48 hours (persisting locally before upload, and re-verifying
/// active ACI/device/PNI under `db.lock()` so a concurrent account switch or `PniChangeNumber`
/// can NEVER upload keys whose private halves were deleted!).
pub async fn replenish_prekeys_if_low(
    conn: &libsignal_bridge_types::net::chat::AuthenticatedChatConnection,
    db: &std::sync::Arc<std::sync::Mutex<SignalDb>>,
    creds: &AccountCredentials,
) -> Result<bool, CoreError> {
    const SIGNED_AND_LAST_RESORT_ROTATION_MS: u64 = 48 * 3600 * 1000;

    let verify_active_account = |d: &SignalDb, check_pni: Option<&str>| -> Result<(), CoreError> {
        if d.our_aci()
            .is_none_or(|a| !a.eq_ignore_ascii_case(&creds.aci))
        {
            return Err(core_err("Account switched during prekey replenishment".into()));
        }
        let (dev, reg) = d.our_device_and_reg_id();
        if dev.is_some_and(|id| id != creds.device_id)
            || reg.is_some_and(|r| r != creds.aci_registration_id)
        {
            return Err(core_err(
                "Device registration changed during prekey replenishment".into(),
            ));
        }
        if let Some(expected_pni) = check_pni {
            let cur_pni = d.account_credentials().and_then(|c| c.pni.clone());
            if cur_pni
                .as_deref()
                .is_none_or(|p| !p.eq_ignore_ascii_case(expected_pni))
            {
                return Err(core_err("PNI changed during prekey replenishment".into()));
            }
        }
        Ok(())
    };

    let counts = conn
        .require_grpc()
        .await
        .get_pre_key_count()
        .await
        .map_err(|e| core_err(format!("get_pre_key_count failed: {e:?}")))?;

    let mut replenished = false;
    let now = now_ms();

    // Rotate ACI Signed EC PreKey + Last-Resort Kyber-1024 PreKey every 48h (keeping prior keys
    // in SQLite so in-flight PreKey messages continue decrypting across rotation).
    if !creds.aci_identity_priv.is_empty() {
        let need_aci_spk = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.latest_signed_pre_key_created_at(&creds.aci)
                .is_none_or(|ts| now.saturating_sub(ts) >= SIGNED_AND_LAST_RESORT_ROTATION_MS)
        };
        if need_aci_spk {
            let id_priv = PrivateKey::deserialize(&creds.aci_identity_priv)
                .map_err(|e| core_err(format!("deserialize ACI private key for rotation: {e}")))?;
            let spk_id = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.next_signed_pre_key_id(false, &creds.aci)
            };
            let (spk_kp, spk_sig) = {
                let mut rng = rand::rng();
                let kp = KeyPair::generate(&mut rng);
                let sig = id_priv
                    .calculate_signature(&kp.public_key.serialize(), &mut rng)
                    .map_err(|e| core_err(format!("sign rotated ACI signed prekey: {e}")))?;
                (kp, sig)
            };
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.in_savepoint("aizu_rotate_aci_spk", || {
                    // Save as `confirmed: false` BEFORE gRPC upload (matching Desktop
                    // `AccountManager.preload.ts:621`) so a failed upload retries promptly
                    // rather than suppressing rotation for 48 hours!
                    d.save_signed_pre_key_with_confirmed(
                        &creds.aci,
                        spk_id,
                        now,
                        &spk_kp.public_key.serialize(),
                        &spk_kp.private_key.serialize(),
                        &spk_sig,
                        false,
                    )?;
                    d.advance_signed_pre_key_id(false, spk_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            conn.require_grpc()
                .await
                .set_signed_ec_pre_key(
                    ServiceIdKind::Aci,
                    PublicSignedEcPreKey {
                        key_id: SignedPreKeyId::from(spk_id),
                        public_key: &spk_kp.public_key,
                        signature: std::borrow::Cow::Borrowed(&spk_sig),
                    },
                )
                .await
                .map_err(|e| core_err(format!("rotate ACI signed prekey: {e:?}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.confirm_signed_pre_key(&creds.aci, spk_id)?;
            }
            log::info!("Rotated ACI signed EC prekey (id={spk_id})");
            replenished = true;
        }

        let need_aci_lr_kpk = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.latest_last_resort_kyber_created_at(&creds.aci)
                .is_none_or(|ts| now.saturating_sub(ts) >= SIGNED_AND_LAST_RESORT_ROTATION_MS)
        };
        if need_aci_lr_kpk {
            let id_priv = PrivateKey::deserialize(&creds.aci_identity_priv)
                .map_err(|e| core_err(format!("deserialize ACI private key for Kyber rotation: {e}")))?;
            let kpk_id = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.next_kyber_pre_key_id(false, &creds.aci)
            };
            let kpk = KyberPreKeyRecord::generate(
                kem::KeyType::Kyber1024,
                KyberPreKeyId::from(kpk_id),
                &id_priv,
            )
            .map_err(|e| core_err(format!("generate rotated ACI last-resort Kyber prekey: {e}")))?;
            let kpk_ser = kpk
                .serialize()
                .map_err(|e| core_err(format!("serialize rotated ACI last-resort Kyber: {e}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.in_savepoint("aizu_rotate_aci_lr_kpk", || {
                    d.save_kyber_pre_key_with_confirmed(&creds.aci, kpk_id, &kpk_ser, true, false)?;
                    d.advance_kyber_pre_key_id(false, kpk_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            let pk = kpk
                .public_key()
                .map_err(|e| core_err(e.to_string()))?;
            let sig = kpk.signature().map_err(|e| core_err(e.to_string()))?;
            conn.require_grpc()
                .await
                .set_last_resort_kem_pre_key(
                    ServiceIdKind::Aci,
                    PublicKemPreKey {
                        key_id: KyberPreKeyId::from(kpk_id),
                        public_key: &pk,
                        signature: std::borrow::Cow::Borrowed(sig.as_slice()),
                    },
                )
                .await
                .map_err(|e| core_err(format!("rotate ACI last-resort Kyber prekey: {e:?}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, None)?;
                d.confirm_kyber_pre_key(&creds.aci, kpk_id)?;
            }
            log::info!("Rotated ACI last-resort Kyber-1024 prekey (id={kpk_id})");
            replenished = true;
        }
    }

    // ACI EC one-time prekeys
    if counts.aci_ec_pre_key_count < PREKEY_LOW_WATERMARK {
        let start = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.next_pre_key_id(false, &creds.aci)
        };
        let batch = generate_one_time_ec_batch(start, ONE_TIME_PREKEY_COUNT);
        {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.in_savepoint("aizu_replenish_aci_ec", || {
                let mut last_id = start;
                for pk in &batch {
                    let id: u32 = pk.id().map_err(|e| core_err(e.to_string()))?.into();
                    let pubk = pk.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
                    let privk = pk.private_key().map_err(|e| core_err(e.to_string()))?.serialize();
                    d.save_pre_key(&creds.aci, id, &pubk, &privk)?;
                    last_id = id;
                }
                d.advance_pre_key_id(false, last_id.saturating_add(1))?;
                Ok(())
            })?;
        }
        let owned: Vec<(PreKeyId, PublicKey)> = batch
            .iter()
            .map(|k| Ok((k.id()?, k.public_key()?)))
            .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
            .map_err(|e| core_err(e.to_string()))?;
        let refs: Vec<PublicEcPreKey<'_>> = owned
            .iter()
            .map(|(id, pk)| PublicEcPreKey { key_id: *id, public_key: pk })
            .collect();
        conn.require_grpc()
            .await
            .set_one_time_ec_pre_keys(ServiceIdKind::Aci, refs)
            .await
            .map_err(|e| core_err(format!("replenish ACI EC prekeys: {e:?}")))?;
        log::info!(
            "Replenished {} ACI one-time EC prekeys (server had {})",
            ONE_TIME_PREKEY_COUNT,
            counts.aci_ec_pre_key_count
        );
        replenished = true;
    }

    // ACI Kyber-1024 one-time prekeys
    if counts.aci_kem_pre_key_count < PREKEY_LOW_WATERMARK && !creds.aci_identity_priv.is_empty() {
        let start = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.next_kyber_pre_key_id(false, &creds.aci)
        };
        let batch = generate_one_time_kyber_batch(&creds.aci_identity_priv, start, ONE_TIME_PREKEY_COUNT)?;
        {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, None)?;
            d.in_savepoint("aizu_replenish_aci_kpk", || {
                let mut last_id = start;
                for kp in &batch {
                    let id: u32 = kp.id().map_err(|e| core_err(e.to_string()))?.into();
                    let ser = kp.serialize().map_err(|e| core_err(e.to_string()))?;
                    d.save_kyber_pre_key(&creds.aci, id, &ser, false)?;
                    last_id = id;
                }
                d.advance_kyber_pre_key_id(false, last_id.saturating_add(1))?;
                Ok(())
            })?;
        }
        let owned: Vec<(KyberPreKeyId, kem::PublicKey, Vec<u8>)> = batch
            .iter()
            .map(|k| Ok((k.id()?, k.public_key()?, k.signature()?)))
            .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
            .map_err(|e| core_err(e.to_string()))?;
        let refs: Vec<PublicKemPreKey<'_>> = owned
            .iter()
            .map(|(id, pk, sig)| PublicKemPreKey {
                key_id: *id,
                public_key: pk,
                signature: std::borrow::Cow::Borrowed(sig.as_slice()),
            })
            .collect();
        conn.require_grpc()
            .await
            .set_one_time_kem_pre_keys(ServiceIdKind::Aci, refs)
            .await
            .map_err(|e| core_err(format!("replenish ACI Kyber prekeys: {e:?}")))?;
        log::info!(
            "Replenished {} ACI one-time Kyber prekeys (server had {})",
            ONE_TIME_PREKEY_COUNT,
            counts.aci_kem_pre_key_count
        );
        replenished = true;
    }

    // PNI Signed EC, Last-Resort Kyber, and one-time EC & Kyber prekeys (when PNI identity is present)
    if let (Some(pni), Some(pni_priv)) = (creds.pni.as_deref(), creds.pni_identity_priv.as_deref())
        && !pni_priv.is_empty()
    {
        let need_pni_spk = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, Some(pni))?;
            d.latest_signed_pre_key_created_at(pni)
                .is_none_or(|ts| now.saturating_sub(ts) >= SIGNED_AND_LAST_RESORT_ROTATION_MS)
        };
        if need_pni_spk {
            let id_priv = PrivateKey::deserialize(pni_priv)
                .map_err(|e| core_err(format!("deserialize PNI private key for rotation: {e}")))?;
            let spk_id = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.next_signed_pre_key_id(true, pni)
            };
            let (spk_kp, spk_sig) = {
                let mut rng = rand::rng();
                let kp = KeyPair::generate(&mut rng);
                let sig = id_priv
                    .calculate_signature(&kp.public_key.serialize(), &mut rng)
                    .map_err(|e| core_err(format!("sign rotated PNI signed prekey: {e}")))?;
                (kp, sig)
            };
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.in_savepoint("aizu_rotate_pni_spk", || {
                    d.save_signed_pre_key_with_confirmed(
                        pni,
                        spk_id,
                        now,
                        &spk_kp.public_key.serialize(),
                        &spk_kp.private_key.serialize(),
                        &spk_sig,
                        false,
                    )?;
                    d.advance_signed_pre_key_id(true, spk_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            conn.require_grpc()
                .await
                .set_signed_ec_pre_key(
                    ServiceIdKind::Pni,
                    PublicSignedEcPreKey {
                        key_id: SignedPreKeyId::from(spk_id),
                        public_key: &spk_kp.public_key,
                        signature: std::borrow::Cow::Borrowed(&spk_sig),
                    },
                )
                .await
                .map_err(|e| core_err(format!("rotate PNI signed prekey: {e:?}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.confirm_signed_pre_key(pni, spk_id)?;
            }
            log::info!("Rotated PNI signed EC prekey (id={spk_id})");
            replenished = true;
        }

        let need_pni_lr_kpk = {
            let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
            verify_active_account(&d, Some(pni))?;
            d.latest_last_resort_kyber_created_at(pni)
                .is_none_or(|ts| now.saturating_sub(ts) >= SIGNED_AND_LAST_RESORT_ROTATION_MS)
        };
        if need_pni_lr_kpk {
            let id_priv = PrivateKey::deserialize(pni_priv)
                .map_err(|e| core_err(format!("deserialize PNI private key for Kyber rotation: {e}")))?;
            let kpk_id = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.next_kyber_pre_key_id(true, pni)
            };
            let kpk = KyberPreKeyRecord::generate(
                kem::KeyType::Kyber1024,
                KyberPreKeyId::from(kpk_id),
                &id_priv,
            )
            .map_err(|e| core_err(format!("generate rotated PNI last-resort Kyber prekey: {e}")))?;
            let kpk_ser = kpk
                .serialize()
                .map_err(|e| core_err(format!("serialize rotated PNI last-resort Kyber: {e}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.in_savepoint("aizu_rotate_pni_lr_kpk", || {
                    d.save_kyber_pre_key_with_confirmed(pni, kpk_id, &kpk_ser, true, false)?;
                    d.advance_kyber_pre_key_id(true, kpk_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            let pk = kpk.public_key().map_err(|e| core_err(e.to_string()))?;
            let sig = kpk.signature().map_err(|e| core_err(e.to_string()))?;
            conn.require_grpc()
                .await
                .set_last_resort_kem_pre_key(
                    ServiceIdKind::Pni,
                    PublicKemPreKey {
                        key_id: KyberPreKeyId::from(kpk_id),
                        public_key: &pk,
                        signature: std::borrow::Cow::Borrowed(sig.as_slice()),
                    },
                )
                .await
                .map_err(|e| core_err(format!("rotate PNI last-resort Kyber prekey: {e:?}")))?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.confirm_kyber_pre_key(pni, kpk_id)?;
            }
            log::info!("Rotated PNI last-resort Kyber-1024 prekey (id={kpk_id})");
            replenished = true;
        }

        if counts.pni_ec_pre_key_count < PREKEY_LOW_WATERMARK {
            let start = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.next_pre_key_id(true, pni)
            };
            let batch = generate_one_time_ec_batch(start, ONE_TIME_PREKEY_COUNT);
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.in_savepoint("aizu_replenish_pni_ec", || {
                    let mut last_id = start;
                    for pk in &batch {
                        let id: u32 = pk.id().map_err(|e| core_err(e.to_string()))?.into();
                        let pubk = pk.public_key().map_err(|e| core_err(e.to_string()))?.serialize();
                        let privk = pk.private_key().map_err(|e| core_err(e.to_string()))?.serialize();
                        d.save_pre_key(pni, id, &pubk, &privk)?;
                        last_id = id;
                    }
                    d.advance_pre_key_id(true, last_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            let owned: Vec<(PreKeyId, PublicKey)> = batch
                .iter()
                .map(|k| Ok((k.id()?, k.public_key()?)))
                .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
                .map_err(|e| core_err(e.to_string()))?;
            let refs: Vec<PublicEcPreKey<'_>> = owned
                .iter()
                .map(|(id, pk)| PublicEcPreKey { key_id: *id, public_key: pk })
                .collect();
            conn.require_grpc()
                .await
                .set_one_time_ec_pre_keys(ServiceIdKind::Pni, refs)
                .await
                .map_err(|e| core_err(format!("replenish PNI EC prekeys: {e:?}")))?;
            replenished = true;
        }
        if counts.pni_kem_pre_key_count < PREKEY_LOW_WATERMARK {
            let start = {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.next_kyber_pre_key_id(true, pni)
            };
            let batch = generate_one_time_kyber_batch(pni_priv, start, ONE_TIME_PREKEY_COUNT)?;
            {
                let d = db.lock().map_err(|_| core_err("db poisoned".into()))?;
                verify_active_account(&d, Some(pni))?;
                d.in_savepoint("aizu_replenish_pni_kpk", || {
                    let mut last_id = start;
                    for kp in &batch {
                        let id: u32 = kp.id().map_err(|e| core_err(e.to_string()))?.into();
                        let ser = kp.serialize().map_err(|e| core_err(e.to_string()))?;
                        d.save_kyber_pre_key(pni, id, &ser, false)?;
                        last_id = id;
                    }
                    d.advance_kyber_pre_key_id(true, last_id.saturating_add(1))?;
                    Ok(())
                })?;
            }
            let owned: Vec<(KyberPreKeyId, kem::PublicKey, Vec<u8>)> = batch
                .iter()
                .map(|k| Ok((k.id()?, k.public_key()?, k.signature()?)))
                .collect::<Result<Vec<_>, libsignal_protocol::SignalProtocolError>>()
                .map_err(|e| core_err(e.to_string()))?;
            let refs: Vec<PublicKemPreKey<'_>> = owned
                .iter()
                .map(|(id, pk, sig)| PublicKemPreKey {
                    key_id: *id,
                    public_key: pk,
                    signature: std::borrow::Cow::Borrowed(sig.as_slice()),
                })
                .collect();
            conn.require_grpc()
                .await
                .set_one_time_kem_pre_keys(ServiceIdKind::Pni, refs)
                .await
                .map_err(|e| core_err(format!("replenish PNI Kyber prekeys: {e:?}")))?;
            replenished = true;
        }
    }

    Ok(replenished)
}

/// Choose a sensible linked-device label (e.g. `"Aizu (hostname)"`).
pub fn default_device_name() -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match host {
        Some(h) => format!("Aizu ({h})"),
        None => "Aizu".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SignalDbStore;
    use aizu_keyring::os_crypt::SecretHexKey;
    use libsignal_protocol::{KyberPreKeyStore, PreKeyStore, SignedPreKeyStore};
    use std::sync::{Arc, Mutex};

    #[test]
    fn provision_envelope_decrypt_prekey_gen_and_db_bootstrap_roundtrip() {
        let mut rng = rand::rng();
        let recv_state = libsignal_provisioning::RecvProvisionCiphertextState::generate(&mut rng);
        let qr_pub = recv_state.public_key();

        let aci_uuid = Uuid::new_v4();
        let pni_uuid = Uuid::new_v4();
        let aci_kp = KeyPair::generate(&mut rng);
        let pni_kp = KeyPair::generate(&mut rng);
        let profile_key = vec![0x42u8; 32];

        let prov_msg = ProvisionMessage {
            aci_identity_key_public: Some(aci_kp.public_key.serialize().into_vec()),
            aci_identity_key_private: Some(aci_kp.private_key.serialize()),
            pni_identity_key_public: Some(pni_kp.public_key.serialize().into_vec()),
            pni_identity_key_private: Some(pni_kp.private_key.serialize()),
            aci_binary: Some(aci_uuid.as_bytes().to_vec()),
            pni_binary: Some(pni_uuid.as_bytes().to_vec()),
            number: Some("+15551234567".into()),
            provisioning_code: Some("123456".into()),
            profile_key: Some(profile_key.clone()),
            ..Default::default()
        };

        let envelope = libsignal_provisioning::encrypt_provision_message(
            &mut rng,
            &qr_pub,
            &prov_msg.encode_to_vec(),
        )
        .expect("encrypt provision envelope");

        let parsed = decrypt_and_parse_provision_envelope(&recv_state, &envelope)
            .expect("decrypt provision envelope");
        assert_eq!(parsed.aci, aci_uuid.hyphenated().to_string());
        assert_eq!(parsed.pni.as_deref(), Some(format!("PNI:{}", pni_uuid.hyphenated()).as_str()));
        assert_eq!(parsed.e164.as_deref(), Some("+15551234567"));
        assert_eq!(parsed.provisioning_code, "123456");
        assert_eq!(parsed.profile_key.as_deref(), Some(profile_key.as_slice()));

        let aci_keys = generate_identity_prekeys(&parsed.aci_identity_priv, 8).expect("aci prekeys");
        let pni_keys = generate_identity_prekeys(
            parsed.pni_identity_priv.as_deref().unwrap(),
            8,
        )
        .expect("pni prekeys");

        let req_json = build_link_device_request_json(&parsed, "Aizu Test", &aci_keys, Some(&pni_keys))
            .expect("link json");
        assert_eq!(req_json["verificationCode"], "123456");
        assert!(req_json["accountAttributes"]["name"].as_str().is_some());
        assert!(req_json["aciSignedPreKey"]["signature"].as_str().is_some());
        assert!(req_json["aciPqLastResortPreKey"]["publicKey"].as_str().is_some());
        assert!(req_json["pniPqLastResortPreKey"]["publicKey"].as_str().is_some());

        // Persist into a fresh SQLCipher database and verify credentials + stores reload cleanly!
        let dir = tempfile::tempdir().expect("tempdir");
        let key = SecretHexKey::generate();
        let db = SignalDb::open(dir.path(), &key).expect("open db");
        let creds = AccountCredentials {
            aci: parsed.aci.clone(),
            device_id: 2,
            pni: parsed.pni.clone(),
            e164: parsed.e164.clone(),
            password: generate_device_password(),
            profile_key: parsed.profile_key.clone(),
            aci_identity_pub: parsed.aci_identity_pub.clone(),
            aci_identity_priv: parsed.aci_identity_priv.clone(),
            aci_registration_id: aci_keys.registration_id,
            pni_identity_pub: parsed.pni_identity_pub.clone(),
            pni_identity_priv: parsed.pni_identity_priv.clone(),
            pni_registration_id: Some(pni_keys.registration_id),
            sender_certificate: None,
        };
        let sample_aep = "a".repeat(64);
        let sample_mrbk = [0x5Au8; 32];
        persist_linked_account(
            &db,
            &creds,
            &aci_keys,
            Some(&pni_keys),
            None,
            None,
            Some(&sample_aep),
            Some(&sample_mrbk),
            Some(true),
        )
        .expect("persist");
        assert!(
            db.get_setting_bool("read-receipt-setting", false),
            "ProvisionMessage.readReceipts must be persisted at link time"
        );
        assert_eq!(
            db.load_item_bytes("masterKey").as_deref(),
            Some(derive_master_key_from_aep(&sample_aep).as_slice()),
            "persist_linked_account must derive and persist masterKey from accountEntropyPool"
        );
        assert_eq!(
            db.load_item_bytes("backupMediaRootKey").as_deref(),
            Some(sample_mrbk.as_slice()),
            "persist_linked_account must persist mediaRootBackupKey into Desktop's backupMediaRootKey item"
        );
        assert!(
            db.get_setting_bool("aizuNeedsStorageSync", false),
            "freshly linked account must schedule an initial Storage Service sync"
        );
        assert!(
            db.get_setting_bool("aizuAwaitingInitialContactSync", false),
            "linked account must keep aizuAwaitingInitialContactSync true until Contacts sync arrives"
        );

        // Round 11 GPT H10: same-account relink with `read_receipts = None` MUST reset
        // `read-receipt-setting` back to `false` (matching Desktop ProvisioningCipher.node.ts:151)!
        let wiped_same = persist_linked_account(
            &db,
            &creds,
            &aci_keys,
            Some(&pni_keys),
            None,
            None,
            None,
            None,
            None,
        )
        .expect("same-account relink with absent readReceipts");
        assert!(!wiped_same, "same-account relink must return wiped_different_account=false");
        assert!(
            !db.get_setting_bool("read-receipt-setting", true),
            "same-account relink with absent readReceipts must reset read-receipt-setting to false"
        );

        let reloaded = db.account_credentials().expect("reload credentials");
        assert_eq!(reloaded.aci, creds.aci);
        assert_eq!(reloaded.device_id, 2);
        assert_eq!(reloaded.pni, creds.pni);
        assert_eq!(reloaded.aci_registration_id, aci_keys.registration_id);
        assert!(db.find_conversation_id_by_service_id(&creds.aci).is_some(), "Note to Self created");

        let db_arc = Arc::new(Mutex::new(db));
        let aci_store = SignalDbStore::for_aci(Arc::clone(&db_arc), &reloaded).expect("aci store");
        let pni_store = SignalDbStore::for_pni(Arc::clone(&db_arc), &reloaded)
            .expect("pni present")
            .expect("pni store");
        futures_lite_poll(async {
            assert!(aci_store.get_signed_pre_key(SignedPreKeyId::from(1u32)).await.is_ok());
            assert!(aci_store.get_pre_key(PreKeyId::from(8u32)).await.is_ok());
            assert!(aci_store.get_kyber_pre_key(KyberPreKeyId::from(1u32)).await.is_ok());
            assert!(aci_store.get_kyber_pre_key(KyberPreKeyId::from(9u32)).await.is_ok());
            assert!(pni_store.get_signed_pre_key(SignedPreKeyId::from(1u32)).await.is_ok());
            assert!(pni_store.get_kyber_pre_key(KyberPreKeyId::from(1u32)).await.is_ok());
        });
    }

    #[test]
    fn one_time_kyber_batch_wraparound_never_overwrites_last_resort_id_1() {
        let mut rng = rand::rng();
        let kp = KeyPair::generate(&mut rng);
        let priv_bytes = kp.private_key.serialize();
        let batch = generate_one_time_kyber_batch(&priv_bytes, 0x00FF_FFDD, 8).expect("kyber batch");
        assert_eq!(batch.len(), 8);
        assert!(
            batch.iter().all(|k| u32::from(k.id().unwrap()) >= 2),
            "one-time Kyber prekey IDs must never collide with last-resort ID 1"
        );
        // Verify wrap happened cleanly into 2, 3, ...
        assert!(batch.iter().any(|k| u32::from(k.id().unwrap()) == 2));
    }

    fn futures_lite_poll<F: std::future::Future<Output = ()>>(fut: F) {
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(()) => {}
            std::task::Poll::Pending => panic!("store futures must resolve synchronously"),
        }
    }
}
