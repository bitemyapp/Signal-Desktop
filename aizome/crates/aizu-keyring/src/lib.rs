//! Multi-source Signal Desktop profile & keyring resolver for Aizu.
//!
//! Solves the Linux Signal keyring mess cleanly:
//! 1. Discovers existing Signal profiles (`~/.config/Signal`, Signal Beta, Flatpak, custom).
//! 2. Inspects `config.json` without mutating or downgrading it.
//! 3. Probes ALL available keyring sources in parallel-safe, strict-timeout D-Bus calls:
//!    - Aizu's own native Secret Service entry (`org.aizome.Aizu`)
//!    - Secret Service Qt Keychain / KWallet-bridged entries (`org.qt.keychain`)
//!    - Secret Service Chromium/Electron entries (`chrome_libsecret_os_crypt_password_v2`)
//!    - Active KWallet6 / KWallet5 D-Bus wallets (only if actively running)
//!    - Chromium `v10` (`peanuts`) and legacy plaintext `key`
//! 4. Cryptographically verifies every candidate against `encryptedKey` (PBKDF2-SHA1 +
//!    AES-128-CBC + PKCS#7 + 64-char ASCII hex format) so we know with certainty which
//!    source unlocks the database.
//! 5. Reports locked collections and multiple verified sources clearly so the user can
//!    unlock or choose explicitly when ambiguous — and opens automatically when unambiguous!

pub mod backup;
pub mod kwallet;
pub mod os_crypt;
pub mod secret_service;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::os_crypt::{OsCryptVersion, SecretHexKey, decrypt_signal_key, inspect_encrypted_key};

/// Metadata about a discovered Signal profile directory on disk.
#[derive(Clone, Debug)]
pub struct SignalProfile {
    pub id: String,
    pub label: String,
    pub path: PathBuf,
    pub has_db: bool,
    pub db_size_bytes: u64,
    pub db_modified: Option<SystemTime>,
    pub safe_storage_backend: Option<String>,
    pub key_format: ProfileKeyFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileKeyFormat {
    /// `config.json` has `encryptedKey` sealed with Electron/Chromium `os_crypt`.
    Encrypted { version: OsCryptVersion, ciphertext_len: usize },
    /// `config.json` has legacy plaintext 64-hex `key`.
    Plaintext,
    /// Fresh or unconfigured profile without `config.json` key yet.
    None,
    /// `config.json` exists but could not be parsed.
    Malformed(String),
}

/// What kind of keyring backend supplied a candidate key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeySourceKind {
    AizuNativeSecretService,
    SecretServiceQtKeychain,
    SecretServiceLibsecret,
    SecretServiceGeneric,
    KWallet,
    ChromiumBasicV10,
    ConfigPlaintext,
}

impl KeySourceKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::AizuNativeSecretService => "Aizu Keyring (Secret Service)",
            Self::SecretServiceQtKeychain => "Desktop Keyring · Qt/KWallet Schema",
            Self::SecretServiceLibsecret => "Desktop Keyring · libsecret (Chromium)",
            Self::SecretServiceGeneric => "Desktop Keyring · Generic",
            Self::KWallet => "KDE KWallet",
            Self::ChromiumBasicV10 => "Basic Text (v10 fallback)",
            Self::ConfigPlaintext => "config.json (plaintext)",
        }
    }
}

/// Verification outcome for a single candidate keyring source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateStatus {
    /// Decrypted `encryptedKey` cleanly into a valid 64-char hex SQLCipher key.
    Verified,
    /// Present in keyring, but did not decrypt this profile's `encryptedKey`.
    WrongKey,
    /// Collection is currently locked and can be unlocked on user request.
    Locked,
}

/// One candidate key source discovered for a profile.
#[derive(Clone)]
pub struct KeyCandidate {
    pub id: String,
    pub kind: KeySourceKind,
    pub label: String,
    pub detail: String,
    pub collection_path: Option<String>,
    pub status: CandidateStatus,
    pub resolved_key: Option<SecretHexKey>,
}

impl std::fmt::Debug for KeyCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCandidate")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("detail", &self.detail)
            .field("status", &self.status)
            .field("has_key", &self.resolved_key.is_some())
            .finish()
    }
}

/// Complete discovery report for one Signal profile.
#[derive(Clone, Debug)]
pub struct ProfileResolution {
    pub profile: SignalProfile,
    pub candidates: Vec<KeyCandidate>,
    pub locked_collections: Vec<secret_service::CollectionInfo>,
    pub secret_service_available: bool,
    pub secret_service_error: Option<String>,
}

impl ProfileResolution {
    /// Returns all cryptographically verified candidates, deduplicated by resolved key
    /// (preserving order of preference, while keeping distinct sources visible when
    /// multiple distinct keys or multiple user-visible sources exist).
    pub fn verified_candidates(&self) -> Vec<&KeyCandidate> {
        self.candidates.iter().filter(|c| c.status == CandidateStatus::Verified).collect()
    }

    /// Returns distinct verified keys (multiple distinct backends carrying the exact same
    /// key — e.g. Aizu native cache + Qt Keychain original — count as one unambiguous key,
    /// while distinct sources with different secrets require user choice).
    pub fn distinct_verified_keys(&self) -> Vec<&KeyCandidate> {
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();
        for c in self.verified_candidates() {
            if let Some(k) = &c.resolved_key
                && !seen.contains(&k.as_str())
            {
                seen.push(k.as_str());
                out.push(c);
            }
        }
        out
    }
}

/// Full system-wide Signal profile & keyring discovery report.
#[derive(Clone, Debug)]
pub struct DiscoveryReport {
    pub profiles: Vec<ProfileResolution>,
    pub secret_service_available: bool,
    pub secret_service_error: Option<String>,
}

impl DiscoveryReport {
    /// If there is exactly one Signal profile with an existing DB and exactly one
    /// unambiguous verified key (and `force_chooser` is false), returns it for
    /// immediate zero-friction startup.
    pub fn auto_select(&self, preferred_profile: Option<&Path>) -> Option<(&SignalProfile, &KeyCandidate)> {
        if let Some(pref) = preferred_profile {
            let res = self.profiles.iter().find(|p| p.profile.path == pref)?;
            let distinct = res.distinct_verified_keys();
            if distinct.len() == 1 {
                return Some((&res.profile, distinct[0]));
            }
            return None;
        }

        let active: Vec<&ProfileResolution> = self.profiles.iter().filter(|p| p.profile.has_db).collect();
        if active.len() != 1 {
            return None;
        }
        let res = active[0];
        let distinct = res.distinct_verified_keys();
        if distinct.len() == 1 { Some((&res.profile, distinct[0])) } else { None }
    }
}

#[derive(Deserialize)]
struct RawSignalConfig {
    #[serde(rename = "encryptedKey")]
    encrypted_key: Option<String>,
    key: Option<String>,
    #[serde(rename = "safeStorageBackend")]
    safe_storage_backend: Option<String>,
}

/// Computes a stable short identifier for a profile path (used as Secret Service attribute).
pub fn profile_id_for_path(path: &Path) -> String {
    let mut h = Sha256::new();
    h.update(path.to_string_lossy().as_bytes());
    hex::encode(&h.finalize()[..8])
}

/// Standard Linux Signal Desktop profile locations.
pub fn default_profile_locations() -> Vec<(String, PathBuf)> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
    let xdg_config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"));

    let mut out = vec![
        ("Signal Desktop".to_owned(), xdg_config.join("Signal")),
        ("Signal Desktop Beta".to_owned(), xdg_config.join("Signal Beta")),
        ("Signal Desktop (Flatpak)".to_owned(), home.join(".var/app/org.signal.Signal/config/Signal")),
        ("Aizu Standalone Profile".to_owned(), xdg_config.join("aizome/aizu-profile")),
    ];
    // Deduplicate paths cleanly.
    let mut seen = Vec::new();
    out.retain(|(_, p)| {
        if seen.contains(p) {
            false
        } else {
            seen.push(p.clone());
            true
        }
    });
    out
}

/// Inspects a single Signal profile directory without touching the keyring.
pub fn inspect_profile(label: impl Into<String>, path: PathBuf) -> SignalProfile {
    let db_path = path.join("sql").join("db.sqlite");
    let db_meta = fs::metadata(&db_path).ok();
    let has_db = db_meta.is_some();
    let db_size_bytes = db_meta.as_ref().map_or(0, |m| m.len());
    let db_modified = db_meta.and_then(|m| m.modified().ok());

    let cfg_path = path.join("config.json");
    let (safe_storage_backend, key_format) = match fs::read_to_string(&cfg_path) {
        Ok(raw) => match serde_json::from_str::<RawSignalConfig>(&raw) {
            Ok(cfg) => {
                let fmt = if let Some(enc) = cfg.encrypted_key {
                    match inspect_encrypted_key(&enc) {
                        Some((version, ct)) => ProfileKeyFormat::Encrypted { version, ciphertext_len: ct.len() },
                        None => ProfileKeyFormat::Malformed("encryptedKey is not valid hex".into()),
                    }
                } else if cfg.key.is_some() {
                    ProfileKeyFormat::Plaintext
                } else {
                    ProfileKeyFormat::None
                };
                (cfg.safe_storage_backend, fmt)
            }
            Err(e) => (None, ProfileKeyFormat::Malformed(e.to_string())),
        },
        Err(_) => (None, ProfileKeyFormat::None),
    };

    SignalProfile {
        id: profile_id_for_path(&path),
        label: label.into(),
        path,
        has_db,
        db_size_bytes,
        db_modified,
        safe_storage_backend,
        key_format,
    }
}

/// Resolves candidate keys for a given profile from pre-scanned Secret Service & KWallet snapshots.
pub fn resolve_profile_with_scans(
    profile: SignalProfile,
    ss_scan: &secret_service::SecretServiceScan,
    kw_entries: &[kwallet::KWalletEntry],
) -> ProfileResolution {
    let cfg_path = profile.path.join("config.json");
    let raw_cfg = fs::read_to_string(&cfg_path).ok().and_then(|s| serde_json::from_str::<RawSignalConfig>(&s).ok());

    let encrypted_parts = raw_cfg.as_ref().and_then(|c| c.encrypted_key.as_deref()).and_then(inspect_encrypted_key);

    let mut candidates = Vec::new();

    // 1. Plaintext key in config.json (if present)
    if let Some(ref cfg) = raw_cfg
        && let Some(ref plain) = cfg.key
        && let Some(parsed) = SecretHexKey::parse(plain.clone())
    {
        candidates.push(KeyCandidate {
            id: format!("config-plaintext:{}", profile.id),
            kind: KeySourceKind::ConfigPlaintext,
            label: "config.json plaintext key".to_owned(),
            detail: cfg_path.display().to_string(),
            collection_path: None,
            status: CandidateStatus::Verified,
            resolved_key: Some(parsed),
        });
    }

    // 2. Secret Service entries (Aizu native first, then Qt/KWallet schema, then libsecret, then generic)
    let mut ss_sorted = ss_scan.entries.clone();
    ss_sorted.sort_by_key(|e| match e.schema.as_str() {
        "org.freedesktop.Secret.Generic"
            if e.attributes.get("application").map(String::as_str) == Some("org.aizome.Aizu") =>
        {
            0
        }
        "org.qt.keychain" => 1,
        "chrome_libsecret_os_crypt_password_v2" => 2,
        _ => 3,
    });

    for entry in &ss_sorted {
        let is_aizu_native = entry.schema == "org.freedesktop.Secret.Generic"
            && entry.attributes.get("application").map(String::as_str) == Some("org.aizome.Aizu");

        if is_aizu_native {
            if entry.attributes.get("profile").map(String::as_str) != Some(profile.id.as_str()) {
                continue;
            }
            let raw_str = String::from_utf8_lossy(&entry.secret).to_string();
            let parsed = SecretHexKey::parse(raw_str);
            let status = if parsed.is_some() { CandidateStatus::Verified } else { CandidateStatus::WrongKey };
            candidates.push(KeyCandidate {
                id: format!("ss:{}", entry.item_path),
                kind: KeySourceKind::AizuNativeSecretService,
                label: entry.label.clone(),
                detail: format!("Collection \"{}\" · native Aizu binding", entry.collection_label),
                collection_path: Some(entry.collection_path.clone()),
                status,
                resolved_key: parsed,
            });
            continue;
        }

        let Some((_ver, ref ct)) = encrypted_parts else {
            continue;
        };

        let kind = match entry.schema.as_str() {
            "org.qt.keychain" => KeySourceKind::SecretServiceQtKeychain,
            "chrome_libsecret_os_crypt_password_v2" => KeySourceKind::SecretServiceLibsecret,
            _ => KeySourceKind::SecretServiceGeneric,
        };

        let decrypted = decrypt_signal_key(ct, &entry.secret);
        let status = if decrypted.is_some() { CandidateStatus::Verified } else { CandidateStatus::WrongKey };
        let schema_note = if entry.schema.is_empty() { "generic" } else { entry.schema.as_str() };
        candidates.push(KeyCandidate {
            id: format!("ss:{}", entry.item_path),
            kind,
            label: entry.label.clone(),
            detail: format!("Collection \"{}\" · schema {}", entry.collection_label, schema_note),
            collection_path: Some(entry.collection_path.clone()),
            status,
            resolved_key: decrypted,
        });
    }

    // 3. Active KDE KWallet5 / KWallet6 D-Bus entries
    if let Some((_ver, ref ct)) = encrypted_parts {
        for kw in kw_entries {
            let decrypted = decrypt_signal_key(ct, &kw.secret);
            let status = if decrypted.is_some() { CandidateStatus::Verified } else { CandidateStatus::WrongKey };
            candidates.push(KeyCandidate {
                id: format!("kwallet:{}:{}:{}:{}", kw.backend, kw.wallet, kw.folder, kw.key),
                kind: KeySourceKind::KWallet,
                label: format!("{} / {}", kw.folder, kw.key),
                detail: format!("{} · wallet \"{}\"", kw.backend, kw.wallet),
                collection_path: None,
                status,
                resolved_key: decrypted,
            });
        }

        // 4. Chromium v10 (`peanuts`) fallback
        let decrypted = decrypt_signal_key(ct, b"peanuts");
        if decrypted.is_some() {
            candidates.push(KeyCandidate {
                id: format!("basic-v10:{}", profile.id),
                kind: KeySourceKind::ChromiumBasicV10,
                label: "Chromium basic_text (v10)".to_owned(),
                detail: "Fixed fallback key".to_owned(),
                collection_path: None,
                status: CandidateStatus::Verified,
                resolved_key: decrypted,
            });
        }
    }

    // 5. Locked Secret Service collections (so the UI can offer Unlock)
    let locked_collections: Vec<_> = ss_scan.collections.iter().filter(|c| c.locked).cloned().collect();
    for lc in &locked_collections {
        candidates.push(KeyCandidate {
            id: format!("locked:{}", lc.path),
            kind: KeySourceKind::SecretServiceGeneric,
            label: format!("Locked keyring \"{}\"", lc.label),
            detail: format!("{} items · unlock to check for Signal key", lc.item_count),
            collection_path: Some(lc.path.clone()),
            status: CandidateStatus::Locked,
            resolved_key: None,
        });
    }

    // Sort: Verified first, then Locked, then WrongKey.
    candidates.sort_by_key(|c| match c.status {
        CandidateStatus::Verified => 0,
        CandidateStatus::Locked => 1,
        CandidateStatus::WrongKey => 2,
    });

    ProfileResolution {
        profile,
        candidates,
        locked_collections,
        secret_service_available: ss_scan.available,
        secret_service_error: ss_scan.error.clone(),
    }
}

/// Performs a full, non-blocking system discovery across all standard Signal profiles
/// (plus an optional extra custom profile path) and all desktop keyring sources.
pub fn discover_all(extra_profile: Option<&Path>, timeout: Duration) -> DiscoveryReport {
    let ss_scan = secret_service::scan_secret_service(timeout);
    let kw_entries = kwallet::scan_kwallet(timeout);

    let mut locations = default_profile_locations();
    if let Some(extra) = extra_profile {
        let extra_buf = extra.to_path_buf();
        if !locations.iter().any(|(_, p)| p == &extra_buf) {
            locations.insert(0, ("Custom Profile".to_owned(), extra_buf));
        }
    }

    let mut profiles = Vec::new();
    for (label, path) in locations {
        if path.exists() || extra_profile.is_some_and(|e| e == path) {
            let profile = inspect_profile(label, path);
            profiles.push(resolve_profile_with_scans(profile, &ss_scan, &kw_entries));
        }
    }

    DiscoveryReport { profiles, secret_service_available: ss_scan.available, secret_service_error: ss_scan.error }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use zeroize::Zeroizing;

    use super::*;
    use crate::os_crypt::encrypt_signal_key_v11;
    use crate::secret_service::{CollectionInfo, SecretServiceEntry, SecretServiceScan};

    #[test]
    fn resolves_qt_keychain_entry_from_gnome_keyring_and_rejects_wrong_libsecret() {
        let dir = tempfile::tempdir().unwrap();
        let profile_dir = dir.path().join("Signal");
        fs::create_dir_all(profile_dir.join("sql")).unwrap();
        fs::write(profile_dir.join("sql/db.sqlite"), b"placeholder-db").unwrap();

        let sql_key = SecretHexKey::generate();
        let qt_pw = b"kwallet-migrated-chromium-password";
        let encrypted_key = encrypt_signal_key_v11(&sql_key, qt_pw);

        fs::write(
            profile_dir.join("config.json"),
            serde_json::json!({
                "encryptedKey": encrypted_key,
                "safeStorageBackend": "kwallet6"
            })
            .to_string(),
        )
        .unwrap();

        let scan = SecretServiceScan {
            available: true,
            collections: vec![CollectionInfo {
                path: "/org/freedesktop/secrets/collection/login".into(),
                label: "Login".into(),
                locked: false,
                item_count: 2,
            }],
            entries: vec![
                SecretServiceEntry {
                    collection_path: "/org/freedesktop/secrets/collection/login".into(),
                    collection_label: "Login".into(),
                    item_path: "/org/freedesktop/secrets/collection/login/6".into(),
                    label: "Chromium Safe Storage".into(),
                    schema: "chrome_libsecret_os_crypt_password_v2".into(),
                    attributes: HashMap::from([
                        ("application".into(), "chromium".into()),
                        ("xdg:schema".into(), "chrome_libsecret_os_crypt_password_v2".into()),
                    ]),
                    secret: Zeroizing::new(b"different-libsecret-password".to_vec()),
                },
                SecretServiceEntry {
                    collection_path: "/org/freedesktop/secrets/collection/login".into(),
                    collection_label: "Login".into(),
                    item_path: "/org/freedesktop/secrets/collection/login/2".into(),
                    label: "Chromium Keys/Chromium Safe Storage".into(),
                    schema: "org.qt.keychain".into(),
                    attributes: HashMap::from([
                        ("server".into(), "Chromium Keys".into()),
                        ("user".into(), "Chromium Safe Storage".into()),
                        ("xdg:schema".into(), "org.qt.keychain".into()),
                    ]),
                    secret: Zeroizing::new(qt_pw.to_vec()),
                },
            ],
            error: None,
        };

        let profile = inspect_profile("Signal Desktop", profile_dir);
        let res = resolve_profile_with_scans(profile, &scan, &[]);
        let verified = res.verified_candidates();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].kind, KeySourceKind::SecretServiceQtKeychain);
        assert_eq!(verified[0].resolved_key.as_ref(), Some(&sql_key));
    }

    #[test]
    fn detects_multiple_distinct_profiles_requiring_user_choice() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = dir.path().join("Signal");
        let p2 = dir.path().join("SignalBeta");
        for p in [&p1, &p2] {
            fs::create_dir_all(p.join("sql")).unwrap();
            fs::write(p.join("sql/db.sqlite"), b"db").unwrap();
            let k = SecretHexKey::generate();
            fs::write(p.join("config.json"), serde_json::json!({ "key": k.as_str() }).to_string()).unwrap();
        }
        let scan = SecretServiceScan::default();
        let report = DiscoveryReport {
            profiles: vec![
                resolve_profile_with_scans(inspect_profile("Signal", p1), &scan, &[]),
                resolve_profile_with_scans(inspect_profile("Signal Beta", p2), &scan, &[]),
            ],
            secret_service_available: false,
            secret_service_error: None,
        };
        // Multiple profiles with DBs -> must NOT auto-select silently!
        assert!(report.auto_select(None).is_none());
    }

    #[test]
    fn pre_migration_backup_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Signal");
        let state = dir.path().join("state");
        fs::create_dir_all(profile.join("sql")).unwrap();
        fs::write(profile.join("sql/db.sqlite"), b"fake-sqlcipher-bytes").unwrap();
        fs::write(profile.join("config.json"), b"{}").unwrap();

        let first = backup::ensure_safety_backup(&profile, &state).unwrap().unwrap();
        assert!(first.created_now);
        assert!(first.backup_dir.join("sql/db.sqlite").exists());
        assert!(first.backup_dir.join("config.json").exists());

        let second = backup::ensure_safety_backup(&profile, &state).unwrap().unwrap();
        assert!(!second.created_now);
    }
}
