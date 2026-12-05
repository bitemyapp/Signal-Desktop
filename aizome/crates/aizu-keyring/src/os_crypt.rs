//! Chromium / Electron Linux `os_crypt` (`v10` / `v11`) encryption and decryption
//! for Signal Desktop's `config.json` `encryptedKey`.
//!
//! Reference: Chromium `components/os_crypt/sync/os_crypt_linux.cc`.
//! - Salt: `"saltysalt"`
//! - Iterations: 1 (PBKDF2-HMAC-SHA1 -> 16-byte AES-128 key)
//! - IV: 16 ASCII space bytes (`0x20`)
//! - Cipher: AES-128-CBC with PKCS#7 padding
//! - Prefix: `b"v11"` (keyring secret) or `b"v10"` (`"peanuts"` fixed fallback)

use aes::Aes128;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const SALT: &[u8] = b"saltysalt";
const IV: [u8; 16] = [b' '; 16];
const ITERATIONS: u32 = 1;

/// Which Chromium `os_crypt` ciphertext version `encryptedKey` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsCryptVersion {
    /// Fixed fallback secret (`"peanuts"`).
    V10,
    /// Desktop keyring secret (GNOME Keyring / Secret Service / KWallet).
    V11,
    /// Unrecognized prefix.
    Unknown,
}

/// A 64-character hex SQLCipher key held in zeroizing memory.
/// Never prints its bytes in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretHexKey(Zeroizing<String>);

impl SecretHexKey {
    /// Validates and wraps a 64-character ASCII hexadecimal SQLCipher key.
    pub fn parse(raw: String) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(Self(Zeroizing::new(trimmed.to_ascii_lowercase())))
        } else {
            None
        }
    }

    /// Generates a cryptographically random 256-bit (64-hex) SQLCipher key for a new profile.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes);
        let s = hex::encode(bytes);
        bytes.zeroize();
        Self(Zeroizing::new(s))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SecretHexKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretHexKey(<redacted len={}>)", self.0.len())
    }
}

impl std::fmt::Display for SecretHexKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted key len={}>", self.0.len())
    }
}

/// Inspects the version prefix (`v10` / `v11`) of a hex-encoded `encryptedKey`.
pub fn inspect_encrypted_key(encrypted_key_hex: &str) -> Option<(OsCryptVersion, Vec<u8>)> {
    let raw = hex::decode(encrypted_key_hex.trim()).ok()?;
    if raw.len() < 19 {
        return None;
    }
    let version = match &raw[..3] {
        b"v10" => OsCryptVersion::V10,
        b"v11" => OsCryptVersion::V11,
        _ => OsCryptVersion::Unknown,
    };
    Some((version, raw[3..].to_vec()))
}

/// Attempts to decrypt a Chromium Linux `v10`/`v11` ciphertext using `password`
/// and validates that the plaintext is a valid 64-char ASCII hex SQLCipher key.
pub fn decrypt_signal_key(ciphertext: &[u8], password: &[u8]) -> Option<SecretHexKey> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let mut derived = [0u8; 16];
    pbkdf2_hmac::<Sha1>(password, SALT, ITERATIONS, &mut derived);

    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let dec = Aes128CbcDec::new_from_slices(&derived, &IV).ok()?;
    let pt = dec.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?;
    derived.zeroize();

    let s = std::str::from_utf8(pt).ok()?.to_owned();
    SecretHexKey::parse(s)
}

/// Encrypts a 64-char hex SQLCipher key into Chromium Linux `v11` hex format
/// (used for testing and for creating fresh Signal-Desktop-compatible profiles).
pub fn encrypt_signal_key_v11(hex_key: &SecretHexKey, password: &[u8]) -> String {
    let mut derived = [0u8; 16];
    pbkdf2_hmac::<Sha1>(password, SALT, ITERATIONS, &mut derived);

    let pt = hex_key.as_str().as_bytes();
    let mut buf = vec![0u8; pt.len() + 16];
    buf[..pt.len()].copy_from_slice(pt);
    let enc = Aes128CbcEnc::new_from_slices(&derived, &IV).expect("valid key/iv");
    let ct = enc.encrypt_padded_mut::<Pkcs7>(&mut buf, pt.len()).expect("valid padding");
    derived.zeroize();

    let mut out = Vec::with_capacity(3 + ct.len());
    out.extend_from_slice(b"v11");
    out.extend_from_slice(ct);
    hex::encode(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_v11_key() {
        let key = SecretHexKey::generate();
        let pw = b"super-secret-keyring-password";
        let encrypted = encrypt_signal_key_v11(&key, pw);

        let (ver, ct) = inspect_encrypted_key(&encrypted).expect("valid hex");
        assert_eq!(ver, OsCryptVersion::V11);
        assert_eq!(ct.len(), 80);

        let dec = decrypt_signal_key(&ct, pw).expect("decrypt with right password");
        assert_eq!(dec, key);

        assert!(decrypt_signal_key(&ct, b"wrong-password").is_none());
        assert!(decrypt_signal_key(&ct, b"peanuts").is_none());
    }

    #[test]
    fn debug_redacts_secret_bytes() {
        let key = SecretHexKey::generate();
        let dbg = format!("{key:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains(key.as_str()));
    }
}
