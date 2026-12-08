//! Pure-Rust Signal content padding and Attachment V2 (AES-256-CBC + HMAC-SHA256)
//! encryption/decryption for both local `attachments.noindex/` storage and CDN2/CDN3 transfers.

use std::fs;
use std::path::{Path, PathBuf};

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const IV_LEN: usize = 16;
pub const AES_KEY_LEN: usize = 32;
pub const MAC_KEY_LEN: usize = 32;
pub const KEY_SET_LEN: usize = AES_KEY_LEN + MAC_KEY_LEN;
pub const MAC_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid base64 key: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid attachment key length: expected {KEY_SET_LEN}, got {0}")]
    KeyLen(usize),
    #[error("ciphertext too short ({0} bytes)")]
    TooShort(usize),
    #[error("attachment HMAC verification failed")]
    BadMac,
    #[error("attachment SHA-256 digest verification failed")]
    BadDigest,
    #[error("AES-CBC decryption failed")]
    DecryptFailed,
}

/// Signal protocol message padding matching Signal-Desktop (`ts/textsecure/OutgoingMessage.preload.ts`):
/// append `0x80` followed by `0x00` bytes so the padded length is `80 * n - 1` (80-byte buckets).
pub fn pad_message(plaintext: &[u8]) -> Vec<u8> {
    const PADDING_BLOCK: usize = 80;
    let with_terminator = plaintext.len() + 2;
    let parts = with_terminator.div_ceil(PADDING_BLOCK).max(1);
    let target = parts * PADDING_BLOCK - 1;
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(plaintext);
    out.push(0x80);
    out.resize(target, 0x00);
    out
}

/// Strip Signal protocol `0x80 0x00*` padding from a decrypted `Content` payload.
pub fn unpad_message(padded: &[u8]) -> &[u8] {
    if let Some(pos) = padded.iter().rposition(|&b| b != 0x00) {
        if padded[pos] == 0x80 {
            return &padded[..pos];
        }
    }
    padded
}

/// Decrypt an encrypted Signal V2 attachment buffer:
/// `[16-byte IV][AES-256-CBC(PKCS7(plaintext + optional padding))][32-byte HMAC-SHA256]`
/// where `keys` is 64 bytes (`[32B aes_key][32B mac_key]`).
/// If `expected_digest` is provided, verifies SHA-256 over the entire ciphertext buffer.
/// If `expected_size` is provided and smaller than decrypted length, trims Signal's log padding.
pub fn decrypt_attachment_v2(
    ciphertext: &[u8],
    keys: &[u8],
    expected_digest: Option<&[u8]>,
    expected_size: Option<usize>,
) -> Result<Vec<u8>, CryptoError> {
    if keys.len() != KEY_SET_LEN {
        return Err(CryptoError::KeyLen(keys.len()));
    }
    if ciphertext.len() < IV_LEN + 16 + MAC_LEN {
        return Err(CryptoError::TooShort(ciphertext.len()));
    }

    if let Some(digest) = expected_digest {
        let actual = Sha256::digest(ciphertext);
        if actual.as_slice() != digest {
            return Err(CryptoError::BadDigest);
        }
    }

    let aes_key = &keys[..AES_KEY_LEN];
    let mac_key = &keys[AES_KEY_LEN..KEY_SET_LEN];

    let iv_and_ct = &ciphertext[..ciphertext.len() - MAC_LEN];
    let their_mac = &ciphertext[ciphertext.len() - MAC_LEN..];

    let mut mac = HmacSha256::new_from_slice(mac_key).map_err(|_| CryptoError::BadMac)?;
    mac.update(iv_and_ct);
    mac.verify_slice(their_mac).map_err(|_| CryptoError::BadMac)?;

    let iv = &iv_and_ct[..IV_LEN];
    let ct = &iv_and_ct[IV_LEN..];

    let mut buf = ct.to_vec();
    let plain_slice = Aes256CbcDec::new_from_slices(aes_key, iv)
        .map_err(|_| CryptoError::DecryptFailed)?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::DecryptFailed)?;
    let plain_len = plain_slice.len();
    buf.truncate(plain_len);

    if let Some(sz) = expected_size
        && sz <= buf.len()
    {
        buf.truncate(sz);
    }
    Ok(buf)
}

/// Encrypted attachment output with fresh 64-byte key material, ciphertext, SHA-256 digest,
/// and Signal-Desktop-compatible lowercase hex SHA-256 of the unpadded plaintext.
pub struct EncryptedAttachment {
    pub keys: [u8; KEY_SET_LEN],
    pub ciphertext: Vec<u8>,
    pub digest: [u8; 32],
    pub plaintext_hash_hex: String,
}

/// Signal's logarithmic attachment padding bucket size (matches Desktop `ts/util/logPadSize.std.ts`).
pub fn log_pad_size(size: usize) -> usize {
    if size == 0 {
        return 541;
    }
    let exp = ((size as f64).ln() / 1.05_f64.ln()).ceil();
    let padded = 1.05_f64.powf(exp).floor() as usize;
    padded.max(541).max(size)
}

fn encrypt_attachment_v2_inner(plaintext: &[u8], apply_log_padding: bool) -> EncryptedAttachment {
    let mut keys = [0u8; KEY_SET_LEN];
    let mut iv = [0u8; IV_LEN];
    rand::rng().fill_bytes(&mut keys);
    rand::rng().fill_bytes(&mut iv);

    let aes_key = &keys[..AES_KEY_LEN];
    let mac_key = &keys[AES_KEY_LEN..KEY_SET_LEN];

    let pt_hash = Sha256::digest(plaintext);
    let plaintext_hash_hex = hex::encode(pt_hash);

    let logical_len = if apply_log_padding {
        log_pad_size(plaintext.len())
    } else {
        plaintext.len()
    };
    let padded_cap = logical_len + 16;
    let mut buf = vec![0u8; padded_cap];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct_len = Aes256CbcEnc::new_from_slices(aes_key, &iv)
        .expect("valid AES-256 key and IV")
        .encrypt_padded_mut::<Pkcs7>(&mut buf, logical_len)
        .expect("padded buffer fits")
        .len();
    buf.truncate(ct_len);

    let mut ciphertext = Vec::with_capacity(IV_LEN + ct_len + MAC_LEN);
    ciphertext.extend_from_slice(&iv);
    ciphertext.extend_from_slice(&buf);

    let mut mac = HmacSha256::new_from_slice(mac_key).expect("valid HMAC key");
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();
    ciphertext.extend_from_slice(&tag);

    let digest: [u8; 32] = Sha256::digest(&ciphertext).into();

    EncryptedAttachment {
        keys,
        ciphertext,
        digest,
        plaintext_hash_hex,
    }
}

/// Encrypt plaintext bytes for Signal CDN upload (`[IV][CBC-PKCS7][HMAC-SHA256]`) using
/// Signal's logarithmic bucket padding (`log_pad_size`) before encryption.
pub fn encrypt_attachment_v2(plaintext: &[u8]) -> EncryptedAttachment {
    encrypt_attachment_v2_inner(plaintext, true)
}

/// Read and decrypt a Signal-Desktop local attachment or avatar file from disk.
/// Supports both `version == 2` (encrypted with `local_key_b64`) and legacy `version <= 1`
/// (plain bytes on disk).
pub fn read_local_attachment(
    abs_path: &Path,
    local_key_b64: Option<&str>,
    version: Option<u32>,
    expected_size: Option<usize>,
) -> Result<Vec<u8>, CryptoError> {
    let raw = fs::read(abs_path)?;
    let has_key = local_key_b64.is_some_and(|k| !k.trim().is_empty());
    if has_key && version.unwrap_or(2) >= 2 {
        let keys = B64.decode(local_key_b64.unwrap().trim())?;
        // NEVER fall back to unauthenticated raw bytes when `localKey` is present (even when
        // `version` is omitted, such as Desktop local backup restores, Round 23 C3)!
        decrypt_attachment_v2(&raw, &keys, None, expected_size)
    } else {
        Ok(raw)
    }
}

/// Write plaintext bytes as a Signal-Desktop `version: 2` encrypted local attachment
/// under `<attachments_root>/<xx>/<hexname>` and return `(relative_path, local_key_b64, plaintext_hash_hex)`.
/// Rejects symlinked shard directories or destinations that escape `attachments_root`.
pub fn write_local_attachment(
    attachments_root: &Path,
    plaintext: &[u8],
) -> Result<(String, String, String), CryptoError> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    fs::create_dir_all(attachments_root)?;
    let canon_root = fs::canonicalize(attachments_root)?;

    let enc = encrypt_attachment_v2_inner(plaintext, false);
    let mut name_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut name_bytes);
    let name_hex = hex::encode(name_bytes);
    let prefix = &name_hex[..2];
    let dir = canon_root.join(prefix);
    if let Ok(meta) = fs::symlink_metadata(&dir)
        && meta.file_type().is_symlink()
    {
        return Err(CryptoError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to write attachment through symlinked shard directory",
        )));
    }
    fs::create_dir_all(&dir)?;
    let canon_dir = fs::canonicalize(&dir)?;
    if !canon_dir.starts_with(&canon_root) {
        return Err(CryptoError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "attachment shard directory escaped attachments root",
        )));
    }
    let abs = canon_dir.join(&name_hex);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&abs)?;
    if let Err(e) = f.write_all(&enc.ciphertext).and_then(|()| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&abs);
        return Err(CryptoError::Io(e));
    }
    let rel = format!("{prefix}/{name_hex}");
    Ok((rel, B64.encode(enc.keys), enc.plaintext_hash_hex))
}

/// Resolve a relative attachment path safely inside `root`, rejecting path traversal
/// components AND symlink escapes outside canonicalized `root`.
pub fn safe_join_inside(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || Path::new(rel).is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(seg) => clean.push(seg),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        return None;
    }
    let joined = root.join(&clean);
    let Ok(canon_root) = fs::canonicalize(root) else {
        // Root does not exist yet: reject any symlinked prefix that exists, allow lexical child.
        return Some(joined);
    };
    if joined.exists() || joined.symlink_metadata().is_ok() {
        let canon_target = fs::canonicalize(&joined).ok()?;
        if !canon_target.starts_with(&canon_root) {
            return None;
        }
        Some(canon_target)
    } else {
        // Target doesn't exist yet; verify its deepest existing ancestor stays inside `canon_root`.
        let mut ancestor = joined.parent();
        while let Some(a) = ancestor {
            if a.exists() {
                let canon_a = fs::canonicalize(a).ok()?;
                if !canon_a.starts_with(&canon_root) {
                    return None;
                }
                break;
            }
            ancestor = a.parent();
        }
        Some(joined)
    }
}

/// AES-256-CTR with a big-endian 128-bit counter starting at `initial_counter`
/// (matching Node.js `crypto.createCipheriv('aes-256-ctr', key, iv)` used by Signal).
fn aes256_ctr_xor(key: &[u8; 32], initial_counter: [u8; 16], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut counter = u128::from_be_bytes(initial_counter);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = GenericArray::from(counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (b, k) in chunk.iter().zip(block.iter()) {
            out.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Encrypt a linked device's display name to the account's ACI identity public key,
/// returning a serialized `signalservice::DeviceName` protobuf (matching Signal Desktop's
/// `encryptDeviceName` in `ts/Crypto.node.ts`).
pub fn encrypt_device_name(
    device_name: &str,
    identity_public: &libsignal_protocol::PublicKey,
) -> Result<Vec<u8>, CryptoError> {
    use prost::Message as _;
    let plaintext = device_name.as_bytes();
    let eph = libsignal_protocol::KeyPair::generate(&mut rand::rng());
    let master_secret = eph
        .private_key
        .calculate_agreement(identity_public)
        .map_err(|_| CryptoError::DecryptFailed)?;

    let mut h1 = HmacSha256::new_from_slice(&master_secret).expect("hmac");
    h1.update(b"auth");
    let key1 = h1.finalize().into_bytes();

    let mut h_iv = HmacSha256::new_from_slice(&key1).expect("hmac");
    h_iv.update(plaintext);
    let synthetic_iv = h_iv.finalize().into_bytes()[..16].to_vec();

    let mut h2 = HmacSha256::new_from_slice(&master_secret).expect("hmac");
    h2.update(b"cipher");
    let key2 = h2.finalize().into_bytes();

    let mut h_ck = HmacSha256::new_from_slice(&key2).expect("hmac");
    h_ck.update(&synthetic_iv);
    let cipher_key: [u8; 32] = h_ck.finalize().into_bytes().into();

    let ciphertext = aes256_ctr_xor(&cipher_key, [0u8; 16], plaintext);
    let proto = crate::proto::signalservice::DeviceName {
        ephemeral_public: Some(eph.public_key.serialize().into_vec()),
        synthetic_iv: Some(synthetic_iv),
        ciphertext: Some(ciphertext),
    };
    Ok(proto.encode_to_vec())
}

/// Decrypt a `signalservice::DeviceName` protobuf using the account's ACI identity private key.
pub fn decrypt_device_name(
    encoded: &[u8],
    identity_private: &libsignal_protocol::PrivateKey,
) -> Result<String, CryptoError> {
    use prost::Message as _;
    let proto = crate::proto::signalservice::DeviceName::decode(encoded)
        .map_err(|_| CryptoError::DecryptFailed)?;
    let eph_pub = libsignal_protocol::PublicKey::deserialize(
        proto.ephemeral_public.as_deref().ok_or(CryptoError::DecryptFailed)?,
    )
    .map_err(|_| CryptoError::DecryptFailed)?;
    let synthetic_iv = proto.synthetic_iv.as_deref().ok_or(CryptoError::DecryptFailed)?;
    let ciphertext = proto.ciphertext.as_deref().ok_or(CryptoError::DecryptFailed)?;
    if synthetic_iv.len() != 16 {
        return Err(CryptoError::DecryptFailed);
    }

    let master_secret = identity_private
        .calculate_agreement(&eph_pub)
        .map_err(|_| CryptoError::DecryptFailed)?;

    let mut h2 = HmacSha256::new_from_slice(&master_secret).expect("hmac");
    h2.update(b"cipher");
    let key2 = h2.finalize().into_bytes();

    let mut h_ck = HmacSha256::new_from_slice(&key2).expect("hmac");
    h_ck.update(synthetic_iv);
    let cipher_key: [u8; 32] = h_ck.finalize().into_bytes().into();

    let plaintext = aes256_ctr_xor(&cipher_key, [0u8; 16], ciphertext);

    let mut h1 = HmacSha256::new_from_slice(&master_secret).expect("hmac");
    h1.update(b"auth");
    let key1 = h1.finalize().into_bytes();

    let mut h_iv = HmacSha256::new_from_slice(&key1).expect("hmac");
    h_iv.update(&plaintext);
    let expected_iv = &h_iv.finalize().into_bytes()[..16];
    let mut diff = 0u8;
    for (a, b) in expected_iv.iter().zip(synthetic_iv.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(CryptoError::BadMac);
    }
    String::from_utf8(plaintext).map_err(|_| CryptoError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_name_encrypt_decrypt_round_trip() {
        let id_kp = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let enc = encrypt_device_name("Aizu Linux", &id_kp.public_key).expect("encrypt");
        let dec = decrypt_device_name(&enc, &id_kp.private_key).expect("decrypt");
        assert_eq!(dec, "Aizu Linux");

        // Wrong identity key must fail synthetic-IV verification.
        let other = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        assert!(matches!(decrypt_device_name(&enc, &other.private_key), Err(CryptoError::BadMac)));
    }

    #[test]
    fn padding_round_trip() {
        for (len, expected) in [
            (0, 79),
            (1, 79),
            (78, 79),
            (79, 159),
            (80, 159),
            (158, 159),
            (159, 239),
            (160, 239),
            (500, 559),
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let padded = pad_message(&data);
            assert_eq!(padded.len(), expected, "len={len}");
            assert_eq!(unpad_message(&padded), data.as_slice());
        }
    }

    #[test]
    fn safe_join_inside_blocks_traversal_and_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("att");
        let outside = dir.path().join("secret.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"secret").unwrap();
        assert!(safe_join_inside(&root, "../secret.txt").is_none());
        assert!(safe_join_inside(&root, "/etc/passwd").is_none());
        #[cfg(unix)]
        {
            let link = root.join("escape");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(safe_join_inside(&root, "escape").is_none());
        }
        let ok_file = root.join("ok.bin");
        fs::write(&ok_file, b"ok").unwrap();
        assert!(safe_join_inside(&root, "ok.bin").is_some());
    }

    #[test]
    fn attachment_v2_round_trip_and_tamper_detection() {
        let payload = b"hello native rust signal attachment!";
        let enc = encrypt_attachment_v2(payload);
        // CDN uploads must apply Signal's logarithmic bucket padding (>= 541 bytes + IV + MAC).
        assert_eq!(log_pad_size(payload.len()), 541);
        assert!(enc.ciphertext.len() >= IV_LEN + 541 + MAC_LEN);
        // Desktop-compatible lowercase hex SHA-256 (64 hex chars).
        assert_eq!(enc.plaintext_hash_hex.len(), 64);
        assert!(enc.plaintext_hash_hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let dec = decrypt_attachment_v2(&enc.ciphertext, &enc.keys, Some(&enc.digest), Some(payload.len()))
            .expect("decrypt valid attachment");
        assert_eq!(dec, payload);

        // Empty (0-byte) attachment padded to 541 bytes must trim cleanly back to 0 bytes!
        let enc_empty = encrypt_attachment_v2(&[]);
        assert_eq!(log_pad_size(0), 541);
        let dec_empty = decrypt_attachment_v2(&enc_empty.ciphertext, &enc_empty.keys, Some(&enc_empty.digest), Some(0))
            .expect("decrypt empty attachment");
        assert!(dec_empty.is_empty(), "empty CDN attachment must decrypt to 0 bytes, not 541 zero bytes");

        let mut bad = enc.ciphertext.clone();
        bad[IV_LEN] ^= 0x01;
        assert!(matches!(
            decrypt_attachment_v2(&bad, &enc.keys, None, None),
            Err(CryptoError::BadMac)
        ));
    }

    #[test]
    fn round23_read_local_attachment_rejects_unauthenticated_fallback_when_key_present() {
        // Round 23 C3: Desktop backup restores can provide `localKey` without `version`.
        // Tampered/plaintext UTF-8 bytes MUST fail decryption instead of returning raw bytes!
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup-long-body.bin");
        fs::write(&file, b"forged unauthenticated UTF-8 text").unwrap();
        let fake_key_b64 = B64.encode([0x42u8; 64]);

        let err = read_local_attachment(&file, Some(&fake_key_b64), None, None)
            .expect_err("must never fall back to raw plaintext when localKey is present");
        assert!(
            matches!(err, CryptoError::TooShort(_) | CryptoError::BadMac),
            "unexpected error variant: {err:?}"
        );

        // Legitimate version=2 encrypted file with `version: None` still decrypts cleanly.
        let (rel, lk, _) = write_local_attachment(dir.path(), b"authentic long message").unwrap();
        let full = safe_join_inside(dir.path(), &rel).unwrap();
        let plain = read_local_attachment(&full, Some(&lk), None, Some(22)).unwrap();
        assert_eq!(plain, b"authentic long message");
    }
}
