//! 100% Pure-Rust AEAD encryption & key derivation (`Argon2id` + `ChaCha20-Poly1305`),
//! WASM-ready for browser decryption of password-protected `.baz` archives, with automatic
//! memory zeroization (`zeroize`) of derived symmetric keys.

#![forbid(unsafe_code)]

use crate::{CodecError, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use baz_format::{ArchiveHeader, CryptoHeader};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
pub use zeroize::Zeroizing;

/// 256-bit symmetric key automatically wiped from memory on `Drop`.
pub type SecretKey = Zeroizing<[u8; 32]>;

/// Standard Argon2id parameters: 16 MiB memory, 2 iterations, 1 lane (fast & WASM-safe).
pub const DEFAULT_ARGON2_M_KIB: u32 = 16 * 1024;
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Strong OWASP offline-backup Argon2id parameters: 64 MiB memory, 3 iterations, 1 lane.
pub const STRONG_ARGON2_M_KIB: u32 = 64 * 1024;
pub const STRONG_ARGON2_T_COST: u32 = 3;
pub const STRONG_ARGON2_P_COST: u32 = 1;

/// Selectable Argon2id KDF cost profile for newly created encrypted archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfProfile {
    /// 16 MiB, t=2, p=1 — fast unlock on both desktop and WebAssembly browsers.
    #[default]
    Standard,
    /// 64 MiB, t=3, p=1 — hardened offline GPU-resistant KDF for sensitive backups.
    Strong,
}

/// Domain identifier for authenticating legacy v0.3-v0.5 Central Directory payloads.
pub const DIR_NONCE_DOMAIN: u64 = u64::MAX;
pub const DIR_AAD: &[u8] = b"BAZ-DIR-V1";

/// Build AEAD AAD v2 binding archive header version, flags, and directory offset
/// (prevents header-flag spoofing and Central Directory snapshot rollback).
pub fn dir_aad_v2(version: u16, flags: u16, dir_offset: u64) -> [u8; 22] {
    let mut aad = [0u8; 22];
    aad[0..10].copy_from_slice(b"BAZ-DIR-V2");
    aad[10..12].copy_from_slice(&version.to_le_bytes());
    aad[12..14].copy_from_slice(&flags.to_le_bytes());
    aad[14..22].copy_from_slice(&dir_offset.to_le_bytes());
    aad
}

/// Generate a fresh random [`CryptoHeader`] using the OS CSPRNG (`getrandom`) and chosen [`KdfProfile`].
#[cfg(feature = "encrypt-rng")]
pub fn generate_crypto_header_with_profile(profile: KdfProfile) -> Result<CryptoHeader> {
    let mut salt = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    getrandom::getrandom(&mut salt)
        .map_err(|e| CodecError::Encode(format!("CSPRNG salt failed: {e}")))?;
    getrandom::getrandom(&mut base_nonce)
        .map_err(|e| CodecError::Encode(format!("CSPRNG nonce failed: {e}")))?;
    let (m_kib, t_cost, p_cost) = match profile {
        KdfProfile::Standard => (
            DEFAULT_ARGON2_M_KIB,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        ),
        KdfProfile::Strong => (
            STRONG_ARGON2_M_KIB,
            STRONG_ARGON2_T_COST,
            STRONG_ARGON2_P_COST,
        ),
    };
    Ok(CryptoHeader {
        salt,
        argon2_m_kib: m_kib,
        argon2_t_cost: t_cost,
        argon2_p_cost: p_cost,
        base_nonce,
    })
}

/// Derive a zeroizing 256-bit symmetric key from a password and [`CryptoHeader`] using Argon2id.
pub fn derive_key(password: &[u8], header: &CryptoHeader) -> Result<SecretKey> {
    let params = Params::new(
        header.argon2_m_kib,
        header.argon2_t_cost,
        header.argon2_p_cost,
        Some(32),
    )
    .map_err(|e| CodecError::Decode(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, &header.salt, key.as_mut())
        .map_err(|e| CodecError::Decode(format!("Argon2id KDF failed: {e}")))?;
    Ok(key)
}

/// Build deterministic AAD binding chunk metadata to prevent chunk swapping/tampering.
pub fn chunk_aad(chunk_index: u32, raw_len: u32, codec: u8, codec_param: u8) -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[0..4].copy_from_slice(&chunk_index.to_le_bytes());
    aad[4..8].copy_from_slice(&raw_len.to_le_bytes());
    aad[8] = codec;
    aad[9] = codec_param;
    aad
}

/// Generate a fresh random 12-byte ChaCha20-Poly1305 nonce using the OS CSPRNG.
#[cfg(feature = "encrypt-rng")]
pub(crate) fn generate_random_nonce() -> Result<[u8; 12]> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| CodecError::Encode(format!("CSPRNG nonce failed: {e}")))?;
    Ok(nonce)
}

/// Seal a Central Directory with a fresh 12-byte CSPRNG nonce and AEAD AAD v2 binding
/// `(version, flags, dir_offset)` (`FLAG_DIR_NONCE_PREFIX | FLAG_DIR_AAD_V2`).
#[cfg(feature = "encrypt-rng")]
pub fn seal_directory_payload_v2(
    key_bytes: &[u8; 32],
    plaintext: &[u8],
    version: u16,
    flags: u16,
    dir_offset: u64,
) -> Result<Vec<u8>> {
    let nonce = generate_random_nonce()?;
    let aad = dir_aad_v2(version, flags, dir_offset);
    let ct = seal_payload(key_bytes, &nonce, &aad, plaintext)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open an encrypted Central Directory (supporting AEAD AAD v2, v0.6-v0.9 prefixed nonces,
/// and legacy v0.3-v0.5 deterministic directory nonces).
pub fn open_directory_payload_v2(
    chdr: &CryptoHeader,
    key_bytes: &[u8; 32],
    dir_stored: &[u8],
    header: &ArchiveHeader,
    dir_offset: u64,
) -> Result<Vec<u8>> {
    if header.has_dir_aad_v2() {
        if dir_stored.len() < 12 {
            return Err(CodecError::Decode(
                "truncated encrypted directory nonce prefix".into(),
            ));
        }
        let nonce: [u8; 12] = dir_stored[..12].try_into().unwrap();
        let aad = dir_aad_v2(header.version, header.flags, dir_offset);
        open_payload(key_bytes, &nonce, &aad, &dir_stored[12..])
    } else if header.has_dir_nonce_prefix() {
        if dir_stored.len() < 12 {
            return Err(CodecError::Decode(
                "truncated encrypted directory nonce prefix".into(),
            ));
        }
        let nonce: [u8; 12] = dir_stored[..12].try_into().unwrap();
        open_payload(key_bytes, &nonce, DIR_AAD, &dir_stored[12..])
    } else {
        let nonce = chdr.derive_nonce(DIR_NONCE_DOMAIN);
        open_payload(key_bytes, &nonce, DIR_AAD, dir_stored)
    }
}

/// Encrypt and authenticate a payload with ChaCha20-Poly1305.
pub fn seal_payload(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CodecError::Encode("ChaCha20-Poly1305 encryption failed".into()))
}

/// Decrypt and verify an AEAD-sealed payload (fails immediately on wrong password or tampering).
pub fn open_payload(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            CodecError::Decode("AEAD decryption failed (wrong password or corrupted data)".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use baz_format::{FLAG_DIR_AAD_V2, FLAG_DIR_NONCE_PREFIX, FLAG_ENCRYPTED, FLAG_LOSSLESS_MEDIA};

    #[test]
    fn argon2_chacha20_roundtrip_and_wrong_password_rejected() {
        let hdr = CryptoHeader {
            salt: [0x42; 16],
            argon2_m_kib: 1024,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            base_nonce: [0x99; 12],
        };
        let key = derive_key(b"super-secret-pass", &hdr).unwrap();
        let bad_key = derive_key(b"wrong-password", &hdr).unwrap();
        let nonce = hdr.derive_nonce(7);
        let aad = chunk_aad(7, 128, 1, 0);

        let ct = seal_payload(&key, &nonce, &aad, b"hello encrypted baz").unwrap();
        assert_ne!(ct, b"hello encrypted baz");

        let pt = open_payload(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(pt, b"hello encrypted baz");
        assert!(open_payload(&bad_key, &nonce, &aad, &ct).is_err());
        assert!(open_payload(&key, &nonce, &chunk_aad(8, 128, 1, 0), &ct).is_err());
    }

    #[cfg(feature = "encrypt-rng")]
    #[test]
    fn dir_aad_v2_rejects_flag_spoofing_and_offset_rollback() {
        let chdr = generate_crypto_header_with_profile(KdfProfile::Standard).unwrap();
        let key = Zeroizing::new([0x5Au8; 32]);
        let flags = FLAG_ENCRYPTED | FLAG_DIR_NONCE_PREFIX | FLAG_DIR_AAD_V2;
        let hdr = ArchiveHeader::with_flags(flags);
        let dir_offset = 4096u64;

        let sealed =
            seal_directory_payload_v2(&key, b"directory-bytes", hdr.version, flags, dir_offset)
                .unwrap();

        // Exact metadata succeeds
        assert_eq!(
            open_directory_payload_v2(&chdr, &key, &sealed, &hdr, dir_offset).unwrap(),
            b"directory-bytes"
        );
        // Tampering with FLAG_LOSSLESS_MEDIA fails Poly1305 authentication!
        let spoofed_hdr = ArchiveHeader::with_flags(flags | FLAG_LOSSLESS_MEDIA);
        assert!(open_directory_payload_v2(&chdr, &key, &sealed, &spoofed_hdr, dir_offset).is_err());
        // Snapshot rollback to a different dir_offset fails Poly1305 authentication!
        assert!(open_directory_payload_v2(&chdr, &key, &sealed, &hdr, 1024).is_err());
    }
}
