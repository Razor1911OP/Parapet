//! Recovery key generation and encrypted recovery packages.
//!
//! See `docs/RECOVERY_ARCHITECTURE.md`.
//!
//! Key principle: NO developer backdoor. The recovery key is generated
//! from the OS CSPRNG, displayed once, and never sent to any server.

#![forbid(unsafe_code)]

use parapet_core::crypto::aead::{self, AeadAlgorithm};
use parapet_core::crypto::kdf::{self, KdfParams};
use parapet_core::crypto::random;
use parapet_core::vault::format::{Reader, Writer};
use zeroize::{Zeroize, Zeroizing};

use thiserror::Error;

/// Recovery package magic: "PRPR" (Parapet Recovery).
pub const RECOVERY_MAGIC: [u8; 4] = [0x50, 0x52, 0x50, 0x52];
pub const RECOVERY_FORMAT_VERSION: u16 = 1;
pub const RECOVERY_CRYPTO_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("authentication failed (wrong recovery passphrase or corrupted package)")]
    AuthFailed,
    #[error("not a Parapet recovery package (bad magic)")]
    BadMagic,
    #[error("unsupported recovery format version: {0}")]
    UnsupportedFormatVersion(u16),
    #[error("malformed recovery package: {0}")]
    Malformed(&'static str),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
}

impl From<parapet_core::Error> for RecoveryError {
    fn from(e: parapet_core::Error) -> Self {
        match e {
            parapet_core::Error::AuthenticationFailed => RecoveryError::AuthFailed,
            parapet_core::Error::InvalidParameter(s) => RecoveryError::InvalidParameter(s),
            _ => RecoveryError::Crypto(e.to_string()),
        }
    }
}

/// A 256-bit recovery key.
pub type RecoveryKey = Zeroizing<[u8; 32]>;

/// Generate a cryptographically random 256-bit recovery key.
pub fn generate_recovery_key() -> Result<RecoveryKey, RecoveryError> {
    Ok(Zeroizing::new(random::bytes::<32>()?))
}

/// Encode a recovery key as a hex string for display.
pub fn encode_recovery_key(key: &RecoveryKey) -> String {
    hex::encode(key.as_ref())
}

/// Decode a recovery key from a hex string.
pub fn decode_recovery_key(hex_str: &str) -> Result<RecoveryKey, RecoveryError> {
    let bytes = hex::decode(hex_str).map_err(|_| RecoveryError::InvalidParameter("invalid hex"))?;
    if bytes.len() != 32 {
        return Err(RecoveryError::InvalidParameter(
            "recovery key must be 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(Zeroizing::new(arr))
}

/// Create an encrypted recovery package.
///
/// The recovery key wraps the VEK. The recovery key itself is encrypted
/// to a recovery passphrase. The package is stored offline.
pub fn create_recovery_package(
    vek: &[u8],
    recovery_passphrase: &[u8],
    kdf_params: KdfParams,
) -> Result<Vec<u8>, RecoveryError> {
    kdf_params.validate()?;
    if vek.len() != 32 {
        return Err(RecoveryError::InvalidParameter("VEK must be 32 bytes"));
    }

    let recovery_key = generate_recovery_key()?;
    let salt = random::salt16()?;
    let package_key = kdf::derive_kek(recovery_passphrase, &salt, &kdf_params)?;
    let _nonce = random::nonce12()?;

    // Wrap the VEK with the recovery key.
    let wrap_nonce = random::nonce12()?;
    let wrapped_vek = aead::encrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        recovery_key.as_ref(),
        &wrap_nonce,
        vek,
        b"parapet/v1/recovery-wrap",
    )?;

    // Encrypt the recovery key with the package key.
    let enc_nonce = random::nonce12()?;
    let encrypted_recovery_key = aead::encrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        package_key.as_ref(),
        &enc_nonce,
        recovery_key.as_ref(),
        b"parapet/v1/recovery-package",
    )?;

    // Serialize.
    let mut w = Writer::new();
    w.bytes(&RECOVERY_MAGIC);
    w.u16(RECOVERY_FORMAT_VERSION);
    w.u16(RECOVERY_CRYPTO_VERSION);
    w.u16(kdf::KDF_ID_ARGON2ID);
    w.u32(kdf_params.m_cost_kib);
    w.u32(kdf_params.t_cost);
    w.u8(kdf_params.p_cost as u8);
    w.u8(16); // salt_len
    w.bytes(&salt);
    // Wrap section.
    w.u8(12); // wrap_nonce_len
    w.bytes(&wrap_nonce);
    w.u16(wrapped_vek.len() as u16);
    w.bytes(&wrapped_vek);
    // Encrypted recovery key section.
    w.u8(12); // enc_nonce_len
    w.bytes(&enc_nonce);
    w.u16(encrypted_recovery_key.len() as u16);
    w.bytes(&encrypted_recovery_key);

    Ok(w.into_vec())
}

/// Restore the VEK from a recovery package.
pub fn restore_from_package(
    package_data: &[u8],
    recovery_passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    let mut r = Reader::new(package_data);

    let magic = r.take(4)?;
    if magic != RECOVERY_MAGIC {
        return Err(RecoveryError::BadMagic);
    }
    let format_version = r.u16()?;
    if format_version != RECOVERY_FORMAT_VERSION {
        return Err(RecoveryError::UnsupportedFormatVersion(format_version));
    }
    let _crypto_version = r.u16()?;
    let kdf_id = r.u16()?;
    if kdf_id != kdf::KDF_ID_ARGON2ID {
        return Err(RecoveryError::Malformed("unsupported KDF"));
    }
    let m_cost = r.u32()?;
    let t_cost = r.u32()?;
    let p_cost_byte = r.u8()?;
    if p_cost_byte == 0 {
        return Err(RecoveryError::Malformed("parallelism must be at least 1"));
    }
    let salt_len = r.u8()?;
    if salt_len != 16 {
        return Err(RecoveryError::Malformed("bad salt length"));
    }
    let salt_bytes = r.take(16)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_bytes);

    // Parse wrap section.
    let wrap_nonce_len = r.u8()?;
    if wrap_nonce_len != 12 {
        return Err(RecoveryError::Malformed("bad wrap nonce length"));
    }
    let wrap_nonce_bytes = r.take(12)?;
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(wrap_nonce_bytes);
    let wrap_ct_len = r.u16()? as usize;
    let wrapped_vek = r.take(wrap_ct_len)?;

    // Parse encrypted recovery key section.
    let enc_nonce_len = r.u8()?;
    if enc_nonce_len != 12 {
        return Err(RecoveryError::Malformed("bad enc nonce length"));
    }
    let enc_nonce_bytes = r.take(12)?;
    let mut enc_nonce = [0u8; 12];
    enc_nonce.copy_from_slice(enc_nonce_bytes);
    let enc_ct_len = r.u16()? as usize;
    let encrypted_recovery_key = r.take(enc_ct_len)?;

    if !r.is_empty() {
        return Err(RecoveryError::Malformed("trailing data"));
    }

    // Derive the package key from the passphrase.
    let kdf_params = KdfParams {
        m_cost_kib: m_cost,
        t_cost,
        p_cost: p_cost_byte as u32,
    };
    kdf_params.validate()?;
    let package_key = kdf::derive_kek(recovery_passphrase, &salt, &kdf_params)?;

    // Decrypt the recovery key.
    let mut recovery_key_bytes = aead::decrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        package_key.as_ref(),
        &enc_nonce,
        encrypted_recovery_key,
        b"parapet/v1/recovery-package",
    )?;
    let recovery_key = Zeroizing::new({
        let mut k = [0u8; 32];
        k.copy_from_slice(&recovery_key_bytes[..32]);
        k
    });
    recovery_key_bytes.zeroize();

    // Unwrap the VEK.
    let vek = aead::decrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        recovery_key.as_ref(),
        &wrap_nonce,
        wrapped_vek,
        b"parapet/v1/recovery-wrap",
    )?;

    Ok(Zeroizing::new(vek))
}
