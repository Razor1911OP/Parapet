//! Encrypted backup format for Parapet vaults.
//!
//! A backup is a self-contained encrypted file containing the entire vault
//! data, encrypted with a key derived from a separate backup password.
//! See `docs/BACKUP_FORMAT.md`.

#![forbid(unsafe_code)]

use parapet_core::crypto::aead::{self, AeadAlgorithm};
use parapet_core::crypto::kdf::{self, KdfParams};
use parapet_core::crypto::random;
use parapet_core::vault::format::{Reader, Writer};
use zeroize::Zeroizing;

use thiserror::Error;

/// Maximum backup size (64 MiB).
pub const MAX_BACKUP_LEN: usize = 64 * 1024 * 1024;

/// Backup magic: "PRPB" (Parapet Backup).
pub const BACKUP_MAGIC: [u8; 4] = [0x50, 0x52, 0x50, 0x42];

/// Backup format version.
pub const BACKUP_FORMAT_VERSION: u16 = 1;
/// Backup crypto version.
pub const BACKUP_CRYPTO_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("authentication failed (wrong password, corrupted, or tampered backup)")]
    AuthFailed,
    #[error("not a Parapet backup (bad magic bytes)")]
    BadMagic,
    #[error("unsupported backup format version: {0}")]
    UnsupportedFormatVersion(u16),
    #[error("unsupported backup crypto version: {0}")]
    UnsupportedCryptoVersion(u16),
    #[error("unsupported AEAD algorithm: {0}")]
    UnsupportedAead(u16),
    #[error("malformed backup: {0}")]
    Malformed(&'static str),
    #[error("backup too large ({0} > {1})")]
    TooLarge(usize, usize),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
}

impl From<parapet_core::Error> for BackupError {
    fn from(e: parapet_core::Error) -> Self {
        match e {
            parapet_core::Error::AuthenticationFailed => BackupError::AuthFailed,
            parapet_core::Error::BadMagic => BackupError::BadMagic,
            parapet_core::Error::InvalidParameter(s) => BackupError::InvalidParameter(s),
            _ => BackupError::Crypto(e.to_string()),
        }
    }
}

/// Create an encrypted backup from vault data.
///
/// The backup password is separate from the vault master password.
/// A separate Argon2id salt and KDF parameters are used.
pub fn create_backup(
    vault_data: &[u8],
    backup_password: &[u8],
    kdf_params: KdfParams,
    aead: AeadAlgorithm,
) -> Result<Vec<u8>, BackupError> {
    kdf_params.validate()?;
    if vault_data.len() > MAX_BACKUP_LEN {
        return Err(BackupError::TooLarge(vault_data.len(), MAX_BACKUP_LEN));
    }

    let salt = random::salt16()?;
    let backup_key = kdf::derive_kek(backup_password, &salt, &kdf_params)?;
    let nonce = random::nonce12()?;

    // Header (used as AAD).
    let header = {
        let mut w = Writer::new();
        w.bytes(&BACKUP_MAGIC);
        w.u16(BACKUP_FORMAT_VERSION);
        w.u16(BACKUP_CRYPTO_VERSION);
        w.u16(kdf::KDF_ID_ARGON2ID);
        w.u32(kdf_params.m_cost_kib);
        w.u32(kdf_params.t_cost);
        w.u8(kdf_params.p_cost as u8);
        w.u8(16); // salt_len
        w.bytes(&salt);
        w.u16(aead.id());
        w.bytes(&nonce);
        w.u32((vault_data.len() + aead::TAG_LEN) as u32);
        w.into_vec()
    };

    let ct = aead::encrypt(aead, backup_key.as_ref(), &nonce, vault_data, &header)
        .map_err(|e| BackupError::Crypto(e.to_string()))?;

    let mut out = Writer::new();
    out.bytes(&header);
    out.bytes(&ct);
    Ok(out.into_vec())
}

/// Verify a backup (check integrity without importing).
pub fn verify_backup(backup_data: &[u8], backup_password: &[u8]) -> Result<bool, BackupError> {
    match restore_backup(backup_data, backup_password) {
        Ok(_) => Ok(true),
        Err(BackupError::AuthFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Restore a backup (decrypt and return the vault data).
pub fn restore_backup(
    backup_data: &[u8],
    backup_password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    let mut r = Reader::new(backup_data);

    let magic = r.take(4)?;
    if magic != BACKUP_MAGIC {
        return Err(BackupError::BadMagic);
    }
    let format_version = r.u16()?;
    if format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::UnsupportedFormatVersion(format_version));
    }
    let crypto_version = r.u16()?;
    if crypto_version != BACKUP_CRYPTO_VERSION {
        return Err(BackupError::UnsupportedCryptoVersion(crypto_version));
    }
    let kdf_id = r.u16()?;
    if kdf_id != kdf::KDF_ID_ARGON2ID {
        return Err(BackupError::UnsupportedAead(kdf_id));
    }
    let m_cost = r.u32()?;
    let t_cost = r.u32()?;
    let p_cost_byte = r.u8()?;
    if p_cost_byte == 0 {
        return Err(BackupError::Malformed("parallelism must be at least 1"));
    }
    let p_cost = p_cost_byte as u32;
    let salt_len = r.u8()?;
    if salt_len != 16 {
        return Err(BackupError::Malformed("bad salt length"));
    }
    let salt_bytes = r.take(16)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_bytes);
    let aead_id = r.u16()?;
    let aead =
        AeadAlgorithm::from_id(aead_id).map_err(|_| BackupError::UnsupportedAead(aead_id))?;
    let nonce_bytes = r.take(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_bytes);
    let ct_len = r.u32()? as usize;
    if ct_len < aead::TAG_LEN {
        return Err(BackupError::Malformed("ciphertext shorter than tag"));
    }
    if ct_len > MAX_BACKUP_LEN {
        return Err(BackupError::TooLarge(ct_len, MAX_BACKUP_LEN));
    }
    let ct = r.take(ct_len)?;
    if !r.is_empty() {
        return Err(BackupError::Malformed("trailing data"));
    }

    let kdf_params = KdfParams {
        m_cost_kib: m_cost,
        t_cost,
        p_cost,
    };
    kdf_params.validate()?;

    let header = &backup_data[..backup_data.len() - ct_len];
    let backup_key = kdf::derive_kek(backup_password, &salt, &kdf_params)?;
    let pt = aead::decrypt(aead, backup_key.as_ref(), &nonce, ct, header)?;

    Ok(Zeroizing::new(pt))
}
