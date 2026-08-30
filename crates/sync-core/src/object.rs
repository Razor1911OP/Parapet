//! Sync object: the self-contained encrypted blob that the server stores.
//!
//! Format (binary, big-endian):
//! ```text
//! format_version      u16
//! crypto_version      u16
//! vault_id            [u8; 16]
//! object_id           [u8; 16]
//! object_version      u64
//! object_type         u8
//! aead_id             u16
//! nonce               [u8; 12]
//! ciphertext_len      u32
//! ciphertext          bytes (ciphertext + tag)
//! ```

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use parapet_core::crypto::aead::{self, AeadAlgorithm};
use parapet_core::crypto::random;
use parapet_core::vault::format::{Reader, Writer};

use crate::error::SyncError;

/// Maximum sync object size (1 MiB).
pub const MAX_SYNC_OBJECT_LEN: usize = 1024 * 1024;

/// Sync object types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectType {
    /// A vault record (password, note, etc.).
    Record = 0,
    /// A deletion marker (tombstone).
    Tombstone = 1,
    /// Vault-level metadata.
    VaultMeta = 2,
}

impl ObjectType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Record),
            1 => Some(Self::Tombstone),
            2 => Some(Self::VaultMeta),
            _ => None,
        }
    }
}

/// A sync object: an authenticated encrypted blob.
#[derive(Debug, Clone)]
pub struct SyncObject {
    pub format_version: u16,
    pub crypto_version: u16,
    pub vault_id: [u8; 16],
    pub object_id: [u8; 16],
    pub object_version: u64,
    pub object_type: ObjectType,
    pub aead: AeadAlgorithm,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>, // includes AEAD tag
}

/// The header portion (used as AAD).
fn header_len() -> usize {
    2 + 2 + 16 + 16 + 8 + 1 + 2 + 12 + 4 // = 63
}

impl SyncObject {
    /// Create a new sync object by encrypting a plaintext payload.
    pub fn encrypt(
        vault_id: [u8; 16],
        object_id: [u8; 16],
        object_version: u64,
        object_type: ObjectType,
        aead: AeadAlgorithm,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Self, SyncError> {
        if key.len() != 32 {
            return Err(SyncError::InvalidParameter("key must be 32 bytes".into()));
        }
        let nonce = random::nonce12()?;
        let header = Self::serialize_header(
            1,
            1,
            vault_id,
            object_id,
            object_version,
            object_type,
            aead,
            &nonce,
            0, // placeholder len
        );
        // Compute actual ciphertext length.
        let ct_len = plaintext.len() + aead::TAG_LEN;
        if ct_len > MAX_SYNC_OBJECT_LEN {
            return Err(SyncError::ObjectTooLarge(ct_len, MAX_SYNC_OBJECT_LEN));
        }
        // Rebuild header with correct length.
        let header = Self::serialize_header(
            1,
            1,
            vault_id,
            object_id,
            object_version,
            object_type,
            aead,
            &nonce,
            ct_len as u32,
        );
        let ct = aead::encrypt(aead, key, &nonce, plaintext, &header)
            .map_err(|e| SyncError::CryptoError(e.to_string()))?;
        Ok(Self {
            format_version: 1,
            crypto_version: 1,
            vault_id,
            object_id,
            object_version,
            object_type,
            aead,
            nonce,
            ciphertext: ct,
        })
    }

    /// Decrypt the sync object's ciphertext.
    pub fn decrypt(&self, key: &[u8]) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        if key.len() != 32 {
            return Err(SyncError::InvalidParameter("key must be 32 bytes".into()));
        }
        let header = self.serialize_header_for_aad();
        let pt = aead::decrypt(self.aead, key, &self.nonce, &self.ciphertext, &header)
            .map_err(|e| SyncError::AuthFailed(e.to_string()))?;
        Ok(Zeroizing::new(pt))
    }

    /// Serialize to bytes (for storage or transport).
    pub fn serialize(&self) -> Vec<u8> {
        let header = self.serialize_header_for_aad();
        let mut w = Writer::new();
        w.bytes(&header);
        w.bytes(&self.ciphertext);
        w.into_vec()
    }

    /// Parse from bytes.
    pub fn parse(data: &[u8]) -> Result<Self, SyncError> {
        let mut r = Reader::new(data);

        let format_version = r.u16()?;
        if format_version != 1 {
            return Err(SyncError::UnsupportedFormatVersion(format_version));
        }
        let crypto_version = r.u16()?;
        if crypto_version != 1 {
            return Err(SyncError::UnsupportedCryptoVersion(crypto_version));
        }
        let vault_id_bytes = r.take(16)?;
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(vault_id_bytes);

        let object_id_bytes = r.take(16)?;
        let mut object_id = [0u8; 16];
        object_id.copy_from_slice(object_id_bytes);

        let object_version = r.u64()?;
        let object_type_byte = r.u8()?;
        let object_type = ObjectType::from_u8(object_type_byte).ok_or_else(|| {
            SyncError::MalformedObject(format!("unknown object type: {object_type_byte}"))
        })?;
        let aead_id = r.u16()?;
        let aead =
            AeadAlgorithm::from_id(aead_id).map_err(|e| SyncError::UnsupportedAead(aead_id))?;
        let nonce_bytes = r.take(12)?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(nonce_bytes);
        let ct_len = r.u32()? as usize;
        if ct_len < aead::TAG_LEN {
            return Err(SyncError::MalformedObject(
                "ciphertext shorter than tag".into(),
            ));
        }
        if ct_len > MAX_SYNC_OBJECT_LEN {
            return Err(SyncError::ObjectTooLarge(ct_len, MAX_SYNC_OBJECT_LEN));
        }
        let ct = r.take(ct_len)?;
        if !r.is_empty() {
            return Err(SyncError::MalformedObject(
                "trailing data after ciphertext".into(),
            ));
        }

        Ok(Self {
            format_version,
            crypto_version,
            vault_id,
            object_id,
            object_version,
            object_type,
            aead,
            nonce,
            ciphertext: ct.to_vec(),
        })
    }

    /// Serialize the header (used as AAD).
    fn serialize_header(
        format_version: u16,
        crypto_version: u16,
        vault_id: [u8; 16],
        object_id: [u8; 16],
        object_version: u64,
        object_type: ObjectType,
        aead: AeadAlgorithm,
        nonce: &[u8; 12],
        ct_len: u32,
    ) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(format_version);
        w.u16(crypto_version);
        w.bytes(&vault_id);
        w.bytes(&object_id);
        w.u64(object_version);
        w.u8(object_type as u8);
        w.u16(aead.id());
        w.bytes(nonce);
        w.u32(ct_len);
        w.into_vec()
    }

    fn serialize_header_for_aad(&self) -> Vec<u8> {
        Self::serialize_header(
            self.format_version,
            self.crypto_version,
            self.vault_id,
            self.object_id,
            self.object_version,
            self.object_type,
            self.aead,
            &self.nonce,
            self.ciphertext.len() as u32,
        )
    }

    /// Generate a random object ID.
    pub fn random_object_id() -> Result<[u8; 16], SyncError> {
        Ok(random::bytes::<16>()?)
    }

    /// Generate a random vault ID.
    pub fn random_vault_id() -> Result<[u8; 16], SyncError> {
        Ok(random::bytes::<16>()?)
    }
}

impl From<parapet_core::Error> for SyncError {
    fn from(e: parapet_core::Error) -> Self {
        SyncError::CryptoError(e.to_string())
    }
}
