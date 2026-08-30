//! Vault header: magic, versions, KDF parameters, salt, AEAD identifier.
//!
//! The header is public (an attacker with the file can read it); its
//! integrity is protected by using the raw header bytes as associated data
//! in every AEAD layer, so any modification breaks authentication.

use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::kdf::{KdfParams, KDF_ID_ARGON2ID};
use crate::error::Error;
use crate::vault::format::{Reader, Writer};

/// Magic bytes: ASCII "PRPT".
pub const MAGIC: [u8; 4] = [0x50, 0x52, 0x50, 0x54];
/// Current vault format version.
pub const FORMAT_VERSION: u16 = 1;
/// Current cryptographic suite version.
pub const CRYPTO_VERSION: u16 = 1;
/// Salt length in bytes.
pub const SALT_LEN: u8 = 16;

/// The parsed vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Vault format version.
    pub format_version: u16,
    /// Cryptographic suite version.
    pub crypto_version: u16,
    /// KDF algorithm identifier.
    pub kdf_id: u16,
    /// Argon2id parameters.
    pub kdf_params: KdfParams,
    /// KDF salt.
    pub salt: [u8; 16],
    /// AEAD algorithm.
    pub aead: AeadAlgorithm,
}

impl Header {
    /// Serialize the header to its canonical byte representation.
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&MAGIC);
        w.u16(self.format_version);
        w.u16(self.crypto_version);
        w.u16(self.kdf_id);
        w.u32(self.kdf_params.m_cost_kib);
        w.u32(self.kdf_params.t_cost);
        w.u8(self.kdf_params.p_cost as u8);
        w.u8(SALT_LEN);
        w.bytes(&self.salt);
        w.u16(self.aead.id());
        w.into_vec()
    }

    /// Parse the header, returning it together with the raw header bytes
    /// (which are used as associated data by the crypto layers).
    pub fn parse(buf: &[u8]) -> crate::Result<(Header, &[u8])> {
        let mut r = Reader::new(buf);

        let magic = r.take(4)?;
        if magic != MAGIC {
            return Err(Error::BadMagic);
        }

        let format_version = r.u16()?;
        if format_version != FORMAT_VERSION {
            return Err(Error::UnsupportedFormatVersion(format_version));
        }
        let crypto_version = r.u16()?;
        if crypto_version != CRYPTO_VERSION {
            return Err(Error::UnsupportedCryptoVersion(crypto_version));
        }

        let kdf_id = r.u16()?;
        if kdf_id != KDF_ID_ARGON2ID {
            return Err(Error::UnsupportedKdf(kdf_id));
        }
        let m_cost_kib = r.u32()?;
        let t_cost = r.u32()?;
        let p_cost = r.u8()?;
        if p_cost == 0 {
            return Err(Error::InvalidParameter("parallelism must be at least 1"));
        }
        let p_cost = p_cost as u32;

        let salt_len = r.u8()?;
        if salt_len != SALT_LEN {
            return Err(Error::MalformedVault("bad salt length"));
        }
        let salt_slice = r.take(SALT_LEN as usize)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(salt_slice);

        let aead = AeadAlgorithm::from_id(r.u16()?)?;

        let header_raw = &buf[..r.position()];
        Ok((
            Header {
                format_version,
                crypto_version,
                kdf_id,
                kdf_params: KdfParams {
                    m_cost_kib,
                    t_cost,
                    p_cost,
                },
                salt,
                aead,
            },
            header_raw,
        ))
    }
}
