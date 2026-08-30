//! Authenticated encryption: ChaCha20-Poly1305 (RFC 8439) and AES-256-GCM.
//!
//! Both algorithms are AEAD (authenticated encryption with associated data),
//! meaning tampering with either the ciphertext or the associated data is
//! detected. They are used with a fresh random 96-bit nonce per encryption
//! (never reused under the same key) and a 128-bit tag.
//!
//! Any decryption failure — wrong key, wrong nonce, wrong AAD, flipped bit,
//! truncated tag — collapses to [`Error::AuthenticationFailed`].

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, KeyInit as _, Nonce as ChaNonce};

use crate::error::Error;

/// Wire identifier for ChaCha20-Poly1305.
pub const AEAD_ID_CHACHA20_POLY1305: u16 = 1;
/// Wire identifier for AES-256-GCM.
pub const AEAD_ID_AES256_GCM: u16 = 2;

/// Nonce length (96 bits) for both supported algorithms.
pub const NONCE_LEN: usize = 12;
/// Authentication tag length (128 bits) for both supported algorithms.
pub const TAG_LEN: usize = 16;

/// A supported AEAD algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// ChaCha20-Poly1305 (RFC 8439). Software-friendly, no AES-NI required.
    ChaCha20Poly1305,
    /// AES-256-GCM. Hardware-accelerated via AES-NI on most CPUs.
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// Resolve from a wire identifier.
    pub fn from_id(id: u16) -> crate::Result<Self> {
        match id {
            AEAD_ID_CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            AEAD_ID_AES256_GCM => Ok(Self::Aes256Gcm),
            other => Err(Error::UnsupportedAead(other)),
        }
    }

    /// The wire identifier.
    pub fn id(self) -> u16 {
        match self {
            Self::ChaCha20Poly1305 => AEAD_ID_CHACHA20_POLY1305,
            Self::Aes256Gcm => AEAD_ID_AES256_GCM,
        }
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }
}

/// Encrypt `plaintext` with associated data `aad`, returning `ciphertext || tag`.
pub fn encrypt(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> crate::Result<Vec<u8>> {
    if key.len() != 32 || nonce.len() != NONCE_LEN {
        return Err(Error::InvalidParameter(
            "key must be 32 bytes and nonce 12 bytes",
        ));
    }
    match alg {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(ChaKey::from_slice(key));
            cipher
                .encrypt(
                    ChaNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::Internal("chacha20-poly1305 encrypt failed"))
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key));
            cipher
                .encrypt(
                    AesNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::Internal("aes-256-gcm encrypt failed"))
        }
    }
}

/// Decrypt `ciphertext || tag`, authenticating against `aad`.
///
/// Every possible authentication failure maps to [`Error::AuthenticationFailed`].
pub fn decrypt(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> crate::Result<Vec<u8>> {
    if key.len() != 32 || nonce.len() != NONCE_LEN {
        return Err(Error::InvalidParameter(
            "key must be 32 bytes and nonce 12 bytes",
        ));
    }
    if ciphertext.len() < TAG_LEN {
        return Err(Error::AuthenticationFailed);
    }
    match alg {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(ChaKey::from_slice(key));
            cipher
                .decrypt(
                    ChaNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::AuthenticationFailed)
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key));
            cipher
                .decrypt(
                    AesNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::AuthenticationFailed)
        }
    }
}
