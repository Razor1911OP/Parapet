//! Key hierarchy.
//!
//! ```text
//! master password
//!      │  Argon2id
//!      ▼
//!     KEK  ──HKDF("parapet/v1/keywrap")──▶  wrap key   (wraps the VEK)
//!                                              │
//!                                              ▼
//!     VEK  ──HKDF("parapet/v1/vault-body")─▶  body key   (encrypts records)
//! ```
//!
//! Every derived key uses an explicit, versioned `info` domain-separation
//! string, so keys for different purposes cannot be confused.

use crate::crypto::hkdf::derive_subkey32;
use crate::crypto::kdf::{derive_kek, KdfParams};
use crate::crypto::key::Key32;

/// HKDF domain-separation info for the VEK-wrap key.
pub const INFO_KEYWRAP: &[u8] = b"parapet/v1/keywrap";
/// HKDF domain-separation info for the vault-body key.
pub const INFO_BODY: &[u8] = b"parapet/v1/vault-body";

/// Derive the key-encryption key (KEK) from the master password and salt.
pub fn kek(password: &[u8], salt: &[u8], params: &KdfParams) -> crate::Result<Key32> {
    derive_kek(password, salt, params)
}

/// Derive the wrap key (which encrypts the VEK) from the KEK.
pub fn wrap_key(kek: &Key32) -> crate::Result<Key32> {
    derive_subkey32(kek.as_ref(), INFO_KEYWRAP)
}

/// Derive the body key (which encrypts records) from the VEK.
pub fn body_key(vek: &Key32) -> crate::Result<Key32> {
    derive_subkey32(vek.as_ref(), INFO_BODY)
}
