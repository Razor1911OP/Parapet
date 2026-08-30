//! Domain-separated key derivation: HKDF-SHA256 (RFC 5869).
//!
//! Subkeys are derived from already-uniform 256-bit keys with an explicit
//! `info` domain-separation string, so keys used for different purposes can
//! never be confused with one another.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::key::{key32_from_slice, Key32};
use crate::error::Error;

/// HKDF-SHA256 (RFC 5869) with an optional salt.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out_len: usize,
) -> crate::Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(okm)
}

/// Derive a subkey of `out_len` bytes. No salt is used (RFC 5869 default),
/// which is sound here because `ikm` is always a uniform 256-bit key.
///
/// The returned `Vec` is **not** zeroized; callers handling key material
/// should use [`derive_subkey32`] instead, which returns a `Zeroizing` key.
pub fn derive_subkey(ikm: &[u8], info: &[u8], out_len: usize) -> crate::Result<Vec<u8>> {
    hkdf_sha256(ikm, None, info, out_len)
}

/// Derive a 256-bit subkey, returned as a `Zeroizing` key that erases its
/// internal bytes on drop.
pub fn derive_subkey32(ikm: &[u8], info: &[u8]) -> crate::Result<Key32> {
    // Use a Zeroizing buffer so the intermediate HKDF output is erased.
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    key32_from_slice(okm.as_ref())
}
