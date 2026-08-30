//! Operating-system CSPRNG.
//!
//! Every random byte in Parapet — salts, nonces, keys, generated secrets —
//! comes from the OS CSPRNG via [`getrandom`] (BCryptGenRandom on Windows,
//! `getrandom(2)` on Linux, `SecRandomCopyBytes` on macOS). Nothing is ever
//! seeded from time, PIDs, or user input.

use crate::crypto::key::{key32_from_array, Key32};
use crate::error::Error;

/// Fill `buf` with cryptographically secure random bytes from the OS.
pub fn fill(buf: &mut [u8]) -> crate::Result<()> {
    getrandom::getrandom(buf).map_err(|e| Error::Random(e.to_string()))
}

/// Return an array of `N` random bytes.
pub fn bytes<const N: usize>() -> crate::Result<[u8; N]> {
    let mut b = [0u8; N];
    fill(&mut b)?;
    Ok(b)
}

/// Return a random 256-bit key.
pub fn key32() -> crate::Result<Key32> {
    Ok(key32_from_array(bytes::<32>()?))
}

/// Return a random 96-bit AEAD nonce.
pub fn nonce12() -> crate::Result<[u8; 12]> {
    bytes::<12>()
}

/// Return a random 128-bit Argon2id salt.
pub fn salt16() -> crate::Result<[u8; 16]> {
    bytes::<16>()
}
