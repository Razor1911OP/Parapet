//! Zeroizing secret-key types.
//!
//! Key material is wrapped in [`Zeroizing`], which erases the underlying
//! bytes on drop. This is best-effort: it defeats casual memory inspection
//! and accidental copies, but (as documented in `docs/SECURITY.md`) Rust does
//! not guarantee that the bytes are not resident elsewhere in memory from
//! prior copies or compiler-generated temporaries.

use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

/// Length of every symmetric key in Parapet (256 bits).
pub const KEY_LEN: usize = 32;

/// A 256-bit secret key that zeroizes its memory on drop.
pub type Key32 = Zeroizing<[u8; KEY_LEN]>;

/// Wrap a 32-byte array.
pub fn key32_from_array(arr: [u8; KEY_LEN]) -> Key32 {
    Zeroizing::new(arr)
}

/// Build a key from a 32-byte slice, validating the length.
pub fn key32_from_slice(bytes: &[u8]) -> crate::Result<Key32> {
    if bytes.len() != KEY_LEN {
        return Err(Error::InvalidParameter("key must be 32 bytes"));
    }
    let mut a = [0u8; KEY_LEN];
    a.copy_from_slice(bytes);
    Ok(Zeroizing::new(a))
}

/// Zeroize a plain byte buffer in place (passwords, decrypted plaintext, …).
pub fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}
