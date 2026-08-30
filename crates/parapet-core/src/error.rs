//! Error type.
//!
//! A critical design decision: **authentication failures are deliberately
//! indistinct.** Wrong password, corrupted ciphertext, tampered ciphertext,
//! a modified nonce, and a modified tag all map to the *same* variant
//! ([`Error::AuthenticationFailed`]). This prevents the error channel from
//! becoming a decryption oracle.

/// The crate's error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Authenticated decryption failed. Deliberately does NOT distinguish
    /// wrong password from corrupted/tampered ciphertext.
    #[error("authentication failed (wrong password, corrupted, or tampered data)")]
    AuthenticationFailed,

    /// The data did not begin with the Parapet magic bytes.
    #[error("not a Parapet vault (bad magic bytes)")]
    BadMagic,

    /// Unsupported vault format version.
    #[error("unsupported vault format version: {0}")]
    UnsupportedFormatVersion(u16),

    /// Unsupported cryptographic suite version.
    #[error("unsupported cryptographic version: {0}")]
    UnsupportedCryptoVersion(u16),

    /// Unknown KDF algorithm identifier.
    #[error("unsupported KDF algorithm id: {0}")]
    UnsupportedKdf(u16),

    /// Unknown AEAD algorithm identifier.
    #[error("unsupported AEAD algorithm id: {0}")]
    UnsupportedAead(u16),

    /// Structurally malformed vault (a parse-time, non-cryptographic problem).
    #[error("malformed vault: {0}")]
    MalformedVault(&'static str),

    /// An invalid input parameter.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),

    /// The operating-system CSPRNG failed.
    #[error("os random source failed: {0}")]
    Random(String),

    /// The key-derivation function reported an error.
    #[error("key derivation failed: {0}")]
    Kdf(String),

    /// An internal invariant was violated (indicates a bug, not an attack).
    #[error("internal error: {0}")]
    Internal(&'static str),
}
