//! Cryptographic primitives.
//!
//! This module contains **no cryptography of its own**. It wraps well-known,
//! publicly analyzed Rust implementations (RustCrypto crates) and constrains
//! them to the exact parameter choices specified in `docs/CRYPTOGRAPHY.md`.

pub mod aead;
pub mod hkdf;
pub mod kdf;
pub mod key;
pub mod random;
