//! Parapet security core.
//!
//! This crate is the single, auditable security boundary for the whole
//! Parapet project (CLI, desktop, Android-via-FFI). It contains:
//!
//! * [`crypto`]  — wrappers over audited primitives only (no home-grown crypto)
//! * [`vault`]   — the versioned, authenticated, encrypted on-disk vault
//! * [`password`]— CSPRNG generator, entropy math, and strength analysis
//!
//! The entire crate is safe Rust: no `unsafe` blocks, no FFI, no `extern`.
//!
//! ## Security model in one sentence
//! A master password is stretched with Argon2id into a key-encryption key
//! (KEK); the KEK wraps a random vault-encryption key (VEK); the VEK encrypts
//! the records. Every layer is authenticated and bound to the header via
//! associated data, so possession of the vault file reveals nothing without
//! the password, and any tampering is detected.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;
pub mod password;
pub mod vault;

pub use error::Error;

/// Crate-wide result type.
pub type Result<T> = core::result::Result<T, Error>;
