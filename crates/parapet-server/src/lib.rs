//! Minimal zero-knowledge sync server for Parapet.
//!
//! ## What this server does
//!
//! - Stores encrypted sync objects (opaque ciphertext blobs).
//! - Tracks per-vault checkpoints and device registrations.
//! - Authenticates devices via bearer tokens.
//! - Applies rate limiting.
//!
//! ## What this server does NOT do
//!
//! - Cannot decrypt vault contents (no vault keys exist server-side).
//! - Cannot generate or modify sync objects.
//! - Cannot perform recovery.
//! - Cannot access plaintext passwords, notes, or TOTP seeds.
//!
//! ## Security boundary
//!
//! The server treats all vault data as opaque. Administrative APIs manage
//! account lifecycle, devices, and storage — never vault plaintext.

#![forbid(unsafe_code)]

pub mod auth;
pub mod error;
pub mod routes;
pub mod storage;

pub use error::ServerError;
pub use storage::MemoryStore;
