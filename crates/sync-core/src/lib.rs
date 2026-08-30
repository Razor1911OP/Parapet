//! Zero-knowledge vault synchronization protocol (client-side).
//!
//! This crate implements the client-side sync protocol. The server is
//! untrusted — it stores and relays ciphertext only.
//!
//! ## Key principle
//!
//! The server never receives plaintext vault contents, master passwords,
//! encryption keys, or recovery secrets. All cryptographic operations
//! are performed client-side.

#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod conflict;
pub mod error;
pub mod malicious_server;
pub mod object;

pub use checkpoint::{CheckpointError, SyncCheckpoint};
pub use conflict::{Conflict, ConflictResolution};
pub use error::SyncError;
pub use malicious_server::{MaliciousAction, MaliciousServer};
pub use object::{ObjectType, SyncObject, MAX_SYNC_OBJECT_LEN};
