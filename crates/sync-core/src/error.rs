//! Sync error type.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("malformed sync object: {0}")]
    MalformedObject(String),

    #[error("unsupported format version: {0}")]
    UnsupportedFormatVersion(u16),

    #[error("unsupported crypto version: {0}")]
    UnsupportedCryptoVersion(u16),

    #[error("unsupported AEAD algorithm: {0}")]
    UnsupportedAead(u16),

    #[error("object exceeds maximum size ({0} > {1})")]
    ObjectTooLarge(usize, usize),

    #[error("checkpoint verification failed")]
    CheckpointVerificationFailed,

    #[error("conflict detected: object {0} has client version {1} and server version {2}")]
    ConflictDetected(String, u64, u64),

    #[error("rollback detected: server version {0} is lower than checkpoint {1}")]
    RollbackDetected(u64, u64),

    #[error("sync queue error: {0}")]
    QueueError(String),

    #[error("cryptographic error: {0}")]
    CryptoError(String),

    #[error("invalid parameter: {0}")]
    InvalidParameter(String),
}
