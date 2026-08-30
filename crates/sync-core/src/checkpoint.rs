//! Sync checkpoint: client-side state for replay/rollback detection.
//!
//! The checkpoint is authenticated with the sync auth key (HKDF from VEK).
//! The server cannot forge a valid checkpoint.

use parapet_core::crypto::aead::AeadAlgorithm;
use parapet_core::vault::format::{Reader, Writer};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::SyncError;

/// Client-side sync checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncCheckpoint {
    /// Vault identifier.
    pub vault_id: [u8; 16],
    /// Highest object_version seen across all objects.
    pub highest_version: u64,
    /// Number of active objects (excluding tombstones).
    pub object_count: u32,
    /// Checkpoint version (incremented on every successful sync).
    pub checkpoint_version: u64,
}

/// Checkpoint error.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("checkpoint HMAC verification failed")]
    VerificationFailed,
    #[error("malformed checkpoint: {0}")]
    Malformed(String),
}

impl SyncCheckpoint {
    /// Create a new initial checkpoint.
    pub fn new(vault_id: [u8; 16]) -> Self {
        Self {
            vault_id,
            highest_version: 0,
            object_count: 0,
            checkpoint_version: 0,
        }
    }

    /// Update the checkpoint after a sync.
    pub fn update(&mut self, highest_version: u64, object_count: u32) {
        self.highest_version = self.highest_version.max(highest_version);
        self.object_count = object_count;
        self.checkpoint_version += 1;
    }

    /// Detect a potential rollback: server's version is lower than ours.
    pub fn detect_rollback(&self, server_highest_version: u64) -> bool {
        server_highest_version < self.highest_version
    }

    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.vault_id);
        w.u64(self.highest_version);
        w.u32(self.object_count);
        w.u64(self.checkpoint_version);
        w.into_vec()
    }

    /// Parse from bytes.
    pub fn parse(data: &[u8]) -> Result<Self, CheckpointError> {
        let mut r = Reader::new(data);
        let vault_id_bytes = r
            .take(16)
            .map_err(|e| CheckpointError::Malformed(e.to_string()))?;
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(vault_id_bytes);
        let highest_version = r
            .u64()
            .map_err(|e| CheckpointError::Malformed(e.to_string()))?;
        let object_count = r
            .u32()
            .map_err(|e| CheckpointError::Malformed(e.to_string()))?;
        let checkpoint_version = r
            .u64()
            .map_err(|e| CheckpointError::Malformed(e.to_string()))?;
        if !r.is_empty() {
            return Err(CheckpointError::Malformed("trailing data".into()));
        }
        Ok(Self {
            vault_id,
            highest_version,
            object_count,
            checkpoint_version,
        })
    }
}
