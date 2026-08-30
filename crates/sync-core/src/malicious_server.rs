//! Malicious-server test harness.
//!
//! Simulates a server that may tamper, replay, delete, reorder, or
//! downgrade sync objects. The client must pass the same security tests
//! against this adversarial server.
//!
//! Per §33 and §45 of the Phase 6 directive.

use crate::checkpoint::SyncCheckpoint;
use crate::object::{ObjectType, SyncObject};

/// A malicious server action.
#[derive(Debug, Clone)]
pub enum MaliciousAction {
    /// Tamper with a random byte in a random object's ciphertext.
    TamperCiphertext,
    /// Return an old version of an object (replay).
    ReplayOldVersion {
        object_id: [u8; 16],
        old_version: u64,
    },
    /// Delete an object (withhold it).
    DeleteObject { object_id: [u8; 16] },
    /// Duplicate an object.
    DuplicateObject { object_id: [u8; 16] },
    /// Reorder objects (should not affect authenticated client).
    Reorder,
    /// Forge metadata (change vault_id or version).
    ForgeMetadata { object_id: [u8; 16] },
    /// Return a stale checkpoint (rollback).
    StaleCheckpoint { version: u64 },
    /// Return a partial response (missing some objects).
    PartialResponse,
    /// Return malformed data.
    MalformedResponse,
}

/// The malicious server simulator.
pub struct MaliciousServer {
    /// All objects the server has ever received (including old versions).
    all_objects: Vec<SyncObject>,
    /// Current checkpoint the server claims.
    checkpoint: SyncCheckpoint,
    /// Actions to apply on the next response.
    pending_actions: Vec<MaliciousAction>,
}

impl MaliciousServer {
    /// Create a new malicious server.
    pub fn new(vault_id: [u8; 16]) -> Self {
        Self {
            all_objects: Vec::new(),
            checkpoint: SyncCheckpoint::new(vault_id),
            pending_actions: Vec::new(),
        }
    }

    /// Receive objects from a client (push).
    pub fn push(&mut self, objects: Vec<SyncObject>) {
        self.all_objects.extend(objects);
    }

    /// Queue a malicious action for the next pull response.
    pub fn queue_action(&mut self, action: MaliciousAction) {
        self.pending_actions.push(action);
    }

    /// Pull objects (with malicious actions applied).
    pub fn pull(&mut self) -> Vec<SyncObject> {
        // Get the latest version of each object.
        let mut latest: std::collections::HashMap<[u8; 16], &SyncObject> =
            std::collections::HashMap::new();
        for obj in &self.all_objects {
            let entry = latest.entry(obj.object_id);
            match entry {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if obj.object_version > e.get().object_version {
                        *e.get_mut() = obj;
                    }
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(obj);
                }
            }
        }

        let mut result: Vec<SyncObject> = latest.values().map(|o| (*o).clone()).collect();

        // Apply malicious actions.
        for action in self.pending_actions.drain(..) {
            match action {
                MaliciousAction::TamperCiphertext => {
                    if let Some(obj) = result.first_mut() {
                        if !obj.ciphertext.is_empty() {
                            obj.ciphertext[0] ^= 0x01;
                        }
                    }
                }
                MaliciousAction::ReplayOldVersion {
                    object_id,
                    old_version,
                } => {
                    // Find an old version.
                    if let Some(old) = self
                        .all_objects
                        .iter()
                        .find(|o| o.object_id == object_id && o.object_version == old_version)
                    {
                        // Replace the latest with the old version.
                        if let Some(slot) = result.iter_mut().find(|o| o.object_id == object_id) {
                            *slot = old.clone();
                        }
                    }
                }
                MaliciousAction::DeleteObject { object_id } => {
                    result.retain(|o| o.object_id != object_id);
                }
                MaliciousAction::DuplicateObject { object_id } => {
                    if let Some(obj) = result.iter().find(|o| o.object_id == object_id).cloned() {
                        result.push(obj);
                    }
                }
                MaliciousAction::Reorder => {
                    result.reverse();
                }
                MaliciousAction::ForgeMetadata { object_id } => {
                    if let Some(obj) = result.iter_mut().find(|o| o.object_id == object_id) {
                        // Change the version to a forged value.
                        obj.object_version = 999_999;
                        // This will break AEAD because the header (which is AAD) changed.
                    }
                }
                MaliciousAction::StaleCheckpoint { version } => {
                    self.checkpoint.highest_version = version;
                }
                MaliciousAction::PartialResponse => {
                    // Drop half the objects.
                    let half = result.len() / 2;
                    result.truncate(half);
                }
                MaliciousAction::MalformedResponse => {
                    // Replace data with garbage.
                    result.clear();
                    result.push(SyncObject {
                        format_version: 99,
                        crypto_version: 99,
                        vault_id: [0; 16],
                        object_id: [0; 16],
                        object_version: 0,
                        object_type: ObjectType::Record,
                        aead: parapet_core::crypto::aead::AeadAlgorithm::ChaCha20Poly1305,
                        nonce: [0; 12],
                        ciphertext: vec![0xFF; 100],
                    });
                }
            }
        }

        result
    }
}
