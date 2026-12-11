//! In-memory storage for the sync server.
//!
//! This is a simple in-memory store suitable for development and testing.
//! A production deployment would use a database (PostgreSQL, SQLite, etc.)
//! but the interface would remain the same: store and retrieve opaque
//! encrypted blobs.

use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::Arc;

use crate::error::ServerError;

/// An encrypted sync object stored on the server.
#[derive(Debug, Clone)]
pub struct StoredObject {
    pub vault_id: [u8; 16],
    pub object_id: [u8; 16],
    pub object_version: u64,
    pub data: Vec<u8>, // opaque ciphertext
    pub timestamp: u64,
}

/// Device registration.
#[derive(Debug, Clone)]
pub struct DeviceRegistration {
    pub device_id: String,
    pub vault_id: [u8; 16],
    pub device_token: String,
    pub device_name: String,
    pub revoked: bool,
}

/// In-memory store.
#[derive(Default)]
pub struct MemoryStore {
    /// vault_id → objects (by object_id)
    objects: DashMap<[u8; 16], HashMap<[u8; 16], StoredObject>>,
    /// device_token → device registration
    devices: DashMap<String, DeviceRegistration>,
    /// vault_id → checkpoint version
    checkpoints: DashMap<[u8; 16], u64>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new device.
    pub fn register_device(
        &self,
        vault_id: [u8; 16],
        device_name: &str,
    ) -> Result<DeviceRegistration, ServerError> {
        let device_id = uuid::Uuid::new_v4().to_string();
        let device_token = uuid::Uuid::new_v4().to_string();
        let reg = DeviceRegistration {
            device_id,
            vault_id,
            device_token,
            device_name: device_name.to_string(),
            revoked: false,
        };
        self.devices.insert(reg.device_token.clone(), reg.clone());
        Ok(reg)
    }

    /// Revoke a device.
    pub fn revoke_device(&self, device_token: &str) -> Result<(), ServerError> {
        let mut entry = self
            .devices
            .get_mut(device_token)
            .ok_or(ServerError::NotFound)?;
        entry.revoked = true;
        Ok(())
    }

    /// Authenticate a device token.
    pub fn auth_device(&self, token: &str) -> Result<[u8; 16], ServerError> {
        let entry = self.devices.get(token).ok_or(ServerError::Unauthorized)?;
        if entry.revoked {
            return Err(ServerError::Forbidden);
        }
        Ok(entry.vault_id)
    }

    /// Push sync objects.
    ///
    /// Stale versions are ignored. An accepted write advances the vault
    /// checkpoint, so a sync callback can acknowledge the push even when the
    /// client does not pull that object back.
    pub fn push_objects(
        &self,
        vault_id: [u8; 16],
        objects: Vec<StoredObject>,
    ) -> Result<(), ServerError> {
        let mut accepted_version: Option<u64> = None;
        {
            let mut vault_objects = self.objects.entry(vault_id).or_default();
            for obj in objects {
                // Only store if version is higher than what we have.
                if let Some(existing) = vault_objects.get(&obj.object_id) {
                    if obj.object_version <= existing.object_version {
                        continue; // skip stale version
                    }
                }
                accepted_version = Some(
                    accepted_version
                        .map_or(obj.object_version, |high| high.max(obj.object_version)),
                );
                vault_objects.insert(obj.object_id, obj);
            }
        }
        // The objects map ref must be dropped before touching checkpoints.
        if let Some(version) = accepted_version {
            self.update_checkpoint(vault_id, version);
        }
        Ok(())
    }

    /// Pull all objects for a vault (since a given version).
    ///
    /// A vault that has no objects yet is empty, not missing. Enrollment
    /// happens before the first push, and the state callback must succeed.
    pub fn pull_objects(
        &self,
        vault_id: [u8; 16],
        since_version: u64,
    ) -> Result<Vec<StoredObject>, ServerError> {
        let Some(vault_objects) = self.objects.get(&vault_id) else {
            return Ok(Vec::new());
        };
        let result: Vec<StoredObject> = vault_objects
            .values()
            .filter(|o| o.object_version > since_version)
            .cloned()
            .collect();
        Ok(result)
    }

    /// Get the server checkpoint for a vault.
    pub fn get_checkpoint(&self, vault_id: [u8; 16]) -> Result<u64, ServerError> {
        Ok(self
            .checkpoints
            .get(&vault_id)
            .map(|r| *r.value())
            .unwrap_or(0))
    }

    /// Raise the server checkpoint to `version` when that is newer.
    ///
    /// The cursor only moves forward. A stale push or a partial pull must
    /// not roll the cloud checkpoint backwards.
    pub fn update_checkpoint(&self, vault_id: [u8; 16], version: u64) {
        let mut current = self.checkpoints.entry(vault_id).or_insert(0);
        if version > *current {
            *current = version;
        }
    }

    /// List devices for a vault.
    pub fn list_devices(&self, vault_id: [u8; 16]) -> Vec<DeviceRegistration> {
        self.devices
            .iter()
            .filter(|d| d.vault_id == vault_id)
            .map(|d| d.clone())
            .collect()
    }
}

pub type SharedStore = Arc<MemoryStore>;

#[cfg(test)]
mod tests {
    use super::*;

    fn object(vault_id: [u8; 16], version: u64, data: Vec<u8>) -> StoredObject {
        StoredObject {
            vault_id,
            object_id: [0x22; 16],
            object_version: version,
            data,
            timestamp: 0,
        }
    }

    #[test]
    fn empty_vault_pull_is_not_an_error() {
        let store = MemoryStore::new();
        let pulled = store.pull_objects([0x11; 16], 0);
        assert!(
            pulled.is_ok(),
            "a vault with no objects yet must not fail the cloud pull: {pulled:?}"
        );
        assert!(pulled.unwrap().is_empty());
    }

    #[test]
    fn accepted_push_advances_checkpoint_and_stale_push_does_not() {
        let store = MemoryStore::new();
        let vault_id = [0x11; 16];
        store
            .push_objects(vault_id, vec![object(vault_id, 4, vec![9, 9])])
            .unwrap();
        assert_eq!(
            store.get_checkpoint(vault_id).unwrap(),
            4,
            "the cloud callback never acknowledged the accepted write"
        );

        store
            .push_objects(vault_id, vec![object(vault_id, 2, vec![1])])
            .unwrap();
        assert_eq!(
            store.get_checkpoint(vault_id).unwrap(),
            4,
            "a stale push moved the checkpoint backwards"
        );
        let pulled = store.pull_objects(vault_id, 0).unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].object_version, 4);
        assert_eq!(pulled[0].data, vec![9, 9]);
    }
}
