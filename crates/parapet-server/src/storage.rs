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
    pub fn push_objects(
        &self,
        vault_id: [u8; 16],
        objects: Vec<StoredObject>,
    ) -> Result<(), ServerError> {
        let mut vault_objects = self.objects.entry(vault_id).or_default();
        for obj in objects {
            // Only store if version is higher than what we have.
            let existing = vault_objects.get(&obj.object_id);
            if let Some(existing) = existing {
                if obj.object_version <= existing.object_version {
                    continue; // skip stale version
                }
            }
            vault_objects.insert(obj.object_id, obj);
        }
        Ok(())
    }

    /// Pull all objects for a vault (since a given version).
    pub fn pull_objects(
        &self,
        vault_id: [u8; 16],
        since_version: u64,
    ) -> Result<Vec<StoredObject>, ServerError> {
        let vault_objects = self.objects.get(&vault_id).ok_or(ServerError::NotFound)?;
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

    /// Update the server checkpoint.
    pub fn update_checkpoint(&self, vault_id: [u8; 16], version: u64) {
        self.checkpoints.insert(vault_id, version);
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
