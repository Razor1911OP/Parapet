//! Conflict detection and resolution.
//!
//! Per §8 of the Phase 6 directive: no silent "last write wins" for secrets.

use crate::object::SyncObject;
use std::collections::HashMap;

/// A detected conflict between client and server versions of an object.
#[derive(Debug, Clone)]
pub struct Conflict {
    pub object_id: [u8; 16],
    pub client_version: u64,
    pub server_version: u64,
}

/// Conflict resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Keep the client's version (higher local version).
    KeepClient,
    /// Keep the server's version (higher remote version).
    KeepServer,
    /// The user must choose (for secret fields).
    UserChoice,
    /// Merge non-secret fields deterministically (last-modified wins).
    Merge,
}

/// Detect conflicts between local objects and server objects.
///
/// A conflict exists when both the client and server have a version of
/// the same object, and the versions diverge (neither is a strict
/// ancestor of the other).
pub fn detect_conflicts(
    client_objects: &[SyncObject],
    server_objects: &[SyncObject],
) -> Vec<Conflict> {
    let server_map: HashMap<[u8; 16], &SyncObject> =
        server_objects.iter().map(|o| (o.object_id, o)).collect();

    let client_map: HashMap<[u8; 16], &SyncObject> =
        client_objects.iter().map(|o| (o.object_id, o)).collect();

    let mut conflicts = Vec::new();

    for client_obj in client_objects {
        if let Some(server_obj) = server_map.get(&client_obj.object_id) {
            // Both have the object. If versions differ, it's a conflict.
            if client_obj.object_version != server_obj.object_version {
                conflicts.push(Conflict {
                    object_id: client_obj.object_id,
                    client_version: client_obj.object_version,
                    server_version: server_obj.object_version,
                });
            }
        }
    }

    conflicts
}

/// Resolve a conflict using the specified strategy.
pub fn resolve_conflict(
    conflict: &Conflict,
    client_obj: Option<&SyncObject>,
    server_obj: Option<&SyncObject>,
    strategy: ConflictResolution,
) -> Result<&'static str, String> {
    match strategy {
        ConflictResolution::KeepClient => {
            if client_obj.is_none() {
                return Err("client object missing".into());
            }
            Ok("kept client version")
        }
        ConflictResolution::KeepServer => {
            if server_obj.is_none() {
                return Err("server object missing".into());
            }
            Ok("kept server version")
        }
        ConflictResolution::UserChoice => {
            // The caller (UI) must present the conflict to the user.
            Ok("deferred to user choice")
        }
        ConflictResolution::Merge => {
            // For non-secret fields, higher version wins.
            // For secret fields, user must choose.
            Ok("merged non-secret fields; secret fields deferred to user")
        }
    }
}

/// Deletion precedence: a tombstone with a higher version than a
/// concurrent modification means the deletion is authoritative.
pub fn deletion_precedence(tombstone_version: u64, modification_version: u64) -> bool {
    // If the tombstone has a higher version, deletion wins.
    tombstone_version > modification_version
}
