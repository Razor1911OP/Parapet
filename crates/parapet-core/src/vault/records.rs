//! The plaintext record model stored inside the encrypted vault body.

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// Kind of a vault entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordKind {
    /// A login credential (username + password/TOTP).
    Password,
    /// A free-form secure note.
    Note,
}

/// A single vault entry.
///
/// **Security note:** `Debug` is manually implemented to redact the `secret`
/// field. The secret is never exposed via `{:?}`.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    /// Random 128-bit identifier, hex-encoded.
    pub id: String,
    /// Entry kind.
    pub kind: RecordKind,
    /// Human-readable name (e.g. "github", "bank").
    pub name: String,
    /// Optional login username.
    pub username: Option<String>,
    /// The secret itself: password, TOTP seed, or note text.
    pub secret: String,
    /// Optional associated URL.
    pub url: Option<String>,
    /// Optional free-form notes.
    pub notes: Option<String>,
    /// Creation time (Unix seconds).
    pub created_at: u64,
    /// Last-update time (Unix seconds).
    pub updated_at: u64,
}

impl std::fmt::Debug for VaultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .field("url", &self.url)
            .field("notes", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// The serialized vault body (the authenticated-and-encrypted plaintext).
///
/// **Security note:** `Debug` is manually implemented to redact all record
/// secrets.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultBody {
    /// Body format version.
    pub version: u16,
    /// The records, in insertion order.
    pub records: Vec<VaultRecord>,
}

impl std::fmt::Debug for VaultBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBody")
            .field("version", &self.version)
            .field("records", &format!("<{} records>", self.records.len()))
            .finish()
    }
}

impl VaultBody {
    /// Serialize to JSON (the plaintext that gets encrypted).
    ///
    /// This is infallible for well-formed `VaultBody` values. If serde's
    /// internal serializer ever fails (e.g., on a non-UTF-8 string, which Rust's
    /// type system prevents), we map it to an `Error::Internal` rather than
    /// panicking.
    pub fn to_json(&self) -> crate::Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|_| Error::Internal("vault body serialization failed (bug)"))
    }

    /// Deserialize from JSON.
    pub fn from_json(bytes: &[u8]) -> crate::Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|_| Error::Internal("vault body JSON parse failed (bug or version mismatch)"))
    }
}
