//! Session state management.
//!
//! The `Session` struct is the single source of truth for vault state. It is
//! stored in Tauri's managed state. When locked, no `Vault` exists — the
//! frontend cannot access secrets through any IPC command because the
//! `Option<Vault>` is `None`.
//!
//! ## Lock-state invariant
//!
//! > A locked vault (`Session::Locked`) cannot return plaintext vault objects
//! > through any supported IPC command.
//!
//! This is enforced by the type system: `Locked` holds no `Vault`, and every
//! vault-access command requires `SessionState::Unlocked`.
//!
//! ## Responsiveness note
//!
//! The heavy cryptographic operations (Argon2id key derivation during
//! `create_vault` / `unlock_vault`) deliberately run BEFORE the session mutex
//! is acquired, so a long KDF never holds the lock, and the command wrappers
//! run them on a blocking thread pool rather than the UI main thread.

use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;

use parapet_core::vault::Vault;

/// The overall session state, for frontend display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    /// No vault is loaded. The app just started or the user closed the vault.
    Locked,
    /// A vault is loaded and unlocked — secrets are accessible.
    Unlocked,
}

/// What is held in Tauri managed state.
#[derive(Default)]
pub struct Session {
    inner: Mutex<SessionInner>,
}

/// The actual session data, behind the mutex.
#[derive(Default)]
pub struct SessionInner {
    /// The unlocked vault, if any. `None` when locked.
    pub vault: Option<Vault>,
    /// The path the vault was loaded from (for re-saving).
    pub vault_path: Option<PathBuf>,
}

/// A snapshot of session status for the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub state: SessionState,
    pub has_vault_path: bool,
    pub record_count: usize,
    /// The friendly vault name (file stem), if a vault is loaded.
    pub vault_name: Option<String>,
    /// The full path to the vault file, if loaded.
    pub vault_path: Option<String>,
}

impl Session {
    /// Create a new empty (locked) session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the current session status (for frontend display).
    pub fn status(&self) -> SessionStatus {
        let inner = self.inner.lock();
        let name = inner
            .vault_path
            .as_ref()
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().to_string());
        let path = inner
            .vault_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string());
        match &inner.vault {
            Some(v) => SessionStatus {
                state: SessionState::Unlocked,
                has_vault_path: inner.vault_path.is_some(),
                record_count: v.records().len(),
                vault_name: name,
                vault_path: path,
            },
            None => SessionStatus {
                state: SessionState::Locked,
                has_vault_path: inner.vault_path.is_some(),
                record_count: 0,
                vault_name: name,
                vault_path: path,
            },
        }
    }

    /// Create a new vault, save it to `path`, and unlock it.
    ///
    /// The Argon2id derivation and file write happen before the mutex is
    /// taken. If a vault already exists at `path`, this returns an error.
    pub fn create_vault(&self, password: &str, path: &str) -> Result<(), String> {
        // Phase 1 (no lock held): derive + write.
        {
            let inner = self.inner.lock();
            if inner.vault.is_some() {
                return Err("a vault is already unlocked".into());
            }
        }
        let path = PathBuf::from(path);
        if path.exists() {
            return Err("a file already exists at that path".into());
        }
        let data = Vault::create(password.as_bytes()).map_err(|_| vault_create_failed())?;
        if let Err(e) = std::fs::write(&path, &data) {
            return Err(map_write_error(&e));
        }
        let vault = Vault::unlock(password.as_bytes(), &data)
            .map_err(|_| vault_create_failed())?;
        // Phase 2 (lock held): publish the unlocked vault.
        let mut inner = self.inner.lock();
        inner.vault = Some(vault);
        inner.vault_path = Some(path);
        Ok(())
    }

    /// Unlock a vault from a file.
    ///
    /// The file read and Argon2id derivation happen before the mutex is
    /// taken, so a slow KDF cannot block other session queries.
    pub fn unlock_vault(&self, password: &str, path: &str) -> Result<(), String> {
        {
            let inner = self.inner.lock();
            if inner.vault.is_some() {
                return Err("a vault is already unlocked; lock it first".into());
            }
        }
        let path = PathBuf::from(path);
        let data = std::fs::read(&path).map_err(|_| {
            "Unable to read the vault file. Check the path and try again.".to_string()
        })?;
        let vault =
            Vault::unlock(password.as_bytes(), &data).map_err(|_| unlock_failed())?;
        let mut inner = self.inner.lock();
        inner.vault = Some(vault);
        inner.vault_path = Some(path);
        Ok(())
    }

    /// Lock the vault, saving any changes. After this, no secrets are accessible.
    pub fn lock_vault(&self) -> Result<(), String> {
        let mut inner = self.inner.lock();
        let vault = inner.vault.take().ok_or("no vault is unlocked")?;
        let data = vault.lock().map_err(|_| lock_failed())?;
        if let Some(path) = &inner.vault_path {
            if let Err(e) = std::fs::write(path, &data) {
                // The vault is already dropped (zeroized) — report the failure.
                return Err(map_write_error(&e));
            }
        }
        Ok(())
    }

    /// Persist the currently-unlocked vault to disk (re-encrypting and
    /// rotating the VEK). Used after mutations so additions/deletions are
    /// durable without requiring an explicit lock. No-op if locked.
    ///
    /// Note: `serialize` does not re-run Argon2id (the wrap key is already
    /// unwrapped), so this is a fast AEAD re-encryption.
    pub fn save(&self) -> Result<(), String> {
        let inner = self.inner.lock();
        let vault = inner.vault.as_ref().ok_or("vault is locked")?;
        let path = inner.vault_path.as_ref().ok_or("no vault path")?;
        let data = vault.serialize().map_err(|_| save_failed())?;
        if let Err(e) = std::fs::write(path, &data) {
            return Err(map_write_error(&e));
        }
        Ok(())
    }

    /// Get the current session state.
    pub fn state(&self) -> SessionState {
        let inner = self.inner.lock();
        if inner.vault.is_some() {
            SessionState::Unlocked
        } else {
            SessionState::Locked
        }
    }

    /// The vault file path, if a vault is loaded (locked or unlocked).
    pub fn vault_path(&self) -> Option<PathBuf> {
        self.inner.lock().vault_path.clone()
    }

    /// Acquire the session lock for read access. Returns an error if
    /// the vault is locked. This is the gate: every vault-access command
    /// calls this and returns an error if it returns `None`.
    pub fn inner_lock(&self) -> Result<parking_lot::MutexGuard<'_, SessionInner>, String> {
        let guard = self.inner.lock();
        if guard.vault.is_none() {
            return Err("vault is locked".into());
        }
        Ok(guard)
    }

    /// Acquire the session lock for write access. Returns an error if
    /// the vault is locked.
    pub fn inner_lock_mut(&self) -> Result<parking_lot::MutexGuard<'_, SessionInner>, String> {
        let guard = self.inner.lock();
        if guard.vault.is_none() {
            return Err("vault is locked".into());
        }
        Ok(guard)
    }
}

// ─── Safe error mapping ──────────────────────────────────────────
// Internal errors (IO, crypto) are mapped to short, non-sensitive
// messages. No paths of internal files, no OS error codes, no crypto
// details cross the boundary.

fn map_write_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            "The selected location cannot be written. Choose another location.".into()
        }
        std::io::ErrorKind::StorageFull => "There is not enough space to save. Free up disk space and try again.".into(),
        _ => "Unable to write the vault file. Check the location and try again.".into(),
    }
}

fn vault_create_failed() -> String {
    "Unable to create the vault. Please try again.".into()
}

fn unlock_failed() -> String {
    "Unable to unlock the vault. Check the password or vault integrity.".into()
}

fn lock_failed() -> String {
    "Unable to lock the vault. Your changes could not be saved.".into()
}

fn save_failed() -> String {
    "Unable to save the vault. Your changes are still in memory.".into()
}

/// Convenience re-export for tests and the app layer: the shared session
/// type stored in Tauri managed state.
pub type SharedSession = Arc<Session>;
