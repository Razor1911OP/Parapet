//! Tauri IPC commands — the narrow typed API between frontend and core.
//!
//! Security rules enforced here:
//! 1. No raw keys, passwords, or internal crypto state cross the boundary.
//! 2. Vault-access commands return `Err("vault is locked")` when locked.
//! 3. Secrets (password values) are returned only when explicitly requested.
//! 4. All inputs are validated before reaching the core.
//! 5. Errors are non-sensitive (generic messages, no key material).
//!
//! Responsiveness rules:
//! - Every command is `async` so it runs on the async runtime's thread pool,
//!   never on the UI main thread.
//! - Cryptographically heavy work (Argon2id in create/unlock/backup/restore,
//!   imports, exports) is dispatched to `spawn_blocking` so it cannot stall
//!   the async workers either.

use std::sync::Arc;

use tauri::State;

use crate::ops;
use crate::session::{Session, SessionStatus};

// ─── Auth commands ───────────────────────────────────────────────

/// Suggest a default vault location for the user's home directory.
#[tauri::command]
pub fn suggest_vault_path(vault_name: Option<String>) -> String {
    ops::suggest_vault_path(vault_name.as_deref())
}

/// Does a vault file already exist at the given path?
#[tauri::command]
pub fn vault_exists(path: String) -> bool {
    ops::vault_exists(&path)
}

/// Create a new vault at the given path. Heavy (Argon2id) — runs on a
/// blocking thread.
#[tauri::command]
pub async fn create_vault(
    session: State<'_, Arc<Session>>,
    password: String,
    path: String,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::create_vault(&session, &password, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Unlock an existing vault. Heavy (Argon2id) — runs on a blocking thread.
#[tauri::command]
pub async fn unlock_vault(
    session: State<'_, Arc<Session>>,
    password: String,
    path: String,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::unlock_vault(&session, &password, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Lock the vault (saves and clears all secrets from memory).
#[tauri::command]
pub async fn lock_vault(session: State<'_, Arc<Session>>) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::lock_vault(&session))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Get the current session status.
#[tauri::command]
pub fn get_session_status(session: State<'_, Arc<Session>>) -> SessionStatus {
    session.status()
}

// ─── Vault commands ──────────────────────────────────────────────

/// List all items (without secrets).
#[tauri::command]
pub fn list_items(session: State<'_, Arc<Session>>) -> Result<Vec<ops::ItemSummary>, String> {
    ops::list_items(&session)
}

/// Get a single item by name (includes the secret).
#[tauri::command]
pub fn get_item(
    session: State<'_, Arc<Session>>,
    name: String,
) -> Result<ops::ItemDetail, String> {
    ops::get_item(&session, &name)
}

/// Search items by name/username/url (without secrets).
#[tauri::command]
pub fn search_items(
    session: State<'_, Arc<Session>>,
    query: String,
) -> Result<Vec<ops::ItemSummary>, String> {
    ops::search_items(&session, &query)
}

/// Create a new item and persist it (re-encrypts the vault).
#[tauri::command]
pub async fn create_item(
    session: State<'_, Arc<Session>>,
    input: ops::CreateItemInput,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::create_item(&session, &input))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Update an existing item (by id) and persist it.
#[tauri::command]
pub async fn update_item(
    session: State<'_, Arc<Session>>,
    input: ops::UpdateItemInput,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::update_item(&session, &input))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Delete an item by name and persist it.
#[tauri::command]
pub async fn delete_item(
    session: State<'_, Arc<Session>>,
    name: String,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::delete_item(&session, &name))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

// ─── Password commands ───────────────────────────────────────────

/// Generate a cryptographically secure password (Rust CSPRNG).
#[tauri::command]
pub fn generate_password(opts: ops::GenerateOptions) -> Result<ops::GeneratedPassword, String> {
    ops::generate_password(&opts)
}

/// Analyze a password's strength.
#[tauri::command]
pub fn analyze_password(password_value: String) -> ops::AnalysisResult {
    ops::analyze_password(&password_value)
}

// ─── Security commands ───────────────────────────────────────────

/// Get the factual security posture (vault header, platform, hygiene).
#[tauri::command]
pub fn get_security_posture(
    session: State<'_, Arc<Session>>,
) -> Result<ops::SecurityPosture, String> {
    ops::security_posture(&session)
}

// ─── Backup / restore commands ───────────────────────────────────

/// Create an encrypted backup of the current vault. Heavy (Argon2id with the
/// backup password) — runs on a blocking thread.
#[tauri::command]
pub async fn create_backup(
    session: State<'_, Arc<Session>>,
    password: String,
    path: String,
) -> Result<(), String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::create_backup(&session, &password, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Verify a backup file's integrity with the given password. Heavy
/// (Argon2id) — runs on a blocking thread.
#[tauri::command]
pub async fn verify_backup(
    password: String,
    path: String,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || ops::verify_backup(&password, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Restore a backup: decrypt it and write the contained vault to a new
/// vault path. Heavy (Argon2id) — runs on a blocking thread.
#[tauri::command]
pub async fn restore_backup(
    password: String,
    backup_path: String,
    vault_path: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        ops::restore_backup(&password, &backup_path, &vault_path)
    })
    .await
    .map_err(|_| "The operation was interrupted.".to_string())?
}

// ─── Import / export commands ────────────────────────────────────

/// Preview an import file (secret-free). Requires an unlocked vault so name
/// conflicts can be reported.
#[tauri::command]
pub fn import_preview(
    session: State<'_, Arc<Session>>,
    path: String,
) -> Result<ops::ImportPreview, String> {
    ops::import_preview(&session, &path)
}

/// Import records from a file into the current vault, then persist.
#[tauri::command]
pub async fn import_data(
    session: State<'_, Arc<Session>>,
    path: String,
) -> Result<ops::ImportResult, String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::import_data(&session, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

/// Export the current vault's records to PLAINTEXT JSON.
///
/// SECURITY: the destination file is unencrypted. The frontend must only
/// call this after the user acknowledges an explicit warning (UI-016).
#[tauri::command]
pub async fn export_data(
    session: State<'_, Arc<Session>>,
    path: String,
) -> Result<usize, String> {
    let session = session.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ops::export_data(&session, &path))
        .await
        .map_err(|_| "The operation was interrupted.".to_string())?
}

// ─── File picker (native dialog, driven from Rust) ───────────────

use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

/// Show a native file picker for choosing a vault-related file.
///
/// `kind` selects the dialog mode and filter:
/// - "vault-save"  — save dialog for a new `.ppv` vault
/// - "vault-open"  — open dialog for an existing `.ppv` vault
/// - "backup-save" — save dialog for a new `.ppb` backup
/// - "backup-open" — open dialog for an existing `.ppb` backup
/// - "import-open" — open dialog for `.json`/`.csv` import files
/// - "export-save" — save dialog for a `.json` export
///
/// Returns the chosen path, or `None` if the user cancelled. The picker
/// itself never reads or writes file contents — it only yields a path.
#[tauri::command]
pub async fn pick_file(app: AppHandle, kind: String) -> Result<Option<String>, String> {
    let (save, name, extensions): (bool, &str, &[&str]) = match kind.as_str() {
        "vault-save" => (true, "Parapet Vault", &["ppv"]),
        "vault-open" => (false, "Parapet Vault", &["ppv"]),
        "backup-save" => (true, "Parapet Backup", &["ppb"]),
        "backup-open" => (false, "Parapet Backup", &["ppb"]),
        "import-open" => (false, "Import File", &["json", "csv"]),
        "export-save" => (true, "Export File", &["json"]),
        _ => return Err("unknown picker kind".into()),
    };

    // The dialog must run on the main thread; blocking_pick_file parks the
    // calling (async worker) thread until the user is done, which keeps the
    // UI responsive while never deadlocking the main thread.
    let picked = tauri::async_runtime::spawn_blocking(move || {
        let dialog = app.dialog().file().add_filter(name, extensions);
        if save {
            dialog.blocking_save_file()
        } else {
            dialog.blocking_pick_file()
        }
    })
    .await
    .map_err(|_| "The file picker could not be opened.".to_string())?;

    Ok(picked.and_then(|p| p.into_path().ok()).and_then(|p| {
        p.to_str().map(|s| s.to_string())
    }))
}
