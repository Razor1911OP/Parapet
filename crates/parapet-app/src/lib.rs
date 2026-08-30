//! Parapet desktop application — Tauri backend.
//!
//! This crate is the Tauri application layer. It sits between the (untrusted)
//! WebView frontend and the (trusted) `parapet-core` security boundary.
//!
//! ## Security model
//!
//! The frontend is treated as potentially compromised. The only way the
//! frontend can interact with the vault is through the narrow, typed Tauri
//! command API defined in this crate. No raw keys, passwords, or internal
//! cryptographic state ever crosses the IPC boundary.
//!
//! ## Layering
//!
//! - `ops` — the command business logic (pure, unit-testable, no Tauri types)
//! - `commands` — thin async Tauri wrappers around `ops`
//! - `session` — the authoritative lock/unlock state machine
//! - `security` — path validation and writability checks
//! - `platform_commands` — platform capability reporting
//!
//! ## Session state
//!
//! The vault is held in a `Session` struct behind a `Mutex`. When locked,
//! no `Vault` exists — there is no "hidden" unlocked state. The frontend
//! cannot bypass this because it has no direct access to the `State` handle.

#![forbid(unsafe_code)]

mod commands;
mod ops;
mod platform_commands;
mod security;
mod session;

pub use ops::{
    analyze_password, create_backup, create_item, create_vault, delete_item, export_data,
    generate_password, get_item, import_data, import_preview, list_items, lock_vault,
    restore_backup, search_items, security_posture, suggest_vault_path, update_item,
    verify_backup, vault_exists,
};
pub use security::{devtools_enabled, validate_vault_path};
pub use session::{Session, SessionState, SharedSession};

/// Run the Tauri application.
pub fn run() {
    let session: SharedSession = SharedSession::new(Session::new());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(session)
        .invoke_handler(tauri::generate_handler![
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::get_session_status,
            commands::suggest_vault_path,
            commands::vault_exists,
            commands::pick_file,
            commands::list_items,
            commands::get_item,
            commands::search_items,
            commands::create_item,
            commands::update_item,
            commands::delete_item,
            commands::generate_password,
            commands::analyze_password,
            commands::get_security_posture,
            commands::create_backup,
            commands::verify_backup,
            commands::restore_backup,
            commands::import_preview,
            commands::import_data,
            commands::export_data,
            platform_commands::get_platform_capabilities,
            platform_commands::get_platform_security_posture,
        ])
        .run(tauri::generate_context!())
        .expect("error while running parapet desktop application");
}
