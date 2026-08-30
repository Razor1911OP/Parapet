//! End-to-end security workflow test (Phase 4 remediation, section 31).
//!
//! Drives the complete user workflow through the real command-logic layer
//! (ops) — the same code every Tauri command executes — on the real
//! encrypted vault format:
//!
//! Launch → Create vault → Add credential → Generate password → Save →
//! Search → Open credential → Lock → Unlock → Verify credential →
//! Backup → Verify backup → Restore → Unlock restored → Verify again.
//!
//! No mocks, no test-only formats: the vault is created, encrypted,
//! persisted, locked, re-unlocked, backed up, and restored exactly as the
//! shipped application does it.

use std::sync::Arc;

use parapet_app::ops::{self, CreateItemInput, GenerateOptions};

fn temp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(p.with_extension("ppb"));
    p
}

#[test]
fn e2e_full_security_workflow() {
    let vault_path = temp("e2e_workflow.ppv");
    let backup_path = temp("e2e_workflow.ppb");

    // ─── Launch: a fresh session is locked, no vault selected. ───
    let session = Arc::new(parapet_app::Session::new());
    assert_eq!(session.status().state, parapet_app::SessionState::Locked);

    // ─── Create vault ───
    ops::create_vault(&session, "e2e-master-pw-42", vault_path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);
    assert!(vault_path.exists());

    // The vault file is really encrypted: no plaintext markers inside.
    let raw = std::fs::read(&vault_path).unwrap();
    assert!(!raw.windows(4).any(|w| w == b"name"), "no plaintext field names");
    assert!(!raw.windows(4).any(|w| w == b"user"), "no plaintext usernames");

    // ─── Generate a password (Rust CSPRNG) ───
    let generated = ops::generate_password(&GenerateOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude: None,
    })
    .unwrap();
    assert_eq!(generated.password.len(), 24);
    assert!(generated.entropy_bits > 100.0);

    // ─── Add credential (with the generated password) ───
    ops::create_item(
        &session,
        &CreateItemInput {
            name: "GitHub".into(),
            kind: "password".into(),
            username: Some("user@example.com".into()),
            secret: generated.password.clone(),
            url: Some("https://github.com".into()),
            notes: Some("e2e workflow item".into()),
        },
    )
    .unwrap();
    assert_eq!(session.status().record_count, 1);

    // ─── Search finds it; open credential returns the exact secret. ───
    let hits = ops::search_items(&session, "git").unwrap();
    assert_eq!(hits.len(), 1);
    let opened = ops::get_item(&session, "GitHub").unwrap();
    assert_eq!(opened.secret, generated.password);
    assert_eq!(opened.url.as_deref(), Some("https://github.com"));

    // ─── Lock: secrets become inaccessible through every command. ───
    ops::lock_vault(&session).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Locked);
    assert!(ops::get_item(&session, "GitHub").is_err());
    assert!(ops::list_items(&session).is_err());

    // ─── Unlock: wrong password fails, right password succeeds. ───
    assert!(ops::unlock_vault(&session, "wrong", vault_path.to_str().unwrap()).is_err());
    ops::unlock_vault(&session, "e2e-master-pw-42", vault_path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);

    // ─── Verify credential after unlock. ───
    let verified = ops::get_item(&session, "GitHub").unwrap();
    assert_eq!(verified.secret, generated.password);

    // ─── Backup (separate backup password) ───
    ops::create_backup(&session, "e2e-backup-pw", backup_path.to_str().unwrap()).unwrap();
    assert!(backup_path.exists());
    assert!(ops::verify_backup("e2e-backup-pw", backup_path.to_str().unwrap()).unwrap());
    assert!(!ops::verify_backup("nope", backup_path.to_str().unwrap()).unwrap());

    // ─── "Close and reopen": a brand-new session, then unlock. ───
    drop(session);
    let session2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&session2, "e2e-master-pw-42", vault_path.to_str().unwrap()).unwrap();

    // ─── Verify credential again after full reopen. ───
    let again = ops::get_item(&session2, "GitHub").unwrap();
    assert_eq!(again.secret, generated.password);
    assert_eq!(again.notes.as_deref(), Some("e2e workflow item"));

    // ─── Restore from backup into a fresh vault file. ───
    ops::lock_vault(&session2).unwrap();
    let restored_path = temp("e2e_restored.ppv");
    ops::restore_backup(
        "e2e-backup-pw",
        backup_path.to_str().unwrap(),
        restored_path.to_str().unwrap(),
    )
    .unwrap();

    // The restored vault unlocks with the ORIGINAL master password.
    let session3 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&session3, "e2e-master-pw-42", restored_path.to_str().unwrap()).unwrap();
    let restored_item = ops::get_item(&session3, "GitHub").unwrap();
    assert_eq!(restored_item.secret, generated.password);
    assert_eq!(restored_item.username.as_deref(), Some("user@example.com"));

    // ─── Clean up. ───
    let _ = std::fs::remove_file(&vault_path);
    let _ = std::fs::remove_file(&backup_path);
    let _ = std::fs::remove_file(&restored_path);
}
