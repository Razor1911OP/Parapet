//! IPC security tests for the Tauri application layer.
//!
//! These tests verify the security properties of the session state and
//! command-logic layer (ops) without requiring a running Tauri instance.
//! They map to the UI-001..UI-020 security test matrix from the Phase 4
//! remediation plan. GUI-only behaviors (clipboard timeout UI-012, export
//! warning UI-016, duplicate-submission guard UI-020) are verified at the
//! layer below the GUI here and manually in the WebView (see
//! docs/PHASE4_REMEDIATION_REVIEW.md).

use std::sync::Arc;

use parapet_app::ops::{
    self, CreateItemInput, GenerateOptions, UpdateItemInput,
};

fn temp_path(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&p);
    p
}

// ─── Session lock-state tests ───────────────────────────

/// TAURI-003 / UI-018: Locked vault cannot return items (IPC authorization).
#[test]
fn locked_vault_cannot_return_items() {
    let session = Arc::new(parapet_app::Session::new());
    let status = session.status();
    assert_eq!(status.state, parapet_app::SessionState::Locked);
    assert!(session.inner_lock().is_err());
    assert!(ops::list_items(&session).is_err());
    assert!(ops::search_items(&session, "x").is_err());
    assert!(ops::security_posture(&session).is_err());
    assert!(ops::export_data(&session, "x.json").is_err());
    assert!(ops::import_preview(&session, "x.json").is_err());
}

/// TAURI-003 (complement) / UI-005: After locking, secrets are inaccessible.
#[test]
fn after_lock_secrets_inaccessible() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("test_lock.ppv");

    session
        .create_vault("test-pw-123", path.to_str().unwrap())
        .unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);

    session.lock_vault().unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Locked);
    assert!(session.inner_lock().is_err());
    // Every vault-access command fails while locked.
    assert!(ops::list_items(&session).is_err());
    assert!(ops::get_item(&session, "any").is_err());

    let _ = std::fs::remove_file(&path);
}

// ─── Path validation tests (UI-019: filesystem restriction) ──

/// TAURI-004 / UI-019: Path traversal is rejected.
#[test]
fn path_traversal_rejected() {
    assert!(parapet_app::validate_vault_path("../../../etc/passwd").is_err());
    assert!(parapet_app::validate_vault_path("..\\..\\..\\Windows\\System32").is_err());
    assert!(parapet_app::validate_vault_path("foo/../../bar.ppv").is_err());
}

/// TAURI-004: Non-.ppv extension rejected.
#[test]
fn wrong_extension_rejected() {
    assert!(parapet_app::validate_vault_path("vault.txt").is_err());
    assert!(parapet_app::validate_vault_path("vault").is_err());
    assert!(parapet_app::validate_vault_path("").is_err());
}

/// TAURI-004: UNC paths rejected.
#[test]
fn unc_path_rejected() {
    assert!(parapet_app::validate_vault_path("\\\\server\\share\\vault.ppv").is_err());
}

// ─── Create / unlock (UI-001..UI-004) ────────────────────────────

/// UI-001: Create vault succeeds through the full ops path (validation,
/// creation, persistence, session unlock).
#[test]
fn ui_001_create_vault_succeeds() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("ui001.ppv");

    ops::create_vault(&session, "correct horse battery", path.to_str().unwrap()).unwrap();

    let status = session.status();
    assert_eq!(status.state, parapet_app::SessionState::Unlocked);
    assert_eq!(status.record_count, 0);
    assert!(path.exists(), "vault file must be persisted");

    let _ = std::fs::remove_file(&path);
}

/// UI-001: Create vault rejects overwrite of an existing file.
#[test]
fn cannot_overwrite_existing_file() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("ui001b.ppv");
    std::fs::write(&path, b"existing").unwrap();

    let result = ops::create_vault(&session, "pw", path.to_str().unwrap());
    assert!(result.is_err());

    let _ = std::fs::remove_file(&path);
}

/// UI-001: Create vault maps unwritable locations to safe errors.
#[test]
fn create_vault_safe_error_for_bad_location() {
    let session = Arc::new(parapet_app::Session::new());
    // Parent directory does not exist.
    let bad = std::env::temp_dir().join("no-such-dir-ui001").join("v.ppv");
    let err = ops::create_vault(&session, "pw", bad.to_str().unwrap()).unwrap_err();
    assert!(!err.contains("os error"), "no internals in error: {err}");
    assert!(!err.contains("Argon2"), "no crypto details in error: {err}");
}

/// UI-002: Existing vault opens (fresh session unlocks a file created earlier).
#[test]
fn ui_002_existing_vault_opens() {
    let path = temp_path("ui002.ppv");
    {
        let s1 = Arc::new(parapet_app::Session::new());
        ops::create_vault(&s1, "master-pw-1", path.to_str().unwrap()).unwrap();
        ops::lock_vault(&s1).unwrap();
    }
    // A brand-new session (like an app restart) opens it.
    let s2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&s2, "master-pw-1", path.to_str().unwrap()).unwrap();
    assert_eq!(s2.status().state, parapet_app::SessionState::Unlocked);
    assert_eq!(s2.status().vault_name.as_deref(), Some("ui002"));

    let _ = std::fs::remove_file(&path);
}

/// UI-003: Unlock succeeds with the right password.
/// UI-004: Wrong password fails, with a safe (non-leaking) error.
#[test]
fn ui_003_004_unlock_and_wrong_password() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("ui003.ppv");
    ops::create_vault(&session, "right-password-9", path.to_str().unwrap()).unwrap();
    ops::lock_vault(&session).unwrap();

    // Wrong password fails.
    let result = ops::unlock_vault(&session, "wrong-password", path.to_str().unwrap());
    assert!(result.is_err());
    let err = result.err().unwrap();
    assert!(!err.contains("right-password-9"), "error must not echo the password");
    assert!(!err.contains("Argon2") && !err.contains("key"), "no crypto details: {err}");
    // Session stays locked after a failed unlock.
    assert_eq!(session.status().state, parapet_app::SessionState::Locked);

    // Right password succeeds.
    ops::unlock_vault(&session, "right-password-9", path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);

    let _ = std::fs::remove_file(&path);
}

/// TAURI-006 / UI-004 complement: error messages never contain secrets.
#[test]
fn error_messages_dont_leak_secrets() {
    let session = Arc::new(parapet_app::Session::new());
    let secret_pw = "super-secret-master-pw";
    let path = temp_path("test_leak.ppv");
    ops::create_vault(&session, secret_pw, path.to_str().unwrap()).unwrap();
    session.lock_vault().unwrap();

    let result = session.unlock_vault("wrong-password", path.to_str().unwrap());
    assert!(result.is_err());
    let err_msg = result.err().unwrap();
    assert!(!err_msg.contains(secret_pw));

    let _ = std::fs::remove_file(&path);
}

// ─── Item CRUD (UI-006..UI-008) ──────────────────────────────────

fn session_with_vault(tag: &str) -> (Arc<parapet_app::Session>, std::path::PathBuf) {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path(&format!("{tag}.ppv"));
    ops::create_vault(&session, "master-pw", path.to_str().unwrap()).unwrap();
    (session, path)
}

fn sample_input(name: &str) -> CreateItemInput {
    CreateItemInput {
        name: name.into(),
        kind: "password".into(),
        username: Some("user@example.com".into()),
        secret: "a-strong-and-unique-password-1".into(),
        url: Some("https://example.com".into()),
        notes: None,
    }
}

/// UI-006: Add credential works and persists immediately.
#[test]
fn ui_006_add_credential() {
    let (session, path) = session_with_vault("ui006");

    ops::create_item(&session, &sample_input("GitHub")).unwrap();

    let items = ops::list_items(&session).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "GitHub");
    assert_eq!(items[0].username.as_deref(), Some("user@example.com"));
    // Summaries never include secrets.
    let json = serde_json::to_string(&items[0]).unwrap();
    assert!(!json.contains("a-strong-and-unique-password-1"));

    // Secret is retrievable only via explicit get_item.
    let detail = ops::get_item(&session, "GitHub").unwrap();
    assert_eq!(detail.secret, "a-strong-and-unique-password-1");

    // Durable: a fresh session sees it.
    let s2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&s2, "master-pw", path.to_str().unwrap()).unwrap();
    assert_eq!(ops::list_items(&s2).unwrap().len(), 1);

    let _ = std::fs::remove_file(&path);
}

/// UI-006: Duplicate names are rejected.
#[test]
fn add_credential_rejects_duplicate_names() {
    let (session, path) = session_with_vault("ui006b");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();
    assert!(ops::create_item(&session, &sample_input("GitHub")).is_err());
    assert_eq!(ops::list_items(&session).unwrap().len(), 1);
    let _ = std::fs::remove_file(&path);
}

/// UI-007: Update credential works and persists.
#[test]
fn ui_007_update_credential() {
    let (session, path) = session_with_vault("ui007");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();
    let id = ops::list_items(&session).unwrap()[0].id.clone();
    let created_at = ops::list_items(&session).unwrap()[0].created_at;

    ops::update_item(
        &session,
        &UpdateItemInput {
            id: id.clone(),
            name: Some("GitHub Work".into()),
            username: Some(Some("work@example.com".into())),
            secret: Some("an-even-stronger-password-2".into()),
            url: None,
            notes: Some(Some("team account".into())),
        },
    )
    .unwrap();

    let detail = ops::get_item(&session, "GitHub Work").unwrap();
    assert_eq!(detail.username.as_deref(), Some("work@example.com"));
    assert_eq!(detail.secret, "an-even-stronger-password-2");
    assert_eq!(detail.notes.as_deref(), Some("team account"));
    // Identity fields are preserved.
    assert_eq!(detail.id, id);
    assert_eq!(detail.created_at, created_at);
    assert!(detail.updated_at >= created_at);
    // Old name no longer resolves.
    assert!(ops::get_item(&session, "GitHub").is_err());

    // Durable across sessions.
    let s2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&s2, "master-pw", path.to_str().unwrap()).unwrap();
    assert!(ops::get_item(&s2, "GitHub Work").is_ok());

    let _ = std::fs::remove_file(&path);
}

/// UI-007: Update with an unknown id fails safely.
#[test]
fn update_credential_unknown_id_fails() {
    let (session, path) = session_with_vault("ui007b");
    assert!(ops::update_item(
        &session,
        &UpdateItemInput {
            id: "no-such-id".into(),
            name: None,
            username: None,
            secret: None,
            url: None,
            notes: None,
        }
    )
    .is_err());
    let _ = std::fs::remove_file(&path);
}

/// UI-008: Delete credential works and persists.
#[test]
fn ui_008_delete_credential() {
    let (session, path) = session_with_vault("ui008");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();
    ops::create_item(&session, &sample_input("GitLab")).unwrap();

    ops::delete_item(&session, "GitHub").unwrap();
    let items = ops::list_items(&session).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "GitLab");

    // Deleting a non-existent item fails.
    assert!(ops::delete_item(&session, "GitHub").is_err());

    // Durable.
    let s2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&s2, "master-pw", path.to_str().unwrap()).unwrap();
    assert_eq!(ops::list_items(&s2).unwrap().len(), 1);

    let _ = std::fs::remove_file(&path);
}

// ─── Generator / analyzer / search (UI-009..UI-011) ──────────────

/// UI-009: Generate password honors options, is unique, and reports entropy.
#[test]
fn ui_009_generate_password() {
    let opts = GenerateOptions {
        length: 32,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude: None,
    };
    let a = ops::generate_password(&opts).unwrap();
    let b = ops::generate_password(&opts).unwrap();
    assert_eq!(a.password.len(), 32);
    assert_ne!(a.password, b.password, "CSPRNG must not repeat");
    assert!(a.entropy_bits > 100.0, "32-char full pool ≈ 200 bits, got {}", a.entropy_bits);

    // Excluded characters are honored.
    let excl = ops::generate_password(&GenerateOptions {
        length: 64,
        uppercase: false,
        lowercase: true,
        digits: false,
        symbols: false,
        exclude: Some("abc".into()),
    })
    .unwrap();
    assert!(!excl.password.chars().any(|c| "abc".contains(c)));

    // Invalid options fail cleanly.
    let bad = GenerateOptions {
        length: 4,
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
        exclude: None,
    };
    assert!(ops::generate_password(&bad).is_err());
}

/// UI-010: Analyze password reports strength bands correctly.
#[test]
fn ui_010_analyze_password() {
    let weak = ops::analyze_password("123456");
    assert!(weak.entropy_bits < 40.0);
    assert!(
        weak.strength == "very weak" || weak.strength == "weak",
        "common password must be weak: {}",
        weak.strength
    );
    assert!(!weak.issues.is_empty());

    let strong = ops::analyze_password("7!vQ#2mZ@9pL&4xT*1wY^8rB");
    assert!(strong.entropy_bits > 80.0, "got {}", strong.entropy_bits);
    assert_eq!(strong.strength, "very strong");
}

/// UI-011: Search matches names case-insensitively and returns summaries only.
#[test]
fn ui_011_search() {
    let (session, path) = session_with_vault("ui011");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();
    let mut gitlab = sample_input("GitLab");
    gitlab.username = Some("alice@example.com".into());
    ops::create_item(&session, &gitlab).unwrap();

    let hits = ops::search_items(&session, "git").unwrap();
    assert_eq!(hits.len(), 2);
    // Search by username, too.
    let hits = ops::search_items(&session, "alice").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].name, "GitLab");
    // No secrets in search results.
    let json = serde_json::to_string(&hits[0]).unwrap();
    assert!(!json.contains("a-strong-and-unique-password-1"));
    // Empty query lists everything.
    assert_eq!(ops::search_items(&session, "").unwrap().len(), 2);
    assert_eq!(ops::search_items(&session, "zzz").unwrap().len(), 0);

    let _ = std::fs::remove_file(&path);
}

// ─── Backup / restore (UI-013, UI-014) ───────────────────────────

/// UI-013: Create + verify backup with a separate backup password.
#[test]
fn ui_013_backup_create_and_verify() {
    let (session, vault_path) = session_with_vault("ui013");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();

    let backup_path = temp_path("ui013.ppb");
    ops::create_backup(&session, "backup-pw-777", backup_path.to_str().unwrap()).unwrap();
    assert!(backup_path.exists());

    // Verify with the right password.
    assert!(ops::verify_backup("backup-pw-777", backup_path.to_str().unwrap()).unwrap());
    // Verify with the wrong password reports failure (not an error crash).
    assert!(!ops::verify_backup("wrong-backup-pw", backup_path.to_str().unwrap()).unwrap());

    let _ = std::fs::remove_file(&backup_path);
    let _ = std::fs::remove_file(&vault_path);
}

/// UI-014: Restore backup reproduces a working vault.
#[test]
fn ui_014_restore_backup() {
    // Source vault with one item.
    let (session, vault_path) = session_with_vault("ui014");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();
    let backup_path = temp_path("ui014.ppb");
    ops::create_backup(&session, "backup-pw", backup_path.to_str().unwrap()).unwrap();
    ops::lock_vault(&session).unwrap();

    // Restore into a NEW vault path (restore refuses to overwrite).
    let restored = temp_path("ui014_restored.ppv");
    ops::restore_backup("backup-pw", backup_path.to_str().unwrap(), restored.to_str().unwrap())
        .unwrap();

    // The restored vault unlocks with the ORIGINAL master password and
    // contains the original item.
    let s2 = Arc::new(parapet_app::Session::new());
    ops::unlock_vault(&s2, "master-pw", restored.to_str().unwrap()).unwrap();
    let detail = ops::get_item(&s2, "GitHub").unwrap();
    assert_eq!(detail.secret, "a-strong-and-unique-password-1");

    // Wrong backup password fails safely.
    let other = temp_path("ui014_other.ppv");
    let err = ops::restore_backup(
        "wrong-backup-pw",
        backup_path.to_str().unwrap(),
        other.to_str().unwrap(),
    )
    .unwrap_err();
    assert!(!err.contains("backup-pw"));

    let _ = std::fs::remove_file(&backup_path);
    let _ = std::fs::remove_file(&vault_path);
    let _ = std::fs::remove_file(&restored);
    let _ = std::fs::remove_file(&other);
}

/// UI-013: Backup path validation and overwrite protection.
#[test]
fn backup_path_validation() {
    let (session, vault_path) = session_with_vault("ui013b");
    assert!(ops::create_backup(&session, "pw", "not-a-ppb.txt").is_err());

    let backup_path = temp_path("ui013b.ppb");
    std::fs::write(&backup_path, b"existing").unwrap();
    assert!(ops::create_backup(&session, "pw", backup_path.to_str().unwrap()).is_err());

    let _ = std::fs::remove_file(&backup_path);
    let _ = std::fs::remove_file(&vault_path);
}

// ─── Import / export (UI-015, UI-016) ────────────────────────────

fn write_import_file(tag: &str, content: &str) -> std::path::PathBuf {
    let p = temp_path(&format!("{tag}.json"));
    std::fs::write(&p, content).unwrap();
    p
}

/// UI-015: Import validation — malformed and dangerous files are rejected.
#[test]
fn ui_015_import_validation() {
    let (session, vault_path) = session_with_vault("ui015");

    // Malformed JSON.
    let bad = write_import_file("ui015_bad", "{ not json");
    assert!(ops::import_preview(&session, bad.to_str().unwrap()).is_err());

    // Unsupported version.
    let bad2 = write_import_file("ui015_bad2", r#"{"version": 99, "records": []}"#);
    assert!(ops::import_preview(&session, bad2.to_str().unwrap()).is_err());

    // Dangerous content (spreadsheet formula injection).
    let bad3 = write_import_file(
        "ui015_bad3",
        r#"{"version":1,"records":[{"name":"x","secret":"=cmd()"}]}"#,
    );
    assert!(ops::import_preview(&session, bad3.to_str().unwrap()).is_err());

    // Duplicate names inside the file.
    let bad4 = write_import_file(
        "ui015_bad4",
        r#"{"version":1,"records":[{"name":"x","secret":"a"},{"name":"x","secret":"b"}]}"#,
    );
    assert!(ops::import_preview(&session, bad4.to_str().unwrap()).is_err());

    // Wrong extension.
    let bad5 = temp_path("ui015_bad5.txt");
    std::fs::write(&bad5, b"{}").unwrap();
    assert!(ops::import_preview(&session, bad5.to_str().unwrap()).is_err());

    let _ = std::fs::remove_file(&vault_path);
}

/// UI-015: A valid import previews (secret-free) and imports with conflict skips.
#[test]
fn ui_015_import_preview_and_apply() {
    let (session, vault_path) = session_with_vault("ui015b");
    ops::create_item(&session, &sample_input("Existing")).unwrap();

    let file = write_import_file(
        "ui015b",
        r#"{"version":1,"records":[
            {"name":"Existing","secret":"dup-name-pw"},
            {"name":"NewSite","kind":"password","username":"bob","secret":"imported-pw","url":"https://new.example","notes":null}
        ]}"#,
    );

    // Preview: secret-free, conflict-aware.
    let preview = ops::import_preview(&session, file.to_str().unwrap()).unwrap();
    assert_eq!(preview.record_count, 2);
    assert_eq!(preview.existing_name_conflicts, 1);
    let json = serde_json::to_string(&preview).unwrap();
    assert!(!json.contains("imported-pw"), "preview must not leak secrets");

    // Apply: the conflicting name is skipped, the new one imported.
    let result = ops::import_data(&session, file.to_str().unwrap()).unwrap();
    assert_eq!(result.imported, 1);
    assert_eq!(result.skipped_duplicates, 1);

    // The existing item was NOT overwritten.
    let detail = ops::get_item(&session, "Existing").unwrap();
    assert_eq!(detail.secret, "a-strong-and-unique-password-1");
    // The new item is present and persisted.
    let new = ops::get_item(&session, "NewSite").unwrap();
    assert_eq!(new.secret, "imported-pw");

    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_file(&vault_path);
}

/// UI-016: Export produces plaintext JSON, refuses overwrite, requires unlock.
#[test]
fn ui_016_export_behavior() {
    let (session, vault_path) = session_with_vault("ui016");
    ops::create_item(&session, &sample_input("GitHub")).unwrap();

    let export_path = temp_path("ui016.json");
    let count = ops::export_data(&session, export_path.to_str().unwrap()).unwrap();
    assert_eq!(count, 1);

    // The export is PLAINTEXT (this is exactly why the UI must warn first).
    let text = std::fs::read_to_string(&export_path).unwrap();
    assert!(text.contains("a-strong-and-unique-password-1"));

    // Refuses to overwrite an existing file.
    assert!(ops::export_data(&session, export_path.to_str().unwrap()).is_err());

    // Refuses wrong extensions.
    assert!(ops::export_data(&session, "x.txt").is_err());

    // Locked sessions cannot export.
    ops::lock_vault(&session).unwrap();
    assert!(ops::export_data(&session, temp_path("ui016b.json").to_str().unwrap()).is_err());

    let _ = std::fs::remove_file(&export_path);
    let _ = std::fs::remove_file(&vault_path);
}

// ─── Security posture (UI-017) ───────────────────────────────────

/// UI-017: Security posture reports factual values from real state.
#[test]
fn ui_017_security_posture_accuracy() {
    let (session, vault_path) = session_with_vault("ui017");

    // Empty vault, no backup: moderate (nothing fabricated).
    let p = ops::security_posture(&session).unwrap();
    assert_eq!(p.vault_encrypted, true);
    assert!(
        p.vault_cipher == "ChaCha20-Poly1305" || p.vault_cipher == "AES-256-GCM",
        "cipher must come from the vault header, got {}",
        p.vault_cipher
    );
    assert!(p.kdf.starts_with("Argon2id"), "KDF must be reported, got {}", p.kdf);
    assert_eq!(p.weak_password_count, 0);
    assert!(p.reuse_findings.is_empty());
    assert_eq!(p.backup_status, "not configured");

    // Add a weak password and a reuse pair → posture degrades factually.
    let mut weak = sample_input("OldSite");
    weak.secret = "password123";
    ops::create_item(&session, &weak).unwrap();
    let mut reused = sample_input("SiteA");
    reused.secret = "same-shared-password-1";
    ops::create_item(&session, &reused).unwrap();
    let mut reused2 = sample_input("SiteB");
    reused2.secret = "same-shared-password-1";
    ops::create_item(&session, &reused2).unwrap();

    let p = ops::security_posture(&session).unwrap();
    assert_eq!(p.weak_password_count, 1, "'password123' must be counted weak");
    assert_eq!(p.reused_password_count, 1);
    assert_eq!(p.reuse_findings.len(), 1);
    assert!(p.reuse_findings[0].contains("SiteA") && p.reuse_findings[0].contains("SiteB"));
    assert_eq!(p.overall, "reduced");

    // Creating a sibling backup flips backup_status to "configured".
    let backup_path = vault_path.with_extension("ppb");
    let _ = std::fs::remove_file(&backup_path);
    ops::create_backup(&session, "bk-pw", backup_path.to_str().unwrap()).unwrap();
    let p = ops::security_posture(&session).unwrap();
    assert_eq!(p.backup_status, "configured");

    let _ = std::fs::remove_file(&backup_path);
    let _ = std::fs::remove_file(&vault_path);
}

// ─── DevTools policy ───────────────────────────────────

/// TAURI-012: DevTools disabled in production.
#[test]
fn devtools_disabled_in_production() {
    assert!(!parapet_app::devtools_enabled());
}

// ─── Session state transition tests ──────────────────────────────

/// Session transitions: Locked → Unlocked → Locked.
#[test]
fn session_state_transitions() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("test_transitions.ppv");

    assert_eq!(session.status().state, parapet_app::SessionState::Locked);
    session.create_vault("pw", path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);
    session.lock_vault().unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Locked);
    session.unlock_vault("pw", path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);

    let _ = std::fs::remove_file(&path);
}

/// Cannot unlock twice without locking first.
#[test]
fn cannot_unlock_twice() {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("test_double.ppv");

    session.create_vault("pw", path.to_str().unwrap()).unwrap();
    let result = session.unlock_vault("pw", path.to_str().unwrap());
    assert!(result.is_err());

    let _ = std::fs::remove_file(&path);
}

/// Persistence: mutations are durable via a dedicated save() without locking.
/// This prevents data loss if the app closes without an explicit lock.
#[test]
fn save_persists_mutations_while_unlocked() {
    use parapet_core::vault::{RecordKind, VaultRecord};

    let session = Arc::new(parapet_app::Session::new());
    let path = temp_path("test_save.ppv");

    session.create_vault("pw", path.to_str().unwrap()).unwrap();
    assert_eq!(session.status().record_count, 0);

    {
        let mut inner = session.inner_lock_mut().unwrap();
        let vault = inner.vault.as_mut().unwrap();
        vault.add_record(VaultRecord {
            id: "id-1".into(),
            kind: RecordKind::Password,
            name: "github".into(),
            username: Some("alice".into()),
            secret: "secret-123".into(),
            url: Some("https://github.com".into()),
            notes: None,
            created_at: 0,
            updated_at: 0,
        });
    }
    session.save().unwrap();

    assert_eq!(session.status().record_count, 1);
    assert_eq!(session.status().state, parapet_app::SessionState::Unlocked);

    let session2 = Arc::new(parapet_app::Session::new());
    session2.unlock_vault("pw", path.to_str().unwrap()).unwrap();
    assert_eq!(session2.status().record_count, 1);
    let inner = session2.inner_lock().unwrap();
    let vault = inner.vault.as_ref().unwrap();
    assert_eq!(vault.get("github").unwrap().secret, "secret-123");

    let _ = std::fs::remove_file(&path);
}

// ─── Concurrency (UI-020, layer below the busy guard) ────────────

/// UI-020 (Rust side): concurrent duplicate submissions cannot corrupt the
/// vault — the session mutex serializes them and duplicate names are rejected.
#[test]
fn ui_020_concurrent_mutations_are_safe() {
    let (session, path) = session_with_vault("ui020");
    let s = session.clone();
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let s = s.clone();
            std::thread::spawn(move || {
                ops::create_item(
                    &s,
                    &CreateItemInput {
                        name: "SameName".into(),
                        kind: "password".into(),
                        username: Some(format!("user{i}")),
                        secret: format!("pw-{i}-xxxxxxxx"),
                        url: None,
                        notes: None,
                    },
                )
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    // Exactly one insert wins; the rest fail with a duplicate-name error.
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    // The vault is intact and persisted.
    assert_eq!(ops::list_items(&session).unwrap().len(), 1);

    let _ = std::fs::remove_file(&path);
}
