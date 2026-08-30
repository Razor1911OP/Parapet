//! Command business logic — pure, testable operations on the session.
//!
//! Every Tauri command in `commands.rs` is a thin wrapper around a function
//! in this module. The functions here take `&Session` (or plain inputs) and
//! contain no Tauri types, so the full IPC behaviour surface can be unit
//! tested without a running webview.
//!
//! Security rules enforced here (mirroring the command layer):
//! 1. Vault-access functions fail fast when the session is locked.
//! 2. Secrets are returned only through explicit `get_item`.
//! 3. Import previews never include secret values.
//! 4. All error strings are short, user-safe, and non-sensitive.
//! 5. File-management paths are validated (traversal, extension) before use.

use std::collections::HashMap;
use std::path::PathBuf;

use parapet_core::crypto::kdf::KdfParams;
use parapet_core::password;
use parapet_core::vault::header::Header;
use parapet_core::vault::{RecordKind, VaultRecord};

use crate::security::{
    check_writable_parent, validate_backup_path, validate_export_path, validate_import_path,
    validate_vault_path,
};
use crate::session::{Session, SessionState};

// ─── View types (serialized to the frontend) ─────────────────────

/// A vault item as seen by the frontend (secret is NOT included).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// A vault item with the secret included (for explicit "get item" requests).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ItemDetail {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub username: Option<String>,
    pub secret: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Input for creating a new item.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CreateItemInput {
    pub name: String,
    pub kind: String,
    pub username: Option<String>,
    pub secret: String,
    pub url: Option<String>,
    pub notes: Option<String>,
}

/// Input for updating an item. `None` leaves a field unchanged;
/// `Some(None)` clears an optional field.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct UpdateItemInput {
    pub id: String,
    pub name: Option<String>,
    pub username: Option<Option<String>>,
    pub secret: Option<String>,
    pub url: Option<Option<String>>,
    pub notes: Option<Option<String>>,
}

/// Options for password generation.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GenerateOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude: Option<String>,
}

/// Generated password result with entropy estimate.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GeneratedPassword {
    pub password: String,
    pub entropy_bits: f64,
}

/// Password analysis result.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnalysisResult {
    pub entropy_bits: f64,
    pub strength: String,
    pub issues: Vec<String>,
    pub recommendations: Vec<String>,
}

/// Factual security posture for the dashboard.
///
/// Every field is derived from real state (vault header, platform provider,
/// vault contents). No fabricated scores or probabilities.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SecurityPosture {
    /// "high" | "moderate" | "reduced"
    pub overall: String,
    /// AEAD protecting the vault, read from the vault header.
    pub vault_cipher: String,
    /// KDF algorithm + parameters, read from the vault header.
    pub kdf: String,
    /// True when the session currently holds an unlocked (encrypted-at-rest) vault.
    pub vault_encrypted: bool,
    /// Platform provider name (e.g. "TPM/CNG") or "software only".
    pub platform_protection: String,
    /// "yes" | "no" | "unknown" — hardware-backed key storage, as reported.
    pub hardware_backed: String,
    /// True when the platform provider verified hardware backing.
    pub hardware_verified: bool,
    /// Number of weak or very-weak passwords found in the vault.
    pub weak_password_count: usize,
    /// Number of password-reuse findings (same secret on 2+ items).
    pub reused_password_count: usize,
    /// Human-readable reuse findings, e.g. "GitHub, GitLab".
    pub reuse_findings: Vec<String>,
    /// "not configured" | "configured" — based on a backup file next to the vault.
    pub backup_status: String,
    /// Actionable recommendations derived from the above.
    pub recommendations: Vec<String>,
}

/// Preview of an import file (no secrets included).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportPreview {
    pub record_count: usize,
    pub names: Vec<String>,
    pub kinds: Vec<String>,
    pub existing_name_conflicts: usize,
}

/// Result of applying an import.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportResult {
    pub imported: usize,
    pub skipped_duplicates: usize,
}

// ─── Auth operations ─────────────────────────────────────────────

/// Suggest a default vault location for the user's home directory.
pub fn suggest_vault_path(vault_name: Option<&str>) -> String {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let name = vault_name
        .map(|n| n.replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_"))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "vault".to_string());
    // Cross-platform join (no Windows-only separators in shared code paths).
    PathBuf::from(home)
        .join(format!("{name}.ppv"))
        .to_string_lossy()
        .to_string()
}

/// Does a vault file already exist at the given path?
pub fn vault_exists(path: &str) -> bool {
    let path = path.trim();
    !path.is_empty() && std::path::Path::new(path).exists()
}

/// Create a new vault at the given path (validated), then unlock it.
pub fn create_vault(session: &Session, password: &str, path: &str) -> Result<(), String> {
    let path = validate_vault_path(path)?;
    check_writable_parent(&path)?;
    session.create_vault(password, &path)
}

/// Unlock an existing vault at the given path (validated).
pub fn unlock_vault(session: &Session, password: &str, path: &str) -> Result<(), String> {
    let path = validate_vault_path(path)?;
    session.unlock_vault(password, &path)
}

/// Lock the vault (saves and clears all secrets from memory).
pub fn lock_vault(session: &Session) -> Result<(), String> {
    session.lock_vault()
}

// ─── Item operations ─────────────────────────────────────────────

fn summary_of(r: &VaultRecord) -> ItemSummary {
    ItemSummary {
        id: r.id.clone(),
        name: r.name.clone(),
        kind: format!("{:?}", r.kind).to_lowercase(),
        username: r.username.clone(),
        url: r.url.clone(),
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

/// List all items (without secrets).
pub fn list_items(session: &Session) -> Result<Vec<ItemSummary>, String> {
    let inner = session.inner_lock()?;
    Ok(inner.vault.as_ref().unwrap().records().iter().map(summary_of).collect())
}

/// Get a single item by name (includes the secret — explicit request only).
pub fn get_item(session: &Session, name: &str) -> Result<ItemDetail, String> {
    let inner = session.inner_lock()?;
    let vault = inner.vault.as_ref().unwrap();
    let r = vault
        .get(name)
        .ok_or_else(|| format!("no item found with name '{name}'"))?;
    Ok(ItemDetail {
        id: r.id.clone(),
        name: r.name.clone(),
        kind: format!("{:?}", r.kind).to_lowercase(),
        username: r.username.clone(),
        secret: r.secret.clone(),
        url: r.url.clone(),
        notes: r.notes.clone(),
        created_at: r.created_at,
        updated_at: r.updated_at,
    })
}

/// Case-insensitive substring search over names and usernames.
/// Runs in Rust; only the minimal result set crosses the IPC boundary.
pub fn search_items(session: &Session, query: &str) -> Result<Vec<ItemSummary>, String> {
    let inner = session.inner_lock()?;
    let vault = inner.vault.as_ref().unwrap();
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Ok(vault.records().iter().map(summary_of).collect());
    }
    Ok(vault
        .records()
        .iter()
        .filter(|r| {
            r.name.to_lowercase().contains(&q)
                || r.username
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || r.url
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
        })
        .map(summary_of)
        .collect())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_id() -> Result<String, String> {
    parapet_core::vault::random_id().map_err(|_| "unable to generate a record id".into())
}

/// Create a new item and persist it immediately.
pub fn create_item(session: &Session, input: &CreateItemInput) -> Result<(), String> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err("name is required".into());
    }
    if input.secret.is_empty() {
        return Err("secret is required".into());
    }
    let kind = match input.kind.as_str() {
        "password" => RecordKind::Password,
        "note" => RecordKind::Note,
        _ => return Err("invalid kind; must be 'password' or 'note'".into()),
    };
    let now = now_secs();
    let record = VaultRecord {
        id: random_id()?,
        kind,
        name: name.to_string(),
        username: input.username.clone().filter(|s| !s.trim().is_empty()),
        secret: input.secret.clone(),
        url: input.url.clone().filter(|s| !s.trim().is_empty()),
        notes: input.notes.clone().filter(|s| !s.trim().is_empty()),
        created_at: now,
        updated_at: now,
    };
    {
        let mut inner = session.inner_lock_mut()?;
        let vault = inner.vault.as_mut().unwrap();
        if vault.get(record.name.as_str()).is_some() {
            return Err(format!(
                "an item named '{}' already exists in this vault",
                record.name
            ));
        }
        vault.add_record(record);
    }
    session.save()
}

/// Update an existing item (by id) and persist it immediately.
///
/// The record's identity (id, created_at) is preserved; updated_at is bumped.
/// Implemented as an in-place mutation under the session lock — no vault
/// format or crypto changes are involved.
pub fn update_item(session: &Session, input: &UpdateItemInput) -> Result<(), String> {
    if input.id.trim().is_empty() {
        return Err("id is required".into());
    }
    if let Some(name) = &input.name {
        if name.trim().is_empty() {
            return Err("name cannot be empty".into());
        }
    }
    if let Some(secret) = &input.secret {
        if secret.is_empty() {
            return Err("secret cannot be empty".into());
        }
    }
    let now = now_secs();
    {
        let mut inner = session.inner_lock_mut()?;
        let vault = inner.vault.as_mut().unwrap();
        let record = vault
            .records_mut()
            .iter_mut()
            .find(|r| r.id == input.id)
            .ok_or_else(|| "no item found with that id".to_string())?;
        if let Some(name) = &input.name {
            record.name = name.trim().to_string();
        }
        if let Some(username) = &input.username {
            record.username = username.clone().filter(|s| !s.trim().is_empty());
        }
        if let Some(secret) = &input.secret {
            record.secret = secret.clone();
        }
        if let Some(url) = &input.url {
            record.url = url.clone().filter(|s| !s.trim().is_empty());
        }
        if let Some(notes) = &input.notes {
            record.notes = notes.clone().filter(|s| !s.trim().is_empty());
        }
        record.updated_at = now;
    }
    session.save()
}

/// Delete an item by name and persist immediately.
pub fn delete_item(session: &Session, name: &str) -> Result<(), String> {
    let removed = {
        let mut inner = session.inner_lock_mut()?;
        let vault = inner.vault.as_mut().unwrap();
        vault.remove_record(name)
    };
    if removed.is_none() {
        return Err(format!("no item found with name '{name}'"));
    }
    drop(removed);
    session.save()
}

// ─── Password operations ─────────────────────────────────────────

/// Generate a cryptographically secure password (Rust CSPRNG only).
pub fn generate_password(opts: &GenerateOptions) -> Result<GeneratedPassword, String> {
    let pool_opts = password::generator::GeneratorOptions {
        length: opts.length,
        uppercase: opts.uppercase,
        lowercase: opts.lowercase,
        digits: opts.digits,
        symbols: opts.symbols,
        exclude: opts.exclude.clone().unwrap_or_default(),
        symbol_set: password::generator::SYMBOLS.to_string(),
    };
    let pw = password::generator::generate(&pool_opts)
        .map_err(|_| "unable to generate a password with those options".to_string())?;
    let entropy = pool_opts.entropy_bits();
    Ok(GeneratedPassword {
        password: pw,
        entropy_bits: entropy,
    })
}

/// Analyze a password's strength (Rust-backed heuristics).
pub fn analyze_password(password_value: &str) -> AnalysisResult {
    let common = password::wordlist::common_passwords();
    let dict: Vec<&str> = common.clone(); // use common passwords as dictionary too
    let result = password::analyzer::analyze(password_value, &common, &dict);
    AnalysisResult {
        entropy_bits: result.estimated_bits,
        strength: result.strength.label().to_string(),
        issues: result
            .findings
            .iter()
            .map(|f| format!("[{}] {}", f.severity.label(), f.description))
            .collect(),
        recommendations: result
            .findings
            .iter()
            .filter(|f| f.severity == password::analyzer::Severity::Critical)
            .map(|f| f.description.clone())
            .collect(),
    }
}

// ─── Security posture ────────────────────────────────────────────

/// Compute the factual security posture from real state.
///
/// - Vault cipher/KDF are read from the vault file header (public, unencrypted).
/// - Platform protection comes from the platform-security provider.
/// - Password hygiene is computed over the in-memory vault (weak + reuse).
/// - Backup status reflects whether a `.ppb` file exists next to the vault.
pub fn security_posture(session: &Session) -> Result<SecurityPosture, String> {
    // Requires an unlocked session: hygiene needs the decrypted records.
    let state = session.state();
    if state != SessionState::Unlocked {
        return Err("vault is locked".into());
    }

    let vault_path = session
        .vault_path()
        .ok_or("no vault path is known for this session")?;

    // Factual crypto info from the (unencrypted) vault header.
    let (vault_cipher, kdf) = match std::fs::read(&vault_path) {
        Ok(data) => match Header::parse(&data) {
            Ok((header, _)) => (
                match header.aead {
                    parapet_core::crypto::aead::AeadAlgorithm::ChaCha20Poly1305 => {
                        "ChaCha20-Poly1305".to_string()
                    }
                    parapet_core::crypto::aead::AeadAlgorithm::Aes256Gcm => {
                        "AES-256-GCM".to_string()
                    }
                },
                format!(
                    "Argon2id (m={}, t={}, p={})",
                    header.kdf_params.m_cost_kib, header.kdf_params.t_cost, header.kdf_params.p_cost
                ),
            ),
            Err(_) => ("unknown".to_string(), "Argon2id".to_string()),
        },
        Err(_) => ("unknown".to_string(), "Argon2id".to_string()),
    };

    // Platform protection, as reported by the provider. Never fabricated.
    let (platform_protection, hardware_backed, hardware_verified) =
        match platform_security::current_provider() {
            Some(provider) => {
                let caps = provider.capabilities();
                let hw = match caps.hardware_backed {
                    platform_security::TriState::Yes => "yes",
                    platform_security::TriState::No => "no",
                    platform_security::TriState::Unknown => "unknown",
                };
                let provider_name = if caps.provider_available {
                    caps.provider_name.clone()
                } else {
                    "software only".to_string()
                };
                (provider_name, hw.to_string(), caps.hardware_backed.is_yes())
            }
            None => ("software only".to_string(), "unknown".to_string(), false),
        };

    // Credential hygiene over the decrypted records (in Rust, under the lock).
    let (weak_count, reuse_findings) = credential_hygiene(session);

    // Backup status: does a sibling .ppb file exist?
    let backup_status = {
        let sibling = vault_path.with_extension("ppb");
        if sibling.exists() {
            "configured".to_string()
        } else {
            "not configured".to_string()
        }
    };

    let mut recommendations = Vec::new();
    if backup_status == "not configured" {
        recommendations.push("Create an encrypted backup (Settings → Backup).".to_string());
    }
    if weak_count > 0 {
        recommendations.push(format!(
            "{weak_count} weak password{} detected — rotate them.",
            if weak_count == 1 { " is" } else { "s are" }
        ));
    }
    if !reuse_findings.is_empty() {
        recommendations.push("Password reuse detected — use unique passwords per site.".to_string());
    }
    if !hardware_verified {
        recommendations.push("Enable platform-backed protection (Phase 5).".to_string());
    }

    // Overall posture is derived, not scored: any hygiene finding lowers it.
    let overall = if weak_count > 0 || !reuse_findings.is_empty() {
        "reduced"
    } else if backup_status == "not configured" || !hardware_verified {
        "moderate"
    } else {
        "high"
    }
    .to_string();

    Ok(SecurityPosture {
        overall,
        vault_cipher,
        kdf,
        vault_encrypted: true,
        platform_protection,
        hardware_backed,
        hardware_verified,
        weak_password_count: weak_count,
        reused_password_count: reuse_findings.len(),
        reuse_findings,
        backup_status,
        recommendations,
    })
}

/// Count weak passwords and exact reuse findings across the vault.
///
/// Exact reuse detection is O(n) via a hash map. Near-duplicate (edit
/// distance) detection is only run for small vaults (≤ 100 records) to keep
/// the posture computation fast on large vaults.
fn credential_hygiene(session: &Session) -> (usize, Vec<String>) {
    let inner = match session.inner_lock() {
        Ok(inner) => inner,
        Err(_) => return (0, Vec::new()),
    };
    let vault = match inner.vault.as_ref() {
        Some(v) => v,
        None => return (0, Vec::new()),
    };
    let records = vault.records();

    let common = password::wordlist::common_passwords();
    let dict: Vec<&str> = common.clone();
    let mut weak = 0;
    let mut by_secret: HashMap<&str, Vec<&str>> = HashMap::new();
    for r in records {
        if r.kind == RecordKind::Password {
            let report = password::analyzer::analyze(&r.secret, &common, &dict);
            if matches!(
                report.strength,
                password::analyzer::Strength::VeryWeak | password::analyzer::Strength::Weak
            ) {
                weak += 1;
            }
            by_secret.entry(r.secret.as_str()).or_default().push(&r.name);
        }
    }

    // Exact reuse: same secret on 2+ items.
    let mut reuse: Vec<String> = by_secret
        .values()
        .filter(|names| names.len() > 1)
        .map(|names| names.join(", "))
        .collect();
    reuse.sort();

    // Near-duplicate reuse for small vaults only (O(n²) edit distance).
    let pw_records: Vec<(&str, &str)> = records
        .iter()
        .filter(|r| r.kind == RecordKind::Password)
        .map(|r| (r.name.as_str(), r.secret.as_str()))
        .collect();
    if pw_records.len() <= 100 {
        for finding in password::analyzer::detect_reuse(&pw_records) {
            if !finding.exact {
                reuse.push(finding.labels.join(", "));
            }
        }
        reuse.sort();
        reuse.dedup();
    }

    (weak, reuse)
}

// ─── Backup / restore ────────────────────────────────────────────

/// Create an encrypted backup of the current vault at `path` (.ppb).
///
/// The backup is encrypted with a separate backup password using the same
/// Argon2id + AEAD construction as the vault (see backup-core).
pub fn create_backup(
    session: &Session,
    backup_password: &str,
    path: &str,
) -> Result<(), String> {
    let path = validate_backup_path(path)?;
    check_writable_parent(&path)?;
    if backup_password.is_empty() {
        return Err("a backup password is required".into());
    }
    if std::path::Path::new(&path).exists() {
        return Err("a file already exists at that path".into());
    }
    // Snapshot the serialized vault under the lock, then run the (heavy)
    // backup KDF outside it.
    let vault_data = {
        let inner = session.inner_lock()?;
        let vault = inner.vault.as_ref().ok_or("vault is locked")?;
        vault.serialize().map_err(|_| "unable to read the vault".to_string())?
    };
    let backup = backup_core::create_backup(
        &vault_data,
        backup_password.as_bytes(),
        KdfParams::default(),
        parapet_core::vault::DEFAULT_AEAD,
    )
    .map_err(|_| "unable to create the backup".to_string())?;
    std::fs::write(&path, &backup).map_err(|_| {
        "The selected location cannot be written. Choose another location.".to_string()
    })
}

/// Verify a backup file's integrity with the given password.
pub fn verify_backup(backup_password: &str, path: &str) -> Result<bool, String> {
    let path = validate_backup_path(path)?;
    let data = std::fs::read(&path)
        .map_err(|_| "Unable to read the backup file. Check the path.".to_string())?;
    if data.len() > backup_core::MAX_BACKUP_LEN {
        return Err("The backup file is too large.".into());
    }
    backup_core::verify_backup(&data, backup_password.as_bytes())
        .map_err(|_| "unable to verify the backup".to_string())
}

/// Restore a backup: decrypt it and write the contained vault to
/// `vault_path` (.ppv). The session stays locked afterwards; the user then
/// unlocks with the vault's own master password.
pub fn restore_backup(
    backup_password: &str,
    backup_path: &str,
    vault_path: &str,
) -> Result<(), String> {
    let backup_path = validate_backup_path(backup_path)?;
    let vault_path = validate_vault_path(vault_path)?;
    check_writable_parent(&vault_path)?;
    if std::path::Path::new(&vault_path).exists() {
        return Err("a vault file already exists at that path".into());
    }
    let data = std::fs::read(&backup_path)
        .map_err(|_| "Unable to read the backup file. Check the path.".to_string())?;
    let vault_data = backup_core::restore_backup(&data, backup_password.as_bytes())
        .map_err(|_| {
            "Unable to restore the backup. Check the backup password or file integrity.".to_string()
        })?;
    // Validate that the decrypted payload really is a Parapet vault before
    // writing it anywhere.
    Header::parse(vault_data.as_slice())
        .map_err(|_| "the backup does not contain a valid vault".to_string())?;
    std::fs::write(&vault_path, vault_data.as_slice()).map_err(|_| {
        "The selected location cannot be written. Choose another location.".to_string()
    })
}

// ─── Import / export ─────────────────────────────────────────────

/// Read + parse an import file and return a SECRET-FREE preview.
///
/// The file flows through: size limit → parser → validation. The preview
/// includes names/kinds and conflict counts only; no secret ever crosses
/// the IPC boundary during preview. Name conflicts against the open vault
/// are reported so the user can decide before approving the import.
pub fn import_preview(session: &Session, path: &str) -> Result<ImportPreview, String> {
    let path = validate_import_path(path)?;
    let data = read_limited(&path, portability_core::MAX_IMPORT_SIZE)?;
    let records = parse_import(&path, &data)?;
    let existing: std::collections::HashSet<String> = {
        let inner = session.inner_lock()?;
        let vault = inner.vault.as_ref().unwrap();
        vault.records().iter().map(|r| r.name.clone()).collect()
    };
    let mut names = Vec::with_capacity(records.len());
    let mut kinds = Vec::with_capacity(records.len());
    let mut conflicts = 0usize;
    for r in &records {
        if existing.contains(&r.name) {
            conflicts += 1;
        }
        names.push(r.name.clone());
        kinds.push(format!("{:?}", r.kind).to_lowercase());
    }
    Ok(ImportPreview {
        record_count: records.len(),
        names,
        kinds,
        existing_name_conflicts: conflicts,
    })
}

/// Import records from a file into the current vault, then persist.
///
/// Conflicts with existing item names are skipped (never overwritten).
pub fn import_data(session: &Session, path: &str) -> Result<ImportResult, String> {
    let path = validate_import_path(path)?;
    let data = read_limited(&path, portability_core::MAX_IMPORT_SIZE)?;
    let records = parse_import(&path, &data)?;
    let now = now_secs();
    let mut imported = 0usize;
    let mut skipped = 0usize;
    {
        let mut inner = session.inner_lock_mut()?;
        let vault = inner.vault.as_mut().unwrap();
        for r in records {
            if vault.get(&r.name).is_some() {
                skipped += 1;
                continue;
            }
            vault.add_record(VaultRecord {
                id: random_id()?,
                kind: r.kind,
                name: r.name,
                username: r.username,
                secret: r.secret,
                url: r.url,
                notes: r.notes,
                created_at: now,
                updated_at: now,
            });
            imported += 1;
        }
    }
    session.save()?;
    Ok(ImportResult {
        imported,
        skipped_duplicates: skipped,
    })
}

/// Export the current vault's records to plaintext JSON at `path`.
///
/// SECURITY: the export file is UNENCRYPTED. The command layer must only
/// invoke this after the user has acknowledged an explicit warning (UI-016).
pub fn export_data(session: &Session, path: &str) -> Result<usize, String> {
    let path = validate_export_path(path)?;
    check_writable_parent(&path)?;
    if std::path::Path::new(&path).exists() {
        return Err("a file already exists at that path".into());
    }
    let records = {
        let inner = session.inner_lock()?;
        let vault = inner.vault.as_ref().ok_or("vault is locked")?;
        vault.records().to_vec()
    };
    let count = records.len();
    let json = portability_core::export_json(&records)
        .map_err(|_| "unable to serialize the export".to_string())?;
    std::fs::write(&path, &json).map_err(|_| {
        "The selected location cannot be written. Choose another location.".to_string()
    })?;
    Ok(count)
}

// ─── Internal helpers ────────────────────────────────────────────

/// Read a file with a size limit (rejects oversized files before parsing).
fn read_limited(path: &str, max: usize) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|_| "Unable to read the file. Check the path.".to_string())?;
    if meta.len() as usize > max {
        return Err("The file is too large to import.".into());
    }
    std::fs::read(path).map_err(|_| "Unable to read the file. Check the path.".to_string())
}

/// Parse an import file by extension (JSON or CSV), through the hardened
/// portability-core parsers.
fn parse_import(path: &str, data: &[u8]) -> Result<Vec<portability_core::ImportRecord>, String> {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let parsed = match ext.as_str() {
        "json" => portability_core::import_json(data),
        "csv" => portability_core::import_csv(data),
        _ => return Err("unsupported import format (expected .json or .csv)".into()),
    };
    parsed.map_err(|e| format!("The file could not be imported: {e}"))
}
