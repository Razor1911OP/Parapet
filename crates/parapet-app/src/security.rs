//! Security layer for the Tauri application.
//!
//! This module contains:
//! - Path validation (prevents path traversal, enforces extensions)
//! - Writability pre-checks for user-visible error mapping
//! - DevTools policy
//!
//! All vault/file-management paths entering through IPC pass through these
//! validators before any filesystem operation is attempted.

use std::path::Path;

/// Purpose-neutral path component check: rejects traversal and (on Windows)
/// UNC/device prefixes. Shared by every extension-specific validator.
fn check_components(path: &Path) -> Result<(), String> {
    for component in path.components() {
        use std::path::Component;
        match component {
            Component::ParentDir => {
                return Err("path traversal (..) is not allowed".into());
            }
            Component::Prefix(prefix) => {
                // On Windows, allow drive letters but reject UNC paths.
                let s = prefix.as_os_str().to_string_lossy();
                if s.starts_with("\\\\") {
                    return Err("UNC paths are not allowed".into());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate a file path used for vault or vault-related file management,
/// requiring one of `extensions` (e.g. `["ppv"]`).
///
/// Rejects:
/// - Empty paths
/// - Paths containing `..` (path traversal)
/// - UNC paths on Windows
/// - Paths with a different extension
pub fn validate_file_path(path: &str, extensions: &[&str]) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("path is required".into());
    }
    let p = Path::new(path);
    check_components(p)?;
    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
    if !extensions.contains(&ext) {
        return Err(format!(
            "file must have one of these extensions: {}",
            extensions.join(", ")
        ));
    }
    Ok(path.to_string())
}

/// Validate a vault file path (`.ppv`).
pub fn validate_vault_path(path: &str) -> Result<String, String> {
    validate_file_path(path, &["ppv"])
}

/// Validate a backup file path (`.ppb`).
pub fn validate_backup_path(path: &str) -> Result<String, String> {
    validate_file_path(path, &["ppb"])
}

/// Validate an import file path (`.json` or `.csv`).
pub fn validate_import_path(path: &str) -> Result<String, String> {
    validate_file_path(path, &["json", "csv"])
}

/// Validate an export file path (`.json`).
pub fn validate_export_path(path: &str) -> Result<String, String> {
    validate_file_path(path, &["json"])
}

/// Pre-flight check that the parent directory of `path` exists and appears
/// writable. Maps failures to safe, user-actionable messages (no internals).
pub fn check_writable_parent(path: &str) -> Result<(), String> {
    let p = Path::new(path.trim());
    let parent = p.parent().filter(|d| !d.as_os_str().is_empty());
    let Some(parent) = parent else {
        return Err("The selected location is not a valid file path.".into());
    };
    if !parent.exists() {
        return Err("The folder for the selected location does not exist.".into());
    }
    // Probe writability with a temporary file in the parent directory.
    let probe = parent.join(format!(
        ".parapet-write-probe-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err("The selected location cannot be written. Choose another location.".into())
        }
        Err(_) => Err("The selected location cannot be written. Choose another location.".into()),
    }
}

/// Check if devtools should be enabled.
///
/// In development builds, devtools are enabled.
/// In production builds, devtools are disabled.
#[cfg(feature = "devtools")]
pub fn devtools_enabled() -> bool {
    true
}

#[cfg(not(feature = "devtools"))]
pub fn devtools_enabled() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_paths_are_validated() {
        assert!(validate_vault_path("C:\\Users\\a\\vault.ppv").is_ok());
        assert!(validate_vault_path("vault.ppv").is_ok());
        assert!(validate_vault_path("vault.txt").is_err());
        assert!(validate_vault_path("").is_err());
        assert!(validate_vault_path("a/../b.ppv").is_err());
    }

    #[test]
    fn backup_and_import_extensions() {
        assert!(validate_backup_path("b.ppb").is_ok());
        assert!(validate_backup_path("b.ppv").is_err());
        assert!(validate_import_path("i.json").is_ok());
        assert!(validate_import_path("i.csv").is_ok());
        assert!(validate_import_path("i.txt").is_err());
        assert!(validate_export_path("e.json").is_ok());
        assert!(validate_export_path("e.csv").is_err());
    }

    #[test]
    fn writable_parent_check_reports_safe_errors() {
        // Existing temp dir is writable.
        let ok = std::env::temp_dir().join("probe-ok.ppv");
        assert!(check_writable_parent(ok.to_str().unwrap()).is_ok());
        // Non-existent parent dir.
        let bad = std::env::temp_dir()
            .join("no-such-dir-xyz")
            .join("probe.ppv");
        let msg = check_writable_parent(bad.to_str().unwrap()).unwrap_err();
        assert!(!msg.contains("os error"), "error must not leak internals: {msg}");
    }
}
