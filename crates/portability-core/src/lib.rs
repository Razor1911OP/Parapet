//! Secure import/export for Parapet vaults.
//!
//! See `docs/IMPORT_EXPORT_SECURITY.md`.
//!
//! All imports are untrusted. Parsers treat input as hostile.
//! No import bypasses the normal vault API.

#![forbid(unsafe_code)]

use parapet_core::vault::{RecordKind, VaultRecord};
use thiserror::Error;

/// Maximum import file size (16 MiB).
pub const MAX_IMPORT_SIZE: usize = 16 * 1024 * 1024;
/// Maximum records per import.
pub const MAX_RECORDS: usize = 10_000;
/// Maximum field length.
pub const MAX_FIELD_LEN: usize = 1024;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("file too large ({0} > {1})")]
    FileTooLarge(usize, usize),
    #[error("too many records ({0} > {1})")]
    TooManyRecords(usize, usize),
    #[error("field too long ({0} > {1})")]
    FieldTooLong(usize, usize),
    #[error("malformed input: {0}")]
    Malformed(String),
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("invalid record kind: {0}")]
    InvalidKind(String),
    #[error("duplicate record name: {0}")]
    DuplicateName(String),
    #[error("dangerous content detected: {0}")]
    DangerousContent(String),
}

/// A parsed import record (before vault insertion).
#[derive(Debug, Clone)]
pub struct ImportRecord {
    pub name: String,
    pub kind: RecordKind,
    pub username: Option<String>,
    pub secret: String,
    pub url: Option<String>,
    pub notes: Option<String>,
}

/// Import records from JSON.
pub fn import_json(data: &[u8]) -> Result<Vec<ImportRecord>, ImportError> {
    if data.len() > MAX_IMPORT_SIZE {
        return Err(ImportError::FileTooLarge(data.len(), MAX_IMPORT_SIZE));
    }

    #[derive(serde::Deserialize)]
    struct JsonImport {
        version: u16,
        records: Vec<JsonRecord>,
    }

    #[derive(serde::Deserialize)]
    struct JsonRecord {
        name: String,
        kind: Option<String>,
        username: Option<String>,
        secret: String,
        url: Option<String>,
        notes: Option<String>,
    }

    let import: JsonImport =
        serde_json::from_slice(data).map_err(|e| ImportError::Malformed(e.to_string()))?;

    if import.version != 1 {
        return Err(ImportError::Malformed(format!(
            "unsupported version: {}",
            import.version
        )));
    }

    if import.records.len() > MAX_RECORDS {
        return Err(ImportError::TooManyRecords(
            import.records.len(),
            MAX_RECORDS,
        ));
    }

    let mut result = Vec::with_capacity(import.records.len());
    let mut seen_names = std::collections::HashSet::new();

    for rec in import.records {
        if rec.name.is_empty() {
            return Err(ImportError::MissingField("name"));
        }
        if rec.name.len() > MAX_FIELD_LEN {
            return Err(ImportError::FieldTooLong(rec.name.len(), MAX_FIELD_LEN));
        }
        if rec.secret.is_empty() {
            return Err(ImportError::MissingField("secret"));
        }
        if rec.secret.len() > MAX_FIELD_LEN {
            return Err(ImportError::FieldTooLong(rec.secret.len(), MAX_FIELD_LEN));
        }

        // Check for dangerous content (spreadsheet formulas).
        check_dangerous_content(&rec.secret)?;
        if let Some(ref n) = rec.notes {
            check_dangerous_content(n)?;
        }

        // Check for duplicates.
        if !seen_names.insert(rec.name.clone()) {
            return Err(ImportError::DuplicateName(rec.name));
        }

        let kind = match rec.kind.as_deref() {
            Some("password") | None => RecordKind::Password,
            Some("note") => RecordKind::Note,
            Some(other) => return Err(ImportError::InvalidKind(other.to_string())),
        };

        result.push(ImportRecord {
            name: rec.name,
            kind,
            username: rec.username,
            secret: rec.secret,
            url: rec.url,
            notes: rec.notes,
        });
    }

    Ok(result)
}

/// Export records to JSON.
pub fn export_json(records: &[VaultRecord]) -> Result<Vec<u8>, ImportError> {
    let export = serde_json::json!({
        "version": 1,
        "records": records.iter().map(|r| {
            serde_json::json!({
                "name": r.name,
                "kind": format!("{:?}", r.kind).to_lowercase(),
                "username": r.username,
                "secret": r.secret,
                "url": r.url,
                "notes": r.notes,
            })
        }).collect::<Vec<_>>(),
    });

    serde_json::to_vec_pretty(&export).map_err(|e| ImportError::Malformed(e.to_string()))
}

/// Import records from CSV.
pub fn import_csv(data: &[u8]) -> Result<Vec<ImportRecord>, ImportError> {
    if data.len() > MAX_IMPORT_SIZE {
        return Err(ImportError::FileTooLarge(data.len(), MAX_IMPORT_SIZE));
    }

    let text = std::str::from_utf8(data).map_err(|e| ImportError::Malformed(e.to_string()))?;

    let mut reader = csv::Reader::from_reader(text.as_bytes());
    let mut result = Vec::new();
    let mut seen_names = std::collections::HashSet::new();

    for record in reader.records() {
        let record = record.map_err(|e| ImportError::Malformed(e.to_string()))?;
        if result.len() >= MAX_RECORDS {
            return Err(ImportError::TooManyRecords(result.len() + 1, MAX_RECORDS));
        }

        let name = record.get(0).unwrap_or("").trim().to_string();
        let username = record.get(1).map(|s| s.to_string());
        let secret = record.get(2).unwrap_or("").to_string();
        let url = record.get(3).map(|s| s.to_string());
        let notes = record.get(4).map(|s| s.to_string());

        if name.is_empty() {
            return Err(ImportError::MissingField("name"));
        }
        if secret.is_empty() {
            return Err(ImportError::MissingField("secret"));
        }
        if !seen_names.insert(name.clone()) {
            return Err(ImportError::DuplicateName(name));
        }

        check_dangerous_content(&secret)?;
        if let Some(ref n) = notes {
            if !n.is_empty() {
                check_dangerous_content(n)?;
            }
        }

        result.push(ImportRecord {
            name,
            kind: RecordKind::Password,
            username: if username.as_deref() == Some("") {
                None
            } else {
                username
            },
            secret,
            url: if url.as_deref() == Some("") {
                None
            } else {
                url
            },
            notes: if notes.as_deref() == Some("") {
                None
            } else {
                notes
            },
        });
    }

    Ok(result)
}

/// Check for dangerous content (spreadsheet formulas, executable indicators).
fn check_dangerous_content(s: &str) -> Result<(), ImportError> {
    let trimmed = s.trim_start();
    if trimmed.starts_with('=') || trimmed.starts_with('+') || trimmed.starts_with('@') {
        return Err(ImportError::DangerousContent(
            "field starts with a spreadsheet formula character (=, +, @)".into(),
        ));
    }
    Ok(())
}
