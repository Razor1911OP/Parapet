# Import / Export Security

> Per §29–§31 of the Phase 6 directive.

## Import pipeline

```
File
 ↓
Size limit check (reject > 16 MiB)
 ↓
Format detection (magic bytes / extension)
 ↓
Parser (format-specific: CSV, JSON, encrypted native, backup)
 ↓
Validation (field types, required fields, no pathological nesting)
 ↓
Normalization (convert to VaultRecord format)
 ↓
Security scan (duplicate detection, dangerous content flagging)
 ↓
Preview (show user what will be imported — NO automatic import)
 ↓
User confirmation
 ↓
Vault insertion (via normal vault API — no bypass)
```

## Supported formats

| Format | Direction | Status |
|--------|-----------|--------|
| Encrypted native (.ppv) | Import + Export | ✅ implemented (via vault unlock) |
| Encrypted backup (.prpb) | Import + Export | ✅ implemented (via backup-core) |
| JSON | Import + Export | ✅ implemented |
| CSV | Import + Export | ✅ implemented |
| Bitwarden JSON | Import | 🚧 planned |
| KeePass XML | Import | 🚧 planned |

## Import security rules

1. **All imports are untrusted.** Parsers treat input as hostile.
2. **Size limits:** Reject files > 16 MiB before parsing.
3. **No automatic import:** User must preview and confirm.
4. **No code execution:** Imported text is never interpreted as executable.
5. **Duplicate detection:** Records with the same name are flagged.
6. **Dangerous content flagging:** Spreadsheet formulas (e.g., `=cmd()`) are
   flagged and stripped.
7. **No vault API bypass:** Import goes through `vault.add_record()`, not
   direct database insertion.
8. **Resource limits:** Parser rejects > 10,000 records, > 1 KB per field,
   > 100 fields per record.

## Export security rules

1. **Plaintext warning:** Before generating a plaintext export, display:
   > "This export contains sensitive information in plaintext. Anyone with
   > access to this file can read your passwords."
2. **Explicit confirmation:** User must type "EXPORT" or click a checkbox.
3. **Secure temp files:** Use platform temp directory with restrictive
   permissions.
4. **No remnants:** Delete temp files after export. Document platform
   limitations (SSD wear-leveling may leave copies).
5. **Encrypted export preferred:** Default to encrypted backup format.
   Plaintext is opt-in.

## CSV format

```csv
name,username,password,url,notes
GitHub,alice,secret123,https://github.com,"My GitHub account"
```

- First row is the header (required).
- Fields are comma-separated, quoted with double quotes.
- No code execution — values are stored as-is in the vault.
- Spreadsheet formula detection: fields starting with `=`, `+`, `-`, `@`
  are flagged and the leading character is stripped.

## JSON format

```json
{
  "version": 1,
  "records": [
    {
      "name": "GitHub",
      "kind": "password",
      "username": "alice",
      "secret": "secret123",
      "url": "https://github.com",
      "notes": "My GitHub account"
    }
  ]
}
```

- `version` is required (must be 1).
- `kind` must be "password" or "note".
- `secret` is required for all records.
- Unknown fields are ignored (forward compatibility).
