# Compatibility Matrix

> Per §13 of the Phase 7 directive.

## Version identifiers

| Version type | Current | Where stored |
|--------------|---------|-------------|
| Application | 0.1.0 | Cargo.toml |
| Vault format | 1 | Header `format_version` |
| Crypto suite | 1 | Header `crypto_version` |
| Sync protocol | 1 | SyncObject `format_version` |
| Backup format | 1 | Backup header `format_version` |
| Recovery package | 1 | Recovery header `format_version` |

## Compatibility

| Old artifact → New app | Supported? | Behavior |
|------------------------|-----------|----------|
| Vault v1 → app v0.1 | ✅ | Full support |
| Vault v2 (future) → app v0.1 | ❌ | Rejected with `UnsupportedFormatVersion` |
| Backup v1 → app v0.1 | ✅ | Full support |
| Backup v2 (future) → app v0.1 | ❌ | Rejected with `UnsupportedFormatVersion` |
| Sync v1 → app v0.1 | ✅ | Full support |
| Sync v2 (future) → app v0.1 | ❌ | Rejected with `UnsupportedFormatVersion` |
| Recovery v1 → app v0.1 | ✅ | Full support |
| Recovery v2 (future) → app v0.1 | ❌ | Rejected |

## Supported-version policy

- **Current version:** Full support.
- **Previous version:** Best-effort migration support.
- **Two versions back:** Read-only support (can unlock, cannot create).
- **Three+ versions back:** Unsupported. Must migrate through intermediate versions.

## Migration path

Vault format migration (when v2 is introduced):
1. App detects v1 vault.
2. App offers migration to v2.
3. User confirms.
4. App unlocks v1 vault, re-encrypts with v2 suite, saves as v2.
5. Old v1 file is preserved as backup.
6. User can delete v1 file after verifying v2.

No silent migration. No silent downgrade.
