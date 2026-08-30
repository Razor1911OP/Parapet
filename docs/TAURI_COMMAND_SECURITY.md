# Tauri Command Security Matrix

> Per §5 of the Master Engineering Directive.

## Command Security Matrix

| Command | Locked allowed? | Sensitive output? | Capability | Audit classification |
|---------|----------------|-------------------|------------|---------------------|
| `get_session_status` | Yes | No | basic | info |
| `create_vault` | Yes | No | auth | security-event |
| `unlock_vault` | Yes | No | auth | security-event |
| `lock_vault` | No (must be unlocked) | No | auth | security-event |
| `list_items` | No | Metadata only | vault | info |
| `get_item` | No | Yes (secret) | vault | sensitive-access |
| `search_items` | No | Metadata only | vault | info |
| `create_item` | No | No | vault | info |
| `delete_item` | No | No | vault | info |
| `generate_password` | Yes | Yes (generated secret) | password | sensitive-access |
| `analyze_password` | Yes | No | password | info |
| `get_security_posture` | Yes | No | basic | info |

## Lock-state enforcement

Every vault-access command calls `session.inner_lock()` or
`session.inner_lock_mut()`, which returns `Err("vault is locked")` when the
session is in the `Locked` state. This is enforced by the type system:
`Option<Vault>` is `None` when locked, and there is no way to access the
vault through any code path without holding the mutex guard.

## Sensitive output handling

Commands that return secrets (`get_item`, `generate_password`):
- Return the secret as a `String` in the IPC response
- The frontend is expected to clear the secret from memory after display
- Secrets are never logged (the Rust core has no log calls)
- The frontend implements auto-hide (30s timeout for revealed secrets)
- Clipboard is cleared after 30s when copying

## Error messages

All errors returned to the frontend are non-sensitive:
- "vault is locked" — no information about vault contents
- "authentication failed (wrong password, corrupted, or tampered data)" — indistinct
- "no item found with name 'X'" — reveals only the name the user asked for
- "path is required" — validation error
- No stack traces, no internal state, no key material

## Forbidden operations

The following are NOT exposed as IPC commands:
- `derive_key` — no raw key access
- `get_raw_vault` — no raw vault bytes
- `execute_command` — no arbitrary execution
- `read_file` — no filesystem access from frontend
- `write_file` — no filesystem access from frontend
- `get_encryption_key` — no key exposure
- `set_kdf_parameters` — no security parameter modification from frontend
