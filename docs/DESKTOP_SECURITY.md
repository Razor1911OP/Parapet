# Desktop Security Model

> Per §2, §7, §9, §11, §25, §28 of the Master Engineering Directive.

## Threat model (desktop-specific)

### Attacker: Compromised WebView

**Capability:** The WebView (browser engine) may be compromised via a
vulnerability in the WebView runtime, a malicious browser extension, or
a supply-chain attack on a frontend dependency.

**Protection:** The frontend is treated as untrusted. The only access to
secrets is through the narrow typed IPC API. No raw keys, no filesystem
access, no shell access. The CSP prevents loading remote code.

**Residual risk:** A compromised WebView could intercept secrets displayed
in the UI (when the user reveals them). This is inherent to any GUI
password manager.

### Attacker: Local unprivileged user

**Capability:** Another user on the same machine may try to read the vault
file, inspect running process memory, or attach a debugger.

**Protection:** The vault file is encrypted (AEAD). Process memory contains
plaintext only while unlocked. Keys are zeroized on lock/drop.

**Residual risk:** A local admin can dump process memory while the vault is
unlocked. This is inherent to local password managers.

### Attacker: Path traversal via IPC

**Capability:** A compromised frontend may try to read arbitrary files by
passing path traversal sequences (`../`) to vault commands.

**Protection:** `validate_vault_path()` rejects `..` components, UNC paths,
and non-`.ppv` extensions. The path is validated before any file operation.

**Residual risk:** None (for the current command set).

## Filesystem security

The frontend has **no direct filesystem access**. All file operations go
through Rust commands that validate paths:

| Operation | Validation |
|-----------|------------|
| `create_vault` | Path must not exist, must end in `.ppv`, no `..`, no UNC |
| `unlock_vault` | Path must exist, must end in `.ppv`, no `..`, no UNC |

## Secret lifecycle (desktop-specific)

```
User types password in frontend
    ↓ IPC invoke (password is in JS memory briefly)
Rust receives password as String
    ↓ Vault::unlock(password.as_bytes())
Password is consumed by Argon2id (hash_password_into)
    ↓ Password bytes are in the String on the Rust side
String is dropped (goes out of scope)
    ↓ Rust's allocator may or may not zeroize freed memory
Vault is stored in Session (Option<Vault>)
    ↓ Secrets are accessible while unlocked
User locks the vault
    ↓ Vault::lock(self) consumes the vault
Drop zeroizes all secrets in the body
    ↓ Session is now Locked (no Vault)
Frontend receives "locked" status
    ↓ Frontend clears all UI state
```

## DevTools policy

- **Development:** DevTools enabled via `devtools` cargo feature
- **Production:** DevTools disabled (no `devtools` feature)
- Source maps are disabled in production Vite builds (`sourcemap: false`)

## Application storage separation

| Storage | Contents | Sensitive? |
|---------|----------|-------------|
| Vault file (`.ppv`) | Encrypted records | Encrypted only — no plaintext |
| App preferences (future) | Theme, language, UI settings | Non-sensitive |
| Security config (future) | Platform key references | Non-sensitive (references only, no keys) |

**Vault secrets are never stored in application preferences.**
