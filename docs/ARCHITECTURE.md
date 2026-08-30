# Architecture

> **Status:** the core + CLI are **implemented**; the desktop/Android surfaces
> are **planned** and described here to show how the single crypto core is
> reused.

## 1. Workspace

```
parapet/
  Cargo.toml            # workspace
  .cargo/config.toml    # local linker override (Windows GNU toolchain)
  crates/
    parapet-core/       # the security boundary
    parapet-cli/        # the `parapet` binary (thin UI over core)
  docs/
  target/
```

## 2. `parapet-core` modules

| Module | Responsibility |
|--------|----------------|
| `crypto/random` | OS CSPRNG (`getrandom`) — sole source of randomness |
| `crypto/kdf`    | Argon2id → KEK, with parameter bounds |
| `crypto/hkdf`   | HKDF-SHA256 domain separation |
| `crypto/aead`   | ChaCha20-Poly1305 / AES-256-GCM, indistinct failures |
| `crypto/key`    | `Zeroizing` key type |
| `vault/header`  | header (de)serialization + validation |
| `vault/format`  | big-endian byte reader/writer |
| `vault/keyhierarchy` | KEK → wrap key → VEK → body key |
| `vault/records` | record model (JSON inside the encrypted body) |
| `vault`         | `Vault` API: `create`, `unlock`, `lock`, records |
| `password/generator` | CSPRNG password/passphrase/PIN (unbiased sampling) |
| `password/entropy`   | entropy math |
| `password/analyzer`  | strength/breach heuristics + reuse detection |
| `password/breach`    | k-anonymity (SHA-1 prefix) client-side logic |
| `password/wordlist`  | embedded EFF wordlist + common-passwords subset |

**Boundary rule:** crypto code never touches UI code; the `parapet-core` crate
has no I/O other than the OS CSPRNG, no network, no filesystem, no `unsafe`.

## 3. Data flow

### Create
```
master password ──Argon2id──▶ KEK ──HKDF──▶ wrap key
random salt ──────────────┘
random VEK ──(wrapped by wrap key)──▶ wrap_ct
VEK ──HKDF──▶ body key ──encrypt──▶ body_ct
header ‖ wrap_section ‖ body_section ──▶ vault file
```

### Unlock
```
vault file ──parse header (validate versions/params)──▶ header
header.salt + master password ──Argon2id──▶ KEK ──HKDF──▶ wrap key
wrap key ──AEAD-decrypt──▶ VEK ──HKDF──▶ body key
body key ──AEAD-decrypt──▶ JSON body ──▶ records
```

### Lock
```
VEK' = fresh random (rotation) ──▶ re-wrap + re-encrypt with fresh nonces
```

## 4. Security boundaries

1. **The vault file** is the only persistent secret-bearing boundary.
2. **`parapet-core`** is the only code that handles keys/plaintext.
3. **The CLI** never sees keys; it passes the master password (transient) and
   record data across the `Vault` API and writes/reads only the encrypted file.

## 5. Planned surfaces (single core, no duplicate crypto)

- **Tauri desktop** — `parapet-core` linked as a Rust library; UI in
  HTML/CSS/JS, auto-lock on blur, clipboard auto-clear, OS keychain for
  *unlocking* (not for keys — see [`KEY_MANAGEMENT.md`](KEY_MANAGEMENT.md)).
- **Android** — `parapet-core` exposed through a C ABI (FFI) via `cbindgen` +
  JNI, with a Kotlin/Jetpack Compose front end and Android Keystore for
  hardware-backed key wrapping. The crypto implementation is **the same crate**
  — there are no per-platform reimplementations.

## 6. Non-goals (Phase 1)

- No plugin/extension model.
- No in-browser decryption (avoids the compromised-browser attack surface).
- No server component yet; sync design is documented in
  [`ZERO_KNOWLEDGE.md`](ZERO_KNOWLEDGE.md).
