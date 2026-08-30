# Tauri Architecture

> Per §2 and §36 of the Master Engineering Directive.

## Overview

Parapet's desktop application uses Tauri 2 to wrap a TypeScript frontend
around the Rust security core. The architecture has strict layering:

```
┌───────────────────────────────────────┐
│         FRONTEND / WEBVIEW             │
│  Vanilla TypeScript + CSS             │
│  No framework, minimal deps           │
│  Potentially compromised               │
└─────────────────┬─────────────────────┘
                  │ IPC (Tauri invoke)
                  ▼
┌───────────────────────────────────────┐
│       TAURI APPLICATION LAYER          │
│  crates/parapet-app/                   │
│                                        │
│  Session state (Mutex<Option<Vault>>)  │
│  Typed commands (narrow API)           │
│  Path validation                       │
│  Security checks                       │
└─────────────────┬─────────────────────┘
                  │ Direct function calls
                  ▼
┌───────────────────────────────────────┐
│         RUST SECURITY CORE             │
│  crates/parapet-core/                  │
│                                        │
│  Crypto / Vault / Generator / Analyzer │
│  #![forbid(unsafe_code)]               │
└────────────────────────────────────────┘
```

## Trust boundaries

| Boundary | Direction | What crosses | What does NOT cross |
|----------|-----------|---------------|---------------------|
| Frontend → Tauri | IPC invoke | Operation requests (unlock, list, generate) | Raw keys, passwords (except to unlock/create), internal state |
| Tauri → Core | Function call | Typed inputs (password bytes, path strings) | Unvalidated frontend data |
| Core → Tauri | Return value | Operation results (items, status, generated passwords) | Keys, internal crypto state |
| Tauri → Frontend | IPC response | Typed outputs (ItemSummary, SessionStatus) | Keys, raw vault bytes, internal errors with stack traces |

## Session state

The `Session` struct holds the vault state in a `parking_lot::Mutex`:

```rust
struct SessionInner {
    vault: Option<Vault>,      // None when locked
    vault_path: Option<PathBuf>,
}
```

**Lock-state invariant:** When `vault` is `None`, no IPC command can return
secrets. Every vault-access command calls `session.inner_lock()` which returns
`Err("vault is locked")` if the vault is `None`.

## Frontend

- Vanilla TypeScript (no React/Svelte/Vue) — minimizes dependency surface
- Vite for build tooling
- `@tauri-apps/api` for IPC
- No state management library — simple observable state class
- No secrets stored in localStorage/sessionStorage/IndexedDB
- No remote content loaded

## Security properties

1. **No raw keys in frontend:** The frontend never receives encryption keys,
   the master password (beyond the initial unlock/create call), or internal
   cryptographic state.

2. **Narrow IPC API:** The frontend can only call the specific Tauri commands
   registered in `generate_handler!`. There is no generic "execute" command.

3. **Least-privilege capabilities:** The main window has only `core:default`
   permissions. No filesystem, shell, or network access from the WebView.

4. **Strict CSP:** `default-src 'self'` with no remote content, no CDN, no
   inline scripts.

5. **Lock state is real:** `lock_vault` takes the `Vault` out of the session,
   saving and zeroizing it. The frontend cannot access secrets after lock.

## File layout

```
crates/parapet-app/
├── Cargo.toml
├── build.rs                  # tauri_build::build()
├── tauri.conf.json           # Tauri config (CSP, window, bundle)
├── capabilities/
│   └── main.json             # Least-privilege capabilities
├── src/
│   ├── main.rs               # Entry point
│   ├── lib.rs                # run() — Tauri builder
│   ├── session.rs            # Session state (Mutex<Option<Vault>>)
│   ├── commands.rs           # Typed IPC commands
│   └── security.rs           # Path validation, devtools policy

frontend/
├── package.json
├── vite.config.ts
├── tsconfig.json
├── index.html
└── src/
    ├── main.ts               # App entry, rendering
    ├── ipc.ts                # Typed IPC wrappers
    ├── state.ts              # App state (no secrets)
    └── style.css             # Styling
```
