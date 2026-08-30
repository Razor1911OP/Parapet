# Desktop UX Architecture

> Phase 4 remediation.

## Overview

The desktop UI was rebuilt from a prototype into a professional
password-manager surface. The Rust security core (`parapet-core`) is the
canonical security boundary and is **unchanged**. The frontend is a thin,
untrusted presentation layer that requests operations over a narrow typed
IPC API.

## Frontend architecture

The frontend is split into focused modules under `frontend/src/`:

| Module | Responsibility |
|--------|---------------|
| `main.ts` | Bootstraps the shell and performs initial routing |
| `app.ts` | Router + render dispatch; route guards use the Rust session |
| `state.ts` | Observable store: session state, navigation, busy flag, toasts |
| `ipc.ts` | Typed wrappers around every Tauri `invoke()` call |
| `dom.ts` | Safe HTML-escaping helpers and form utilities |
| `screens/` | One module per screen (welcome, create, unlock, vault, item, generator, analyzer, dashboard, settings) |
| `style.css` | Design system (tokens, cards, buttons, forms, toasts, modal) |

## Session state machine

The frontend mirrors the authoritative Rust session state. There is no
independent "logged in" flag that could diverge.

```
NoVault → Welcome / Create / Open
Locked  → Unlock
Unlocked → Vault (items, item detail, generator, analyzer, dashboard, settings)
```

Route guards in `app.ts` read `state.session` (from Rust) and redirect:
- `locked` + vault/item → welcome or unlock
- `unlocked` + welcome/create/unlock → vault

## User flows

### First run
Welcome → choose Create New Vault vs Open Existing Vault.

### Create New Vault
Vault name → location (with a suggest + already-exists check) → master
password → confirm → live strength meter → Create Vault. The button shows
`Creating…` then a success toast or a specific error. The vault file is
written by Rust; on success the session is unlocked and routed to Vault.

### Unlock
Vault file path (prefilled if known) + master password → `Unlocking…` →
success toast or inline error. Wrong password and tampered data produce the
same generic message (no oracle).

### Vault
Sidebar (All Items / Logins / Secure Notes + Security, Generator, Analyzer,
Settings) and a main pane with search, an item grid, and a **New Item**
dialog. The dialog fields are explicit: Website / App, Website URL,
Username / Email, Password (with Show + Generate), Notes.

### Item detail
Reveal/Hide password (auto-hides after 30s), Copy (clipboard clears after
30s), and Delete (with confirmation).

## The "path" terminology fix

The prior screen exposed a raw `Vault file path` field for creating a vault,
and the credential form had no clear labels. Now:
- **Create** collects a vault *name* and a *location* (path) with a Suggest
  button and an already-exists warning.
- **Credentials** use explicit labels: *Website / App*, *Website URL*,
  *Username / Email*, *Password*.
- The Rust `SessionStatus` now returns `vault_name` and `vault_path`, so the
  UI can show a human-facing name and prefill the unlock location.

## Bug fixes

1. **Add button did nothing** — the `add-btn` element was rendered but had
   no event listener. Replaced the inline add row with a proper **New Item**
   dialog wired to `create_item`.
2. **Create New Vault ambiguous/non-functional** — replaced with a dedicated
   multi-field flow with validation, strength feedback, busy/success/error
   states, and an already-exists check.
3. **No feedback during operations** — added a busy flag and a toast
   notification system; every critical button shows running/success/error.
4. **Raw path field confusion** — vault name/location and credential fields
   are now explicit.

## No security/format changes

- No changes to the vault format, key hierarchy, or cryptography.
- `SessionStatus` gained two non-sensitive display fields
  (`vault_name`, `vault_path`) — no secret material.
- `create_vault`/`unlock_vault` now validate the path; `validate_vault_path`
  was already present and is now wired in.
