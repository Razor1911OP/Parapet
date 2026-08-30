# Phase 4 Remediation Review

> Phase 4 remediation exit report.

## Root causes identified

| Symptom | Root cause |
|---------|-----------|
| "Add" button did nothing | `add-btn` was rendered in HTML but **had no event listener**. Clicking it was a no-op. |
| "Create New Vault" ambiguous / non-functional | The lock screen conflated create + unlock into one raw path + password form with no validation, no busy/success/error states, and no location flow. |
| Credential form showed "path" | The form used a raw `Vault file path` field and had ambiguous inline fields. |
| UI lag / blank on interaction | Whole-app re-render on every state change + unbounded per-keystroke search IPC. |
| Data loss risk | `create_item`/`delete_item` mutated only the in-memory vault; changes were lost unless the user manually locked. |

## Files changed

### Rust (`crates/parapet-app/`)
- `commands.rs` — added `suggest_vault_path` and `vault_exists`; wired `validate_vault_path` into `create_vault`/`unlock_vault`; made `create_item`/`delete_item` persist to disk via `session.save()`.
- `session.rs` — `SessionStatus` now exposes `vault_name` and `vault_path`; added a `save()` method that persists mutations without locking.
- `lib.rs` — registered the two new commands.

### Core (`crates/parapet-core/`)
- `vault/mod.rs` — added `Vault::serialize(&self)` (borrowing) so the vault can be saved while remaining unlocked. Same crypto as `lock` (rotates VEK + nonces). No format or security-semantics change.

### Frontend (`frontend/src/`)
Rebuilt as modular screens:
- `main.ts`, `app.ts` (router + route guards on Rust session), `state.ts` (session machine + busy + toasts), `dom.ts` (safe escaping), `ipc.ts`
- `screens/welcome.ts`, `create-vault.ts`, `unlock.ts`, `vault.ts`, `item.ts`, `generator.ts`, `analyzer.ts`, `dashboard.ts`, `settings.ts`
- `style.css` — full design system (tokens, cards, buttons, forms, toasts, modal)

## Security impact

- **Positive:** Secret persistence was previously vulnerable to data loss; now mutations are written immediately. No plaintext is ever stored in the frontend (secrets live only in transient inputs/DOM).
- **Neutral/controlled:** `SessionStatus` gained two non-sensitive display fields (`vault_name`, `vault_path`); `create_item`/`delete_item` now write to disk (same cryptographic path as lock). No key material crosses the IPC boundary.
- **Unchanged:** vault format, key hierarchy, cryptography. Core tests (83) pass.

## Performance impact

- Split `render()` (app) from `renderToasts()` (fixed container) so notifications no longer trigger a full re-render.
- Debounced (200ms) search that re-renders only the grid.
- Item list held in module state; refreshed only after mutations.
- `busy` flag prevents duplicate concurrent crypto operations.

## Tests added

- `ipc_security.rs` → `save_persists_mutations_while_unlocked` verifies a mutation is durable after `save()` and readable by a new session.

## Manual verification (on Windows 11)

- Welcome screen renders (brand, both actions, zero-knowledge note).
- "Create New Vault" opens the full flow; typing a name auto-suggests the location (`C:\Users\Admin\<Name>.ppv`); live strength meter shows bits and findings.
- Submitting created `Person.ppv` (160 bytes, magic `PRPT`) and transitioned to the unlocked vault view (sidebar, search, Lock, New Item).
- "New Item" opens the New Login dialog with explicit Website / App, Website URL, Username / Email, Password (+ Show/Generate), Notes; Save is wired to `create_item`.

## Remaining limitations

- The New Item dialog's "Website URL" maps to the record's `url` field; the core record model has no separate "category"/"favorite" — those are future fields.
- The unlock screen cannot browse for a path via a native dialog yet (manual path entry + prefill only).
- GUI automation of the WebView is imprecise (coordinate/scale); final state of on-screen form entry was verified via accessibility-tree/vision captures rather than pixel-perfect clicks.
- The `UpdateItemInput` (edit) path is defined in the API but not yet exposed in the UI.
