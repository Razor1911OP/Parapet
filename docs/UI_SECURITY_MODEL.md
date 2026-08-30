# UI Security Model

> Phase 4 remediation. The frontend is an untrusted presentation layer.

## Trust boundary

The Rust security core remains the sole authority on vault state and secret
access. The frontend is treated as a potentially-compromised WebView and
can only request operations over the narrow typed IPC API.

## Security rules enforced

1. **No secrets in frontend storage.** No password or secret is written to
   `localStorage`, `sessionStorage`, `IndexedDB`, URLs, or any persistent
   store. The only place a secret value exists is in a transient input or
   the generated/displayed field, which is cleared after use.
   - Item secrets are fetched on-demand via `get_item` and held only in
     the detail view's DOM until navigation.
   - Generated passwords are held in a `pendingSecret` transient field,
     cleared once consumed or on navigation.

2. **Reveal security.** Passwords are masked by default. Reveal shows the
   value only until a 30s timeout or re-click. Copy writes to the clipboard
   and clears it after 30s. No secret goes into a URL or is logged.

3. **Lock state is authoritative.** The frontend cannot read secrets when
   Rust reports the session is locked. Route guards redirect off
   vault/item views if `state.session === "locked"`.

4. **Least-privilege IPC.** The frontend can only call the registered
   commands. It never receives raw keys, and `get_item` is the only command
   that returns a secret (explicitly requested, for the detail view).

5. **Non-sensitive errors.** UI errors are mapped to human-safe messages.
   Raw Rust errors, stack traces, and cryptographic internals are never
   shown. Wrong password and tampered data yield the same message.

## Frontend state inventory

| State | Sensitive? | Persistence |
|-------|-----------|-------------|
| `session` (locked/unlocked) | no | none |
| `view` (navigation) | no | none |
| `status` (record_count, vault_name, vault_path) | no | none |
| `selectedItem` (name only) | no | none |
| `busy` | no | none |
| `toasts` | no | none |
| `pendingSecret` | **yes** | cleared after use; never persisted |

## Buttons and busy state

A single `busy` flag prevents duplicate concurrent submissions of critical
operations (create, unlock, lock, save). Buttons render a busy state
(`Creating…`, `Unlocking…`, `Saving…`) and are disabled while running.

## What the frontend may NOT claim

- It may only report "Unlocking…" — Rust decides whether unlock succeeded.
- It may only report "Hardware-backed" based on the Rust security posture.
- It may only report "Locked" when Rust session state is actually locked.
