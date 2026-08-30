# Sync Privacy

> Per §15 of the Phase 6 directive.

## What the server learns

| Data | Server learns? | Necessity | Mitigation |
|------|----------------|-----------|------------|
| Account existence | ✅ yes | Account management | None (inherent) |
| Vault ID | ✅ yes | Sync routing | Random 128-bit — not linkable to user identity |
| Object count | ✅ yes (approximate) | Inherent in storage | Padding objects (future) |
| Object sizes | ✅ yes | Inherent in storage | Padding (future) |
| Sync timestamps | ✅ yes | Transport metadata | None (inherent) |
| Device IDs | ✅ yes | Device management | Random 128-bit — not linkable to device hardware |
| Network address | ✅ yes | Transport | VPN/Tor (user's choice) |

## What the server does NOT learn

| Data | Server learns? | Why |
|------|----------------|-----|
| Master password | ❌ never | Never sent to server |
| Vault plaintext | ❌ never | Encrypted client-side |
| Record names | ❌ never | Inside encrypted body |
| Passwords/secrets | ❌ never | Inside encrypted body |
| TOTP seeds | ❌ never | Inside encrypted body |
| Encryption keys | ❌ never | Derived/held client-side |
| Recovery secrets | ❌ never | Never sent to server |
| Notes content | ❌ never | Inside encrypted body |

## Traffic analysis

The server can observe:
- When the client syncs (timing).
- How much data is transferred (size).
- How many objects are pushed/pulled (count).

Future mitigations:
- Padding: add dummy objects to obscure counts.
- Batch sync: sync at regular intervals to obscure timing.
- Cover traffic: sync even when no changes (future).

These are **planned** mitigations, not current features.
