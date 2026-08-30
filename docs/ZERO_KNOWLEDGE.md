# Zero-Knowledge Architecture

> **Status:** the **client-side** properties are **implemented** (the vault is
> fully encrypted and authenticated before it ever leaves the process). A
> sync server is **planned**; this document specifies its security contract.

## 1. Principle

The server must be able to **store and relay ciphertext** without ever needing
— or being able to obtain — plaintext. "Zero-knowledge" here means *the
provider cannot read your data*, not that the server learns nothing at all.

## 2. What the server may learn (planned sync)

| Data | Server learns? | Necessity |
|------|----------------|-----------|
| Encrypted vault bytes | ✅ yes | it stores them |
| Vault file size / modification times | ✅ yes | unavoidable without padding (padding planned, optional) |
| Account identity / auth | ✅ yes | account management |
| Ciphertext nonces, salts, algorithm IDs | ✅ yes | they are in the (public) header |
| **Master password, KEK, VEK, body key** | ❌ **never** | derived/held only client-side |
| **Plaintext vault contents, metadata** | ❌ **never** | encrypted client-side |
| **Record names / counts** | ❌ **never** | inside the encrypted body |

The client encrypts **before** upload and decrypts **after** download; the
server sees only ciphertext. Server-side encryption, if any, is defense in
depth — it is **never** the primary boundary.

## 3. Sync security contract (planned)

```
client ──encrypt locally──▶ upload ciphertext ──▶ server stores ciphertext
client ◀──download ciphertext── server
client ──decrypt locally──▶ plaintext
```

Required properties:

- **Authenticated sync** — the server cannot silently modify ciphertext
  (AEAD already makes modification detectable client-side).
- **Version numbers / monotonic counters** — to detect replay and rollback.
- **Integrity verification** — re-authenticate on every read.
- **Conflict resolution** — last-writer-wins with explicit user review, or
  record-level merge (design TBD).
- **Encrypted metadata where feasible** — keep record names/counts off the wire
  in the clear (already true, since metadata lives inside the encrypted body).

## 4. Authentication vs. encryption keys (planned)

Account authentication (login) uses a credential **independent of** the vault
keys, e.g. a password-authenticated key exchange (PAKE) such as OPAQUE, so the
server never receives the account password either. The master password is used
**only** client-side for the KDF; it is never sent to any server, in any form,
for any reason.

## 5. Honest limitations

- Zero-knowledge protects against a **passive or compromised server** reading
  data. It does **not** protect against a malicious client or a compromised
  device (the client necessarily sees plaintext).
- A server that can serve **modified code** to a web client could, in
  principle, exfiltrate secrets — which is why the primary client is a native
  app, not a browser page (see [`ARCHITECTURE.md`](ARCHITECTURE.md) §6).
- Traffic metadata (timing, size) can leak information; padding is a planned
  optional mitigation.
