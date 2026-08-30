# Security

> **Status:** the local-core security properties described here are
> **implemented**; clipboard auto-clear, auto-lock timers, and hardware-backed
> keys are **planned**.

## 1. Security model

The trust boundary is narrow: **the vault file**. Everything outside the file
(application process, OS, hardware) is untrusted and is not assumed to protect
secrets.

- **Confidentiality** of the vault file → Argon2id + AEAD.
- **Integrity** of every byte that affects decryption → authenticated via AAD.
- **No oracle** → all authentication failures are indistinguishable.
- **No silent downgrade** → unknown versions/algorithms fail closed.

## 2. Memory security

What is done:

- Key material (`KEK`, `wrap key`, `VEK`, `body key`) is held in
  `zeroize::Zeroizing<[u8;32]>` and erased on drop.
- Decrypted plaintext buffers (the unwrapped VEK and the parsed JSON body) are
  explicitly zeroized after use.

What is **not** guaranteed (and not claimed):

- The `VaultBody` holds record `String`s (secrets) that live until the vault is
  dropped and are **not** zeroized on drop.
- The Rust compiler may create temporaries; bytes may also appear in allocator
  slack, stack copies, or (if enabled) core dumps.

> Managed-language memory-erasure claims are exactly the kind of thing this
> project refuses to overstate. See [`THREAT_MODEL.md`](THREAT_MODEL.md) §3 T5.

## 3. Clipboard, locking, logging (planned vs. implemented)

| Control | Status |
|---------|--------|
| Auto-clear clipboard after timeout | 🚧 planned (Phase 4) |
| Warn on clipboard managers | 🚧 planned |
| Auto-lock on inactivity / app background / sleep | 🚧 planned |
| Manual lock (CLI `vault get` never persists state) | ✅ inherent (CLI is stateless) |
| Secret-free logging | ✅ the library logs nothing; CLI prints secrets only on explicit `get`, with a warning |

## 4. Error handling

`docs/CRYPTOGRAPHY.md` §7: every authenticated-decryption failure maps to one
error. Parse-time structural errors (bad magic, truncated data, unsupported
version) are deliberately *distinct* from cryptographic failures, because they
reveal only public file structure — never secret-dependent information.

## 5. Supply chain (implemented vs. planned)

- ✅ `Cargo.lock` committed (dependency pinning).
- ✅ RustCrypto + `getrandom` + `clap` + `rpassword` + `serde`/`serde_json` +
  `thiserror` + `zeroize` — all widely used, audited or audited-adjacent.
- ✅ No `unsafe` in this project's code (`#![forbid(unsafe_code)]`).
- 🚧 SBOM, dependency vulnerability scanning, reproducible builds, signed
  releases, provenance/attestation — planned (Phase 6).

## 6. Key design decisions

> Format: **Decision → Reason → Threat mitigated → Trade-off → Verification.**

**Argon2id (not PBKDF2/bcrypt/scrypt)**
→ memory-hard against GPU and time-memory trade-off attacks
→ mitigates offline brute-force of a stolen vault
→ trade-off: needs ~64 MiB and ~hundreds of ms per unlock (deliberate)
→ verified against the reference-implementation KAT.

**Separate wrap key and body key via HKDF**
→ domain separation so a key can never be used for two purposes
→ mitigates key-confusion attacks and makes rotation local
→ trade-off: two extra HKDF calls per unlock (negligible)
→ verified by RFC 5869 vectors + round-trip tests.

**VEK rotation on every lock**
→ fresh keys/nonces per save; no (key, nonce) reuse
→ mitigates nonce-reuse and provides per-save cryptographic independence
→ trade-off: the vault file changes on every save even for the same content
→ verified by `relock_rotates_keys_and_produces_different_bytes`.

**KDF parameter caps**
→ a tampered header must not trigger a multi-gigabyte allocation
→ mitigates resource-exhaustion DoS on unlock
→ trade-off: caps legitimate parameters at 1 GiB / t=100 / p=64 (generous)
→ verified by `every_single_byte_flip_is_rejected`.

## 7. Reporting vulnerabilities

This is a research/educational project. To report a vulnerability, open an
issue with a minimal reproduction and your threat-model assumptions. Do not
include real secrets. Please allow a reasonable window before public
disclosure. (A formal `SECURITY.md` policy and disclosure process is planned.)
