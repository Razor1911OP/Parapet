# Parapet

A zero-knowledge password security platform, written in **safe Rust** (`#![forbid(unsafe_code)]`).

Parapet is a local-first password manager with a cryptographically secure
password generator and a password strength/breach-risk analyzer, backed by a
versioned, authenticated, encrypted vault. It is designed so that possession
of the vault file reveals nothing about its contents without the master
password, and any tampering is detected.

> **Status:** this is the **Phase 1 + minimal Phase 2** deliverable — the full
> threat model, security/crypto architecture, key-management and vault-format
> specifications, a working and tested crypto core, and a CLI. Cloud sync,
> hardware-backed keys, and the desktop/Android UIs are **planned**, not yet
> implemented (see each document's "Status" sections).

---

## Security model in one paragraph

A master password is stretched with **Argon2id** into a key-encryption key
(KEK). The KEK is domain-separated via **HKDF-SHA256** into a *wrap key*, which
encrypts a random *vault encryption key* (VEK). The VEK is domain-separated
into a *body key*, which encrypts the records with **ChaCha20-Poly1305** (or
**AES-256-GCM**). Every layer is authenticated and bound to the header via
associated data, and the VEK + nonces are rotated on every save.

- A stolen vault file → **nothing** without the password (Argon2id + AEAD).
- A flipped bit anywhere → **detected** (authenticated encryption).
- Wrong password vs. tampered data → **indistinguishable** (no oracle).

See [`docs/SECURITY.md`](docs/SECURITY.md) and
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Features

| Area | Status |
|------|--------|
| Argon2id (RFC 9106) key derivation | ✅ implemented |
| HKDF-SHA256 (RFC 5869) domain separation | ✅ implemented |
| ChaCha20-Poly1305 (RFC 8439) + AES-256-GCM AEAD | ✅ implemented |
| Versioned, authenticated, encrypted vault | ✅ implemented |
| CSPRNG password / passphrase / PIN generator (unbiased sampling) | ✅ implemented |
| Password strength analyzer (entropy, patterns, dictionary, reuse) | ✅ implemented |
| Privacy-preserving breach check (k-anonymity client-side logic) | ✅ implemented (network fetch planned) |
| Cryptographic known-answer + negative/tamper test suite | ✅ implemented |
| CLI (`generate`, `analyze`, `vault`) | ✅ implemented |
| Encrypted cloud sync | 🚧 planned |
| Hardware-backed keys (TPM / Secure Enclave / Android Keystore) | 🚧 planned |
| Tauri desktop UI, Android UI (single core via FFI) | 🚧 planned |
| Secure import/export | 🚧 planned |

---

## Quickstart

Prerequisites: Rust (stable) and a C linker for your target.

```sh
# build
cargo build --release

# run the CLI
./target/release/parapet --help
```

### Generate

```sh
parapet generate password --length 24
parapet generate passphrase --words 6
parapet generate pin --length 6
```

### Analyze

```sh
parapet analyze --password "correct horse battery staple"   # note: visible in ps/history
parapet analyze --file ./password.txt                        # prefer this
parapet analyze --file ./password.txt --reuse-file ./all.txt # check reuse
```

### Vault

```sh
parapet vault init --file vault.ppv                          # prompts for a master password
parapet vault add  --file vault.ppv --name github --username alice
parapet vault list --file vault.ppv
parapet vault get  --file vault.ppv --name github
```

For scripting, `--password-file` (master password) and `--secret-file`
(`add` only) read the value from a file instead of prompting.

---

## Project layout

```
crates/
  parapet-core/   # the single, auditable security boundary (library + FFI target)
    src/crypto/   # wrappers over audited primitives (no home-grown crypto)
    src/vault/    # key hierarchy + versioned on-disk format
    src/password/ # generator, entropy math, analyzer, breach (k-anonymity)
    data/         # EFF diceware wordlist, common-passwords subset
    tests/        # KATs, round-trip, negative/tamper, generator/analyzer
  parapet-cli/    # the `parapet` binary
docs/             # this documentation
```

The crypto core is deliberately isolated from UI code so the same library can
be reused by the CLI, a Tauri desktop app, and an Android app (via FFI) —
**one** crypto implementation, many surfaces.

---

## Testing

```sh
cargo test
```

The suite (40 tests) includes **independent known-answer tests** for every
primitive, taken verbatim from published sources:

| Primitive | Vector source |
|-----------|---------------|
| Argon2id | Argon2 reference implementation (RFC 9106 parameters) |
| HKDF-SHA256 | RFC 5869 §A.1 |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 |
| AES-256-GCM | NIST CAVS `gcmEncryptExtIV256.rsp` |
| SHA-1 (k-anonymity index) | canonical HIBP "password" example |

plus negative tests: wrong password, every single-byte flip, truncation,
trailing data, bad magic/version/algorithm, and an explicit "no oracle"
assertion (wrong password and tampered ciphertext surface identically).

---

## Security claims

Parapet protects the **vault contents** (passwords, notes, metadata) against a
**stolen vault file**, under the assumption that **Argon2id, HKDF-SHA256, and
the AEAD primitives remain unbroken** and the **master password has sufficient
entropy**. It does **not** protect against malware running on the same device,
a compromised OS, keyloggers, or physical observation — see
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the honest boundary.

No "military-grade", no "unhackable", no "100% secure".

---

## License

MIT OR Apache-2.0 (your choice).
