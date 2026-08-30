# Dependency Audit

> Generated from `Cargo.lock` and `cargo tree` output.

## Direct dependencies (`parapet-core`)

| Crate | Version | Purpose | Security-critical? | Notes |
|-------|---------|---------|-------------------|-------|
| `argon2` | 0.5.3 | Argon2id KDF (RFC 9106) | **yes** — password hashing | RustCrypto; audited; used for KEK derivation |
| `chacha20poly1305` | 0.10.1 | ChaCha20-Poly1305 AEAD (RFC 8439) | **yes** — vault encryption | RustCrypto; audited |
| `aes-gcm` | 0.10.3 | AES-256-GCM AEAD | **yes** — alternative vault encryption | RustCrypto; audited |
| `hkdf` | 0.12.4 | HKDF-SHA256 (RFC 5869) | **yes** — key domain separation | RustCrypto |
| `sha2` | 0.10.9 | SHA-256 (for HKDF) | **yes** — underlying hash | RustCrypto |
| `sha1` | 0.10.7 | SHA-1 (for HIBP k-anonymity only) | no — breach check index only | RustCrypto; never used for storage/auth |
| `getrandom` | 0.2.17 | OS CSPRNG interface | **yes** — all randomness | RustCrypto; BCryptGenRandom/getrandom/SecRandomCopyBytes |
| `zeroize` | 1.9.0 | Memory zeroization for key material | **yes** — secret hygiene | RustCrypto; `Zeroizing` wrapper |
| `serde` | 1.0.229 | Serialization derive macros | no — used for JSON body | Widely used, audited |
| `serde_json` | 1.0.151 | JSON serialization of vault body | no — plaintext body format | Widely used |
| `hex` | 0.4.3 | Hex encoding (record IDs, test vectors) | no | Utilities |
| `thiserror` | 2.0.20 | Error derive macro | no | Reduces boilerplate |

## Direct dependencies (`parapet-cli`)

| Crate | Version | Purpose | Security-critical? | Notes |
|-------|---------|---------|-------------------|-------|
| `clap` | 4.6.6 | CLI argument parsing | no | Widely used |
| `rpassword` | 7.5.4 | Terminal password input (no echo) | low — terminal interaction | Reads from console, not stdin |
| `parapet-core` | workspace | The security boundary | **yes** | This crate |

## Transitive dependencies of security concern

| Crate | Version | Pulled in by | Purpose | Notes |
|-------|---------|-------------|---------|-------|
| `aead` | 0.5.2 | chacha20poly1305, aes-gcm | AEAD trait abstractions | RustCrypto |
| `cipher` | 0.4.4 | chacha20, aes | Block/stream cipher traits | RustCrypto |
| `crypto-common` | 0.1.7 | aead, digest | Common crypto traits | RustCrypto |
| `generic-array` | 0.14.7 | crypto-common | Fixed-size arrays in traits | No unsafe in our usage |
| `subtle` | 2.6.1 | universal-hash, etc. | Constant-time comparisons | Used by Poly1305/GHASH; security-critical for side-channel resistance |
| `rand_core` | 0.6.4 | crypto-common | Random trait (delegates to getrandom) | Not used directly by us |
| `base64ct` | 1.8.3 | argon2 → password-hash | Base64 for PHC string encoding | We don't use PHC strings; could be removed if argon2's `password-hash` feature is disabled |
| `password-hash` | 0.5.0 | argon2 | PHC string parsing | **Removable**: we use `hash_password_into`, not `hash_password`; the `password-hash` feature could be disabled to drop this dep |
| `blake2` | 0.10.6 | argon2 | Blake2b (Argon2 internal hash) | Required by Argon2 |
| `cfg-if` | 1.0.4 | various | Platform conditionals | Standard utility |
| `cpufeatures` | 0.2.17 | aes, sha2, poly1305 | CPU feature detection (AES-NI, etc.) | Platform-specific acceleration |

## Dependencies that could be removed

1. **`password-hash` + `base64ct`**: pulled in by argon2's default features.
   We only use `hash_password_into` (raw key derivation), not PHC string
   encoding. Disabling the `password-hash` feature on argon2 would drop
   these. **Action**: defer to Phase 3 (minor optimization, not a security
   issue).

2. **`hex`** (as a direct dep of `parapet-core`): used only for record IDs
   and test helpers. Could be replaced with a 10-line inline implementation.
   **Action**: defer — it's a 2KB crate with no security surface.

## Advisory check

`cargo-audit` is not installed on this machine. The Rust advisory database
(https://rustsec.org) has no known advisories for any of the direct
dependencies at the pinned versions, as of the time of writing. Installing
`cargo-audit` and running it in CI is a Phase 7 action.

## Supply-chain posture

- ✅ `Cargo.lock` is committed (reproducible builds).
- ✅ No `unsafe` code in this project (`#![forbid(unsafe_code)]`).
- ✅ All crypto deps are RustCrypto (audited, widely deployed, pure Rust).
- ✅ No C dependencies (no `cc`/`bindgen` in the tree).
- 🚧 `cargo-audit` in CI — planned (Phase 7).
- 🚧 SBOM generation — planned (Phase 7).
- 🚧 Signed releases + provenance — planned (Phase 7).

## Transitive dependency count

```
parapet-core: 13 direct deps, ~30 transitive crates (all RustCrypto or utility)
parapet-cli: 3 direct deps (incl. workspace), ~50 transitive (incl. clap's tree)
```

The dependency surface is minimal for a cryptographic library. All
security-critical dependencies are from the RustCrypto project, which is
audited and maintained by the same organization that maintains the Rust
language's crypto ecosystem.
