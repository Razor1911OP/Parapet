# Supply Chain Security

> Per §5 of the Phase 7 directive.

## Dependency pinning

All dependencies are pinned via `Cargo.lock` (committed). This ensures
reproducible builds and guards against silent dependency updates.

## Security-critical dependencies

| Crate | Version | Purpose | Security role | Upstream | Audit history | Advisories | Replacement difficulty |
|-------|---------|---------|---------------|----------|---------------|------------|------------------------|
| argon2 | 0.5.3 | Argon2id KDF | Password hashing | RustCrypto | Audited by RustCrypto community | None known | Medium — core crypto |
| chacha20poly1305 | 0.10.1 | AEAD | Vault encryption | RustCrypto | Audited | None known | Medium — core crypto |
| aes-gcm | 0.10.3 | AEAD (alt) | Vault encryption | RustCrypto | Audited | None known | Medium — core crypto |
| hkdf | 0.12.4 | Key derivation | Domain separation | RustCrypto | Audited | None known | Low — thin wrapper |
| sha2 | 0.10.9 | SHA-256 | HKDF hash | RustCrypto | Audited | None known | Low — standard hash |
| getrandom | 0.2.17 | OS CSPRNG | All randomness | RustCrypto | Audited | None known | Medium — platform-specific |
| zeroize | 1.9.0 | Memory zeroing | Secret hygiene | RustCrypto | Audited | None known | Low — utility |
| serde | 1.0.229 | Serialization | Vault body JSON | serde-rs | Widely used | None known | Low — non-crypto |
| serde_json | 1.0.151 | JSON | Vault body | serde-rs | Widely used | None known | Low — non-crypto |
| axum | 0.8 | HTTP server | Sync server | tokio-rs | Audited | None known | Medium — server framework |
| tokio | 1.53 | Async runtime | Server | tokio-rs | Audited | None known | Medium — runtime |

## Dependency policy

- **Allow:** RustCrypto crates, serde, tokio, axum, well-maintained utility crates
- **Deny:** Crates with known advisories, crates with no maintenance, crates with C dependencies (where safe Rust alternatives exist)
- **Review required:** Any new dependency in the security-critical path

## Vulnerability scanning

- `cargo-audit`: checks `Cargo.lock` against the RustSec advisory database
- `cargo-deny`: checks licenses, advisories, and bans
- Both should run in CI on every PR and nightly

## CI action pinning

GitHub Actions should use pinned SHA hashes, not version tags, to prevent
supply-chain attacks on CI workflows. (Not yet implemented — deferred.)

## Secret scanning

The repository has no secrets (no API keys, no tokens, no passwords).
Automated secret scanning (e.g., `trufflehog`, GitHub secret scanning)
should be enabled when the repo is published.

## SBOM generation

Use `cargo cyclonedx` to generate a CycloneDX SBOM for each release.
Not yet implemented.
