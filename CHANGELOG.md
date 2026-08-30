# Changelog

## [Unreleased] — Phase 7 Release Candidate

### Added
- Minimal zero-knowledge sync server (`parapet-server`)
- Sync protocol implementation (`sync-core`)
- Encrypted backup format (`backup-core`)
- Recovery key generation and encrypted recovery packages (`recovery-core`)
- Secure import/export with CSV and JSON support (`portability-core`)
- Platform security abstraction (`platform-security`)
  - Windows TPM detection via live system query
  - macOS, Linux, Android provider interfaces (honest stubs)
- Security posture engine with degradation state machine
- Tauri 2 desktop application (`parapet-app`)
  - Lock/unlock flow
  - Vault list, search, item detail
  - Password generator and analyzer UI
  - Security posture dashboard
  - Strict CSP, least-privilege capabilities
- Property-based tests (proptest)
- Fuzz targets (cargo-fuzz)
- Malicious-server test harness
- 10+ security documentation files

### Security
- VaultRecord Debug redacts secrets (F1)
- Vault Drop zeroizes plaintext body (F2)
- KDF parameter minimums enforced (F4)
- Body ciphertext length bounded (F8)
- 15 security invariants (SI-001 through SI-015) tested
- No unsupported security claims in codebase

### Known Limitations
- No CI pipeline
- No SBOM generation
- No release signing
- No independent security audit
- macOS/Linux/Android platform providers are interface stubs
- Sync server uses in-memory storage (not production database)
- Full recovery attack matrix not complete
- No auto-lock timer
- No multi-device E2E tests
