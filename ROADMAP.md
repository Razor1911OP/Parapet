# Roadmap

## Current Status: Release Candidate / Security Hardened

**NOT Production 1.0.** The system is architecturally sound and tested
but has not undergone independent security audit, CI hardening, or
real-world deployment testing.

## Phase 7 (Current)

- [x] Minimal sync server
- [x] Production readiness assessment
- [x] Supply chain documentation
- [x] Reproducible build documentation
- [x] Release key management documentation
- [x] Compatibility matrix
- [x] Security claims audit
- [x] Project quality files (README, CONTRIBUTING, SECURITY, CHANGELOG, ROADMAP)
- [ ] CI pipeline (cargo-audit, cargo-deny, cargo-fuzz)
- [ ] SBOM generation
- [ ] Release signing implementation
- [ ] Multi-device integration tests
- [ ] Full recovery attack matrix
- [ ] Real hardware testing
- [ ] Independent security review

## Post-Phase 7

- Production 1.0 release (after independent review)
- Android app (Kotlin/Compose + Rust FFI)
- Hardware wallet integration (FIDO2, secure elements)
- TPM-backed key operations (Windows)
- Secure Enclave key operations (macOS)
- Auto-lock with inactivity timeout
- Encrypted sync queue
- Server deployment with PostgreSQL backend
- TOTP code generation
- Browser extension (separate trust boundary)
