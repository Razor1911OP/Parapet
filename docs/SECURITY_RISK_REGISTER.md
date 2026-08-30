# Security Risk Register

> Tracks all known but unresolved security risks across phases.
> The UI must never represent unverified properties as established facts.

## Active risks

### R-001: Hardware-key non-exportability unverified (Phase 5 deferred)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Component** | `platform-security` |
| **Description** | The `PlatformKeyProvider` trait reports `Exportability::NonExportable` for TPM-backed keys, but this has not been independently verified on real hardware. A TPM KSP may allow key export in certain configurations. |
| **Mitigation** | The UI displays the provider's claim with the word "reported" — not as a guaranteed property. Full verification requires testing on real TPM hardware with CNG key export attempts. |
| **Residual risk** | If a key is actually exportable, an attacker with TPM access could extract the platform key. |
| **Action** | Phase 7: verify with CNG key export tests on real hardware. |

### R-002: User-authentication binding unverified (Phase 5 deferred)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Component** | `platform-security` |
| **Description** | `user_auth_required` is reported as `Unknown` on all providers. Whether Windows Hello / Touch ID / biometric binding actually prevents unauthorized key use has not been tested. |
| **Mitigation** | UI displays "Unknown" — never claims authentication binding is active. |
| **Residual risk** | If user auth is not actually enforced, an attacker with local access could use the platform key without biometric/PIN. |
| **Action** | Phase 7: test authentication enforcement on each platform. |

### R-003: Cross-platform provider testing limited (Phase 5 deferred)

| Field | Value |
|-------|-------|
| **Severity** | LOW |
| **Component** | `platform-security` |
| **Description** | Only the Windows provider has been tested on real hardware. macOS, Linux, and Android providers are interface stubs reporting `Unknown`. |
| **Mitigation** | Stubs return `Unsupported` for all key operations — no false claims. |
| **Residual risk** | Users on untested platforms may see incorrect capability reporting. |
| **Action** | Phase 7: test on macOS, Linux (with TPM), and Android devices. |

### R-004: No replay/rollback protection in local vault (Phase 1-3 known)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM (local-only) |
| **Component** | `parapet-core` vault format |
| **Description** | The vault format has no version counter or epoch. An attacker who replaces the vault file with an old copy is not detected. |
| **Mitigation** | For local-only use: an attacker who can replace the file can also delete it. This is addressed in Phase 6 with sync version counters. |
| **Residual risk** | Local vault rollback is undetectable. |
| **Action** | Phase 6: sync protocol includes monotonic version counters. Local rollback detection is a future enhancement. |

### R-005: No CI security pipeline (Phase 7 deferred)

| Field | Value |
|-------|-------|
| **Severity** | LOW |
| **Component** | Project infrastructure |
| **Description** | No CI pipeline runs `cargo audit`, secret scanning, or fuzzing. |
| **Mitigation** | Manual testing and review are done for each phase. |
| **Action** | Phase 7: set up CI with cargo-audit, cargo-deny, cargo-fuzz. |

### R-006: Git repository not initialized (Phase 7 deferred)

| Field | Value |
|-------|-------|
| **Severity** | LOW |
| **Component** | Project infrastructure |
| **Description** | No version control is initialized. |
| **Action** | Phase 7: `git init`, first commit, branch protection. |
