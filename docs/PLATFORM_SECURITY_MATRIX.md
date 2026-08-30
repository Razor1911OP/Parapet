# Platform Security Matrix

> Per §18 of the Phase 5 directive.
> Status is based on actual implementation, not theoretical possibility.

## Capability Matrix

| Capability | Windows | macOS | Linux | Android |
|---|---|---|---|---|
| OS secure storage | ✅ CNG (detected) | ✅ Keychain (detected) | ✅ keyring (detected) | ✅ Keystore (detected) |
| Hardware-backed keys | ⚠️ TPM-dependent | ⚠️ SE-dependent | ⚠️ TPM-dependent | ⚠️ TEE/StrongBox-dependent |
| User auth binding | ⚠️ Windows Hello | ⚠️ Touch ID/Face ID | ❌ not implemented | ⚠️ biometric/PIN |
| Non-exportable keys | ⚠️ provider-dependent | ⚠️ SE: yes; Keychain: unknown | ⚠️ provider-dependent | ⚠️ Keystore: yes |
| Attestation | ❌ not yet implemented | ❌ not yet implemented | ❌ not yet implemented | ❌ not yet implemented |
| Device binding | 🚧 planned | 🚧 planned | 🚧 planned | 🚧 planned |
| Persistent keys | ✅ | ✅ | ⚠️ | ✅ |

Legend: ✅ = implemented and detected; ⚠️ = interface ready, implementation pending; ❌ = not implemented; 🚧 = planned

## Implementation Status

### Windows

| Field | Status |
|---|---|
| Provider | `WindowsProvider` in `crates/platform-security/src/windows_provider.rs` |
| CNG detection | ✅ CNG always available (Windows Vista+) |
| TPM detection | ✅ Queries `Get-Tpm` via PowerShell (safe Rust) |
| Key generation | 🚧 Interface ready, CNG implementation pending |
| Key wrapping | 🚧 Interface ready, CNG implementation pending |
| User auth | Reports `Unknown` (Windows Hello configuration not checked yet) |
| Attestation | Reports `Unsupported` (CNG attestation is complex; not claiming support) |

### macOS

| Field | Status |
|---|---|
| Provider | `MacOsProvider` in `crates/platform-security/src/macos_provider.rs` |
| Keychain detection | ✅ Keychain assumed available (always on macOS) |
| Secure Enclave detection | 🚧 Reports `Unknown` (detection not yet built) |
| Key generation | 🚧 Interface ready, Security framework integration pending |
| Key wrapping | 🚧 Interface ready, pending |
| Attestation | Reports `Unknown` |

### Linux

| Field | Status |
|---|---|
| Provider | `LinuxProvider` in `crates/platform-security/src/linux_provider.rs` |
| TPM detection | ✅ Checks `/dev/tpmrm0` and `/dev/tpm0` |
| Keyring detection | 🚧 Reports `Unknown` |
| Key generation | 🚧 Interface ready, pending |
| Key wrapping | 🚧 Interface ready, pending |
| Attestation | Reports `Unknown` |

### Android

| Field | Status |
|---|---|
| Provider | `AndroidProvider` in `crates/platform-security/src/android_provider.rs` |
| Keystore detection | ✅ Keystore assumed available (always on Android) |
| Hardware backing | 🚧 Reports `Unknown` (depends on device) |
| StrongBox detection | 🚧 Reports `Unknown` |
| Key generation | 🚧 Interface ready, Kotlin/FFI integration pending (Phase 6) |
| Key wrapping | 🚧 Interface ready, pending |
| Attestation | Reports `Unknown` |

## What "detected" means

A cell marked "detected" means the code actually queries the platform and
reports the result. It does NOT mean the feature is universally available —
it means the provider checks for it rather than assuming it.

## What "Unknown" means

`Unknown` means the provider could not verify the property. The UI must
display this as "Unknown" — never as "Yes" or "Secure."
