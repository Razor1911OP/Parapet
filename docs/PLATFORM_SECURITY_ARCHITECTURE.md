# Platform Security Architecture

> Per §1–§3 of the Phase 5 directive.

## Overview

Platform security adds an optional device-bound key-protection layer on top
of the existing vault cryptography. It does NOT replace the vault encryption.

```
Master Password → Argon2id → HKDF → Vault Key
                                        │
                                   Platform Protection
                                        │
                           TPM / Keychain / Keystore / Keyring
```

## Crate: `platform-security`

The `platform-security` crate provides:

- `PlatformKeyProvider` trait — the common interface
- `ProviderCapabilities` — what the device actually provides
- `SecurityPosture` — the computed security level + evidence
- Platform-specific providers (Windows, macOS, Linux, Android)

## Trait: `PlatformKeyProvider`

```rust
pub trait PlatformKeyProvider: Send + Sync {
    fn capabilities(&self) -> ProviderCapabilities;
    fn generate_protection_key(&self, key_id: &str) -> Result<(), PlatformError>;
    fn key_exists(&self, key_id: &str) -> Result<bool, PlatformError>;
    fn wrap_key(&self, key_id: &str, plaintext_key: &[u8]) -> Result<Vec<u8>, PlatformError>;
    fn unwrap_key(&self, key_id: &str, wrapped_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError>;
    fn delete_key(&self, key_id: &str) -> Result<(), PlatformError>;
    fn requires_user_auth(&self) -> bool;
    fn is_hardware_backed(&self) -> bool;
    fn attestation(&self, key_id: &str) -> Result<Vec<u8>, PlatformError>;
}
```

The trait exposes **operations**, not raw key material. When the platform
API provides opaque key handles (Android Keystore, Secure Enclave), the
private key never leaves the hardware.

## Key wrapping architecture

When platform protection is enabled:

1. A platform key is generated (in TPM/Keychain/Keystore).
2. The vault key (from master password → Argon2id → HKDF) is wrapped
   (encrypted) by the platform key.
3. The wrapped blob is stored alongside the vault file.
4. On unlock: the user provides the master password, and the platform
   key is used to unwrap the vault key.
5. Without the platform key (different device, TPM reset), the vault
   cannot be unlocked — even with the correct password.

This is **device binding**: the vault file alone is insufficient.

## What this does NOT do

- Does not replace Argon2id or AEAD
- Does not create a second encryption layer "for extra security"
- Does not expose raw platform private keys to Rust
- Does not assume hardware is present without verification
- Does not silently downgrade from hardware to software
