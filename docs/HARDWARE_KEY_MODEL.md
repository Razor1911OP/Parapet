# Hardware Key Model

> Per §2, §3, §15 of the Phase 5 directive.

## Principle

The vault cryptography is NOT moved into platform APIs. The canonical
encryption remains:

```
Master Password → Argon2id → HKDF → Vault Key → AEAD → Encrypted Vault
```

Platform hardware adds an **additional key-protection layer**:

```
Vault Key (from password)
    │
    ▼
Platform Key (TPM/SE/Keystore)
    │
    ▼
Wrapped Vault Key (stored alongside vault file)
```

## Key composition

The platform key does NOT replace the password-derived key. Instead:

1. User creates vault with master password → vault key derived via Argon2id+HKDF.
2. User enables platform protection → platform key generated in hardware.
3. Vault key is wrapped (encrypted) by the platform key.
4. Wrapped blob stored in vault metadata (future format version).
5. On unlock: password derives vault key candidate AND platform key unwraps
   the stored vault key. Both must match.

## Why not double-encrypt?

Double-encryption (encrypting the vault with both the password key and the
platform key) adds complexity without meaningful security improvement. The
wrapping approach is simpler and auditable:

- One AEAD encryption of the vault (by the password-derived key).
- One AEAD wrapping of the vault key (by the platform key).
- Two independent security boundaries: password + device.

## Secure Enclave constraint

Apple's Secure Enclave does not accept pre-existing symmetric keys. The
architecture uses an SE-generated key pair to wrap the vault key:

1. Generate an SE key pair (private key never leaves SE).
2. Use the SE public key to wrap (encrypt) the vault key.
3. Store the wrapped blob.
4. On unlock: ask SE to decrypt (unwrap) the vault key.

This respects the SE's constraints while providing hardware-backed key
protection.

## Android Keystore model

Android Keystore can generate AES keys inside the hardware (TEE or
StrongBox). The key is opaque — never exported. Operations (encrypt/decrypt)
are performed inside the Keystore:

1. Generate an AES-256 key in Keystore (non-exportable, user-auth-bound).
2. Use Keystore to encrypt (wrap) the vault key.
3. Store the wrapped blob.
4. On unlock: use Keystore to decrypt (unwrap) the vault key.
   User authentication (biometric/PIN) may be required.

## Windows TPM/CNG model

Windows provides the Microsoft Platform Crypto Provider, a KSP backed by
TPM 2.0:

1. Generate an asymmetric or symmetric key via CNG with the TPM KSP.
2. Use CNG to wrap the vault key.
3. Store the wrapped blob.
4. On unlock: use CNG with the TPM key to unwrap.
   Windows Hello may be required for user authentication.

## Key lifecycle

```
Creation:    Platform key generated in hardware
Wrapping:    Vault key wrapped by platform key → stored blob
Use:         Platform key unwraps vault key → vault key decrypts records
Destruction: Platform key deleted → wrapped blob becomes useless
Recovery:    Without platform key, user needs recovery material (Phase 6)
```
