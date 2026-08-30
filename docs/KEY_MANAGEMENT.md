# Key Management

> **Status:** the key hierarchy, domain separation, and per-save rotation are
> **implemented**. Recovery material and hardware-backed wrapping are
> **planned**.

## 1. Key hierarchy

```
master password (user secret, never stored)
        │
        │  Argon2id (RFC 9106): salt[16] from header, m/t/p from header,
        │  output 32 bytes
        ▼
   KEK (key-encryption key, 256-bit)
        │
        │  HKDF-SHA256(ikm=KEK, info="parapet/v1/keywrap") → 32 bytes
        ▼
   wrap key (256-bit) ──── wraps the VEK via AEAD ────▶ wrap_ct
                              │
   VEK (vault-encryption key, 256-bit, random per vault)
        │
        │  HKDF-SHA256(ikm=VEK, info="parapet/v1/vault-body") → 32 bytes
        ▼
   body key (256-bit) ──── encrypts the record body via AEAD ────▶ body_ct
```

### Domain-separation strings

| Key | HKDF `info` |
|-----|-------------|
| wrap key | `"parapet/v1/keywrap"` |
| body key | `"parapet/v1/vault-body"` |

The `v1` component is the cryptographic-suite version, so a future suite can
introduce new info strings without ambiguity. No two keys are ever derived from
the same material without a distinct `info`.

## 2. Key lifecycle

| Stage | Key state |
|-------|-----------|
| Create | salt + VEK generated; KEK/wrap key/body key derived; VEK wrapped; body encrypted |
| Unlock | KEK → wrap key → unwrap VEK → body key → decrypt body; keys held in `Zeroizing` |
| Lock | fresh VEK + fresh nonces generated; old keys dropped (zeroized) |
| Drop | all key material zeroized via `Zeroizing` |

The VEK is **rotated on every lock**, so each saved file uses a fresh VEK and
fresh nonces — no (key, nonce) pair is ever reused, and successive saves are
cryptographically independent.

## 3. What is stored where

| Material | Stored? | Where |
|----------|---------|-------|
| Master password | ❌ never | — |
| KEK | ❌ never | derived on demand, zeroized |
| wrap key | ❌ never | derived on demand, zeroized |
| VEK | ✅ encrypted | `wrap_ct` (wrapped by wrap key) |
| body key | ❌ never | derived on demand, zeroized |
| salt, KDF params, algorithm IDs | ✅ plaintext | header (integrity-protected via AAD) |

## 4. Hardware-backed keys (planned)

The goal: wrap the VEK (or a key that wraps the VEK) under a key that **never
leaves platform secure hardware** (TPM 2.0, Secure Enclave, Android Keystore,
Windows Hello/CNG). The host then requests *operations* rather than handling
the raw key.

- The platform API is used only to **unwrap/unlock** — biometrics/PIN are
  **never** used directly as encryption keys (they authorize the hardware to
  perform an operation with its protected key).
- **No per-platform crypto reimplementation** — the AEAD/KDF stay in
  `parapet-core`; only the "wrap a 32-byte key" step is delegated to hardware.

## 5. Recovery (planned)

Recovery must not create a backdoor. Planned mechanisms, in order of
preference:

1. **Recovery key** — a randomly generated high-entropy key shown once and
   stored offline; it wraps a copy of the VEK, so it can rewrap under a new
   master password without knowing the old one.
2. **Encrypted recovery package** — the recovery key itself encrypted to a
   passphrase, for offline storage.
3. **Multi-device recovery** — one trusted device unwraps and re-wraps for a
   new device (requires the trusted device to be unlocked).

**Hard rule:** there is no developer-controlled master recovery key. If the
user loses both the master password and the recovery material, the data is
unrecoverable — by design.
