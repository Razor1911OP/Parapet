# Cryptographic Architecture

> **Status:** fully **implemented** and verified against independent test
> vectors. No cryptography is implemented in this project; it wraps the
> audited RustCrypto crates and constrains them to fixed, documented choices.

## 1. Guiding rules

1. No home-grown cryptography. Only publicly analyzed primitives from audited
   libraries.
2. Every parameter is versioned and recorded in the vault header.
3. Every key is used for exactly one purpose, separated by explicit HKDF
   `info` strings.
4. Fresh random nonces per encryption; never reused under the same key.
5. Anything the server or an attacker can modify is authenticated.

## 2. Primitives and parameters

| Purpose | Algorithm | Parameters | Rationale |
|---------|-----------|-----------|-----------|
| Password KDF | **Argon2id** v1.3 (RFC 9106) | m=64 MiB, t=3, p=4, 32-byte output, 16-byte salt | memory-hard; resists GPU & TMTO; OWASP-recommended defaults |
| Subkey derivation | **HKDF-SHA256** (RFC 5869) | no salt (IKM is already uniform) | standard domain separation |
| AEAD (default) | **ChaCha20-Poly1305** (RFC 8439) | 256-bit key, 96-bit nonce, 128-bit tag | software-friendly; no AES-NI requirement |
| AEAD (optional) | **AES-256-GCM** | 256-bit key, 96-bit nonce, 128-bit tag | hardware-accelerated via AES-NI |
| Hashing (k-anonymity index only) | **SHA-1** | — | demanded by the HIBP protocol; never used for storage/auth |
| Randomness | **OS CSPRNG** (`getrandom`) | — | BCryptGenRandom / `getrandom(2)` / `SecRandomCopyBytes` |

### Explicitly **not** used
MD5, SHA-1 for password security, plain `SHA-256(password)`, ECB, custom
ciphers, hard-coded keys, predictable/seedable RNGs, static IVs, home-made
authentication.

## 3. Key sizes and nonce discipline

- All symmetric keys: **256 bits**.
- Nonces: **96 bits**, generated fresh from the CSPRNG for every encryption.
  The VEK and nonces are **rotated on every lock**, so no (key, nonce) pair is
  ever reused.
- Authentication tags: **128 bits**.
- Argon2id salt: **128 bits**, random per vault.

## 4. Key hierarchy

```
master password
      │  Argon2id (m,t,p from header; 16-byte salt from header)
      ▼
     KEK ──HKDF("parapet/v1/keywrap")──▶  wrap key   → wraps the VEK
                                             │
     VEK (random, 256-bit)  ◀── unwrap ───────┘
      │  HKDF("parapet/v1/vault-body")
      ▼
   body key  →  encrypts the record body
```

See [`KEY_MANAGEMENT.md`](KEY_MANAGEMENT.md) for the full specification.

## 5. Versioning and agility

The vault carries a `format_version` and a `crypto_version`. The header records
the KDF and AEAD algorithm IDs and parameters, so a future implementation can:

1. recognize an obsolete suite and refuse to operate (never silently
   downgrade), and
2. migrate vaults to a new suite (re-wrap under new parameters).

`UnsupportedFormatVersion` / `UnsupportedCryptoVersion` / `UnsupportedKdf` /
`UnsupportedAead` errors make unrecognized algorithms fail loudly and closed.

## 6. Parameter bounds (DoS defense)

KDF parameters read from the (untrusted) header are bounded before any
allocation: `MAX_M_COST_KIB = 1 GiB`, `MAX_T_COST = 100`, `MAX_P_COST = 64`.
Values above these are rejected with an error before Argon2id runs.

## 7. Failure handling

All authenticated-decryption failures — wrong password, corrupted ciphertext,
modified nonce, modified tag, modified AAD — map to the single
`Error::AuthenticationFailed` variant. The error channel cannot be used as a
decryption oracle.

## 8. Verification

`crates/parapet-core/tests/test_vectors.rs` asserts byte-exact agreement with:

- Argon2id reference-implementation KAT (password `"password"`, salt
  `"somesalt"`, m=2^16, t=2, p=1).
- RFC 5869 §A.1 HKDF-SHA256 (cases 1 and 3).
- RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD (full "sunscreen" vector).
- NIST CAVS `gcmEncryptExtIV256.rsp` AES-256-GCM.
- SHA-1 of `"password"` (HIBP k-anonymity example).
