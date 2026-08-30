# Vault Format (version 1)

> **Status:** **implemented**. This is the exact on-disk byte layout produced
> and parsed by `parapet-core`. All integers are big-endian.

## 1. Layout

```
Offset  Size  Field
──────  ────  ────────────────────────────────────────────────
  0      4    magic = "PRPT" = 0x50 0x52 0x50 0x54
  4      2    format_version  (u16) = 1
  6      2    crypto_version  (u16) = 1
  8      2    kdf_id          (u16) = 1  (Argon2id)
 10      4    m_cost_kib      (u32)      (default 65536 = 64 MiB)
 14      4    t_cost          (u32)      (default 3)
 18      1    p_cost          (u8)       (default 4)
 19      1    salt_len        (u8)  = 16
 20     16    salt
 36      2    aead_id         (u16) = 1 (ChaCha20-Poly1305) | 2 (AES-256-GCM)
──────  ────  ── end header (38 bytes) ─────────────────────
 38      1    wrap_nonce_len  (u8)  = 12
 39     12    wrap_nonce
 51      2    wrap_ct_len     (u16) = 48
 53     48    wrap_ct         (VEK ciphertext ‖ 16-byte tag)
──────  ────  ── end wrap section (63 bytes; header+wrap = 101) ──
101      1    body_nonce_len  (u8)  = 12
102     12    body_nonce
114      4    body_ct_len     (u32)
118      N    body_ct         (body ciphertext ‖ 16-byte tag)
```

Total size for a vault with `B` bytes of body plaintext: `118 + B + 16`.

## 2. Associated-data binding

Every layer authenticates everything that affects its interpretation:

```
wrap_aad = header_raw ‖ u8(12) ‖ wrap_nonce ‖ u16(48)
wrap_ct  = AEAD(key=wrap key, nonce=wrap_nonce, aad=wrap_aad, plaintext=VEK)

wrap_section = u8(12) ‖ wrap_nonce ‖ u16(48) ‖ wrap_ct
body_aad = header_raw ‖ wrap_section
body_ct  = AEAD(key=body key, nonce=body_nonce, aad=body_aad, plaintext=body_json)
```

Consequences:

- Modifying the header (salt, KDF params, algorithm IDs) breaks **both** the
  wrap authentication and the body authentication.
- Modifying the wrap section breaks the body authentication.
- Modifying the body breaks body authentication (and body length is checked
  structurally).
- No ciphertext is ever accepted silently: every byte is either authenticated
  or structurally validated.

## 3. Body plaintext

The body is the JSON serialization of:

```json
{ "version": 1, "records": [ <record>, ... ] }
```

where a record is:

```json
{
  "id": "32-hex-char random id",
  "kind": "password" | "note",
  "name": "...",
  "username": "..." | null,
  "secret": "...",
  "url": "..." | null,
  "notes": "..." | null,
  "created_at": <unix seconds>,
  "updated_at": <unix seconds>
}
```

The JSON layer lives **inside** the authenticated ciphertext, so it is not a
security boundary — it is a serialization convenience, versioned by the body
`version` field.

## 4. Structural validation (parse-time, pre-crypto)

Rejected before any cryptographic work:

- wrong magic → `BadMagic`
- unknown `format_version` / `crypto_version` → `Unsupported*`
- unknown `kdf_id` / `aead_id` → `Unsupported*`
- bad salt length, bad nonce lengths, bad wrap length → `MalformedVault`
- truncated or trailing data → `MalformedVault`
- KDF parameters above the DoS caps → rejected

## 5. Migration and forward compatibility

A future `format_version` or `crypto_version` is rejected (never guessed), so
old binaries refuse new vaults rather than mis-parsing them. Migration is a
deliberate, explicit operation: unlock with the old suite, re-lock with the
new suite, re-versioning the file.
