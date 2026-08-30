# Parser Attack-Surface Inventory

> Per §5 of the Master Engineering Directive: every externally controlled
> parser must be treated as hostile-input code.

## Parsers in Parapet

### P1 — Vault header parser (`vault/header.rs` `Header::parse`)

**Input:** Untrusted bytes from a file.

**Fields parsed:**
| Field | Type | Validation | Bound? |
|-------|------|------------|--------|
| magic | 4 bytes | Constant compare to `MAGIC` | ✅ |
| format_version | u16 BE | Must == `FORMAT_VERSION` (1) | ✅ |
| crypto_version | u16 BE | Must == `CRYPTO_VERSION` (1) | ✅ |
| kdf_id | u16 BE | Must == `KDF_ID_ARGON2ID` (1) | ✅ |
| m_cost_kib | u32 BE | Validated: 8 KiB ≤ m ≤ 1 GiB | ✅ |
| t_cost | u32 BE | Validated: 1 ≤ t ≤ 100 | ✅ |
| p_cost | u8 | Validated: 1 ≤ p ≤ 64, and p ≠ 0 | ✅ |
| salt_len | u8 | Must == 16 | ✅ |
| salt | 16 bytes | Fixed length, no allocation | ✅ |
| aead_id | u16 BE | Must be known AEAD ID | ✅ |

**Allocation behavior:** None. Header parsing is pure arithmetic + slice
reads. The `Reader::take` method bounds-checks every read.

**Panic risk:** None. All reads go through `Reader::take` which returns
`Err(Error::MalformedVault)` on truncation. No `.unwrap()`, no `.expect()`.

### P2 — Vault body parser (`vault/mod.rs` `open`)

**Input:** Untrusted bytes after the header.

**Fields parsed:**
| Field | Type | Validation | Bound? |
|-------|------|------------|--------|
| wrap_nonce_len | u8 | Must == 12 | ✅ |
| wrap_nonce | 12 bytes | Fixed length | ✅ |
| wrap_ct_len | u16 | Must == 48 (KEY_LEN + TAG_LEN) | ✅ |
| wrap_ct | variable | Fixed at 48 bytes | ✅ |
| body_nonce_len | u8 | Must == 12 | ✅ |
| body_nonce | 12 bytes | Fixed length | ✅ |
| body_ct_len | u32 BE | Must be ≥ TAG_LEN, ≤ MAX_BODY_CT_LEN (16 MiB) | ✅ |
| body_ct | variable | Bounded by body_ct_len, checked against remaining data | ✅ |
| trailing data | — | Rejected (`!r.is_empty()`) | ✅ |

**Allocation behavior:** The only allocation from untrusted input is
`r.take(body_ct_len)` which is bounded by `MAX_BODY_CT_LEN`. The Argon2id
allocation (m_cost) is bounded by `KdfParams::validate()`.

**Panic risk:** None.

### P3 — JSON body deserializer (`vault/records.rs` `VaultBody::from_json`)

**Input:** Decrypted plaintext bytes (only reachable after AEAD authentication).

**Parser:** `serde_json::from_slice`. This is a well-tested parser from the
serde ecosystem, not custom code.

**Validation:** The body is deserialized into a `VaultBody` struct with
strongly-typed fields. Unknown fields are ignored (forward compatibility).

**Allocation risk:** A valid (authenticated) body can contain arbitrary
numbers of records. The `records: Vec<VaultRecord>` field will allocate
proportionally. This is bounded by `MAX_BODY_CT_LEN` (16 MiB), which caps
the number of records to approximately 16 MiB / (minimum record size ~50
bytes) ≈ 335,000 records.

**Panic risk:** `serde_json` does not panic on malformed input; it returns
`Err`. The `from_json` wrapper maps any error to `Error::Internal`.

### P4 — Binary reader (`vault/format.rs` `Reader`)

**Input:** Untrusted bytes (wrapping a `&[u8]`).

**Methods:** `u8()`, `u16()`, `u32()`, `take(n)`.

**Bounds checking:** Every method uses `self.pos + n > self.buf.len()` as
the guard. Position is tracked in `usize` and cannot overflow on a 64-bit
platform (the input is already in memory; a >2^64 byte input is impossible).

**Panic risk:** None. All methods return `crate::Result`.

### P5 — Password breach module (`password/breach.rs`)

**Input:** SHA-1 hex strings and HIBP range responses (strings).

**Functions:** `k_anonymity_prefix`, `range_suffix_matches`, `occurrence_count`.

**Validation:** All functions check string length before slicing. Short
inputs return `None` or `false` — never panic.

**Panic risk:** None. The `sha1_hex` function always produces a 40-char
string; the defensive length checks are a second line of defense.

## Summary

| Parser | Untrusted input? | Allocates? | Bounded? | Panics? | Status |
|--------|------------------|------------|----------|---------|--------|
| P1 Header | yes | no | n/a | no | ✅ safe |
| P2 Body | yes | yes (body_ct) | 16 MiB | no | ✅ safe |
| P3 JSON | post-auth only | yes (records) | 16 MiB | no | ✅ safe |
| P4 Binary reader | yes | no | n/a | no | ✅ safe |
| P5 Breach | yes | no | n/a | no | ✅ safe |

**No parser in the codebase panics, allocates unboundedly, or processes
untrusted input without explicit bounds.**

## Future parsers (not yet implemented)

When implemented, these parsers must follow the same defensive pattern:

| Future parser | Phase | Concern |
|---------------|-------|---------|
| CSV import | Phase 6 | Field count, row count, string length |
| JSON import | Phase 6 | Same as P3 but pre-encryption |
| Sync protocol | Phase 6 | Version, length, integrity |
| Config file | Phase 4 | No secrets in config, length bounds |
