# Security Invariants (SI-001 through SI-015)

> Per §16 of the Master Engineering Directive.
> Each invariant has a corresponding automated test in
> `tests/security_invariants.rs` unless marked as compile-time or review-only.

## SI-001: Plaintext vault data is never intentionally persisted.

The `seal()` function encrypts the body with AEAD before returning bytes.
The serialized vault file contains only: header (public metadata) + wrap
section (encrypted VEK) + body section (encrypted records). No plaintext
record, password, or key appears in the output.

**Test:** `invariant_1_no_plaintext_in_serialized_vault`
**Method:** Adds records with known secrets, serializes, searches the byte
stream for the plaintext. All searches must fail.

## SI-002: Master passwords are never logged.

The core library has no `println!`/`eprintln!`/`log` calls. The password is
passed as `&[u8]` and consumed by Argon2id's `hash_password_into`; no copy
is retained in any struct field.

**Verification:** `grep -rn 'println!\|eprintln!\|dbg!\|log::' crates/parapet-core/src/`
returns zero matches.

## SI-003: Encryption keys never appear in normal logs.

Key types (`Key32`, `Zeroizing<[u8;32]>`) do not implement `Display` or
`Debug` with key content. The `Vault` struct does not implement `Debug`.
`VaultRecord::Debug` redacts `secret` and `notes`.

**Test:** `invariant_record_debug_redacts_secret`
**Verification:** `Vault` has no `Debug` impl (compile-time).

## SI-004: Wrong keys never return plaintext.

AEAD decryption with a wrong key fails the Poly1305/GCM tag verification.
The `decrypt` function returns `Error::AuthenticationFailed` and does not
return any plaintext buffer.

**Test:** `wrong_password_is_authentication_failed` in `negative_tamper.rs`

## SI-005: Modified ciphertext fails authentication.

AEAD binds the ciphertext, nonce, and AAD. Any single-bit modification
causes tag verification failure.

**Test:** `every_single_byte_flip_is_rejected` in `negative_tamper.rs`
(flip every byte), `invariant_4_every_encrypted_object_authenticated`
(flip body region).

## SI-006: Unsupported crypto versions are rejected.

`format_version`, `crypto_version`, `kdf_id`, and `aead_id` are checked
against known values. Unknown values return specific error variants
(`UnsupportedFormatVersion`, `UnsupportedCryptoVersion`, `UnsupportedKdf`,
`UnsupportedAead`).

**Test:** `bad_format_version_is_rejected`, `bad_crypto_version_is_rejected`,
`bad_aead_id_is_rejected` in `negative_tamper.rs`.

## SI-007: Cryptographic downgrade is rejected.

The header records the AEAD algorithm and KDF parameters. There is no
"fallback" or "compatibility mode" — unsupported values are hard rejected.
The AAD binds the header to the ciphertext, so swapping the AEAD ID in a
forged header causes authentication failure.

**Test:** `invariant_7_downgrade_rejected`, `cross_aead_compatibility` in
`deterministic_vectors.rs`.

## SI-008: Locked vaults cannot expose secrets.

`Vault::lock(self)` consumes the vault by value. After locking, the vault
no longer exists — there is no way to call `records()` or `get()` on it.
The `Drop` implementation zeroizes all plaintext secrets in the body.

**Test:** Compile-time (the type system enforces this; `lock` takes `self`).

## SI-009: External parser input cannot trigger normal-input panic.

All parsers (header, body, binary reader) return `Result` on malformed
input. No `.unwrap()` or `.expect()` in parser code. Arbitrary byte inputs
are tested with `std::panic::catch_unwind`.

**Test:** `invariant_si009_no_panic_on_arbitrary_input`

## SI-010: Resource limits are enforced before allocation/execution.

KDF parameters (`m_cost`, `t_cost`, `p_cost`) are validated against minimum
and maximum bounds before Argon2id is invoked. Body ciphertext length is
bounded by `MAX_BODY_CT_LEN` (16 MiB) before allocation.

**Test:** `invariant_si010_resource_limits_enforced`,
`invariant_weak_kdf_params_rejected`, `invariant_max_body_ct_len_enforced`

## SI-011: Nonces are never reused under the same key.

Nonces are generated fresh from the OS CSPRNG for every encryption call.
The VEK is rotated on every `lock()`, so the body key changes each save,
making nonce reuse across saves impossible. A 96-bit nonce gives a collision
probability of < 2^-48 per 2^24 encryptions.

**Test:** `invariant_si011_nonce_non_reuse` (200 encryptions, all distinct),
`invariant_5_nonce_non_reuse_across_locks` (10 lock cycles, all distinct),
`prop_nonce_uniqueness_repeated_encrypt` (100 encryptions, all distinct).

## SI-012: Recovery does not create a hidden developer backdoor.

There is no hardcoded key, recovery seed, or master password in the codebase.
The only static bytes are the public magic `PRPT` (non-secret). The VEK is
generated from the OS CSPRNG. The KEK is derived from the user's password
via Argon2id. No developer-controlled recovery path exists.

**Test:** `invariant_si012_no_hardcoded_backdoor_key` (functional proof:
same password produces different vaults due to random salt + VEK).

## SI-013: Remote synchronization services never require plaintext vault contents.

The core library has no networking code. No HTTP client, no TCP, no sync.
The dependency tree confirms no networking crates. This invariant will
become active when sync is implemented (Phase 6), at which point it will
be enforced by the zero-knowledge protocol design.

**Test:** `invariant_si013_no_network_code`

## SI-014: Security-sensitive failures fail closed.

Every error path returns `Err`. There is no fallback, default, or empty-
vault response to a decryption failure, unknown algorithm, or malformed input.

**Test:** `invariant_si014_fail_closed`

## SI-015: Security-critical operations are auditable through tests.

The test suite covers: known-answer tests (RFC compliance), round-trip tests,
negative/tamper tests, security invariants, deterministic format vectors, and
property-based tests. Every security-sensitive operation has at least one test.

**Test:** `invariant_si015_test_coverage_exists` (meta-invariant:
verifies the test suite exists and covers all categories).
