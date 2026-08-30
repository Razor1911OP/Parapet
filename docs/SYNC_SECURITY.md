# Sync Security

> Per §3, §11, §12, §37, §38 of the Phase 6 directive.

## Security objectives

| Property | How achieved | Limitation |
|----------|-------------|------------|
| Confidentiality | Vault encrypted client-side (AEAD). Server sees only ciphertext. | Server sees metadata (sizes, counts, timing). |
| Integrity | AEAD tag on every sync object. Modification detected. | Server can delete (availability). |
| Authenticity | Sync auth key (HKDF from VEK) authenticates checkpoints and objects. | Device auth is separate (device keys, not vault keys). |
| Freshness | Monotonic version counters + client-side checkpoint. | Server can withhold (availability). Full rollback protection requires server-side monotonic version. |
| Availability | **Not guaranteed.** A malicious server can delete or withhold data. | Documented. Users should maintain local backups. |

## Server compromise model

An attacker controlling the server can:
- Read all stored ciphertext → **cannot decrypt** (no vault keys on server).
- Modify ciphertext → **detected** by AEAD authentication.
- Delete objects → **detected** by checkpoint comparison; availability loss.
- Replay old objects → **detected** by version counters.
- Return stale state → **detected** by checkpoint comparison.
- Block sync → **availability attack**; offline vault still works.
- Observe metadata → **documented** in SYNC_PRIVACY.md.

The client must:
- Authenticate integrity on every received object.
- Reject invalid ciphertext (fail closed).
- Detect inconsistent state via checkpoint.
- Never send plaintext or keys to the server.

## Authentication vs. encryption

- **Account authentication:** device-specific credential (Ed25519 key pair).
  Not derived from master password.
- **Vault cryptographic authorization:** sync auth key (HKDF from VEK).
  Proves the device has access to the vault.
- A compromised account session does NOT yield vault plaintext.
- A compromised device key does NOT yield vault keys.

## Key rotation

| Key | Rotation trigger | Method |
|-----|-----------------|--------|
| VEK | Every lock/save | New random VEK, re-wrap under KEK |
| Sync auth key | With VEK rotation | Derived from new VEK via HKDF |
| Device key | Compromise or revocation | Generate new key pair, re-enroll device |
| Recovery key | User-initiated | Generate new recovery material, re-wrap VEK |
| Crypto suite | Algorithm deprecation | Migration: new objects use new suite; old objects re-encrypted |

Key wrapping (not re-encryption of all data) is used where safe: the VEK
is re-wrapped, but historical sync objects are not re-encrypted unless a
crypto suite migration requires it.

## Network security

- TLS 1.2+ for transport (standard HTTPS).
- No custom TLS layer.
- Transport encryption ≠ vault encryption. Even if TLS is compromised,
  vault ciphertext remains protected by AEAD.
- Certificate validation must never be disabled.
