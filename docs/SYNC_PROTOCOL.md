# Sync Protocol

> Per §5, §7, §9, §10, §13, §14, §39 of the Phase 6 directive.
>
> **Status:** Protocol defined. Implementation in `crates/sync-core`.

## 1. Overview

The sync protocol is a client-side cryptographic protocol. The server is
untrusted infrastructure that stores and relays ciphertext. The server
cannot read vault contents, cannot forge valid updates, and cannot replay
old state without detection (within the threat model).

## 2. Extended key hierarchy

The existing key hierarchy is extended with domain-separated subkeys:

```
Master Password
      ↓
Argon2id
      ↓
KEK (key-encryption key)
      ↓
HKDF("parapet/v1/keywrap")  →  wrap key  (wraps VEK)
      ↓
VEK (vault-encryption key)
      ↓
HKDF("parapet/v1/vault-body")  →  body key  (encrypts records)
HKDF("parapet/v1/sync-auth")   →  sync auth key  (authenticates sync objects)
HKDF("parapet/v1/export")      →  export key  (encrypts exports/backups)
HKDF("parapet/v1/recovery")    →  recovery key material
```

Each subkey has:
- Explicit derivation context (HKDF `info` string)
- Version (`v1` in the info string)
- Documented lifecycle (derived on demand, zeroized after use)
- Rotation strategy (VEK rotates per-save; sync auth key rotates with VEK)

## 3. Sync object format

Every sync object is a self-contained authenticated encrypted blob:

```
SyncObject (binary, big-endian)
├── format_version      u16     (1)
├── crypto_version      u16     (1)
├── vault_id            [u8; 16]  (random, generated at vault creation)
├── object_id           [u8; 16]  (random, per-record)
├── object_version      u64     (monotonic, per-object)
├── object_type         u8      (0 = record, 1 = tombstone, 2 = vault-meta)
├── aead_id             u16     (1 = ChaCha20-Poly1305, 2 = AES-256-GCM)
├── nonce               [u8; 12]
├── ciphertext_len      u32     (bounded by MAX_SYNC_OBJECT_LEN = 1 MiB)
├── ciphertext          bytes   (encrypted payload + 16-byte tag)
└── (no trailing data allowed)
```

### Authenticated associated data (AAD)

The AAD for each sync object is the entire header (all fields before
`ciphertext`). This binds the vault ID, object ID, version, and type to
the ciphertext — any modification is detected.

### Encrypted payload

For `object_type = 0` (record), the plaintext is the JSON serialization
of the `VaultRecord` (same format as the local vault body).

For `object_type = 1` (tombstone), the plaintext is empty — the tombstone
is just a deletion marker with a version number.

For `object_type = 2` (vault-meta), the plaintext is JSON containing
vault-level metadata (e.g., KDF parameters for migration).

## 4. Object identity

- `vault_id`: 128-bit random, generated at vault creation, stable for life.
- `object_id`: 128-bit random, generated per-record, stable across sync.
- Identity survives: synchronization, export/import, migration, device changes.
- Identity is NOT derived from: filename, array position, database row, UI order.

## 5. Versioning

- `object_version`: u64, monotonic per-object.
- Starts at 1, incremented on every modification.
- Set by the client, not the server.
- The server MUST NOT modify version numbers.
- Concurrent updates from different devices are detected by comparing
  versions (see §6).

## 6. Conflict resolution

When two devices upload different versions of the same object:

```
Device A: object_id=X, version=8
Device B: object_id=X, version=9
```

### Detection

The client tracks the last-known version of each object. When pulling
from the server, if the server's version is higher than the client's
last-known version but the client has local changes, a conflict is detected.

### Resolution

- **Same version, different ciphertext:** Conflict → explicit user resolution.
- **Different versions:** Higher version wins (monotonic ordering).
- **Deletion vs. modification:** Deletion (tombstone) with higher version
  wins. If the tombstone version is lower than a concurrent modification,
  the modification wins (deletion was stale).
- **No silent "last write wins":** The user is notified of conflicts and
  can choose: keep A, keep B, or merge (for non-secret fields).

### Secret fields

For `secret` and `notes` fields: explicit user choice only. No silent merge.
For `name`, `username`, `url`: deterministic merge (last-modified wins).

## 7. Deletion model

- Deletion is explicit: a tombstone object (type=1) is uploaded.
- A tombstone has the same `object_id` and a higher `object_version`.
- Missing objects are NOT treated as deleted — only tombstones are.
- Tombstones are retained for a configurable period (default: 90 days).
- After retention, tombstones can be pruned (by the client, not the server).
- A device that was offline during deletion will see the tombstone on
  reconnection and remove the local copy.

## 8. Replay / rollback defense

### Client-side checkpoint

Each client maintains a local `SyncCheckpoint`:

```
SyncCheckpoint
├── vault_id           [u8; 16]
├── highest_version    u64     (highest object_version seen across all objects)
├── object_count       u32     (number of active objects, excluding tombstones)
├── checkpoint_version u64     (incremented on every successful sync)
└── checkpoint_hmac    [u8; 32] (HMAC-SHA256 of the above using sync auth key)
```

### Detection

- If the server returns objects with versions lower than the checkpoint's
  `highest_version`, the client detects a potential rollback.
- If the server returns fewer objects than expected (missing active objects),
  the client flags a potential deletion attack.
- The checkpoint is authenticated with the sync auth key, so the server
  cannot forge a valid checkpoint.

### Limitations

- A server can always withhold data (availability attack). This is documented.
- If a device was offline and the server rolled back, the device's local
  checkpoint may be higher than the server's state. The client should warn
  the user and offer to push local state.
- Full rollback protection requires the server to maintain a monotonic
  server-side version, which the client can verify. This is a future
  enhancement.

## 9. Wire protocol (HTTP)

### POST /vault/sync

Request (authenticated with device token):
```json
{
  "vault_id": "hex",
  "checkpoint": { ... },
  "push_objects": [ SyncObject, ... ],
  "pull_since_version": u64
}
```

Response:
```json
{
  "server_checkpoint": { ... },
  "pulled_objects": [ SyncObject, ... ],
  "conflicts": [ { "object_id": "hex", "client_version": u64, "server_version": u64 } ],
  "deleted_object_ids": [ "hex", ... ]
}
```

### GET /vault/state

Returns the server's current checkpoint for this vault (without object data).

### POST /device/register

Enrolls a new device using an enrollment artifact from an existing device.

### POST /device/revoke

Revokes a device's sync authorization.

## 10. Server constraints

The server:
- Stores objects as opaque blobs (ciphertext).
- Cannot read object contents (encrypted client-side).
- Cannot forge objects (AEAD authentication).
- Cannot replay objects (version + checkpoint detection).
- Can withhold objects (availability attack — documented).
- Can delete objects (availability attack — documented).
- Learns: vault_id, object sizes, object counts, timestamps, device IDs.

## 11. Object size bounds

- Maximum sync object size: 1 MiB (ciphertext + overhead).
- Objects exceeding this are chunked (future format version).
- The parser rejects `ciphertext_len > MAX_SYNC_OBJECT_LEN` before allocation.

## 12. Cryptographic migration

- `format_version` and `crypto_version` are in every sync object.
- A migration creates new objects with a higher `crypto_version`.
- Old objects with lower `crypto_version` are recognized but flagged for
  migration.
- The client can re-encrypt objects with the new suite incrementally.
- Silent downgrade is rejected (lower `crypto_version` than the checkpoint
  is rejected).
