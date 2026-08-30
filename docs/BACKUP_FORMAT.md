# Backup Format

> Per §21–§23 of the Phase 6 directive.

## Format

The backup format is a versioned, authenticated, encrypted file:

```
BackupFile (binary, big-endian)
├── magic               [u8; 4]   = "PRPB" (Parapet Backup)
├── format_version      u16       = 1
├── crypto_version      u16       = 1
├── kdf_id              u16       = 1 (Argon2id)
├── kdf_m_cost          u32
├── kdf_t_cost          u32
├── kdf_p_cost          u8
├── salt_len            u8        = 16
├── salt                [u8; 16]
├── aead_id             u16       = 1 (ChaCha20-Poly1305) or 2 (AES-256-GCM)
├── nonce               [u8; 12]
├── ciphertext_len      u32       (bounded by MAX_BACKUP_LEN = 64 MiB)
├── ciphertext          bytes     (encrypted vault data + 16-byte tag)
└── (no trailing data)
```

## Encryption

The backup is encrypted with a key derived from a **backup password**
(which may be the same as or different from the master password):

```
Backup Password
      ↓
Argon2id (separate salt, separate KDF parameters)
      ↓
Backup Key (256-bit)
      ↓
AEAD (ChaCha20-Poly1305 or AES-256-GCM)
      ↓
Encrypted Backup
```

The backup key is **never reused** from the vault's key hierarchy. A
separate HKDF domain-separation string (`"parapet/v1/export"`) is used
if deriving from the VEK instead of a separate password.

## Verification

A backup can be verified without importing:

1. Parse the header (magic, versions, KDF params, salt, AEAD ID).
2. Reject if any field is invalid or unsupported.
3. Attempt AEAD decryption with the backup password.
4. If decryption succeeds, the backup is valid.
5. Report: valid / invalid / wrong password / corrupted.

The verification does NOT write plaintext to disk. It only confirms
that the AEAD tag is valid.

## Differences from vault format

| Property | Vault (.ppv) | Backup (.prpb) |
|----------|-------------|----------------|
| Magic | "PRPT" | "PRPB" |
| Key source | Master password → KEK → wrap key → VEK | Backup password → backup key |
| Key hierarchy | Full (KEK, wrap key, VEK, body key) | Single key (backup key) |
| Content | Vault records | Entire vault data (including VEK wrap) |
| Purpose | Active storage | Offline backup |

## File extension

`.prpb` (Parapet Backup) — to distinguish from `.ppv` (Parapet Vault).

## Size bounds

- Maximum backup size: 64 MiB.
- The parser rejects `ciphertext_len > MAX_BACKUP_LEN` before allocation.
