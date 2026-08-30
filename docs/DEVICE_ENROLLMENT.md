# Device Enrollment

> Per §16, §17 of the Phase 6 directive.

## Model

```
Existing Trusted Device (unlocked vault)
        │
        ▼
  Generate Enrollment Artifact
  (contains: vault_id, wrapped VEK, sync auth key, device credential seed)
        │
        ▼
  Transfer to New Device
  (via QR code, local network, or file)
        │
        ▼
  New Device Imports Artifact
  + User enters master password
        │
        ▼
  New Device Registers with Server
  (using device credential)
        │
        ▼
  New Device Can Sync
```

## Enrollment artifact

The enrollment artifact is an encrypted blob containing:
- `vault_id`: identifies the vault.
- `wrapped_vek`: the VEK wrapped under a key derived from the master password.
- `sync_auth_key`: the sync authentication key (HKDF from VEK).
- `device_key_seed`: seed for generating the new device's Ed25519 key pair.
- `server_url`: where to sync.
- `crypto_version`: for migration compatibility.

The artifact is encrypted with a key derived from a one-time enrollment
code (displayed on the trusted device). The enrollment code is:
- 32 bytes from the OS CSPRNG.
- Displayed as a human-readable code (e.g., 24 words from a wordlist).
- Used only once.
- Never sent to the server.

## Device identity

Each device has:
- `device_id`: 128-bit random, generated at enrollment.
- `device_key`: Ed25519 key pair, generated from the device key seed.
- `device_name`: human-readable, set by the user (e.g., "Alice's laptop").

The device key is used to authenticate sync requests. The server verifies
the device's public key against its registered list.

## Separation from vault keys

- Device keys (Ed25519) are **separate** from vault keys (symmetric).
- Device keys authenticate the device to the server.
- Vault keys encrypt/decrypt vault contents.
- A revoked device key prevents sync access but does not erase the vault
  on that device (the device may still have a local copy).

## Authorization

Enrollment requires:
1. An existing unlocked trusted device.
2. The master password (re-entered for confirmation).
3. The one-time enrollment code.

Possession of an email address or login session is NOT sufficient for
vault enrollment. The enrollment artifact + master password are both required.
