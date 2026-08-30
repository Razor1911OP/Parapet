# Device Revocation

> Per §18 of the Phase 6 directive.

## Model

```
Device A (trusted)    Device B (trusted)    Device C (trusted)
                                                │
                                          User revokes C
                                                │
                                                ▼
                                        Server marks C as revoked
                                                │
                                                ▼
                                        C's sync requests rejected
```

## What revocation does

- The server stops accepting sync requests from the revoked device.
- The revoked device's public key is added to a revocation list.
- Other devices are notified of the revocation on next sync.
- The vault's device list is updated.

## What revocation does NOT do

- **Does not erase secrets on the revoked device.** If the device has a
  local copy of the vault, it retains that copy. Revocation prevents
  future sync, not past access.
- **Does not rotate vault keys automatically.** If the revoked device
  had access to the VEK, it could theoretically decrypt objects it
  already has. Key rotation (re-wrapping the VEK under a new key) is
  a separate user-initiated action.

## Recommended post-revocation actions

1. Revoke the device (stops sync access).
2. Rotate the vault key (generates a new VEK, re-wraps under KEK).
3. Push new state to server (old objects with old VEK are superseded).
4. Optionally: re-enroll remaining devices with new sync credentials.

## Limitations (documented honestly)

- A revoked device with a local vault copy can still unlock it locally
  (with the master password). Revocation is a sync-level action, not
  a local-data-erasure action.
- If the revoked device's local copy is the only copy and the server
  data is corrupted, the revoked device's copy may be the only recovery
  path. Users should maintain backups.
- Remote wipe (erasing the vault on a revoked device) is not possible
  without the device's cooperation. This is a fundamental limitation
  of local-first architecture.
