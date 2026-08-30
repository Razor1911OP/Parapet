# Device Binding

> Per §16–§17 of the Phase 5 directive.

## Binding modes

A vault can be in one of three binding modes:

### Portable (no device binding)

The vault file can be moved to any device and unlocked with the master
password. No platform key is used. This is the default.

**Security:** Protected against vault-file theft (AEAD + Argon2id). Not
protected against an attacker who has both the vault file and the password.

**Recovery:** Trivial — copy the vault file to any device.

### Device-bound (Level 2)

The vault key is wrapped by a platform key stored in OS secure storage
(Keychain, CNG software KSP, Linux keyring). The wrapped blob can only be
unwrapped on the same device (same OS user account).

**Security:** An attacker with the vault file but not the device cannot
unlock it, even with the password (if the platform key is not exportable).

**Recovery:** If the device is lost, the vault is unrecoverable unless the
user has a backup with a portable key or recovery material (Phase 6).

### Hardware-bound (Level 3)

The vault key is wrapped by a hardware-backed key (TPM, Secure Enclave,
Android Keystore with hardware backing). The key cannot be exported from
the hardware.

**Security:** An attacker needs both the vault file AND the physical device
(with functioning hardware) to attempt unlocking.

**Recovery:** If the hardware is lost, damaged, or reset, the vault is
unrecoverable unless recovery material exists (Phase 6).

## Recovery safety

Device binding must not create accidental permanent lockout. The architecture
requires:

1. **Recovery material:** User-generated recovery codes or backup keys
   that bypass device binding (Phase 6).
2. **Explicit user consent:** Device binding is opt-in, not default.
3. **Clear warnings:** The UI must explain that losing the device means
   losing access unless recovery material is prepared.
4. **No developer backdoor:** There is no developer-controlled master
   recovery key. Recovery is user-controlled only.

## Trade-offs

| Mode | Security | Portability | Recovery risk |
|------|----------|-------------|---------------|
| Portable | Level 1 | Full | Low (copy file) |
| Device-bound | Level 2 | Same device only | Medium (need backup) |
| Hardware-bound | Level 3 | Same hardware only | High (need recovery material) |

The user must choose explicitly. The UI must never enable device binding
silently.
