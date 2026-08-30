# Recovery Threat Model

> Per §27 of the Phase 6 directive.

## Scenarios

### Lost device

| Question | Answer |
|----------|--------|
| Can the user recover? | **Yes** — if they have their recovery key or another trusted device. |
| What is needed? | Recovery key + new device + master password (or recovery passphrase). |
| Without recovery key? | **No** — the vault is unrecoverable by design. |

### Stolen device

| Question | Answer |
|----------|--------|
| Can the attacker recover? | **No** — the vault is encrypted; the attacker needs the master password. |
| Should the user do? | Revoke the device, rotate vault key, change master password. |
| If device has biometric unlock? | Biometrics authorize the hardware key, not the vault. The master password is still required for the vault. |

### Lost recovery key

| Question | Answer |
|----------|--------|
| What happens? | Recovery via Model 1 is unavailable. |
| Can the user still access the vault? | **Yes** — if they know the master password. |
| Should the user do? | Generate a new recovery key (requires vault unlock with master password). |
| If both password and recovery key are lost? | **Data is unrecoverable.** By design. No developer backdoor. |

### Stolen recovery key

| Question | Answer |
|----------|--------|
| Can the attacker access the vault? | **Only if they also have the vault file or sync access.** The recovery key alone is insufficient — it wraps the VEK, but the attacker needs the encrypted vault data. |
| Should the user do? | Rotate the vault key (generates a new VEK), generate new recovery key. |
| If recovery package (encrypted) is stolen? | Useless without the recovery passphrase. |

### Compromised synchronization server

| Question | Answer |
|----------|--------|
| Can recovery still function? | **Yes** — recovery is a client-side operation. The server is not involved. |
| Can the server use recovery data? | **No** — recovery material is never sent to the server. |

### Developer compromise

| Question | Answer |
|----------|--------|
| Can developers recover user vaults? | **No.** There is no developer-controlled recovery key, escrow, or override. |
| Can developers access vault plaintext? | **No.** The server stores only ciphertext. Developers have no access to user keys. |

### Corrupted backup

| Question | Answer |
|----------|--------|
| Can the user recover? | **No** — if the backup is corrupted (AEAD tag fails), it cannot be restored. |
| Detection? | Backup verification detects corruption before restore attempt. |
| Prevention? | Maintain multiple backups. Verify backups regularly. |
