# Threat Model

> **Status:** this document describes the **implemented** local vault and CLI.
> Sync/hardware sections are labeled "planned" and describe intent only.

## 1. Assets

| Asset | Sensitivity | Notes |
|-------|-------------|-------|
| Master password | highest | never stored; only used transiently to derive keys |
| Vault encryption key (VEK) | highest | random per vault; wrapped by the KEK |
| Key-encryption key (KEK) | highest | derived from master password; never stored |
| Vault contents (passwords, notes, usernames, URLs) | high | encrypted in the vault body |
| Metadata (record names, counts) | medium | inside the encrypted body; *not* stored in the clear |
| KDF parameters / salt / algorithm IDs (header) | low | public by design; integrity-protected via AAD |

## 2. Attacker model

The primary attacker — the one the design explicitly defends against — is a
**database thief**: someone who obtains the vault file (and nothing else).

| Attacker | Capabilities (assumed) | Defended? | Mitigation |
|----------|------------------------|-----------|------------|
| Database thief | reads the vault file, backups, sync copies | ✅ yes | Argon2id + AEAD; possession reveals nothing |
| Passive network observer | sees ciphertext in transit | ✅ yes (sync, planned) | client-side encryption before upload |
| Local unprivileged attacker | reads files, runs processes | partially | file perms (planned); AEAD on disk |
| Malware on the device | reads process memory, keystrokes, clipboard | ❌ no | **out of scope** — documented honestly |
| Compromised OS / hypervisor | arbitrary memory access | ❌ no | **out of scope** |
| Physical attacker (evil-maid) | hardware access, keyloggers | ❌ no (except via HW keys, planned) | **out of scope** |
| Supply-chain attacker | tampers with a dependency | partially | pinning, lockfile, SBOM, audit (planned) |

**Key honesty point:** Parapet protects the vault against theft of the vault
*file*. It does **not** protect secrets from malware that can read the process
memory or the clipboard while the vault is unlocked. No software-only password
manager can, and Parapet does not claim otherwise.

## 3. Threat taxonomy

For each threat: **what is protected, from whom, under what assumptions, by
what mechanism, and what remains vulnerable.**

### T1 — Stolen vault file
- **Protected:** all vault contents and metadata.
- **From:** anyone who obtains the file without the master password.
- **Assumptions:** Argon2id/HKDF/AEAD remain unbroken; master password ≥ ~70 bits.
- **Mechanism:** Argon2id (memory-hard) → KEK → wrap key → VEK → body key → AEAD.
- **Remaining:** brute-force/guessing is bounded only by password entropy and
  KDF cost; a *weak* master password can be cracked regardless of the crypto.

### T2 — Tampered vault file (integrity)
- **Protected:** integrity of header, key blob, and records.
- **Mechanism:** every layer is authenticated and the header is bound as AAD.
- **Tested:** every single-byte flip, truncation, trailing data, and version/
  algorithm spoofing is rejected (`tests/negative_tamper.rs`).

### T3 — Decryption oracle
- **Threat:** an attacker distinguishes "wrong password" from "corrupted data"
  to learn information.
- **Mechanism:** all authentication failures collapse to one error variant.
- **Tested:** `wrong_password_and_tamper_are_indistinguishable`.

### T4 — Resource-exhaustion DoS (malicious header)
- **Threat:** a crafted header with a huge `m_cost`/`t_cost` forces a
  multi-gigabyte allocation or unbounded KDF time on unlock.
- **Mechanism:** KDF parameters are bounded (`MAX_M_COST_KIB`, `MAX_T_COST`,
  `MAX_P_COST`) and rejected before any allocation.
- **Discovered while testing:** an early test flipping a header byte triggered a
  17 GB allocation; the caps were added in response.

### T5 — Plaintext memory/crash-dump exposure
- **Mechanism:** key material wrapped in `Zeroizing` (erased on drop); decrypted
  plaintext buffers are zeroized after parsing.
- **Remaining:** Rust `String`/`Vec` temporaries are *not* guaranteed zeroized;
  the in-memory `VaultBody` (record strings) lives until the vault is dropped.
  This is a documented, honest limitation.

### T6 — Clipboard exposure (planned)
- **Mechanism (planned):** auto-clear after a configurable timeout; no clipboard
  logging. The current CLI prints secrets only on explicit `get`.

## 4. Out of scope (documented, not "hidden" risks)

- Malware with same-user privileges (keyloggers, memory scanners, clipboard
  readers).
- Compromised operating system or hypervisor.
- Physical/keyboard observation ("shoulder surfing").
- Attacks that recover the master password through social engineering or
  phishing.

## 5. Residual risk summary

The dominant residual risk is **master-password entropy**: a weak or reused
master password is the single most likely way a real vault is compromised. The
analyzer and passphrase generator exist specifically to push users toward
high-entropy master passwords.
