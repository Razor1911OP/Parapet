# Release Key Management

> Per §9 of the Phase 7 directive.

## Key generation

Release signing keys are generated using platform-specific tools:

| Platform | Key type | Generation |
|----------|----------|------------|
| Windows | Code signing certificate | From a trusted CA (e.g., DigiCert, Sectigo) |
| macOS | Developer ID Application certificate | Apple Developer Program |
| Linux | GPG key | `gpg --gen-key` (4096-bit RSA) |
| Android | Keystore | `keytool -genkey` (RSA 4096) |
| Tauri updates | Ed25519 keypair | `tauri signer generate` |

## Key storage

- **Never** in source control.
- **Never** in CI logs.
- **Never** in build artifacts.
- **Never** in environment variables in plaintext.
- Store in a hardware security module (HSM) or a dedicated, access-controlled
  signing machine.
- Use GitHub Actions secrets for CI-based signing (encrypted at rest).

## Authorized operators

- Only designated release managers may access signing keys.
- Key access is logged and auditable.
- Two-person authorization for production releases.

## Key rotation

- Rotate signing keys annually or after a compromise.
- Old keys are revoked but retained for verifying historical releases.
- Key rotation requires a release with both old and new signatures.

## Compromise procedure

If a signing key is compromised:

1. **Immediately** revoke the key with the CA/provider.
2. Publish a security advisory.
3. Generate a new key.
4. Re-sign all current release artifacts.
5. Notify users to update.
6. Investigate the scope of the compromise.

## Emergency release process

1. Designated release manager initiates emergency release.
2. Two-person authorization required.
3. Fast-track CI (skip non-security tests if necessary).
4. Sign with production key.
5. Publish immediately with security advisory.
