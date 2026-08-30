# Attestation Model

> Per §12 of the Phase 5 directive.

## Principle

Attestation is **evidence**, not magic proof. An attestation certificate
chain asserts that a key has certain properties (hardware-backed,
non-exportable, user-auth-bound). But the assertion is only as trustworthy
as the chain's root of trust and the verifier's assumptions.

## Current status

Attestation is reported as `Unsupported` or `Unknown` by all providers.
No provider currently implements attestation retrieval. This is honest —
we do not claim attestation support we have not built and verified.

## Future implementation

When implemented, attestation will:

1. **Retrieve** the attestation certificate chain from the platform
   (TPM attestation, Android Keystore attestation, Apple attestation).
2. **Verify** the chain against a known root of trust (manufacturer CA).
3. **Extract** the key properties being asserted.
4. **Report** the attestation result with explicit trust-anchor assumptions.
5. **Never upload** attestation material to a remote service unless
   explicitly required by a documented sync protocol.

## Trust anchors

| Platform | Root of trust | Verification |
|----------|---------------|-------------|
| Windows TPM | TPM manufacturer CA | Verify EK certificate chain |
| Android Keystore | Google Hardware Attestation CA | Verify against Google's root |
| Apple Secure Enclave | Apple CA | Verify against Apple's root |

## What attestation does NOT prove

- It does not prove the device is "secure" in general.
- It does not prove the user is the legitimate owner.
- It does not prove no malware is present.
- It does not prove the key has never been compromised.

It proves: **at the time of attestation, the platform asserted that a key
with these properties exists in this hardware.**

## Privacy

Attestation can reveal device identity. The architecture:

- Never uploads attestation material without explicit user consent.
- Stores attestation results locally only.
- Does not use attestation for tracking or fingerprinting.
