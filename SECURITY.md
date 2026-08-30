# Security Policy

## Reporting a vulnerability

**Do NOT report security vulnerabilities via public GitHub issues.**

Report vulnerabilities privately to: security@parapet.example
(PGP key fingerprint: [to be added on first release])

## Response timeline

| Step | Target |
|------|--------|
| Acknowledge receipt | 48 hours |
| Initial assessment | 7 days |
| Fix or mitigation | 90 days (severity-dependent) |
| Public disclosure | After fix is released, or 90 days after report |

## Severity classification

| Severity | Definition |
|-----------|------------|
| Critical | Vault decryption without password, key leakage, RCE |
| High | Auth bypass, data corruption, downgrade attack |
| Medium | DoS, information leakage (non-secret) |
| Low | UX issues with security implications |

## Disclosure

We follow responsible disclosure. We credit reporters (if they wish).
We publish security advisories as GitHub Security Advisories and on
the project website.

## Signing key compromise

If our release signing key is compromised:
1. We will revoke the key immediately.
2. We will publish a security advisory.
3. We will re-sign all current releases with a new key.
4. Users will need to manually verify the new key.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x (current) | ✅ security fixes only |
| < 0.1 | ❌ unsupported |
