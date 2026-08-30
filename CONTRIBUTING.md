# Contributing to Parapet

## Security-first development

Parapet is a security-critical project. All contributions must follow
the security engineering principles in the Master Engineering Directive.

## Before contributing

1. Read `docs/THREAT_MODEL.md`.
2. Read `docs/CRYPTOGRAPHY.md`.
3. Read `docs/ARCHITECTURE.md`.
4. Understand the trust boundary: the Rust core is the security boundary.

## Rules

- **Never** invent cryptographic algorithms.
- **Never** add dependencies without justification.
- **Never** log secrets (passwords, keys, tokens, TOTP seeds).
- **Never** bypass the vault API.
- **Never** silently change cryptographic parameters.
- **Always** add tests for security-sensitive changes.
- **Always** document the security impact of changes.
- **Always** run the full test suite before submitting.

## Pull request process

1. Open an issue describing the change.
2. Fork the repository.
3. Create a branch from `main`.
4. Implement the change with tests.
5. Run `cargo test` — all tests must pass.
6. Update documentation.
7. Submit a pull request.
8. A maintainer will review for correctness, security, and operational safety.

## Security-sensitive changes

For changes to cryptography, key management, vault format, or sync protocol:

1. Produce an ADR (`docs/adr/ADR-NNNN-title.md`).
2. Wait for review.
3. Implement only after the ADR is approved.

## Code style

- `#![forbid(unsafe_code)]` in all crates.
- No `unwrap()` or `expect()` in production code (tests are OK).
- Explicit error handling.
- Document security boundaries.

## Testing

- Unit tests for every function.
- Integration tests for every IPC command.
- Negative tests for every parser.
- Property tests for invariants.
- Fuzzing for parsers.
