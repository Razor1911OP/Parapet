# Parapet Engineering Rules

## Repository indexing

Never recursively index generated/build artifacts.

Exclude:

- target/
- node_modules/
- dist/
- build/
- coverage/
- fuzz/corpus/
- fuzz/artifacts/
- .git/
- IDE metadata
- logs
- temporary files

## Source of truth

Prioritize:

1. Rust source
2. Cargo.toml
3. Cargo.lock
4. rust-toolchain.toml
5. Tauri configuration
6. frontend source
7. security documentation
8. tests

## Security

Never weaken cryptographic boundaries for convenience.

Do not move security-critical logic into TypeScript.

Do not expose raw encryption keys through IPC.

Do not change vault format without migration analysis.

## Repository exploration

Do not ingest the entire repository into context.

Start with a repository manifest.

Use targeted file inspection.

Trace dependencies before reading unrelated crates.

## Build

Rust Edition: 2021.

Do not migrate to Rust Edition 2024 unless explicitly instructed.

## Validation

Before reporting completion:

- run relevant tests
- run formatting
- run Clippy where configured
- verify the affected application path
- report untested areas honestly