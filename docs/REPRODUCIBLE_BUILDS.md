# Reproducible Builds

> Per §7 of the Phase 7 directive.

## Goal

```
same source + same dependency graph + same toolchain + same build config
= reproducible artifact
```

## Build environment

| Component | Version | How to verify |
|-----------|---------|---------------|
| Rust toolchain | stable-x86_64-pc-windows-gnu (1.98.0) | `rustc --version` |
| MSYS2 mingw-w64 | gcc/ld at C:\msys64\mingw64\bin | `gcc --version` |
| Node.js | v22.23.2 | `node --version` |
| npm | 12.0.2 | `npm --version` |
| Vite | 5.4.21 | `npx vite --version` |
| Tauri CLI | 2.11.4 | `npx tauri --version` |

## Procedure

```sh
# 1. Clone the repository
git clone <repo-url> parapet
cd parapet

# 2. Ensure the toolchain matches
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu

# 3. Ensure MSYS2 mingw-w64 is installed (Windows GNU only)
#    See: https://www.msys2.org/

# 4. Build with locked dependencies
cargo build --locked --release

# 5. Run tests
cargo test --locked

# 6. Build the frontend
cd frontend
npm ci
npx vite build
cd ..

# 7. Build the Tauri app
cargo tauri build
```

## Known irreproducibility factors

1. **Build timestamps:** Rust embeds build metadata that may vary.
   `strip = "symbols"` in the release profile mitigates this.
2. **Path-dependent debug info:** Debug builds embed source paths.
   Release builds strip symbols.
3. **Platform-specific linking:** Windows GNU vs MSVC produce different
   binaries. The toolchain is pinned to GNU.
4. **Tauri WebView2 runtime:** The WebView2 runtime version may differ
   between machines, but this is a runtime dependency, not a build artifact.

## Verification

To verify reproducibility:

```sh
# Build twice on the same machine
cargo build --locked --release
sha256sum target/release/parapet-cli.exe
# Clean and rebuild
cargo clean
cargo build --locked --release
sha256sum target/release/parapet-cli.exe
# Hashes should match
```

Full cross-machine reproducibility requires a reproducible build environment
(Docker, Nix). This is a future enhancement.
