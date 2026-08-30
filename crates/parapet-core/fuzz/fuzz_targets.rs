//! Fuzz targets for Parapet.
//!
//! These targets are designed for use with `cargo fuzz` (libFuzzer).
//! Each target focuses on a parser or deserialization entry point.
//!
//! To run:
//! ```sh
//! cargo install cargo-fuzz
//! cargo fuzz run vault_parser
//! cargo fuzz run record_json_parser
//! cargo fuzz run vault_byte_flip
//! ```
//!
//! The key property under fuzz: **no input, however malformed, should cause
//! a panic, crash, or secret disclosure.** All failures must be controlled
//! `Err` values.
//!
//! Note: these are no_std-compatible targets (no allocator failures expected).

#![no_main]

use libfuzzer_sys::fuzz_target;
use parapet_core::vault::Vault;

/// Fuzz target: feed arbitrary bytes to Vault::unlock.
/// Property: must never panic, regardless of input.
fuzz_target!(|data: &[u8]| {
    let _ = Vault::unlock(b"fuzz-password", data);
});

// Additional fuzz targets are defined in separate files to keep each
// target's corpus separate.
