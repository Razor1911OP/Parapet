//! Privacy-preserving breach checking (k-anonymity / HIBP range protocol).
//!
//! The HIBP "Pwned Passwords" API is queried by **k-anonymity**: the client
//! hashes the password with SHA-1, sends only the first 5 hex characters, and
//! receives every matching suffix. The plaintext password (and its full hash)
//! never leave the machine. This module implements the client-side protocol
//! and the suffix matching; the actual network fetch is a later phase.
//!
//! SHA-1 is used here **only** as the k-anonymity index demanded by the HIBP
//! protocol. It is never used to store or authenticate passwords.

use sha1::{Digest, Sha1};

/// SHA-1 (uppercase hex) of `password`, as the k-anonymity index.
pub fn sha1_hex(password: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(password);
    let digest = h.finalize();
    let mut s = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

/// The 5-character prefix sent to the breach service.
///
/// Returns `None` if the hash is unexpectedly short (defensive — a valid
/// SHA-1 hex string is always 40 chars).
pub fn k_anonymity_prefix(sha1_hex: &str) -> Option<&str> {
    if sha1_hex.len() < 5 {
        return None;
    }
    Some(&sha1_hex[..5])
}

/// Whether the full hash matches the HIBP range response, which is lines of
/// the form `SUFFIX:COUNT` (SUFFIX = the remaining 35 hex characters).
///
/// Returns `false` if the hash is too short for the suffix.
pub fn range_suffix_matches(sha1_hex: &str, range_response: &str) -> bool {
    if sha1_hex.len() < 6 {
        return false;
    }
    let suffix = &sha1_hex[5..];
    range_response.lines().any(|line| {
        line.split(':')
            .next()
            .unwrap_or("")
            .eq_ignore_ascii_case(suffix)
    })
}

/// Occurrence count for the hash in the range response (0 if absent).
pub fn occurrence_count(sha1_hex: &str, range_response: &str) -> u64 {
    if sha1_hex.len() < 6 {
        return 0;
    }
    let suffix = &sha1_hex[5..];
    for line in range_response.lines() {
        let mut it = line.split(':');
        let code = it.next().unwrap_or("");
        if code.eq_ignore_ascii_case(suffix) {
            return it
                .next()
                .and_then(|c| c.trim().parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}
