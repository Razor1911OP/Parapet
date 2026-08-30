//! Entropy calculations.
//!
//! Entropy here is *upper-bound* entropy: the bits of randomness a password
//! would contain if it were drawn uniformly at random from the stated
//! alphabet. Real, human-chosen passwords are usually far weaker than this,
//! which is why the analyzer applies penalties on top (see `analyzer.rs`).

/// Bits of entropy for a uniformly random password of `length` characters
/// drawn from a `pool_size`-character alphabet: `length * log2(pool_size)`.
pub fn random_password_bits(length: usize, pool_size: usize) -> f64 {
    if pool_size <= 1 {
        return 0.0;
    }
    length as f64 * (pool_size as f64).log2()
}

/// Bits of entropy for a passphrase of `word_count` words drawn uniformly
/// from a `wordlist_len`-word list: `word_count * log2(wordlist_len)`.
pub fn passphrase_bits(word_count: usize, wordlist_len: usize) -> f64 {
    if wordlist_len <= 1 {
        return 0.0;
    }
    word_count as f64 * (wordlist_len as f64).log2()
}

/// Shannon entropy per character of the observed distribution:
/// `-Σ pᵢ log2 pᵢ`. This is a *distributional* measure of character
/// diversity, not a guessing-resistance estimate.
pub fn shannon_per_char(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}
