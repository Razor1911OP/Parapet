//! Cryptographically secure password / passphrase / PIN generator.
//!
//! All output is produced by sampling the OS CSPRNG with **rejection
//! sampling**, which avoids the modulo bias that naive `random() % n`
//! introduces when `n` does not divide the byte range evenly.

use crate::crypto::random;
use crate::error::Error;

/// Lowercase alphabet.
pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
/// Uppercase alphabet.
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Decimal digits.
pub const DIGITS: &str = "0123456789";
/// Default symbol set (avoids quotes/backslash, which are awkward to type).
pub const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/";

/// Options for random-password generation.
#[derive(Debug, Clone)]
pub struct GeneratorOptions {
    /// Number of characters.
    pub length: usize,
    /// Include uppercase.
    pub uppercase: bool,
    /// Include lowercase.
    pub lowercase: bool,
    /// Include digits.
    pub digits: bool,
    /// Include symbols.
    pub symbols: bool,
    /// Characters to exclude from the pool.
    pub exclude: String,
    /// Symbol set to use when `symbols` is enabled.
    pub symbol_set: String,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude: String::new(),
            symbol_set: SYMBOLS.to_string(),
        }
    }
}

impl GeneratorOptions {
    /// The effective character pool, in byte order.
    pub fn pool(&self) -> Vec<u8> {
        let mut s = String::new();
        if self.lowercase {
            s.push_str(LOWERCASE);
        }
        if self.uppercase {
            s.push_str(UPPERCASE);
        }
        if self.digits {
            s.push_str(DIGITS);
        }
        if self.symbols {
            s.push_str(&self.symbol_set);
        }
        s.bytes()
            .filter(|b| !self.exclude.as_bytes().contains(b))
            .collect()
    }

    /// Upper-bound entropy (bits) of a generated password.
    pub fn entropy_bits(&self) -> f64 {
        crate::password::entropy::random_password_bits(self.length, self.pool().len())
    }
}

/// Generate a uniformly random password.
pub fn generate(opts: &GeneratorOptions) -> crate::Result<String> {
    let pool = opts.pool();
    if pool.is_empty() {
        return Err(Error::InvalidParameter("character pool is empty"));
    }
    let mut out = String::with_capacity(opts.length);
    for _ in 0..opts.length {
        out.push(pool[uniform_index(pool.len())?] as char);
    }
    Ok(out)
}

/// Generate a passphrase by drawing `word_count` words uniformly from
/// `wordlist` and joining them with `separator`.
pub fn passphrase(word_count: usize, separator: &str, wordlist: &[&str]) -> crate::Result<String> {
    if wordlist.is_empty() {
        return Err(Error::InvalidParameter("wordlist is empty"));
    }
    let mut words = Vec::with_capacity(word_count);
    for _ in 0..word_count {
        words.push(wordlist[uniform_index(wordlist.len())?]);
    }
    Ok(words.join(separator))
}

/// Generate a numeric PIN of `length` digits.
pub fn pin(length: usize) -> crate::Result<String> {
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        out.push((b'0' + uniform_index(10)? as u8) as char);
    }
    Ok(out)
}

/// Uniformly sample an index in `[0, n)` using rejection sampling over a
/// full `u64`, which is unbiased for any `n` (not just `n <= 256`).
fn uniform_index(n: usize) -> crate::Result<usize> {
    if n == 0 {
        return Err(Error::InvalidParameter("range is empty"));
    }
    let n = n as u64;
    // Largest multiple of n that fits in a u64: reject values at or above it
    // so every residue class is equally likely (no modulo bias).
    let threshold = u64::MAX - (u64::MAX % n);
    let mut buf = [0u8; 8];
    loop {
        random::fill(&mut buf)?;
        let val = u64::from_le_bytes(buf);
        if val < threshold {
            return Ok((val % n) as usize);
        }
    }
}
