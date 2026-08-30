//! Embedded wordlists.

/// The EFF "large" diceware wordlist (7776 words), one per line, sorted.
pub static EFF_LARGE: &str = include_str!("../../data/eff_large.txt");

/// A local subset of the most common breached passwords (offline checks only).
pub static COMMON_PASSWORDS: &str = include_str!("../../data/common_passwords.txt");

/// The EFF wordlist as a vector of words.
pub fn eff_words() -> Vec<&'static str> {
    EFF_LARGE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The common-password list as a vector.
pub fn common_passwords() -> Vec<&'static str> {
    COMMON_PASSWORDS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}
