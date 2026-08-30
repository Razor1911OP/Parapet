//! Password generation, entropy math, and strength analysis.

pub mod analyzer;
pub mod breach;
pub mod entropy;
pub mod generator;
pub mod wordlist;

pub use analyzer::{
    analyze, detect_reuse, AnalysisReport, Finding, ReuseFinding, Severity, Strength,
};
pub use entropy::{passphrase_bits, random_password_bits, shannon_per_char};
pub use generator::{
    generate, passphrase, pin, GeneratorOptions, DIGITS, LOWERCASE, SYMBOLS, UPPERCASE,
};
