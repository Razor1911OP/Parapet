//! `parapet generate` — cryptographically secure secrets.

use clap::{Args, Subcommand};

use parapet_core::password::{entropy, generator, wordlist};

#[derive(Args)]
pub struct GenerateArgs {
    #[command(subcommand)]
    kind: GenerateKind,
}

#[derive(Subcommand)]
enum GenerateKind {
    /// Random password from a configurable character pool
    Password {
        /// Length in characters
        #[arg(long, default_value_t = 20)]
        length: usize,
        /// Exclude lowercase
        #[arg(long)]
        no_lowercase: bool,
        /// Exclude uppercase
        #[arg(long)]
        no_uppercase: bool,
        /// Exclude digits
        #[arg(long)]
        no_digits: bool,
        /// Exclude symbols
        #[arg(long)]
        no_symbols: bool,
        /// Extra characters to exclude from the pool
        #[arg(long, default_value = "")]
        exclude: String,
    },
    /// Diceware passphrase from the EFF wordlist
    Passphrase {
        /// Number of words
        #[arg(long, default_value_t = 6)]
        words: usize,
        /// Word separator
        #[arg(long, default_value = "-")]
        separator: String,
    },
    /// Numeric PIN
    Pin {
        /// Number of digits
        #[arg(long, default_value_t = 6)]
        length: usize,
    },
}

pub fn run(args: GenerateArgs) -> Result<(), Box<dyn std::error::Error>> {
    match args.kind {
        GenerateKind::Password {
            length,
            no_lowercase,
            no_uppercase,
            no_digits,
            no_symbols,
            exclude,
        } => {
            let opts = generator::GeneratorOptions {
                length,
                lowercase: !no_lowercase,
                uppercase: !no_uppercase,
                digits: !no_digits,
                symbols: !no_symbols,
                exclude,
                symbol_set: generator::SYMBOLS.to_string(),
            };
            if opts.pool().is_empty() {
                return Err("character pool is empty".into());
            }
            let pwd = generator::generate(&opts)?;
            println!("{pwd}");
            eprintln!(
                "entropy: {:.2} bits ({} chars from a {}-char pool)",
                opts.entropy_bits(),
                length,
                opts.pool().len()
            );
        }
        GenerateKind::Passphrase { words, separator } => {
            let wl = wordlist::eff_words();
            let phrase = generator::passphrase(words, &separator, &wl)?;
            println!("{phrase}");
            eprintln!(
                "entropy: {:.2} bits ({} words from a {}-word list)",
                entropy::passphrase_bits(words, wl.len()),
                words,
                wl.len()
            );
        }
        GenerateKind::Pin { length } => {
            let p = generator::pin(length)?;
            println!("{p}");
            eprintln!(
                "entropy: {:.2} bits",
                entropy::random_password_bits(length, 10)
            );
        }
    }
    Ok(())
}
