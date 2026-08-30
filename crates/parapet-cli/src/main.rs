//! Parapet CLI entry point.

mod commands;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "parapet",
    version,
    about = "Zero-knowledge password security CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate passwords, passphrases, or PINs
    Generate(commands::generate::GenerateArgs),
    /// Analyze a password's strength
    Analyze(commands::analyze::AnalyzeArgs),
    /// Manage an encrypted vault
    Vault(commands::vault::VaultArgs),
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Generate(args) => commands::generate::run(args),
        Command::Analyze(args) => commands::analyze::run(args),
        Command::Vault(args) => commands::vault::run(args),
    }
}
