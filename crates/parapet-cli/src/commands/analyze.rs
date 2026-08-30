//! `parapet analyze` — password strength and reuse analysis.

use clap::Args;

use parapet_core::password::{analyzer, wordlist};

#[derive(Args)]
pub struct AnalyzeArgs {
    /// The password to analyze (WARNING: visible in the process list and shell
    /// history — prefer piping via stdin or --file)
    #[arg(long)]
    password: Option<String>,

    /// Read the password from this file instead
    #[arg(long)]
    file: Option<String>,

    /// Check reuse/similarity across passwords in this file (one per line)
    #[arg(long)]
    reuse_file: Option<String>,
}

pub fn run(args: AnalyzeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let password = match (args.password, args.file) {
        (Some(p), _) => {
            eprintln!("warning: --password is visible in the process list and shell history");
            p
        }
        (None, Some(f)) => std::fs::read_to_string(f)?.trim().to_string(),
        (None, None) => crate::commands::read_secret("password: ")?,
    };

    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let report = analyzer::analyze(&password, &common, &dict);

    println!("length:           {}", report.length);
    println!("char pool:        {}", report.pool_size);
    println!("random-model:     {:.2} bits", report.random_model_bits);
    println!("shannon/char:     {:.2} bits", report.shannon_per_char);
    println!("estimated:        {:.2} bits", report.estimated_bits);
    println!("strength:         {}", report.strength.label());
    if !report.findings.is_empty() {
        println!("findings:");
        for f in &report.findings {
            println!("  [{}] {}: {}", f.severity.label(), f.code, f.description);
        }
    }

    if let Some(rf) = args.reuse_file {
        let text = std::fs::read_to_string(rf)?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let labels: Vec<String> = (1..=lines.len()).map(|i| format!("line {i}")).collect();
        let entries: Vec<(&str, &str)> = labels
            .iter()
            .zip(lines.iter())
            .map(|(l, p)| (l.as_str(), *p))
            .collect();
        let reuse = analyzer::detect_reuse(&entries);
        if reuse.is_empty() {
            println!("reuse: none detected");
        } else {
            println!("reuse findings:");
            for r in &reuse {
                println!(
                    "  {}: {}",
                    if r.exact { "identical" } else { "similar" },
                    r.labels.join(", ")
                );
            }
        }
    }

    Ok(())
}
