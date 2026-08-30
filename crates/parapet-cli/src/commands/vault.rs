//! `parapet vault` — create, add to, list, and read an encrypted vault.

use clap::{Args, Subcommand};

use parapet_core::vault::{random_id, RecordKind, Vault, VaultRecord};

#[derive(Args)]
pub struct VaultArgs {
    /// Vault file path (accepted before or after the subcommand)
    #[arg(short, long, default_value = "vault.ppv", global = true)]
    file: String,

    /// Read the master password from this file instead of prompting (for
    /// scripting). The file must contain only the password.
    #[arg(long, global = true)]
    password_file: Option<String>,

    #[command(subcommand)]
    cmd: VaultCmd,
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create a new empty vault
    Init,
    /// Add a record
    Add {
        /// Record name
        #[arg(long)]
        name: String,
        /// Login username
        #[arg(long)]
        username: Option<String>,
        /// Associated URL
        #[arg(long)]
        url: Option<String>,
        /// Record kind: password | note
        #[arg(long, default_value = "password")]
        kind: String,
        /// Read the secret from this file instead of prompting (for scripting)
        #[arg(long)]
        secret_file: Option<String>,
    },
    /// List record names (and kinds)
    List,
    /// Reveal a record's secret
    Get {
        /// Record name
        #[arg(long)]
        name: String,
    },
    /// Remove a record by name
    Remove {
        /// Record name
        #[arg(long)]
        name: String,
    },
}

/// Obtain the master password, either from `--password-file` or by prompting.
fn master_password(pw_file: Option<&str>) -> Result<String, Box<dyn std::error::Error>> {
    match pw_file {
        Some(f) => Ok(std::fs::read_to_string(f)?
            .trim_end_matches(['\r', '\n'])
            .to_string()),
        None => crate::commands::read_secret("master password: "),
    }
}

/// Read a single-line secret (for the `Add` command's stored secret).
fn read_secret_value(
    path: Option<&str>,
    prompt: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match path {
        Some(f) => Ok(std::fs::read_to_string(f)?
            .trim_end_matches(['\r', '\n'])
            .to_string()),
        None => crate::commands::read_secret(prompt),
    }
}

pub fn run(args: VaultArgs) -> Result<(), Box<dyn std::error::Error>> {
    match args.cmd {
        VaultCmd::Init => {
            let pwd = match &args.password_file {
                Some(f) => std::fs::read_to_string(f)?
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
                None => crate::commands::read_new_password()?,
            };
            let data = Vault::create(pwd.as_bytes())?;
            std::fs::write(&args.file, &data)?;
            println!("created vault: {}", args.file);
        }
        VaultCmd::Add {
            name,
            username,
            url,
            kind,
            secret_file,
        } => {
            let pwd = master_password(args.password_file.as_deref())?;
            let data = std::fs::read(&args.file)?;
            let mut vault = Vault::unlock(pwd.as_bytes(), &data)?;

            let kind = match kind.as_str() {
                "password" => RecordKind::Password,
                "note" => RecordKind::Note,
                other => return Err(format!("unknown kind: {other}").into()),
            };
            let secret = read_secret_value(secret_file.as_deref(), "secret: ")?;
            let now = crate::commands::now_unix();
            let record = VaultRecord {
                id: random_id()?,
                kind,
                name,
                username,
                secret,
                url,
                notes: None,
                created_at: now,
                updated_at: now,
            };
            vault.add_record(record);
            let out = vault.lock()?;
            std::fs::write(&args.file, &out)?;
            println!("record added");
        }
        VaultCmd::List => {
            let pwd = master_password(args.password_file.as_deref())?;
            let data = std::fs::read(&args.file)?;
            let vault = Vault::unlock(pwd.as_bytes(), &data)?;
            for r in vault.records() {
                let kind = match r.kind {
                    RecordKind::Password => "password",
                    RecordKind::Note => "note",
                };
                println!(
                    "{:<24} {:<8} {}",
                    r.name,
                    kind,
                    r.username.as_deref().unwrap_or("")
                );
            }
        }
        VaultCmd::Get { name } => {
            let pwd = master_password(args.password_file.as_deref())?;
            let data = std::fs::read(&args.file)?;
            let vault = Vault::unlock(pwd.as_bytes(), &data)?;
            match vault.get(&name) {
                Some(r) => {
                    println!("name:     {}", r.name);
                    if let Some(u) = &r.username {
                        println!("username: {u}");
                    }
                    if let Some(u) = &r.url {
                        println!("url:      {u}");
                    }
                    println!("secret:   {}", r.secret);
                    eprintln!("warning: secret printed to terminal (scrollback may retain it)");
                }
                None => return Err(format!("no record named {name}").into()),
            }
        }
        VaultCmd::Remove { name } => {
            let pwd = master_password(args.password_file.as_deref())?;
            let data = std::fs::read(&args.file)?;
            let mut vault = Vault::unlock(pwd.as_bytes(), &data)?;
            match vault.remove_record(&name) {
                Some(_) => {
                    let out = vault.lock()?;
                    std::fs::write(&args.file, &out)?;
                    println!("record removed: {name}");
                }
                None => return Err(format!("no record named {name}").into()),
            }
        }
    }
    Ok(())
}
