//! CLI subcommands.

pub mod analyze;
pub mod generate;
pub mod vault;

/// Read a secret from the terminal without echo.
pub fn read_secret(prompt: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(rpassword::prompt_password(prompt)?)
}

/// Prompt for a new master password twice and confirm they match.
pub fn read_new_password() -> Result<String, Box<dyn std::error::Error>> {
    loop {
        let a = read_secret("master password: ")?;
        let b = read_secret("confirm password: ")?;
        if a == b {
            return Ok(a);
        }
        eprintln!("passwords do not match, try again");
    }
}

/// Current Unix time in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
