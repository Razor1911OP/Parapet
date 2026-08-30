//! Password strength analysis.
//!
//! This is a **heuristic estimate**, not a guarantee. The model starts from
//! the upper-bound entropy of the observed character set, then applies
//! transparent penalties for known weaknesses (common passwords, dictionary
//! words, keyboard walks, sequences, repetition, dates, leetspeak). It is
//! deliberately conservative and always reports *why* it penalized.

use crate::password::entropy;

/// Strength bands, ordered weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl Strength {
    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Strength::VeryWeak => "very weak",
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
            Strength::VeryStrong => "very strong",
        }
    }

    /// Band from an estimated bit count.
    pub fn from_bits(bits: f64) -> Self {
        if bits < 28.0 {
            Strength::VeryWeak
        } else if bits < 36.0 {
            Strength::Weak
        } else if bits < 60.0 {
            Strength::Fair
        } else if bits < 80.0 {
            Strength::Strong
        } else {
            Strength::VeryStrong
        }
    }
}

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// A single finding from analysis.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Stable machine-readable code.
    pub code: &'static str,
    /// Severity.
    pub severity: Severity,
    /// Human-readable explanation.
    pub description: String,
}

/// The full analysis report.
#[derive(Debug, Clone)]
pub struct AnalysisReport {
    /// Character length.
    pub length: usize,
    /// Size of the character pool the password appears drawn from.
    pub pool_size: usize,
    /// Upper-bound entropy (bits) assuming uniform random from that pool.
    pub random_model_bits: f64,
    /// Shannon entropy per character (distributional).
    pub shannon_per_char: f64,
    /// Final heuristic estimate (bits) after penalties.
    pub estimated_bits: f64,
    /// Resulting strength band.
    pub strength: Strength,
    /// Every finding, most severe first.
    pub findings: Vec<Finding>,
}

/// A group of entries sharing the same (or near-same) password.
#[derive(Debug, Clone)]
pub struct ReuseFinding {
    /// Labels of the involved entries.
    pub labels: Vec<String>,
    /// `true` if the passwords are identical, `false` if merely similar.
    pub exact: bool,
}

const KEYBOARD_PATTERNS: &[&str] = &[
    "qwerty",
    "qwertyuiop",
    "asdf",
    "asdfghjkl",
    "zxcv",
    "zxcvbnm",
    "1qaz",
    "1q2w3e4r",
    "1q2w3e",
    "qazwsx",
    "qweasd",
    "zaq12wsx",
    "poiuyt",
    "mnbvcx",
    "lkjh",
    "0987654321",
];

const COMMON_SUBSTITUTIONS: &[&str] = &[
    "p@ss", "p@55", "p4ss", "pa55", "passw0rd", "p@ssw0rd", "l0ve", "h3ll0", "n1nja",
];

/// Analyze a password against optional common-password and dictionary lists.
///
/// `common` and `dictionary` should be lowercase and sorted if large; matching
/// here is case-insensitive, so casing in the lists does not matter.
pub fn analyze(password: &str, common: &[&str], dictionary: &[&str]) -> AnalysisReport {
    let length = password.chars().count();
    let pool_size = charset_pool_size(password);
    let random_bits = entropy::random_password_bits(length, pool_size);
    let shannon = entropy::shannon_per_char(password);

    let mut findings = Vec::new();
    let mut est = random_bits;
    let lower = password.to_lowercase();

    // Common / breached password.
    if common
        .iter()
        .any(|c| c.eq_ignore_ascii_case(password) || c.eq_ignore_ascii_case(&lower))
    {
        push(
            &mut findings,
            Severity::Critical,
            "common",
            "appears on common-password / breach lists",
        );
        est = est.min(10.0);
    }

    // Single dictionary word (including leetspeak-normalized).
    let normalized = normalize_leet(&lower);
    if length >= 4
        && (dictionary.contains(&lower.as_str()) || dictionary.contains(&normalized.as_str()))
        && !common.iter().any(|c| c.eq_ignore_ascii_case(&lower))
    {
        push(
            &mut findings,
            Severity::Warning,
            "dictionary",
            "a single dictionary word (possibly with character substitution)",
        );
        est *= 0.5;
    }

    // Length.
    if length < 8 {
        push(
            &mut findings,
            Severity::Critical,
            "short",
            "shorter than 8 characters",
        );
        est *= 0.6;
    } else if length < 12 {
        push(
            &mut findings,
            Severity::Warning,
            "short",
            "12+ characters recommended",
        );
        est *= 0.85;
    }

    // Character-class monotonicity.
    if length > 0 && password.chars().all(|c| c.is_ascii_lowercase()) {
        push(
            &mut findings,
            Severity::Warning,
            "lowercase-only",
            "lowercase letters only",
        );
        est *= 0.8;
    }
    if length > 0 && password.chars().all(|c| c.is_ascii_digit()) {
        push(
            &mut findings,
            Severity::Warning,
            "digits-only",
            "digits only",
        );
        est *= 0.6;
    }

    // Repetition.
    if has_repeated_runs(password, 3) {
        push(
            &mut findings,
            Severity::Warning,
            "repetition",
            "repeated character runs",
        );
        est *= 0.6;
    }

    // Keyboard walks.
    for pat in KEYBOARD_PATTERNS {
        if lower.contains(pat) {
            push(
                &mut findings,
                Severity::Warning,
                "keyboard-walk",
                &format!("keyboard pattern \"{pat}\""),
            );
            est *= 0.6;
            break;
        }
    }

    // Alphabetic/numeric sequences.
    if has_sequence(&lower, 4) {
        push(
            &mut findings,
            Severity::Warning,
            "sequence",
            "sequential run (e.g. \"abcd\", \"1234\")",
        );
        est *= 0.6;
    }

    // Dates / years.
    if looks_like_date(password) {
        push(
            &mut findings,
            Severity::Warning,
            "date",
            "looks like a date or year",
        );
        est *= 0.5;
    }

    // Common leetspeak.
    if COMMON_SUBSTITUTIONS.iter().any(|s| lower.contains(s)) {
        push(
            &mut findings,
            Severity::Warning,
            "substitution",
            "common character substitution (leetspeak)",
        );
        est *= 0.8;
    }

    if findings.is_empty() {
        push(
            &mut findings,
            Severity::Info,
            "ok",
            "no obvious weaknesses detected",
        );
    }

    let strength = Strength::from_bits(est);
    AnalysisReport {
        length,
        pool_size,
        random_model_bits: random_bits,
        shannon_per_char: shannon,
        estimated_bits: est.max(0.0),
        strength,
        findings,
    }
}

/// Detect password reuse and near-reuse across labeled entries `(label, password)`.
pub fn detect_reuse(entries: &[(&str, &str)]) -> Vec<ReuseFinding> {
    let mut out = Vec::new();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            let (li, pi) = entries[i];
            let (lj, pj) = entries[j];
            if pi == pj {
                out.push(ReuseFinding {
                    labels: vec![li.to_string(), lj.to_string()],
                    exact: true,
                });
            } else if pi.len() >= 8 && pj.len() >= 8 && levenshtein(pi, pj) <= 2 {
                out.push(ReuseFinding {
                    labels: vec![li.to_string(), lj.to_string()],
                    exact: false,
                });
            }
        }
    }
    out
}

/// Levenshtein (edit) distance between two strings.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        curr[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn push(findings: &mut Vec<Finding>, severity: Severity, code: &'static str, desc: &str) {
    findings.push(Finding {
        code,
        severity,
        description: desc.to_string(),
    });
}

/// Estimate the size of the character pool the password appears drawn from.
fn charset_pool_size(s: &str) -> usize {
    let mut n = 0usize;
    if s.chars().any(|c| c.is_ascii_lowercase()) {
        n += 26;
    }
    if s.chars().any(|c| c.is_ascii_uppercase()) {
        n += 26;
    }
    if s.chars().any(|c| c.is_ascii_digit()) {
        n += 10;
    }
    if s.chars()
        .any(|c| c.is_ascii() && !c.is_ascii_alphanumeric())
    {
        n += 33;
    }
    if !s.is_ascii() {
        n += 100;
    }
    n
}

fn has_repeated_runs(s: &str, min_run: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < min_run {
        return false;
    }
    let mut run = 1;
    for w in bytes.windows(2) {
        if w[0] == w[1] {
            run += 1;
        } else {
            run = 1;
        }
        if run >= min_run {
            return true;
        }
    }
    false
}

fn has_sequence(s: &str, min_run: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < min_run {
        return false;
    }
    let mut asc = 1;
    let mut desc = 1;
    for w in bytes.windows(2) {
        if w[1] as i16 - w[0] as i16 == 1 {
            asc += 1;
        } else {
            asc = 1;
        }
        if w[0] as i16 - w[1] as i16 == 1 {
            desc += 1;
        } else {
            desc = 1;
        }
        if asc >= min_run || desc >= min_run {
            return true;
        }
    }
    false
}

fn looks_like_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    for w in bytes.windows(4) {
        if ((w[0] == b'1' && w[1] == b'9') || (w[0] == b'2' && w[1] == b'0'))
            && w[2].is_ascii_digit()
            && w[3].is_ascii_digit()
        {
            return true;
        }
    }

    false
}

/// Map common leetspeak substitutions back to letters (0→o, @→a, …).
fn normalize_leet(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '@' => 'a',
            '$' => 's',
            '!' => 'i',
            '+' => 't',
            other => other,
        })
        .collect()
}
