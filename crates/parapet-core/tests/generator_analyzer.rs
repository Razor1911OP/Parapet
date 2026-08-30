//! Password generator and analyzer tests.

use parapet_core::password::{analyzer, entropy, generator, wordlist};

#[test]
fn generator_respects_pool_and_length() {
    let opts = generator::GeneratorOptions {
        length: 32,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude: String::new(),
        symbol_set: generator::SYMBOLS.to_string(),
    };
    let pwd = generator::generate(&opts).unwrap();
    assert_eq!(pwd.chars().count(), 32);
    let pool = opts.pool();
    for c in pwd.chars() {
        assert!(pool.contains(&(c as u8)), "char {c} not in pool");
    }
}

#[test]
fn generator_respects_class_selection() {
    let opts = generator::GeneratorOptions {
        length: 64,
        uppercase: false,
        lowercase: true,
        digits: false,
        symbols: false,
        exclude: String::new(),
        symbol_set: String::new(),
    };
    let pwd = generator::generate(&opts).unwrap();
    assert!(pwd.chars().all(|c| c.is_ascii_lowercase()));
}

#[test]
fn generator_rejects_empty_pool() {
    let opts = generator::GeneratorOptions {
        length: 10,
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
        exclude: String::new(),
        symbol_set: String::new(),
    };
    assert!(generator::generate(&opts).is_err());
}

#[test]
fn generator_produces_varied_output() {
    let opts = generator::GeneratorOptions {
        length: 24,
        ..Default::default()
    };
    let a = generator::generate(&opts).unwrap();
    let b = generator::generate(&opts).unwrap();
    assert_ne!(a, b);
}

#[test]
fn pin_is_digits_only() {
    let p = generator::pin(12).unwrap();
    assert_eq!(p.chars().count(), 12);
    assert!(p.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn passphrase_uses_wordlist() {
    let words = wordlist::eff_words();
    assert_eq!(words.len(), 7776);
    let phrase = generator::passphrase(6, "-", &words).unwrap();
    let parts: Vec<&str> = phrase.split('-').collect();
    assert_eq!(parts.len(), 6);
    for w in &parts {
        assert!(words.contains(w));
    }
}

#[test]
fn eff_wordlist_entropy_is_correct() {
    let words = wordlist::eff_words();
    // 6 words from a 7776-word list: 6 * log2(7776) ≈ 77.55 bits.
    let bits = entropy::passphrase_bits(6, words.len());
    assert!((bits - 77.55).abs() < 0.1);
}

#[test]
fn entropy_matches_expected_values() {
    assert!((entropy::random_password_bits(20, 95) - 20.0 * 95f64.log2()).abs() < 1e-9);
    assert_eq!(entropy::random_password_bits(8, 1), 0.0);
    assert_eq!(entropy::passphrase_bits(4, 1), 0.0);
}

#[test]
fn analyzer_detects_common_password() {
    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let report = analyzer::analyze("password", &common, &dict);
    assert!(report.strength <= analyzer::Strength::Weak);
    assert!(report.findings.iter().any(|f| f.code == "common"));
}

#[test]
fn analyzer_flags_keyboard_walk() {
    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let report = analyzer::analyze("qwertyuiop", &common, &dict);
    assert!(report.findings.iter().any(|f| f.code == "keyboard-walk"));
}

#[test]
fn analyzer_flags_short_password() {
    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let report = analyzer::analyze("a1", &common, &dict);
    assert!(report.findings.iter().any(|f| f.code == "short"));
}

#[test]
fn analyzer_scores_strong_random_high() {
    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let report = analyzer::analyze("k7#Qw2$zR9!mN4@pL8", &common, &dict);
    assert!(report.estimated_bits > 60.0);
    assert!(report.strength >= analyzer::Strength::Strong);
}

#[test]
fn analyzer_orders_stronger_above_weaker() {
    let common = wordlist::common_passwords();
    let dict = wordlist::eff_words();
    let weak = analyzer::analyze("123456", &common, &dict);
    let strong = analyzer::analyze("k7#Qw2$zR9!mN4@pL8", &common, &dict);
    assert!(strong.estimated_bits > weak.estimated_bits);
}

#[test]
fn detect_reuse_finds_duplicates_and_similar() {
    let entries = [
        ("a", "correcthorsebatterystaple"),
        ("b", "correcthorsebatterystaple"),
        ("c", "correcthorsebatterystaplE"),
        ("d", "totally-different-9#x"),
    ];
    let reuse = analyzer::detect_reuse(&entries);
    assert!(reuse
        .iter()
        .any(|r| r.exact && r.labels == vec!["a".to_string(), "b".to_string()]));
    assert!(reuse.iter().any(|r| !r.exact));
}

#[test]
fn levenshtein_distance() {
    assert_eq!(analyzer::levenshtein("kitten", "sitting"), 3);
    assert_eq!(analyzer::levenshtein("abc", "abc"), 0);
    assert_eq!(analyzer::levenshtein("", "abc"), 3);
}
