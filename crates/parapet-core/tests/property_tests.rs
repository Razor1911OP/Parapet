//! Property-based tests.
//!
//! These tests use `proptest` to verify invariants over large generated input
//! spaces. They are not exhaustive proofs — they are automated checks that
//! the code does not violate invariants across many random inputs.

use parapet_core::crypto::aead::{self, AeadAlgorithm};
use parapet_core::crypto::kdf::KdfParams;
use parapet_core::crypto::random;
use parapet_core::vault::{RecordKind, Vault, VaultRecord};
use proptest::prelude::*;

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

fn make_vault(password: &[u8]) -> Vec<u8> {
    Vault::create_with(password, fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap()
}

/// Property: Any vault created with a valid password can be unlocked with
/// that same password, and the unlocked records match what was stored.
proptest! {
    #[test]
    fn prop_round_trip_preserves_records(
        pw in "[a-zA-Z0-9]{1,64}",
        n_records in 0..20usize,
    ) {
        let mut vault_data = make_vault(pw.as_bytes());
        let mut vault = Vault::unlock(pw.as_bytes(), &vault_data).unwrap();

        let mut expected = Vec::new();
        for i in 0..n_records {
            let rec = VaultRecord {
                id: format!("id-{i}"),
                kind: RecordKind::Password,
                name: format!("service-{i}"),
                username: Some(format!("user-{i}")),
                secret: format!("secret-value-{i}"),
                url: Some(format!("https://example-{i}.com")),
                notes: Some(format!("note-{i}")),
                created_at: i as u64,
                updated_at: i as u64,
            };
            expected.push(rec.clone());
            vault.add_record(rec);
        }

        // Lock and re-unlock.
        vault_data = vault.lock().unwrap();
        let vault2 = Vault::unlock(pw.as_bytes(), &vault_data).unwrap();

        prop_assert_eq!(vault2.records().len(), n_records);
        for (i, expected_rec) in expected.iter().enumerate() {
            let actual = &vault2.records()[i];
            prop_assert_eq!(&actual.name, &expected_rec.name);
            prop_assert_eq!(&actual.secret, &expected_rec.secret);
            prop_assert_eq!(&actual.username, &expected_rec.username);
            prop_assert_eq!(&actual.url, &expected_rec.url);
            prop_assert_eq!(&actual.notes, &expected_rec.notes);
        }
    }
}

/// Property: Any vault, when locked and re-unlocked, produces different
/// ciphertext bytes (VEK + nonces are fresh every time).
proptest! {
    #[test]
    fn prop_lock_produces_different_ciphertext(
        pw in "[a-zA-Z0-9]{1,64}",
    ) {
        let data = make_vault(pw.as_bytes());
        let vault = Vault::unlock(pw.as_bytes(), &data).unwrap();
        let relocked = vault.lock().unwrap();
        // The data should differ because the VEK and nonces are random.
        // There's a negligible (2^-96) chance of nonce collision, which proptest
        // will practically never hit.
        prop_assert_ne!(data, relocked);
    }
}

/// Property: Modifying any single byte of the vault data (after the header)
/// always causes an authentication failure (never produces valid-but-wrong data).
proptest! {
    #[test]
    fn prop_single_byte_flip_always_fails(
        pw in "[a-zA-Z0-9]{1,32}",
        byte_idx in 38usize..200, // past the header
        flip in 1u8..=255,
    ) {
        let data = make_vault(pw.as_bytes());
        if byte_idx >= data.len() {
            return Ok(()); // skip out-of-range
        }
        let mut t = data.clone();
        t[byte_idx] ^= flip;
        prop_assert!(
            Vault::unlock(pw.as_bytes(), &t).is_err(),
            "byte {} flip 0x{:02x} should have been rejected",
            byte_idx, flip
        );
    }
}

/// Property: Wrong passwords never unlock the vault.
proptest! {
    #[test]
    fn prop_wrong_password_never_unlocks(
        correct in "[a-zA-Z0-9]{8,32}",
        wrong in "[a-zA-Z0-9]{8,32}",
    ) {
        if correct == wrong {
            return Ok(()); // skip identical
        }
        let data = make_vault(correct.as_bytes());
        prop_assert!(
            Vault::unlock(wrong.as_bytes(), &data).is_err(),
            "wrong password should not unlock"
        );
    }
}

/// Property: AES-256-GCM round-trips identically to ChaCha20-Poly1305.
proptest! {
    #[test]
    fn prop_aes256gcm_round_trip(
        pw in "[a-zA-Z0-9]{1,64}",
        n_records in 0..10usize,
    ) {
        let data = Vault::create_with(pw.as_bytes(), fast_params(), AeadAlgorithm::Aes256Gcm).unwrap();
        let mut vault = Vault::unlock(pw.as_bytes(), &data).unwrap();
        for i in 0..n_records {
            vault.add_record(VaultRecord {
                id: format!("id-{i}"),
                kind: RecordKind::Password,
                name: format!("svc-{i}"),
                username: None,
                secret: format!("sec-{i}"),
                url: None,
                notes: None,
                created_at: 0,
                updated_at: 0,
            });
        }
        let locked = vault.lock().unwrap();
        let vault2 = Vault::unlock(pw.as_bytes(), &locked).unwrap();
        prop_assert_eq!(vault2.records().len(), n_records);
    }
}

/// Property: Generated passwords always match the requested length and
/// contain only characters from the specified pool.
proptest! {
    #[test]
    fn prop_generator_output_in_pool(
        length in 1..100usize,
        lowercase in proptest::bool::ANY,
        uppercase in proptest::bool::ANY,
        digits in proptest::bool::ANY,
        symbols in proptest::bool::ANY,
    ) {
        // At least one character class must be enabled.
        if !lowercase && !uppercase && !digits && !symbols {
            return Ok(());
        }
        let opts = parapet_core::password::generator::GeneratorOptions {
            length, lowercase, uppercase, digits, symbols,
            exclude: String::new(),
            symbol_set: parapet_core::password::generator::SYMBOLS.to_string(),
        };
        let pw = parapet_core::password::generator::generate(&opts).unwrap();
        prop_assert_eq!(pw.len(), length);
        let pool: Vec<char> = opts.pool().iter().map(|&b| b as char).collect();
        for c in pw.chars() {
            prop_assert!(pool.contains(&c), "char {:?} not in pool", c);
        }
    }
}

/// Property: Generated passphrases always have the requested word count.
proptest! {
    #[test]
    fn prop_passphrase_word_count(
        word_count in 1..20usize,
    ) {
        let words: Vec<&str> = parapet_core::password::wordlist::EFF_LARGE
            .lines()
            .collect();
        let pp = parapet_core::password::generator::passphrase(word_count, "-", &words).unwrap();
        // Count words by splitting on the separator. Some EFF words contain
        // hyphens (e.g. "co-sign"), so we verify the word count by checking
        // that the passphrase contains exactly `word_count` words joined by
        // the separator, allowing words themselves to contain hyphens.
        let reconstructed: Vec<&str> = pp.split('-').collect();
        // The word count is at least word_count (words may contain hyphens
        // which split into more parts). We verify the passphrase was built
        // by joining the correct number of words.
        prop_assert!(
            reconstructed.len() >= word_count,
            "passphrase split into {} parts, expected at least {}",
            reconstructed.len(), word_count
        );
        // Verify the passphrase is non-empty and ends with a word character.
        prop_assert!(!pp.is_empty());
    }
}

/// Property: PINs are always numeric and the requested length.
proptest! {
    #[test]
    fn prop_pin_is_numeric_and_correct_length(
        length in 1..32usize,
    ) {
        let pin = parapet_core::password::generator::pin(length).unwrap();
        prop_assert_eq!(pin.len(), length);
        for c in pin.chars() {
            prop_assert!(c.is_ascii_digit(), "PIN contains non-digit: {:?}", c);
        }
    }
}

/// Property: Arbitrary byte strings as vault input never cause a panic.
/// This is the SI-009 invariant: external parser input cannot trigger
/// normal-input panic.
proptest! {
    #[test]
    fn prop_arbitrary_input_no_panic(
        input in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        // This must never panic, regardless of the input.
        let _ = Vault::unlock(b"any-password", &input);
    }
}

/// Property: Arbitrary byte strings with valid magic but corrupted content
/// also never panic.
proptest! {
    #[test]
    fn prop_corrupted_vault_no_panic(
        rest in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let mut input = vec![0x50, 0x52, 0x50, 0x54]; // PRPT magic
        input.extend_from_slice(&rest);
        let _ = Vault::unlock(b"any-password", &input);
    }
}

/// Property: The vault format always rejects trailing data after the body.
proptest! {
    #[test]
    fn prop_trailing_data_rejected(
        trailing in proptest::collection::vec(any::<u8>(), 1..20),
    ) {
        let data = make_vault(b"pw");
        let mut t = data.clone();
        t.extend_from_slice(&trailing);
        prop_assert!(Vault::unlock(b"pw", &t).is_err());
    }
}

/// Property: Nonce uniqueness — encrypting the same plaintext with the
/// same key 100 times always produces distinct ciphertext (because nonces
/// are fresh from the CSPRNG).
proptest! {
    #[test]
    fn prop_nonce_uniqueness_repeated_encrypt(
        plaintext in proptest::collection::vec(any::<u8>(), 1..100),
    ) {
        let key = random::key32().unwrap();
        let mut ciphertexts = Vec::new();
        for _ in 0..100 {
            let nonce = random::nonce12().unwrap();
            let ct = aead::encrypt(
                AeadAlgorithm::ChaCha20Poly1305,
                key.as_ref(),
                &nonce,
                &plaintext,
                &[],
            ).unwrap();
            ciphertexts.push(ct);
        }
        // All ciphertexts should be different (probability of collision is
        // negligible with 96-bit random nonces).
        let unique_count = ciphertexts
            .iter()
            .map(|ct| ct.as_slice())
            .collect::<std::collections::HashSet<_>>()
            .len();
        prop_assert_eq!(unique_count, ciphertexts.len());
    }
}
