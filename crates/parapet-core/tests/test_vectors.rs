//! Known-answer tests against published, independent test vectors.
//!
//! Every expected value below is taken verbatim from a published source:
//! * Argon2id — the Argon2 reference implementation test suite (as bundled in
//!   the RustCrypto `argon2` crate's KATs).
//! * HKDF — RFC 5869 §A.1 (SHA-256).
//! * ChaCha20-Poly1305 — RFC 8439 §2.8.2.
//! * AES-256-GCM — NIST CAVS `gcmEncryptExtIV256.rsp` (as bundled in the
//!   RustCrypto `aes-gcm` crate's tests).

use parapet_core::crypto::aead::{self, AeadAlgorithm};
use parapet_core::crypto::hkdf::hkdf_sha256;
use parapet_core::crypto::kdf::{derive_kek, KdfParams};
use parapet_core::password::breach::sha1_hex;

fn hexb(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

// ---------------------------------------------------------------------------
// Argon2id
// ---------------------------------------------------------------------------

#[test]
fn argon2id_reference_vector() {
    // reference_argon2id_v0x13_2_16_1: password="password", salt="somesalt",
    // t=2, m=2^16 KiB, p=1, 32-byte tag, no secret, no associated data.
    let params = KdfParams {
        m_cost_kib: 65536,
        t_cost: 2,
        p_cost: 1,
    };
    let kek = derive_kek(b"password", b"somesalt", &params).unwrap();
    let expected = hexb("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
    assert_eq!(&kek.as_ref()[..], expected.as_slice());
}

#[test]
fn argon2id_is_deterministic_and_salt_sensitive() {
    let params = KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    };
    let salt = [0x42u8; 16];
    let a = derive_kek(b"password", &salt, &params).unwrap();
    let b = derive_kek(b"password", &salt, &params).unwrap();
    assert_eq!(&a.as_ref()[..], &b.as_ref()[..]);

    let other_salt = [0x43u8; 16];
    let c = derive_kek(b"password", &other_salt, &params).unwrap();
    assert_ne!(&a.as_ref()[..], &c.as_ref()[..]);

    let d = derive_kek(b"different-password", &salt, &params).unwrap();
    assert_ne!(&a.as_ref()[..], &d.as_ref()[..]);
}

// ---------------------------------------------------------------------------
// HKDF (RFC 5869)
// ---------------------------------------------------------------------------

#[test]
fn hkdf_sha256_rfc5869_case1() {
    let ikm = hexb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hexb("000102030405060708090a0b0c");
    let info = hexb("f0f1f2f3f4f5f6f7f8f9");
    let okm = hkdf_sha256(&ikm, Some(&salt), &info, 42).unwrap();
    let expected = hexb(
        "3cb25f25faacd57a90434f64d0362f2a\
         2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    );
    assert_eq!(okm, expected);
}

#[test]
fn hkdf_sha256_rfc5869_case3_no_salt() {
    let ikm = hexb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let okm = hkdf_sha256(&ikm, None, &[], 42).unwrap();
    let expected = hexb(
        "8da4e775a563c18f715f802a063c5a31\
         b8a11f5c5ee1879ec3454e5f3c738d2d\
         9d201395faa4b61a96c8",
    );
    assert_eq!(okm, expected);
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

#[test]
fn chacha20poly1305_rfc8439() {
    let key = hexb("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hexb("070000004041424344454647");
    let aad = hexb("50515253c0c1c2c3c4c5c6c7");
    let plaintext =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let expected_ct = hexb(concat!(
        "d31a8d34648e60db7b86afbc53ef7e",
        "c2a4aded51296e08fea9e2b5a736ee",
        "62d63dbea45e8ca9671282fafb69da",
        "92728b1a71de0a9e060b2905d6a5b6",
        "7ecd3b3692ddbd7f2d778b8c9803ae",
        "e328091b58fab324e4fad675945585",
        "808b4831d7bc3ff4def08e4b7a9de5",
        "76d26586cec64b6116",
    ));
    let expected_tag = hexb("1ae10b594f09e26a7e902ecbd0600691");

    // encrypt: ciphertext || tag
    let ct = aead::encrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        plaintext,
        &aad,
    )
    .unwrap();
    let mut expected = expected_ct.clone();
    expected.extend_from_slice(&expected_tag);
    assert_eq!(ct, expected);

    // decrypt round-trip
    let pt = aead::decrypt(AeadAlgorithm::ChaCha20Poly1305, &key, &nonce, &ct, &aad).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn aes256gcm_nist_cavs_vector() {
    let key = hexb("31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22");
    let nonce = hexb("0d18e06c7c725ac9e362e1ce");
    let plaintext = hexb("2db5168e932556f8089a0622981d017d");
    let aad: &[u8] = &[];

    let ct = aead::encrypt(AeadAlgorithm::Aes256Gcm, &key, &nonce, &plaintext, aad).unwrap();
    let expected = hexb("fa4362189661d163fcd6a56d8bf0405ad636ac1bbedd5cc3ee727dc2ab4a9489");
    assert_eq!(ct, expected);

    let pt = aead::decrypt(AeadAlgorithm::Aes256Gcm, &key, &nonce, &ct, aad).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn aead_tamper_is_detected() {
    let key = hexb("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hexb("070000004041424344454647");
    let aad = hexb("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"authenticated plaintext";

    let ct = aead::encrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        plaintext,
        &aad,
    )
    .unwrap();

    // flip one ciphertext byte
    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    assert!(aead::decrypt(AeadAlgorithm::ChaCha20Poly1305, &key, &nonce, &bad, &aad).is_err());

    // flip one tag byte
    let mut bad = ct.clone();
    let n = bad.len();
    bad[n - 1] ^= 0x01;
    assert!(aead::decrypt(AeadAlgorithm::ChaCha20Poly1305, &key, &nonce, &bad, &aad).is_err());

    // wrong AAD
    assert!(aead::decrypt(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        &ct,
        b"wrong aad"
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// Breach (k-anonymity) — SHA-1 of "password" is the canonical HIBP example
// ---------------------------------------------------------------------------

#[test]
fn sha1_hex_known_vector() {
    assert_eq!(
        sha1_hex(b"password"),
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    );
}

#[test]
fn k_anonymity_prefix_and_suffix_match() {
    let hash = sha1_hex(b"password");
    assert_eq!(
        parapet_core::password::breach::k_anonymity_prefix(&hash),
        Some("5BAA6")
    );

    // A synthetic HIBP range response containing the real suffix for "password".
    let range =
        "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\n0018A45C4D1DEF81644B54AB7F969B88D65:2\n";
    assert!(parapet_core::password::breach::range_suffix_matches(
        &hash, range
    ));
    assert_eq!(
        parapet_core::password::breach::occurrence_count(&hash, range),
        3861493
    );

    // A range that does NOT contain the suffix.
    let other = "11111111111111111111111111111111111:1\n";
    assert!(!parapet_core::password::breach::range_suffix_matches(
        &hash, other
    ));
}
