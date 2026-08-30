//! Negative and tamper-detection tests.
//!
//! The key security property under test: a wrong password, corrupted data, and
//! tampered data are all rejected, and (where cryptographic) are
//! indistinguishable — there is no decryption oracle.

use parapet_core::crypto::aead::AeadAlgorithm;
use parapet_core::crypto::kdf::KdfParams;
use parapet_core::vault::Vault;
use parapet_core::Error;

const PASSWORD: &[u8] = b"correct horse battery staple";

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

fn vault_bytes() -> Vec<u8> {
    Vault::create_with(PASSWORD, fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap()
}

#[test]
fn wrong_password_is_authentication_failed() {
    let data = vault_bytes();
    let e = Vault::unlock(b"wrong", &data).err().unwrap();
    assert!(matches!(e, Error::AuthenticationFailed));
}

#[test]
fn every_single_byte_flip_is_rejected() {
    let data = vault_bytes();
    for i in 0..data.len() {
        let mut t = data.clone();
        t[i] ^= 0x01;
        assert!(
            Vault::unlock(PASSWORD, &t).is_err(),
            "flip at byte {i} must not produce a valid unlock"
        );
    }
}

#[test]
fn truncation_is_rejected() {
    let data = vault_bytes();
    for n in 1..=5 {
        let t = &data[..data.len() - n];
        assert!(
            Vault::unlock(PASSWORD, t).is_err(),
            "truncation by {n} bytes must fail"
        );
    }
    // Truncate to just the header.
    let t = &data[..38];
    assert!(Vault::unlock(PASSWORD, t).is_err());
}

#[test]
fn trailing_data_is_rejected() {
    let mut data = vault_bytes();
    data.push(0x00);
    assert!(Vault::unlock(PASSWORD, &data).is_err());
}

#[test]
fn bad_magic_is_rejected() {
    let mut data = vault_bytes();
    data[0] = b'X';
    let e = Vault::unlock(PASSWORD, &data).err().unwrap();
    assert!(matches!(e, Error::BadMagic));
}

#[test]
fn bad_format_version_is_rejected() {
    let mut data = vault_bytes();
    data[4] = 0x00;
    data[5] = 0x02; // format_version = 2
    let e = Vault::unlock(PASSWORD, &data).err().unwrap();
    assert!(matches!(e, Error::UnsupportedFormatVersion(2)));
}

#[test]
fn bad_crypto_version_is_rejected() {
    let mut data = vault_bytes();
    data[6] = 0x00;
    data[7] = 0x09; // crypto_version = 9
    let e = Vault::unlock(PASSWORD, &data).err().unwrap();
    assert!(matches!(e, Error::UnsupportedCryptoVersion(9)));
}

#[test]
fn bad_aead_id_is_rejected() {
    // The AEAD id is the last two bytes of the 38-byte header.
    let mut data = vault_bytes();
    data[36] = 0x00;
    data[37] = 0x77;
    let e = Vault::unlock(PASSWORD, &data).err().unwrap();
    assert!(matches!(e, Error::UnsupportedAead(0x77)));
}

#[test]
fn wrong_password_and_tamper_are_indistinguishable() {
    // No oracle: wrong password and tampered ciphertext must surface as the
    // exact same error variant.
    let data = vault_bytes();
    let mut tampered = data.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 0xff;

    let e1 = Vault::unlock(b"wrong", &data).err().unwrap();
    let e2 = Vault::unlock(PASSWORD, &tampered).err().unwrap();
    assert!(matches!(e1, Error::AuthenticationFailed));
    assert!(matches!(e2, Error::AuthenticationFailed));
}

#[test]
fn empty_and_garbage_inputs_are_rejected() {
    assert!(Vault::unlock(PASSWORD, &[]).is_err());
    assert!(Vault::unlock(PASSWORD, &[0u8; 16]).is_err());
    assert!(Vault::unlock(PASSWORD, b"not a vault at all, just some bytes").is_err());
}
