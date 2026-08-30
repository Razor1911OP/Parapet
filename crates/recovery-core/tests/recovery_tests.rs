//! Recovery tests.

use parapet_core::crypto::kdf::KdfParams;
use recovery_core::{
    create_recovery_package, decode_recovery_key, encode_recovery_key, generate_recovery_key,
    restore_from_package,
};

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

#[test]
fn recovery_key_generation_is_random() {
    let k1 = generate_recovery_key().unwrap();
    let k2 = generate_recovery_key().unwrap();
    assert_ne!(k1.as_ref(), k2.as_ref(), "recovery keys must be random");
}

#[test]
fn recovery_key_encode_decode_round_trip() {
    let key = generate_recovery_key().unwrap();
    let encoded = encode_recovery_key(&key);
    let decoded = decode_recovery_key(&encoded).unwrap();
    assert_eq!(key.as_ref(), decoded.as_ref());
}

#[test]
fn recovery_package_round_trip() {
    let vek = [0xAB; 32];
    let passphrase = b"recovery-passphrase-123";

    let package = create_recovery_package(&vek, passphrase, fast_params()).unwrap();
    let restored_vek = restore_from_package(&package, passphrase).unwrap();

    assert_eq!(restored_vek.as_slice(), &vek);
}

#[test]
fn recovery_package_wrong_passphrase_fails() {
    let vek = [0xCD; 32];
    let package = create_recovery_package(&vek, b"correct", fast_params()).unwrap();

    assert!(restore_from_package(&package, b"wrong").is_err());
}

#[test]
fn recovery_package_tamper_detected() {
    let vek = [0xEF; 32];
    let mut package = create_recovery_package(&vek, b"pw", fast_params()).unwrap();

    // Flip a byte near the end.
    let last = package.len() - 1;
    package[last] ^= 0x01;

    assert!(restore_from_package(&package, b"pw").is_err());
}

#[test]
fn recovery_package_bad_magic_rejected() {
    let package = create_recovery_package(&[0; 32], b"pw", fast_params()).unwrap();
    let mut bad = package.clone();
    bad[0] = b'X';
    assert!(restore_from_package(&bad, b"pw").is_err());
}
