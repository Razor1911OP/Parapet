//! Backup tests.

use backup_core::{create_backup, restore_backup, verify_backup, BACKUP_MAGIC};
use parapet_core::crypto::aead::AeadAlgorithm;
use parapet_core::crypto::kdf::KdfParams;

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

#[test]
fn backup_round_trip() {
    let vault_data = b"encrypted vault data goes here";
    let backup = create_backup(
        vault_data,
        b"backup-pw-123",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();

    let restored = restore_backup(&backup, b"backup-pw-123").unwrap();
    assert_eq!(restored.as_slice(), vault_data);
}

#[test]
fn backup_wrong_password_fails() {
    let vault_data = b"secret vault data";
    let backup = create_backup(
        vault_data,
        b"correct-pw",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();

    assert!(restore_backup(&backup, b"wrong-pw").is_err());
}

#[test]
fn backup_verify_correct_password() {
    let vault_data = b"vault data";
    let backup = create_backup(
        vault_data,
        b"pw",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();

    assert!(verify_backup(&backup, b"pw").unwrap());
    assert!(!verify_backup(&backup, b"wrong").unwrap());
}

#[test]
fn backup_tamper_detected() {
    let vault_data = b"vault data";
    let mut backup = create_backup(
        vault_data,
        b"pw",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();

    // Flip a byte in the ciphertext.
    let last = backup.len() - 1;
    backup[last] ^= 0x01;

    assert!(
        restore_backup(&backup, b"pw").is_err(),
        "tampered backup must fail"
    );
}

#[test]
fn backup_bad_magic_rejected() {
    let backup = create_backup(
        b"data",
        b"pw",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();
    let mut bad = backup.clone();
    bad[0] = b'X';
    assert!(restore_backup(&bad, b"pw").is_err());
}

#[test]
fn backup_truncated_rejected() {
    let backup = create_backup(
        b"data",
        b"pw",
        fast_params(),
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();
    assert!(restore_backup(&backup[..30], b"pw").is_err());
}

#[test]
fn backup_aes256gcm_round_trip() {
    let vault_data = b"aes-gcm backup test";
    let backup = create_backup(vault_data, b"pw", fast_params(), AeadAlgorithm::Aes256Gcm).unwrap();
    let restored = restore_backup(&backup, b"pw").unwrap();
    assert_eq!(restored.as_slice(), vault_data);
}
