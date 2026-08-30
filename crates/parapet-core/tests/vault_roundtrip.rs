//! Vault round-trip and behavioral tests.

use parapet_core::crypto::aead::AeadAlgorithm;
use parapet_core::crypto::kdf::KdfParams;
use parapet_core::vault::{random_id, RecordKind, Vault, VaultRecord};

/// Small/fast KDF parameters so the test suite stays quick. The default
/// 64 MiB / t=3 / p=4 parameters are validated by the Argon2 KAT and used by
/// the CLI; here we only exercise the plumbing.
fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

fn make_record(name: &str, secret: &str) -> VaultRecord {
    VaultRecord {
        id: random_id().unwrap(),
        kind: RecordKind::Password,
        name: name.to_string(),
        username: Some("alice".to_string()),
        secret: secret.to_string(),
        url: Some("https://example.com".to_string()),
        notes: None,
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn create_unlock_lock_roundtrip() {
    let data =
        Vault::create_with(b"hunter2", fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap();
    let vault = Vault::unlock(b"hunter2", &data).unwrap();
    assert!(vault.records().is_empty());

    let relocked = vault.lock().unwrap();
    let vault2 = Vault::unlock(b"hunter2", &relocked).unwrap();
    assert!(vault2.records().is_empty());
}

#[test]
fn add_and_retrieve_records() {
    let data = Vault::create_with(b"pw", fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap();
    let mut vault = Vault::unlock(b"pw", &data).unwrap();
    vault.add_record(make_record("github", "s3cret-gh"));
    vault.add_record(make_record("bank", "s3cret-bank"));
    let out = vault.lock().unwrap();

    let vault = Vault::unlock(b"pw", &out).unwrap();
    assert_eq!(vault.records().len(), 2);
    assert_eq!(vault.get("github").unwrap().secret, "s3cret-gh");
    assert_eq!(
        vault.get("bank").unwrap().username.as_deref(),
        Some("alice")
    );
    assert!(vault.get("nope").is_none());
}

#[test]
fn remove_record() {
    let data = Vault::create_with(b"pw", fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap();
    let mut vault = Vault::unlock(b"pw", &data).unwrap();
    vault.add_record(make_record("a", "1"));
    vault.add_record(make_record("b", "2"));
    let removed = vault.remove_record("a");
    assert!(removed.is_some());
    assert_eq!(vault.records().len(), 1);
    assert!(vault.get("a").is_none());
    assert!(vault.get("b").is_some());
}

#[test]
fn aes256gcm_vault_roundtrip() {
    let data = Vault::create_with(b"pw", fast_params(), AeadAlgorithm::Aes256Gcm).unwrap();
    let mut vault = Vault::unlock(b"pw", &data).unwrap();
    vault.add_record(make_record("x", "secret-aes"));
    let out = vault.lock().unwrap();

    let vault = Vault::unlock(b"pw", &out).unwrap();
    assert_eq!(vault.get("x").unwrap().secret, "secret-aes");
}

#[test]
fn relock_rotates_keys_and_produces_different_bytes() {
    let data = Vault::create_with(b"pw", fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap();
    let vault = Vault::unlock(b"pw", &data).unwrap();
    let relocked = vault.lock().unwrap();

    // Same logical content, but the VEK and nonces are rotated on lock.
    assert_ne!(data, relocked);

    let vault2 = Vault::unlock(b"pw", &relocked).unwrap();
    assert!(vault2.records().is_empty());
}

#[test]
fn vault_magic_prefix() {
    let data = Vault::create_with(b"pw", fast_params(), AeadAlgorithm::ChaCha20Poly1305).unwrap();
    assert_eq!(&data[..4], b"PRPT");
}
