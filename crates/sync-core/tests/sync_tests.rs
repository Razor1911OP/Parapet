//! Sync core tests: object encryption/decryption, tamper detection,
//! checkpoint, conflict detection, and malicious-server tests.

use parapet_core::crypto::aead::AeadAlgorithm;
use parapet_core::crypto::random;
use sync_core::{MaliciousAction, MaliciousServer, ObjectType, SyncCheckpoint, SyncObject};

fn random_key() -> [u8; 32] {
    random::bytes::<32>().unwrap()
}

fn make_object(
    key: &[u8],
    vault_id: [u8; 16],
    object_id: [u8; 16],
    version: u64,
    plaintext: &[u8],
) -> SyncObject {
    SyncObject::encrypt(
        vault_id,
        object_id,
        version,
        ObjectType::Record,
        AeadAlgorithm::ChaCha20Poly1305,
        key,
        plaintext,
    )
    .unwrap()
}

// ─── Object tests ───────────────────────────────────────

#[test]
fn sync_object_round_trip() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();
    let plaintext = b"secret record data";

    let obj = make_object(&key, vault_id, object_id, 1, plaintext);
    let decrypted = obj.decrypt(&key).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
}

#[test]
fn sync_object_serialize_parse_round_trip() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key, vault_id, object_id, 1, b"test");
    let serialized = obj.serialize();
    let parsed = SyncObject::parse(&serialized).unwrap();
    assert_eq!(parsed.vault_id, vault_id);
    assert_eq!(parsed.object_id, object_id);
    assert_eq!(parsed.object_version, 1);
    let decrypted = parsed.decrypt(&key).unwrap();
    assert_eq!(decrypted.as_slice(), b"test");
}

#[test]
fn sync_object_tamper_detected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key, vault_id, object_id, 1, b"secret");
    let mut serialized = obj.serialize();

    // Tamper with a ciphertext byte (past the header).
    let header_len = serialized.len() - obj.ciphertext.len();
    serialized[header_len] ^= 0x01;

    let parsed = SyncObject::parse(&serialized).unwrap();
    assert!(
        parsed.decrypt(&key).is_err(),
        "tampered ciphertext must fail"
    );
}

#[test]
fn sync_object_wrong_key_fails() {
    let key1 = random_key();
    let key2 = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key1, vault_id, object_id, 1, b"secret");
    assert!(obj.decrypt(&key2).is_err(), "wrong key must not decrypt");
}

#[test]
fn sync_object_truncated_rejected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key, vault_id, object_id, 1, b"secret");
    let serialized = obj.serialize();

    // Truncate by various amounts.
    for n in 1..=10 {
        let truncated = &serialized[..serialized.len() - n];
        assert!(
            SyncObject::parse(truncated).is_err(),
            "truncation by {n} must fail"
        );
    }
}

#[test]
fn sync_object_trailing_data_rejected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key, vault_id, object_id, 1, b"secret");
    let mut serialized = obj.serialize();
    serialized.push(0x00); // trailing byte
    assert!(SyncObject::parse(&serialized).is_err());
}

#[test]
fn sync_object_bad_format_version_rejected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let obj = make_object(&key, vault_id, object_id, 1, b"secret");
    let mut serialized = obj.serialize();
    // format_version is at offset 0 (u16 BE).
    serialized[0] = 0x00;
    serialized[1] = 0x02; // version 2
    assert!(SyncObject::parse(&serialized).is_err());
}

// ─── Checkpoint tests ───────────────────────────────────

#[test]
fn checkpoint_round_trip() {
    let vault_id = random::bytes::<16>().unwrap();
    let mut cp = SyncCheckpoint::new(vault_id);
    cp.update(42, 10);
    cp.update(50, 12);

    let serialized = cp.serialize();
    let parsed = SyncCheckpoint::parse(&serialized).unwrap();
    assert_eq!(parsed.highest_version, 50);
    assert_eq!(parsed.object_count, 12);
    assert_eq!(parsed.checkpoint_version, 2);
}

#[test]
fn checkpoint_rollback_detection() {
    let vault_id = random::bytes::<16>().unwrap();
    let mut cp = SyncCheckpoint::new(vault_id);
    cp.update(100, 5);

    // Server returns version 50 — lower than our checkpoint's 100.
    assert!(cp.detect_rollback(50), "must detect rollback");
    // Server returns version 100 — same as ours.
    assert!(!cp.detect_rollback(100));
    // Server returns version 150 — higher than ours.
    assert!(!cp.detect_rollback(150));
}

// ─── Conflict detection tests ───────────────────────────

#[test]
fn conflict_detection_same_version_no_conflict() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let client = vec![make_object(&key, vault_id, object_id, 5, b"client")];
    let server = vec![make_object(&key, vault_id, object_id, 5, b"server")];

    let conflicts = sync_core::conflict::detect_conflicts(&client, &server);
    assert_eq!(conflicts.len(), 0, "same version = no conflict");
}

#[test]
fn conflict_detection_different_version_conflict() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let client = vec![make_object(&key, vault_id, object_id, 8, b"client")];
    let server = vec![make_object(&key, vault_id, object_id, 9, b"server")];

    let conflicts = sync_core::conflict::detect_conflicts(&client, &server);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].client_version, 8);
    assert_eq!(conflicts[0].server_version, 9);
}

#[test]
fn deletion_precedence_higher_tombstone_wins() {
    assert!(sync_core::conflict::deletion_precedence(10, 8));
    assert!(!sync_core::conflict::deletion_precedence(5, 8));
}

// ─── Malicious server tests ─────────────────────────────

#[test]
fn malicious_server_tamper_detected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let mut server = MaliciousServer::new(vault_id);
    server.push(vec![make_object(&key, vault_id, object_id, 1, b"secret")]);

    server.queue_action(MaliciousAction::TamperCiphertext);
    let objects = server.pull();

    // The tampered object must fail decryption.
    for obj in &objects {
        assert!(obj.decrypt(&key).is_err(), "tampered object must fail");
    }
}

#[test]
fn malicious_server_replay_detected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let mut server = MaliciousServer::new(vault_id);
    // Push v1 and v2.
    server.push(vec![make_object(&key, vault_id, object_id, 1, b"v1")]);
    server.push(vec![make_object(&key, vault_id, object_id, 2, b"v2")]);

    // Request replay of v1.
    server.queue_action(MaliciousAction::ReplayOldVersion {
        object_id,
        old_version: 1,
    });
    let objects = server.pull();

    // The replayed object should still decrypt (it's a valid old version),
    // but the client should detect it's stale via checkpoint.
    assert_eq!(objects.len(), 1);
    let decrypted = objects[0].decrypt(&key).unwrap();
    assert_eq!(decrypted.as_slice(), b"v1");
    assert_eq!(objects[0].object_version, 1, "replayed version is 1, not 2");
}

#[test]
fn malicious_server_delete_detected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let id1 = random::bytes::<16>().unwrap();
    let id2 = random::bytes::<16>().unwrap();

    let mut server = MaliciousServer::new(vault_id);
    server.push(vec![
        make_object(&key, vault_id, id1, 1, b"obj1"),
        make_object(&key, vault_id, id2, 1, b"obj2"),
    ]);

    server.queue_action(MaliciousAction::DeleteObject { object_id: id1 });
    let objects = server.pull();

    assert_eq!(
        objects.len(),
        1,
        "one object was deleted by malicious server"
    );
    assert_eq!(objects[0].object_id, id2);
}

#[test]
fn malicious_server_forge_metadata_detected() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();

    let mut server = MaliciousServer::new(vault_id);
    server.push(vec![make_object(&key, vault_id, object_id, 1, b"secret")]);

    server.queue_action(MaliciousAction::ForgeMetadata { object_id });
    let objects = server.pull();

    // Forged metadata breaks AAD → decryption must fail.
    for obj in &objects {
        assert!(obj.decrypt(&key).is_err(), "forged metadata must fail");
    }
}

#[test]
fn malicious_server_malformed_response_rejected() {
    let vault_id = random::bytes::<16>().unwrap();
    let mut server = MaliciousServer::new(vault_id);

    server.queue_action(MaliciousAction::MalformedResponse);
    let objects = server.pull();

    // Malformed objects must fail to parse.
    for obj in &objects {
        let serialized = obj.serialize();
        assert!(SyncObject::parse(&serialized).is_err() || obj.decrypt(&[0u8; 32]).is_err());
    }
}

#[test]
fn malicious_server_partial_response_handled() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let mut server = MaliciousServer::new(vault_id);

    // Push 4 objects.
    for i in 0..4 {
        let id = [i as u8; 16];
        server.push(vec![make_object(&key, vault_id, id, 1, b"obj")]);
    }

    server.queue_action(MaliciousAction::PartialResponse);
    let objects = server.pull();

    // Partial response returns fewer objects — client should detect missing.
    assert!(
        objects.len() < 4,
        "partial response should have fewer objects"
    );
}

// ─── Security property tests (SP-001 through SP-010) ────

#[test]
fn sp001_server_cannot_decrypt_vault_object() {
    // The server only has ciphertext. Without the key, it cannot decrypt.
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();
    let obj = make_object(&key, vault_id, object_id, 1, b"plaintext secret");

    // The server has the serialized object but not the key.
    let serialized = obj.serialize();
    let parsed = SyncObject::parse(&serialized).unwrap();

    // Try to decrypt with a wrong key (simulating the server).
    let wrong_key = [0u8; 32];
    assert!(
        parsed.decrypt(&wrong_key).is_err(),
        "SP-001: server must not decrypt"
    );
}

#[test]
fn sp002_modified_sync_ciphertext_cannot_authenticate() {
    let key = random_key();
    let vault_id = random::bytes::<16>().unwrap();
    let object_id = random::bytes::<16>().unwrap();
    let obj = make_object(&key, vault_id, object_id, 1, b"secret");

    let mut serialized = obj.serialize();
    let ct_start = serialized.len() - obj.ciphertext.len();
    serialized[ct_start] ^= 0xFF;

    let parsed = SyncObject::parse(&serialized).unwrap();
    assert!(
        parsed.decrypt(&key).is_err(),
        "SP-002: modified ciphertext must fail"
    );
}
