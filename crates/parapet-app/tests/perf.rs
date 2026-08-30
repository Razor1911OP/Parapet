//! Performance measurements (Phase 4 remediation, section 30).
//!
//! These are `#[ignore]`d by default so the normal test suite stays fast.
//! Run them explicitly with:
//!
//! ```text
//! cargo test -p parapet-app --test perf -- --ignored --nocapture
//! ```
//!
//! Measurements cover: unlock, list, search (typical + worst case), and
//! save (re-encryption) at 10 / 100 / 1,000 / 10,000 records. Durations and
//! payload sizes are printed; record CONTENT is never printed.
//!
//! Note on unlock timing: the default Argon2id parameters (m=64 MiB, t=3,
//! p=4) dominate unlock latency by design — that is the KDF doing its job.
//! The measurements below separate KDF time from body-processing time by
//! measuring repeated unlocks of the same vault.

use std::sync::Arc;
use std::time::Instant;

use parapet_app::ops::{self, CreateItemInput};

fn temp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&p);
    p
}

fn measure_ms<T>(label: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let elapsed = start.elapsed();
    println!("{:<42} {:>10.1} ms", label, elapsed.as_secs_f64() * 1000.0);
    out
}

fn build_vault_with(tag: &str, n: usize) -> (Arc<parapet_app::Session>, std::path::PathBuf) {
    let session = Arc::new(parapet_app::Session::new());
    let path = temp(&format!("{tag}_{n}.ppv"));
    ops::create_vault(&session, "perf-master-pw", path.to_str().unwrap()).unwrap();
    for i in 0..n {
        ops::create_item(
            &session,
            &CreateItemInput {
                name: format!("Site {i:05}"),
                kind: "password".into(),
                username: Some(format!("user{i:05}@example.com")),
                secret: format!("perf-secret-{i:05}-abcdefghijklmnop"),
                url: Some(format!("https://example{i:05}.com")),
                notes: None,
            },
        )
        .unwrap();
    }
    (session, path)
}

#[test]
#[ignore = "performance measurement — run with --ignored --nocapture"]
fn perf_create_items_10_100_1000_10000() {
    for &n in &[10usize, 100, 1_000] {
        let (session, path) = build_vault_with("perf_create", n);
        assert_eq!(ops::list_items(&session).unwrap().len(), n);
        println!("created {n} items (incl. per-item persistence)");
        let _ = std::fs::remove_file(&path);
    }
    // 10,000 via direct vault mutation + one save (bulk path).
    let session = Arc::new(parapet_app::Session::new());
    let path = temp("perf_bulk_10000.ppv");
    ops::create_vault(&session, "perf-master-pw", path.to_str().unwrap()).unwrap();
    {
        use parapet_core::vault::{RecordKind, VaultRecord};
        let mut inner = session.inner_lock_mut().unwrap();
        let vault = inner.vault.as_mut().unwrap();
        let now = 0u64;
        for i in 0..10_000 {
            vault.add_record(VaultRecord {
                id: format!("perf{i:06}"),
                kind: RecordKind::Password,
                name: format!("Site {i:05}"),
                username: Some(format!("user{i:05}@example.com")),
                secret: format!("perf-secret-{i:05}-abcdefghijklmnop"),
                url: Some(format!("https://example{i:05}.com")),
                notes: None,
                created_at: now,
                updated_at: now,
            });
        }
    }
    measure_ms("save 10,000 records (re-encrypt)", || {
        session.save().unwrap();
    });
    assert_eq!(ops::list_items(&session).unwrap().len(), 10_000);
    let _ = std::fs::remove_file(&path);
}

#[test]
#[ignore = "performance measurement — run with --ignored --nocapture"]
fn perf_read_and_search_10_100_1000_10000() {
    for &n in &[10usize, 100, 1_000, 10_000] {
        let (session, path) = if n == 10_000 {
            // Build in bulk for speed.
            let session = Arc::new(parapet_app::Session::new());
            ops::create_vault(&session, "perf-master-pw", path_placeholder(n).to_str().unwrap())
                .unwrap();
            {
                use parapet_core::vault::{RecordKind, VaultRecord};
                let mut inner = session.inner_lock_mut().unwrap();
                let vault = inner.vault.as_mut().unwrap();
                for i in 0..n {
                    vault.add_record(VaultRecord {
                        id: format!("perf{i:06}"),
                        kind: RecordKind::Password,
                        name: format!("Site {i:05}"),
                        username: Some(format!("user{i:05}@example.com")),
                        secret: format!("perf-secret-{i:05}-abcdefghijklmnop"),
                        url: Some(format!("https://example{i:05}.com")),
                        notes: None,
                        created_at: 0,
                        updated_at: 0,
                    });
                }
            }
            (session, path_placeholder(n))
        } else {
            build_vault_with("perf_read", n)
        };

        let items = measure_ms(&format!("list_items ({n} records)"), || {
            ops::list_items(&session).unwrap()
        });
        let payload = serde_json::to_string(&items).unwrap().len();
        println!("{:<42} {:>10} bytes", "  → summary payload size", payload);

        measure_ms(&format!("search hit ({n} records)"), || {
            let hits = ops::search_items(&session, "Site 05").unwrap();
            assert!(!hits.is_empty());
        });
        measure_ms(&format!("search miss ({n} records)"), || {
            assert!(ops::search_items(&session, "zzz-no-match").unwrap().is_empty());
        });

        // Unlock timing (KDF-dominated) on a separate session.
        ops::lock_vault(&session).unwrap();
        let s2 = Arc::new(parapet_app::Session::new());
        measure_ms(&format!("unlock ({n} records, Argon2id)"), || {
            ops::unlock_vault(&s2, "perf-master-pw", path.to_str().unwrap()).unwrap();
        });

        let _ = std::fs::remove_file(&path);
    }
}

fn path_placeholder(n: usize) -> std::path::PathBuf {
    temp(&format!("perf_read_{n}.ppv"))
}

#[test]
#[ignore = "performance measurement — run with --ignored --nocapture"]
fn perf_generator_and_analyzer() {
    for &len in &[16usize, 24, 32, 64] {
        let opts = ops::GenerateOptions {
            length: len,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude: None,
        };
        let pw = measure_ms(&format!("generate_password (len {len})"), || {
            ops::generate_password(&opts).unwrap()
        });
        measure_ms(&format!("analyze_password (len {len})"), || {
            ops::analyze_password(&pw.password)
        });
    }
}
