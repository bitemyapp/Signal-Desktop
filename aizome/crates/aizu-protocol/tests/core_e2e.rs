//! End-to-end Rust <-> Node 24 headless Signal-Desktop core integration test.
//!
//! Spawns the real Rolldown-bundled `aizome/core/dist/core.cjs` over a private
//! `0600` Unix socket, initializes a disposable SQLCipher database, verifies
//! metrics & conversation listing, verifies immediate non-wedging rejection on
//! a wrong SQLCipher key (`BadDatabaseKey`), and confirms clean reopening with
//! the right key.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aizu_keyring::os_crypt::SecretHexKey;
use aizu_protocol::{CoreConfig, CoreError, CoreEvent, CoreHandle, CoreLaunchPaths};

fn discover_repo_core() -> Option<CoreLaunchPaths> {
    let core_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../core/dist");
    if !core_dir.join("core.cjs").is_file() {
        return None;
    }
    CoreLaunchPaths::discover(Some(&core_dir)).ok()
}

#[test]
fn real_headless_signal_core_lifecycle_and_bad_key_rejection() {
    let Some(paths) = discover_repo_core() else {
        eprintln!("skipping core_e2e: core/dist/core.cjs not built");
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let right_key = SecretHexKey::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into())
        .expect("valid hex key");
    let wrong_key = SecretHexKey::parse("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into())
        .expect("valid hex key");

    // 1. Fresh encrypted SQLCipher profile boot + RPCs + clean shutdown.
    let events: Arc<Mutex<Vec<CoreEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let core = CoreHandle::spawn(CoreConfig { paths: paths.clone(), offline_only: true }, move |ev| {
        events_cb.lock().unwrap().push(ev);
    })
    .expect("spawn headless Signal core");

    let init = core.init(tmp.path(), &right_key, true).expect("init fresh SQLCipher DB");
    assert_eq!(init.status, "unlinked", "fresh DB should report unlinked");
    assert!(!init.signal_version.is_empty());

    let convos = core.list_conversations().expect("list conversations");
    assert!(convos.is_empty());

    let metrics = core.get_metrics().expect("get metrics");
    assert!(metrics.rss_bytes > 0, "expected positive Node RSS");
    assert!(metrics.pid > 0);
    eprintln!(
        "[core_e2e] Signal v{} core RSS={:.1} MiB heap={:.1} MiB",
        init.signal_version,
        metrics.rss_bytes as f64 / (1024.0 * 1024.0),
        metrics.heap_used_bytes as f64 / (1024.0 * 1024.0),
    );

    core.shutdown();

    // 2. Re-open same DB with WRONG key: must fail immediately with BadDatabaseKey (never hang!).
    let t0 = Instant::now();
    let core_bad = CoreHandle::spawn(CoreConfig { paths: paths.clone(), offline_only: true }, |_| {})
        .expect("spawn core for wrong-key test");
    let err = core_bad.init(tmp.path(), &wrong_key, true).expect_err("wrong SQLCipher key must be rejected");
    let elapsed = t0.elapsed();
    assert!(matches!(err, CoreError::BadDatabaseKey { .. }), "expected BadDatabaseKey, got: {err:?}");
    assert!(elapsed.as_secs() < 10, "wrong-key rejection took too long: {elapsed:?}");
    eprintln!("[core_e2e] wrong key rejected in {:.0} ms: {err}", elapsed.as_secs_f64() * 1000.0);
    core_bad.shutdown();

    // 3. Re-open same DB with RIGHT key: succeeds cleanly!
    let core_reopen =
        CoreHandle::spawn(CoreConfig { paths, offline_only: true }, |_| {}).expect("spawn core for reopen test");
    let init2 = core_reopen.init(tmp.path(), &right_key, true).expect("reopen with right key");
    assert_eq!(init2.status, "unlinked");
    core_reopen.shutdown();
}
