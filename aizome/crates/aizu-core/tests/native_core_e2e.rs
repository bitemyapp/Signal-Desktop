//! End-to-end tests for Aizu's pure-Rust Signal core (`aizu-core`).
//!
//! Verifies real SQLCipher database creation, wrong-key rejection, reopen with
//! the right key, conversation/message persistence, FTS5 `signal_tokenizer`
//! search, `mark_read` persistence across reopen, RSS metrics, and fast shutdown
//! — with zero Node.js processes.

use std::time::Instant;

use aizu_core::NativeCore;
use aizu_core::db::SignalDb;
use aizu_keyring::os_crypt::SecretHexKey;
use aizu_protocol::CoreError;
use serde_json::json;

#[test]
fn native_rust_signal_core_lifecycle_and_bad_key_rejection() {
    let profile = tempfile::tempdir().expect("tempdir");
    let good_key = SecretHexKey::parse("42".repeat(32)).expect("valid hex key");
    let bad_key = SecretHexKey::parse("99".repeat(32)).expect("valid hex key");

    // 1. Fresh profile bootstrap + metrics + fast shutdown
    let core = NativeCore::spawn(|_| {}).expect("spawn NativeCore");
    let init = core
        .init(profile.path(), &good_key, true)
        .expect("init fresh SQLCipher DB");
    assert_eq!(init.status, "unlinked");
    assert_eq!(init.conversation_count, 0);
    assert!(
        init.signal_version.contains("rust"),
        "expected pure-Rust engine version, got {}",
        init.signal_version
    );

    let metrics = core.get_metrics().expect("get_metrics");
    assert!(metrics.rss_bytes > 0, "expected positive process RSS");
    assert_eq!(metrics.pid, std::process::id());

    let t_shut = Instant::now();
    core.shutdown();
    assert!(
        t_shut.elapsed().as_millis() < 500,
        "shutdown took {:?} — expected < 500ms",
        t_shut.elapsed()
    );

    // 2. Wrong database key MUST be rejected cleanly as CoreError::BadDatabaseKey
    let core_bad = NativeCore::spawn(|_| {}).expect("spawn NativeCore for bad key");
    let err = core_bad
        .init(profile.path(), &bad_key, true)
        .expect_err("wrong key must be rejected");
    assert!(
        matches!(err, CoreError::BadDatabaseKey { .. }),
        "expected BadDatabaseKey, got: {err:?}"
    );
    core_bad.shutdown();

    // 3. Reopen with right key, write conversations + messages, verify FTS5 search & mark_read persistence
    {
        let mut db = SignalDb::open(profile.path(), &good_key).expect("open SignalDb directly");
        let cid = db
            .ensure_direct_conversation("11111111-1111-1111-1111-111111111111", Some("Alice"))
            .expect("create conversation");
        let msg = json!({
            "id": "msg-test-1",
            "conversationId": cid,
            "type": "incoming",
            "body": "pure rust libsignal rocket launch",
            "sent_at": 1_700_000_001_000u64,
            "received_at": 1_700_000_001_000u64,
            "sourceServiceId": "11111111-1111-1111-1111-111111111111",
        });
        db.save_message(&msg, true).expect("save unread incoming message");
        db.close_clean();
    }

    let core_reopen = NativeCore::spawn(|_| {}).expect("spawn NativeCore for reopen");
    let init2 = core_reopen
        .init(profile.path(), &good_key, true)
        .expect("reopen with good key");
    assert_eq!(init2.conversation_count, 1);

    let convos = core_reopen.list_conversations().expect("list_conversations");
    assert_eq!(convos.len(), 1);
    let cid = convos[0].id.clone();
    assert_eq!(convos[0].unread_count, 1);

    // Search via FTS5 (`signal_tokenizer`)
    let hits = core_reopen
        .search_messages("libsignal", None, 10)
        .expect("search_messages");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].message.id, "msg-test-1");

    // Mark read, then shut down and reopen to confirm unreadCount stays 0 on disk!
    core_reopen.mark_read(&cid).expect("mark_read");
    let after_read = core_reopen.get_conversation(&cid).expect("get_conversation");
    assert_eq!(after_read.unread_count, 0);
    core_reopen.shutdown();

    let core_verify = NativeCore::spawn(|_| {}).expect("spawn NativeCore to verify persistence");
    core_verify
        .init(profile.path(), &good_key, true)
        .expect("reopen after mark_read");
    let convos_after = core_verify.list_conversations().expect("list_conversations after reopen");
    assert_eq!(convos_after[0].unread_count, 0, "mark_read must persist across restarts");
    core_verify.shutdown();
}
