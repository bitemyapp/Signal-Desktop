//! Entrypoint for `aizome-aizu` (Aizu 合図 — Native Signal client for Aizome).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use aizu_app::instance::try_handoff_existing;
use aizu_app::{AizuApp, LaunchOptions};
use aizu_core::NativeCore;
use aizu_keyring::backup::ensure_safety_backup;
use aizu_keyring::{CandidateStatus, discover_all};

enum Command {
    Run(LaunchOptions),
    CheckKeyring(LaunchOptions),
    VerifyCore(LaunchOptions),
}

fn parse_args() -> Command {
    let mut opts = LaunchOptions::default();
    let mut check_keyring = false;
    let mut verify_core = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--demo" => {
                opts.demo = true;
                opts.isolated_instance = true;
            }
            "--choose-keyring" => opts.choose_keyring = true,
            "--offline" => opts.offline_only = true,
            "--isolated" => opts.isolated_instance = true,
            "--check-keyring" => check_keyring = true,
            "--verify-core" => verify_core = true,
            "--profile" => {
                if let Some(p) = args.next() {
                    opts.profile = Some(PathBuf::from(p));
                }
            }
            "--core-dir" => {
                // Legacy flag accepted as a no-op (Signal core is now pure Rust in-process).
                let _ = args.next();
            }
            "--help" | "-h" => {
                println!(
                    "aizome-aizu — Aizu (Native pure-Rust Signal client for Aizome)\n\n\
                     OPTIONS:\n\
                     \x20 --demo              Run offline with fictional conversations (no keyring/network)\n\
                     \x20 --profile <DIR>     Open a specific Signal profile directory\n\
                     \x20 --choose-keyring    Always open the multi-source keyring & profile chooser\n\
                     \x20 --offline           Start Signal core offline (testing)\n\
                     \x20 --isolated          Skip single-instance handoff\n\
                     \x20 --check-keyring     Print non-sensitive profile & keyring discovery summary and exit\n\
                     \x20 --verify-core       Verify native Signal core startup/unlock (no personal data printed)\n"
                );
                std::process::exit(0);
            }
            other if other.starts_with("sgnl://") => {
                opts.open_uri = Some(other.to_owned());
            }
            _ => {}
        }
    }
    if verify_core {
        Command::VerifyCore(opts)
    } else if check_keyring {
        Command::CheckKeyring(opts)
    } else {
        Command::Run(opts)
    }
}

fn run_check_keyring(opts: &LaunchOptions) -> i32 {
    let report = discover_all(opts.profile.as_deref(), Duration::from_secs(4));
    println!("Secret Service: {}", if report.secret_service_available { "available" } else { "unavailable" });
    if let Some(err) = &report.secret_service_error {
        println!("Secret Service note: {err}");
    }
    println!("Profiles discovered: {}", report.profiles.len());
    for res in &report.profiles {
        println!(
            "  - {} [{}] db={} ({} bytes) backend={}",
            res.profile.label,
            res.profile.path.display(),
            res.profile.has_db,
            res.profile.db_size_bytes,
            res.profile.safe_storage_backend.as_deref().unwrap_or("none"),
        );
        for c in &res.candidates {
            let status = match c.status {
                CandidateStatus::Verified => "VERIFIED",
                CandidateStatus::WrongKey => "wrong-key",
                CandidateStatus::Locked => "LOCKED",
            };
            println!("      [{status}] {} — {}", c.label, c.detail);
        }
    }
    match report.auto_select(opts.profile.as_deref()) {
        Some((p, c)) => {
            println!("Auto-select: YES ({} via {})", p.path.display(), c.label);
            0
        }
        None => {
            println!("Auto-select: NO (will open Keyring & Profile Chooser)");
            1
        }
    }
}

fn run_verify_core(opts: &LaunchOptions) -> i32 {
    let report = discover_all(opts.profile.as_deref(), Duration::from_secs(4));
    let Some((profile, cand)) = report.auto_select(opts.profile.as_deref()) else {
        eprintln!("verify-core: no unambiguous verified profile/key found (run --check-keyring)");
        return 2;
    };
    let Some(key) = &cand.resolved_key else {
        eprintln!("verify-core: verified candidate missing key");
        return 2;
    };
    if profile.has_db {
        let state_dir = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/")).join(".local/state")
            })
            .join("aizome/aizu");
        match ensure_safety_backup(&profile.path, &state_dir) {
            Ok(Some(b)) => println!("Safety backup created: {}", b.backup_dir.display()),
            Ok(None) => println!("Safety backup: already exists"),
            Err(e) => {
                eprintln!("verify-core: backup failed: {e}");
                return 4;
            }
        }
    }
    println!(
        "Starting native Rust Signal core (offline={}) using {} ({})…",
        opts.offline_only,
        profile.path.display(),
        cand.label
    );
    let t0 = Instant::now();
    let (sock_tx, sock_rx) = std::sync::mpsc::channel::<aizu_protocol::SocketStatusSnapshot>();
    let core = match NativeCore::spawn(move |ev| {
        if let aizu_protocol::CoreEvent::SocketStatus(s) = ev {
            let _ = sock_tx.send(s);
        }
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("verify-core: spawn failed: {e}");
            return 5;
        }
    };
    let init = match core.init(&profile.path, key, opts.offline_only) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("verify-core: init failed: {e}");
            core.shutdown();
            return 6;
        }
    };
    let convos = match core.list_conversations() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("verify-core: list_conversations failed: {e}");
            core.shutdown();
            return 7;
        }
    };
    let sample_msg_count = if let Some(first) = convos.first() {
        match core.get_messages(&first.id, None, 40) {
            Ok((msgs, _has_more)) => msgs.len(),
            Err(e) => {
                eprintln!("verify-core: get_messages failed: {e}");
                core.shutdown();
                return 8;
            }
        }
    } else {
        0
    };
    let search_hits = match core.search_messages("the", None, 10) {
        Ok(hits) => hits.len(),
        Err(e) => {
            eprintln!("verify-core: search_messages failed: {e}");
            core.shutdown();
            return 9;
        }
    };
    let mut socket_label = init.socket_status.display_label();
    if !opts.offline_only && init.status == "linked" {
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match sock_rx.recv_timeout(rem) {
                Ok(snap) => {
                    socket_label = snap.display_label();
                    if snap.is_connected() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    let mut sample_image_status = "none".to_owned();
    'find_img: for c in convos.iter().take(15) {
        if let Ok((msgs, _)) = core.get_messages(&c.id, None, 40) {
            for m in msgs.iter().rev() {
                for att in &m.attachments {
                    if att.is_image() {
                        sample_image_status = match core.resolve_attachment(&m.id, att.index, true) {
                            Ok(resolved) => match resolved.path {
                                Some(p) => match aizu_app::media::decode_image_file(std::path::Path::new(&p), 640) {
                                    Ok(img) => {
                                        let (w, h) = img.pixel_size();
                                        format!("ok({w}x{h},pending={})", att.pending)
                                    }
                                    Err(e) => format!("decode-err({e})"),
                                },
                                None => format!("no-path(pending={})", att.pending),
                            },
                            Err(e) => format!("resolve-err({e})"),
                        };
                        break 'find_img;
                    }
                }
            }
        }
    }
    let calling_probe = if !opts.offline_only && init.status == "linked" {
        core.probe_calling_relays().unwrap_or_else(|e| format!("err({e})"))
    } else {
        "offline".to_owned()
    };
    let sealed_probe = if !opts.offline_only && init.status == "linked" {
        match core.probe_sealed_sender_and_groups() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("verify-core: sealed/group send readiness probe failed: {e}");
                core.shutdown();
                return 10;
            }
        }
    } else {
        "offline".to_owned()
    };
    let metrics = core.get_metrics().ok();
    let boot_ms = t0.elapsed().as_millis();
    let t_shut = Instant::now();
    core.shutdown();
    let shutdown_ms = t_shut.elapsed().as_millis();
    println!(
        "Core OK: signal=v{} status={} socket={} conversations={} sample_msgs={} search_hits={} sample_img={} calling=[{}] sealed=[{}] rss={:.1} MiB anon={:.1} MiB boot={}ms shutdown={}ms",
        init.signal_version,
        init.status,
        socket_label,
        convos.len(),
        sample_msg_count,
        search_hits,
        sample_image_status,
        calling_probe,
        sealed_probe,
        metrics.as_ref().map_or(0.0, |m| m.rss_bytes as f64 / (1024.0 * 1024.0)),
        metrics.as_ref().map_or(0.0, |m| m.heap_used_bytes as f64 / (1024.0 * 1024.0)),
        boot_ms,
        shutdown_ms,
    );
    0
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    match parse_args() {
        Command::CheckKeyring(opts) => std::process::exit(run_check_keyring(&opts)),
        Command::VerifyCore(opts) => std::process::exit(run_verify_core(&opts)),
        Command::Run(opts) => {
            if !opts.isolated_instance && try_handoff_existing(opts.open_uri.as_deref(), false) {
                return;
            }
            aizome_kit::run(AizuApp::new(opts));
        }
    }
}
