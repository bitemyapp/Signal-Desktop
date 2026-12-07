//! Entrypoint for `aizome-aizu` (Aizu 合図 — Native Signal client for Aizome).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use aizu_app::instance::try_handoff_existing;
use aizu_app::{AizuApp, LaunchOptions};
use aizu_core::NativeCore;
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
    let live_client_active = aizu_core::db::is_profile_locked_by_another_process(&profile.path);
    println!(
        "Starting native Rust Signal core (read-only, offline={}, live_client={}) using {} ({})…",
        opts.offline_only,
        live_client_active,
        profile.path.display(),
        cand.label
    );
    let t0 = Instant::now();
    let core = match NativeCore::spawn(|_| {}) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("verify-core: spawn failed: {e}");
            return 5;
        }
    };
    let init = match core.init_read_only(&profile.path, key) {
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
    // Hold the exclusive profile lock strictly across any authenticated verify-core socket
    // probe so there is ZERO TOCTOU window where another client could start and receive HTTP 4409.
    // If another client already holds the profile, stay strictly passive (zero auth WS, zero writes!).
    let verify_auth_lock = if !opts.offline_only && init.status == "linked" {
        aizu_core::db::try_acquire_profile_writer_lock_no_reclaim(&profile.path).ok()
    } else {
        None
    };
    let live_client_active = verify_auth_lock.is_none();
    if !opts.offline_only && init.status == "linked" {
        if live_client_active {
            // Never open a duplicate authenticated linked-device WebSocket while Desktop or
            // another Aizu process is live (Signal closes the live client with HTTP 4409!).
            socket_label = "Passive(live-client)";
        } else {
            match core.connect_read_only_for_verify() {
                Ok(()) => socket_label = "Connected",
                Err(e) => {
                    eprintln!("verify-core: read-only socket connect failed: {e}");
                    core.shutdown();
                    drop(verify_auth_lock);
                    return 10;
                }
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
        if live_client_active {
            "skipped(live-client)".to_owned()
        } else {
            core.probe_calling_relays().unwrap_or_else(|e| format!("err({e})"))
        }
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
    drop(verify_auth_lock);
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
