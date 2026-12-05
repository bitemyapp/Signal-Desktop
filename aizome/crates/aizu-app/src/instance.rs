//! Single-instance lock and handoff socket (`$XDG_RUNTIME_DIR/aizome-app.aizu.sock`).
//!
//! Matches Aizome's single-instance convention (Uta, Hako, Fusen): a second
//! launch sends any `sgnl://` URL or activate signal to the running instance
//! and exits cleanly instead of contending on Signal's SQLCipher lock.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;

use aizome_kit::MsgSender;

pub struct SingleInstance {
    _lock: File,
    sock_path: PathBuf,
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn socket_paths(isolated: bool) -> Option<(PathBuf, PathBuf)> {
    if isolated {
        return None;
    }
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    Some((dir.join("aizome-app.aizu.lock"), dir.join("aizome-app.aizu.sock")))
}

/// Attempts to hand off activation (and optional `sgnl://` arg) to an already running Aizu.
/// Returns `true` if handed off cleanly (caller should exit 0).
pub fn try_handoff_existing(arg: Option<&str>, isolated: bool) -> bool {
    let Some((_, sock_path)) = socket_paths(isolated) else {
        return false;
    };
    let Ok(mut stream) = UnixStream::connect(&sock_path) else {
        return false;
    };
    let msg = arg.unwrap_or("activate");
    let _ = writeln!(stream, "{msg}");
    let _ = stream.flush();
    true
}

/// Acquires the exclusive file lock and listens for future activations.
pub fn acquire<Msg: Send + 'static>(
    isolated: bool,
    sender: MsgSender<Msg>,
    make_msg: impl Fn(String) -> Msg + Send + 'static,
) -> Option<SingleInstance> {
    let (lock_path, sock_path) = socket_paths(isolated)?;
    let lock = OpenOptions::new().create(true).write(true).truncate(false).open(&lock_path).ok()?;

    // Non-blocking exclusive flock guards against racing launches unlinking a live socket.
    let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return None;
    }

    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).ok()?;

    let _ = thread::Builder::new().name("aizu-single-instance".into()).spawn(move || {
        for conn in listener.incoming().flatten() {
            let mut line = String::new();
            let mut reader = BufReader::new(conn);
            if reader.read_line(&mut line).is_ok() {
                let _ = sender.send(make_msg(line.trim().to_owned()));
            }
        }
    });

    Some(SingleInstance { _lock: lock, sock_path })
}
