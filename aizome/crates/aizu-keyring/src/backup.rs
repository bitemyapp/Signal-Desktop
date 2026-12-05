//! Non-destructive pre-migration SQLCipher safety backup.
//!
//! Before opening an existing Signal Desktop profile (`~/.config/Signal`) for the
//! first time under Aizu (or when the SQLite file has grown/changed since the last
//! snapshot), copies `sql/db.sqlite` (and any `-wal`/`-shm`) + `config.json` into
//! a private `0700` backup folder under `$XDG_STATE_HOME/aizome/aizu/backups/`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::Utc;

/// Result of checking/creating a pre-migration backup.
#[derive(Clone, Debug)]
pub struct BackupReceipt {
    pub backup_dir: PathBuf,
    pub created_now: bool,
    pub db_bytes: u64,
}

/// Ensures a private `0600` backup snapshot exists for `profile_dir` before
/// Aizu opens it with Signal-Desktop's SQLCipher migrator.
pub fn ensure_safety_backup(profile_dir: &Path, state_dir: &Path) -> std::io::Result<Option<BackupReceipt>> {
    let db_path = profile_dir.join("sql").join("db.sqlite");
    if !db_path.exists() {
        return Ok(None);
    }

    let meta = fs::metadata(&db_path)?;
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let fingerprint = format!("{}-{mtime}", meta.len());

    let backups_root = state_dir.join("backups");
    fs::create_dir_all(&backups_root)?;
    let _ = fs::set_permissions(&backups_root, fs::Permissions::from_mode(0o700));

    let marker = backups_root.join("last-fingerprint");
    if let Ok(prev) = fs::read_to_string(&marker)
        && prev.trim() == fingerprint
    {
        return Ok(Some(BackupReceipt { backup_dir: backups_root, created_now: false, db_bytes: meta.len() }));
    }

    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let dest = backups_root.join(format!("pre-aizu-{stamp}"));
    fs::create_dir_all(&dest)?;
    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o700));

    let sql_dest = dest.join("sql");
    fs::create_dir_all(&sql_dest)?;
    let _ = fs::set_permissions(&sql_dest, fs::Permissions::from_mode(0o700));

    for name in ["db.sqlite", "db.sqlite-wal", "db.sqlite-shm"] {
        let src = profile_dir.join("sql").join(name);
        if src.exists() {
            let dst = sql_dest.join(name);
            fs::copy(&src, &dst)?;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
        }
    }

    let cfg_src = profile_dir.join("config.json");
    if cfg_src.exists() {
        let cfg_dst = dest.join("config.json");
        fs::copy(&cfg_src, &cfg_dst)?;
        let _ = fs::set_permissions(&cfg_dst, fs::Permissions::from_mode(0o600));
    }

    fs::write(&marker, format!("{fingerprint}\n"))?;
    let _ = fs::set_permissions(&marker, fs::Permissions::from_mode(0o600));

    Ok(Some(BackupReceipt { backup_dir: dest, created_now: true, db_bytes: meta.len() }))
}
