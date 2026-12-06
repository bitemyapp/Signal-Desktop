//! Non-destructive pre-migration SQLCipher safety backup.
//!
//! Before opening an existing Signal Desktop profile (`~/.config/Signal`) for the
//! first time under Aizu (or when the SQLite file has grown/changed since the last
//! snapshot), copies `sql/db.sqlite` (and any `-wal`/`-shm`) + `config.json` into
//! a private `0700` backup folder under `$XDG_STATE_HOME/aizome/aizu/backups/`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use chrono::Utc;

/// Result of checking/creating a pre-migration backup.
#[derive(Clone, Debug)]
pub struct BackupReceipt {
    pub backup_dir: PathBuf,
    pub created_now: bool,
    pub db_bytes: u64,
}

/// Ensures a private `0600` pre-Aizu safety backup snapshot exists for `profile_dir`
/// before Aizu opens it for the first time.
///
/// Once a valid `pre-aizu-*` snapshot exists for this profile, subsequent launches
/// reuse it rather than duplicating `db.sqlite` on every startup.
pub fn ensure_safety_backup(profile_dir: &Path, state_dir: &Path) -> std::io::Result<Option<BackupReceipt>> {
    let db_path = profile_dir.join("sql").join("db.sqlite");
    if !db_path.exists() {
        return Ok(None);
    }

    let meta = fs::metadata(&db_path)?;
    let backups_root = state_dir.join("backups");
    fs::create_dir_all(&backups_root)?;
    let _ = fs::set_permissions(&backups_root, fs::Permissions::from_mode(0o700));

    // Stable per-profile key so multiple profiles each get one initial safety snapshot
    // without re-copying the entire database on every launch.
    let canonical = fs::canonicalize(profile_dir).unwrap_or_else(|_| profile_dir.to_path_buf());
    let profile_key = canonical.to_string_lossy().into_owned();
    let marker = backups_root.join("initial-profiles");
    if let Ok(existing) = fs::read_to_string(&marker)
        && let Some(line) = existing.lines().find_map(|l| l.strip_prefix(&format!("{profile_key}\t")))
    {
        let prev_dir = PathBuf::from(line.trim());
        if prev_dir.join("sql").join("db.sqlite").is_file() {
            return Ok(Some(BackupReceipt { backup_dir: prev_dir, created_now: false, db_bytes: meta.len() }));
        }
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

    let mut updated = fs::read_to_string(&marker)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with(&format!("{profile_key}\t")))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    updated.push(format!("{profile_key}\t{}", dest.display()));
    fs::write(&marker, format!("{}\n", updated.join("\n")))?;
    let _ = fs::set_permissions(&marker, fs::Permissions::from_mode(0o600));

    Ok(Some(BackupReceipt { backup_dir: dest, created_now: true, db_bytes: meta.len() }))
}
