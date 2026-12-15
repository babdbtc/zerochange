//! Shared SQLite initialization, permission hardening, schema migration, and timestamp helpers.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use zerochange_proto::RoundMode;

use crate::CoreError;

/// Opens a SQLite database (or in-memory DB when `path` is `None`), sets `0o600` permissions on
/// Unix, and applies durability/concurrency PRAGMAs (`busy_timeout`, `foreign_keys`, `WAL`, `FULL`).
pub(crate) fn open_sqlite_db(path: Option<&Path>, label: &str) -> Result<Connection, CoreError> {
    let db = match path {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        CoreError::Other(format!(
                            "failed to create {label} directory '{}': {e}",
                            parent.display()
                        ))
                    })?;
                }
            }
            let conn = Connection::open(path)?;
            restrict_file_permissions_0600(path)?;
            conn.execute_batch(
                "PRAGMA busy_timeout = 5000;
                 PRAGMA foreign_keys = ON;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;",
            )?;
            // Restrict WAL/SHM sidecar files if SQLite created them.
            restrict_sqlite_sidecars(path);
            conn
        }
        None => {
            let conn = Connection::open_in_memory()?;
            conn.execute_batch(
                "PRAGMA busy_timeout = 5000;
                 PRAGMA foreign_keys = ON;",
            )?;
            conn
        }
    };
    Ok(db)
}

/// Checks whether `table` already contains `column` via `PRAGMA table_info`.
pub(crate) fn table_has_column(
    db: &Connection,
    table: &str,
    column: &str,
) -> Result<bool, rusqlite::Error> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = db.prepare(&sql)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn round_mode_to_str(mode: RoundMode) -> &'static str {
    match mode {
        RoundMode::CoinJoin => "coin_join",
        RoundMode::PayJoin => "pay_join",
        RoundMode::ChangeSweep => "change_sweep",
    }
}

pub(crate) fn round_mode_from_str(s: &str) -> Result<RoundMode, CoreError> {
    match s {
        "coin_join" => Ok(RoundMode::CoinJoin),
        "pay_join" => Ok(RoundMode::PayJoin),
        "change_sweep" => Ok(RoundMode::ChangeSweep),
        other => Err(CoreError::Validation(format!(
            "unknown round mode in state DB: '{other}'"
        ))),
    }
}

fn restrict_file_permissions_0600(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    CoreError::Other(format!(
                        "failed to set 0600 permissions on '{}': {e}",
                        path.display()
                    ))
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn restrict_sqlite_sidecars(path: &Path) {
    #[cfg(unix)]
    {
        for suffix in ["-wal", "-shm"] {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = std::path::PathBuf::from(os);
            let _ = restrict_file_permissions_0600(&sidecar);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}
