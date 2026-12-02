//! Backups and checks of a database file.
//!
//! - [`backup_to`] writes a consistent copy with SQLite's `VACUUM INTO`. It
//!   reads through its own read-only connection, so it works while the sensor
//!   is running, and it never changes the original file.
//! - [`backup_before_migration`] makes such a copy automatically before a
//!   file is upgraded to a newer schema, next to the database, so an upgrade
//!   can always be undone by putting the copy back.
//! - [`check_database`] runs `PRAGMA integrity_check` and reports the schema
//!   version and row counts, again read-only.

use crate::StoreError;
use crate::schema::SCHEMA_VERSION;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

/// What [`check_database`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseCheck {
    pub schema_version: i64,
    /// `["ok"]` when the file is sound; otherwise SQLite's list of problems.
    pub integrity: Vec<String>,
    pub flows: i64,
    pub alerts: i64,
    pub incidents: i64,
}

impl DatabaseCheck {
    pub fn is_ok(&self) -> bool {
        self.integrity == ["ok"]
    }
}

fn open_read_only(path: &Path) -> Result<Connection, StoreError> {
    // Without SQLITE_OPEN_CREATE: a missing file is an error, never created.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(crate::BUSY_TIMEOUT)?;
    Ok(conn)
}

/// The schema version of an existing file (0 for an empty one).
pub fn schema_version_of(path: &Path) -> Result<i64, StoreError> {
    let conn = open_read_only(path)?;
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// Writes a consistent copy of `source` to `destination`, which must not
/// exist yet.
pub fn backup_to(source: &Path, destination: &Path) -> Result<(), StoreError> {
    let conn = open_read_only(source)?;
    if destination.to_str().is_none() {
        return Err(StoreError::Invalid(
            "the backup path is not valid UTF-8".to_string(),
        ));
    }

    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_parent(parent)?;

    // VACUUM INTO accepts an existing empty file, but it reopens that file by
    // pathname. Never point it at the public destination: build under a
    // private 0700 directory first, then atomically publish without replace.
    // The staging directory shares the destination filesystem so hard_link
    // is an atomic no-overwrite publication, including against symlinks.
    let (staging_dir, staging_path) = create_staging_file(parent)?;
    let staging_text = match staging_path.to_str() {
        Some(path) => path,
        None => {
            return Err(cleanup_staging(
                &staging_dir,
                StoreError::Invalid("the staging path is not valid UTF-8".into()),
            ));
        }
    };
    let vacuum_result = conn.execute("VACUUM INTO ?1", [staging_text]);
    if let Err(error) = vacuum_result {
        return Err(cleanup_staging(&staging_dir, error.into()));
    }

    // If this filesystem disallows hard links, fail safely rather than fall
    // back to a pathname copy/rename that could overwrite a racing entry.
    match fs::hard_link(&staging_path, destination) {
        Ok(()) => match fs::remove_dir_all(&staging_dir) {
            Ok(()) => Ok(()),
            Err(error) => Err(StoreError::Invalid(format!(
                "backup was published at {} but private staging directory {} could not be removed: {error}",
                destination.display(),
                staging_dir.display()
            ))),
        },
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(cleanup_staging(
            &staging_dir,
            StoreError::Invalid(format!(
                "{} already exists (including symlinks); choose another file",
                destination.display()
            )),
        )),
        Err(error) => Err(cleanup_staging(
            &staging_dir,
            StoreError::Invalid(format!(
                "could not safely publish backup at {}: {error}",
                destination.display()
            )),
        )),
    }
}

fn ensure_safe_parent(parent: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        ensure_safe_unix_parent(parent)
    }

    #[cfg(not(unix))]
    {
        let metadata = fs::metadata(parent).map_err(|error| {
            StoreError::Invalid(format!(
                "could not inspect backup directory {}: {error}",
                parent.display()
            ))
        })?;

        if !metadata.is_dir() {
            return Err(StoreError::Invalid(format!(
                "backup parent {} is not a directory",
                parent.display()
            )));
        }

        Ok(())
    }
}

#[cfg(unix)]
fn ensure_safe_unix_parent(parent: &Path) -> Result<(), StoreError> {
    // SQLite's VACUUM INTO accepts a pathname rather than an already-open
    // file descriptor. Validate every path component, without canonicalizing
    // through symlinks, before any staging or publication operation. This is
    // stable against lower-privileged users because every component must be
    // owned by root or this process and not writable by untrusted users (or
    // protected by a sticky bit). A process with the same effective UID, or
    // root, remains inside the trusted boundary and can change these paths.
    let absolute = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| {
                StoreError::Invalid(format!(
                    "could not resolve backup directory {}: {error}",
                    parent.display()
                ))
            })?
            .join(parent)
    };
    let euid = rustix::process::geteuid().as_raw();
    let mut current = PathBuf::from("/");

    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                return Err(StoreError::Invalid(format!(
                    "backup directory {} contains a '..' component; refusing ambiguous pathname output",
                    parent.display()
                )));
            }
            Component::Normal(name) => current.push(name),
            Component::Prefix(_) => {
                return Err(StoreError::Invalid(format!(
                    "backup directory {} has an unsupported path prefix",
                    parent.display()
                )));
            }
        }

        let metadata = fs::symlink_metadata(&current).map_err(|error| {
            StoreError::Invalid(format!(
                "could not inspect backup directory component {}: {error}",
                current.display()
            ))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(StoreError::Invalid(format!(
                "backup directory component {} is a symbolic link; refusing unsafe SQLite pathname output",
                current.display()
            )));
        }
        if !metadata.is_dir() {
            return Err(StoreError::Invalid(format!(
                "backup path component {} is not a directory",
                current.display()
            )));
        }

        let owner = metadata.uid();
        if owner != 0 && owner != euid {
            return Err(StoreError::Invalid(format!(
                "backup directory component {} is not owned by root or the current user; refusing unsafe SQLite pathname output",
                current.display()
            )));
        }

        let mode = metadata.permissions().mode();
        // On Linux, the group mode bits reflect the effective ACL mask. The
        // sticky bit protects entries in shared dirs such as root-owned /tmp.
        let shared_writable = mode & 0o022 != 0;
        let protected_sticky = mode & 0o1000 != 0;
        if shared_writable && !protected_sticky {
            return Err(StoreError::Invalid(format!(
                "backup directory component {} is writable by untrusted users; refusing unsafe SQLite pathname output",
                current.display()
            )));
        }
    }
    Ok(())
}

fn create_staging_file(parent: &Path) -> Result<(PathBuf, PathBuf), StoreError> {
    for _ in 0..128 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|error| {
            StoreError::Invalid(format!("could not generate a private backup name: {error}"))
        })?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let dir = parent.join(format!(".flagman-backup-{suffix}"));
        #[cfg(unix)]
        let builder = {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&dir) {
            Ok(()) => {
                if let Err(error) = make_staging_dir_private(&dir) {
                    let cleanup = fs::remove_dir(&dir);
                    return Err(match cleanup {
                        Ok(()) => error,
                        Err(cleanup_error) => StoreError::Invalid(format!(
                            "could not protect staging directory {} ({error}) or remove it ({cleanup_error})",
                            dir.display()
                        )),
                    });
                }
                let file = dir.join("backup.sqlite");
                let placeholder = private_create(&file);
                match placeholder {
                    Ok(placeholder) => {
                        drop(placeholder);
                        return Ok((dir, file));
                    }
                    Err(error) => {
                        return Err(cleanup_staging(&dir, error));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(StoreError::Invalid(format!(
                    "could not create private staging directory in {}: {error}",
                    parent.display()
                )));
            }
        }
    }
    Err(StoreError::Invalid(format!(
        "could not find an unused private staging directory in {}",
        parent.display()
    )))
}

fn private_create(path: &Path) -> Result<std::fs::File, StoreError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            StoreError::Invalid(format!(
                "{} already exists (including symlinks); choose another file",
                path.display()
            ))
        } else {
            StoreError::Invalid(format!(
                "could not create private backup {}: {error}",
                path.display()
            ))
        }
    })?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| StoreError::Invalid(format!("could not protect backup file: {error}")))?;
    Ok(file)
}

fn make_staging_dir_private(_path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    fs::set_permissions(_path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        StoreError::Invalid(format!(
            "could not protect staging directory {}: {error}",
            _path.display()
        ))
    })?;
    Ok(())
}

fn cleanup_staging(dir: &Path, cause: StoreError) -> StoreError {
    match fs::remove_dir_all(dir) {
        Ok(()) => cause,
        Err(error) if error.kind() == io::ErrorKind::NotFound => cause,
        Err(error) => StoreError::Invalid(format!(
            "{cause}; private staging directory {} could not be removed: {error}",
            dir.display()
        )),
    }
}

/// If `path` holds a database older than this Flagman's schema, copies it to
/// `<path>.before-v<new>-<unix seconds>` and returns that path. Returns
/// `None` for a missing, empty, current or newer file (a newer one is refused
/// later by [`crate::Store::open`], without being changed).
pub fn backup_before_migration(path: &Path, now_secs: i64) -> Result<Option<PathBuf>, StoreError> {
    if !path.exists() {
        return Ok(None);
    }
    let version = schema_version_of(path)?;
    if version == 0 || version >= SCHEMA_VERSION {
        return Ok(None);
    }
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".before-v{SCHEMA_VERSION}-{now_secs}"));
    let destination = PathBuf::from(name);
    backup_to(path, &destination)?;
    Ok(Some(destination))
}

/// Checks a database file without changing it.
pub fn check_database(path: &Path) -> Result<DatabaseCheck, StoreError> {
    let conn = open_read_only(path)?;
    let schema_version = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let integrity = conn
        .prepare("PRAGMA integrity_check")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let count = |table: &str| -> Result<i64, StoreError> {
        // `table` is one of the constants below, never user input.
        Ok(
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })?,
        )
    };
    Ok(DatabaseCheck {
        schema_version,
        integrity,
        flows: count("flows")?,
        alerts: count("alerts")?,
        incidents: count("incidents")?,
    })
}
