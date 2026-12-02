// Tests of schema migration and idempotent batch writes. Every test works on
// a disposable copy in a temporary folder, never on a real database.

use super::*;
use flagman_core::engine::Output;
use flagman_core::flow::{Endpoint, FlowEnd, FlowRecord, Protocol, TcpOutcome};
use flagman_core::time::Timestamp;
use flagman_core::traffic::{TrafficClass, TrafficMinute};
use rusqlite::ffi;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

/// A database written by the original Flagman 0.1.0 (schema 1): a replay of
/// `testdata/pcap/lab-attack-chain.pcap`.
const V1_FIXTURE: &str = "testdata/schema-v1-attack-chain.sqlite3";

#[cfg(unix)]
fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[cfg(not(unix))]
fn private_tempdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn copy_of_v1_fixture(dir: &tempfile::TempDir) -> PathBuf {
    let path = dir.path().join("flagman.db");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(V1_FIXTURE),
        &path,
    )
    .unwrap();
    path
}

fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn user_version(conn: &Connection) -> i64 {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn flow(at: i64) -> Output {
    Output::Flow(FlowRecord {
        protocol: Protocol::Tcp,
        initiator: Endpoint {
            ip: "192.168.1.66".parse().unwrap(),
            port: 40_000,
        },
        responder: Endpoint {
            ip: "192.168.1.10".parse().unwrap(),
            port: 22,
        },
        first_seen: Timestamp(at),
        last_seen: Timestamp(at + 500),
        packets_fwd: 3,
        packets_rev: 2,
        bytes_fwd: 100,
        bytes_rev: 0,
        tcp_outcome: Some(TcpOutcome::Rejected),
        end: FlowEnd::Closed,
    })
}

fn traffic(packets: u64) -> Output {
    Output::Traffic(TrafficMinute {
        minute: Timestamp(0),
        class: TrafficClass::Tcp,
        packets,
        bytes: packets * 100,
    })
}

fn packets_counted(store: &Store) -> i64 {
    store
        .conn
        .query_row(
            "SELECT COALESCE(SUM(packets), 0) FROM traffic_minutes",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn a_version_1_database_is_migrated_and_keeps_its_data() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    let before = raw(&path);
    assert_eq!(user_version(&before), 1);
    let counts: Vec<i64> = ["flows", "alerts", "incidents", "traffic_minutes"]
        .iter()
        .map(|table| count(&before, table))
        .collect();
    assert_eq!(counts, vec![1_015, 3, 1, 2]);
    drop(before);

    let store = Store::open(&path).unwrap();
    assert_eq!(user_version(&store.conn), SCHEMA_VERSION);
    let after: Vec<i64> = ["flows", "alerts", "incidents", "traffic_minutes"]
        .iter()
        .map(|table| count(&store.conn, table))
        .collect();
    assert_eq!(after, counts, "no row lost or added");
    assert_eq!(count(&store.conn, "writer_ledger"), 0);
    let incidents = store
        .incidents(&IncidentFilter {
            limit: 10,
            ..IncidentFilter::default()
        })
        .unwrap();
    assert_eq!(incidents.len(), 1, "the API still reads the old data");
    drop(store);
    // Opening an up-to-date file again changes nothing.
    let again = Store::open(&path).unwrap();
    assert_eq!(user_version(&again.conn), SCHEMA_VERSION);
}

#[test]
fn a_failed_migration_leaves_the_file_at_its_old_version() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    // An object already named like the new table makes step 2 fail.
    raw(&path)
        .execute_batch("CREATE VIEW writer_ledger AS SELECT 1 AS x;")
        .unwrap();

    assert!(Store::open(&path).is_err());

    let conn = raw(&path);
    assert_eq!(user_version(&conn), 1, "the version did not move");
    assert_eq!(count(&conn, "flows"), 1_015, "the data is intact");
}

#[test]
fn a_database_from_a_newer_flagman_is_refused_untouched() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    raw(&path)
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    let error = Store::open(&path).err().expect("refused");
    assert!(matches!(error, StoreError::NewerSchema { .. }));
    assert!(!error.is_transient());
    assert_eq!(user_version(&raw(&path)), SCHEMA_VERSION + 1);
}

#[test]
fn a_batch_is_applied_once_and_a_retry_is_recognised() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("s1", Timestamp(0)).unwrap();
    assert_eq!(store.applied_sequence("s1").unwrap(), Some(0));

    let batch = [flow(0), traffic(5)];
    let first = store.write_batch("s1", 1, &batch, Timestamp(1)).unwrap();
    assert_eq!(first, BatchOutcome::Applied);
    // The retry after an ambiguous commit: same session, same number.
    let again = store.write_batch("s1", 1, &batch, Timestamp(2)).unwrap();
    assert_eq!(again, BatchOutcome::AlreadyApplied);

    assert_eq!(count(&store.conn, "flows"), 1, "the flow is not doubled");
    assert_eq!(packets_counted(&store), 5, "traffic is not added twice");
    assert_eq!(store.applied_sequence("s1").unwrap(), Some(1));
}

#[test]
fn gaps_old_batches_and_unknown_sessions_are_refused_without_writing() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("s1", Timestamp(0)).unwrap();
    store
        .write_batch("s1", 1, &[flow(0)], Timestamp(0))
        .unwrap();
    store
        .write_batch("s1", 2, &[flow(1)], Timestamp(0))
        .unwrap();

    let gap = store.write_batch("s1", 4, &[flow(2)], Timestamp(0));
    assert!(matches!(
        gap,
        Err(StoreError::OutOfOrderBatch {
            sequence: 4,
            applied: 2,
            ..
        })
    ));
    let stale = store.write_batch("s1", 1, &[flow(3)], Timestamp(0));
    assert!(matches!(
        stale,
        Err(StoreError::OutOfOrderBatch { sequence: 1, .. })
    ));
    let unknown = store.write_batch("nobody", 1, &[flow(4)], Timestamp(0));
    assert!(matches!(unknown, Err(StoreError::UnknownSession(_))));
    for error in [gap, stale, unknown] {
        assert!(!error.unwrap_err().is_transient());
    }
    assert_eq!(count(&store.conn, "flows"), 2);
    assert_eq!(store.applied_sequence("s1").unwrap(), Some(2));
}

#[test]
fn sessions_are_independent() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("a", Timestamp(0)).unwrap();
    store.register_writer_session("b", Timestamp(0)).unwrap();
    store.write_batch("a", 1, &[flow(0)], Timestamp(0)).unwrap();
    assert_eq!(
        store.write_batch("b", 1, &[flow(1)], Timestamp(0)).unwrap(),
        BatchOutcome::Applied
    );
    assert!(store.register_writer_session("a", Timestamp(0)).is_err());
}

#[test]
fn a_batch_that_fails_halfway_leaves_no_trace() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("s1", Timestamp(0)).unwrap();
    // The flow insert succeeds, then the traffic insert hits this trigger.
    store
        .conn
        .execute_batch(
            "CREATE TRIGGER fail_traffic BEFORE INSERT ON traffic_minutes
             BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
        )
        .unwrap();
    let error = store
        .write_batch("s1", 1, &[flow(0), traffic(5)], Timestamp(0))
        .unwrap_err();
    assert!(!error.is_transient(), "a constraint abort is permanent");
    assert_eq!(count(&store.conn, "flows"), 0, "the flow was rolled back");
    assert_eq!(store.applied_sequence("s1").unwrap(), Some(0));

    // Once the cause is gone, the same batch number goes through.
    store
        .conn
        .execute_batch("DROP TRIGGER fail_traffic")
        .unwrap();
    assert_eq!(
        store
            .write_batch("s1", 1, &[flow(0), traffic(5)], Timestamp(0))
            .unwrap(),
        BatchOutcome::Applied
    );
}

#[test]
fn old_sessions_are_forgotten_when_a_new_one_starts() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("old", Timestamp(0)).unwrap();
    let month = 31 * 24 * 3_600 * 1_000;
    store
        .register_writer_session("new", Timestamp(month))
        .unwrap();
    assert_eq!(store.applied_sequence("old").unwrap(), None);
    assert_eq!(store.applied_sequence("new").unwrap(), Some(0));
}

#[test]
fn errors_are_classified_by_sqlite_code() {
    let sqlite =
        |code| StoreError::Sqlite(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
    for code in [
        ffi::SQLITE_BUSY,
        ffi::SQLITE_LOCKED,
        ffi::SQLITE_FULL,
        ffi::SQLITE_IOERR,
        ffi::SQLITE_NOMEM,
    ] {
        assert!(sqlite(code).is_transient(), "code {code}");
    }
    for code in [
        ffi::SQLITE_READONLY,
        ffi::SQLITE_CORRUPT,
        ffi::SQLITE_NOTADB,
        ffi::SQLITE_CONSTRAINT,
        ffi::SQLITE_CANTOPEN,
    ] {
        assert!(!sqlite(code).is_transient(), "code {code}");
    }
    assert!(!StoreError::Invalid("x".into()).is_transient());
}

/// A real read-only failure (not a constructed one) is permanent.
#[test]
fn writing_to_a_read_only_database_is_a_permanent_error() {
    let mut store = Store::open_in_memory().unwrap();
    store.register_writer_session("s1", Timestamp(0)).unwrap();
    store.conn.pragma_update(None, "query_only", true).unwrap();
    let error = store
        .write_batch("s1", 1, &[flow(0)], Timestamp(0))
        .unwrap_err();
    assert!(!error.is_transient(), "{error}");
}

/// A real busy failure: another connection holds the write lock.
#[test]
fn a_locked_database_is_a_transient_error() {
    let dir = private_tempdir();
    let path = dir.path().join("flagman.db");
    let mut store = Store::open(&path).unwrap();
    store.register_writer_session("s1", Timestamp(0)).unwrap();
    store
        .conn
        .busy_timeout(std::time::Duration::from_millis(50))
        .unwrap();
    let other = raw(&path);
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let error = store
        .write_batch("s1", 1, &[flow(0)], Timestamp(0))
        .unwrap_err();
    assert!(error.is_transient(), "{error}");
    other.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        store
            .write_batch("s1", 1, &[flow(0)], Timestamp(0))
            .unwrap(),
        BatchOutcome::Applied
    );
}

// ---- Backups, checks and recovery (backup.rs) ----

#[test]
fn an_old_database_is_copied_before_it_is_migrated() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    let backup = backup_before_migration(&path, 1_800_000_000)
        .unwrap()
        .expect("a version 1 file gets a backup");
    assert!(backup.to_string_lossy().ends_with(".before-v2-1800000000"));
    assert_backup_is_private(&backup);
    assert_eq!(
        schema_version_of(&path).unwrap(),
        1,
        "the original is untouched"
    );

    Store::open(&path).unwrap(); // migrates the original
    let copy = check_database(&backup).unwrap();
    assert!(copy.is_ok());
    assert_eq!(copy.schema_version, 1, "the backup keeps the old version");
    assert_eq!((copy.flows, copy.alerts, copy.incidents), (1_015, 3, 1));
    // Once current, no second backup is made.
    assert_eq!(backup_before_migration(&path, 1_800_000_001).unwrap(), None);
}

#[test]
fn no_backup_for_a_missing_or_new_file() {
    let dir = private_tempdir();
    let path = dir.path().join("flagman.db");
    assert_eq!(backup_before_migration(&path, 0).unwrap(), None);
    assert!(!path.exists(), "checking does not create the file");
    Store::open(&path).unwrap();
    assert_eq!(backup_before_migration(&path, 0).unwrap(), None);
}

/// The recovery path for a migration that fails: the file is still at its
/// old version, and the automatic backup restores the same data.
#[test]
fn a_failed_migration_can_be_undone_from_the_automatic_backup() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    raw(&path)
        .execute_batch("CREATE VIEW writer_ledger AS SELECT 1 AS x;")
        .unwrap();
    let backup = backup_before_migration(&path, 1).unwrap().unwrap();
    assert!(Store::open(&path).is_err());
    assert_eq!(schema_version_of(&path).unwrap(), 1);

    // Restore: replace the file (and its WAL files) with the backup.
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    std::fs::copy(&backup, &path).unwrap();
    let restored = check_database(&path).unwrap();
    assert!(restored.is_ok());
    assert_eq!((restored.flows, restored.alerts), (1_015, 3));
}

/// A backup taken while another connection holds the write lock and has
/// uncommitted rows: it succeeds and contains only committed data.
#[test]
fn a_backup_is_consistent_while_the_sensor_writes() {
    let dir = private_tempdir();
    let path = dir.path().join("flagman.db");
    let mut store = Store::open(&path).unwrap();
    store.write_outputs(&[flow(0)]).unwrap();
    let writer = raw(&path);
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    writer
        .execute(
            "INSERT INTO flows (first_seen, last_seen, protocol, src_ip, src_port, dst_ip,
             dst_port, packets_fwd, packets_rev, bytes_fwd, bytes_rev)
             VALUES (1, 2, 'tcp', 'a', 1, 'b', 2, 1, 1, 1, 1)",
            [],
        )
        .unwrap();
    let copy = dir.path().join("copy.db");
    backup_to(&path, &copy).unwrap();
    writer.execute_batch("COMMIT").unwrap();
    assert_eq!(
        check_database(&copy).unwrap().flows,
        1,
        "uncommitted row left out"
    );
    assert_eq!(count(&raw(&path), "flows"), 2);
    assert!(
        backup_to(&path, &copy).is_err(),
        "an existing file is never overwritten"
    );
}

#[cfg(unix)]
fn assert_backup_is_private(path: &Path) {
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600,
        "database backups contain private network data"
    );
}

#[cfg(not(unix))]
fn assert_backup_is_private(_path: &Path) {}

/// Run this helper in a child process with umask 000. Changing umask in the
/// parent test process would affect unrelated tests running at the same time.
#[cfg(unix)]
#[test]
fn backup_permissions_are_private_under_a_permissive_umask() {
    let executable = std::env::current_exe().unwrap();
    let status = Command::new("sh")
        .args([
            "-c",
            "umask 000; exec \"$1\" --ignored --exact ledger_tests::backup_permissions_umask_child --nocapture",
            "sh",
        ])
        .arg(executable)
        .status()
        .expect("could not launch the umask test process");
    assert!(status.success(), "child process failed with {status}");
}

#[cfg(unix)]
#[test]
#[ignore = "run by backup_permissions_are_private_under_a_permissive_umask"]
fn backup_permissions_umask_child() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    let direct = dir.path().join("manual-copy.db");
    backup_to(&path, &direct).unwrap();
    assert_backup_is_private(&direct);

    let automatic = backup_before_migration(&path, 1_800_000_000)
        .unwrap()
        .unwrap();
    assert_backup_is_private(&automatic);
    assert!(check_database(&automatic).unwrap().is_ok());
}

#[cfg(unix)]
#[test]
fn a_backup_refuses_a_symlink_without_changing_its_target() {
    use std::os::unix::fs::symlink;

    let dir = private_tempdir();
    let source = copy_of_v1_fixture(&dir);
    let target = dir.path().join("keep-this.txt");
    std::fs::write(&target, b"do not replace").unwrap();
    let link = dir.path().join("backup.db");
    symlink(&target, &link).unwrap();

    assert!(backup_to(&source, &link).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not replace");
    assert!(
        std::fs::symlink_metadata(link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(unix)]
#[test]
fn a_backup_refuses_a_nonsticky_shared_writable_parent() {
    use std::os::unix::fs::PermissionsExt;

    let dir = private_tempdir();
    let source = copy_of_v1_fixture(&dir);
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let destination = shared.join("backup.db");

    assert!(backup_to(&source, &destination).is_err());
    assert!(!destination.exists());
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_backup_refuses_a_symlink_in_an_ancestor_path_component() {
    use std::os::unix::fs::symlink;

    let dir = private_tempdir();
    let source = copy_of_v1_fixture(&dir);
    let actual = dir.path().join("actual");
    std::fs::create_dir(&actual).unwrap();
    let alias = dir.path().join("alias");
    symlink(&actual, &alias).unwrap();
    let destination = alias.join("backup.db");

    let error = backup_to(&source, &destination).unwrap_err().to_string();
    assert!(error.contains("symbolic link"), "unexpected error: {error}");
    assert_eq!(std::fs::read_dir(&actual).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
}

#[cfg(unix)]
#[test]
fn a_backup_refuses_parent_traversal_components() {
    let dir = private_tempdir();
    let source = copy_of_v1_fixture(&dir);
    let destination = dir.path().join("..").join("backup.db");

    let error = backup_to(&source, &destination).unwrap_err().to_string();
    assert!(
        error.contains("'..' component"),
        "unexpected error: {error}"
    );
    assert!(!dir.path().parent().unwrap().join("backup.db").exists());
}

#[test]
fn a_backup_refuses_an_existing_file_without_overwriting_it() {
    let dir = private_tempdir();
    let source = copy_of_v1_fixture(&dir);
    let destination = dir.path().join("existing.db");
    std::fs::write(&destination, b"keep existing contents").unwrap();

    assert!(backup_to(&source, &destination).is_err());
    assert_eq!(
        std::fs::read(destination).unwrap(),
        b"keep existing contents"
    );
}

#[test]
fn a_failed_backup_removes_its_incomplete_destination() {
    let dir = private_tempdir();
    let source = dir.path().join("not-a-database.db");
    std::fs::write(&source, b"not a sqlite database").unwrap();
    let destination = dir.path().join("failed-copy.db");

    assert!(backup_to(&source, &destination).is_err());
    assert!(
        !destination.exists(),
        "incomplete placeholder was cleaned up"
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "the private staging directory was cleaned up"
    );
}

#[test]
fn a_damaged_file_fails_the_check() {
    let dir = private_tempdir();
    let path = copy_of_v1_fixture(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    // Overwrite the middle of the file (table pages), keep the header.
    let middle = bytes.len() / 2;
    for byte in &mut bytes[middle..middle + 8_192] {
        *byte = 0xA5;
    }
    std::fs::write(&path, bytes).unwrap();
    let damaged = match check_database(&path) {
        Ok(check) => !check.is_ok(),
        Err(_) => true,
    };
    assert!(damaged, "damage is reported, not hidden");
}
