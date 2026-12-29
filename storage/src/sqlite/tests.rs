//! What only the files have: their mode, their schema version and what survives the process.

use std::ffi::c_int;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use super::ffi::Database;
use super::{audit, secrets, SqliteAuditStore, SqliteSecretStore};
use crate::contract::{full_record, scratch};
use crate::*;

unsafe extern "C" {
    fn fork() -> c_int;
    fn kill(process: c_int, signal: c_int) -> c_int;
    fn waitpid(process: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

const SIGKILL: c_int = 9;
const REPORTS_BEFORE_KILL: usize = 300;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn files_are_private_and_keep_their_content() {
    let directory = scratch("files");
    let secrets_file = directory.join("secrets.db");
    let audit_file = directory.join("audit.db");
    let seal = SealData {
        key_id: "k1".to_owned(),
        public_key: vec![0; 40],
        share_count: 2,
        threshold: 2,
        check_value: vec![0, 255],
    };
    {
        let store = SqliteSecretStore::open(&secrets_file).unwrap();
        let log = SqliteAuditStore::open(&audit_file).unwrap();
        store.initialise(&seal, b"admin").unwrap();
        log.append(&full_record()).unwrap();
        assert_eq!(mode(&secrets_file), 0o600);
        assert_eq!(mode(&audit_file), 0o600);
        // The write-ahead logs hold the same data.
        assert_eq!(mode(&directory.join("secrets.db-wal")), 0o600);
        assert_eq!(mode(&directory.join("audit.db-wal")), 0o600);
    }
    let store = SqliteSecretStore::open(&secrets_file).unwrap();
    let log = SqliteAuditStore::open(&audit_file).unwrap();
    assert_eq!(store.seal_data().unwrap(), Some(seal));
    let page = log.search(&AuditFilter::default(), None, 10).unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].record, full_record());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_schema_from_the_future_is_refused() {
    let directory = scratch("future");
    let file = directory.join("secrets.db");
    drop(SqliteSecretStore::open(&file).unwrap());
    Database::open(&file, &secrets::MIGRATIONS).unwrap().script("PRAGMA user_version = 4").unwrap();
    assert_eq!(SqliteSecretStore::open(&file).err(), Some(Error::Conflict));
    assert_eq!(SqliteSecretStore::open(&file).err(), Some(Error::Conflict));
    let file = directory.join("audit.db");
    drop(SqliteAuditStore::open(&file).unwrap());
    Database::open(&file, &audit::MIGRATIONS).unwrap().script("PRAGMA user_version = 9").unwrap();
    assert_eq!(SqliteAuditStore::open(&file).err(), Some(Error::Conflict));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_file_of_the_first_schema_keeps_all_but_its_kv_values() {
    let directory = scratch("upgrade");
    let secrets_file = directory.join("secrets.db");
    let audit_file = directory.join("audit.db");
    Database::open(&secrets_file, &secrets::MIGRATIONS[..1])
        .unwrap()
        .script(
            "INSERT INTO seal VALUES (1, 'k1', x'01', 3, 2, x''); \
             INSERT INTO admin_token VALUES (x'61'); \
             INSERT INTO consumer VALUES ('con_1', 'agent', x'62', 1, NULL, NULL); \
             INSERT INTO github_app (name, app_id, created_ms, key_id, wrapped_key, body) \
             VALUES ('app', 7, 2, 'k1', x'77', x'62'); \
             INSERT INTO cluster (name, server, created_ms, key_id, wrapped_key, body) \
             VALUES ('c', 'https://k', 3, 'k1', x'77', x'62'); \
             INSERT INTO cluster_pair VALUES (1, 0, 'ns', 'sa'); \
             INSERT INTO kv_path VALUES ('old', 1, 0, 4, 4); \
             INSERT INTO kv_version VALUES ('old', 1, 4, 'con_1', 'agent', 'k1', x'77', x'62');",
        )
        .unwrap();
    Database::open(&audit_file, &audit::MIGRATIONS[..1])
        .unwrap()
        .script(
            "INSERT INTO audit (time_ms, request_id, client_address, operation, outcome, kv_path, kv_version) \
             VALUES (5, 'req_old', '[::1]:5', 'readKv', 'ok', 'old', 1)",
        )
        .unwrap();

    let store = SqliteSecretStore::open(&secrets_file).unwrap();
    assert_eq!(store.seal_data().unwrap().unwrap().key_id, "k1");
    assert!(store.is_admin_token(b"a").unwrap());
    assert_eq!(store.consumer_by_token(b"b").unwrap().name, "agent");
    assert_eq!(store.github_app("app").unwrap().0.app_id, 7);
    assert_eq!(store.cluster("c").unwrap().0.allowed.len(), 1);
    assert!(store.kv_list("", None, 10).unwrap().entries.is_empty());
    assert_eq!(store.kv_read("old", None).unwrap(), KvFound::NoPath);
    let written = store.kv_write("old", &["k"], 6, "k1", &mut |versions| {
        assert_eq!(versions, [1]);
        Some(vec![Sealed { key_id: "k1".to_owned(), wrapped_key: vec![1], body: vec![2] }])
    });
    assert_eq!(written, Ok(()));

    let log = SqliteAuditStore::open(&audit_file).unwrap();
    let records = log.search(&AuditFilter::default(), None, 10).unwrap().records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record.kv_path.as_deref(), Some("old"));
    assert_eq!(records[0].record.kv_keys, None);
    log.append(&full_record()).unwrap();
    assert_eq!(log.search(&AuditFilter::default(), None, 1).unwrap().records[0].record, full_record());
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Whether the database or its write-ahead log holds these bytes.
fn files_hold(file: &Path, marker: &str) -> bool {
    let mut stored = Vec::new();
    for suffix in ["", "-wal", "-journal"] {
        let mut name = file.as_os_str().to_owned();
        name.push(suffix);
        stored.extend(std::fs::read(name).unwrap_or_default());
    }
    stored.windows(marker.len()).any(|window| window == marker.as_bytes())
}

/// The layout of release 0.2.9: several versions of a key, one of a key, and rows that were removed.
#[test]
fn a_file_with_versions_keeps_the_newest_value_of_each_key_and_no_older_one() {
    let directory = scratch("versions");
    let file = directory.join("secrets.db");
    {
        let old = Database::open(&file, &secrets::MIGRATIONS[..2]).unwrap();
        old.script(
            "INSERT INTO seal VALUES (1, 'k1', x'01', 3, 2, x''); \
             INSERT INTO kv_key VALUES ('p', 'rotated', 3, 10, 30); \
             INSERT INTO kv_key VALUES ('p', 'single', 1, 40, 40); \
             INSERT INTO kv_version VALUES ('p', 'rotated', 1, 10, 'k1', \
                 CAST('wrapped-removed' AS BLOB), CAST('body-removed' AS BLOB)); \
             INSERT INTO kv_version VALUES ('p', 'rotated', 2, 20, 'k1', \
                 CAST('wrapped-older' AS BLOB), CAST('body-older' AS BLOB)); \
             INSERT INTO kv_version VALUES ('p', 'rotated', 3, 30, 'k1', \
                 CAST('wrapped-newest' AS BLOB), CAST('body-newest' AS BLOB)); \
             INSERT INTO kv_version VALUES ('p', 'single', 1, 40, 'k1', \
                 CAST('wrapped-single' AS BLOB), CAST('body-single' AS BLOB)); \
             DELETE FROM kv_version WHERE path = 'p' AND key = 'rotated' AND version = 1;",
        )
        .unwrap();
    }
    assert!(files_hold(&file, "body-older"));

    let store = SqliteSecretStore::open(&file).unwrap();
    let sealed = |mark: &str| Sealed {
        key_id: "k1".to_owned(),
        wrapped_key: format!("wrapped-{mark}").into_bytes(),
        body: format!("body-{mark}").into_bytes(),
    };
    let KvFound::Found(values) = store.kv_read("p", None).unwrap() else {
        panic!("no values");
    };
    let found: Vec<(&str, u64, i64)> =
        values.iter().map(|value| (value.key.as_str(), value.version, value.created_ms)).collect();
    assert_eq!(found, vec![("rotated", 3, 30), ("single", 1, 40)]);
    assert_eq!(values[0].sealed, sealed("newest"));
    assert_eq!(values[1].sealed, sealed("single"));
    let listed = store.kv_list("", None, 10).unwrap();
    let times: Vec<(i64, i64)> =
        listed.entries[0].keys.iter().map(|key| (key.created_ms, key.updated_ms)).collect();
    assert_eq!(times, vec![(10, 30), (40, 40)]);

    {
        let database = Database::open(&file, &secrets::MIGRATIONS).unwrap();
        let mut row = database.query("SELECT count(*), sum(body = CAST('body-older' AS BLOB)) FROM kv_value", &[]).unwrap();
        assert!(row.step().unwrap());
        assert_eq!((row.int(0), row.int(1)), (2, 0));
        let mut tables = database
            .query("SELECT count(*) FROM sqlite_schema WHERE name IN ('kv_key', 'kv_version')", &[])
            .unwrap();
        assert!(tables.step().unwrap());
        assert_eq!(tables.int(0), 0);
    }
    // The bytes are in the files no more, while the server runs and after it.
    for marker in ["body-removed", "wrapped-removed", "body-older", "wrapped-older"] {
        assert!(!files_hold(&file, marker), "{marker}");
    }
    assert!(files_hold(&file, "body-newest"));
    drop(store);
    assert!(!files_hold(&file, "body-older"));

    // A value that a write replaced is gone from the files at the next start at the latest.
    let store = SqliteSecretStore::open(&file).unwrap();
    store.kv_write("p", &["rotated"], 50, "k1", &mut |_| Some(vec![sealed("later")])).unwrap();
    drop(store);
    drop(SqliteSecretStore::open(&file).unwrap());
    assert!(!files_hold(&file, "body-newest"));
    assert!(files_hold(&file, "body-later"));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_file_with_a_key_without_its_current_value_is_not_upgraded() {
    let directory = scratch("broken-versions");
    let file = directory.join("secrets.db");
    {
        let old = Database::open(&file, &secrets::MIGRATIONS[..2]).unwrap();
        old.script(
            "INSERT INTO kv_key VALUES ('p', 'whole', 1, 10, 10); \
             INSERT INTO kv_key VALUES ('p', 'broken', 2, 20, 30); \
             INSERT INTO kv_version VALUES ('p', 'whole', 1, 10, 'k1', x'77', x'62'); \
             INSERT INTO kv_version VALUES ('p', 'broken', 1, 20, 'k1', x'77', x'62');",
        )
        .unwrap();
    }
    assert_eq!(SqliteSecretStore::open(&file).err(), Some(Error::Conflict));

    // As release 0.2.9 left it, which therefore still opens it.
    let database = Database::open(&file, &secrets::MIGRATIONS[..2]).unwrap();
    let count = |sql: &str| {
        let mut row = database.query(sql, &[]).unwrap();
        assert!(row.step().unwrap());
        row.int(0)
    };
    assert_eq!(count("PRAGMA user_version"), 2);
    assert_eq!(count("SELECT count(*) FROM kv_key"), 2);
    assert_eq!(count("SELECT count(*) FROM kv_version"), 2);
    assert_eq!(count("SELECT count(*) FROM sqlite_schema WHERE name = 'kv_value'"), 0);
    drop(database);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A record as releases up to 0.2.9 wrote it: a version beside each key, or an empty item.
#[test]
fn a_record_with_a_version_number_reads_back_with_its_key_names() {
    let directory = scratch("old-record");
    let file = directory.join("audit.db");
    drop(SqliteAuditStore::open(&file).unwrap());
    Database::open(&file, &audit::MIGRATIONS)
        .unwrap()
        .script(
            "INSERT INTO audit (time_ms, request_id, client_address, operation, outcome, kv_path, kv_keys) \
             VALUES (5, 'req_old', '[::1]:5', 'readKv', 'ok', 'p', \
             x'01000000750100000033010000007600000000')",
        )
        .unwrap();
    let log = SqliteAuditStore::open(&file).unwrap();
    let records = log.search(&AuditFilter::default(), None, 10).unwrap().records;
    assert_eq!(records[0].record.kv_keys, Some(vec!["u".to_owned(), "v".to_owned()]));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_delete_leaves_no_row_of_the_key() {
    let directory = scratch("delete-rows");
    let file = directory.join("secrets.db");
    let store = SqliteSecretStore::open(&file).unwrap();
    for _ in 0..2 {
        store
            .kv_write("p", &["a", "b"], 1, "k1", &mut |_| {
                let one =
                    || Sealed { key_id: "k1".to_owned(), wrapped_key: vec![1], body: vec![2] };
                Some(vec![one(), one()])
            })
            .unwrap();
    }
    store.kv_delete("p", Some("a"), &mut |_| true).unwrap();
    let database = Database::open(&file, &secrets::MIGRATIONS).unwrap();
    let mut row = database.query("SELECT sum(key = 'a'), sum(key = 'b') FROM kv_value", &[]).unwrap();
    assert!(row.step().unwrap());
    assert_eq!((row.int(0), row.int(1)), (0, 1));
    drop(row);
    let KvFound::Found(kept) = store.kv_read("p", None).unwrap() else {
        panic!("no values");
    };
    assert_eq!((kept.len(), kept[0].key.as_str(), kept[0].version), (1, "b", 2));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_file_that_is_no_database_is_corrupt() {
    let directory = scratch("garbage");
    let file = directory.join("secrets.db");
    std::fs::write(&file, "not a database, and long enough to have a header: ................................................................................................").unwrap();
    assert_eq!(SqliteSecretStore::open(&file).err(), Some(Error::Corrupt));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Writes to both files until it is killed, and reports each write after it returned.
fn write_until_killed(directory: &Path) -> Option<()> {
    let store = SqliteSecretStore::open(&directory.join("secrets.db")).ok()?;
    let log = SqliteAuditStore::open(&directory.join("audit.db")).ok()?;
    let mut report = std::fs::File::create(directory.join("report")).ok()?;
    let mut n: u64 = 0;
    loop {
        n += 1;
        let path = format!("kill/{n}");
        store
            .kv_write(&path, &["k"], 1, "k1", &mut |_| {
                Some(vec![Sealed {
                    key_id: "k1".to_owned(),
                    wrapped_key: path.clone().into_bytes(),
                    body: vec![7; 2000],
                }])
            })
            .ok()?;
        report.write_all(format!("kv {n}\n").as_bytes()).ok()?;
        let mut record = full_record();
        record.request_id = path.clone();
        let id = log.append(&record).ok()?;
        report.write_all(format!("audit {id}\n").as_bytes()).ok()?;
    }
}

#[test]
fn committed_writes_survive_a_killed_process() {
    let directory = scratch("kill");
    // SAFETY: this process has one thread and no open database, so the child may go on running
    // this code.
    let child = unsafe { fork() };
    assert!(child >= 0);
    if child == 0 {
        let _ = write_until_killed(&directory);
        // SAFETY: ends the child without running anything of the test program.
        unsafe { _exit(3) };
    }
    let started = Instant::now();
    loop {
        let lines = std::fs::read_to_string(directory.join("report"))
            .map_or(0, |text| text.matches('\n').count());
        if lines >= REPORTS_BEFORE_KILL || started.elapsed() > Duration::from_secs(40) {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let mut status: c_int = 0;
    // SAFETY: `child` is this process's own child, and `status` is a valid place.
    unsafe {
        assert_eq!(kill(child, SIGKILL), 0);
        assert_eq!(waitpid(child, &mut status, 0), child);
    }
    // It was still writing when the signal ended it.
    assert_eq!(status & 0x7f, SIGKILL);

    let report = std::fs::read_to_string(directory.join("report")).unwrap();
    let store = SqliteSecretStore::open(&directory.join("secrets.db")).unwrap();
    let log = SqliteAuditStore::open(&directory.join("audit.db")).unwrap();
    let mut checked = 0;
    // The last piece is empty, or a line that the signal cut.
    let mut lines: Vec<&str> = report.split('\n').collect();
    lines.pop();
    for line in lines {
        let (kind, number) = line.split_once(' ').unwrap();
        if kind == "kv" {
            let path = format!("kill/{number}");
            match store.kv_read(&path, Some("k")).unwrap() {
                KvFound::Found(mut values) => {
                    let value = values.remove(0);
                    assert_eq!(value.sealed.wrapped_key, path.clone().into_bytes());
                    assert_eq!(value.sealed.body.len(), 2000);
                }
                other => panic!("a reported write is lost: {path}: {other:?}"),
            }
        } else {
            let id: u64 = number.parse().unwrap();
            let page = log.search(&AuditFilter::default(), Some(id + 1), 1).unwrap();
            assert!(!page.records.is_empty() && page.records[0].id == id, "a reported record is lost");
            assert_eq!(page.records[0].record.github_owner.as_deref(), Some("example-org"));
        }
        checked += 1;
    }
    assert!(checked >= REPORTS_BEFORE_KILL);
    std::fs::remove_dir_all(&directory).unwrap();
}
