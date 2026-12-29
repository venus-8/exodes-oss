use std::path::Path;
use std::sync::Mutex;

use super::ffi::{Database, Statement, Value};
use crate::api::*;

/// As `secrets::MIGRATIONS`.
pub(super) const MIGRATIONS: [&str; 2] = ["
CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time_ms INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    consumer_id TEXT,
    consumer_name TEXT,
    client_address TEXT NOT NULL,
    operation TEXT NOT NULL,
    reason TEXT,
    outcome TEXT NOT NULL,
    error_code TEXT,
    github_app TEXT,
    github_owner TEXT,
    github_repositories BLOB,
    github_permissions BLOB,
    cluster TEXT,
    namespace TEXT,
    service_account TEXT,
    kv_path TEXT,
    kv_version INTEGER,
    target_consumer_id TEXT,
    expires_ms INTEGER,
    token_fingerprint TEXT
);
CREATE INDEX audit_time ON audit (time_ms);
CREATE INDEX audit_consumer ON audit (consumer_id);
CREATE INDEX audit_operation ON audit (operation);
CREATE INDEX audit_outcome ON audit (outcome);
CREATE INDEX audit_github_owner ON audit (github_owner COLLATE NOCASE);
CREATE INDEX audit_cluster ON audit (cluster);
CREATE INDEX audit_kv_path ON audit (kv_path);
CREATE INDEX audit_fingerprint ON audit (token_fingerprint);
CREATE INDEX audit_request ON audit (request_id);
PRAGMA user_version = 1;
", "
-- The keys of a KV request and their versions. The column `kv_version` of the records before
-- stays as it was written and is no longer read: no record is changed.
ALTER TABLE audit ADD COLUMN kv_keys BLOB;
PRAGMA user_version = 2;
"];

pub struct SqliteAuditStore {
    database: Mutex<Database>,
}

impl SqliteAuditStore {
    /// Creates the file when it is missing. `Conflict` when a newer program wrote it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let database = Database::open(path, &MIGRATIONS)?;
        Ok(SqliteAuditStore { database: Mutex::new(database) })
    }
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Ok => "ok",
        Outcome::Refused => "refused",
        Outcome::Error => "error",
    }
}

fn outcome_of(name: &str) -> Result<Outcome, Error> {
    match name {
        "ok" => Ok(Outcome::Ok),
        "refused" => Ok(Outcome::Refused),
        "error" => Ok(Outcome::Error),
        _ => Err(Error::Corrupt),
    }
}

/// A list in one column: each item as its length in four bytes and its bytes, so that no
/// character of an item can be taken for a separator.
fn pack(list: &mut Vec<u8>, item: &str) -> Result<(), Error> {
    let length = u32::try_from(item.len()).map_err(|_| Error::Unavailable)?;
    list.extend_from_slice(&length.to_le_bytes());
    list.extend_from_slice(item.as_bytes());
    Ok(())
}

fn unpack(list: &[u8]) -> Result<Vec<String>, Error> {
    let mut items = Vec::new();
    let mut at = 0;
    while at < list.len() {
        if list.len() - at < 4 {
            return Err(Error::Corrupt);
        }
        let length = u32::from_le_bytes([list[at], list[at + 1], list[at + 2], list[at + 3]]) as usize;
        at += 4;
        if list.len() - at < length {
            return Err(Error::Corrupt);
        }
        let mut bytes = Vec::new();
        for offset in at..at + length {
            bytes.push(list[offset]);
        }
        items.push(String::from_utf8(bytes).map_err(|_| Error::Corrupt)?);
        at += length;
    }
    Ok(items)
}

/// Keys are packed as a list of pairs: the name, then the version that releases up to 0.2.9
/// recorded, empty in a record written since. A stored version is checked and not handed out.
fn keys_of(list: &[u8]) -> Result<Vec<String>, Error> {
    let flat = unpack(list)?;
    if flat.len() % 2 != 0 {
        return Err(Error::Corrupt);
    }
    let mut keys = Vec::new();
    let mut at = 0;
    while at < flat.len() {
        if !flat[at + 1].is_empty() {
            flat[at + 1].parse::<u64>().map_err(|_| Error::Corrupt)?;
        }
        keys.push(flat[at].clone());
        at += 2;
    }
    Ok(keys)
}

fn record_at(row: &Statement) -> Result<AuditRecord, Error> {
    let github_repositories = if row.is_null(12) { None } else { Some(unpack(&row.blob(12)?)?) };
    let github_permissions = if row.is_null(13) {
        None
    } else {
        let flat = unpack(&row.blob(13)?)?;
        if flat.len() % 2 != 0 {
            return Err(Error::Corrupt);
        }
        let mut pairs = Vec::new();
        let mut at = 0;
        while at < flat.len() {
            pairs.push((flat[at].clone(), flat[at + 1].clone()));
            at += 2;
        }
        Some(pairs)
    };
    let kv_keys = if row.is_null(18) { None } else { Some(keys_of(&row.blob(18)?)?) };
    Ok(AuditRecord {
        time_ms: row.int(1),
        request_id: row.text(2)?,
        consumer_id: row.opt_text(3)?,
        consumer_name: row.opt_text(4)?,
        client_address: row.text(5)?,
        operation: row.text(6)?,
        reason: row.opt_text(7)?,
        outcome: outcome_of(&row.text(8)?)?,
        error_code: row.opt_text(9)?,
        github_app: row.opt_text(10)?,
        github_owner: row.opt_text(11)?,
        github_repositories,
        github_permissions,
        cluster: row.opt_text(14)?,
        namespace: row.opt_text(15)?,
        service_account: row.opt_text(16)?,
        kv_path: row.opt_text(17)?,
        kv_keys,
        target_consumer_id: row.opt_text(19)?,
        expires_ms: row.opt_int(20),
        token_fingerprint: row.opt_text(21)?,
    })
}

impl AuditStore for SqliteAuditStore {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        let repositories = match &record.github_repositories {
            Some(names) => {
                let mut list = Vec::new();
                for name in names.iter() {
                    pack(&mut list, name)?;
                }
                Some(list)
            }
            None => None,
        };
        let permissions = match &record.github_permissions {
            Some(pairs) => {
                let mut list = Vec::new();
                for (name, level) in pairs.iter() {
                    pack(&mut list, name)?;
                    pack(&mut list, level)?;
                }
                Some(list)
            }
            None => None,
        };
        let keys = match &record.kv_keys {
            Some(keys) => {
                let mut list = Vec::new();
                for key in keys.iter() {
                    pack(&mut list, key)?;
                    pack(&mut list, "")?;
                }
                Some(list)
            }
            None => None,
        };
        let db = self.database.lock().unwrap();
        // A statement on its own is a transaction: it is committed when `run` returns.
        db.run(
            "INSERT INTO audit (time_ms, request_id, consumer_id, consumer_name, client_address, \
             operation, reason, outcome, error_code, github_app, github_owner, \
             github_repositories, github_permissions, cluster, namespace, service_account, \
             kv_path, kv_keys, target_consumer_id, expires_ms, token_fingerprint) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Value::Int(record.time_ms),
                Value::Text(&record.request_id),
                Value::opt_text(record.consumer_id.as_deref()),
                Value::opt_text(record.consumer_name.as_deref()),
                Value::Text(&record.client_address),
                Value::Text(&record.operation),
                Value::opt_text(record.reason.as_deref()),
                Value::Text(outcome_name(record.outcome)),
                Value::opt_text(record.error_code.as_deref()),
                Value::opt_text(record.github_app.as_deref()),
                Value::opt_text(record.github_owner.as_deref()),
                match &repositories {
                    Some(list) => Value::Blob(list),
                    None => Value::Null,
                },
                match &permissions {
                    Some(list) => Value::Blob(list),
                    None => Value::Null,
                },
                Value::opt_text(record.cluster.as_deref()),
                Value::opt_text(record.namespace.as_deref()),
                Value::opt_text(record.service_account.as_deref()),
                Value::opt_text(record.kv_path.as_deref()),
                match &keys {
                    Some(list) => Value::Blob(list),
                    None => Value::Null,
                },
                Value::opt_text(record.target_consumer_id.as_deref()),
                Value::opt_int(record.expires_ms),
                Value::opt_text(record.token_fingerprint.as_deref()),
            ],
        )?;
        u64::try_from(db.last_insert_id()).map_err(|_| Error::Corrupt)
    }

    fn search(&self, filter: &AuditFilter, cursor: Option<u64>, limit: usize) -> Result<AuditPage, Error> {
        // The text is made of these fixed pieces only, so that each given filter can use its
        // index. Every value is bound.
        let mut sql = String::from(
            "SELECT id, time_ms, request_id, consumer_id, consumer_name, client_address, \
             operation, reason, outcome, error_code, github_app, github_owner, \
             github_repositories, github_permissions, cluster, namespace, service_account, \
             kv_path, kv_keys, target_consumer_id, expires_ms, token_fingerprint \
             FROM audit WHERE 1",
        );
        let mut values: Vec<Value> = Vec::new();
        let numbers = [
            (" AND time_ms >= ?", filter.from_ms),
            (" AND time_ms <= ?", filter.to_ms),
            (" AND id < ?", cursor.map(|id| i64::try_from(id).unwrap_or(i64::MAX))),
        ];
        for (condition, wanted) in numbers.iter() {
            if let Some(wanted) = wanted {
                sql.push_str(condition);
                values.push(Value::Int(*wanted));
            }
        }
        let texts = [
            (" AND consumer_id = ?", filter.consumer_id.as_deref()),
            (" AND operation = ?", filter.operation.as_deref()),
            (" AND outcome = ?", filter.outcome.map(outcome_name)),
            // A login of GitHub is the same in any letter case.
            (" AND github_owner = ? COLLATE NOCASE", filter.github_owner.as_deref()),
            (" AND cluster = ?", filter.cluster.as_deref()),
            (" AND kv_path = ?", filter.kv_path.as_deref()),
            (" AND token_fingerprint = ?", filter.token_fingerprint.as_deref()),
            (" AND request_id = ?", filter.request_id.as_deref()),
        ];
        for (condition, wanted) in texts.iter() {
            if let Some(wanted) = wanted {
                sql.push_str(condition);
                values.push(Value::Text(wanted));
            }
        }
        sql.push_str(" ORDER BY id DESC");

        let db = self.database.lock().unwrap();
        let mut row = db.query(&sql, &values)?;
        let mut records: Vec<AuditEntry> = Vec::new();
        let mut next_cursor = None;
        while row.step()? {
            if records.len() >= limit {
                next_cursor = records.last().map(|last| last.id);
                break;
            }
            let id = u64::try_from(row.int(0)).map_err(|_| Error::Corrupt)?;
            records.push(AuditEntry { id, record: record_at(&row)? });
        }
        Ok(AuditPage { records, next_cursor })
    }
}
