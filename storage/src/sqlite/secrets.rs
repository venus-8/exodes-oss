use std::path::Path;
use std::sync::Mutex;

use super::ffi::{Database, Statement, Value};
use crate::api::*;

/// Applied in order; a new one is appended and ends by setting `user_version` to its place.
pub(super) const MIGRATIONS: [&str; 3] = ["
CREATE TABLE seal (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    key_id TEXT NOT NULL,
    public_key BLOB NOT NULL,
    share_count INTEGER NOT NULL,
    threshold INTEGER NOT NULL,
    check_value BLOB NOT NULL
);
CREATE TABLE admin_token (hash BLOB NOT NULL UNIQUE);
CREATE TABLE consumer (
    id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    token_hash BLOB NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    revoked_ms INTEGER
);
CREATE TABLE github_app (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    app_id INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    body BLOB NOT NULL
);
CREATE TABLE cluster (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    server TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    body BLOB NOT NULL
);
CREATE TABLE cluster_pair (
    cluster INTEGER NOT NULL REFERENCES cluster (position) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    namespace TEXT NOT NULL,
    service_account TEXT NOT NULL,
    PRIMARY KEY (cluster, position)
);
CREATE TABLE kv_path (
    path TEXT NOT NULL PRIMARY KEY,
    current_version INTEGER NOT NULL,
    deleted INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE kv_version (
    path TEXT NOT NULL REFERENCES kv_path (path),
    version INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    consumer_id TEXT NOT NULL,
    consumer_name TEXT NOT NULL,
    key_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (path, version)
) WITHOUT ROWID;
PRAGMA user_version = 1;
", "
-- A version belongs to a key of a path. The values of the form before are dropped.
DROP TABLE kv_version;
DROP TABLE kv_path;
CREATE TABLE kv_key (
    path TEXT NOT NULL,
    key TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (path, key)
) WITHOUT ROWID;
CREATE TABLE kv_version (
    path TEXT NOT NULL,
    key TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (path, key, version),
    FOREIGN KEY (path, key) REFERENCES kv_key (path, key)
) WITHOUT ROWID;
PRAGMA user_version = 2;
", "
-- One value per key; `version` is the number it is sealed under. Older values go. A key without its
-- current value breaks a NOT NULL and stops the upgrade instead of vanishing.
CREATE TABLE kv_value (
    path TEXT NOT NULL,
    key TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (path, key)
) WITHOUT ROWID;
INSERT INTO kv_value
    SELECT k.path, k.key, k.current_version, k.created_ms, k.updated_ms,
           v.key_id, v.wrapped_key, v.body
    FROM kv_key k LEFT JOIN kv_version v
    ON v.path = k.path AND v.key = k.key AND v.version = k.current_version;
DROP TABLE kv_version;
DROP TABLE kv_key;
PRAGMA user_version = 3;
"];

pub struct SqliteSecretStore {
    database: Mutex<Database>,
}

impl SqliteSecretStore {
    /// Creates the file when it is missing. `Conflict` when a newer program wrote it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let database = Database::open(path, &MIGRATIONS)?;
        // A replaced or removed value does not stay in the files: the database is rebuilt from
        // what it holds and the write-ahead log is emptied. At every start, so that an upgrade
        // that was interrupted after its commit is finished too.
        database.script(
            "PRAGMA temp_store = MEMORY; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        Ok(SqliteSecretStore { database: Mutex::new(database) })
    }
}

/// A number from a caller. One beyond the column's range matches no row, as its largest does not.
fn number(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn stored(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::Corrupt)
}

fn small(value: i64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::Corrupt)
}

/// Columns `key_id, wrapped_key, body` from `first` on.
fn sealed_at(row: &Statement, first: i32) -> Result<Sealed, Error> {
    Ok(Sealed {
        key_id: row.text(first)?,
        wrapped_key: row.blob(first + 1)?,
        body: row.blob(first + 2)?,
    })
}

fn check_key(db: &Database, key_id: &str) -> Result<(), Error> {
    let mut row = db.query("SELECT key_id FROM seal", &[])?;
    if row.step()? && row.text(0)? != key_id {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn consumer_at(row: &Statement) -> Result<Consumer, Error> {
    Ok(Consumer {
        id: row.text(0)?,
        name: row.text(1)?,
        created_ms: row.int(2),
        expires_ms: row.opt_int(3),
        revoked_ms: row.opt_int(4),
    })
}

fn app_at(row: &Statement) -> Result<GithubApp, Error> {
    Ok(GithubApp { name: row.text(0)?, app_id: row.int(1), created_ms: row.int(2) })
}

fn cluster_at(db: &Database, row: &Statement) -> Result<Cluster, Error> {
    let position = row.int(0);
    let mut pairs = db.query(
        "SELECT namespace, service_account FROM cluster_pair WHERE cluster = ? ORDER BY position",
        &[Value::Int(position)],
    )?;
    let mut allowed = Vec::new();
    while pairs.step()? {
        allowed.push(Pair { namespace: pairs.text(0)?, service_account: pairs.text(1)? });
    }
    Ok(Cluster { name: row.text(1)?, server: row.text(2)?, allowed, created_ms: row.int(3) })
}

/// The number the value of a key is sealed under.
fn version_of(db: &Database, path: &str, key: &str) -> Result<Option<u64>, Error> {
    let mut row = db.query(
        "SELECT version FROM kv_value WHERE path = ? AND key = ?",
        &[Value::Text(path), Value::Text(key)],
    )?;
    if row.step()? {
        Ok(Some(stored(row.int(0))?))
    } else {
        Ok(None)
    }
}

/// The keys of a path, in byte order.
fn keys_of(db: &Database, path: &str) -> Result<Vec<String>, Error> {
    let mut row =
        db.query("SELECT key FROM kv_value WHERE path = ? ORDER BY key", &[Value::Text(path)])?;
    let mut keys = Vec::new();
    while row.step()? {
        keys.push(row.text(0)?);
    }
    Ok(keys)
}

/// Why a key is not found.
fn missing<T>(db: &Database, path: &str) -> Result<KvFound<T>, Error> {
    Ok(if keys_of(db, path)?.is_empty() { KvFound::NoPath } else { KvFound::NoKey })
}

fn value_of(db: &Database, path: &str, key: &str) -> Result<Option<KvValue>, Error> {
    let mut row = db.query(
        "SELECT version, updated_ms, key_id, wrapped_key, body FROM kv_value \
         WHERE path = ? AND key = ?",
        &[Value::Text(path), Value::Text(key)],
    )?;
    if !row.step()? {
        return Ok(None);
    }
    Ok(Some(KvValue {
        key: key.to_owned(),
        version: stored(row.int(0))?,
        created_ms: row.int(1),
        sealed: sealed_at(&row, 2)?,
    }))
}

/// Where the page of a kind starts: after `after` for its own kind, at the start for a later one,
/// nowhere for an earlier one.
fn start_of<'a>(after: Option<&'a Identity>, kind: Kind) -> Option<(&'a str, i64)> {
    match after {
        Some(after) if after.kind.rank() > kind.rank() => None,
        Some(after) if after.kind == kind => Some((after.name.as_str(), number(after.version))),
        _ => Some(("", 0)),
    }
}

impl SecretStore for SqliteSecretStore {
    fn seal_data(&self) -> Result<Option<SealData>, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT key_id, public_key, share_count, threshold, check_value FROM seal",
            &[],
        )?;
        if !row.step()? {
            return Ok(None);
        }
        Ok(Some(SealData {
            key_id: row.text(0)?,
            public_key: row.blob(1)?,
            share_count: small(row.int(2))?,
            threshold: small(row.int(3))?,
            check_value: row.blob(4)?,
        }))
    }

    fn initialise(&self, seal: &SealData, admin_token_hash: &[u8]) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin()?;
        // The primary key refuses a second row.
        db.run(
            "INSERT INTO seal (one, key_id, public_key, share_count, threshold, check_value) \
             VALUES (1, ?, ?, ?, ?, ?)",
            &[
                Value::Text(&seal.key_id),
                Value::Blob(&seal.public_key),
                Value::Int(i64::from(seal.share_count)),
                Value::Int(i64::from(seal.threshold)),
                Value::Blob(&seal.check_value),
            ],
        )?;
        db.run("INSERT INTO admin_token (hash) VALUES (?)", &[Value::Blob(admin_token_hash)])?;
        transaction.commit()
    }

    fn is_admin_token(&self, token_hash: &[u8]) -> Result<bool, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query("SELECT 1 FROM admin_token WHERE hash = ?", &[Value::Blob(token_hash)])?;
        row.step()
    }

    fn add_consumer(&self, consumer: &Consumer, token_hash: &[u8]) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        db.run(
            "INSERT INTO consumer (id, name, token_hash, created_ms, expires_ms, revoked_ms) \
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                Value::Text(&consumer.id),
                Value::Text(&consumer.name),
                Value::Blob(token_hash),
                Value::Int(consumer.created_ms),
                Value::opt_int(consumer.expires_ms),
                Value::opt_int(consumer.revoked_ms),
            ],
        )?;
        Ok(())
    }

    fn consumer_by_token(&self, token_hash: &[u8]) -> Result<Consumer, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT id, name, created_ms, expires_ms, revoked_ms FROM consumer WHERE token_hash = ?",
            &[Value::Blob(token_hash)],
        )?;
        if !row.step()? {
            return Err(Error::NotFound);
        }
        consumer_at(&row)
    }

    fn consumers(&self) -> Result<Vec<Consumer>, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT id, name, created_ms, expires_ms, revoked_ms FROM consumer ORDER BY rowid",
            &[],
        )?;
        let mut all = Vec::new();
        while row.step()? {
            all.push(consumer_at(&row)?);
        }
        Ok(all)
    }

    fn revoke_consumer(&self, id: &str, at_ms: i64) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        let changed = db.run(
            "UPDATE consumer SET revoked_ms = COALESCE(revoked_ms, ?) WHERE id = ?",
            &[Value::Int(at_ms), Value::Text(id)],
        )?;
        if changed == 0 {
            Err(Error::NotFound)
        } else {
            Ok(())
        }
    }

    fn add_github_app(&self, app: &GithubApp, sealed: &Sealed) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin()?;
        check_key(&db, &sealed.key_id)?;
        db.run(
            "INSERT INTO github_app (name, app_id, created_ms, key_id, wrapped_key, body) \
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                Value::Text(&app.name),
                Value::Int(app.app_id),
                Value::Int(app.created_ms),
                Value::Text(&sealed.key_id),
                Value::Blob(&sealed.wrapped_key),
                Value::Blob(&sealed.body),
            ],
        )?;
        transaction.commit()
    }

    fn github_apps(&self) -> Result<Vec<GithubApp>, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query("SELECT name, app_id, created_ms FROM github_app ORDER BY position", &[])?;
        let mut all = Vec::new();
        while row.step()? {
            all.push(app_at(&row)?);
        }
        Ok(all)
    }

    fn github_app(&self, name: &str) -> Result<(GithubApp, Sealed), Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT name, app_id, created_ms, key_id, wrapped_key, body FROM github_app WHERE name = ?",
            &[Value::Text(name)],
        )?;
        if !row.step()? {
            return Err(Error::NotFound);
        }
        Ok((app_at(&row)?, sealed_at(&row, 3)?))
    }

    fn delete_github_app(&self, name: &str) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        if db.run("DELETE FROM github_app WHERE name = ?", &[Value::Text(name)])? == 0 {
            Err(Error::NotFound)
        } else {
            Ok(())
        }
    }

    fn add_cluster(&self, cluster: &Cluster, sealed: &Sealed) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin()?;
        check_key(&db, &sealed.key_id)?;
        db.run(
            "INSERT INTO cluster (name, server, created_ms, key_id, wrapped_key, body) \
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                Value::Text(&cluster.name),
                Value::Text(&cluster.server),
                Value::Int(cluster.created_ms),
                Value::Text(&sealed.key_id),
                Value::Blob(&sealed.wrapped_key),
                Value::Blob(&sealed.body),
            ],
        )?;
        let id = db.last_insert_id();
        let mut position = 0;
        for pair in cluster.allowed.iter() {
            db.run(
                "INSERT INTO cluster_pair (cluster, position, namespace, service_account) \
                 VALUES (?, ?, ?, ?)",
                &[
                    Value::Int(id),
                    Value::Int(position),
                    Value::Text(&pair.namespace),
                    Value::Text(&pair.service_account),
                ],
            )?;
            position += 1;
        }
        transaction.commit()
    }

    fn clusters(&self) -> Result<Vec<Cluster>, Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT position, name, server, created_ms FROM cluster ORDER BY position",
            &[],
        )?;
        let mut all = Vec::new();
        while row.step()? {
            all.push(cluster_at(&db, &row)?);
        }
        Ok(all)
    }

    fn cluster(&self, name: &str) -> Result<(Cluster, Sealed), Error> {
        let db = self.database.lock().unwrap();
        let mut row = db.query(
            "SELECT position, name, server, created_ms, key_id, wrapped_key, body \
             FROM cluster WHERE name = ?",
            &[Value::Text(name)],
        )?;
        if !row.step()? {
            return Err(Error::NotFound);
        }
        Ok((cluster_at(&db, &row)?, sealed_at(&row, 4)?))
    }

    fn delete_cluster(&self, name: &str) -> Result<(), Error> {
        let db = self.database.lock().unwrap();
        if db.run("DELETE FROM cluster WHERE name = ?", &[Value::Text(name)])? == 0 {
            Err(Error::NotFound)
        } else {
            Ok(())
        }
    }

    fn kv_write(
        &self,
        path: &str,
        keys: &[&str],
        at_ms: i64,
        key_id: &str,
        seal: &mut dyn FnMut(&[u64]) -> Option<Vec<Sealed>>,
    ) -> Result<(), WriteError> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin().map_err(WriteError::Store)?;
        check_key(&db, key_id).map_err(WriteError::Store)?;
        let mut next: Vec<u64> = Vec::new();
        for key in keys {
            let found = version_of(&db, path, key).map_err(WriteError::Store)?;
            next.push(found.unwrap_or(0) + 1);
        }
        let sealed = seal(&next).ok_or(WriteError::Aborted)?;
        if sealed.len() != keys.len() {
            return Err(WriteError::Aborted);
        }
        for at in 0..keys.len() {
            write_value(&db, path, keys[at], at_ms, next[at], &sealed[at])
                .map_err(WriteError::Store)?;
        }
        transaction.commit().map_err(WriteError::Store)
    }

    fn kv_read(&self, path: &str, wanted: Option<&str>) -> Result<KvFound<Vec<KvValue>>, Error> {
        let db = self.database.lock().unwrap();
        let mut values = Vec::new();
        match wanted {
            Some(key) => match value_of(&db, path, key)? {
                Some(value) => values.push(value),
                None => return missing(&db, path),
            },
            None => {
                for key in keys_of(&db, path)? {
                    values.push(value_of(&db, path, &key)?.ok_or(Error::Corrupt)?);
                }
                if values.is_empty() {
                    return Ok(KvFound::NoPath);
                }
            }
        }
        Ok(KvFound::Found(values))
    }

    fn kv_list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<KvPage, Error> {
        let db = self.database.lock().unwrap();
        // Text is ordered by its bytes, so the paths with the prefix follow each other from the
        // prefix on. No pattern matching is involved.
        let mut row = db.query(
            "SELECT path, key, created_ms, updated_ms FROM kv_value \
             WHERE path >= ? AND path > ? ORDER BY path, key",
            &[Value::Text(prefix), Value::Text(after.unwrap_or(""))],
        )?;
        let mut entries: Vec<KvEntry> = Vec::new();
        let mut next_after = None;
        while row.step()? {
            let path = row.text(0)?;
            if !path.starts_with(prefix) {
                break;
            }
            let key = KvKey {
                key: row.text(1)?,
                created_ms: row.int(2),
                updated_ms: row.int(3),
            };
            if let Some(last) = entries.last_mut() {
                if last.path == path {
                    last.keys.push(key);
                    continue;
                }
            }
            if entries.len() >= limit {
                next_after = entries.last().map(|last| last.path.clone());
                break;
            }
            let mut keys = Vec::new();
            keys.push(key);
            entries.push(KvEntry { path, keys });
        }
        Ok(KvPage { entries, next_after })
    }

    fn kv_delete(
        &self,
        path: &str,
        key: Option<&str>,
        record: &mut dyn FnMut(&[String]) -> bool,
    ) -> Result<KvFound<Vec<String>>, WriteError> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin().map_err(WriteError::Store)?;
        let mut deleted = keys_of(&db, path).map_err(WriteError::Store)?;
        deleted.retain(|one| key.is_none_or(|key| key == one.as_str()));
        if deleted.is_empty() {
            return match key {
                Some(_) => missing(&db, path).map_err(WriteError::Store),
                None => Ok(KvFound::NoPath),
            };
        }
        if !record(&deleted) {
            return Err(WriteError::Aborted);
        }
        for one in deleted.iter() {
            db.run(
                "DELETE FROM kv_value WHERE path = ? AND key = ?",
                &[Value::Text(path), Value::Text(one)],
            )
            .map_err(WriteError::Store)?;
        }
        transaction.commit().map_err(WriteError::Store)?;
        Ok(KvFound::Found(deleted))
    }

    fn wrapped_keys(&self, after: Option<&Identity>, limit: usize) -> Result<Vec<WrappedKey>, Error> {
        let db = self.database.lock().unwrap();
        let mut all: Vec<WrappedKey> = Vec::new();
        // KV values by path, then key, as the primary key orders them.
        if let Some((name, version)) = start_of(after, Kind::KvValue) {
            let (path, key) = kv_parts(name);
            let mut row = db.query(
                "SELECT path, key, version, key_id, wrapped_key FROM kv_value \
                 WHERE (path, key, version) > (?, ?, ?) ORDER BY path, key, version LIMIT ?",
                &[
                    Value::Text(path),
                    Value::Text(key),
                    Value::Int(version),
                    Value::Int(number(limit as u64)),
                ],
            )?;
            while row.step()? {
                let name = kv_name(&row.text(0)?, &row.text(1)?);
                all.push(WrappedKey {
                    identity: Identity { kind: Kind::KvValue, name, version: stored(row.int(2))? },
                    key_id: row.text(3)?,
                    wrapped_key: row.blob(4)?,
                });
            }
        }
        let queries = [
            (
                Kind::GithubApp,
                "SELECT name, 1, key_id, wrapped_key FROM github_app \
                 WHERE (name, 1) > (?, ?) ORDER BY name LIMIT ?",
            ),
            (
                Kind::Cluster,
                "SELECT name, 1, key_id, wrapped_key FROM cluster \
                 WHERE (name, 1) > (?, ?) ORDER BY name LIMIT ?",
            ),
        ];
        for (kind, sql) in queries.iter() {
            let (name, version) = match start_of(after, *kind) {
                Some(start) if all.len() < limit => start,
                _ => continue,
            };
            let left = number((limit - all.len()) as u64);
            let mut row = db.query(sql, &[Value::Text(name), Value::Int(version), Value::Int(left)])?;
            while row.step()? {
                all.push(WrappedKey {
                    identity: Identity { kind: *kind, name: row.text(0)?, version: stored(row.int(1))? },
                    key_id: row.text(2)?,
                    wrapped_key: row.blob(3)?,
                });
            }
        }
        Ok(all)
    }

    fn rewrap(&self, seal: &SealData, keys: &[Rewrapped]) -> Result<u64, Error> {
        let db = self.database.lock().unwrap();
        let transaction = db.begin()?;
        let changed = db.run(
            "UPDATE seal SET key_id = ?, public_key = ?, share_count = ?, threshold = ?, \
             check_value = ?",
            &[
                Value::Text(&seal.key_id),
                Value::Blob(&seal.public_key),
                Value::Int(i64::from(seal.share_count)),
                Value::Int(i64::from(seal.threshold)),
                Value::Blob(&seal.check_value),
            ],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        let mut count = 0;
        for key in keys {
            count += replace_key(&db, &seal.key_id, key)?;
        }
        let mut left = db.query(
            "SELECT 1 FROM kv_value WHERE key_id <> ?1 \
             UNION ALL SELECT 1 FROM github_app WHERE key_id <> ?1 \
             UNION ALL SELECT 1 FROM cluster WHERE key_id <> ?1",
            &[Value::Text(&seal.key_id)],
        )?;
        if left.step()? {
            return Err(Error::Conflict);
        }
        drop(left);
        transaction.commit()?;
        Ok(count)
    }
}

fn write_value(
    db: &Database,
    path: &str,
    key: &str,
    at_ms: i64,
    version: u64,
    sealed: &Sealed,
) -> Result<(), Error> {
    check_key(db, &sealed.key_id)?;
    db.run(
        "INSERT INTO kv_value \
         (path, key, version, created_ms, updated_ms, key_id, wrapped_key, body) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (path, key) DO UPDATE SET version = excluded.version, \
         updated_ms = excluded.updated_ms, key_id = excluded.key_id, \
         wrapped_key = excluded.wrapped_key, body = excluded.body",
        &[
            Value::Text(path),
            Value::Text(key),
            Value::Int(number(version)),
            Value::Int(at_ms),
            Value::Int(at_ms),
            Value::Text(&sealed.key_id),
            Value::Blob(&sealed.wrapped_key),
            Value::Blob(&sealed.body),
        ],
    )?;
    Ok(())
}

/// Returns 1 when the identity still held the old key, else 0.
fn replace_key(db: &Database, key_id: &str, key: &Rewrapped) -> Result<u64, Error> {
    let name = Value::Text(&key.identity.name);
    let new = Value::Blob(&key.wrapped_key);
    let old = Value::Blob(&key.old_wrapped_key);
    let id = Value::Text(key_id);
    match key.identity.kind {
        Kind::KvValue => {
            let (path, kv_key) = kv_parts(&key.identity.name);
            db.run(
                "UPDATE kv_value SET key_id = ?, wrapped_key = ? \
                 WHERE path = ? AND key = ? AND version = ? AND wrapped_key = ?",
                &[
                    id,
                    new,
                    Value::Text(path),
                    Value::Text(kv_key),
                    Value::Int(number(key.identity.version)),
                    old,
                ],
            )
        }
        Kind::GithubApp if key.identity.version == 1 => db.run(
            "UPDATE github_app SET key_id = ?, wrapped_key = ? WHERE name = ? AND wrapped_key = ?",
            &[id, new, name, old],
        ),
        Kind::Cluster if key.identity.version == 1 => db.run(
            "UPDATE cluster SET key_id = ?, wrapped_key = ? WHERE name = ? AND wrapped_key = ?",
            &[id, new, name, old],
        ),
        _ => Ok(0),
    }
}
