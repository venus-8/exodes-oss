//! Both stores in the memory of the process. Nothing outlives it.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::api::*;

#[derive(Clone)]
struct Key {
    /// The number the value is sealed under.
    version: u64,
    created_ms: i64,
    updated_ms: i64,
    sealed: Sealed,
}

#[derive(Clone, Default)]
struct State {
    seal: Option<SealData>,
    admin_tokens: Vec<Vec<u8>>,
    consumers: Vec<(Consumer, Vec<u8>)>,
    apps: Vec<(GithubApp, Sealed)>,
    clusters: Vec<(Cluster, Sealed)>,
    /// The keys of each path.
    paths: BTreeMap<String, BTreeMap<String, Key>>,
}

impl State {
    fn check_key(&self, key_id: &str) -> Result<(), Error> {
        match &self.seal {
            Some(seal) if seal.key_id != key_id => Err(Error::Conflict),
            _ => Ok(()),
        }
    }

    fn key(&self, path: &str, key: &str) -> Option<&Key> {
        self.paths.get(path).and_then(|keys| keys.get(key))
    }

    /// Why a key is not found.
    fn missing<T>(&self, path: &str) -> KvFound<T> {
        if self.paths.contains_key(path) { KvFound::NoKey } else { KvFound::NoPath }
    }

    fn wrapped_keys(&self) -> Vec<WrappedKey> {
        let mut all = Vec::new();
        for (path, keys) in self.paths.iter() {
            for (key, found) in keys.iter() {
                let name = kv_name(path, key);
                all.push(wrapped(Kind::KvValue, &name, found.version, &found.sealed));
            }
        }
        for (app, sealed) in self.apps.iter() {
            all.push(wrapped(Kind::GithubApp, &app.name, 1, sealed));
        }
        for (cluster, sealed) in self.clusters.iter() {
            all.push(wrapped(Kind::Cluster, &cluster.name, 1, sealed));
        }
        all.sort_by(|a, b| order(&a.identity).cmp(&order(&b.identity)));
        all
    }

    fn sealed_mut(&mut self, identity: &Identity) -> Option<&mut Sealed> {
        match identity.kind {
            Kind::KvValue => {
                let (path, key) = kv_parts(&identity.name);
                self.paths
                    .get_mut(path)
                    .and_then(|keys| keys.get_mut(key))
                    .filter(|found| found.version == identity.version)
                    .map(|found| &mut found.sealed)
            }
            Kind::GithubApp if identity.version == 1 => self
                .apps
                .iter_mut()
                .find(|entry| entry.0.name == identity.name)
                .map(|entry| &mut entry.1),
            Kind::Cluster if identity.version == 1 => self
                .clusters
                .iter_mut()
                .find(|entry| entry.0.name == identity.name)
                .map(|entry| &mut entry.1),
            _ => None,
        }
    }
}

fn wrapped(kind: Kind, name: &str, version: u64, sealed: &Sealed) -> WrappedKey {
    WrappedKey {
        identity: Identity { kind, name: name.to_owned(), version },
        key_id: sealed.key_id.clone(),
        wrapped_key: sealed.wrapped_key.clone(),
    }
}

/// A KV value by its path, then its key: not by the joined name, in which `a-b:a` comes before
/// `a:z`. The SQLite store orders the same way.
fn order(identity: &Identity) -> (u8, &str, &str, u64) {
    let (name, key) = kv_parts(&identity.name);
    (identity.kind.rank(), name, key, identity.version)
}

fn value_of(key: &str, found: &Key) -> KvValue {
    KvValue {
        key: key.to_owned(),
        version: found.version,
        created_ms: found.updated_ms,
        sealed: found.sealed.clone(),
    }
}

#[derive(Default)]
pub struct MemorySecretStore {
    state: Mutex<State>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        MemorySecretStore { state: Mutex::new(State::default()) }
    }
}

impl SecretStore for MemorySecretStore {
    fn seal_data(&self) -> Result<Option<SealData>, Error> {
        Ok(self.state.lock().unwrap().seal.clone())
    }

    fn initialise(&self, seal: &SealData, admin_token_hash: &[u8]) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        if state.seal.is_some() {
            return Err(Error::Conflict);
        }
        state.seal = Some(seal.clone());
        state.admin_tokens.push(admin_token_hash.to_vec());
        Ok(())
    }

    fn is_admin_token(&self, token_hash: &[u8]) -> Result<bool, Error> {
        Ok(self.state.lock().unwrap().admin_tokens.iter().any(|hash| hash.as_slice() == token_hash))
    }

    fn add_consumer(&self, consumer: &Consumer, token_hash: &[u8]) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let taken = state.consumers.iter().any(|entry| {
            entry.0.id == consumer.id || entry.0.name == consumer.name || entry.1.as_slice() == token_hash
        });
        if taken {
            return Err(Error::Conflict);
        }
        state.consumers.push((consumer.clone(), token_hash.to_vec()));
        Ok(())
    }

    fn consumer_by_token(&self, token_hash: &[u8]) -> Result<Consumer, Error> {
        let state = self.state.lock().unwrap();
        let found = state.consumers.iter().find(|entry| entry.1.as_slice() == token_hash);
        found.map(|entry| entry.0.clone()).ok_or(Error::NotFound)
    }

    fn consumers(&self) -> Result<Vec<Consumer>, Error> {
        Ok(self.state.lock().unwrap().consumers.iter().map(|entry| entry.0.clone()).collect())
    }

    fn revoke_consumer(&self, id: &str, at_ms: i64) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let found = state.consumers.iter_mut().find(|entry| entry.0.id == id);
        let entry = found.ok_or(Error::NotFound)?;
        if entry.0.revoked_ms.is_none() {
            entry.0.revoked_ms = Some(at_ms);
        }
        Ok(())
    }

    fn add_github_app(&self, app: &GithubApp, sealed: &Sealed) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        state.check_key(&sealed.key_id)?;
        if state.apps.iter().any(|entry| entry.0.name == app.name) {
            return Err(Error::Conflict);
        }
        state.apps.push((app.clone(), sealed.clone()));
        Ok(())
    }

    fn github_apps(&self) -> Result<Vec<GithubApp>, Error> {
        Ok(self.state.lock().unwrap().apps.iter().map(|entry| entry.0.clone()).collect())
    }

    fn github_app(&self, name: &str) -> Result<(GithubApp, Sealed), Error> {
        let state = self.state.lock().unwrap();
        let found = state.apps.iter().find(|entry| entry.0.name == name);
        found.map(|entry| (entry.0.clone(), entry.1.clone())).ok_or(Error::NotFound)
    }

    fn delete_github_app(&self, name: &str) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let at = state.apps.iter().position(|entry| entry.0.name == name).ok_or(Error::NotFound)?;
        state.apps.remove(at);
        Ok(())
    }

    fn add_cluster(&self, cluster: &Cluster, sealed: &Sealed) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        state.check_key(&sealed.key_id)?;
        if state.clusters.iter().any(|entry| entry.0.name == cluster.name) {
            return Err(Error::Conflict);
        }
        state.clusters.push((cluster.clone(), sealed.clone()));
        Ok(())
    }

    fn clusters(&self) -> Result<Vec<Cluster>, Error> {
        Ok(self.state.lock().unwrap().clusters.iter().map(|entry| entry.0.clone()).collect())
    }

    fn cluster(&self, name: &str) -> Result<(Cluster, Sealed), Error> {
        let state = self.state.lock().unwrap();
        let found = state.clusters.iter().find(|entry| entry.0.name == name);
        found.map(|entry| (entry.0.clone(), entry.1.clone())).ok_or(Error::NotFound)
    }

    fn delete_cluster(&self, name: &str) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let at = state.clusters.iter().position(|entry| entry.0.name == name).ok_or(Error::NotFound)?;
        state.clusters.remove(at);
        Ok(())
    }

    fn kv_write(
        &self,
        path: &str,
        keys: &[&str],
        at_ms: i64,
        key_id: &str,
        seal: &mut dyn FnMut(&[u64]) -> Option<Vec<Sealed>>,
    ) -> Result<(), WriteError> {
        let mut state = self.state.lock().unwrap();
        state.check_key(key_id).map_err(WriteError::Store)?;
        let mut next: Vec<u64> = Vec::new();
        for key in keys {
            next.push(state.key(path, key).map_or(0, |found| found.version) + 1);
        }
        let sealed = seal(&next).ok_or(WriteError::Aborted)?;
        if sealed.len() != keys.len() {
            return Err(WriteError::Aborted);
        }
        // All are checked before any is taken.
        for one in sealed.iter() {
            state.check_key(&one.key_id).map_err(WriteError::Store)?;
        }
        let found = state.paths.entry(path.to_owned()).or_default();
        for (at, value) in sealed.into_iter().enumerate() {
            let created_ms = found.get(keys[at]).map_or(at_ms, |old| old.created_ms);
            let key = Key { version: next[at], created_ms, updated_ms: at_ms, sealed: value };
            found.insert(keys[at].to_owned(), key);
        }
        Ok(())
    }

    fn kv_read(&self, path: &str, wanted: Option<&str>) -> Result<KvFound<Vec<KvValue>>, Error> {
        let state = self.state.lock().unwrap();
        let mut values = Vec::new();
        match wanted {
            Some(key) => match state.key(path, key) {
                Some(found) => values.push(value_of(key, found)),
                None => return Ok(state.missing(path)),
            },
            None => {
                if let Some(keys) = state.paths.get(path) {
                    for (key, found) in keys.iter() {
                        values.push(value_of(key, found));
                    }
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
        let state = self.state.lock().unwrap();
        let mut entries: Vec<KvEntry> = Vec::new();
        let mut next_after = None;
        for (name, keys) in state.paths.iter() {
            if !name.starts_with(prefix) || after.is_some_and(|after| name.as_str() <= after) {
                continue;
            }
            let mut listed = Vec::new();
            for (key, found) in keys.iter() {
                listed.push(KvKey {
                    key: key.clone(),
                    created_ms: found.created_ms,
                    updated_ms: found.updated_ms,
                });
            }
            if entries.len() >= limit {
                next_after = entries.last().map(|last| last.path.clone());
                break;
            }
            entries.push(KvEntry { path: name.clone(), keys: listed });
        }
        Ok(KvPage { entries, next_after })
    }

    fn kv_delete(
        &self,
        path: &str,
        key: Option<&str>,
        record: &mut dyn FnMut(&[String]) -> bool,
    ) -> Result<KvFound<Vec<String>>, WriteError> {
        let mut state = self.state.lock().unwrap();
        let mut deleted = Vec::new();
        if let Some(keys) = state.paths.get(path) {
            for name in keys.keys() {
                if key.is_none_or(|key| key == name.as_str()) {
                    deleted.push(name.clone());
                }
            }
        }
        if deleted.is_empty() {
            return Ok(match key {
                Some(_) => state.missing(path),
                None => KvFound::NoPath,
            });
        }
        if !record(&deleted) {
            return Err(WriteError::Aborted);
        }
        let keys = state.paths.get_mut(path).ok_or(WriteError::Store(Error::Corrupt))?;
        for one in deleted.iter() {
            keys.remove(one).ok_or(WriteError::Store(Error::Corrupt))?;
        }
        // A path is there as long as it holds a key.
        if keys.is_empty() {
            state.paths.remove(path);
        }
        Ok(KvFound::Found(deleted))
    }

    fn wrapped_keys(&self, after: Option<&Identity>, limit: usize) -> Result<Vec<WrappedKey>, Error> {
        let all = self.state.lock().unwrap().wrapped_keys();
        Ok(all
            .into_iter()
            .filter(|key| after.is_none_or(|after| order(&key.identity) > order(after)))
            .take(limit)
            .collect())
    }

    fn rewrap(&self, seal: &SealData, keys: &[Rewrapped]) -> Result<u64, Error> {
        let mut state = self.state.lock().unwrap();
        if state.seal.is_none() {
            return Err(Error::NotFound);
        }
        // A copy takes the changes, so that a conflict leaves the store as it was.
        let mut changed: State = state.clone();
        let mut count = 0;
        for key in keys {
            if let Some(sealed) = changed.sealed_mut(&key.identity) {
                if sealed.wrapped_key == key.old_wrapped_key {
                    sealed.wrapped_key = key.wrapped_key.clone();
                    sealed.key_id = seal.key_id.clone();
                    count += 1;
                }
            }
        }
        if changed.wrapped_keys().iter().any(|key| key.key_id != seal.key_id) {
            return Err(Error::Conflict);
        }
        changed.seal = Some(seal.clone());
        *state = changed;
        Ok(count)
    }
}

#[derive(Default)]
pub struct MemoryAuditStore {
    records: Mutex<Vec<AuditRecord>>,
}

impl MemoryAuditStore {
    pub fn new() -> Self {
        MemoryAuditStore { records: Mutex::new(Vec::new()) }
    }
}

fn matches(filter: &AuditFilter, record: &AuditRecord) -> bool {
    fn same(wanted: &Option<String>, found: Option<&String>) -> bool {
        match wanted {
            Some(wanted) => found == Some(wanted),
            None => true,
        }
    }
    filter.from_ms.is_none_or(|from| record.time_ms >= from)
        && filter.to_ms.is_none_or(|to| record.time_ms <= to)
        && filter.outcome.is_none_or(|outcome| record.outcome == outcome)
        && same(&filter.consumer_id, record.consumer_id.as_ref())
        && same(&filter.operation, Some(&record.operation))
        // A login of GitHub is the same in any letter case.
        && filter.github_owner.as_ref().is_none_or(|wanted| {
            record.github_owner.as_ref().is_some_and(|owner| owner.eq_ignore_ascii_case(wanted))
        })
        && same(&filter.cluster, record.cluster.as_ref())
        && same(&filter.kv_path, record.kv_path.as_ref())
        && same(&filter.token_fingerprint, record.token_fingerprint.as_ref())
        && same(&filter.request_id, Some(&record.request_id))
}

impl AuditStore for MemoryAuditStore {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        let mut records = self.records.lock().unwrap();
        records.push(record.clone());
        Ok(records.len() as u64)
    }

    fn search(&self, filter: &AuditFilter, cursor: Option<u64>, limit: usize) -> Result<AuditPage, Error> {
        let records = self.records.lock().unwrap();
        let mut found: Vec<AuditEntry> = Vec::new();
        let mut next_cursor = None;
        let mut id = records.len() as u64;
        while id > 0 {
            let record = &records[(id - 1) as usize];
            if cursor.is_none_or(|cursor| id < cursor) && matches(filter, record) {
                if found.len() >= limit {
                    next_cursor = found.last().map(|last| last.id);
                    break;
                }
                found.push(AuditEntry { id, record: record.clone() });
            }
            id -= 1;
        }
        Ok(AuditPage { records: found, next_cursor })
    }
}
