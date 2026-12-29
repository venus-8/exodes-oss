//! The interface of storage. Times are Unix milliseconds that the caller gives.

/// Why an operation failed, whatever keeps the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotFound,
    /// It collides with what is stored; nothing changed.
    Conflict,
    Unavailable,
    /// What is stored cannot be read back.
    Corrupt,
}

/// An encrypted value. Storage keeps it and never looks inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub key_id: String,
    pub wrapped_key: Vec<u8>,
    pub body: Vec<u8>,
}

/// What a sealed server knows about its key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealData {
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub share_count: u32,
    pub threshold: u32,
    pub check_value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    pub id: String,
    pub name: String,
    pub created_ms: i64,
    pub expires_ms: Option<i64>,
    pub revoked_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubApp {
    pub name: String,
    pub app_id: i64,
    pub created_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub namespace: String,
    pub service_account: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub name: String,
    pub server: String,
    pub allowed: Vec<Pair>,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// The caller's function returned no value; nothing changed.
    Aborted,
    Store(Error),
}

/// The name a KV value is sealed under and its wrapped key is listed under. Neither a path nor a
/// key holds a `:`, so two places never have one name.
pub fn kv_name(path: &str, key: &str) -> String {
    format!("{path}:{key}")
}

/// The path and the key of a name; a name of another kind is all path.
pub(crate) fn kv_parts(name: &str) -> (&str, &str) {
    name.split_once(':').unwrap_or((name, ""))
}

/// The value of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvValue {
    pub key: String,
    /// The number the value is sealed under: it counts the writes of the key.
    pub version: u64,
    /// Time of the write of this value.
    pub created_ms: i64,
    pub sealed: Sealed,
}

/// What a KV operation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvFound<T> {
    Found(T),
    /// No such path: it holds no key.
    NoPath,
    /// The path holds keys; this one is not among them.
    NoKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvKey {
    pub key: String,
    /// Time of the first write.
    pub created_ms: i64,
    /// Time of the last write.
    pub updated_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvEntry {
    pub path: String,
    /// In byte order of the key.
    pub keys: Vec<KvKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvPage {
    pub entries: Vec<KvEntry>,
    pub next_after: Option<String>,
}

/// What holds a stored wrapped key. The order of the variants is the order of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    KvValue,
    GithubApp,
    Cluster,
}

impl Kind {
    pub(crate) fn rank(self) -> u8 {
        match self {
            Kind::KvValue => 0,
            Kind::GithubApp => 1,
            Kind::Cluster => 2,
        }
    }
}

/// The identity a value was encrypted under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub kind: Kind,
    /// `kv_name` of a KV value, or the name of the App or cluster.
    pub name: String,
    /// `KvValue::version` of a KV value; 1 for Apps and clusters.
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub identity: Identity,
    pub key_id: String,
    pub wrapped_key: Vec<u8>,
}

/// A new wrapped key for one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrapped {
    pub identity: Identity,
    /// The key as it was read. A value that no longer holds it was replaced, and stays.
    pub old_wrapped_key: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

/// The secret store.
///
/// A value whose `key_id` differs from that of the seal data, once there is seal data, is a
/// `Conflict`: it was sealed with a key that a rewrap has replaced.
pub trait SecretStore: Send + Sync {
    fn seal_data(&self) -> Result<Option<SealData>, Error>;
    /// Seal data and the first admin token hash, both or neither. `Conflict` when initialised.
    fn initialise(&self, seal: &SealData, admin_token_hash: &[u8]) -> Result<(), Error>;
    fn is_admin_token(&self, token_hash: &[u8]) -> Result<bool, Error>;

    /// `Conflict` when the id, the name or the token hash is taken.
    fn add_consumer(&self, consumer: &Consumer, token_hash: &[u8]) -> Result<(), Error>;
    /// Also returns revoked and expired consumers.
    fn consumer_by_token(&self, token_hash: &[u8]) -> Result<Consumer, Error>;
    /// In creation order.
    fn consumers(&self) -> Result<Vec<Consumer>, Error>;
    /// The first revocation time stays.
    fn revoke_consumer(&self, id: &str, at_ms: i64) -> Result<(), Error>;

    fn add_github_app(&self, app: &GithubApp, sealed: &Sealed) -> Result<(), Error>;
    /// In import order.
    fn github_apps(&self) -> Result<Vec<GithubApp>, Error>;
    fn github_app(&self, name: &str) -> Result<(GithubApp, Sealed), Error>;
    fn delete_github_app(&self, name: &str) -> Result<(), Error>;

    fn add_cluster(&self, cluster: &Cluster, sealed: &Sealed) -> Result<(), Error>;
    /// In import order.
    fn clusters(&self) -> Result<Vec<Cluster>, Error>;
    fn cluster(&self, name: &str) -> Result<(Cluster, Sealed), Error>;
    fn delete_cluster(&self, name: &str) -> Result<(), Error>;

    /// Writes the value of each of `keys` of `path`, all or none; the keys are distinct. `seal` is
    /// called once, while the write is open, with the number to seal each value under, in the order
    /// of `keys`, so it must not call the store; it returns a value for each, in that order. A value
    /// written before is replaced.
    ///
    /// `key_id` is that of the key `seal` uses: a stale one is a `Conflict` before `seal` is called.
    fn kv_write(
        &self,
        path: &str,
        keys: &[&str],
        at_ms: i64,
        key_id: &str,
        seal: &mut dyn FnMut(&[u64]) -> Option<Vec<Sealed>>,
    ) -> Result<(), WriteError>;
    /// The value of the key `wanted`, or without it of every key of the path, in byte order.
    fn kv_read(&self, path: &str, wanted: Option<&str>) -> Result<KvFound<Vec<KvValue>>, Error>;
    /// Paths that start with `prefix` and come after `after`, in byte order; `limit` counts paths.
    fn kv_list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<KvPage, Error>;
    /// Removes the key, or without one every key of the path, for good, and returns the names of
    /// what it deleted, in byte order. `record` is called with them while the delete is open, so it
    /// must not call the store; when it says no, nothing is deleted.
    fn kv_delete(
        &self,
        path: &str,
        key: Option<&str>,
        record: &mut dyn FnMut(&[String]) -> bool,
    ) -> Result<KvFound<Vec<String>>, WriteError>;

    /// Up to `limit` wrapped keys after `after`. An empty page is the end.
    fn wrapped_keys(&self, after: Option<&Identity>, limit: usize) -> Result<Vec<WrappedKey>, Error>;
    /// Replaces the seal data and the wrapped keys, all at once, and returns how many keys it
    /// replaced. `Conflict`, with nothing changed, when any stored value would be left on another
    /// key id than the new one. `NotFound` before initialisation.
    fn rewrap(&self, seal: &SealData, keys: &[Rewrapped]) -> Result<u64, Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Refused,
    Error,
}

/// One audit record. A field that does not apply is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub time_ms: i64,
    pub request_id: String,
    pub consumer_id: Option<String>,
    pub consumer_name: Option<String>,
    pub client_address: String,
    pub operation: String,
    pub reason: Option<String>,
    pub outcome: Outcome,
    pub error_code: Option<String>,
    pub github_app: Option<String>,
    pub github_owner: Option<String>,
    pub github_repositories: Option<Vec<String>>,
    /// Name and level.
    pub github_permissions: Option<Vec<(String, String)>>,
    pub cluster: Option<String>,
    pub namespace: Option<String>,
    pub service_account: Option<String>,
    pub kv_path: Option<String>,
    /// The names of the keys of a KV request.
    pub kv_keys: Option<Vec<String>>,
    pub target_consumer_id: Option<String>,
    pub expires_ms: Option<i64>,
    pub token_fingerprint: Option<String>,
}

/// Every given field has to match. `from_ms` and `to_ms` are inclusive.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub consumer_id: Option<String>,
    pub operation: Option<String>,
    pub outcome: Option<Outcome>,
    pub github_owner: Option<String>,
    pub cluster: Option<String>,
    pub kv_path: Option<String>,
    pub token_fingerprint: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: u64,
    pub record: AuditRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    /// Newest first.
    pub records: Vec<AuditEntry>,
    pub next_cursor: Option<u64>,
}

/// The audit log. It has no way to change or remove a record.
pub trait AuditStore: Send + Sync {
    /// Returns the id of the record, which is kept for good once this returns.
    fn append(&self, record: &AuditRecord) -> Result<u64, Error>;
    /// Newest first. `cursor` is the `next_cursor` of the page before.
    fn search(&self, filter: &AuditFilter, cursor: Option<u64>, limit: usize) -> Result<AuditPage, Error>;
}
