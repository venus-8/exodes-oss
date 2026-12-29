//! The seal of the server: whether it holds its private key, and the ways in and out of that state.
//!
//! The store keeps the public key only. The private key is split into shares at initialisation,
//! rebuilt in memory when enough of them are submitted and wiped on `seal`. `protect_process` must
//! have succeeded before any method that makes or takes a key.
//!
//! Lock order: `rewrap`, `submitted`, `keys`. A closure given to `with_openers` or `with_public_key`
//! runs under the `keys` lock: it may call the store, and it must not call this `Seal` again. A
//! function that the store calls back (`kv_write`) must not call this `Seal` either: take the key
//! around the store call, not inside it.

mod process;
mod share;

use std::sync::{Arc, Mutex, RwLock};

use envelope::{KeyOpener, PrivateKey, PublicKey, Record, Secret};
use storage::{Identity, Rewrapped, SealData, SecretStore};

pub use process::{protect_process, ProtectError};

/// How often `commit_rewrap` reads the stored keys again because a write came in between.
const ATTEMPTS: usize = 5;
const PAGE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotInitialised,
    AlreadyInitialised,
    Sealed,
    /// Not 2 <= threshold <= count <= 255.
    BadThreshold,
    /// Not the text of a share.
    Malformed,
    /// The shares do not give the key. Which of them is wrong is not known and never told.
    ShareRejected,
    NoPendingRewrap,
    /// Writes kept coming in while a rewrap was committed. Nothing changed.
    Busy,
    Store(storage::Error),
    Envelope(envelope::Error),
}

impl From<storage::Error> for Error {
    fn from(error: storage::Error) -> Self {
        Error::Store(error)
    }
}

impl From<envelope::Error> for Error {
    fn from(error: envelope::Error) -> Self {
        Error::Envelope(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub initialised: bool,
    pub sealed: bool,
    pub share_count: u32,
    pub threshold: u32,
    /// Different shares held so far.
    pub progress: u32,
}

/// What a committed rewrap did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub key_id: String,
    /// Stored data keys wrapped again.
    pub rewrapped: u64,
}

/// The place of a stored value, as the envelope binds it: the KV path, or the name of the App or
/// cluster, and the version (1 for Apps and clusters).
pub fn record(kind: storage::Kind, name: &str, version: u64) -> Record<'_> {
    let kind = match kind {
        storage::Kind::KvValue => envelope::Kind::KvValue,
        storage::Kind::GithubApp => envelope::Kind::GithubAppKey,
        storage::Kind::Cluster => envelope::Kind::KubeCredential,
    };
    Record { kind, name, version }
}

struct Keys {
    current: Arc<PrivateKey>,
    /// Set only while a commit replaces the stored keys, when a value may be under either.
    next: Option<Arc<PrivateKey>>,
}

/// A rewrap between its two steps.
struct Pending {
    key: Arc<PrivateKey>,
    share_count: u32,
    threshold: u32,
}

pub struct Seal {
    store: Arc<dyn SecretStore>,
    rewrap: Mutex<Option<Pending>>,
    submitted: Mutex<Vec<share::Share>>,
    /// `None` is sealed.
    keys: RwLock<Option<Keys>>,
}

impl Seal {
    /// A sealed server on this store.
    pub fn new(store: Arc<dyn SecretStore>) -> Self {
        Self { store, rewrap: Mutex::new(None), submitted: Mutex::new(Vec::new()), keys: RwLock::new(None) }
    }

    pub fn status(&self) -> Result<Status, Error> {
        let data = self.store.seal_data()?;
        let submitted = self.submitted.lock().unwrap();
        Ok(self.describe(data.as_ref(), submitted.len()))
    }

    fn describe(&self, data: Option<&SealData>, progress: usize) -> Status {
        Status {
            initialised: data.is_some(),
            sealed: self.keys.read().unwrap().is_none(),
            share_count: data.map_or(0, |data| data.share_count),
            threshold: data.map_or(0, |data| data.threshold),
            progress: progress as u32,
        }
    }

    /// Makes the key pair, stores its public key and the admin token hash, and returns the share
    /// texts, which nothing can give again. The server stays sealed.
    pub fn initialise(&self, share_count: u32, threshold: u32, admin_token_hash: &[u8]) -> Result<Vec<Secret>, Error> {
        share::check_counts(share_count, threshold)?;
        if self.store.seal_data()?.is_some() {
            return Err(Error::AlreadyInitialised);
        }
        let key = generate()?;
        let shares = share::split(key.secret().as_bytes(), share_count, threshold)?;
        let data = seal_data(key.public(), share_count, threshold);
        match self.store.initialise(&data, admin_token_hash) {
            Ok(()) => Ok(shares),
            Err(storage::Error::Conflict) => Err(Error::AlreadyInitialised),
            Err(error) => Err(error.into()),
        }
    }

    /// Takes one share. At `threshold` different shares they either give the key, and the server is
    /// unsealed, or all of them are dropped. An unsealed server keeps nothing.
    pub fn submit(&self, text: &[u8]) -> Result<Status, Error> {
        let mut submitted = self.submitted.lock().unwrap();
        let data = self.store.seal_data()?.ok_or(Error::NotInitialised)?;
        if self.keys.read().unwrap().is_some() {
            return Ok(self.describe(Some(&data), 0));
        }
        if data.threshold < 2 || data.threshold > 255 {
            return Err(Error::Store(storage::Error::Corrupt));
        }
        let share = share::parse(text)?;
        if !submitted.iter().any(|held| held.same(&share)) {
            submitted.push(share);
        }
        if submitted.len() >= data.threshold as usize {
            // Dropped, and so wiped, whatever comes of them.
            let shares = std::mem::take(&mut *submitted);
            let key = PrivateKey::from_secret(share::rebuild(&shares)?)?;
            // The whole public key, not its id alone: the stored row is not authenticated.
            if key.public().as_bytes() != data.public_key.as_slice() || key.public().id() != data.key_id {
                return Err(Error::ShareRejected);
            }
            *self.keys.write().unwrap() = Some(Keys { current: Arc::new(key), next: None });
        }
        Ok(self.describe(Some(&data), submitted.len()))
    }

    /// Wipes the key, the submitted shares and a pending rewrap. It waits for the closures that are
    /// using the key.
    pub fn seal(&self) {
        let mut pending = self.rewrap.lock().unwrap();
        *pending = None;
        let mut submitted = self.submitted.lock().unwrap();
        submitted.clear();
        *self.keys.write().unwrap() = None;
    }

    /// Lends the key that opens stored values, or two while a rewrap is committed: pass the slice to
    /// `envelope::open`. Read the value from the store inside the closure, or a commit may replace
    /// the key between the two.
    pub fn with_openers<T>(&self, use_keys: impl FnOnce(&[&dyn KeyOpener]) -> T) -> Result<T, Error> {
        let guard = self.keys.read().unwrap();
        let keys = guard.as_ref().ok_or(Error::Sealed)?;
        let current: &dyn KeyOpener = &*keys.current;
        Ok(match &keys.next {
            Some(next) => {
                let next: &dyn KeyOpener = &**next;
                use_keys(&[current, next])
            }
            None => use_keys(&[current]),
        })
    }

    /// Lends the public key to seal new values with. It is that of the private key in memory: the
    /// stored one could have been put there by someone who can write to the database. A write that
    /// reaches the store after a rewrap replaced the key is refused there as a `Conflict`.
    pub fn with_public_key<T>(&self, use_key: impl FnOnce(&PublicKey) -> T) -> Result<T, Error> {
        let guard = self.keys.read().unwrap();
        let keys = guard.as_ref().ok_or(Error::Sealed)?;
        Ok(use_key(keys.current.public()))
    }

    /// Step 1 of a rewrap: a new pair and its shares. Nothing stored changes. A second call replaces
    /// the pending pair.
    pub fn begin_rewrap(&self, share_count: u32, threshold: u32) -> Result<Vec<Secret>, Error> {
        share::check_counts(share_count, threshold)?;
        let mut pending = self.rewrap.lock().unwrap();
        if self.keys.read().unwrap().is_none() {
            return Err(Error::Sealed);
        }
        let key = generate()?;
        let shares = share::split(key.secret().as_bytes(), share_count, threshold)?;
        *pending = Some(Pending { key: Arc::new(key), share_count, threshold });
        Ok(shares)
    }

    /// Step 2: if the shares give the pending key, every stored data key is wrapped for it, all at
    /// once, and then it is the only key. On any error nothing changed and the rewrap stays pending.
    pub fn commit_rewrap(&self, shares: &[&[u8]]) -> Result<Committed, Error> {
        let mut pending = self.rewrap.lock().unwrap();
        // Only `seal` takes the key away, and it waits for `rewrap`.
        let current = match self.keys.read().unwrap().as_ref() {
            Some(keys) => keys.current.clone(),
            None => return Err(Error::Sealed),
        };
        let next = pending.as_ref().ok_or(Error::NoPendingRewrap)?;

        let mut given: Vec<share::Share> = Vec::new();
        for text in shares {
            let share = share::parse(text)?;
            if !given.iter().any(|held| held.same(&share)) {
                given.push(share);
            }
        }
        let rebuilt = PrivateKey::from_secret(share::rebuild(&given)?)?;
        if rebuilt.public() != next.key.public() {
            return Err(Error::ShareRejected);
        }

        let data = seal_data(next.key.public(), next.share_count, next.threshold);
        let next = next.key.clone();
        for _ in 0..ATTEMPTS {
            let wrapped = self.wrapped_for(&current, next.public())?;
            // Both keys are lent before the store changes. The write lock waits for every closure
            // that was given the old key alone.
            self.set_next(Some(next.clone()));
            match self.store.rewrap(&data, &wrapped) {
                Ok(rewrapped) => {
                    *self.keys.write().unwrap() = Some(Keys { current: next, next: None });
                    *pending = None;
                    return Ok(Committed { key_id: data.key_id, rewrapped });
                }
                Err(storage::Error::Conflict) => self.set_next(None),
                Err(error) => {
                    self.set_next(None);
                    return Err(error.into());
                }
            }
        }
        Err(Error::Busy)
    }

    fn set_next(&self, next: Option<Arc<PrivateKey>>) {
        if let Some(keys) = self.keys.write().unwrap().as_mut() {
            keys.next = next;
        }
    }

    /// Every stored data key, wrapped for `to`.
    fn wrapped_for(&self, current: &PrivateKey, to: &PublicKey) -> Result<Vec<Rewrapped>, Error> {
        let mut all = Vec::new();
        let mut after: Option<Identity> = None;
        loop {
            let page = self.store.wrapped_keys(after.as_ref(), PAGE)?;
            let Some(last) = page.last() else {
                return Ok(all);
            };
            after = Some(last.identity.clone());
            for key in page {
                let identity = key.identity;
                let place = record(identity.kind, &identity.name, identity.version);
                let wrapped_key = envelope::rewrap(&[current], to, &place, &key.key_id, &key.wrapped_key)?;
                all.push(Rewrapped { identity, old_wrapped_key: key.wrapped_key, wrapped_key });
            }
        }
    }
}

/// A new pair, its private half in the secure heap: any 32 random bytes are a private key.
fn generate() -> Result<PrivateKey, Error> {
    let mut bytes = Secret::locked(share::KEY_LEN)?;
    envelope::random(bytes.as_bytes_mut())?;
    Ok(PrivateKey::from_secret(bytes)?)
}

/// `check_value` stays empty: the key id is derived from the public key.
fn seal_data(key: &PublicKey, share_count: u32, threshold: u32) -> SealData {
    SealData {
        key_id: key.id().to_owned(),
        public_key: key.as_bytes().to_vec(),
        share_count,
        threshold,
        check_value: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod memory_test;
