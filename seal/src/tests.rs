use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use envelope::{PrivateKey, PublicKey, Secret};
use storage::memory::MemorySecretStore;
use storage::sqlite::SqliteSecretStore;
use storage::*;

use crate::share::{self, TEXT_LEN};
use crate::{protect_process, record, Error, Seal, Status};

unsafe extern "C" {
    fn CRYPTO_secure_allocated(pointer: *const u8) -> i32;
    fn prctl(option: i32, a: u64, b: u64, c: u64, d: u64) -> i32;
}

const PR_GET_DUMPABLE: i32 = 3;
const TOKEN: &[u8] = b"admin-token-hash";

pub(crate) fn scratch(label: &str) -> PathBuf {
    let base = std::env::var_os("TEST_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let directory = base.join(format!("seal-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// An empty store of each kind, for a test that has to hold for both.
fn stores(label: &str) -> [Arc<dyn SecretStore>; 2] {
    protect_process().unwrap();
    let file = scratch(label).join("secrets.db");
    [Arc::new(MemorySecretStore::new()), Arc::new(SqliteSecretStore::open(&file).unwrap())]
}

/// Copies on the ordinary heap, so that the secure heap does not fill up with what a test keeps.
fn texts(shares: Vec<Secret>) -> Vec<Vec<u8>> {
    shares.iter().map(|share| share.as_bytes().to_vec()).collect()
}

fn initialise(seal: &Seal, count: u32, threshold: u32) -> Vec<Vec<u8>> {
    texts(seal.initialise(count, threshold, TOKEN).unwrap())
}

fn unseal(seal: &Seal, shares: &[Vec<u8>]) {
    let mut last = None;
    for share in shares {
        last = Some(seal.submit(share).unwrap());
    }
    assert!(!last.unwrap().sealed);
}

/// The same share with one value digit changed.
fn altered(share: &[u8]) -> Vec<u8> {
    let mut share = share.to_vec();
    let last = share.len() - 1;
    share[last] = if share[last] == b'0' { b'1' } else { b'0' };
    share
}

fn stored(sealed: envelope::Sealed) -> Sealed {
    Sealed { key_id: sealed.key_id, wrapped_key: sealed.wrapped_key, body: sealed.body }
}

fn loaded(sealed: Sealed) -> envelope::Sealed {
    envelope::Sealed { key_id: sealed.key_id, wrapped_key: sealed.wrapped_key, body: sealed.body }
}

pub(crate) fn write_value(store: &dyn SecretStore, key: &PublicKey, path: &str, value: &[u8]) {
    store
        .kv_write(path, &["k"], 1, key.id(), &mut |versions| {
            let place = storage::kv_name(path, "k");
            let sealed = envelope::seal(key, &record(Kind::KvValue, &place, versions[0]), value);
            Some(vec![stored(sealed.unwrap())])
        })
        .unwrap();
}

/// Reads and opens the value, all under the lent keys.
pub(crate) fn read_value(seal: &Seal, store: &dyn SecretStore, path: &str) -> Vec<u8> {
    seal.with_openers(|keys| {
        let KvFound::Found(mut values) = store.kv_read(path, Some("k")).unwrap() else {
            panic!("no value at {path}");
        };
        let value = values.remove(0);
        let name = storage::kv_name(path, "k");
        let place = record(Kind::KvValue, &name, value.version);
        envelope::open(keys, &place, &loaded(value.sealed)).unwrap().as_bytes().to_vec()
    })
    .unwrap()
}

fn public_key(seal: &Seal) -> PublicKey {
    seal.with_public_key(PublicKey::clone).unwrap()
}

#[test]
fn the_process_is_protected() {
    protect_process().unwrap();
    protect_process().unwrap();
    // SAFETY: the option takes no pointer.
    assert_eq!(unsafe { prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let core = limits.lines().find(|line| line.starts_with("Max core file size")).unwrap();
    assert_eq!(core.split_whitespace().skip(4).take(2).collect::<Vec<_>>(), ["0", "0"]);
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let locked = status.lines().find(|line| line.starts_with("VmLck:")).unwrap();
    let kilobytes: u64 = locked.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(kilobytes >= 64, "{locked}");
}

#[test]
fn without_the_secure_heap_no_key_is_made() {
    let store = Arc::new(MemorySecretStore::new());
    let seal = Seal::new(store.clone());
    assert!(matches!(seal.initialise(3, 2, TOKEN), Err(Error::Envelope(_))));
    assert_eq!(store.seal_data().unwrap(), None);
}

#[test]
fn keys_and_share_values_are_in_the_secure_heap() {
    let [store, _] = stores("heap");
    let seal = Seal::new(store);
    let shares = initialise(&seal, 3, 2);
    seal.submit(&shares[0]).unwrap();
    let secure = |secret: &Secret| unsafe { CRYPTO_secure_allocated(secret.as_bytes().as_ptr()) } == 1;
    assert!(secure(&seal.submitted.lock().unwrap()[0].value));
    seal.submit(&shares[1]).unwrap();
    assert!(secure(seal.keys.read().unwrap().as_ref().unwrap().current.secret()));
    let new = seal.begin_rewrap(3, 2).unwrap();
    assert!(new.iter().all(secure));
    assert!(secure(seal.rewrap.lock().unwrap().as_ref().unwrap().key.secret()));
}

#[test]
fn each_split_of_a_key_gives_other_shares() {
    protect_process().unwrap();
    // With coefficients that are not drawn anew, one share and a known split would give the key.
    let key = [7u8; 32];
    let one = texts(share::split(&key, 5, 3).unwrap());
    let other = texts(share::split(&key, 5, 3).unwrap());
    for (one, other) in one.iter().zip(&other) {
        assert_ne!(one, other);
    }
}

#[test]
fn a_share_has_one_text() {
    protect_process().unwrap();
    let value: Vec<u8> = (0..32).map(|i| i * 8 + 7).collect();
    let text = share::encode(0xa9, &value).unwrap().as_bytes().to_vec();
    assert_eq!(text.len(), TEXT_LEN);
    assert!(text.starts_with(b"exo_s_01a9070f171f"), "{}", String::from_utf8_lossy(&text));
    let parsed = share::parse(&text).unwrap();
    assert_eq!((parsed.x, parsed.value.as_bytes()), (0xa9, &value[..]));

    // Every byte value survives.
    for start in 0..8u8 {
        let value: Vec<u8> = (0..32).map(|i| start * 32 + i).collect();
        let text = share::encode(1, &value).unwrap();
        assert_eq!(share::parse(text.as_bytes()).unwrap().value.as_bytes(), &value[..]);
    }

    let with = |index: usize, byte: u8| {
        let mut other = text.clone();
        other[index] = byte;
        other
    };
    let mut wrong = vec![
        Vec::new(),
        text[..TEXT_LEN - 1].to_vec(),
        [&text[..], b"0"].concat(),
        [&text[..], b"\n"].concat(),
        with(0, b'E'),
        with(5, b'-'),
        // Version 2 and version 0.
        with(7, b'2'),
        with(7, b'0'),
        // x = 0.
        [&text[..8], b"00", &text[10..]].concat(),
    ];
    for index in [6, 8, 9, 10, TEXT_LEN - 1] {
        for byte in [b'A', b'F', b'g', b'/', b':', b'`', b' ', 0, 0xff] {
            wrong.push(with(index, byte));
        }
    }
    for other in wrong {
        assert!(matches!(share::parse(&other), Err(Error::Malformed)), "{other:?}");
    }
}

#[test]
fn initialise_submit_seal() {
    for store in stores("lifecycle") {
        let seal = Seal::new(store.clone());
        let empty = Status { initialised: false, sealed: true, share_count: 0, threshold: 0, progress: 0 };
        assert_eq!(seal.status().unwrap(), empty);
        assert_eq!(seal.submit(b"anything"), Err(Error::NotInitialised));
        for (count, threshold) in [(3, 1), (3, 4), (256, 2), (1, 1), (0, 0)] {
            assert!(matches!(seal.initialise(count, threshold, TOKEN), Err(Error::BadThreshold)));
        }

        let shares = initialise(&seal, 5, 3);
        assert_eq!(shares.len(), 5);
        assert!(matches!(seal.initialise(5, 3, TOKEN), Err(Error::AlreadyInitialised)));
        assert!(store.is_admin_token(TOKEN).unwrap());
        assert!(store.seal_data().unwrap().unwrap().check_value.is_empty());
        let sealed = Status { initialised: true, sealed: true, share_count: 5, threshold: 3, progress: 0 };
        assert_eq!(seal.status().unwrap(), sealed);
        assert_eq!(seal.with_openers(|_| ()), Err(Error::Sealed));
        assert_eq!(seal.with_public_key(|_| ()), Err(Error::Sealed));
        assert!(matches!(seal.begin_rewrap(5, 3), Err(Error::Sealed)));
        assert_eq!(seal.commit_rewrap(&[]), Err(Error::Sealed));

        assert_eq!(seal.submit(&shares[4]).unwrap().progress, 1);
        assert_eq!(seal.submit(&shares[4]).unwrap().progress, 1, "a repeated share counts once");
        assert_eq!(seal.submit(b"exo_s_zz"), Err(Error::Malformed));
        assert_eq!(seal.submit(&shares[1]).unwrap().progress, 2, "a malformed one drops nothing");
        let unsealed = seal.submit(&shares[2]).unwrap();
        assert_eq!(unsealed, Status { sealed: false, ..sealed });
        assert_eq!(seal.submit(&shares[0]).unwrap(), unsealed);
        assert_eq!(seal.submit(b"anything").unwrap(), unsealed);
        assert!(seal.submitted.lock().unwrap().is_empty());

        write_value(&*store, &public_key(&seal), "a", b"value");
        assert_eq!(read_value(&seal, &*store, "a"), b"value");

        seal.seal();
        assert_eq!(seal.status().unwrap(), sealed);
        assert_eq!(seal.with_openers(|_| ()), Err(Error::Sealed));

        // Progress is dropped by `seal` too.
        seal.submit(&shares[0]).unwrap();
        seal.seal();
        assert_eq!(seal.status().unwrap().progress, 0);

        // A restart is sealed again and takes the same shares.
        let restarted = Seal::new(store.clone());
        assert_eq!(restarted.status().unwrap(), sealed);
        assert_eq!(restarted.with_openers(|_| ()), Err(Error::Sealed));
        unseal(&restarted, &shares[..3]);
        assert_eq!(read_value(&restarted, &*store, "a"), b"value");
    }
}

#[test]
fn wrong_shares_are_refused_without_saying_which() {
    for store in stores("wrong") {
        let seal = Seal::new(store);
        let shares = initialise(&seal, 5, 3);
        let other = Seal::new(Arc::new(MemorySecretStore::new()));
        let foreign = initialise(&other, 5, 3);

        let mut attempts = vec![
            [foreign[0].clone(), foreign[1].clone(), foreign[2].clone()],
            [shares[0].clone(), shares[1].clone(), foreign[2].clone()],
            // Two values for one x are two shares, and no key.
            [shares[0].clone(), altered(&shares[0]), shares[1].clone()],
        ];
        for wrong in 0..3 {
            let mut three = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
            three[wrong] = altered(&three[wrong]);
            attempts.push(three);
        }
        for three in attempts {
            assert_eq!(seal.submit(&three[0]).unwrap().progress, 1);
            assert_eq!(seal.submit(&three[1]).unwrap().progress, 2);
            assert_eq!(seal.submit(&three[2]), Err(Error::ShareRejected));
            let status = seal.status().unwrap();
            assert_eq!((status.sealed, status.progress), (true, 0));
        }
        unseal(&seal, &shares[2..]);
    }
}

#[test]
fn the_largest_set_fits_in_the_secure_heap() {
    let [store, _] = stores("largest");
    let seal = Seal::new(store);
    let shares = initialise(&seal, 255, 255);
    unseal(&seal, &shares);
    let new = texts(seal.begin_rewrap(255, 255).unwrap());
    let given: Vec<&[u8]> = new.iter().map(Vec::as_slice).collect();
    seal.commit_rewrap(&given).unwrap();
    seal.seal();
    unseal(&seal, &new);
}

#[test]
fn of_two_initialisations_at_once_one_wins() {
    for store in stores("race") {
        let seal = Arc::new(Seal::new(store));
        let start = Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let (seal, start) = (seal.clone(), start.clone());
                thread::spawn(move || {
                    start.wait();
                    seal.initialise(3, 2, TOKEN).map(texts)
                })
            })
            .collect();
        let results: Vec<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter_map(|result| result.as_ref().ok()).collect();
        assert_eq!(winners.len(), 1);
        assert!(results.iter().any(|result| result == &Err(Error::AlreadyInitialised)));
        unseal(&seal, &winners[0][..2]);
    }
}

/// Replaces the seal row by that of a pair whose private key someone else holds. With no value
/// stored, `rewrap` does that in both stores.
fn plant(store: &dyn SecretStore, foreign: &PublicKey, keep_id: bool) {
    let mut data = store.seal_data().unwrap().unwrap();
    data.public_key = foreign.as_bytes().to_vec();
    if !keep_id {
        data.key_id = foreign.id().to_owned();
    }
    store.rewrap(&data, &[]).unwrap();
}

#[test]
fn a_replaced_seal_row_does_not_unseal() {
    for keep_id in [false, true] {
        for store in stores(if keep_id { "planted-key" } else { "planted" }) {
            let seal = Seal::new(store.clone());
            let shares = initialise(&seal, 3, 2);
            let foreign = PrivateKey::generate().unwrap();
            plant(&*store, foreign.public(), keep_id);

            seal.submit(&shares[0]).unwrap();
            assert_eq!(seal.submit(&shares[1]), Err(Error::ShareRejected));
            assert_eq!(seal.with_public_key(|_| ()), Err(Error::Sealed));
            assert!(seal.status().unwrap().sealed);
        }
    }
}

#[test]
fn values_are_never_sealed_with_the_stored_public_key() {
    for store in stores("planted-later") {
        let seal = Seal::new(store.clone());
        let shares = initialise(&seal, 3, 2);
        unseal(&seal, &shares[..2]);
        let own = public_key(&seal);
        let foreign = PrivateKey::generate().unwrap();
        plant(&*store, foreign.public(), true);
        assert_eq!(public_key(&seal), own);
    }
}

type Hook = Box<dyn FnMut(&dyn SecretStore) -> Result<(), storage::Error> + Send>;

/// A store that lets a test act just before and just after the stored keys are replaced.
struct Hooked {
    inner: Arc<dyn SecretStore>,
    before: Mutex<Hook>,
    after: Mutex<Hook>,
}

impl Hooked {
    fn new(inner: Arc<dyn SecretStore>) -> Arc<Self> {
        let nothing = || -> Mutex<Hook> { Mutex::new(Box::new(|_| Ok(()))) };
        Arc::new(Self { inner, before: nothing(), after: nothing() })
    }
}

impl SecretStore for Hooked {
    fn seal_data(&self) -> Result<Option<SealData>, storage::Error> {
        self.inner.seal_data()
    }
    fn initialise(&self, seal: &SealData, hash: &[u8]) -> Result<(), storage::Error> {
        self.inner.initialise(seal, hash)
    }
    fn kv_write(
        &self,
        path: &str,
        keys: &[&str],
        at_ms: i64,
        key_id: &str,
        seal: &mut dyn FnMut(&[u64]) -> Option<Vec<Sealed>>,
    ) -> Result<(), WriteError> {
        self.inner.kv_write(path, keys, at_ms, key_id, seal)
    }
    fn kv_read(
        &self,
        path: &str,
        wanted: Option<&str>,
    ) -> Result<KvFound<Vec<KvValue>>, storage::Error> {
        self.inner.kv_read(path, wanted)
    }
    fn wrapped_keys(&self, after: Option<&Identity>, limit: usize) -> Result<Vec<WrappedKey>, storage::Error> {
        self.inner.wrapped_keys(after, limit)
    }
    fn rewrap(&self, seal: &SealData, keys: &[Rewrapped]) -> Result<u64, storage::Error> {
        (self.before.lock().unwrap())(&*self.inner)?;
        let count = self.inner.rewrap(seal, keys)?;
        (self.after.lock().unwrap())(&*self.inner)?;
        Ok(count)
    }

    fn is_admin_token(&self, _: &[u8]) -> Result<bool, storage::Error> {
        unimplemented!()
    }
    fn add_consumer(&self, _: &Consumer, _: &[u8]) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn consumer_by_token(&self, _: &[u8]) -> Result<Consumer, storage::Error> {
        unimplemented!()
    }
    fn consumers(&self) -> Result<Vec<Consumer>, storage::Error> {
        unimplemented!()
    }
    fn revoke_consumer(&self, _: &str, _: i64) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn add_github_app(&self, _: &GithubApp, _: &Sealed) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn github_apps(&self) -> Result<Vec<GithubApp>, storage::Error> {
        unimplemented!()
    }
    fn github_app(&self, _: &str) -> Result<(GithubApp, Sealed), storage::Error> {
        unimplemented!()
    }
    fn delete_github_app(&self, _: &str) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn add_cluster(&self, _: &Cluster, _: &Sealed) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn clusters(&self) -> Result<Vec<Cluster>, storage::Error> {
        unimplemented!()
    }
    fn cluster(&self, _: &str) -> Result<(Cluster, Sealed), storage::Error> {
        unimplemented!()
    }
    fn delete_cluster(&self, _: &str) -> Result<(), storage::Error> {
        unimplemented!()
    }
    fn kv_list(&self, _: &str, _: Option<&str>, _: usize) -> Result<KvPage, storage::Error> {
        unimplemented!()
    }
    fn kv_delete(
        &self,
        _: &str,
        _: Option<&str>,
        _: &mut dyn FnMut(&[String]) -> bool,
    ) -> Result<KvFound<Vec<String>>, WriteError> {
        unimplemented!()
    }
}

/// More paths than one page of wrapped keys.
const PATHS: usize = 130;

fn path(index: usize) -> String {
    format!("path/{index:03}")
}

fn fill(seal: &Seal, store: &dyn SecretStore) {
    let key = public_key(seal);
    for index in 0..PATHS {
        write_value(store, &key, &path(index), path(index).as_bytes());
    }
}

fn check_all(seal: &Seal, store: &dyn SecretStore) {
    for index in 0..PATHS {
        assert_eq!(read_value(seal, store, &path(index)), path(index).as_bytes());
    }
}

fn refs(shares: &[Vec<u8>]) -> Vec<&[u8]> {
    shares.iter().map(Vec::as_slice).collect()
}

#[test]
fn rewrap_moves_everything_to_the_new_key() {
    for store in stores("rewrap") {
        let seal = Arc::new(Seal::new(store.clone()));
        let old = initialise(&seal, 5, 3);
        unseal(&seal, &old[..3]);
        fill(&seal, &*store);
        // The other two kinds, which the mapping has to name as their writers did.
        let key = public_key(&seal);
        let secret = |kind, name| stored(envelope::seal(&key, &record(kind, name, 1), b"other").unwrap());
        let app = GithubApp { name: "app".to_owned(), app_id: 1, created_ms: 1 };
        store.add_github_app(&app, &secret(Kind::GithubApp, "app")).unwrap();
        let cluster =
            Cluster { name: "k".to_owned(), server: "https://k".to_owned(), allowed: Vec::new(), created_ms: 1 };
        store.add_cluster(&cluster, &secret(Kind::Cluster, "k")).unwrap();

        assert_eq!(seal.commit_rewrap(&refs(&old[..3])), Err(Error::NoPendingRewrap));
        let replaced = texts(seal.begin_rewrap(4, 2).unwrap());
        let new = texts(seal.begin_rewrap(3, 2).unwrap());
        assert_eq!(seal.commit_rewrap(&refs(&replaced[..2])), Err(Error::ShareRejected));

        let done = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicUsize::new(0));
        let reader = {
            let (seal, store, done, reads) = (seal.clone(), store.clone(), done.clone(), reads.clone());
            thread::spawn(move || {
                let mut index = 0;
                while !done.load(Ordering::SeqCst) {
                    assert_eq!(read_value(&seal, &*store, &path(index)), path(index).as_bytes());
                    index = (index + 7) % PATHS;
                    reads.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        while reads.load(Ordering::SeqCst) < 10 {
            thread::yield_now();
        }
        let committed = seal.commit_rewrap(&refs(&new[..2])).unwrap();
        let after = reads.load(Ordering::SeqCst);
        while reads.load(Ordering::SeqCst) < after + 10 {
            assert!(!reader.is_finished(), "a read failed");
            thread::yield_now();
        }
        done.store(true, Ordering::SeqCst);
        reader.join().unwrap();

        assert_eq!(committed.rewrapped, PATHS as u64 + 2);
        let data = store.seal_data().unwrap().unwrap();
        assert_eq!((data.key_id, data.share_count, data.threshold), (committed.key_id.clone(), 3, 2));
        assert_eq!(public_key(&seal).id(), committed.key_id);
        assert_eq!(seal.with_openers(|keys| keys.len()), Ok(1));
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])), Err(Error::NoPendingRewrap));
        check_all(&seal, &*store);
        for (kind, name, sealed) in [
            (Kind::GithubApp, "app", store.github_app("app").unwrap().1),
            (Kind::Cluster, "k", store.cluster("k").unwrap().1),
        ] {
            let opened = seal.with_openers(|keys| {
                envelope::open(keys, &record(kind, name, 1), &loaded(sealed)).unwrap().as_bytes().to_vec()
            });
            assert_eq!(opened.unwrap(), b"other");
        }

        seal.seal();
        // The new threshold is 2, and two old shares no longer give the key.
        seal.submit(&old[0]).unwrap();
        assert_eq!(seal.submit(&old[1]), Err(Error::ShareRejected));
        unseal(&seal, &new[1..]);
        check_all(&seal, &*store);
    }
}

#[test]
fn reads_work_on_both_sides_of_the_stored_switch() {
    for inner in stores("window") {
        let store = Hooked::new(inner);
        let seal = Arc::new(Seal::new(store.clone()));
        let old = initialise(&seal, 3, 2);
        unseal(&seal, &old[..2]);
        fill(&seal, &*store);
        let new = texts(seal.begin_rewrap(3, 2).unwrap());

        let looked = Arc::new(AtomicUsize::new(0));
        for hook in [&store.before, &store.after] {
            let (seal, looked) = (seal.clone(), looked.clone());
            *hook.lock().unwrap() = Box::new(move |inner| {
                assert_eq!(seal.with_openers(|keys| keys.len()), Ok(2));
                check_all(&seal, inner);
                looked.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
        }
        seal.commit_rewrap(&refs(&new[..2])).unwrap();
        assert_eq!(looked.load(Ordering::SeqCst), 2);
    }
}

#[test]
fn a_failed_commit_changes_nothing() {
    for inner in stores("failed") {
        let store = Hooked::new(inner);
        let seal = Seal::new(store.clone());
        let old = initialise(&seal, 3, 2);
        unseal(&seal, &old[..2]);
        fill(&seal, &*store);
        let data = store.seal_data().unwrap();
        let new = texts(seal.begin_rewrap(3, 2).unwrap());

        assert_eq!(seal.commit_rewrap(&[]), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&refs(&new[..1])), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&[&new[0], &new[0]]), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&refs(&old[..2])), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&[&new[0], &altered(&new[1])]), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&[&new[0], &new[1], &altered(&new[2])]), Err(Error::ShareRejected));
        assert_eq!(seal.commit_rewrap(&[&new[0], b"no"]), Err(Error::Malformed));

        *store.before.lock().unwrap() = Box::new(|_| Err(storage::Error::Unavailable));
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])), Err(Error::Store(storage::Error::Unavailable)));

        assert_eq!(store.seal_data().unwrap(), data);
        assert_eq!(seal.with_openers(|keys| keys.len()), Ok(1));
        check_all(&seal, &*store);
        seal.seal();
        unseal(&seal, &old[1..]);
        check_all(&seal, &*store);

        // `seal` forgot the pending pair.
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])), Err(Error::NoPendingRewrap));
    }
}

#[test]
fn a_write_during_the_commit_is_taken_along() {
    for inner in stores("written") {
        let store = Hooked::new(inner);
        let seal = Seal::new(store.clone());
        let old = initialise(&seal, 3, 2);
        unseal(&seal, &old[..2]);
        let key = public_key(&seal);
        write_value(&*store, &key, "first", b"1");
        let new = texts(seal.begin_rewrap(3, 2).unwrap());

        // A write after the keys were read, once: the store refuses, and they are read again.
        let mut written = false;
        let writer = key.clone();
        *store.before.lock().unwrap() = Box::new(move |inner| {
            if !written {
                write_value(inner, &writer, "second", b"2");
                written = true;
            }
            Ok(())
        });
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])).unwrap().rewrapped, 2);
        assert_eq!(read_value(&seal, &*store, "second"), b"2");

        // A write before every attempt: it gives up, with nothing changed.
        let new = texts(seal.begin_rewrap(3, 2).unwrap());
        let key = public_key(&seal);
        let data = store.seal_data().unwrap();
        let mut count = 0;
        *store.before.lock().unwrap() = Box::new(move |inner| {
            count += 1;
            write_value(inner, &key, &format!("more/{count}"), b"3");
            Ok(())
        });
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])), Err(Error::Busy));
        assert_eq!(store.seal_data().unwrap(), data);
        assert_eq!(seal.with_openers(|keys| keys.len()), Ok(1));
        assert_eq!(read_value(&seal, &*store, "more/5"), b"3");
    }
}

#[test]
fn a_delete_during_the_commit_does_not_stop_it() {
    for inner in stores("deleted") {
        let store = Hooked::new(inner);
        let seal = Seal::new(store.clone());
        let old = initialise(&seal, 3, 2);
        unseal(&seal, &old[..2]);
        let key = public_key(&seal);
        for path in ["gone", "kept", "again"] {
            write_value(&*store, &key, path, b"first");
        }
        let new = texts(seal.begin_rewrap(3, 2).unwrap());

        // After the keys were read, once: one value is deleted, another is deleted and written
        // again as version 1, which the wrapped key read before does not fit.
        let mut done = false;
        let writer = key.clone();
        *store.before.lock().unwrap() = Box::new(move |inner| {
            if !done {
                for path in ["gone", "again"] {
                    inner.kv_delete(path, None, &mut |_| true).unwrap();
                }
                write_value(inner, &writer, "again", b"second");
                done = true;
            }
            Ok(())
        });
        assert_eq!(seal.commit_rewrap(&refs(&new[..2])).unwrap().rewrapped, 2);

        // Only the new key opens what is there.
        seal.seal();
        unseal(&seal, &new[..2]);
        assert_eq!(read_value(&seal, &*store, "kept"), b"first");
        assert_eq!(read_value(&seal, &*store, "again"), b"second");
    }
}
