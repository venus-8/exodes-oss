//! What every implementation of the two traits does. Each check runs on both.

use std::path::PathBuf;
use std::thread;

use crate::memory::{MemoryAuditStore, MemorySecretStore};
use crate::sqlite::{SqliteAuditStore, SqliteSecretStore};
use crate::*;

/// A new empty directory. Each test runs in its own process.
pub(crate) fn scratch(label: &str) -> PathBuf {
    let base = std::env::var_os("TEST_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let directory = base.join(format!("storage-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn sealed(key_id: &str, mark: &str) -> Sealed {
    Sealed {
        key_id: key_id.to_owned(),
        wrapped_key: format!("wrapped-{key_id}-{mark}").into_bytes(),
        body: format!("body-{mark}").into_bytes(),
    }
}

fn seal_data(key_id: &str) -> SealData {
    SealData {
        key_id: key_id.to_owned(),
        public_key: vec![1, 0, 2],
        share_count: 5,
        threshold: 3,
        check_value: Vec::new(),
    }
}

/// Writes a value to each of `keys`, marked with its place; returns the numbers they were sealed under.
fn write_keys(store: &dyn SecretStore, path: &str, keys: &[&str], at_ms: i64) -> Vec<u64> {
    let mut numbers = Vec::new();
    store
        .kv_write(path, keys, at_ms, "k1", &mut |versions| {
            numbers = versions.to_vec();
            let marks = keys.iter().zip(versions);
            Some(marks.map(|(key, version)| sealed("k1", &format!("{path}:{key}@{version}"))).collect())
        })
        .unwrap();
    numbers
}

/// The key `k`.
fn write(store: &dyn SecretStore, path: &str, at_ms: i64) -> u64 {
    write_keys(store, path, &["k"], at_ms)[0]
}

fn key_value(store: &dyn SecretStore, path: &str, key: &str) -> KvValue {
    match store.kv_read(path, Some(key)).unwrap() {
        KvFound::Found(mut values) => values.remove(0),
        other => panic!("no value: {other:?}"),
    }
}

fn value_of(store: &dyn SecretStore, path: &str) -> KvValue {
    key_value(store, path, "k")
}

fn delete(store: &dyn SecretStore, path: &str, key: Option<&str>) -> KvFound<Vec<String>> {
    store.kv_delete(path, key, &mut |_| true).unwrap()
}

fn names(all: &[&str]) -> KvFound<Vec<String>> {
    KvFound::Found(all.iter().map(|key| (*key).to_owned()).collect())
}

fn paths(page: &KvPage) -> Vec<String> {
    page.entries.iter().map(|entry| entry.path.clone()).collect()
}

fn seal_and_tokens(store: &dyn SecretStore) {
    assert_eq!(store.seal_data().unwrap(), None);
    assert_eq!(store.rewrap(&seal_data("k2"), &[]), Err(Error::NotFound));
    store.initialise(&seal_data("k1"), b"admin").unwrap();
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k1")));
    assert!(store.is_admin_token(b"admin").unwrap());
    assert!(!store.is_admin_token(b"other").unwrap());
    assert_eq!(store.initialise(&seal_data("k2"), b"other"), Err(Error::Conflict));
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k1")));
    assert!(!store.is_admin_token(b"other").unwrap());
}

fn consumers(store: &dyn SecretStore) {
    let first = Consumer {
        id: "con_b".to_owned(),
        name: "first".to_owned(),
        created_ms: 10,
        expires_ms: Some(20),
        revoked_ms: None,
    };
    let second = Consumer {
        id: "con_a".to_owned(),
        name: "second".to_owned(),
        created_ms: 11,
        expires_ms: None,
        revoked_ms: None,
    };
    store.add_consumer(&first, b"t1").unwrap();
    let mut same_name = second.clone();
    same_name.name = "first".to_owned();
    assert_eq!(store.add_consumer(&same_name, b"t2"), Err(Error::Conflict));
    assert_eq!(store.add_consumer(&second, b"t1"), Err(Error::Conflict));
    store.add_consumer(&second, b"t2").unwrap();
    assert_eq!(store.consumer_by_token(b"t2").unwrap(), second);
    assert_eq!(store.consumer_by_token(b"t3"), Err(Error::NotFound));
    store.revoke_consumer("con_b", 15).unwrap();
    store.revoke_consumer("con_b", 16).unwrap();
    assert_eq!(store.revoke_consumer("con_x", 16), Err(Error::NotFound));
    let mut revoked = first.clone();
    revoked.revoked_ms = Some(15);
    assert_eq!(store.consumers().unwrap(), vec![revoked, second]);
}

fn apps_and_clusters(store: &dyn SecretStore) {
    let app = |name: &str| GithubApp { name: name.to_owned(), app_id: 7, created_ms: 1 };
    store.add_github_app(&app("zeta"), &sealed("k1", "z")).unwrap();
    store.add_github_app(&app("alpha"), &sealed("k1", "a")).unwrap();
    assert_eq!(store.add_github_app(&app("zeta"), &sealed("k1", "y")), Err(Error::Conflict));
    assert_eq!(store.github_apps().unwrap(), vec![app("zeta"), app("alpha")]);
    assert_eq!(store.github_app("zeta").unwrap(), (app("zeta"), sealed("k1", "z")));
    store.delete_github_app("zeta").unwrap();
    assert_eq!(store.delete_github_app("zeta"), Err(Error::NotFound));
    assert_eq!(store.github_app("zeta"), Err(Error::NotFound));

    let pair = |namespace: &str| Pair {
        namespace: namespace.to_owned(),
        service_account: "reader".to_owned(),
    };
    let cluster = Cluster {
        name: "c".to_owned(),
        server: "https://k8s.example.com".to_owned(),
        allowed: vec![pair("z"), pair("a")],
        created_ms: 2,
    };
    store.add_cluster(&cluster, &sealed("k1", "c")).unwrap();
    assert_eq!(store.add_cluster(&cluster, &sealed("k1", "d")), Err(Error::Conflict));
    assert_eq!(store.clusters().unwrap(), vec![cluster.clone()]);
    assert_eq!(store.cluster("c").unwrap(), (cluster.clone(), sealed("k1", "c")));
    store.delete_cluster("c").unwrap();
    assert_eq!(store.cluster("c"), Err(Error::NotFound));
    assert_eq!(store.delete_cluster("c"), Err(Error::NotFound));
    // Nothing of the deleted one is left in the way.
    store.add_cluster(&cluster, &sealed("k1", "e")).unwrap();
    assert_eq!(store.cluster("c").unwrap().0.allowed, cluster.allowed);
}

fn kv_replace(store: &dyn SecretStore) {
    let read = |path: &str| store.kv_read(path, Some("k")).unwrap();
    assert_eq!(read("a/b"), KvFound::NoPath);
    assert_eq!(delete(store, "a/b", Some("k")), KvFound::NoPath);
    assert_eq!(write(store, "a/b", 1), 1);
    assert_eq!(write(store, "a/b", 2), 2);
    let value = value_of(store, "a/b");
    assert_eq!((value.version, value.created_ms), (2, 2));
    assert_eq!(value.sealed, sealed("k1", "a/b:k@2"));
    // The value before is nowhere: one value of the key is held.
    assert_eq!(store.wrapped_keys(None, 10).unwrap().len(), 1);

    let entry = store.kv_list("", None, 10).unwrap().entries[0].keys[0].clone();
    assert_eq!((entry.created_ms, entry.updated_ms), (1, 2));

    // A delete is final: nothing of the key is left, and a write starts anew.
    assert_eq!(delete(store, "a/b", Some("k")), names(&["k"]));
    assert_eq!(delete(store, "a/b", Some("k")), KvFound::NoPath);
    assert_eq!(read("a/b"), KvFound::NoPath);
    assert_eq!(store.kv_read("a/b", None).unwrap(), KvFound::NoPath);
    assert!(store.kv_list("", None, 10).unwrap().entries.is_empty());
    assert!(store.wrapped_keys(None, 10).unwrap().is_empty());
    assert_eq!(write(store, "a/b", 7), 1);
    let entry = store.kv_list("", None, 10).unwrap().entries[0].keys[0].clone();
    assert_eq!((entry.created_ms, entry.updated_ms), (7, 7));
}

fn kv_keys(store: &dyn SecretStore) {
    assert_eq!(write_keys(store, "p", &["a", "b"], 1), vec![1, 1]);
    assert_eq!(write_keys(store, "p", &["a"], 2), vec![2]);
    let KvFound::Found(all) = store.kv_read("p", None).unwrap() else {
        panic!("no values");
    };
    let found: Vec<(&str, u64, i64)> =
        all.iter().map(|value| (value.key.as_str(), value.version, value.created_ms)).collect();
    assert_eq!(found, vec![("a", 2, 2), ("b", 1, 1)]);
    assert_eq!(all[1].sealed, sealed("k1", "p:b@1"));

    // A delete that is not recorded deletes nothing.
    let mut asked = Vec::new();
    let refused = store.kv_delete("p", None, &mut |keys| {
        asked = keys.to_vec();
        false
    });
    assert_eq!(refused, Err(WriteError::Aborted));
    assert_eq!(KvFound::Found(asked), names(&["a", "b"]));
    assert_eq!(key_value(store, "p", "a").version, 2);

    assert_eq!(delete(store, "p", Some("a")), names(&["a"]));
    assert_eq!(key_value(store, "p", "b").version, 1);
    assert_eq!(store.kv_read("p", Some("a")).unwrap(), KvFound::NoKey);
    assert_eq!(store.kv_read("p", Some("x")).unwrap(), KvFound::NoKey);
    assert_eq!(delete(store, "p", Some("a")), KvFound::NoKey);
    let listed = store.kv_list("", None, 10).unwrap();
    assert_eq!(listed.entries[0].keys.len(), 1);
    assert_eq!(listed.entries[0].keys[0].key, "b");

    assert_eq!(delete(store, "p", None), names(&["b"]));
    assert_eq!(delete(store, "p", None), KvFound::NoPath);
    assert!(store.kv_list("", None, 10).unwrap().entries.is_empty());
    assert_eq!(write_keys(store, "p", &["a", "b"], 9), vec![1, 1]);
}

fn callback_error(store: &dyn SecretStore) {
    let mut asked = Vec::new();
    let refused = store.kv_write("p", &["k", "l"], 1, "k1", &mut |versions| {
        asked.push(versions.to_vec());
        None
    });
    assert_eq!(refused, Err(WriteError::Aborted));
    assert_eq!(store.kv_read("p", None).unwrap(), KvFound::NoPath);
    assert!(store.kv_list("", None, 10).unwrap().entries.is_empty());
    assert_eq!(write(store, "p", 2), 1);
    let refused = store.kv_write("p", &["k", "l"], 3, "k1", &mut |versions| {
        asked.push(versions.to_vec());
        None
    });
    assert_eq!(refused, Err(WriteError::Aborted));
    assert_eq!(asked, vec![vec![1, 1], vec![2, 1]]);
    assert_eq!(value_of(store, "p").version, 1);
    assert_eq!(store.kv_read("p", Some("l")).unwrap(), KvFound::NoKey);
    // A value too few, and one under a key that is gone: no key of the request is written.
    let short = store.kv_write("p", &["k", "l"], 3, "k1", &mut |_| Some(vec![sealed("k1", "one")]));
    assert_eq!(short, Err(WriteError::Aborted));
    assert_eq!(value_of(store, "p").version, 1);
    assert_eq!(write(store, "p", 4), 2);
}

fn listing(store: &dyn SecretStore) {
    for path in ["b", "a_c", "a%c", "a*c", "abc", "a%/x", "B", "a"] {
        write(store, path, 1);
    }
    let all = store.kv_list("", None, 100).unwrap();
    assert_eq!(paths(&all), ["B", "a", "a%/x", "a%c", "a*c", "a_c", "abc", "b"]);
    assert_eq!(all.next_after, None);
    // The characters that patterns treat specially are plain.
    assert_eq!(paths(&store.kv_list("a%", None, 100).unwrap()), ["a%/x", "a%c"]);
    assert_eq!(paths(&store.kv_list("a_", None, 100).unwrap()), ["a_c"]);
    assert_eq!(paths(&store.kv_list("a*", None, 100).unwrap()), ["a*c"]);
    assert_eq!(paths(&store.kv_list("A", None, 100).unwrap()), Vec::<String>::new());
    let first = store.kv_list("a", None, 2).unwrap();
    assert_eq!(paths(&first), ["a", "a%/x"]);
    assert_eq!(first.next_after.as_deref(), Some("a%/x"));
    let rest = store.kv_list("a", first.next_after.as_deref(), 4).unwrap();
    assert_eq!(paths(&rest), ["a%c", "a*c", "a_c", "abc"]);
    assert_eq!(rest.next_after, None);
    delete(store, "a*c", None);
    assert_eq!(paths(&store.kv_list("a*", None, 100).unwrap()), Vec::<String>::new());
    // The limit counts paths, however many keys they have.
    write_keys(store, "B", &["x", "y"], 3);
    let page = store.kv_list("", None, 2).unwrap();
    assert_eq!(paths(&page), ["B", "a"]);
    let keys: Vec<&str> = page.entries[0].keys.iter().map(|key| key.key.as_str()).collect();
    assert_eq!(keys, ["k", "x", "y"]);
    assert_eq!(page.next_after.as_deref(), Some("a"));
}

fn concurrent_writers(store: &dyn SecretStore) {
    let mut numbers = thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 0..8 {
            threads.push(scope.spawn(|| {
                let mut mine = Vec::new();
                for _ in 0..20 {
                    mine.push(write(store, "shared", 1));
                }
                mine
            }));
        }
        let mut numbers = Vec::new();
        for one in threads {
            for number in one.join().unwrap() {
                numbers.push(number);
            }
        }
        numbers
    });
    numbers.sort();
    assert_eq!(numbers, (1..161).collect::<Vec<u64>>());
    // The value left was made for the number it is stored under.
    let value = value_of(store, "shared");
    assert_eq!((value.version, value.sealed), (160, sealed("k1", "shared:k@160")));
}

/// All wrapped keys, in pages of `size`.
fn all_keys(store: &dyn SecretStore, size: usize) -> Vec<WrappedKey> {
    let mut all: Vec<WrappedKey> = Vec::new();
    loop {
        let after = all.last().map(|key| key.identity.clone());
        let page = store.wrapped_keys(after.as_ref(), size).unwrap();
        assert!(page.len() <= size);
        if page.is_empty() {
            return all;
        }
        for key in page {
            all.push(key);
        }
        assert!(all.len() < 100);
    }
}

fn to_new_key(keys: &[WrappedKey]) -> Vec<Rewrapped> {
    keys.iter()
        .map(|key| Rewrapped {
            identity: key.identity.clone(),
            old_wrapped_key: key.wrapped_key.clone(),
            wrapped_key: format!("new-{}-{}", key.identity.name, key.identity.version).into_bytes(),
        })
        .collect()
}

fn rewrap(store: &dyn SecretStore) {
    store.initialise(&seal_data("k1"), b"admin").unwrap();
    let app = GithubApp { name: "app".to_owned(), app_id: 1, created_ms: 1 };
    let cluster =
        Cluster { name: "cl".to_owned(), server: "s".to_owned(), allowed: Vec::new(), created_ms: 1 };
    write(store, "x", 1);
    write(store, "x", 2);
    write(store, "w", 3);
    store.add_github_app(&app, &sealed("k1", "app")).unwrap();
    store.add_cluster(&cluster, &sealed("k1", "cl")).unwrap();

    let keys = all_keys(store, 2);
    let identity = |kind, name: &str, version| Identity { kind, name: name.to_owned(), version };
    let found: Vec<Identity> = keys.iter().map(|key| key.identity.clone()).collect();
    assert_eq!(
        found,
        vec![
            identity(Kind::KvValue, "w:k", 1),
            identity(Kind::KvValue, "x:k", 2),
            identity(Kind::GithubApp, "app", 1),
            identity(Kind::Cluster, "cl", 1),
        ]
    );

    // Written after the keys were read: it would be left on the old key.
    write(store, "late", 4);
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Err(Error::Conflict));
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k1")));
    assert_eq!(value_of(store, "x").sealed, sealed("k1", "x:k@2"));
    assert_eq!(store.github_app("app").unwrap().1, sealed("k1", "app"));

    // Replaced under the same name after the keys were read: the old key must not go onto it.
    let keys = all_keys(store, 2);
    store.delete_github_app("app").unwrap();
    store.add_github_app(&app, &sealed("k1", "again")).unwrap();
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Err(Error::Conflict));
    assert_eq!(store.github_app("app").unwrap().1, sealed("k1", "again"));

    let keys = all_keys(store, 2);
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Ok(5));
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k2")));
    let value = value_of(store, "x").sealed;
    assert_eq!(value.key_id, "k2");
    assert_eq!(value.wrapped_key, b"new-x:k-2".to_vec());
    assert_eq!(value.body, sealed("k1", "x:k@2").body);
    assert_eq!(store.cluster("cl").unwrap().1.wrapped_key, b"new-cl-1".to_vec());
    assert_eq!(store.github_app("app").unwrap().1.key_id, "k2");

    // The old key is refused from now on.
    let mut asked = false;
    let stale = store.kv_write("x", &["k"], 5, "k1", &mut |_| {
        asked = true;
        Some(vec![sealed("k1", "stale")])
    });
    assert_eq!(stale, Err(WriteError::Store(Error::Conflict)));
    // No value is asked for under a key that is gone, and none is taken.
    assert!(!asked);
    let other_key = store.kv_write("x", &["k", "l"], 5, "k2", &mut |_| {
        Some(vec![sealed("k2", "new"), sealed("k1", "stale")])
    });
    assert_eq!(other_key, Err(WriteError::Store(Error::Conflict)));
    assert_eq!(value_of(store, "x").version, 2);
    assert_eq!(store.kv_read("x", Some("l")).unwrap(), KvFound::NoKey);
    let other = GithubApp { name: "other".to_owned(), app_id: 2, created_ms: 1 };
    assert_eq!(store.add_github_app(&other, &sealed("k1", "o")), Err(Error::Conflict));
    let mut second = cluster.clone();
    second.name = "second".to_owned();
    assert_eq!(store.add_cluster(&second, &sealed("k1", "s")), Err(Error::Conflict));
}

/// A delete between the paging of a rewrap and its commit. What is gone matches nothing; what was
/// written again under the same name and number is on the old key, so the keys are read again.
fn rewrap_delete(store: &dyn SecretStore) {
    store.initialise(&seal_data("k1"), b"admin").unwrap();
    write(store, "gone", 1);
    write_keys(store, "p", &["a", "b"], 1);
    write(store, "x", 1);
    let keys = all_keys(store, 1);
    assert_eq!(delete(store, "gone", None), names(&["k"]));
    // A page goes on after a key that is no longer there.
    let next = store.wrapped_keys(Some(&keys[0].identity), 10).unwrap();
    assert_eq!(next.len(), 3);
    assert_eq!(delete(store, "p", Some("a")), names(&["a"]));
    delete(store, "x", None);
    let written = store.kv_write("x", &["k"], 2, "k1", &mut |versions| {
        assert_eq!(versions, [1]);
        Some(vec![sealed("k1", "again")])
    });
    assert_eq!(written, Ok(()));
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Err(Error::Conflict));
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k1")));
    assert_eq!(value_of(store, "x").sealed, sealed("k1", "again"));
    assert_eq!(key_value(store, "p", "b").sealed, sealed("k1", "p:b@1"));

    let keys = all_keys(store, 1);
    assert_eq!(keys.len(), 2);
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Ok(2));
    assert_eq!(value_of(store, "x").sealed.key_id, "k2");
    assert_eq!(key_value(store, "p", "b").sealed.key_id, "k2");

    // Deleted after the paging and not written again: the commit passes over it.
    let keys = all_keys(store, 1);
    delete(store, "p", None);
    assert_eq!(store.rewrap(&seal_data("k3"), &to_new_key(&keys)), Ok(1));
    assert_eq!(store.seal_data().unwrap(), Some(seal_data("k3")));
}

/// The joined names are not in the order of path then key: `a-b:a` comes before `a:z`. In pages of
/// one, each key is met once and rewrapped.
fn rewrap_order(store: &dyn SecretStore) {
    store.initialise(&seal_data("k1"), b"admin").unwrap();
    write_keys(store, "a-b", &["a"], 1);
    write_keys(store, "a", &["z", "b"], 2);
    write_keys(store, "a", &["z"], 3);
    write_keys(store, "a.b", &["a"], 4);
    store.add_github_app(&GithubApp { name: "a".to_owned(), app_id: 1, created_ms: 1 }, &sealed("k1", "a")).unwrap();
    let keys = all_keys(store, 1);
    let found: Vec<(&str, u64)> =
        keys.iter().map(|key| (key.identity.name.as_str(), key.identity.version)).collect();
    assert_eq!(found, vec![("a:b", 1), ("a:z", 2), ("a-b:a", 1), ("a.b:a", 1), ("a", 1)]);
    for size in [2, 3, 4] {
        assert_eq!(all_keys(store, size), keys);
    }
    assert_eq!(store.rewrap(&seal_data("k2"), &to_new_key(&keys)), Ok(5));
    assert_eq!(key_value(store, "a-b", "a").sealed.wrapped_key, b"new-a-b:a-1".to_vec());
    assert_eq!(key_value(store, "a", "z").sealed.wrapped_key, b"new-a:z-2".to_vec());
    assert_eq!(key_value(store, "a", "b").sealed.key_id, "k2");
}

fn record(n: i64) -> AuditRecord {
    AuditRecord {
        time_ms: n * 10,
        request_id: format!("req_{n}"),
        consumer_id: None,
        consumer_name: None,
        client_address: "[::1]:5".to_owned(),
        operation: "readKv".to_owned(),
        reason: None,
        outcome: Outcome::Ok,
        error_code: None,
        github_app: None,
        github_owner: None,
        github_repositories: None,
        github_permissions: None,
        cluster: None,
        namespace: None,
        service_account: None,
        kv_path: None,
        kv_keys: None,
        target_consumer_id: None,
        expires_ms: None,
        token_fingerprint: None,
    }
}

pub(crate) fn full_record() -> AuditRecord {
    let text = |value: &str| Some(value.to_owned());
    AuditRecord {
        time_ms: 30,
        request_id: "req_full".to_owned(),
        consumer_id: text("con_1"),
        consumer_name: text("agent"),
        client_address: "[::1]:6".to_owned(),
        operation: "issueGithubToken".to_owned(),
        reason: text("why; with 'quotes' and % and \u{0} inside"),
        outcome: Outcome::Refused,
        error_code: text("not_installed"),
        github_app: text("app"),
        github_owner: text("example-org"),
        github_repositories: Some(vec!["a,b".to_owned(), String::new(), "c".to_owned()]),
        github_permissions: Some(vec![("contents".to_owned(), "read".to_owned())]),
        cluster: text("cl"),
        namespace: text("ns"),
        service_account: text("sa"),
        kv_path: text("a/b"),
        kv_keys: Some(vec!["u".to_owned(), "v,w".to_owned()]),
        target_consumer_id: text("con_2"),
        expires_ms: Some(99),
        token_fingerprint: text("abcd"),
    }
}

fn audit_log(log: &dyn AuditStore) {
    let mut empty_lists = record(1);
    empty_lists.github_repositories = Some(Vec::new());
    empty_lists.github_permissions = Some(Vec::new());
    empty_lists.reason = Some(String::new());
    empty_lists.kv_keys = Some(Vec::new());
    let records = [empty_lists, record(2), full_record(), record(4)];
    let mut ids = Vec::new();
    for one in records.iter() {
        ids.push(log.append(one).unwrap());
    }
    assert!(ids[0] < ids[1] && ids[1] < ids[2] && ids[2] < ids[3]);

    let find = |filter: AuditFilter| -> Vec<u64> {
        log.search(&filter, None, 100).unwrap().records.iter().map(|entry| entry.id).collect()
    };
    let all = log.search(&AuditFilter::default(), None, 100).unwrap();
    assert_eq!(all.next_cursor, None);
    let stored: Vec<AuditRecord> = all.records.iter().map(|entry| entry.record.clone()).collect();
    assert_eq!(stored, vec![record(4), full_record(), record(2), records[0].clone()]);

    let first = log.search(&AuditFilter::default(), None, 3).unwrap();
    assert_eq!(first.records.len(), 3);
    assert_eq!(first.next_cursor, Some(ids[1]));
    let second = log.search(&AuditFilter::default(), first.next_cursor, 3).unwrap();
    assert_eq!(second.records.len(), 1);
    assert_eq!(second.records[0].id, ids[0]);
    assert_eq!(second.next_cursor, None);

    let only = vec![ids[2]];
    let text = |value: &str| Some(value.to_owned());
    let none = AuditFilter::default;
    assert_eq!(find(AuditFilter { consumer_id: text("con_1"), ..none() }), only);
    assert_eq!(find(AuditFilter { operation: text("issueGithubToken"), ..none() }), only);
    assert_eq!(find(AuditFilter { outcome: Some(Outcome::Refused), ..none() }), only);
    assert_eq!(find(AuditFilter { github_owner: text("example-org"), ..none() }), only);
    assert_eq!(find(AuditFilter { github_owner: text("Example-ORG"), ..none() }), only);
    assert_eq!(find(AuditFilter { cluster: text("cl"), ..none() }), only);
    assert_eq!(find(AuditFilter { kv_path: text("a/b"), ..none() }), only);
    assert_eq!(find(AuditFilter { token_fingerprint: text("abcd"), ..none() }), only);
    assert_eq!(find(AuditFilter { request_id: text("req_full"), ..none() }), only);
    assert_eq!(find(AuditFilter { from_ms: Some(20), to_ms: Some(30), ..none() }), vec![ids[2], ids[1]]);
    assert_eq!(
        find(AuditFilter { from_ms: Some(20), outcome: Some(Outcome::Ok), ..none() }),
        vec![ids[3], ids[1]]
    );
    assert_eq!(find(AuditFilter { kv_path: text("a/%"), ..none() }), Vec::<u64>::new());
}

macro_rules! secret_contract {
    ($($name:ident),*) => {
        mod in_memory {
            use super::*;
            $(#[test]
            fn $name() {
                super::$name(&MemorySecretStore::new());
            })*
        }
        mod in_sqlite {
            use super::*;
            $(#[test]
            fn $name() {
                let directory = scratch(stringify!($name));
                super::$name(&SqliteSecretStore::open(&directory.join("secrets.db")).unwrap());
                std::fs::remove_dir_all(&directory).unwrap();
            })*
        }
    };
}

secret_contract!(
    seal_and_tokens,
    consumers,
    apps_and_clusters,
    kv_replace,
    kv_keys,
    rewrap_order,
    rewrap_delete,
    callback_error,
    listing,
    concurrent_writers,
    rewrap
);

#[test]
fn audit_in_memory() {
    audit_log(&MemoryAuditStore::new());
}

#[test]
fn audit_in_sqlite() {
    let directory = scratch("audit");
    audit_log(&SqliteAuditStore::open(&directory.join("audit.db")).unwrap());
    std::fs::remove_dir_all(&directory).unwrap();
}
