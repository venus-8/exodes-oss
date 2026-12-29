//! The KV operations, through the router.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};
use storage::sqlite::SqliteAuditStore;
use storage::{
    AuditFilter, AuditPage, AuditRecord, Cluster, Consumer, Error, GithubApp, Identity,
    KvFound, KvPage, KvValue, Outcome, Rewrapped, SealData, Sealed, WrappedKey, WriteError,
};

const ADMIN_WRITE: &str = "/v1/admin/kv/write";
const READ: &str = "/v1/kv/read";
const LIST_PATHS: &str = "/v1/kv/list";
const ADMIN_READ: &str = "/v1/admin/kv/read";
const ADMIN_LIST: &str = "/v1/admin/kv/list";
const ADMIN_DELETE: &str = "/v1/admin/kv/delete";

/// A fixture with one consumer.
struct Kv {
    fixture: Fixture,
    audit: Arc<dyn AuditStore>,
    id: String,
    token: String,
}

fn kv_on(secrets: Arc<dyn SecretStore>, audit: Arc<dyn AuditStore>) -> Kv {
    let fixture = fixture_with(secrets, audit.clone());
    let (id, token) = fixture.consumer("agent", "");
    Kv { fixture, audit, id, token }
}

fn kv() -> Kv {
    kv_on(Arc::new(MemorySecretStore::new()), Arc::new(MemoryAuditStore::new()))
}

impl Kv {
    fn post(&self, path: &str, body: &str) -> Response {
        let authorization = bearer(&self.token);
        send(&self.fixture.state, CONSUMER, "POST", path, Some(&authorization), body)
    }

    fn admin_post(&self, path: &str, body: &str) -> Response {
        send(
            &self.fixture.state,
            ADMIN,
            "POST",
            path,
            Some(&bearer(&self.fixture.admin)),
            body,
        )
    }

    /// Sends to the listener that has the path, with its token.
    fn call(&self, path: &str, body: &str) -> Response {
        if path.starts_with("/v1/admin/") {
            self.admin_post(path, body)
        } else {
            self.post(path, body)
        }
    }

    /// The answer of a request that must succeed.
    fn ok(&self, path: &str, body: &str) -> String {
        let response = self.call(path, body);
        assert_eq!(response.status, 200, "{path} {body}: {}", text(&response));
        text(&response)
    }

    /// The admin writes the key `k`; `value` is the inside of a JSON string.
    fn write(&self, path: &str, value: &str) -> String {
        self.ok(ADMIN_WRITE, &write_body(path, value))
    }

    /// The consumer reads the key `k`.
    fn read(&self, path: &str) -> Response {
        self.post(READ, &format!("{{\"path\":\"{path}\",\"key\":\"k\",\"reason\":\"r\"}}"))
    }

    fn value(&self, path: &str) -> String {
        let response = self.read(path);
        assert_eq!(response.status, 200, "{}", text(&response));
        data_of(&response, "k")
    }

    /// An operation on the key `k`.
    fn on_path(&self, operation: &str, path: &str) -> Response {
        self.call(operation, &format!("{{\"path\":\"{path}\",\"key\":\"k\",\"reason\":\"why\"}}"))
    }

    /// Newest first.
    fn records(&self) -> Vec<AuditRecord> {
        let page = self.audit.search(&AuditFilter::default(), None, 1000).unwrap();
        page.records.into_iter().map(|entry| entry.record).collect()
    }

    fn last(&self) -> AuditRecord {
        self.records().remove(0)
    }
}

#[test]
fn admin_write_is_admin_only_audited_and_visible_to_consumers() {
    let kv = kv();
    kv.write("shared/path", "first-value");
    let body = write_body("shared/path", "admin-value");
    let body = body.as_str();
    let response = kv.admin_post(ADMIN_WRITE, body);
    assert_eq!(response.status, 200, "{}", text(&response));
    assert_eq!(text(&response), "{\"path\":\"shared/path\",\"keys\":[{\"key\":\"k\",\"created_at\":\"2030-01-01T12:00:00Z\"}]}");
    let record = kv.last();
    assert_eq!(record.operation, "adminWriteKv");
    assert_eq!(record.outcome, Outcome::Ok);
    assert_eq!(record.consumer_id, None);
    assert_eq!(record.consumer_name, None);
    assert_eq!(record.kv_path.as_deref(), Some("shared/path"));
    assert_eq!(record.kv_keys, keys(&["k"]));
    assert_eq!(record.reason.as_deref(), Some("w"));

    let audit = kv.admin_post("/v1/admin/audit/search", "{\"operation\":\"adminWriteKv\"}");
    assert_eq!(audit.status, 200, "{}", text(&audit));
    assert!(text(&audit).contains("\"operation\":\"adminWriteKv\",\"reason\":\"w\""));
    assert!(text(&audit).contains("\"consumer_id\":null,\"consumer_name\":null"));
    assert!(text(&audit).contains("\"kv_keys\":[{\"key\":\"k\"}]"), "{}", text(&audit));

    assert_eq!(kv.value("shared/path"), "admin-value");

    let wrong_listener = kv.post(ADMIN_WRITE, body);
    assert_eq!(code(&wrong_listener), is(404, "not_found"));
    let consumer_on_admin = send(
        &kv.fixture.state,
        ADMIN,
        "POST",
        ADMIN_WRITE,
        Some(&bearer(&kv.token)),
        body,
    );
    assert_eq!(consumer_on_admin.status, 401);
    assert_eq!(kv.value("shared/path"), "admin-value");
}

fn write_body(path: &str, value: &str) -> String {
    format!("{{\"path\":\"{path}\",\"data\":{{\"k\":\"{value}\"}},\"reason\":\"w\"}}")
}

/// What a record holds of keys.
fn keys(all: &[&str]) -> Option<Vec<String>> {
    Some(all.iter().map(|key| (*key).to_owned()).collect())
}

/// The value of `key` in the `data` of an answer.
fn data_of(response: &Response, key: &str) -> String {
    let body = body_of(response);
    let Some(Value::Object(data)) = body.get("data") else {
        panic!("data: {}", text(response));
    };
    string_of(data, key)
}

/// The reading operations of one listener, and whose token it takes.
struct Listener {
    admin: bool,
    read: &'static str,
    list: &'static str,
    /// The names of those two in the audit log.
    operations: [&'static str; 2],
}

/// Who writes and deletes, whoever reads.
const BY_ADMIN: Listener = Listener {
    admin: true,
    read: ADMIN_READ,
    list: ADMIN_LIST,
    operations: ["adminReadKv", "adminListKv"],
};

const LISTENERS: [Listener; 2] = [
    Listener {
        admin: false,
        read: READ,
        list: LIST_PATHS,
        operations: ["readKv", "listKv"],
    },
    BY_ADMIN,
];

impl Listener {
    fn call(&self, kv: &Kv, path: &str, members: &str) -> Response {
        let body = format!("{{{members}\"reason\":\"r\"}}");
        if self.admin { kv.admin_post(path, &body) } else { kv.post(path, &body) }
    }

    fn ok(&self, kv: &Kv, path: &str, members: &str) -> String {
        let response = self.call(kv, path, members);
        assert_eq!(response.status, 200, "{path} {members}: {}", text(&response));
        text(&response)
    }
}

const T: &str = "\"2030-01-01T12:00:00Z\"";

#[test]
fn a_write_of_one_key_keeps_the_other() {
    for on in LISTENERS {
        let kv = kv();
        BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"s\",\"data\":{\"a\":\"one\",\"b\":\"two\"},");
        let written = BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"s\",\"data\":{\"a\":\"uno\"},");
        assert_eq!(written, format!("{{\"path\":\"s\",\"keys\":[{{\"key\":\"a\",\"created_at\":{T}}}]}}"));
        assert_eq!(
            on.ok(&kv, on.read, "\"path\":\"s\",\"key\":\"b\","),
            format!("{{\"path\":\"s\",\"data\":{{\"b\":\"two\"}},\"keys\":[{{\"key\":\"b\",\"created_at\":{T}}}]}}")
        );
    }
}

#[test]
fn the_keys_of_a_path_are_written_read_and_deleted_one_by_one() {
    for on in LISTENERS {
        let kv = kv();
        let [read_kv, list_kv] = on.operations;
        let (write_kv, delete_kv) = ("adminWriteKv", "adminDeleteKv");
        let said = |operation: &str, held: Option<Vec<String>>| {
            let record = kv.last();
            assert_eq!((record.operation.as_str(), record.outcome), (operation, Outcome::Ok));
            assert_eq!(record.kv_keys, held, "{operation}");
        };
        let written = BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"s\",\"data\":{\"b\":\"two\",\"a\":\"one\"},");
        assert_eq!(written, format!("{{\"path\":\"s\",\"keys\":[{{\"key\":\"a\",\"created_at\":{T}}},{{\"key\":\"b\",\"created_at\":{T}}}]}}"));
        said(write_kv, keys(&["a", "b"]));

        assert_eq!(
            on.ok(&kv, on.read, "\"path\":\"s\","),
            format!("{{\"path\":\"s\",\"data\":{{\"a\":\"one\",\"b\":\"two\"}},\"keys\":[{{\"key\":\"a\",\"created_at\":{T}}},{{\"key\":\"b\",\"created_at\":{T}}}]}}")
        );
        said(read_kv, keys(&["a", "b"]));
        let one = on.ok(&kv, on.read, "\"path\":\"s\",\"key\":\"a\",");
        assert!(one.contains("\"data\":{\"a\":\"one\"}") && !one.contains("two"), "{one}");
        said(read_kv, keys(&["a"]));

        BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"s\",\"data\":{\"a\":\"uno\"},");
        said(write_kv, keys(&["a"]));

        let listed = on.ok(&kv, on.list, "");
        assert_eq!(listed, format!("{{\"entries\":[{{\"path\":\"s\",\"keys\":[{{\"key\":\"a\",\"created_at\":{T},\"updated_at\":{T}}},{{\"key\":\"b\",\"created_at\":{T},\"updated_at\":{T}}}]}}],\"next_after\":null}}"));
        said(list_kv, None);

        let deleted = BY_ADMIN.ok(&kv, ADMIN_DELETE, "\"path\":\"s\",\"key\":\"a\",");
        assert_eq!(deleted, "{\"path\":\"s\",\"keys\":[{\"key\":\"a\"}]}");
        said(delete_kv, keys(&["a"]));
        assert!(on.ok(&kv, on.read, "\"path\":\"s\",\"key\":\"b\",").contains("\"b\":\"two\""));
        let rest = on.ok(&kv, on.read, "\"path\":\"s\",");
        assert!(rest.contains("\"data\":{\"b\":\"two\"},"), "{rest}");
        let listed = on.ok(&kv, on.list, "");
        assert!(listed.contains("\"key\":\"b\"") && !listed.contains("\"key\":\"a\""), "{listed}");

        // What is not found: the deleted key answers as one that never was.
        let refused = |path: &str, members: &str, expected: &str, held| {
            let admin = BY_ADMIN;
            let by = if path == ADMIN_DELETE { &admin } else { &on };
            let response = by.call(&kv, path, members);
            assert_eq!(code(&response), is(404, expected), "{path} {members}");
            let record = kv.last();
            assert_eq!((record.outcome, record.kv_keys), (Outcome::Refused, held), "{path} {members}");
        };
        for name in ["a", "never"] {
            let of = format!("\"path\":\"s\",\"key\":\"{name}\",");
            refused(on.read, &of, "key_not_found", keys(&[name]));
            refused(ADMIN_DELETE, &of, "key_not_found", keys(&[name]));
        }
        refused(on.read, "\"path\":\"none\",", "path_not_found", None);
        refused(ADMIN_DELETE, "\"path\":\"none\",", "path_not_found", None);

        let deleted = BY_ADMIN.ok(&kv, ADMIN_DELETE, "\"path\":\"s\",");
        assert_eq!(deleted, "{\"path\":\"s\",\"keys\":[{\"key\":\"b\"}]}");
        said(delete_kv, keys(&["b"]));
        refused(on.read, "\"path\":\"s\",", "path_not_found", None);
        for name in ["a", "b"] {
            let of = format!("\"path\":\"s\",\"key\":\"{name}\",");
            refused(on.read, &of, "path_not_found", keys(&[name]));
            refused(ADMIN_DELETE, &of, "path_not_found", keys(&[name]));
        }
        refused(ADMIN_DELETE, "\"path\":\"s\",", "path_not_found", None);
        assert_eq!(on.ok(&kv, on.list, ""), "{\"entries\":[],\"next_after\":null}");

        for record in kv.records() {
            let record = format!("{record:?}");
            assert!(!record.contains("uno") && !record.contains("two"), "{record}");
        }
    }
}

#[test]
fn each_listener_takes_its_own_tokens() {
    let kv = kv();
    kv.write("p", "one");
    let members = "{\"path\":\"p\",\"reason\":\"r\"}";
    let admin = bearer(&kv.fixture.admin);
    let consumer = bearer(&kv.token);
    let read_by_consumers = [READ, LIST_PATHS];
    let by_admins = [ADMIN_WRITE, ADMIN_READ, ADMIN_LIST, ADMIN_DELETE];
    for (api, other, wrong, paths) in [
        (CONSUMER, ADMIN, &admin, &read_by_consumers[..]),
        (ADMIN, CONSUMER, &consumer, &by_admins[..]),
    ] {
        for path in paths {
            let response = send(&kv.fixture.state, api, "POST", path, Some(wrong), members);
            assert_eq!(code(&response), is(401, "unauthorized"), "{path}");
            let response = send(&kv.fixture.state, other, "POST", path, Some(wrong), members);
            assert_eq!(code(&response), is(404, "not_found"), "{path}");
        }
    }
    assert_eq!(kv.value("p"), "one");
}

#[test]
fn a_consumer_neither_writes_nor_deletes() {
    let kv = kv();
    kv.write("p", "one");
    let count = kv.records().len();
    let write = write_body("p", "two");
    let new = write_body("new", "two");
    for (path, body) in [
        ("/v1/kv/write", write.as_str()),
        ("/v1/kv/write", new.as_str()),
        ("/v1/kv/delete", "{\"path\":\"p\",\"reason\":\"r\"}"),
        ("/v1/kv/delete", "{\"path\":\"p\",\"key\":\"k\",\"reason\":\"r\"}"),
    ] {
        assert_eq!(code(&kv.post(path, body)), is(404, "not_found"), "{path} {body}");
    }
    // A path that does not exist leaves no record.
    assert_eq!(kv.records().len(), count);
    assert_eq!(kv.value("p"), "one");
    assert_eq!(code(&kv.read("new")), is(404, "path_not_found"));
}

fn string_of(body: &Object, name: &str) -> String {
    let Some(Value::String(text)) = body.get(name) else {
        panic!("no string {name}");
    };
    String::from_utf8(text.as_bytes().to_vec()).unwrap()
}

/// A value of the key `k` written past the API, for a test that needs a path to exist.
pub(super) fn seed(state: &State, path: &str, value: &str) {
    state
        .seal
        .with_public_key(|key| {
            state.secrets.kv_write(path, &["k"], NOW, key.id(), &mut |versions| {
                let name = storage::kv_name(path, "k");
                let place = seal::record(storage::Kind::KvValue, &name, versions[0]);
                let sealed = envelope::seal(key, &place, value.as_bytes()).ok().unwrap();
                let mut all = Vec::new();
                all.push(Sealed {
                    key_id: sealed.key_id,
                    wrapped_key: sealed.wrapped_key,
                    body: sealed.body,
                });
                Some(all)
            })
        })
        .unwrap()
        .unwrap();
}

/// What a record says of a KV request.
fn said(record: &AuditRecord) -> (&str, Outcome, Option<&str>, Option<&str>) {
    (
        record.operation.as_str(),
        record.outcome,
        record.error_code.as_deref(),
        record.kv_path.as_deref(),
    )
}

#[test]
fn a_write_replaces_the_value() {
    let kv = kv();
    let written = kv.write("a/b", "one");
    assert_eq!(
        written,
        "{\"path\":\"a/b\",\"keys\":[{\"key\":\"k\",\"created_at\":\"2030-01-01T12:00:00Z\"}]}"
    );
    let record = kv.last();
    assert_eq!(said(&record), ("adminWriteKv", Outcome::Ok, None, Some("a/b")));
    assert_eq!((record.consumer_id.as_deref(), record.consumer_name.as_deref()), (None, None));
    assert_eq!(record.reason.as_deref(), Some("w"));

    kv.fixture.state.clock.set(NOW + 1000);
    kv.write("a/b", "two \\\"quoted\\\" \\\\ \\n \\u0001 \\u00e9");
    let current = kv.read("a/b");
    assert_eq!(
        text(&current),
        "{\"path\":\"a/b\",\"data\":{\"k\":\"two \\\"quoted\\\" \\\\ \\u000a \\u0001 \u{e9}\"},\
         \"keys\":[{\"key\":\"k\",\"created_at\":\"2030-01-01T12:00:01Z\"}]}"
    );
    // The record names the key that was read.
    assert_eq!(said(&kv.last()), ("readKv", Outcome::Ok, None, Some("a/b")));
    assert_eq!(kv.last().kv_keys, keys(&["k"]));
    assert_eq!(kv.last().reason.as_deref(), Some("r"));
    assert_eq!(kv.last().consumer_id.as_deref(), Some(kv.id.as_str()));
    assert_eq!(kv.last().consumer_name.as_deref(), Some("agent"));

    assert_eq!(code(&kv.read("a")), is(404, "path_not_found"));
    assert_eq!(said(&kv.last()), ("readKv", Outcome::Refused, Some("path_not_found"), Some("a")));

    kv.write("empty", "");
    assert_eq!(kv.value("empty"), "");
}

#[test]
fn a_delete_is_final_and_a_write_after_it_makes_the_key_anew() {
    let kv = kv();
    kv.write("p", "one");
    kv.write("p", "two");
    let deleted = kv.on_path(ADMIN_DELETE, "p");
    assert_eq!(text(&deleted), "{\"path\":\"p\",\"keys\":[{\"key\":\"k\"}]}");
    assert_eq!(said(&kv.last()), ("adminDeleteKv", Outcome::Ok, None, Some("p")));
    assert_eq!(kv.last().reason.as_deref(), Some("why"));

    assert_eq!(code(&kv.read("p")), is(404, "path_not_found"));
    let body = "{\"reason\":\"r\"}";
    assert_eq!(kv.ok(LIST_PATHS, body), "{\"entries\":[],\"next_after\":null}");
    assert_eq!(said(&kv.last()), ("listKv", Outcome::Ok, None, None));

    for path in ["p", "never"] {
        let before = kv.records().len();
        assert_eq!(code(&kv.on_path(ADMIN_DELETE, path)), is(404, "path_not_found"));
        // Nothing was there to delete: the refusal is the one record.
        assert_eq!(kv.records().len(), before + 1);
        let refused = ("adminDeleteKv", Outcome::Refused, Some("path_not_found"), Some(path));
        assert_eq!(said(&kv.last()), refused);
    }

    kv.write("p", "three");
    assert_eq!(kv.value("p"), "three");
}

#[test]
fn no_call_with_either_token_reads_a_value_that_was_replaced() {
    let file = super::audit::database("kv-replaced");
    let kv = kv_on(
        Arc::new(SqliteSecretStore::open(&file).unwrap()),
        Arc::new(MemoryAuditStore::new()),
    );
    for value in ["marker-old", "current"] {
        let members = format!("\"path\":\"p\",\"data\":{{\"a\":\"{value}\"}},");
        BY_ADMIN.ok(&kv, ADMIN_WRITE, &members);
    }
    for on in LISTENERS {
        for members in ["\"path\":\"p\",", "\"path\":\"p\",\"key\":\"a\","] {
            let read = on.ok(&kv, on.read, members);
            assert!(read.contains("\"data\":{\"a\":\"current\"},") && !read.contains("marker"), "{read}");
        }
        assert!(!on.ok(&kv, on.list, "").contains("marker"));
        // No request addresses another value: the field is one the server does not know.
        for members in ["\"path\":\"p\",\"key\":\"a\",\"version\":1,", "\"path\":\"p\",\"version\":1,"] {
            let response = on.call(&kv, on.read, members);
            assert_eq!(code(&response), is(400, "bad_request"), "{members}");
            assert!(text(&response).contains("version") && !text(&response).contains("marker"), "{}", text(&response));
            assert_eq!(kv.last().outcome, Outcome::Refused);
        }
        let history = format!("{}/history", on.read.trim_end_matches("/read"));
        let response = on.call(&kv, &history, "\"path\":\"p\",\"key\":\"a\",");
        assert_eq!(code(&response), is(404, "not_found"), "{history}");
    }
}

#[test]
fn no_call_with_either_token_reads_a_deleted_value() {
    let file = super::audit::database("kv-deleted");
    let kv = kv_on(
        Arc::new(SqliteSecretStore::open(&file).unwrap()),
        Arc::new(MemoryAuditStore::new()),
    );
    for value in ["marker-one", "marker-two"] {
        let members = format!("\"path\":\"p\",\"data\":{{\"a\":\"{value}\"}},");
        BY_ADMIN.ok(&kv, ADMIN_WRITE, &members);
    }
    BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"p\",\"data\":{\"b\":\"stays\"},");
    BY_ADMIN.ok(&kv, ADMIN_DELETE, "\"path\":\"p\",\"key\":\"a\",");

    for on in LISTENERS {
        let response = on.call(&kv, on.read, "\"path\":\"p\",\"key\":\"a\",");
        assert_eq!(code(&response), is(404, "key_not_found"));
        assert!(!text(&response).contains("marker"));
        let all = on.ok(&kv, on.read, "\"path\":\"p\",");
        assert!(all.contains("\"data\":{\"b\":\"stays\"},\"keys\":[{\"key\":\"b\",\"created_at\":"), "{all}");
        assert!(!all.contains("marker"), "{all}");
        let listed = on.ok(&kv, on.list, "");
        assert!(listed.contains("\"key\":\"b\"") && !listed.contains("\"key\":\"a\""), "{listed}");
        let asked = on.call(&kv, on.list, "\"include_deleted\":true,");
        assert_eq!(code(&asked), is(400, "bad_request"));
    }
}

#[test]
fn a_write_of_several_keys_without_its_record_changes_none() {
    let audit = Arc::new(Switch::default());
    let kv = kv_on(Arc::new(MemorySecretStore::new()), audit.clone());
    BY_ADMIN.ok(&kv, ADMIN_WRITE, "\"path\":\"p\",\"data\":{\"a\":\"a1\",\"b\":\"b1\"},");
    audit.broken.store(true, Ordering::SeqCst);
    let write = "\"path\":\"p\",\"data\":{\"a\":\"a2\",\"b\":\"b2\",\"c\":\"c1\"},";
    let refused = BY_ADMIN.call(&kv, ADMIN_WRITE, write);
    assert_eq!(code(&refused), is(503, "audit_unavailable"));
    for members in ["\"path\":\"p\",", "\"path\":\"p\",\"key\":\"a\","] {
        let response = BY_ADMIN.call(&kv, ADMIN_DELETE, members);
        assert_eq!(code(&response), is(503, "audit_unavailable"));
    }
    audit.broken.store(false, Ordering::SeqCst);
    for on in LISTENERS {
        let all = on.ok(&kv, on.read, "\"path\":\"p\",");
        assert!(all.contains("\"data\":{\"a\":\"a1\",\"b\":\"b1\"},"), "{all}");
    }
}

#[test]
fn writes_at_once_each_get_their_own_number() {
    const THREADS: usize = 8;
    const WRITES: usize = 4;
    let file = super::audit::database("kv-at-once");
    let kv = kv_on(
        Arc::new(SqliteSecretStore::open(&file).unwrap()),
        Arc::new(MemoryAuditStore::new()),
    );
    let kv = &kv;
    let written: Vec<String> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|thread| {
                scope.spawn(move || {
                    let mut written = Vec::new();
                    for turn in 0..WRITES {
                        let value = format!("value-{thread}-{turn}");
                        kv.write("one", &value);
                        written.push(value);
                    }
                    written
                })
            })
            .collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });

    // The value left opens, so it was sealed under the number it is stored with.
    assert!(written.contains(&kv.value("one")));
    let KvFound::Found(values) = kv.fixture.state.secrets.kv_read("one", None).unwrap() else {
        panic!("no value");
    };
    assert_eq!(values[0].version, (THREADS * WRITES) as u64);
}

#[test]
fn a_request_that_is_not_what_the_contract_says_is_refused_and_recorded() {
    let kv = kv();
    let longest = "a".repeat(256);
    kv.write(&longest, "v");
    for path in ["A.z_0-9/..", "a/b/c"] {
        kv.write(path, "v");
    }
    let too_long = "a".repeat(257);
    for path in ["", "/a", "a/", "a//b", "a b", "a*", "\u{e9}", too_long.as_str()] {
        for operation in [ADMIN_WRITE, READ, ADMIN_DELETE] {
            let value = if operation == ADMIN_WRITE { ",\"data\":{\"k\":\"v\"}" } else { "" };
            let body = format!("{{\"path\":\"{path}\"{value},\"reason\":\"r\"}}");
            let response = kv.call(operation, &body);
            assert_eq!(code(&response), is(400, "bad_request"), "{operation} {path}");
            assert_eq!(kv.last().outcome, Outcome::Refused);
            assert_eq!(kv.last().kv_path, None);
        }
    }

    let data = |count: usize| {
        let members: Vec<String> = (0..count).map(|at| format!("\"k{at}\":\"v\"")).collect();
        format!("{{\"path\":\"many\",\"data\":{{{}}},\"reason\":\"r\"}}", members.join(","))
    };
    let longest_key = "k".repeat(128);
    let body = format!("{{\"path\":\"p/x\",\"data\":{{\"{longest_key}\":\"v\",\"A.z_0-9\":\"v\"}},\"reason\":\"r\"}}");
    kv.ok(ADMIN_WRITE, &body);
    kv.ok(ADMIN_WRITE, &data(100));

    let long_key = "k".repeat(129);
    for key in ["", "a b", "a/b", "a:b", "\u{e9}", long_key.as_str()] {
        let body = format!("{{\"path\":\"p\",\"data\":{{\"good\":\"v\",\"{key}\":\"v\"}},\"reason\":\"r\"}}");
        assert_eq!(code(&kv.call(ADMIN_WRITE, &body)), is(400, "bad_request"), "{key}");
        assert_eq!(kv.last().kv_keys, None);
        for operation in [READ, ADMIN_DELETE] {
            let body = format!("{{\"path\":\"a/b/c\",\"key\":\"{key}\",\"reason\":\"r\"}}");
            assert_eq!(code(&kv.call(operation, &body)), is(400, "bad_request"), "{operation} {key}");
            assert_eq!(kv.last().kv_keys, None);
        }
    }

    // A refused write names its keys.
    let body = "{\"path\":\"p\",\"data\":{\"b\":\"v\",\"a\":1},\"reason\":\"r\"}";
    assert_eq!(code(&kv.call(ADMIN_WRITE, body)), is(400, "bad_request"));
    assert_eq!(kv.last().kv_keys, keys(&["a", "b"]));

    let too_many = data(101);
    let prefix = format!("{{\"prefix\":\"{too_long}\",\"reason\":\"r\"}}");
    for (operation, body) in [
        (ADMIN_WRITE, "{\"path\":\"p\",\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":\"v\",\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":[\"v\"],\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":1},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":null},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":{}},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":\"v\",\"k\":\"w\"},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"data\":{\"k\":\"v\"},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"value\":\"v\",\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"p\",\"key\":\"k\",\"data\":{\"k\":\"v\"},\"reason\":\"r\"}"),
        (ADMIN_WRITE, too_many.as_str()),
        (READ, "{\"path\":\"a/b/c\",\"key\":\"k\",\"version\":1,\"reason\":\"r\"}"),
        (READ, "{\"path\":\"a/b/c\",\"key\":\"k\",\"version\":null,\"reason\":\"r\"}"),
        (READ, "{\"path\":\"a/b/c\",\"version\":1,\"reason\":\"r\"}"),
        (READ, "{\"path\":\"a/b/c\",\"key\":1,\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"limit\":0,\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"limit\":1001,\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"limit\":\"1\",\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"include_deleted\":true,\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"after\":\"/a\",\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"prefix\":1,\"reason\":\"r\"}"),
        (LIST_PATHS, prefix.as_str()),
        (ADMIN_DELETE, "{\"path\":\"a/b/c\",\"version\":1,\"reason\":\"r\"}"),
        (ADMIN_DELETE, "junk"),
    ] {
        assert_eq!(code(&kv.call(operation, body)), is(400, "bad_request"), "{operation} {body}");
        assert_eq!(kv.last().outcome, Outcome::Refused, "{operation} {body}");
    }
    for operation in [ADMIN_WRITE, READ, LIST_PATHS, ADMIN_DELETE] {
        let response = kv.call(operation, "{\"path\":\"a/b/c\"}");
        assert_eq!(response.status, 400, "{operation}");
        assert_eq!(kv.last().outcome, Outcome::Refused);
    }
    let no_reason = kv.call(READ, "{\"path\":\"a/b/c\"}");
    assert_eq!(code(&no_reason), is(400, "reason_required"));
    // Nothing of it was done.
    assert_eq!(kv.value("a/b/c"), "v");
    assert_eq!(code(&kv.read("p")), is(404, "path_not_found"));
}

#[test]
fn a_list_is_in_byte_order_and_in_pages() {
    let kv = kv();
    for path in ["b", "a/b", "a.b", "a/a", "B", "a/c"] {
        kv.write(path, "marker-value");
    }
    let page = |more: &str| {
        let answer = kv.ok(LIST_PATHS, &format!("{{{more}\"reason\":\"r\"}}"));
        assert!(!answer.contains("marker"), "{answer}");
        let Some(Value::Object(body)) = json::parse(answer.as_bytes()) else {
            panic!("{answer}");
        };
        let Some(Value::Array(entries)) = body.get("entries") else {
            panic!("{answer}");
        };
        let paths: Vec<String> = entries
            .iter()
            .map(|entry| {
                let Value::Object(entry) = entry else { panic!("{answer}") };
                string_of(entry, "path")
            })
            .collect();
        let next = match body.get("next_after") {
            Some(Value::Null) => None,
            _ => Some(string_of(&body, "next_after")),
        };
        (paths, next)
    };
    assert_eq!(page("").0, ["B", "a.b", "a/a", "a/b", "a/c", "b"]);
    assert_eq!(page("").1, None);
    let (first, next) = page("\"prefix\":\"a/\",\"limit\":2,");
    assert_eq!(first, ["a/a", "a/b"]);
    assert_eq!(next.as_deref(), Some("a/b"));
    let (second, next) = page("\"prefix\":\"a/\",\"limit\":2,\"after\":\"a/b\",");
    assert_eq!((second, next), (vec!["a/c".to_owned()], None));
    assert_eq!(page("\"prefix\":\"c\",").0, Vec::<String>::new());
    assert_eq!(page("\"limit\":1000,").0.len(), 6);
}

#[test]
fn neither_a_list_nor_a_record_holds_a_value() {
    let kv = kv();
    kv.write("p", "marker-value");
    assert!(!kv.ok(LIST_PATHS, "{\"reason\":\"r\"}").contains("marker"));
    assert_eq!(kv.value("p"), "marker-value");
    kv.on_path(ADMIN_DELETE, "p");
    kv.call(ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":\"marker-value\"},\"reason\":\"r\",\"x\":1}");
    for record in kv.records() {
        let record = format!("{record:?}");
        assert!(!record.contains("marker") && !record.contains("exo_"), "{record}");
    }
}

#[test]
fn the_database_file_does_not_hold_a_value() {
    let file = super::audit::database("kv-plain");
    let kv = kv_on(
        Arc::new(SqliteSecretStore::open(&file).unwrap()),
        Arc::new(MemoryAuditStore::new()),
    );
    kv.write("marker-path", "marker-value-0123456789");
    let mut stored = Vec::new();
    for suffix in ["", "-wal", "-journal"] {
        let mut name = file.clone().into_os_string();
        name.push(suffix);
        stored.extend(std::fs::read(name).unwrap_or_default());
    }
    let holds = |marker: &[u8]| stored.windows(marker.len()).any(|window| window == marker);
    // The path is in the clear, which shows that these are the bytes of the write.
    assert!(holds(b"marker-path"));
    assert!(!holds(b"marker-value"));
}

#[test]
fn a_value_written_before_a_rewrap_reads_after_it() {
    let kv = kv();
    kv.write("p", "one");
    let shares = texts(&kv.fixture.state.seal.begin_rewrap(3, 2).unwrap());
    let body =
        format!("{{\"shares\":[\"{}\",\"{}\"],\"reason\":\"r\"}}", shares[0], shares[1]);
    let committed = kv.fixture.admin("POST", "/v1/admin/rewrap/commit", &body);
    assert_eq!(committed.status, 200, "{}", text(&committed));
    assert_eq!(kv.value("p"), "one");
    kv.write("p", "two");
    assert_eq!(kv.value("p"), "two");
}

#[test]
fn a_sealed_server_refuses_every_operation() {
    let kv = kv();
    kv.write("p", "one");
    kv.fixture.state.seal.seal();
    let count = kv.records().len();
    for operation in [READ, LIST_PATHS] {
        let response = kv.post(operation, "{\"path\":\"p\",\"reason\":\"r\"}");
        assert_eq!(code(&response), is(503, "sealed"), "{operation}");
    }
    for operation in [ADMIN_WRITE, ADMIN_READ, ADMIN_LIST, ADMIN_DELETE] {
        let response = kv.admin_post(operation, "{\"path\":\"p\",\"reason\":\"r\"}");
        assert_eq!(code(&response), is(503, "sealed"), "{operation}");
    }
    assert_eq!(kv.records().len(), count);
}

/// Takes records until it is broken.
#[derive(Default)]
struct Switch {
    inner: MemoryAuditStore,
    broken: AtomicBool,
}

impl AuditStore for Switch {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(Error::Unavailable);
        }
        self.inner.append(record)
    }

    fn search(
        &self,
        filter: &AuditFilter,
        cursor: Option<u64>,
        limit: usize,
    ) -> Result<AuditPage, Error> {
        self.inner.search(filter, cursor, limit)
    }
}

#[test]
fn without_its_record_no_value_is_given_and_nothing_changes() {
    let audit = Arc::new(Switch::default());
    let kv = kv_on(Arc::new(MemorySecretStore::new()), audit.clone());
    kv.write("p", "marker-value");
    audit.broken.store(true, Ordering::SeqCst);
    for (operation, body) in [
        (ADMIN_WRITE, "{\"path\":\"p\",\"data\":{\"k\":\"other\"},\"reason\":\"r\"}"),
        (ADMIN_WRITE, "{\"path\":\"new\",\"data\":{\"k\":\"other\"},\"reason\":\"r\"}"),
        (READ, "{\"path\":\"p\",\"reason\":\"r\"}"),
        (LIST_PATHS, "{\"reason\":\"r\"}"),
        (ADMIN_DELETE, "{\"path\":\"p\",\"reason\":\"r\"}"),
    ] {
        let response = kv.call(operation, body);
        assert_eq!(code(&response), is(503, "audit_unavailable"), "{operation} {body}");
        assert!(!text(&response).contains("marker"), "{operation}");
    }
    audit.broken.store(false, Ordering::SeqCst);
    let KvFound::Found(values) = kv.fixture.state.secrets.kv_read("p", None).unwrap() else {
        panic!("no value");
    };
    assert_eq!((values.len(), values[0].version), (1, 1));
    assert_eq!(kv.fixture.state.secrets.kv_read("new", None), Ok(KvFound::NoPath));
    assert_eq!(kv.value("p"), "marker-value");
}

/// A store that can meddle: refuse the next `conflicts` writes as one does whose keys a rewrap has
/// just replaced, and be slow to hand over a value it has loaded.
struct Meddled {
    inner: Box<dyn SecretStore>,
    conflicts: AtomicUsize,
    read_delay_ms: AtomicU64,
    /// Set once a value has been loaded.
    loaded: AtomicBool,
}

impl Meddled {
    fn on(inner: impl SecretStore + 'static) -> Arc<Self> {
        let inner: Box<dyn SecretStore> = Box::new(inner);
        Arc::new(Self {
            inner,
            conflicts: AtomicUsize::new(0),
            read_delay_ms: AtomicU64::new(0),
            loaded: AtomicBool::new(false),
        })
    }
}

impl SecretStore for Meddled {
    fn kv_write(
        &self,
        path: &str,
        keys: &[&str],
        at_ms: i64,
        key_id: &str,
        seal: &mut dyn FnMut(&[u64]) -> Option<Vec<Sealed>>,
    ) -> Result<(), WriteError> {
        if self.conflicts.load(Ordering::SeqCst) > 0 {
            self.conflicts.fetch_sub(1, Ordering::SeqCst);
            return Err(WriteError::Store(Error::Conflict));
        }
        self.inner.kv_write(path, keys, at_ms, key_id, seal)
    }

    fn seal_data(&self) -> Result<Option<SealData>, Error> {
        self.inner.seal_data()
    }
    fn initialise(&self, seal: &SealData, admin_token_hash: &[u8]) -> Result<(), Error> {
        self.inner.initialise(seal, admin_token_hash)
    }
    fn is_admin_token(&self, token_hash: &[u8]) -> Result<bool, Error> {
        self.inner.is_admin_token(token_hash)
    }
    fn add_consumer(&self, consumer: &Consumer, token_hash: &[u8]) -> Result<(), Error> {
        self.inner.add_consumer(consumer, token_hash)
    }
    fn consumer_by_token(&self, token_hash: &[u8]) -> Result<Consumer, Error> {
        self.inner.consumer_by_token(token_hash)
    }
    fn consumers(&self) -> Result<Vec<Consumer>, Error> {
        self.inner.consumers()
    }
    fn revoke_consumer(&self, id: &str, at_ms: i64) -> Result<(), Error> {
        self.inner.revoke_consumer(id, at_ms)
    }
    fn add_github_app(&self, app: &GithubApp, sealed: &Sealed) -> Result<(), Error> {
        self.inner.add_github_app(app, sealed)
    }
    fn github_apps(&self) -> Result<Vec<GithubApp>, Error> {
        self.inner.github_apps()
    }
    fn github_app(&self, name: &str) -> Result<(GithubApp, Sealed), Error> {
        self.inner.github_app(name)
    }
    fn delete_github_app(&self, name: &str) -> Result<(), Error> {
        self.inner.delete_github_app(name)
    }
    fn add_cluster(&self, cluster: &Cluster, sealed: &Sealed) -> Result<(), Error> {
        self.inner.add_cluster(cluster, sealed)
    }
    fn clusters(&self) -> Result<Vec<Cluster>, Error> {
        self.inner.clusters()
    }
    fn cluster(&self, name: &str) -> Result<(Cluster, Sealed), Error> {
        self.inner.cluster(name)
    }
    fn delete_cluster(&self, name: &str) -> Result<(), Error> {
        self.inner.delete_cluster(name)
    }
    fn kv_read(&self, path: &str, wanted: Option<&str>) -> Result<KvFound<Vec<KvValue>>, Error> {
        let found = self.inner.kv_read(path, wanted);
        self.loaded.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(self.read_delay_ms.load(Ordering::SeqCst)));
        found
    }
    fn kv_list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<KvPage, Error> {
        self.inner.kv_list(prefix, after, limit)
    }
    fn kv_delete(
        &self,
        path: &str,
        key: Option<&str>,
        record: &mut dyn FnMut(&[String]) -> bool,
    ) -> Result<KvFound<Vec<String>>, WriteError> {
        self.inner.kv_delete(path, key, record)
    }
    fn wrapped_keys(&self, after: Option<&Identity>, limit: usize) -> Result<Vec<WrappedKey>, Error> {
        self.inner.wrapped_keys(after, limit)
    }
    fn rewrap(&self, seal: &SealData, keys: &[Rewrapped]) -> Result<u64, Error> {
        self.inner.rewrap(seal, keys)
    }
}

#[test]
fn a_write_that_meets_a_replaced_key_is_tried_again_a_few_times() {
    let secrets = Meddled::on(MemorySecretStore::new());
    let kv = kv_on(secrets.clone(), Arc::new(MemoryAuditStore::new()));
    secrets.conflicts.store(2, Ordering::SeqCst);
    kv.write("p", "one");
    assert_eq!(kv.value("p"), "one");

    secrets.conflicts.store(5, Ordering::SeqCst);
    let response = kv.call(ADMIN_WRITE, &write_body("p", "two"));
    assert_eq!(code(&response), is(503, "busy"));
    assert_eq!((kv.last().outcome, kv.last().error_code.as_deref()), (Outcome::Error, Some("busy")));
    // No record says ok of a value that was not written.
    let ok = kv.records().into_iter().filter(|record| {
        record.operation == "adminWriteKv" && record.outcome == Outcome::Ok
    });
    assert_eq!(ok.count(), 1);
    assert_eq!(kv.value("p"), "one");
}

/// Holds the record of a read until it is let go.
#[derive(Default)]
struct Held {
    inner: MemoryAuditStore,
    hold: AtomicBool,
    holding: AtomicBool,
}

/// Waits for `done`, but not for ever.
fn wait_for(done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < end, "waited too long");
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl AuditStore for Held {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        if record.operation == "readKv" && self.hold.load(Ordering::SeqCst) {
            self.holding.store(true, Ordering::SeqCst);
            wait_for(|| !self.hold.load(Ordering::SeqCst));
        }
        self.inner.append(record)
    }

    fn search(
        &self,
        filter: &AuditFilter,
        cursor: Option<u64>,
        limit: usize,
    ) -> Result<AuditPage, Error> {
        self.inner.search(filter, cursor, limit)
    }
}

#[test]
fn a_seal_waits_for_a_read_and_no_value_leaves_after_it() {
    let audit = Arc::new(Held::default());
    let kv = kv_on(Arc::new(MemorySecretStore::new()), audit.clone());
    kv.write("p", "one");
    audit.hold.store(true, Ordering::SeqCst);
    let kv = &kv;
    let pause = Duration::from_millis(200);
    let (early, read, sealed, late) = std::thread::scope(|scope| {
        let read = scope.spawn(move || kv.read("p").status);
        wait_for(|| audit.holding.load(Ordering::SeqCst));
        let seal = scope.spawn(move || {
            kv.fixture.admin("POST", "/v1/seal/seal", "{\"reason\":\"r\"}").status
        });
        // Its own record is written before it takes the key away.
        wait_for(|| kv.last().operation == "seal");
        std::thread::sleep(pause);
        let early = seal.is_finished();
        let late = scope.spawn(move || code(&kv.read("p")));
        std::thread::sleep(pause);
        audit.hold.store(false, Ordering::SeqCst);
        (early, read.join().unwrap(), seal.join().unwrap(), late.join().unwrap())
    });
    assert!(!early, "the seal answered while a read had not");
    assert_eq!((read, sealed), (200, 200));
    assert_eq!(late, is(503, "sealed"));
}

#[test]
fn a_rewrap_cannot_fall_between_the_load_of_a_value_and_its_opening() {
    let secrets = Meddled::on(MemorySecretStore::new());
    let kv = kv_on(secrets.clone(), Arc::new(MemoryAuditStore::new()));
    kv.write("p", "one");
    let seal = &kv.fixture.state.seal;
    let shares = texts(&seal.begin_rewrap(3, 2).unwrap());
    let given: Vec<&[u8]> = shares[..2].iter().map(|share| share.as_bytes()).collect();
    // Far longer than the rewrap of one key takes.
    secrets.read_delay_ms.store(1000, Ordering::SeqCst);
    let kv = &kv;
    let read = std::thread::scope(|scope| {
        let read = scope.spawn(move || code_or_value(&kv.read("p")));
        wait_for(|| secrets.loaded.load(Ordering::SeqCst));
        seal.commit_rewrap(&given).unwrap();
        read.join().unwrap()
    });
    assert_eq!(read, (200, "one".to_owned()));
}

/// The value of an answer, or the code of a refusal.
fn code_or_value(response: &Response) -> (u16, String) {
    if response.status == 200 {
        (200, data_of(response, "k"))
    } else {
        (response.status, string_of(&body_of(response), "code"))
    }
}

const PATHS: [&str; 3] = ["a", "b", "c"];

/// Ends the other threads when the one that holds it ends, a failed one too.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A path and a value of it.
type Seen = (String, String);

/// The path of every ok record of an operation, sorted.
fn recorded(audit: &dyn AuditStore, operation: &str) -> Vec<String> {
    let filter = AuditFilter {
        operation: Some(operation.to_owned()),
        outcome: Some(Outcome::Ok),
        ..AuditFilter::default()
    };
    let mut all = Vec::new();
    let mut cursor = None;
    loop {
        let page = audit.search(&filter, cursor, 500).unwrap();
        for entry in page.records {
            all.push(entry.record.kv_path.unwrap());
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            all.sort();
            return all;
        }
    }
}

fn places(seen: &[Seen]) -> Vec<String> {
    let mut places: Vec<String> = seen.iter().map(|(path, _)| path.clone()).collect();
    places.sort();
    places
}

#[test]
fn reads_and_writes_hold_through_rewraps_and_seals() {
    const ROUNDS: usize = 4;
    const WRITERS: usize = 2;
    /// Per writer, so that a rewrap has a bounded number of keys to move.
    const WRITES: usize = 40;
    const READERS: usize = 3;

    let secrets = Meddled::on(
        SqliteSecretStore::open(&super::audit::database("kv-storm")).unwrap(),
    );
    let audit = SqliteAuditStore::open(&super::audit::database("kv-storm-audit")).unwrap();
    let kv = kv_on(secrets.clone(), Arc::new(audit));
    let mut first: Vec<Seen> = Vec::new();
    for path in PATHS {
        kv.write(path, "first");
        first.push((path.to_owned(), "first".to_owned()));
    }
    // Long enough for a rewrap to fall between the load of a value and its opening, were the
    // load made without the keys lent.
    secrets.read_delay_ms.store(50, Ordering::SeqCst);

    let kv = &kv;
    let done = AtomicBool::new(false);
    let done = &done;
    let (written, read) = std::thread::scope(|scope| {
        let mut writers = Vec::new();
        for writer in 0..WRITERS {
            writers.push(scope.spawn(move || {
                let mut written: Vec<Seen> = Vec::new();
                for turn in 0..WRITES {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    let path = PATHS[(writer + turn) % PATHS.len()];
                    let value = format!("value-{writer}-{turn}");
                    let response = kv.call(ADMIN_WRITE, &write_body(path, &value));
                    if response.status == 200 {
                        written.push((path.to_owned(), value));
                    } else {
                        // `busy` is the contract's answer to a write that kept meeting rewraps.
                        let refused = code(&response);
                        assert!(refused == is(503, "sealed") || refused == is(503, "busy"), "{refused:?}");
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                written
            }));
        }
        let mut readers = Vec::new();
        for reader in 0..READERS {
            readers.push(scope.spawn(move || {
                let mut read: Vec<Seen> = Vec::new();
                let end = Instant::now() + Duration::from_secs(120);
                let mut turn = reader;
                while !done.load(Ordering::SeqCst) && Instant::now() < end {
                    let path = PATHS[turn % PATHS.len()];
                    turn += 1;
                    let response = kv.read(path);
                    if response.status == 200 {
                        let value = data_of(&response, "k");
                        read.push((path.to_owned(), value));
                    } else {
                        assert_eq!(code(&response), is(503, "sealed"));
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                read
            }));
        }

        let stop = Stop(done);
        let seal = &kv.fixture.state.seal;
        let pause = Duration::from_millis(30);
        for _ in 0..ROUNDS {
            std::thread::sleep(pause);
            let shares = texts(&seal.begin_rewrap(3, 2).unwrap());
            let given: Vec<&[u8]> = shares[..2].iter().map(|share| share.as_bytes()).collect();
            let end = Instant::now() + Duration::from_secs(60);
            loop {
                match seal.commit_rewrap(&given) {
                    Ok(_) => break,
                    // Writes kept coming in; they are bounded.
                    Err(seal::Error::Busy) => assert!(Instant::now() < end),
                    Err(error) => panic!("{error:?}"),
                }
            }
            std::thread::sleep(pause);
            seal.seal();
            std::thread::sleep(pause);
            for share in &shares[..2] {
                seal.submit(share.as_bytes()).unwrap();
            }
        }
        drop(stop);

        let mut written = first;
        for writer in writers {
            written.extend(writer.join().unwrap());
        }
        let mut read: Vec<Seen> = Vec::new();
        for reader in readers {
            read.extend(reader.join().unwrap());
        }
        (written, read)
    });
    secrets.read_delay_ms.store(0, Ordering::SeqCst);
    assert!(written.len() > PATHS.len() && !read.is_empty());

    // Each answer has its record, and no record says ok of what was not answered.
    assert_eq!(recorded(&*kv.audit, "adminWriteKv"), places(&written));
    assert_eq!(recorded(&*kv.audit, "readKv"), places(&read));
    for seen in read.iter() {
        assert!(written.contains(seen), "read and never written: {seen:?}");
    }
    // What each path holds in the end is one of the values written to it.
    for path in PATHS {
        let left = (path.to_owned(), kv.value(path));
        assert!(written.contains(&left), "never written: {left:?}");
    }
}
