//! No record, no secret and no change; what the records say; and the search of them.

use super::*;
use crate::audit;
use crate::time;
use std::ffi::{c_char, c_int, c_void, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use storage::sqlite::SqliteAuditStore;
use storage::{AuditEntry, AuditFilter, AuditPage, AuditRecord, Consumer, Error, Outcome};

const SEARCH: &str = "/v1/admin/audit/search";

/// Takes no record.
struct Broken;

impl AuditStore for Broken {
    fn append(&self, _record: &AuditRecord) -> Result<u64, Error> {
        Err(Error::Unavailable)
    }

    fn search(
        &self,
        _filter: &AuditFilter,
        _cursor: Option<u64>,
        _limit: usize,
    ) -> Result<AuditPage, Error> {
        Ok(AuditPage { records: Vec::new(), next_cursor: None })
    }
}

unsafe extern "C" {
    fn sqlite3_open(filename: *const c_char, db: *mut *mut c_void) -> c_int;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const c_char,
        callback: *const c_void,
        argument: *mut c_void,
        message: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
}

/// Another program that holds the write lock of a database file, so that nobody else can write.
struct Lock(*mut c_void);

impl Lock {
    fn on(file: &Path) -> Lock {
        let name = CString::new(file.to_str().unwrap()).unwrap();
        let mut db = ptr::null_mut();
        // SAFETY: the name is a C string and `db` receives the connection, closed on drop.
        unsafe {
            assert_eq!(sqlite3_open(name.as_ptr(), &mut db), 0);
            let sql = c"BEGIN IMMEDIATE";
            let done =
                sqlite3_exec(db, sql.as_ptr(), ptr::null(), ptr::null_mut(), ptr::null_mut());
            assert_eq!(done, 0);
        }
        Lock(db)
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the connection of `on`, closed once; closing ends its transaction.
        unsafe { sqlite3_close(self.0) };
    }
}

pub(super) fn database(name: &str) -> PathBuf {
    let directory = std::env::var("TEST_TMPDIR")
        .map_or_else(|_| std::env::temp_dir(), PathBuf::from);
    directory.join(format!("{name}-{}.db", std::process::id()))
}

/// Newest first.
fn records(audit: &dyn AuditStore) -> Vec<AuditEntry> {
    audit.search(&AuditFilter::default(), None, 1000).unwrap().records
}

/// The body that makes the operation do its work; `None` for one that leaves no record. A new
/// operation does not compile until it is named here.
fn body_that_works(operation: Operation, consumer: &str, shares: &[String]) -> Option<String> {
    match operation {
        Operation::Healthz
        | Operation::Readyz
        | Operation::GetVersion
        | Operation::GetSealStatus => None,
        Operation::InitSeal | Operation::Seal | Operation::BeginRewrap => {
            Some("{\"reason\":\"r\"}".to_owned())
        }
        Operation::SubmitShare => {
            Some(format!("{{\"share\":\"{}\",\"reason\":\"r\"}}", shares[0]))
        }
        Operation::CommitRewrap => Some(format!(
            "{{\"shares\":[\"{}\",\"{}\"],\"reason\":\"r\"}}",
            shares[0], shares[1]
        )),
        Operation::ListConsumers => Some(String::new()),
        Operation::CreateConsumer => Some("{\"name\":\"new\",\"reason\":\"r\"}".to_owned()),
        Operation::RevokeConsumer => Some(format!("{{\"id\":\"{consumer}\",\"reason\":\"r\"}}")),
        Operation::SearchAudit => Some("{}".to_owned()),
        Operation::AdminWriteKv => Some(
            "{\"path\":\"seed\",\"data\":{\"k\":\"other\"},\"reason\":\"r\"}".to_owned(),
        ),
        Operation::ReadKv
        | Operation::AdminReadKv
        | Operation::AdminDeleteKv => Some("{\"path\":\"seed\",\"reason\":\"r\"}".to_owned()),
        Operation::ListKv | Operation::AdminListKv => Some("{\"reason\":\"r\"}".to_owned()),
        Operation::ListGithubApps => Some(String::new()),
        Operation::ImportGithubApp => Some(
            "{\"name\":\"a\",\"app_id\":1,\"private_key\":\"k\",\"reason\":\"r\"}".to_owned(),
        ),
        Operation::DeleteGithubApp => Some("{\"name\":\"a\",\"reason\":\"r\"}".to_owned()),
        Operation::IssueGithubToken => Some("{\"owner\":\"a\",\"reason\":\"r\"}".to_owned()),
        Operation::RevokeGithubToken => Some("{\"token\":\"t\",\"reason\":\"r\"}".to_owned()),
        Operation::ListClusters => Some(String::new()),
        Operation::ImportCluster => Some(clusters::import_that_works()),
        Operation::DeleteCluster => Some(clusters::delete_that_works()),
        Operation::IssueKubeContext => Some(clusters::context_that_works()),
        Operation::GetCatalogue => Some(String::new()),
    }
}

#[test]
fn no_operation_works_without_its_record() {
    let fixture = fixture_with(Arc::new(MemorySecretStore::new()), Arc::new(Broken));
    let secrets = &fixture.state.secrets;
    let consumer = Consumer {
        id: "con_one".to_owned(),
        name: "one".to_owned(),
        created_ms: NOW,
        expires_ms: None,
        revoked_ms: None,
    };
    let consumer_token = token(Role::Consumer);
    let hash = envelope::sha256(consumer_token.as_bytes()).ok().unwrap();
    secrets.add_consumer(&consumer, &hash).unwrap();
    let kept = clusters::store_one(&fixture);

    // A pending rewrap, which a commit without a record must not complete.
    let pending = texts(&fixture.state.seal.begin_rewrap(3, 2).unwrap());
    let sealed_with = secrets.seal_data().unwrap();
    // A path that a read and a delete would find.
    super::kv::seed(&fixture.state, "seed", "value");
    let seeded = secrets.kv_read("seed", None).unwrap();

    let mut audited = 0;
    for api in [CONSUMER, ADMIN] {
        let authorization = bearer(match api.role {
            Role::Admin => &fixture.admin,
            Role::Consumer => &consumer_token,
        });
        for route in api.routes {
            // The shares of the server, or for the commit those of the pending rewrap.
            let shares = match route.operation {
                Operation::CommitRewrap => &pending,
                _ => &fixture.shares,
            };
            let Some(body) = body_that_works(route.operation, &consumer.id, shares) else {
                continue;
            };
            audited += 1;
            // What would work and what would be refused.
            for body in [body.as_str(), "junk"] {
                if route.method == "GET" && !body.is_empty() {
                    continue;
                }
                let response = send(
                    &fixture.state,
                    api,
                    route.method,
                    route.path,
                    Some(&authorization),
                    body,
                );
                let name = route.operation.id();
                assert_eq!(code(&response), is(503, "audit_unavailable"), "{name}");
                assert_eq!(secrets.consumers().unwrap(), vec![consumer.clone()], "{name}");
                assert_eq!(secrets.seal_data().unwrap(), sealed_with, "{name}");
                assert!(sealing::unsealed(&fixture.state), "{name}");
                assert_eq!(secrets.clusters().unwrap(), vec![kept.clone()], "{name}");
                assert_eq!(secrets.kv_read("seed", None).unwrap(), seeded, "{name}");
            }
        }
    }
    assert!(audited >= 9);
    // The pending rewrap is the one made before: no refused `beginRewrap` replaced it.
    let pending: Vec<&[u8]> = pending[..2].iter().map(|share| share.as_bytes()).collect();
    assert!(fixture.state.seal.commit_rewrap(&pending).is_ok());
}

#[test]
fn without_records_a_server_is_neither_initialised_nor_opened() {
    let state = state(Arc::new(MemorySecretStore::new()), Arc::new(Broken));
    let post = |path: &str, body: &str| send(&state, ADMIN, "POST", path, None, body);
    let init = post("/v1/seal/init", "{\"reason\":\"r\"}");
    assert_eq!(code(&init), is(503, "audit_unavailable"));
    assert_eq!(state.secrets.seal_data().unwrap(), None);

    let hash = envelope::sha256(b"a token").ok().unwrap();
    let shares = texts(&state.seal.initialise(3, 2, &hash).unwrap());
    for share in &shares {
        let body = format!("{{\"share\":\"{share}\",\"reason\":\"r\"}}");
        assert_eq!(code(&post("/v1/seal/share", &body)), is(503, "audit_unavailable"));
        let status = state.seal.status().unwrap();
        assert_eq!((status.sealed, status.progress), (true, 0));
    }
}

#[test]
fn no_record_holds_a_share_or_says_which_one_was_wrong() {
    let audit = Arc::new(MemoryAuditStore::new());
    let state = state(Arc::new(MemorySecretStore::new()), audit.clone());
    let post = |path: &str, body: &str| send(&state, ADMIN, "POST", path, None, body);
    let init = post("/v1/seal/init", "{\"reason\":\"first start\"}");
    assert_eq!(init.status, 200);
    let Some(Value::String(admin)) = body_of(&init).get("admin_token").map(|value| match value {
        Value::String(text) => Value::String(Buffer::from_slice(text.as_bytes())),
        _ => Value::Null,
    }) else {
        panic!("an admin token");
    };
    let first = records(&*audit).remove(0).record;
    assert_eq!((first.operation.as_str(), first.outcome), ("initSeal", Outcome::Ok));
    assert_eq!(first.reason.as_deref(), Some("first start"));
    assert_eq!(first.token_fingerprint, Some(audit::fingerprint(admin.as_bytes()).ok().unwrap()));
    let again = post("/v1/seal/init", "{\"reason\":\"r\"}");
    assert_eq!(code(&again), is(409, "already_initialized"));

    for share in ["exo_s_marker", &format!("exo_s_01ff{}", "0".repeat(64))] {
        let body = format!("{{\"share\":\"{share}\",\"reason\":\"r\"}}");
        assert_eq!(post("/v1/seal/share", &body).status / 100, 4 - 2 * u16::from(share.len() > 20));
    }
    for entry in records(&*audit) {
        let record = format!("{:?}", entry.record);
        assert!(!record.contains("exo_"), "{record}");
    }
}

#[test]
fn a_locked_audit_file_refuses_and_changes_nothing() {
    let file = database("locked-audit");
    let audit = Arc::new(SqliteAuditStore::open(&file).unwrap());
    let fixture = fixture_with(Arc::new(MemorySecretStore::new()), audit.clone());
    let create = "{\"name\":\"a\",\"reason\":\"r\"}";
    let lock = Lock::on(&file);
    assert_eq!(code(&fixture.create(create)), is(503, "audit_unavailable"));
    assert!(fixture.state.secrets.consumers().unwrap().is_empty());
    drop(lock);
    assert_eq!(fixture.create(create).status, 200);
    assert_eq!(records(&*audit).len(), 1);
}

#[test]
fn a_refused_and_a_failed_operation_leave_their_records() {
    let audit = Arc::new(MemoryAuditStore::new());
    let file = database("failed-change");
    let fixture =
        fixture_with(Arc::new(SqliteSecretStore::open(&file).unwrap()), audit.clone());
    let newest = |count: usize| {
        let all = records(&*audit);
        all.into_iter().take(count).map(|entry| entry.record).collect::<Vec<_>>()
    };

    let (id, token) = fixture.consumer("agent", ",\"expires_at\":\"2030-02-01T00:00:00Z\"");
    let done = newest(1).remove(0);
    assert_eq!(done.operation, "createConsumer");
    assert_eq!(done.outcome, Outcome::Ok);
    assert_eq!(done.time_ms, NOW);
    assert_eq!(done.request_id, "req_1");
    assert_eq!(done.client_address, "[::1]:5");
    assert_eq!(done.reason.as_deref(), Some("a test"));
    assert_eq!(done.target_consumer_id.as_deref(), Some(id.as_str()));
    assert_eq!(done.expires_ms, time::parse("2030-02-01T00:00:00Z"));
    let hash = envelope::sha256(token.as_bytes()).ok().unwrap();
    let fingerprint: String = hash[..8].iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(done.token_fingerprint, Some(fingerprint));
    assert_eq!((done.consumer_id, done.error_code), (None, None));

    // A body that is not JSON is the record of its caller too.
    assert_eq!(code(&fixture.create("junk")), is(400, "bad_request"));
    assert_eq!(newest(1)[0].operation, "createConsumer");
    assert_eq!(newest(1)[0].outcome, Outcome::Refused);

    // Refused before anything was tried: one record.
    assert_eq!(code(&fixture.create("{\"name\":\"b\"}")), is(400, "reason_required"));
    assert_eq!(records(&*audit).len(), 3);
    let refused = newest(1).remove(0);
    assert_eq!(refused.outcome, Outcome::Refused);
    assert_eq!(refused.error_code.as_deref(), Some("reason_required"));
    assert_eq!(refused.reason, None);
    let extra = "{\"name\":\"b\",\"reason\":\"why\",\"extra\":1}";
    assert_eq!(code(&fixture.create(extra)), is(400, "bad_request"));
    assert_eq!(newest(1)[0].reason.as_deref(), Some("why"));

    // A change that the store refuses: the ok record, then the one that holds.
    let taken = fixture.create("{\"name\":\"agent\",\"reason\":\"r\"}");
    assert_eq!(code(&taken), is(409, "name_taken"));
    let pair = newest(2);
    assert_eq!(pair[1].outcome, Outcome::Ok);
    assert_eq!(pair[0].outcome, Outcome::Refused);
    assert_eq!(pair[0].error_code.as_deref(), Some("name_taken"));
    assert_eq!(pair[0].expires_ms, None);
    let unknown = fixture.admin("POST", REVOKE, "{\"id\":\"con_none\",\"reason\":\"r\"}");
    assert_eq!(code(&unknown), is(404, "consumer_not_found"));
    assert_eq!(newest(1)[0].error_code.as_deref(), Some("consumer_not_found"));

    // A change that fails.
    let lock = Lock::on(&file);
    let failed = fixture.create("{\"name\":\"c\",\"reason\":\"r\"}");
    assert_eq!(code(&failed), is(500, "internal"));
    drop(lock);
    let pair = newest(2);
    assert_eq!(pair[1].outcome, Outcome::Ok);
    assert_eq!(pair[0].outcome, Outcome::Error);
    assert_eq!(pair[0].error_code.as_deref(), Some("internal"));

    // Without a caller there is no record.
    let count = records(&*audit).len();
    send(&fixture.state, ADMIN, "GET", LIST, None, "");
    send(&fixture.state, ADMIN, "PUT", LIST, None, "");
    send(&fixture.state, ADMIN, "GET", "/nothing", None, "");
    send(&fixture.state, ADMIN, "GET", "/readyz", None, "");
    assert_eq!(records(&*audit).len(), count);
}

/// The `id`s of an answer of the search, and its cursor.
fn found(fixture: &Fixture, body: &str) -> (Vec<String>, Option<String>) {
    let response = fixture.admin("POST", SEARCH, body);
    assert_eq!(response.status, 200, "{body}: {}", text(&response));
    let answer = body_of(&response);
    let Some(Value::Array(items)) = answer.get("records") else {
        panic!("{}", text(&response));
    };
    let ids = items
        .iter()
        .map(|item| {
            let Value::Object(item) = item else { panic!("an object") };
            let Some(Value::Number(id)) = item.get("id") else { panic!("an id") };
            String::from_utf8(id.as_bytes().to_vec()).unwrap()
        })
        .collect();
    let cursor = match answer.get("next_cursor") {
        Some(Value::String(cursor)) => {
            Some(String::from_utf8(cursor.as_bytes().to_vec()).unwrap())
        }
        _ => None,
    };
    (ids, cursor)
}

#[test]
fn every_filter_of_the_search_works() {
    let audit = Arc::new(MemoryAuditStore::new());
    let fixture = fixture_with(Arc::new(MemorySecretStore::new()), audit.clone());
    let plain = AuditRecord {
        time_ms: NOW - 10_000,
        request_id: "req_a".to_owned(),
        consumer_id: None,
        consumer_name: None,
        client_address: "[::1]:9".to_owned(),
        operation: "readKv".to_owned(),
        reason: Some("r".to_owned()),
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
    };
    let full = AuditRecord {
        time_ms: NOW - 5_000 + 500,
        request_id: "req_b".to_owned(),
        consumer_id: Some("con_b".to_owned()),
        consumer_name: Some("b".to_owned()),
        operation: "issueGithubToken".to_owned(),
        outcome: Outcome::Refused,
        error_code: Some("not_installed".to_owned()),
        github_app: Some("app".to_owned()),
        github_owner: Some("org".to_owned()),
        github_repositories: Some(vec!["x".to_owned(), "y".to_owned()]),
        github_permissions: Some(vec![("contents".to_owned(), "read".to_owned())]),
        cluster: Some("k".to_owned()),
        namespace: Some("ns".to_owned()),
        service_account: Some("sa".to_owned()),
        kv_path: Some("a/b".to_owned()),
        kv_keys: Some(vec!["u".to_owned(), "v".to_owned()]),
        target_consumer_id: Some("con_c".to_owned()),
        expires_ms: Some(NOW),
        token_fingerprint: Some("0123456789abcdef".to_owned()),
        ..plain.clone()
    };
    audit.append(&plain).unwrap();
    audit.append(&full).unwrap();

    for (filter, id) in [
        ("{\"from\":\"2030-01-01T11:59:55Z\",\"to\":\"2030-01-01T11:59:55Z\"}", "2"),
        ("{\"to\":\"2030-01-01T11:59:50Z\"}", "1"),
        ("{\"consumer_id\":\"con_b\"}", "2"),
        ("{\"operation\":\"readKv\"}", "1"),
        ("{\"outcome\":\"refused\"}", "2"),
        ("{\"github_owner\":\"org\"}", "2"),
        ("{\"cluster\":\"k\"}", "2"),
        ("{\"kv_path\":\"a/b\"}", "2"),
        ("{\"token_fingerprint\":\"0123456789abcdef\"}", "2"),
        ("{\"request_id\":\"req_a\"}", "1"),
    ] {
        assert_eq!(found(&fixture, filter).0, [id], "{filter}");
    }

    // The whole shape of a record.
    let answer = text(&fixture.admin("POST", SEARCH, "{\"request_id\":\"req_b\"}"));
    assert_eq!(
        answer,
        "{\"records\":[{\"id\":2,\"time\":\"2030-01-01T11:59:55Z\",\"request_id\":\"req_b\",\
         \"consumer_id\":\"con_b\",\"consumer_name\":\"b\",\"client_address\":\"[::1]:9\",\
         \"operation\":\"issueGithubToken\",\"reason\":\"r\",\"outcome\":\"refused\",\
         \"error_code\":\"not_installed\",\"github_app\":\"app\",\"github_owner\":\"org\",\
         \"github_repositories\":[\"x\",\"y\"],\
         \"github_permissions\":{\"contents\":\"read\"},\"cluster\":\"k\",\
         \"namespace\":\"ns\",\"service_account\":\"sa\",\"kv_path\":\"a/b\",\
         \"kv_keys\":[{\"key\":\"u\"},{\"key\":\"v\"}],\
         \"target_consumer_id\":\"con_c\",\"expires_at\":\"2030-01-01T12:00:00Z\",\
         \"token_fingerprint\":\"0123456789abcdef\"}],\"next_cursor\":null}"
    );

    // The searches are records too, and a search does not find itself.
    let searches = "{\"operation\":\"searchAudit\",\"limit\":500}";
    let before = found(&fixture, searches).0.len();
    assert_eq!(found(&fixture, searches).0.len(), before + 1);

    // Pages, newest first.
    let (first, cursor) = found(&fixture, "{\"limit\":1,\"cursor\":\"3\"}");
    assert_eq!(first, ["2"]);
    let cursor = cursor.unwrap();
    let next = format!("{{\"limit\":1,\"cursor\":\"{cursor}\"}}");
    assert_eq!(found(&fixture, &next), (vec!["1".to_owned()], None));

    for body in [
        "{\"limit\":0}",
        "{\"limit\":501}",
        "{\"limit\":1.5}",
        "{\"limit\":\"1\"}",
        "{\"cursor\":\"x\"}",
        "{\"cursor\":1}",
        "{\"from\":\"today\"}",
        "{\"outcome\":\"fine\"}",
        "{\"operation\":\"healthz\"}",
        "{\"kv_path\":\"/a\"}",
        "{\"consumer_id\":\"a-b\"}",
        "{\"cluster\":\"A\"}",
        "{\"reason\":\"r\"}",
    ] {
        assert_eq!(code(&fixture.admin("POST", SEARCH, body)), is(400, "bad_request"), "{body}");
        let last = records(&*audit).remove(0).record;
        assert_eq!((last.operation.as_str(), last.outcome), ("searchAudit", Outcome::Refused));
    }
}
