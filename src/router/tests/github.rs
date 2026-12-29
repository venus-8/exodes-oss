//! The GitHub operations against a fake of the GitHub API.

mod catalogue;
pub(super) mod fake;

use super::*;
use crate::github::GitHub;
use fake::{Fake, answer};
use std::ffi::{c_char, c_int};
use std::net::TcpListener;
use std::ptr::null;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;
use std::thread;
use storage::{AuditEntry, AuditFilter, AuditPage, AuditRecord, Error};

const APPS: &str = "/v1/admin/github-apps";
const DELETE: &str = "/v1/admin/github-apps/delete";

unsafe extern "C" {
    fn exodes_test_key(
        bits: c_int,
        traditional: c_int,
        password: *const c_char,
        private_out: *mut u8,
        private_room: usize,
        public_out: *mut u8,
        public_room: usize,
        public_len: *mut c_int,
    ) -> c_int;
}

/// A new private key, PEM.
fn rsa(bits: c_int) -> String {
    let mut private = vec![0u8; 8192];
    let mut public = vec![0u8; 2048];
    let mut public_len: c_int = 0;
    // SAFETY: no password, and each buffer is given with its length.
    let length = unsafe {
        exodes_test_key(
            bits,
            1,
            null(),
            private.as_mut_ptr(),
            private.len(),
            public.as_mut_ptr(),
            public.len(),
            &mut public_len,
        )
    };
    assert!(length > 0, "cannot make a test key");
    private.truncate(length as usize);
    String::from_utf8(private).unwrap()
}

/// An audit log that can be made to take no record.
struct Switch {
    log: MemoryAuditStore,
    broken: AtomicBool,
    /// The next record of this operation waits, as `Fake::hold` does.
    hold: Mutex<Option<(&'static str, Sender<()>, Receiver<()>)>>,
}

impl Switch {
    fn hold(&self, operation: &'static str) -> (Receiver<()>, Sender<()>) {
        let (there, arrived) = mpsc::channel();
        let (go, told) = mpsc::channel();
        *self.hold.lock().unwrap() = Some((operation, there, told));
        (arrived, go)
    }
}

impl AuditStore for Switch {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        let held = {
            let mut hold = self.hold.lock().unwrap();
            match &*hold {
                Some((operation, _, _)) if *operation == record.operation => hold.take(),
                _ => None,
            }
        };
        if let Some((_, there, told)) = held {
            let _ = there.send(());
            let _ = told.recv_timeout(Duration::from_secs(20));
        }
        if self.broken.load(Ordering::SeqCst) {
            return Err(Error::Unavailable);
        }
        self.log.append(record)
    }

    fn search(
        &self,
        filter: &AuditFilter,
        cursor: Option<u64>,
        limit: usize,
    ) -> Result<AuditPage, Error> {
        self.log.search(filter, cursor, limit)
    }
}

/// An unsealed server whose GitHub is a fake.
pub(super) struct World {
    pub(super) fixture: Fixture,
    pub(super) fake: Fake,
    audit: Arc<Switch>,
    key: String,
}

fn quoted(text: &str) -> String {
    let mut out = Buffer::new();
    json::push_string(&mut out, text);
    String::from_utf8(out.as_bytes().to_vec()).unwrap()
}

impl World {
    pub(super) fn new(apps: &[(u64, &[&'static str])]) -> World {
        let audit = Arc::new(Switch {
            log: MemoryAuditStore::new(),
            broken: AtomicBool::new(false),
            hold: Mutex::new(None),
        });
        let mut fixture = fixture_with(Arc::new(MemorySecretStore::new()), audit.clone());
        let fake = Fake::start(apps);
        fixture.state.github =
            GitHub::new(fake.url.clone(), Duration::from_secs(20), Duration::from_secs(300));
        World { fixture, fake, audit, key: rsa(2048) }
    }

    fn import_body(&self, name: &str, app_id: &str, key: &str) -> String {
        format!(
            "{{\"name\":\"{name}\",\"app_id\":{app_id},\"private_key\":{},\"reason\":\"a test\"}}",
            quoted(key)
        )
    }

    pub(super) fn import(&self, name: &str, app_id: u64) -> Response {
        let body = self.import_body(name, &app_id.to_string(), &self.key);
        self.fixture.admin("POST", APPS, &body)
    }

    fn delete(&self, name: &str) -> Response {
        let body = format!("{{\"name\":\"{name}\",\"reason\":\"a test\"}}");
        self.fixture.admin("POST", DELETE, &body)
    }

    fn apps(&self) -> String {
        text(&self.fixture.admin("GET", APPS, ""))
    }

    fn newest(&self) -> AuditRecord {
        let page = self.audit.search(&AuditFilter::default(), None, 1).unwrap();
        let entry: AuditEntry = page.records.into_iter().next().unwrap();
        entry.record
    }

    fn break_audit(&self, broken: bool) {
        self.audit.broken.store(broken, Ordering::SeqCst);
    }
}

fn holds(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|window| window == part)
}

#[test]
fn an_app_is_imported_listed_and_deleted() {
    let world = World::new(&[(7, &[]), (8, &[])]);
    assert_eq!(world.apps(), "{\"github_apps\":[]}");
    let imported = world.import("one", 7);
    assert_eq!(imported.status, 200, "{}", text(&imported));
    let one = "{\"name\":\"one\",\"app_id\":7,\"created_at\":\"2030-01-01T12:00:00Z\"}";
    assert_eq!(text(&imported), one);
    let record = world.newest();
    assert_eq!(record.operation, "importGithubApp");
    assert_eq!(record.github_app.as_deref(), Some("one"));
    assert_eq!(record.reason.as_deref(), Some("a test"));

    // GitHub was asked once, as that App and as a named client.
    let seen = world.fake.take();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("GET", "/app"));
    assert_eq!(seen[0].bearer, "7");
    assert!(seen[0].head.contains("\r\nUser-Agent: exodes\r\n"), "{}", seen[0].head);

    assert_eq!(world.import("two", 8).status, 200);
    let two = "{\"name\":\"two\",\"app_id\":8,\"created_at\":\"2030-01-01T12:00:00Z\"}";
    assert_eq!(world.apps(), format!("{{\"github_apps\":[{one},{two}]}}"));

    // Stored encrypted.
    let (_, sealed) = world.fixture.state.secrets.github_app("one").unwrap();
    assert!(!holds(&sealed.body, &world.key.as_bytes()[40..80]));

    assert_eq!(text(&world.delete("one")), "{\"deleted\":true}");
    assert_eq!(world.apps(), format!("{{\"github_apps\":[{two}]}}"));
    assert_eq!(code(&world.delete("one")), is(404, "app_not_found"));
    assert_eq!(world.newest().error_code.as_deref(), Some("app_not_found"));
}

#[test]
fn an_import_that_cannot_be_stored_is_refused() {
    let world = World::new(&[(7, &[])]);
    let body = |app_id: &str, key: &str| world.import_body("a", app_id, key);
    for body in [
        body("0", &world.key),
        body("-7", &world.key),
        body("7.0", &world.key),
        body("\"7\"", &world.key),
        body("9223372036854775808", &world.key),
        world.import_body("Bad", "7", &world.key),
        "{\"name\":\"a\",\"app_id\":7,\"reason\":\"r\"}".to_owned(),
        "{\"name\":\"a\",\"private_key\":\"k\",\"reason\":\"r\"}".to_owned(),
        "{\"name\":\"a\",\"app_id\":7,\"private_key\":1,\"reason\":\"r\"}".to_owned(),
    ] {
        assert_eq!(code(&world.fixture.admin("POST", APPS, &body)), is(400, "bad_request"), "{body}");
    }
    // A key that cannot sign never reaches GitHub.
    for key in ["not a key".to_owned(), rsa(1024)] {
        let response = world.fixture.admin("POST", APPS, &body("7", &key));
        assert_eq!(code(&response), is(422, "app_refused"));
        assert!(!text(&response).contains(&key));
    }
    assert!(world.fake.take().is_empty());

    // GitHub does not know this App, or answers for another one.
    assert_eq!(code(&world.import("a", 9)), is(422, "app_refused"));
    world.fake.instead("GET /app", answer(200, "{\"id\":8}"));
    assert_eq!(code(&world.import("a", 7)), is(422, "app_refused"));
    for broken in [
        answer(200, "not json"),
        answer(200, "{\"id\":\"7\"}"),
        answer(500, "{\"id\":7}"),
        answer(403, "{}"),
        "nonsense".to_owned(),
    ] {
        world.fake.instead("GET /app", broken.clone());
        assert_eq!(code(&world.import("a", 7)), is(503, "upstream_error"), "{broken}");
    }
    assert_eq!(world.apps(), "{\"github_apps\":[]}");

    world.fake.normal();
    assert_eq!(world.import("a", 7).status, 200);
    assert_eq!(code(&world.import("a", 7)), is(409, "name_taken"));
}

#[test]
fn a_redirect_of_github_is_not_followed() {
    let world = World::new(&[(7, &[])]);
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let to = elsewhere.local_addr().unwrap();
    world.fake.instead(
        "GET /app",
        format!("HTTP/1.1 302 Found\r\nLocation: http://{to}/app\r\nContent-Length: 0\r\n\r\n"),
    );
    assert_eq!(code(&world.import("a", 7)), is(503, "upstream_error"));
    assert!(elsewhere.accept().is_err());
}

#[test]
fn a_github_that_does_not_answer_is_given_up() {
    let mut world = World::new(&[(7, &[])]);
    let short = Duration::from_millis(500);
    world.fixture.state.github =
        GitHub::new(world.fake.url.clone(), short, Duration::from_secs(300));
    world.fake.github.lock().unwrap().delay = Some(Duration::from_secs(5));
    assert_eq!(code(&world.import("a", 7)), is(503, "upstream_error"));
    assert_eq!(world.newest().error_code.as_deref(), Some("upstream_error"));
    assert_eq!(world.apps(), "{\"github_apps\":[]}");
}

#[test]
fn without_a_record_no_app_is_stored_or_deleted() {
    let world = World::new(&[(7, &[])]);
    world.break_audit(true);
    assert_eq!(code(&world.import("a", 7)), is(503, "audit_unavailable"));
    assert!(world.fixture.state.secrets.github_apps().unwrap().is_empty());
    world.break_audit(false);
    assert_eq!(world.import("a", 7).status, 200);
    world.break_audit(true);
    assert_eq!(code(&world.delete("a")), is(503, "audit_unavailable"));
    assert_eq!(world.fixture.state.secrets.github_apps().unwrap().len(), 1);
}

const TOKEN: &str = "/v1/github/token";
const REVOKE_TOKEN: &str = "/v1/github/token/revoke";
const MINT: &str = "POST /app/installations/";

impl World {
    fn post(&self, consumer: &str, path: &str, body: &str) -> Response {
        send(&self.fixture.state, CONSUMER, "POST", path, Some(&bearer(consumer)), body)
    }

    /// A consumer and one App `one` with the id 7.
    fn ready(&self) -> String {
        assert_eq!(self.import("one", 7).status, 200);
        self.fake.take();
        self.fixture.consumer("agent", "").1
    }

    /// `more` is what follows the owner and the reason.
    fn ask(&self, consumer: &str, owner: &str, more: &str) -> Response {
        let body = format!("{{\"owner\":\"{owner}\",\"reason\":\"a test\"{more}}}");
        self.post(consumer, TOKEN, &body)
    }

    fn token(&self, consumer: &str, more: &str) -> Given {
        given(&self.ask(consumer, "someone", more))
    }

    fn revoke(&self, consumer: &str, token: &str) -> Response {
        let body = format!("{{\"token\":{},\"reason\":\"done\"}}", quoted(token));
        self.post(consumer, REVOKE_TOKEN, &body)
    }

    /// The bodies of the token requests GitHub got since the last look.
    fn minted(&self) -> Vec<String> {
        self.fake
            .take()
            .into_iter()
            .filter(|seen| format!("{} {}", seen.method, seen.path).starts_with(MINT))
            .map(|seen| seen.body)
            .collect()
    }
}

struct Given {
    token: String,
    app: String,
    cached: bool,
}

fn given(response: &Response) -> Given {
    assert_eq!(response.status, 200, "{}", text(response));
    let body = body_of(response);
    let string = |name: &str| match body.get(name) {
        Some(Value::String(text)) => String::from_utf8(text.as_bytes().to_vec()).unwrap(),
        _ => panic!("{name}: {}", text(response)),
    };
    let cached = matches!(body.get("cached"), Some(Value::Bool(true)));
    Given { token: string("token"), app: string("app"), cached }
}

const NARROW: &str = ",\"repositories\":[\"beta\",\"alpha\"],\
    \"permissions\":{\"pull_requests\":\"write\",\"contents\":\"read\"}";

#[test]
fn a_narrowed_token_asks_for_that_and_says_what_it_got() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let response = world.ask(&consumer, "someone", NARROW);
    assert_eq!(
        text(&response),
        "{\"token\":\"ghs_fake_1\",\"expires_at\":\"2030-01-01T13:00:00Z\",\"app\":\"one\",\
         \"owner\":\"someone\",\"repositories\":[\"alpha\",\"beta\"],\"permissions\":\
         {\"contents\":\"read\",\"metadata\":\"read\",\"pull_requests\":\"write\"},\
         \"cached\":false}"
    );
    assert_eq!(
        world.minted(),
        ["{\"repositories\":[\"alpha\",\"beta\"],\"permissions\":\
          {\"contents\":\"read\",\"pull_requests\":\"write\"}}"]
    );
    let record = world.newest();
    assert_eq!(record.operation, "issueGithubToken");
    assert_eq!(record.consumer_name.as_deref(), Some("agent"));
    assert_eq!(record.github_app.as_deref(), Some("one"));
    assert_eq!(record.github_owner.as_deref(), Some("someone"));
    assert_eq!(record.github_repositories.as_ref().unwrap(), &["alpha", "beta"]);
    assert_eq!(record.github_permissions.as_ref().unwrap().len(), 3);
    assert_eq!(record.expires_ms, crate::time::parse("2030-01-01T13:00:00Z"));
    let fingerprint = crate::audit::fingerprint(b"ghs_fake_1").ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
    assert!(!format!("{record:?}").contains("ghs_"));

    // Not narrowed: nothing is asked for, and the repositories are all of the installation.
    let whole = world.ask(&consumer, "someone", "");
    assert!(text(&whole).contains("\"repositories\":null,"), "{}", text(&whole));
    assert_eq!(world.minted(), ["{}"]);
}

#[test]
fn a_request_with_a_bad_form_never_reaches_github() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    for more in [
        ",\"repositories\":[]",
        ",\"repositories\":\"alpha\"",
        ",\"repositories\":[\"\"]",
        ",\"repositories\":[1]",
        ",\"permissions\":{}",
        ",\"permissions\":{\"contents\":\"all\"}",
        ",\"permissions\":{\"contents\":1}",
        ",\"permissions\":[]",
        ",\"app\":\"Bad\"",
        ",\"repository\":\"alpha\"",
    ] {
        let response = world.ask(&consumer, "someone", more);
        assert_eq!(code(&response), is(400, "bad_request"), "{more}");
    }
    let long = "a".repeat(40);
    for owner in ["", "a/b", "..", "a?b", long.as_str()] {
        assert_eq!(code(&world.ask(&consumer, owner, "")), is(400, "bad_request"), "{owner}");
    }
    assert!(world.fake.take().is_empty());
}

#[test]
fn the_first_app_installed_on_the_owner_serves_and_a_named_one_alone() {
    let world = World::new(&[(7, &["first"]), (8, &["someone", "org-x"]), (9, &["someone"])]);
    assert_eq!(world.import("one", 7).status, 200);
    let consumer = world.fixture.consumer("agent", "").1;
    assert_eq!(code(&world.ask(&consumer, "someone", "")), is(404, "not_installed"));
    assert_eq!(world.import("two", 8).status, 200);
    assert_eq!(world.import("three", 9).status, 200);

    assert_eq!(world.token(&consumer, "").app, "two");
    assert_eq!(world.token(&consumer, ",\"app\":\"three\"").app, "three");
    assert_eq!(given(&world.ask(&consumer, "org-x", "")).app, "two");
    assert_eq!(code(&world.ask(&consumer, "nobody", "")), is(404, "not_installed"));
    let named = world.ask(&consumer, "someone", ",\"app\":\"one\"");
    assert_eq!(code(&named), is(404, "not_installed"));
    assert_eq!(world.newest().github_app.as_deref(), Some("one"));
    let unknown = world.ask(&consumer, "someone", ",\"app\":\"four\"");
    assert_eq!(code(&unknown), is(404, "app_not_found"));
    assert_eq!(world.newest().error_code.as_deref(), Some("app_not_found"));
}

#[test]
fn a_refused_permission_gets_no_wider_token() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    for more in [",\"repositories\":[\"forbidden\"]", ",\"permissions\":{\"forbidden\":\"read\"}"] {
        let response = world.ask(&consumer, "someone", more);
        assert_eq!(code(&response), is(422, "permission_refused"), "{more}");
        assert!(!text(&response).contains("does not exist"));
        assert_eq!(world.minted().len(), 1, "no second try");
        assert_eq!(world.newest().error_code.as_deref(), Some("permission_refused"));
    }
    assert!(world.fake.live().is_empty());
}

/// What GitHub would answer with a token that the fake holds as live.
fn github_gives(world: &World, permissions: &str, more: &str) {
    world.fake.github.lock().unwrap().live.push("ghs_wide".to_owned());
    let body = format!(
        "{{\"token\":\"ghs_wide\",\"expires_at\":\"2030-01-01T13:00:00Z\",\
         \"permissions\":{{{permissions}}}{more}}}"
    );
    world.fake.instead(MINT, answer(201, &body));
}

#[test]
fn an_answer_wider_than_asked_is_revoked_and_not_passed_on() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let asked = ",\"repositories\":[\"alpha\"],\"permissions\":{\"contents\":\"read\"}";
    let read = "\"contents\":\"read\",\"metadata\":\"read\"";
    let alpha = ",\"repository_selection\":\"selected\",\"repositories\":[{\"name\":\"Alpha\"}]";
    for (permissions, repositories) in [
        ("\"contents\":\"write\"", alpha),
        ("\"contents\":\"read\",\"issues\":\"read\"", alpha),
        ("\"contents\":\"read\",\"metadata\":\"write\"", alpha),
        (read, ",\"repository_selection\":\"all\""),
        (read, ""),
        (read, ",\"repository_selection\":\"selected\",\"repositories\":[]"),
        (
            read,
            ",\"repository_selection\":\"selected\",\
             \"repositories\":[{\"name\":\"alpha\"},{\"name\":\"beta\"}]",
        ),
    ] {
        github_gives(&world, permissions, repositories);
        let response = world.ask(&consumer, "someone", asked);
        assert_eq!(code(&response), is(503, "upstream_error"), "{permissions} {repositories}");
        assert!(world.fake.live().is_empty(), "{permissions} {repositories}");
        assert_eq!(world.newest().token_fingerprint, None);
    }
    // What is within is passed on, in GitHub's spelling.
    github_gives(&world, read, alpha);
    let response = world.ask(&consumer, "someone", asked);
    assert!(text(&response).contains("\"repositories\":[\"Alpha\"]"), "{}", text(&response));
}

#[test]
fn an_answer_narrower_than_asked_is_revoked_and_not_passed_on() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let asked = ",\"repositories\":[\"alpha\",\"beta\"],\
        \"permissions\":{\"contents\":\"write\",\"issues\":\"read\"}";
    let full = "\"contents\":\"write\",\"issues\":\"read\",\"metadata\":\"read\"";
    let both = ",\"repository_selection\":\"selected\",\
        \"repositories\":[{\"name\":\"alpha\"},{\"name\":\"Beta\"}]";
    let one = ",\"repository_selection\":\"selected\",\"repositories\":[{\"name\":\"alpha\"}]";
    for (permissions, repositories) in [
        (full, one),
        ("\"contents\":\"read\",\"issues\":\"read\"", both),
        ("\"contents\":\"write\"", both),
        ("\"metadata\":\"read\"", both),
        ("", both),
    ] {
        github_gives(&world, permissions, repositories);
        let response = world.ask(&consumer, "someone", asked);
        assert_eq!(code(&response), is(503, "upstream_error"), "{permissions} {repositories}");
        assert!(world.fake.live().is_empty(), "{permissions} {repositories}");
        assert_eq!(world.newest().token_fingerprint, None);
    }
    // None of them was kept, and what gives all of it is passed on.
    github_gives(&world, full, both);
    assert!(!world.token(&consumer, asked).cached);
}

#[test]
fn an_installation_of_another_account_is_not_used() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let other = "{\"id\":7000,\"account\":{\"login\":\"another\"}}";
    world.fake.instead("GET /users/", answer(200, other));
    let response = world.ask(&consumer, "someone", "");
    assert_eq!(code(&response), is(503, "upstream_error"), "{}", text(&response));
    assert!(world.minted().is_empty());
    assert_eq!(world.newest().github_owner.as_deref(), Some("someone"));
}

#[test]
fn a_token_whose_end_has_passed_is_revoked_and_not_passed_on() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    // Now, and before it.
    for end in ["2030-01-01T12:00:00Z", "2029-12-31T23:59:59Z"] {
        world.fake.github.lock().unwrap().live.push("ghs_old".to_owned());
        let body = format!(
            "{{\"token\":\"ghs_old\",\"expires_at\":\"{end}\",\"permissions\":{{}}}}"
        );
        world.fake.instead(MINT, answer(201, &body));
        let response = world.ask(&consumer, "someone", "");
        assert_eq!(code(&response), is(503, "upstream_error"), "{end}");
        assert!(world.fake.live().is_empty(), "{end}");
        assert_eq!(world.newest().token_fingerprint, None, "{end}");
    }
}

#[test]
fn an_answer_that_is_broken_or_late_or_elsewhere_is_an_upstream_error() {
    let mut world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let to = elsewhere.local_addr().unwrap();
    let redirect =
        format!("HTTP/1.1 307 Moved\r\nLocation: http://{to}/\r\nContent-Length: 0\r\n\r\n");
    for line in ["GET /users/", MINT] {
        for raw in [
            redirect.clone(),
            answer(200, "not json"),
            answer(200, "{}"),
            answer(500, "{\"message\":\"inside GitHub\"}"),
            "nonsense".to_owned(),
        ] {
            world.fake.instead(line, raw.clone());
            let response = world.ask(&consumer, "someone", "");
            assert_eq!(code(&response), is(503, "upstream_error"), "{line} {raw}");
            assert!(!text(&response).contains("inside GitHub"));
        }
    }
    assert!(elsewhere.accept().is_err());

    world.fake.normal();
    let short = Duration::from_millis(500);
    world.fixture.state.github =
        GitHub::new(world.fake.url.clone(), short, Duration::from_secs(300));
    world.fake.github.lock().unwrap().delay = Some(Duration::from_secs(5));
    assert_eq!(code(&world.ask(&consumer, "someone", "")), is(503, "upstream_error"));
}

#[test]
fn the_line_of_a_failed_call_to_github_says_what_it_did() {
    let mut world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let revoke = "{\"token\":\"ghs_any\",\"reason\":\"done\"}";
    let asked = "{\"owner\":\"someone\",\"reason\":\"a test\"}";
    let line_of_call = |world: &World, path: &str, body: &str| {
        send_for_line(&world.fixture.state, CONSUMER, path, &consumer, body)
    };
    let failed = |world: &World, path: &str, body: &str, failure: &str, status: &str| {
        let (response, line) = line_of_call(world, path, body);
        assert_eq!(code(&response), is(503, "upstream_error"), "{failure}");
        let expected = cause("\"github\"", &format!("\"{failure}\""), status);
        assert!(line.contains(&expected), "{failure}: {line}");
        assert!(!line.contains("SECRET") && !line.contains("ghs_"), "{line}");
    };

    let (response, line) = line_of_call(&world, REVOKE_TOKEN, revoke);
    assert_eq!(code(&response), is(404, "token_unknown"));
    assert!(line.contains(&no_cause()), "{line}");
    let (response, line) = line_of_call(&world, TOKEN, asked);
    assert_eq!(response.status, 200);
    assert!(line.contains(&no_cause()), "{line}");

    world.fake.instead("DELETE ", answer(500, "{\"message\":\"SECRET\"}"));
    failed(&world, REVOKE_TOKEN, revoke, "status", "500");
    world.fake.instead("DELETE ", "nonsense".to_owned());
    failed(&world, REVOKE_TOKEN, revoke, "bad_answer", "null");
    // Another request, so that the token kept above is not the answer.
    let narrow = format!("{{\"owner\":\"someone\",\"reason\":\"a test\"{NARROW}}}");
    world.fake.instead(MINT, answer(403, "{}"));
    failed(&world, TOKEN, &narrow, "status", "403");
    world.fake.instead("GET /users/", answer(200, "SECRET"));
    failed(&world, TOKEN, &narrow, "bad_answer", "null");

    world.fake.normal();
    let github = |url: &str, timeout| {
        GitHub::new(url.to_owned(), timeout, Duration::from_secs(300))
    };
    world.fixture.state.github = github(&world.fake.url, Duration::from_millis(500));
    world.fake.github.lock().unwrap().delay = Some(Duration::from_secs(5));
    failed(&world, REVOKE_TOKEN, revoke, "timed_out", "null");

    // Nothing listens on the first, the system trusts no authority of the second, and plain http
    // to the third is not sent.
    let untrusted = super::clusters::fake::Fake::start();
    for (url, failure) in [
        ("http://127.0.0.1:9", "unreachable"),
        (untrusted.url.as_str(), "tls"),
        ("http://192.0.2.1:9", "not_sent"),
    ] {
        world.fixture.state.github = github(url, Duration::from_secs(5));
        failed(&world, REVOKE_TOKEN, revoke, failure, "null");
    }
}

#[test]
fn the_same_request_of_the_same_consumer_gets_the_same_token() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let first = world.token(&consumer, NARROW);
    assert!(!first.cached);
    assert_eq!(world.minted().len(), 1);

    let reordered = ",\"permissions\":{\"contents\":\"read\",\"pull_requests\":\"write\"},\
        \"repositories\":[\"alpha\",\"beta\",\"alpha\"],\"app\":\"one\"";
    let again = world.token(&consumer, reordered);
    assert!(again.cached);
    assert_eq!(again.token, first.token);
    assert!(world.minted().is_empty());
    let record = world.newest();
    assert_eq!(record.token_fingerprint, Some(crate::audit::fingerprint(b"ghs_fake_1").ok().unwrap()));
    assert_eq!(record.expires_ms, crate::time::parse("2030-01-01T13:00:00Z"));

    let other = world.fixture.consumer("other", "").1;
    assert!(!world.token(&other, NARROW).cached);
    for more in [
        "",
        ",\"repositories\":[\"alpha\"]",
        ",\"repositories\":[\"alpha\",\"beta\"],\"permissions\":{\"contents\":\"read\"}",
    ] {
        assert!(!world.token(&consumer, more).cached, "{more}");
    }

    // It lives until 13:00 and is given out with 300 seconds left, not with less.
    world.fixture.state.clock.set(NOW + 3_300_000);
    assert!(world.token(&consumer, NARROW).cached);
    world.fixture.state.clock.set(NOW + 3_300_001);
    assert!(!world.token(&consumer, NARROW).cached);
}

#[test]
fn a_deleted_app_and_a_seal_empty_the_cache() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    world.token(&consumer, "");
    assert_eq!(world.delete("one").status, 200);
    assert_eq!(code(&world.ask(&consumer, "someone", "")), is(404, "not_installed"));
    assert_eq!(world.import("one", 7).status, 200);
    let new = world.token(&consumer, "");
    assert!(!new.cached);

    let sealed = world.fixture.admin("POST", "/v1/seal/seal", "{\"reason\":\"r\"}");
    assert_eq!(sealed.status, 200);
    assert_eq!(code(&world.ask(&consumer, "someone", "")), is(503, "sealed"));
    for share in &world.fixture.shares[..2] {
        world.fixture.state.seal.submit(share.as_bytes()).unwrap();
    }
    assert!(!world.token(&consumer, "").cached);
}

#[test]
fn a_revoked_token_is_dead_and_not_given_out_again() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let first = world.token(&consumer, "");
    let response = world.revoke(&consumer, &first.token);
    assert_eq!((response.status, text(&response).as_str()), (200, "{\"revoked\":true}"));
    assert!(world.fake.live().is_empty());
    let record = world.newest();
    assert_eq!(record.operation, "revokeGithubToken");
    assert_eq!(record.reason.as_deref(), Some("done"));
    let fingerprint = crate::audit::fingerprint(first.token.as_bytes()).ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
    assert!(!world.token(&consumer, "").cached);

    assert_eq!(code(&world.revoke(&consumer, &first.token)), is(404, "token_unknown"));
    assert_eq!(world.newest().error_code.as_deref(), Some("token_unknown"));

    // Dead at GitHub by itself: dropped as well.
    let second = world.token(&consumer, "");
    world.fake.github.lock().unwrap().live.clear();
    assert_eq!(code(&world.revoke(&consumer, &second.token)), is(404, "token_unknown"));
    assert!(!world.token(&consumer, "").cached);

    world.fake.instead("DELETE ", answer(500, "{}"));
    assert_eq!(code(&world.revoke(&consumer, "ghs_any")), is(503, "upstream_error"));
    world.fake.normal();
    // The longest token of the contract is GitHub's to judge.
    assert_eq!(code(&world.revoke(&consumer, &"a".repeat(4096))), is(404, "token_unknown"));
    for token in ["", "a b", "a\nb", &"a".repeat(4097)] {
        assert_eq!(code(&world.revoke(&consumer, token)), is(400, "bad_request"), "{token:?}");
    }
}

/// A cached token that is being given out is revoked after that answer, not before it.
#[test]
fn a_revocation_waits_for_the_record_of_a_cached_token() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let first = world.token(&consumer, "");
    let (arrived, release) = world.audit.hold("issueGithubToken");
    let done = AtomicBool::new(false);
    let (world, consumer, done, token) = (&world, &consumer, &done, &first.token);
    let response = thread::scope(|scope| {
        scope.spawn(move || {
            arrived.recv_timeout(Duration::from_secs(20)).unwrap();
            thread::scope(|inner| {
                inner.spawn(|| {
                    assert_eq!(world.revoke(consumer, token).status, 200);
                    done.store(true, Ordering::SeqCst);
                });
                thread::sleep(Duration::from_millis(500));
                let waited = !done.load(Ordering::SeqCst);
                release.send(()).unwrap();
                assert!(waited, "the revocation was answered before the token was given out");
            });
        });
        world.ask(consumer, "someone", "")
    });
    assert!(given(&response).cached);
    assert!(done.load(Ordering::SeqCst));
    assert!(world.fake.live().is_empty());
    assert!(!world.token(consumer, "").cached);
}

/// The cache is read only once the Apps are held: a token dropped until then is not given out.
#[test]
fn a_token_dropped_before_the_apps_are_held_is_not_given_out() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    let first = world.token(&consumer, "");
    let (world, consumer) = (&world, &consumer);
    let next = thread::scope(|scope| {
        let mut asking = None;
        world.fixture.state.github.forget_under_hold(first.token.as_bytes(), || {
            let request = scope.spawn(move || world.token(consumer, ""));
            // Long enough for it to get to the Apps.
            thread::sleep(Duration::from_millis(500));
            assert!(!request.is_finished(), "a token was given out without the Apps");
            asking = Some(request);
        });
        asking.unwrap().join().unwrap()
    });
    assert!(!next.cached);
    assert_ne!(next.token, first.token);
}

#[test]
fn without_a_record_a_token_is_neither_given_nor_left_alive() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    world.break_audit(true);
    let response = world.ask(&consumer, "someone", "");
    assert_eq!(code(&response), is(503, "audit_unavailable"));
    assert!(!text(&response).contains("ghs_"));
    assert_eq!(world.minted().len(), 1);
    assert!(world.fake.live().is_empty());

    world.break_audit(false);
    let token = world.token(&consumer, "");
    assert!(!token.cached, "the refused one was not kept");
    world.fake.take();
    world.break_audit(true);
    assert_eq!(code(&world.ask(&consumer, "someone", "")), is(503, "audit_unavailable"));
    assert_eq!(code(&world.revoke(&consumer, &token.token)), is(503, "audit_unavailable"));
    assert!(world.fake.take().iter().all(|seen| seen.method != "DELETE"));
    assert_eq!(world.fake.live(), [token.token]);
}

#[test]
fn a_changed_column_of_the_database_changes_nothing_that_is_sent() {
    let world = World::new(&[(7, &["someone"]), (999, &["someone"])]);
    let consumer = world.ready();
    let secrets = &world.fixture.state.secrets;
    let (mut app, sealed) = secrets.github_app("one").unwrap();
    app.app_id = 999;
    secrets.delete_github_app("one").unwrap();
    secrets.add_github_app(&app, &sealed).unwrap();
    assert!(world.apps().contains("\"app_id\":999"));

    world.token(&consumer, "");
    let seen = world.fake.take();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|seen| seen.bearer == "7"));
}

const LOOKUP: &str = "GET /users/";

impl World {
    fn seal(&self) {
        let sealed = self.fixture.admin("POST", "/v1/seal/seal", "{\"reason\":\"r\"}");
        assert_eq!(sealed.status, 200);
    }

    fn unseal(&self) {
        for share in &self.fixture.shares[..2] {
            self.fixture.state.seal.submit(share.as_bytes()).unwrap();
        }
    }

    /// What a request for a token gets when `meanwhile` happens while GitHub holds its call
    /// `line`.
    fn ask_during<M: FnOnce() + Send>(&self, consumer: &str, line: &'static str, meanwhile: M) -> Response {
        let (arrived, release) = self.fake.hold(line);
        thread::scope(|scope| {
            scope.spawn(move || {
                arrived.recv_timeout(Duration::from_secs(20)).unwrap();
                meanwhile();
                release.send(()).unwrap();
            });
            self.ask(consumer, "someone", "")
        })
    }

    /// The next token is a new one; it is revoked, so that the cache is empty again.
    fn nothing_is_kept(&self, consumer: &str) {
        let next = self.token(consumer, "");
        assert!(!next.cached);
        assert_eq!(self.revoke(consumer, &next.token).status, 200);
        self.fake.take();
    }
}

#[test]
fn a_seal_while_github_is_asked_leaves_no_token() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    for line in [LOOKUP, MINT] {
        let response = world.ask_during(&consumer, line, || world.seal());
        assert_eq!(code(&response), is(503, "sealed"), "{line}");
        // Sealed during the lookup: no token is asked for.
        assert_eq!(world.minted().len(), usize::from(line == MINT), "{line}");
        assert!(world.fake.live().is_empty(), "{line}");
        assert_eq!(world.newest().error_code.as_deref(), Some("sealed"));
        world.unseal();
        world.nothing_is_kept(&consumer);
    }
}

#[test]
fn a_deletion_while_github_is_asked_leaves_no_token() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    for line in [LOOKUP, MINT] {
        for again in [false, true] {
            let response = world.ask_during(&consumer, line, || {
                assert_eq!(world.delete("one").status, 200);
                // Another App under the same name, with the same id and key.
                if again {
                    assert_eq!(world.import("one", 7).status, 200);
                }
            });
            assert_eq!(code(&response), is(404, "app_not_found"), "{line} {again}");
            assert_eq!(world.minted().len(), usize::from(line == MINT), "{line} {again}");
            assert!(world.fake.live().is_empty(), "{line} {again}");
            if !again {
                assert_eq!(world.import("one", 7).status, 200);
            }
            world.nothing_is_kept(&consumer);
        }
    }
}

#[test]
fn a_token_that_was_on_its_way_during_a_seal_is_not_kept() {
    let world = World::new(&[(7, &["someone"])]);
    let consumer = world.ready();
    // Sealed and unsealed again meanwhile: the server may give the token, and does not keep it.
    for line in [LOOKUP, MINT] {
        let response = world.ask_during(&consumer, line, || {
            world.seal();
            world.unseal();
        });
        assert!(!given(&response).cached, "{line}");
        world.nothing_is_kept(&consumer);
    }
}

#[test]
fn a_seal_and_a_deletion_wait_for_the_record_of_a_token() {
    for cached in [false, true] {
        for seals in [false, true] {
            let world = World::new(&[(7, &["someone"])]);
            let consumer = world.ready();
            if cached {
                world.token(&consumer, "");
            }
            let (arrived, release) = world.audit.hold("issueGithubToken");
            let done = AtomicBool::new(false);
            let (world, done) = (&world, &done);
            let response = thread::scope(|scope| {
                scope.spawn(move || {
                    arrived.recv_timeout(Duration::from_secs(20)).unwrap();
                    thread::scope(|inner| {
                        inner.spawn(|| {
                            if seals {
                                world.seal();
                            } else {
                                assert_eq!(world.delete("one").status, 200);
                            }
                            done.store(true, Ordering::SeqCst);
                        });
                        thread::sleep(Duration::from_millis(500));
                        let waited = !done.load(Ordering::SeqCst);
                        release.send(()).unwrap();
                        assert!(waited, "cached {cached}, seals {seals}");
                    });
                });
                world.ask(&consumer, "someone", "")
            });
            assert_eq!(given(&response).cached, cached);
            assert!(done.load(Ordering::SeqCst));
        }
    }
}

#[test]
fn the_record_holds_the_owner_as_github_spells_it() {
    let world = World::new(&[(7, &["Some-One"])]);
    let consumer = world.ready();
    let owner = || world.newest().github_owner.unwrap();
    // Before GitHub has answered there is only the spelling of the caller.
    let response = world.ask(&consumer, "SOME-ONE", ",\"repositories\":[]");
    assert_eq!(response.status, 400);
    assert_eq!(owner(), "SOME-ONE");
    assert_eq!(world.ask(&consumer, "some-one", "").status, 200);
    assert_eq!(owner(), "Some-One");
    let refused = world.ask(&consumer, "some-one", ",\"repositories\":[\"forbidden\"]");
    assert_eq!(refused.status, 422);
    assert_eq!(owner(), "Some-One");

    let filter = AuditFilter { github_owner: Some("some-ONE".to_owned()), ..AuditFilter::default() };
    assert_eq!(world.audit.search(&filter, None, 10).unwrap().records.len(), 3);
}
