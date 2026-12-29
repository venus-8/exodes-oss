mod audit;
mod check;
mod clusters;
mod github;
mod kv;

use super::*;
use crate::log::Captured;
use crate::server::line_of;
use envelope::Secret;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use storage::memory::{MemoryAuditStore, MemorySecretStore};
use storage::sqlite::SqliteSecretStore;

/// 2030-01-01T12:00:00Z.
const NOW: i64 = 1_893_499_200_000;

/// An unsealed server with one admin token, at `NOW`.
struct Fixture {
    state: State,
    admin: String,
    /// Three, of which two unseal.
    shares: Vec<String>,
}

/// As the image build writes it.
const VERSION_FILE: &str = "version: 1.2.3-abc1234\ntimestamp: 2030-01-01T12:00:00Z\n\
    commitHash: abc1234\nbranch: main\nbinary: exodes\n";

/// A sealed server.
fn state(secrets: Arc<dyn SecretStore>, audit: Arc<dyn AuditStore>) -> State {
    seal::protect_process().unwrap();
    State {
        seal: Seal::new(secrets.clone()),
        clock: Clock::system(),
        secrets,
        audit,
        share_count: 3,
        share_threshold: 2,
        kube: clusters::limits(),
        version: Version::parse(VERSION_FILE),
        // Nothing listens there: a test that calls GitHub brings its own fake.
        github: crate::github::GitHub::new(
            "http://127.0.0.1:9".to_owned(),
            Duration::from_secs(5),
            Duration::from_secs(300),
        ),
    }
}

fn empty() -> State {
    state(Arc::new(MemorySecretStore::new()), Arc::new(MemoryAuditStore::new()))
}

fn texts(shares: &[Secret]) -> Vec<String> {
    shares.iter().map(|share| String::from_utf8(share.as_bytes().to_vec()).unwrap()).collect()
}

fn fixture_on(secrets: Arc<dyn SecretStore>) -> Fixture {
    fixture_with(secrets, Arc::new(MemoryAuditStore::new()))
}

/// Initialised and unsealed past the API, so that no record is needed for it.
fn fixture_with(secrets: Arc<dyn SecretStore>, audit: Arc<dyn AuditStore>) -> Fixture {
    let admin = token(Role::Admin);
    let state = state(secrets, audit);
    let hash = envelope::sha256(admin.as_bytes()).ok().unwrap();
    let shares = texts(&state.seal.initialise(3, 2, &hash).unwrap());
    for share in &shares[..2] {
        state.seal.submit(share.as_bytes()).unwrap();
    }
    state.clock.set(NOW);
    Fixture { state, admin, shares }
}

fn fixture() -> Fixture {
    fixture_on(Arc::new(MemorySecretStore::new()))
}

fn token(role: Role) -> String {
    String::from_utf8(auth::new_token(role).ok().unwrap().as_bytes().to_vec()).unwrap()
}

fn text(response: &Response) -> String {
    String::from_utf8(response.body.as_bytes().to_vec()).unwrap()
}

/// `authorization` is the whole header value.
fn send(
    state: &State,
    api: Api,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &str,
) -> Response {
    route(api, &request_of(method, path, authorization, body), state).0
}

fn request_of(method: &str, path: &str, authorization: Option<&str>, body: &str) -> Request {
    Request {
        method: method.to_owned(),
        path: path.to_owned(),
        authorization: authorization.map(|value| Secret::copy_of(value.as_bytes())),
        body: Secret::copy_of(body.as_bytes()),
        client: "[::1]:5".parse().unwrap(),
        request_id: "req_1".to_owned(),
    }
}

/// What a POST gets, and the line that standard output gets for it.
fn send_for_line(
    state: &State,
    api: Api,
    path: &str,
    token: &str,
    body: &str,
) -> (Response, String) {
    let request = request_of("POST", path, Some(&bearer(token)), body);
    let (response, note) = route(api, &request, state);
    let (captured, log) = Captured::new();
    let took = Duration::from_millis(1);
    let line = line_of(&request.request_id, api, request.client, &response, &note, took);
    log.request(&line, note.health);
    let written = captured.text(&log);
    (response, written)
}

/// The members of a line that say what an upstream did; `failure` and `status` as JSON.
fn cause(upstream: &str, failure: &str, status: &str) -> String {
    format!(
        "\"upstream\":{upstream},\"upstream_failure\":{failure},\"upstream_status\":{status},"
    )
}

fn no_cause() -> String {
    cause("null", "null", "null")
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

const LIST: &str = "/v1/admin/consumers";
const REVOKE: &str = "/v1/admin/consumers/revoke";

impl Fixture {
    fn admin(&self, method: &str, path: &str, body: &str) -> Response {
        send(&self.state, ADMIN, method, path, Some(&bearer(&self.admin)), body)
    }

    fn create(&self, body: &str) -> Response {
        self.admin("POST", LIST, body)
    }

    /// The id and the token of a new consumer.
    fn consumer(&self, name: &str, more: &str) -> (String, String) {
        let response =
            self.create(&format!("{{\"name\":\"{name}\",\"reason\":\"a test\"{more}}}"));
        assert_eq!(response.status, 200, "{}", text(&response));
        let (consumer, token) = created(&response);
        (consumer["id"].clone(), token)
    }

    /// What a consumer listener says of a token, asked without an operation.
    fn accepts(&self, token: &str) -> bool {
        let value = bearer(token);
        auth::authenticate(
            &*self.state.secrets,
            Role::Consumer,
            Some(value.as_bytes()),
            self.state.clock.now_ms(),
        )
        .is_ok()
    }
}

/// The members of an object, each a string or null (the text "null"); no other kind.
fn members(value: &Value, names: &[&str]) -> BTreeMap<String, String> {
    let Value::Object(object) = value else {
        panic!("an object");
    };
    assert!(object.unknown(names).is_none(), "a member outside the schema");
    names
        .iter()
        .map(|name| {
            let text = match object.get(name).expect("a required member") {
                Value::String(text) => String::from_utf8(text.as_bytes().to_vec()).unwrap(),
                Value::Null => "null".to_owned(),
                _ => panic!("{name} is neither a string nor null"),
            };
            ((*name).to_owned(), text)
        })
        .collect()
}

const CONSUMER_FIELDS: &[&str] = &["id", "name", "created_at", "expires_at", "revoked_at"];

fn body_of(response: &Response) -> Object {
    let Some(Value::Object(object)) = json::parse(response.body.as_bytes()) else {
        panic!("not an object: {}", text(response));
    };
    object
}

fn created(response: &Response) -> (BTreeMap<String, String>, String) {
    let body = body_of(response);
    assert!(body.unknown(&["consumer", "token"]).is_none(), "{}", text(response));
    let consumer = members(body.get("consumer").unwrap(), CONSUMER_FIELDS);
    let Some(Value::String(token)) = body.get("token") else {
        panic!("a token");
    };
    (consumer, String::from_utf8(token.as_bytes().to_vec()).unwrap())
}

fn listed(fixture: &Fixture) -> Vec<BTreeMap<String, String>> {
    let response = fixture.admin("GET", LIST, "");
    assert_eq!(response.status, 200);
    let body = body_of(&response);
    assert!(body.unknown(&["consumers"]).is_none());
    let Some(Value::Array(items)) = body.get("consumers") else {
        panic!("{}", text(&response));
    };
    items.iter().map(|item| members(item, CONSUMER_FIELDS)).collect()
}

/// The status, the code and the message of an error answer, whose shape is checked.
fn refused(response: &Response) -> (u16, String, String) {
    let body = body_of(response);
    let value = Value::Object(body);
    let error = members(&value, &["code", "message", "request_id"]);
    assert_eq!(error["request_id"], "req_1");
    (response.status, error["code"].clone(), error["message"].clone())
}

fn code(response: &Response) -> (u16, String) {
    let (status, code, _) = refused(response);
    (status, code)
}

fn is(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

#[test]
fn healthz_is_ok_sealed_or_not() {
    let fixture = fixture();
    let sealed = empty();
    for api in [CONSUMER, ADMIN] {
        for state in [&sealed, &fixture.state] {
            let response = send(state, api, "GET", "/healthz", None, "");
            assert_eq!(response.status, 200);
            assert_eq!(text(&response), "{\"status\":\"ok\"}");
        }
        assert_eq!(code(&send(&sealed, api, "GET", "/readyz", None, "")), is(503, "sealed"));
        assert_eq!(code(&send(&sealed, api, "POST", "/readyz", None, "")), is(503, "sealed"));
        let ready = send(&fixture.state, api, "GET", "/readyz", None, "");
        assert_eq!((ready.status, text(&ready).as_str()), (200, "{\"status\":\"ready\"}"));
    }
}

#[test]
fn the_version_is_answered_sealed_or_not_without_a_token() {
    let fixture = fixture();
    let sealed = empty();
    let expected = "{\"version\":\"1.2.3-abc1234\",\"commit\":\"abc1234\",\
        \"build_time\":\"2030-01-01T12:00:00Z\"}";
    for api in [CONSUMER, ADMIN] {
        for state in [&sealed, &fixture.state] {
            let response = send(state, api, "GET", "/version", None, "");
            assert_eq!((response.status, text(&response).as_str()), (200, expected));
        }
    }
}

#[test]
fn the_refusals_come_in_their_order() {
    let sealed = empty();
    // 404 before sealed, sealed before the method, the token and the body.
    assert_eq!(code(&send(&sealed, CONSUMER, "GET", LIST, None, "")), is(404, "not_found"));
    for (method, path) in [("GET", LIST), ("PUT", LIST), ("POST", LIST), ("POST", REVOKE)] {
        assert_eq!(code(&send(&sealed, ADMIN, method, path, None, "junk")), is(503, "sealed"));
    }
    let fixture = fixture();
    let wrong = send(&fixture.state, ADMIN, "PUT", LIST, None, "junk");
    assert_eq!(code(&wrong), is(405, "method_not_allowed"));
    assert_eq!(wrong.allow.as_deref(), Some("GET, POST"));
    let wrong = send(&fixture.state, ADMIN, "GET", REVOKE, None, "");
    assert_eq!(wrong.allow.as_deref(), Some("POST"));
    let wrong = send(&fixture.state, CONSUMER, "POST", "/healthz", None, "");
    assert_eq!(wrong.allow.as_deref(), Some("GET"));
    let none = send(&fixture.state, ADMIN, "POST", LIST, None, "junk");
    assert_eq!(code(&none), is(401, "unauthorized"));
    assert_eq!(code(&fixture.create("junk")), is(400, "bad_request"));
    assert_eq!(code(&send(&fixture.state, ADMIN, "GET", "/", None, "")), is(404, "not_found"));
}

/// What a request with `authorization` gets on an operation of the admin listener.
fn admin_refusal(fixture: &Fixture, authorization: Option<&str>) -> String {
    let response = send(&fixture.state, ADMIN, "GET", LIST, authorization, "");
    assert_eq!(code(&response), is(401, "unauthorized"), "{authorization:?}");
    text(&response)
}

/// The same on the consumer listener, with a route for the test that needs no body.
fn consumer_refusal(fixture: &Fixture, authorization: Option<&str>) -> String {
    let api = Api { role: Role::Consumer, routes: &[LIST_CONSUMERS] };
    let response = send(&fixture.state, api, "GET", LIST, authorization, "");
    assert_eq!(code(&response), is(401, "unauthorized"), "{authorization:?}");
    text(&response)
}

#[test]
fn every_bad_token_gets_the_same_answer_on_both_listeners() {
    let fixture = fixture();
    let (id, revoked) = fixture.consumer("revoked", "");
    let revocation = format!("{{\"id\":\"{id}\",\"reason\":\"a test\"}}");
    assert_eq!(fixture.admin("POST", REVOKE, &revocation).status, 200);
    let (_, expired) = fixture.consumer("expired", ",\"expires_at\":\"2030-01-01T12:00:01Z\"");
    let (_, good) = fixture.consumer("good", "");
    fixture.state.clock.set(NOW + 1000);
    assert!(fixture.accepts(&good));

    let spaced = format!("Bearer  {}", fixture.admin);
    let other_scheme = format!("Basic {}", fixture.admin);
    let bare = fixture.admin.clone();
    let unknown = bearer(&token(Role::Admin));
    let longer = bearer(&format!("{}0", fixture.admin));
    let of_consumer = bearer(&good);
    let admin_cases: &[Option<&str>] = &[
        None,
        Some(""),
        Some("Bearer"),
        Some("Bearer "),
        Some("Bearer exo_a_"),
        Some(&spaced),
        Some(&other_scheme),
        Some(&bare),
        Some(&unknown),
        Some(&longer),
        Some(&of_consumer),
    ];
    let mut answers: Vec<String> =
        admin_cases.iter().map(|case| admin_refusal(&fixture, *case)).collect();

    let unknown = bearer(&token(Role::Consumer));
    let of_admin = bearer(&fixture.admin);
    let revoked = bearer(&revoked);
    let expired = bearer(&expired);
    for case in [None, Some(&unknown), Some(&of_admin), Some(&revoked), Some(&expired)] {
        answers.push(consumer_refusal(&fixture, case.map(|value| value.as_str())));
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");

    // The scheme is taken in any case.
    let lower = format!("bearer {}", fixture.admin);
    assert_eq!(send(&fixture.state, ADMIN, "GET", LIST, Some(&lower), "").status, 200);
}

#[test]
fn a_token_stops_at_its_revocation_and_at_its_expiry() {
    let fixture = fixture();
    let (id, token) = fixture.consumer("agent", "");
    assert!(fixture.accepts(&token));
    let revocation = format!("{{\"id\":\"{id}\",\"reason\":\"a test\"}}");
    assert_eq!(text(&fixture.admin("POST", REVOKE, &revocation)), "{\"revoked\":true}");
    assert!(!fixture.accepts(&token));
    assert_eq!(listed(&fixture)[0]["revoked_at"], "2030-01-01T12:00:00Z");
    fixture.state.clock.set(NOW + 60_000);
    let again = fixture.admin("POST", REVOKE, &revocation);
    assert_eq!((again.status, text(&again).as_str()), (200, "{\"revoked\":true}"));
    assert_eq!(listed(&fixture)[0]["revoked_at"], "2030-01-01T12:00:00Z");

    fixture.state.clock.set(NOW);
    let (_, token) = fixture.consumer("short", ",\"expires_at\":\"2030-01-01T12:00:05.9Z\"");
    fixture.state.clock.set(NOW + 4999);
    assert!(fixture.accepts(&token));
    fixture.state.clock.set(NOW + 5000);
    assert!(!fixture.accepts(&token));
}

#[test]
fn consumers_are_listed_in_the_shape_of_the_contract() {
    let fixture = fixture();
    assert!(listed(&fixture).is_empty());
    let response = fixture.create(
        "{\"name\":\"one\",\"reason\":\"a test\",\"expires_at\":\"2030-02-01T00:00:00Z\"}",
    );
    let (one, first) = created(&response);
    assert_eq!(one["name"], "one");
    assert_eq!(one["created_at"], "2030-01-01T12:00:00Z");
    assert_eq!(one["expires_at"], "2030-02-01T00:00:00Z");
    assert_eq!(one["revoked_at"], "null");
    assert!(one["id"].starts_with("con_") && one["id"].len() == 36, "{}", one["id"]);
    let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    assert!(first.starts_with("exo_c_") && first.len() == 70, "{}", first.len());
    assert!(first.bytes().skip(6).all(hex));
    let (_, second) = fixture.consumer("two", "");
    assert!(first != second);
    let all = listed(&fixture);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0], one);
    assert_eq!(all[1]["name"], "two");
    assert_eq!(all[1]["expires_at"], "null");
    let listing = text(&fixture.admin("GET", LIST, ""));
    assert!(!listing.contains("exo_"), "{listing}");
}

#[test]
fn a_body_that_is_not_what_the_contract_says_is_refused() {
    let fixture = fixture();
    let long_name = format!("{{\"name\":\"{}\",\"reason\":\"r\"}}", "a".repeat(64));
    let long_reason = format!("{{\"name\":\"a\",\"reason\":\"{}\"}}", "é".repeat(501));
    // The path, the body, the code and a text that the message holds.
    let cases: &[(&str, &str, &str, &str)] = &[
        (LIST, "", "bad_request", "JSON object"),
        (LIST, "[]", "bad_request", "JSON object"),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\"} x", "bad_request", "JSON object"),
        (LIST, "{\"name\":\"a\",\"name\":\"a\",\"reason\":\"r\"}", "bad_request", "JSON object"),
        (LIST, "{\"name\":\"a\"}", "reason_required", "reason"),
        (LIST, "{\"name\":\"a\",\"reason\":\"\"}", "reason_required", "reason"),
        (LIST, "{\"name\":\"a\",\"reason\":\" \\n\\t \"}", "reason_required", "reason"),
        (LIST, "{\"name\":\"a\",\"reason\":7}", "bad_request", "\"reason\""),
        (LIST, &long_reason, "bad_request", "\"reason\""),
        (LIST, "{\"reason\":\"r\"}", "bad_request", "\"name\""),
        (LIST, "{\"name\":null,\"reason\":\"r\"}", "bad_request", "\"name\""),
        (LIST, "{\"name\":\"\",\"reason\":\"r\"}", "bad_request", "\"name\""),
        (LIST, "{\"name\":\"-a\",\"reason\":\"r\"}", "bad_request", "\"name\""),
        (LIST, "{\"name\":\"Secret\",\"reason\":\"r\"}", "bad_request", "\"name\""),
        (LIST, &long_name, "bad_request", "\"name\""),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\",\"extra\":1}", "bad_request", "\"extra\""),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\",\"Secret\":1}", "bad_request", "does not name"),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\",\"expires_at\":null}", "bad_request", "\"expires_at\""),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\",\"expires_at\":\"Secret\"}", "bad_request", "\"expires_at\""),
        (LIST, "{\"name\":\"a\",\"reason\":\"r\",\"expires_at\":\"2030-01-01T12:00:00Z\"}", "bad_request", "future"),
        (REVOKE, "{\"id\":\"con_x\"}", "reason_required", "reason"),
        (REVOKE, "{\"reason\":\"r\"}", "bad_request", "\"id\""),
        (REVOKE, "{\"id\":\"Secret/\",\"reason\":\"r\"}", "bad_request", "\"id\""),
        (REVOKE, "{\"id\":1,\"reason\":\"r\"}", "bad_request", "\"id\""),
        (REVOKE, "{\"id\":\"con_x\",\"reason\":\"r\",\"name\":\"a\"}", "bad_request", "\"name\""),
    ];
    for (path, body, expected, named) in cases.iter() {
        let (status, code, message) = refused(&fixture.admin("POST", path, body));
        assert_eq!((status, code.as_str()), (400, *expected), "{body}");
        assert!(message.contains(named), "{body}: {message}");
        assert!(!message.contains("Secret"), "{body}: {message}");
    }
    assert!(listed(&fixture).is_empty());
}

#[test]
fn a_taken_name_and_an_unknown_id_are_told() {
    let fixture = fixture();
    fixture.consumer("agent", "");
    let again = fixture.create("{\"name\":\"agent\",\"reason\":\"a test\"}");
    assert_eq!(code(&again), is(409, "name_taken"));
    assert_eq!(listed(&fixture).len(), 1);
    let unknown = fixture.admin("POST", REVOKE, "{\"id\":\"con_none\",\"reason\":\"r\"}");
    assert_eq!(code(&unknown), is(404, "consumer_not_found"));
}

#[test]
fn no_token_is_in_the_secret_database_files() {
    static FILES: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::var("TEST_TMPDIR").map_or_else(
        |_| std::env::temp_dir(),
        std::path::PathBuf::from,
    );
    let number = FILES.fetch_add(1, Ordering::SeqCst);
    let file = directory.join(format!("tokens-{}-{number}.db", std::process::id()));
    let fixture = fixture_on(Arc::new(SqliteSecretStore::open(&file).unwrap()));
    let (_, token) = fixture.consumer("agent", "");
    let mut wal = file.clone().into_os_string();
    wal.push("-wal");
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.extend(std::fs::read(&wal).unwrap());
    let holds = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    // The files are the ones written: the name is in them.
    assert!(holds(b"agent"));
    assert!(holds(&envelope::sha256(token.as_bytes()).ok().unwrap()));
    for secret in [&token, &fixture.admin] {
        assert!(!holds(secret.as_bytes()));
        // Nor the random part without its prefix, as text or as bytes.
        assert!(!holds(&secret.as_bytes()[6..]));
        let raw: Vec<u8> = (6..secret.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&secret[at..at + 2], 16).unwrap())
            .collect();
        assert!(!holds(&raw));
    }
}
