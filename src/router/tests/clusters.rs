//! The clusters: import, list, delete and the context of a consumer, against a local server in
//! the place of the API server.

pub(super) mod fake;

use super::*;
use crate::audit::Entry;
use crate::clusters::Limits;
use fake::{Fake, Reply, SHORT_TOKEN, token_answer};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use storage::{
    AuditEntry, AuditFilter, AuditPage, AuditRecord, Cluster, Consumer, Error, GithubApp, Identity,
    KvFound, KvPage, KvValue, Outcome, Rewrapped, SealData, Sealed, WrappedKey, WriteError,
};
use tls_testing::issued;

const CLUSTERS: &str = "/v1/admin/clusters";
const DELETE: &str = "/v1/admin/clusters/delete";

/// The credential of the master kubeconfigs. No answer and no record holds it.
const MASTER_TOKEN: &str = "master.token.of-the-cluster";

pub(super) const PAIRS: &str = "[{\"namespace\":\"apps\",\"service_account\":\"reader\"},\
                     {\"namespace\":\"web.apps\",\"service_account\":\"log-reader\"}]";

pub fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(5),
        default_ttl: Duration::from_secs(600),
        max_ttl: Duration::from_secs(3600),
        recreate: true,
        deletion: RwLock::new(()),
    }
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = 0u32;
        for at in 0..3 {
            word = word << 8 | u32::from(*chunk.get(at).unwrap_or(&0));
        }
        for at in 0..4 {
            if at <= chunk.len() {
                out.push(char::from(ABC[(word >> (18 - 6 * at)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A master kubeconfig. `cluster` and `user` are lines of those two mappings.
fn kubeconfig_of(cluster: &str, user: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n{cluster}\
         users:\n- name: u\n  user:\n{user}\
         contexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\n"
    )
}

fn cluster_lines(server: &str, ca: &[u8]) -> String {
    format!("    server: {server}\n    certificate-authority-data: {}\n", base64(ca))
}

fn token_lines() -> String {
    format!("    token: {MASTER_TOKEN}\n")
}

/// With the token.
pub(super) fn kubeconfig(fake: &Fake) -> String {
    kubeconfig_of(&cluster_lines(&fake.url, &fake.ca), &token_lines())
}

fn quoted(text: &str) -> String {
    let mut out = Buffer::new();
    json::push_string(&mut out, text);
    String::from_utf8(out.as_bytes().to_vec()).unwrap()
}

fn import_body(name: &str, kubeconfig: &str, allowed: &str) -> String {
    let quoted = quoted(kubeconfig);
    format!(
        "{{\"name\":\"{name}\",\"kubeconfig\":{quoted},\"allowed\":{allowed},\
         \"reason\":\"a test\"}}"
    )
}

/// The server of the test that walks every route.
fn shared() -> &'static Fake {
    static SHARED: OnceLock<Fake> = OnceLock::new();
    SHARED.get_or_init(Fake::start)
}

pub fn import_that_works() -> String {
    import_body("new", &kubeconfig(shared()), PAIRS)
}

pub fn delete_that_works() -> String {
    "{\"name\":\"kept\",\"reason\":\"r\"}".to_owned()
}

pub fn context_that_works() -> String {
    context_body("kept", "apps", "reader", "")
}

fn context_body(cluster: &str, namespace: &str, account: &str, more: &str) -> String {
    format!(
        "{{\"cluster\":\"{cluster}\",\"namespace\":\"{namespace}\",\
         \"service_account\":\"{account}\",\"reason\":\"a test\"{more}}}"
    )
}

/// Puts the cluster `kept` in the store, past the router: its records go to a log of its own.
pub fn store_one(fixture: &Fixture) -> Cluster {
    let body = import_body("kept", &kubeconfig(shared()), PAIRS);
    let Some(Value::Object(body)) = json::parse(body.as_bytes()) else { panic!("an object") };
    let audit = MemoryAuditStore::new();
    let client = "[::1]:5".parse().unwrap();
    let mut entry = Entry::new(&audit, NOW, "req_0", client, "importCluster", None);
    assert!(crate::clusters::import(&fixture.state, &mut entry, &body).is_ok());
    fixture.state.secrets.cluster("kept").unwrap().0
}

/// A fixture and its audit log.
fn clusters_fixture() -> (Fixture, Arc<MemoryAuditStore>) {
    let audit = Arc::new(MemoryAuditStore::new());
    (fixture_with(Arc::new(MemorySecretStore::new()), audit.clone()), audit)
}

/// Newest first.
fn records(audit: &MemoryAuditStore) -> Vec<AuditRecord> {
    let page = audit.search(&AuditFilter::default(), None, 1000).unwrap();
    page.records.into_iter().map(|entry| entry.record).collect()
}

pub(super) fn import(fixture: &Fixture, name: &str, kubeconfig: &str) -> Response {
    fixture.admin("POST", CLUSTERS, &import_body(name, kubeconfig, PAIRS))
}

fn listing(fixture: &Fixture) -> String {
    let response = fixture.admin("GET", CLUSTERS, "");
    assert_eq!(response.status, 200);
    text(&response)
}

fn shape_of(name: &str, server: &str) -> String {
    format!(
        "{{\"name\":\"{name}\",\"server\":\"{server}\",\"allowed\":{PAIRS},\
         \"created_at\":\"2030-01-01T12:00:00Z\"}}"
    )
}

#[test]
fn a_cluster_is_imported_listed_and_deleted() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    assert_eq!(listing(&fixture), "{\"clusters\":[]}");

    let response = import(&fixture, "one", &kubeconfig(&fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    assert_eq!(text(&response), shape_of("one", &fake.url));
    let seen = fake.seen();
    assert_eq!(seen.len(), 1);
    let line = "POST /api/v1/namespaces/apps/serviceaccounts/reader/token HTTP/1.1\r\n";
    assert!(seen[0].head.starts_with(line), "{}", seen[0].head);
    let authorization = format!("\r\nAuthorization: Bearer {MASTER_TOKEN}\r\n");
    assert!(seen[0].head.contains(&authorization), "{}", seen[0].head);
    assert!(seen[0].head.contains("\r\nContent-Type: application/json\r\n"));
    assert_eq!(
        seen[0].body,
        "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenRequest\",\
         \"spec\":{\"expirationSeconds\":600}}"
    );

    let record = records(&audit).remove(0);
    assert_eq!((record.operation.as_str(), record.outcome), ("importCluster", Outcome::Ok));
    assert_eq!(record.cluster.as_deref(), Some("one"));
    assert_eq!(record.namespace.as_deref(), Some("apps"));
    assert_eq!(record.service_account.as_deref(), Some("reader"));
    assert_eq!(record.reason.as_deref(), Some("a test"));
    // The token of the proof is not given out.
    assert_eq!((record.expires_ms, record.token_fingerprint), (None, None));

    let listed = listing(&fixture);
    assert_eq!(listed, format!("{{\"clusters\":[{}]}}", shape_of("one", &fake.url)));
    assert_eq!(records(&audit)[0].operation, "listClusters");

    // A taken name costs no call.
    let again = import(&fixture, "one", &kubeconfig(&fake));
    assert_eq!(code(&again), is(409, "name_taken"));
    assert_eq!(fake.seen().len(), 1);

    let delete = "{\"name\":\"one\",\"reason\":\"a test\"}";
    let deleted = fixture.admin("POST", DELETE, delete);
    assert_eq!((deleted.status, text(&deleted).as_str()), (200, "{\"deleted\":true}"));
    assert_eq!(listing(&fixture), "{\"clusters\":[]}");
    assert_eq!(code(&fixture.admin("POST", DELETE, delete)), is(404, "cluster_not_found"));
    let record = records(&audit).remove(0);
    assert_eq!(record.error_code.as_deref(), Some("cluster_not_found"));
    assert_eq!(record.cluster.as_deref(), Some("one"));

    for record in records(&audit) {
        let record = format!("{record:?}");
        assert!(!record.contains(MASTER_TOKEN) && !record.contains(SHORT_TOKEN), "{record}");
    }
}

#[test]
fn a_client_certificate_is_shown_to_its_cluster() {
    let (fixture, _) = clusters_fixture();
    let fake = Fake::start();
    fake.ask_for_certificate();
    let identity = issued(&fake.clients, "the-admin", "DNS:client.invalid");
    let user = format!(
        "    client-certificate-data: {}\n    client-key-data: {}\n",
        base64(&std::fs::read(&identity.certificate).unwrap()),
        base64(&std::fs::read(&identity.key).unwrap())
    );
    let config = kubeconfig_of(&cluster_lines(&fake.url, &fake.ca), &user);
    let response = import(&fixture, "one", &config);
    assert_eq!(response.status, 200, "{}", text(&response));
    let seen = fake.seen();
    assert_eq!(seen[0].client.as_deref(), Some("the-admin"));
    assert!(!seen[0].head.contains("Authorization"), "{}", seen[0].head);
    for answer in [text(&response), listing(&fixture)] {
        assert!(!answer.contains("BEGIN") && !answer.contains(&base64(b"-----BEGIN")), "{answer}");
    }
}

#[test]
fn a_kubeconfig_that_is_not_accepted_is_refused_and_nothing_is_stored() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    let good = cluster_lines(&fake.url, &fake.ca);
    let plain = cluster_lines(&fake.url.replace("https://", "http://"), &fake.ca);
    let unchecked = format!("{good}    insecure-skip-tls-verify: true\n");
    let without_ca = format!("    server: {}\n", fake.url);
    let token = token_lines();
    // The kubeconfig and what the message says of it.
    let cases = [
        (kubeconfig_of(&good, "    exec:\n      command: SECRET\n"), "exec"),
        (kubeconfig_of(&good, "    auth-provider:\n      name: SECRET\n"), "auth-provider"),
        (kubeconfig_of(&good, "    username: SECRET\n    password: SECRET\n"), "password"),
        (kubeconfig_of(&unchecked, &token), "insecure-skip-tls-verify"),
        (kubeconfig_of(&plain, &token), "https"),
        (kubeconfig_of(&without_ca, &token), "certificate-authority-data"),
        (kubeconfig_of(&good, "    tokenFile: /SECRET\n"), "file paths"),
        ("SECRET".to_owned(), "kubeconfig"),
    ];
    for (config, rule) in cases.iter() {
        let (status, code, message) = refused(&import(&fixture, "one", config));
        assert_eq!((status, code.as_str()), (422, "kubeconfig_refused"), "{rule}: {message}");
        assert!(message.contains(rule), "{rule}: {message}");
        assert!(!message.contains("SECRET") && !message.contains(MASTER_TOKEN), "{message}");
        let record = records(&audit).remove(0);
        assert_eq!(record.outcome, Outcome::Refused);
        assert_eq!(record.error_code.as_deref(), Some("kubeconfig_refused"));
    }
    assert!(fake.seen().is_empty());
    assert!(fixture.state.secrets.clusters().unwrap().is_empty());
}

#[test]
fn a_cluster_that_gives_no_token_is_not_stored() {
    let (mut fixture, audit) = clusters_fixture();
    fixture.state.kube.timeout = Duration::from_secs(2);
    let fake = Fake::start();
    let elsewhere = Fake::start();
    let answered = |status| Reply::Answer(status, "{\"message\":\"SECRET\"}".to_owned());
    let redirect = Reply::Raw(format!(
        "HTTP/1.1 307 Away\r\nLocation: {}/SECRET\r\nContent-Length: 0\r\n\r\n",
        elsewhere.url
    ));
    let cut = Reply::Raw("HTTP/1.1 201 Created\r\nContent-Length: 500\r\n\r\n{".to_owned());
    let without_expiry =
        Reply::Answer(201, format!("{{\"status\":{{\"token\":\"{SHORT_TOKEN}\"}}}}"));
    let cases = [
        (answered(401), 422, "pair_check_failed"),
        (answered(403), 422, "pair_check_failed"),
        (answered(404), 422, "pair_check_failed"),
        (answered(422), 422, "pair_check_failed"),
        (answered(429), 503, "upstream_error"),
        (answered(500), 503, "upstream_error"),
        (redirect, 503, "upstream_error"),
        (cut, 503, "upstream_error"),
        (without_expiry, 503, "upstream_error"),
        (Reply::Answer(201, "SECRET".to_owned()), 503, "upstream_error"),
        (token_answer("SECRET"), 503, "upstream_error"),
        // Not in the future: at the time of the request, and before it.
        (token_answer("2030-01-01T12:00:00Z"), 503, "upstream_error"),
        (token_answer("2029-12-31T23:59:59Z"), 503, "upstream_error"),
        (Reply::Silent(Duration::from_secs(8)), 503, "upstream_error"),
    ];
    for (at, (reply, status, expected)) in cases.into_iter().enumerate() {
        fake.reply(reply);
        let (got, code, message) = refused(&import(&fixture, "one", &kubeconfig(&fake)));
        assert_eq!((got, code.as_str()), (status, expected), "case {at}: {message}");
        assert!(!message.contains("SECRET"), "{message}");
        assert_eq!(records(&audit)[0].error_code.as_deref(), Some(expected), "case {at}");
        assert_eq!(fake.seen().len(), at + 1, "case {at}");
    }
    assert!(elsewhere.seen().is_empty());

    // A server whose certificate is of another authority gets no request.
    let other = Fake::start();
    other.change_authority();
    let response = import(&fixture, "one", &kubeconfig(&other));
    assert_eq!(code(&response), is(503, "upstream_error"));
    assert!(other.seen().is_empty());
    assert!(fixture.state.secrets.clusters().unwrap().is_empty());
}

#[test]
fn a_body_of_an_import_that_is_not_the_contracts_costs_no_call() {
    let (fixture, _) = clusters_fixture();
    let fake = Fake::start();
    let config = kubeconfig(&fake);
    let pair = |namespace: &str, account: &str| {
        format!("[{{\"namespace\":\"{namespace}\",\"service_account\":\"{account}\"}}]")
    };
    let long = "a".repeat(254);
    let mut cases = vec![
        import_body("One", &config, PAIRS),
        import_body("one", &config, "[]"),
        import_body("one", &config, "{}"),
        import_body("one", &config, "[\"apps\"]"),
        import_body("one", &config, "[{\"namespace\":\"apps\"}]"),
        import_body("one", &config, "[{\"namespace\":\"a\",\"service_account\":\"b\",\"c\":1}]"),
        "{\"name\":\"one\",\"reason\":\"r\"}".to_owned(),
    ];
    for bad in ["", ".", "..", "a/b", "A", "-a", "a-", ".a", "a.", "a%2e", "a b", long.as_str()] {
        cases.push(import_body("one", &config, &pair(bad, "reader")));
        cases.push(import_body("one", &config, &pair("apps", bad)));
    }
    for body in cases.iter() {
        assert_eq!(code(&fixture.admin("POST", CLUSTERS, body)), is(400, "bad_request"), "{body}");
    }
    assert!(fake.seen().is_empty());
    // The longest name is one.
    let longest = pair(&"a".repeat(253), "a-b.c");
    let response = fixture.admin("POST", CLUSTERS, &import_body("one", &config, &longest));
    assert_eq!(response.status, 200, "{}", text(&response));
}

const CONTEXT: &str = "/v1/kube/context";

/// A fixture with the cluster `one` of `fake`, and the id and the token of a consumer.
fn with_cluster(fake: &Fake) -> (Fixture, Arc<MemoryAuditStore>, String, String) {
    let (fixture, audit) = clusters_fixture();
    let response = import(&fixture, "one", &kubeconfig(fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    let (id, token) = fixture.consumer("agent", "");
    (fixture, audit, id, token)
}

fn ask(fixture: &Fixture, token: &str, body: &str) -> Response {
    send(&fixture.state, CONSUMER, "POST", CONTEXT, Some(&bearer(token)), body)
}

/// The answer of a context, whose shape is checked.
fn context_of(response: &Response) -> BTreeMap<String, String> {
    assert_eq!(response.status, 200, "{}", text(response));
    let names = &["kubeconfig", "expires_at", "cluster", "namespace", "service_account"];
    members(&Value::Object(body_of(response)), names)
}

/// The server, the CA and the token of an issued kubeconfig, read strictly.
fn opened(issued: &str) -> (String, Vec<u8>, Vec<u8>) {
    let master = kubeconfig::read(issued, issued.len()).ok().expect("a kubeconfig");
    let kubeconfig::Credential::Token(token) = master.credential else {
        panic!("a token");
    };
    (master.server, master.ca_pem, token.as_bytes().to_vec())
}

#[test]
fn a_consumer_gets_a_kubeconfig_with_a_short_token() {
    let fake = Fake::start();
    let (fixture, audit, id, token) = with_cluster(&fake);
    let response = ask(&fixture, &token, &context_body("one", "apps", "reader", ""));
    let answer = context_of(&response);
    assert_eq!(answer["expires_at"], "2030-01-01T12:10:00Z");
    assert_eq!(answer["cluster"], "one");
    assert_eq!(answer["namespace"], "apps");
    assert_eq!(answer["service_account"], "reader");
    let issued = &answer["kubeconfig"];
    let (server, ca, short) = opened(issued);
    assert_eq!(server, fake.url);
    assert_eq!(ca, fake.ca);
    assert_eq!(short, SHORT_TOKEN.as_bytes().to_vec());
    assert!(issued.contains("namespace: \"apps\""), "{issued}");
    assert!(!text(&response).contains(MASTER_TOKEN));

    let seen = fake.seen();
    let line = "POST /api/v1/namespaces/apps/serviceaccounts/reader/token HTTP/1.1\r\n";
    assert!(seen[1].head.starts_with(line), "{}", seen[1].head);
    assert!(seen[1].body.contains("\"expirationSeconds\":600}"), "{}", seen[1].body);

    let record = records(&audit).remove(0);
    assert_eq!((record.operation.as_str(), record.outcome), ("issueKubeContext", Outcome::Ok));
    assert_eq!(record.consumer_id.as_deref(), Some(id.as_str()));
    assert_eq!(record.consumer_name.as_deref(), Some("agent"));
    assert_eq!(record.cluster.as_deref(), Some("one"));
    assert_eq!(record.namespace.as_deref(), Some("apps"));
    assert_eq!(record.service_account.as_deref(), Some("reader"));
    assert_eq!(record.expires_ms, Some(NOW + 600_000));
    let fingerprint = crate::audit::fingerprint(SHORT_TOKEN.as_bytes()).ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
    assert!(!format!("{record:?}").contains(SHORT_TOKEN));

    // A length that is asked for goes to the cluster, and the cluster's answer is the truth.
    fake.reply(token_answer("2030-01-01T12:05:00.5Z"));
    for (asked, more) in [(900, ",\"ttl_seconds\":900"), (3600, ",\"ttl_seconds\":3600")] {
        let body = context_body("one", "web.apps", "log-reader", more);
        let answer = context_of(&ask(&fixture, &token, &body));
        assert_eq!(answer["expires_at"], "2030-01-01T12:05:00Z");
        let sent = fake.seen().pop().unwrap();
        let wanted = format!("\"expirationSeconds\":{asked}}}");
        assert!(sent.body.contains(&wanted), "{}", sent.body);
        assert!(sent.head.contains("/namespaces/web.apps/serviceaccounts/log-reader/token"));
        assert_eq!(records(&audit)[0].expires_ms, Some(NOW + 300_000));
    }
}

#[test]
fn what_is_not_allowed_never_reaches_the_cluster() {
    let fake = Fake::start();
    let (fixture, audit, _, token) = with_cluster(&fake);
    let good = |more: &str| context_body("one", "apps", "reader", more);
    let cases = [
        (context_body("one", "apps", "log-reader", ""), 403, "pair_not_allowed"),
        (context_body("one", "web.apps", "reader", ""), 403, "pair_not_allowed"),
        (context_body("one", "default", "default", ""), 403, "pair_not_allowed"),
        (context_body("two", "apps", "reader", ""), 404, "cluster_not_found"),
        (context_body("One", "apps", "reader", ""), 400, "bad_request"),
        (context_body("one", "..", "reader", ""), 400, "bad_request"),
        (context_body("one", "apps", "a/token", ""), 400, "bad_request"),
        (good(",\"ttl_seconds\":599"), 400, "ttl_out_of_range"),
        (good(",\"ttl_seconds\":3601"), 400, "ttl_out_of_range"),
        (good(",\"ttl_seconds\":-600"), 400, "ttl_out_of_range"),
        (good(",\"ttl_seconds\":99999999999999999999999"), 400, "ttl_out_of_range"),
        (good(",\"ttl_seconds\":900.5"), 400, "bad_request"),
        (good(",\"ttl_seconds\":\"900\""), 400, "bad_request"),
        (good(",\"ttl_seconds\":null"), 400, "bad_request"),
        (good(",\"server\":\"x\""), 400, "bad_request"),
        ("{\"cluster\":\"one\"}".to_owned(), 400, "reason_required"),
    ];
    for (body, status, expected) in cases.iter() {
        assert_eq!(code(&ask(&fixture, &token, body)), is(*status, expected), "{body}");
        let record = records(&audit).remove(0);
        assert_eq!((record.outcome, record.expires_ms), (Outcome::Refused, None), "{body}");
        assert_eq!(record.error_code.as_deref(), Some(*expected), "{body}");
        assert_eq!(record.token_fingerprint, None, "{body}");
    }
    // The admin token is not one of a consumer.
    let response = ask(&fixture, &fixture.admin, &good(""));
    assert_eq!(code(&response), is(401, "unauthorized"));
    fixture.state.seal.seal();
    assert_eq!(code(&ask(&fixture, &token, &good(""))), is(503, "sealed"));
    // The import's request and no other.
    assert_eq!(fake.seen().len(), 1);
}

#[test]
fn a_cluster_that_gives_no_token_gives_no_kubeconfig() {
    let fake = Fake::start();
    let elsewhere = Fake::start();
    let (mut fixture, audit, _, token) = with_cluster(&fake);
    fixture.state.kube.timeout = Duration::from_secs(2);
    let body = context_body("one", "apps", "reader", "");
    let redirect = Reply::Raw(format!(
        "HTTP/1.1 302 Away\r\nLocation: {}/SECRET\r\nContent-Length: 0\r\n\r\n",
        elsewhere.url
    ));
    // A token that no HTTP header takes does not get into a kubeconfig.
    let unusable = Reply::Answer(
        201,
        "{\"status\":{\"token\":\"SECRET token\",\
         \"expirationTimestamp\":\"2030-01-01T12:10:00Z\"}}"
            .to_owned(),
    );
    // What the record says of a token the answer held, read or not: its expiry and fingerprint.
    let made = |expiry: Option<&str>, token: &str| {
        let fingerprint = crate::audit::fingerprint(token.as_bytes()).ok().unwrap();
        (expiry.map(|at| crate::time::parse(at).unwrap()), Some(fingerprint))
    };
    let none = || (None, None);
    let without_expiry =
        Reply::Answer(201, format!("{{\"status\":{{\"token\":\"{SHORT_TOKEN}\"}}}}"));
    let mut replies = vec![
        (redirect, none()),
        (unusable, made(Some("2030-01-01T12:10:00Z"), "SECRET token")),
        (Reply::Silent(Duration::from_secs(8)), none()),
    ];
    for status in [401, 403, 404, 500] {
        replies.push((Reply::Answer(status, "{\"message\":\"SECRET\"}".to_owned()), none()));
    }
    replies.push((Reply::Answer(201, "{\"status\":{\"token\":\"SECRET\"".to_owned()), none()));
    replies.push((Reply::Answer(201, "{\"status\":{}}".to_owned()), none()));
    for past in ["2030-01-01T12:00:00Z", "2020-01-01T00:00:00Z"] {
        replies.push((token_answer(past), made(Some(past), SHORT_TOKEN)));
    }
    replies.push((token_answer("SECRET"), made(None, SHORT_TOKEN)));
    replies.push((without_expiry, made(None, SHORT_TOKEN)));
    let count = replies.len();
    for (at, (reply, kept)) in replies.into_iter().enumerate() {
        fake.reply(reply);
        let response = ask(&fixture, &token, &body);
        let (status, code, message) = refused(&response);
        assert_eq!((status, code.as_str()), (503, "upstream_error"), "case {at}: {message}");
        assert!(!message.contains("SECRET"), "{message}");
        let record = records(&audit).remove(0);
        assert_eq!(record.outcome, Outcome::Error, "case {at}");
        assert_eq!((record.expires_ms, record.token_fingerprint), kept, "case {at}");
        // The cluster was asked: the refusal is about its answer.
        assert_eq!(fake.seen().len(), at + 2, "case {at}");
    }
    assert_eq!(fake.seen().len(), count + 1);
    assert!(elsewhere.seen().is_empty());

    fake.reply(token_answer("2030-01-01T12:10:00Z"));
    fake.change_authority();
    assert_eq!(code(&ask(&fixture, &token, &body)), is(503, "upstream_error"));
    assert_eq!(fake.seen().len(), count + 1);
}

/// Someone who can write to the database file changes the clear columns of a cluster.
#[test]
fn a_changed_clear_column_changes_neither_the_server_nor_the_pairs() {
    let fake = Fake::start();
    let elsewhere = Fake::start();
    let (fixture, _, _, token) = with_cluster(&fake);
    let secrets = &fixture.state.secrets;
    let (mut cluster, sealed) = secrets.cluster("one").unwrap();
    cluster.server = elsewhere.url.clone();
    cluster.allowed = vec![storage::Pair {
        namespace: "kube-system".to_owned(),
        service_account: "admin".to_owned(),
    }];
    secrets.delete_cluster("one").unwrap();
    secrets.add_cluster(&cluster, &sealed).unwrap();
    // The listing shows what the columns say, so the change is there.
    assert!(listing(&fixture).contains(&elsewhere.url));

    let added = context_body("one", "kube-system", "admin", "");
    assert_eq!(code(&ask(&fixture, &token, &added)), is(403, "pair_not_allowed"));
    let answer = context_of(&ask(&fixture, &token, &context_body("one", "apps", "reader", "")));
    assert_eq!(opened(&answer["kubeconfig"]).0, fake.url);
    assert_eq!(fake.seen().len(), 2);
    assert!(elsewhere.seen().is_empty());
}

/// The value of one cluster under the name of another does not open.
#[test]
fn a_moved_value_is_not_used() {
    let fake = Fake::start();
    let (fixture, _, _, token) = with_cluster(&fake);
    let secrets = &fixture.state.secrets;
    let (mut cluster, sealed) = secrets.cluster("one").unwrap();
    cluster.name = "two".to_owned();
    secrets.add_cluster(&cluster, &sealed).unwrap();
    let body = context_body("two", "apps", "reader", "");
    assert_eq!(code(&ask(&fixture, &token, &body)), is(500, "internal"));
    assert_eq!(fake.seen().len(), 1);
}

#[test]
fn a_stored_cluster_works_after_a_rewrap_and_no_credential_is_in_the_file() {
    let file = std::env::var("TEST_TMPDIR")
        .map_or_else(|_| std::env::temp_dir(), std::path::PathBuf::from)
        .join(format!("clusters-{}.db", std::process::id()));
    let fixture = fixture_on(Arc::new(SqliteSecretStore::open(&file).unwrap()));
    let fake = Fake::start();
    assert_eq!(import(&fixture, "one", &kubeconfig(&fake)).status, 200);
    let (_, token) = fixture.consumer("agent", "");
    let shares = texts(&fixture.state.seal.begin_rewrap(3, 2).unwrap());
    let shares: Vec<&[u8]> = shares[..2].iter().map(|share| share.as_bytes()).collect();
    assert_eq!(fixture.state.seal.commit_rewrap(&shares).unwrap().rewrapped, 1);
    let answer = context_of(&ask(&fixture, &token, &context_body("one", "apps", "reader", "")));
    assert_eq!(opened(&answer["kubeconfig"]).0, fake.url);

    let mut wal = file.clone().into_os_string();
    wal.push("-wal");
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.extend(std::fs::read(&wal).unwrap());
    let holds = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    // The files are the ones written: the clear column is in them.
    assert!(holds(fake.url.as_bytes()));
    assert!(!holds(MASTER_TOKEN.as_bytes()) && !holds(SHORT_TOKEN.as_bytes()));
}

/// Waits for what another thread does.
fn until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "never {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Asks for a context whose cluster answers only after `during` has run.
fn context_across(fixture: &Fixture, fake: &Fake, token: &str, during: impl FnOnce()) -> (u16, String) {
    let release = Arc::new(AtomicBool::new(false));
    let answer = Box::new(token_answer("2030-01-01T12:10:00Z"));
    fake.reply(Reply::Held(release.clone(), answer));
    let asked = fake.seen().len();
    let body = context_body("one", "apps", "reader", "");
    thread::scope(|scope| {
        let asking = scope.spawn(|| code(&ask(fixture, token, &body)));
        until("asked", || fake.seen().len() > asked);
        fake.reply(token_answer("2030-01-01T12:10:00Z"));
        during();
        release.store(true, Ordering::SeqCst);
        asking.join().unwrap()
    })
}

/// The token was made by the cluster and nobody got it: the record of the refusal names it.
fn nothing_issued(audit: &MemoryAuditStore, expected: &str) {
    let all = records(audit);
    let record = all.iter().find(|record| record.operation == "issueKubeContext").unwrap();
    assert_eq!(record.error_code.as_deref(), Some(expected));
    assert_eq!(record.expires_ms, Some(NOW + 600_000));
    let fingerprint = crate::audit::fingerprint(SHORT_TOKEN.as_bytes()).ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
    let issued = all.iter().any(|record| {
        record.operation == "issueKubeContext" && record.outcome == Outcome::Ok
    });
    assert!(!issued);
}

const DELETE_ONE: &str = "{\"name\":\"one\",\"reason\":\"a test\"}";

#[test]
fn a_seal_during_the_call_gives_no_token() {
    let fake = Fake::start();
    let (mut fixture, audit, _, token) = with_cluster(&fake);
    fixture.state.kube.timeout = Duration::from_secs(30);
    let got = context_across(&fixture, &fake, &token, || {
        let sealed = fixture.admin("POST", "/v1/seal/seal", "{\"reason\":\"r\"}");
        assert_eq!(sealed.status, 200);
    });
    assert_eq!(got, is(503, "sealed"));
    nothing_issued(&audit, "sealed");
}

#[test]
fn a_delete_during_the_call_gives_no_token() {
    let fake = Fake::start();
    let (mut fixture, audit, _, token) = with_cluster(&fake);
    fixture.state.kube.timeout = Duration::from_secs(30);
    let got = context_across(&fixture, &fake, &token, || {
        assert_eq!(fixture.admin("POST", DELETE, DELETE_ONE).status, 200);
    });
    assert_eq!(got, is(404, "cluster_not_found"));
    nothing_issued(&audit, "cluster_not_found");
}

/// The same name is another cluster.
#[test]
fn a_new_import_during_the_call_gives_no_token() {
    let fake = Fake::start();
    let (mut fixture, audit, _, token) = with_cluster(&fake);
    fixture.state.kube.timeout = Duration::from_secs(30);
    let got = context_across(&fixture, &fake, &token, || {
        assert_eq!(fixture.admin("POST", DELETE, DELETE_ONE).status, 200);
        assert_eq!(import(&fixture, "one", &kubeconfig(&fake)).status, 200);
    });
    assert_eq!(got, is(404, "cluster_not_found"));
    nothing_issued(&audit, "cluster_not_found");
}

/// An audit log that can hold back or lose the record of a context.
#[derive(Default)]
struct Gate {
    log: MemoryAuditStore,
    held: AtomicBool,
    waiting: AtomicBool,
    loses_one: AtomicBool,
}

impl AuditStore for Gate {
    fn append(&self, record: &AuditRecord) -> Result<u64, Error> {
        if record.operation == "issueKubeContext" {
            if self.loses_one.swap(false, Ordering::SeqCst) {
                return Err(Error::Unavailable);
            }
            let end = Instant::now() + Duration::from_secs(20);
            while self.held.load(Ordering::SeqCst) && Instant::now() < end {
                self.waiting.store(true, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(10));
            }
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

fn gated(fake: &Fake) -> (Fixture, Arc<Gate>, String) {
    let gate = Arc::new(Gate::default());
    let fixture = fixture_with(Arc::new(MemorySecretStore::new()), gate.clone());
    assert_eq!(import(&fixture, "one", &kubeconfig(fake)).status, 200);
    let (_, token) = fixture.consumer("agent", "");
    (fixture, gate, token)
}

/// Neither a delete nor a seal answers while a context is being recorded.
#[test]
fn a_delete_and_a_seal_wait_for_the_record_of_a_context() {
    for (path, request) in [(DELETE, DELETE_ONE), ("/v1/seal/seal", "{\"reason\":\"r\"}")] {
        let fake = Fake::start();
        let (fixture, gate, token) = gated(&fake);
        let body = context_body("one", "apps", "reader", "");
        gate.held.store(true, Ordering::SeqCst);
        thread::scope(|scope| {
            let asking = scope.spawn(|| ask(&fixture, &token, &body).status);
            until("recording", || gate.waiting.load(Ordering::SeqCst));
            let removing = scope.spawn(|| fixture.admin("POST", path, request).status);
            thread::sleep(Duration::from_millis(500));
            let answered = removing.is_finished();
            gate.held.store(false, Ordering::SeqCst);
            assert!(!answered, "{path} did not wait");
            assert_eq!(asking.join().unwrap(), 200, "{path}");
            assert_eq!(removing.join().unwrap(), 200, "{path}");
        });
    }
}

/// The token is in the cluster although nobody got it, so the record that says so says how long.
#[test]
fn a_record_after_a_lost_one_keeps_the_expiry_of_the_token() {
    let fake = Fake::start();
    let (fixture, gate, token) = gated(&fake);
    gate.loses_one.store(true, Ordering::SeqCst);
    let response = ask(&fixture, &token, &context_body("one", "apps", "reader", ""));
    assert_eq!(code(&response), is(503, "audit_unavailable"));
    let record = records(&gate.log).remove(0);
    assert_eq!(record.outcome, Outcome::Error);
    assert_eq!(record.error_code.as_deref(), Some("audit_unavailable"));
    assert_eq!(record.expires_ms, Some(NOW + 600_000));
    let fingerprint = crate::audit::fingerprint(SHORT_TOKEN.as_bytes()).ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
}

/// A store that refuses the next writes of a cluster, as one does whose key a rewrap has replaced.
struct Rewrapping {
    inner: MemorySecretStore,
    conflicts: AtomicUsize,
}

impl SecretStore for Rewrapping {
    fn add_cluster(&self, cluster: &Cluster, sealed: &Sealed) -> Result<(), Error> {
        let left = self.conflicts.load(Ordering::SeqCst);
        if left > 0 {
            self.conflicts.store(left - 1, Ordering::SeqCst);
            return Err(Error::Conflict);
        }
        self.inner.add_cluster(cluster, sealed)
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
    fn clusters(&self) -> Result<Vec<Cluster>, Error> {
        self.inner.clusters()
    }
    fn cluster(&self, name: &str) -> Result<(Cluster, Sealed), Error> {
        self.inner.cluster(name)
    }
    fn delete_cluster(&self, name: &str) -> Result<(), Error> {
        self.inner.delete_cluster(name)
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
    ) -> Result<KvFound<Vec<KvValue>>, Error> {
        self.inner.kv_read(path, wanted)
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
fn an_import_that_meets_a_rewrap_is_sealed_again() {
    let store = Arc::new(Rewrapping {
        inner: MemorySecretStore::new(),
        conflicts: AtomicUsize::new(0),
    });
    let fixture = fixture_on(store.clone());
    let fake = Fake::start();

    store.conflicts.store(2, Ordering::SeqCst);
    let response = import(&fixture, "one", &kubeconfig(&fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    assert_eq!(store.clusters().unwrap().len(), 1);

    // Writes that keep coming in: told to try again, and nothing is stored.
    store.conflicts.store(3, Ordering::SeqCst);
    assert_eq!(code(&import(&fixture, "two", &kubeconfig(&fake))), is(503, "busy"));
    assert_eq!(store.clusters().unwrap().len(), 1);
}

/// The pair that an import without `allowed` makes.
const OWN_PAIRS: &str = "[{\"namespace\":\"exodes\",\"service_account\":\"exodes-agent\"}]";

fn import_without_pairs(fixture: &Fixture, kubeconfig: &str) -> Response {
    let body = import_body("one", kubeconfig, "null").replace(",\"allowed\":null", "");
    fixture.admin("POST", CLUSTERS, &body)
}

fn created_reply(status: u16) -> Reply {
    Reply::Answer(status, "{\"message\":\"SECRET\"}".to_owned())
}

#[test]
fn an_import_without_pairs_makes_one_of_its_own() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    // The namespace is there already.
    fake.first(vec![created_reply(409), created_reply(201), created_reply(201)]);
    let response = import_without_pairs(&fixture, &kubeconfig(&fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    let cluster = format!(
        "{{\"name\":\"one\",\"server\":\"{}\",\"allowed\":{OWN_PAIRS},\
         \"created_at\":\"2030-01-01T12:00:00Z\"}}",
        fake.url
    );
    assert_eq!(text(&response), cluster);
    assert_eq!(listing(&fixture), format!("{{\"clusters\":[{cluster}]}}"));

    let seen = fake.seen();
    let asked = [
        (
            "/api/v1/namespaces",
            "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"exodes\"}}",
        ),
        (
            "/api/v1/namespaces/exodes/serviceaccounts",
            "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":\"exodes-agent\"}}",
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRoleBinding\",\
             \"metadata\":{\"name\":\"exodes-agent\"},\"roleRef\":{\"apiGroup\":\
             \"rbac.authorization.k8s.io\",\"kind\":\"ClusterRole\",\"name\":\"cluster-admin\"},\
             \"subjects\":[{\"kind\":\"ServiceAccount\",\"name\":\"exodes-agent\",\
             \"namespace\":\"exodes\"}]}",
        ),
    ];
    assert_eq!(seen.len(), 4);
    for (seen, (path, body)) in seen.iter().zip(asked) {
        assert!(seen.head.starts_with(&format!("POST {path} HTTP/1.1\r\n")), "{}", seen.head);
        let authorization = format!("\r\nAuthorization: Bearer {MASTER_TOKEN}\r\n");
        assert!(seen.head.contains(&authorization), "{}", seen.head);
        assert_eq!(seen.body, body);
    }
    let line = "POST /api/v1/namespaces/exodes/serviceaccounts/exodes-agent/token HTTP/1.1\r\n";
    assert!(seen[3].head.starts_with(line), "{}", seen[3].head);

    let record = records(&audit).pop().unwrap();
    assert_eq!((record.operation.as_str(), record.outcome), ("importCluster", Outcome::Ok));
    assert_eq!(record.namespace.as_deref(), Some("exodes"));
    assert_eq!(record.service_account.as_deref(), Some("exodes-agent"));
}

#[test]
fn an_import_whose_pair_cannot_be_made_stores_nothing() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    let objects = [
        "namespace \"exodes\"",
        "ServiceAccount \"exodes-agent\"",
        "ClusterRoleBinding \"exodes-agent\"",
    ];
    let cases = [(403, 422, "pair_check_failed"), (500, 503, "upstream_error")];
    for (at, object) in objects.iter().enumerate() {
        for (answer, status, expected) in cases {
            let mut replies = vec![created_reply(201); at];
            replies.push(created_reply(answer));
            fake.first(replies);
            let asked = fake.seen().len();
            let kept = records(&audit).len();
            let (got, code, message) = refused(&import_without_pairs(&fixture, &kubeconfig(&fake)));
            assert_eq!((got, code.as_str()), (status, expected), "{object}: {message}");
            assert!(message.contains(object) && !message.contains("SECRET"), "{message}");
            assert_eq!(fake.seen().len(), asked + at + 1, "{object}");
            // The record is written before the cluster is changed, and then what came of it.
            let all = records(&audit);
            assert_eq!(all.len(), kept + 2, "{object}");
            assert_eq!(all[1].outcome, Outcome::Ok);
            assert_eq!(all[0].error_code.as_deref(), Some(expected));
        }
    }
    assert!(fixture.state.secrets.clusters().unwrap().is_empty());
}

fn without_pair(cluster: &str) -> String {
    format!("{{\"cluster\":\"{cluster}\",\"reason\":\"a test\"}}")
}

#[test]
fn a_context_without_a_pair_takes_the_only_one() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    let response = import_without_pairs(&fixture, &kubeconfig(&fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    let (_, token) = fixture.consumer("agent", "");
    let asked = fake.seen().len();
    let answer = context_of(&ask(&fixture, &token, &without_pair("one")));
    assert_eq!(answer["namespace"], "exodes");
    assert_eq!(answer["service_account"], "exodes-agent");
    let line = "POST /api/v1/namespaces/exodes/serviceaccounts/exodes-agent/token HTTP/1.1\r\n";
    assert!(fake.seen()[asked].head.starts_with(line), "{}", fake.seen()[asked].head);
    let record = records(&audit).remove(0);
    assert_eq!((record.operation.as_str(), record.outcome), ("issueKubeContext", Outcome::Ok));
    assert_eq!(record.namespace.as_deref(), Some("exodes"));
    assert_eq!(record.service_account.as_deref(), Some("exodes-agent"));
    let fingerprint = crate::audit::fingerprint(SHORT_TOKEN.as_bytes()).ok().unwrap();
    assert_eq!(record.token_fingerprint, Some(fingerprint));
}

#[test]
fn a_context_without_a_pair_of_two_is_refused() {
    let fake = Fake::start();
    let (fixture, audit, _, token) = with_cluster(&fake);
    let (status, code, message) = refused(&ask(&fixture, &token, &without_pair("one")));
    assert_eq!((status, code.as_str()), (400, "bad_request"), "{message}");
    assert!(message.contains("more than one allowed pair"), "{message}");
    assert_eq!(fake.seen().len(), 1);
    assert_eq!(records(&audit)[0].error_code.as_deref(), Some("bad_request"));
}

/// Puts the cluster `name` in the store past the import, which takes no master that cannot be
/// called.
fn store_master(fixture: &Fixture, name: &str, server: &str, ca: &[u8], token: &str) {
    let ca = quoted(std::str::from_utf8(ca).unwrap());
    let value = format!(
        "{{\"server\":{},\"ca\":{ca},\"token\":{},\"allowed\":[\
         {{\"namespace\":\"apps\",\"service_account\":\"reader\"}}]}}",
        quoted(server),
        quoted(token)
    );
    let place = seal::record(storage::Kind::Cluster, name, 1);
    let sealed = fixture
        .state
        .seal
        .with_public_key(|key| envelope::seal(key, &place, value.as_bytes()))
        .ok()
        .unwrap()
        .ok()
        .unwrap();
    let sealed = Sealed {
        key_id: sealed.key_id,
        wrapped_key: sealed.wrapped_key,
        body: sealed.body,
    };
    let cluster = Cluster {
        name: name.to_owned(),
        server: server.to_owned(),
        allowed: Vec::new(),
        created_ms: NOW,
    };
    fixture.state.secrets.add_cluster(&cluster, &sealed).unwrap();
}

#[test]
fn the_line_of_a_failed_context_says_what_the_cluster_did() {
    let fake = Fake::start();
    let (mut fixture, _, _, token) = with_cluster(&fake);
    fixture.state.kube.timeout = Duration::from_secs(2);
    let line_of_context = |fixture: &Fixture, cluster: &str| {
        let body = context_body(cluster, "apps", "reader", "");
        send_for_line(&fixture.state, CONSUMER, CONTEXT, &token, &body)
    };
    let failed = |fixture: &Fixture, cluster: &str, failure: &str, status: &str| {
        let (response, line) = line_of_context(fixture, cluster);
        assert_eq!(code(&response), is(503, "upstream_error"), "{failure}");
        let expected = cause("\"kubernetes\"", &format!("\"{failure}\""), status);
        assert!(line.contains(&expected), "{failure}: {line}");
        assert!(!line.contains("SECRET") && !line.contains(MASTER_TOKEN), "{line}");
    };

    let (response, line) = line_of_context(&fixture, "one");
    assert_eq!(response.status, 200);
    assert!(line.contains(&no_cause()), "{line}");
    let (response, line) = line_of_context(&fixture, "none");
    assert_eq!(code(&response), is(404, "cluster_not_found"));
    assert!(line.contains(&no_cause()), "{line}");

    let unusable = "{\"status\":{\"token\":\"SECRET token\",\
         \"expirationTimestamp\":\"2030-01-01T12:10:00Z\"}}";
    let cases = [
        (created_reply(404), "status", "404"),
        (created_reply(500), "status", "500"),
        (Reply::Silent(Duration::from_secs(8)), "timed_out", "null"),
        (Reply::Answer(201, "SECRET".to_owned()), "bad_answer", "null"),
        (Reply::Answer(201, unusable.to_owned()), "bad_answer", "null"),
        (token_answer("2020-01-01T00:00:00Z"), "bad_answer", "null"),
    ];
    for (reply, failure, status) in cases {
        fake.reply(reply);
        failed(&fixture, "one", failure, status);
    }
    fake.change_authority();
    failed(&fixture, "one", "tls", "null");
    store_master(&fixture, "closed", "https://[::1]:1", &fake.ca, MASTER_TOKEN);
    failed(&fixture, "closed", "unreachable", "null");
    store_master(&fixture, "broken", &fake.url, &fake.ca, "SECRET\nSECRET");
    failed(&fixture, "broken", "not_sent", "null");
}

#[test]
fn the_line_of_a_failed_import_says_what_the_cluster_did() {
    let (fixture, _) = clusters_fixture();
    let fake = Fake::start();
    let expected = cause("\"kubernetes\"", "\"status\"", "500");
    let with_pairs = import_body("one", &kubeconfig(&fake), PAIRS);
    let without = with_pairs.replace(&format!(",\"allowed\":{PAIRS}"), "");
    // The proof of the pair, and the making of exodes' own.
    for body in [with_pairs, without] {
        fake.first(vec![created_reply(500)]);
        let (response, line) =
            send_for_line(&fixture.state, ADMIN, CLUSTERS, &fixture.admin, &body);
        assert_eq!(code(&response), is(503, "upstream_error"), "{body}");
        assert!(line.contains(&expected), "{line}");
    }
}

const OWN_TOKEN_LINE: &str =
    "POST /api/v1/namespaces/exodes/serviceaccounts/exodes-agent/token HTTP/1.1\r\n";

/// The request lines from the `from`th request on.
fn lines_from(fake: &Fake, from: usize) -> Vec<String> {
    let seen = fake.seen();
    seen[from..].iter().map(|seen| seen.head.split_inclusive('\n').next().unwrap().to_owned()).collect()
}

#[test]
fn a_context_makes_the_lost_pair_of_its_own_again() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    let response = import_without_pairs(&fixture, &kubeconfig(&fake));
    assert_eq!(response.status, 200, "{}", text(&response));
    let (_, token) = fixture.consumer("agent", "");
    let asked = fake.seen().len();
    let kept = records(&audit).len();
    // The pair is gone; the namespace is made, the ServiceAccount too, the binding is still there.
    fake.first(vec![created_reply(404), created_reply(201), created_reply(201), created_reply(409)]);
    let answer = context_of(&ask(&fixture, &token, &without_pair("one")));
    assert_eq!(answer["namespace"], "exodes");
    assert_eq!(answer["service_account"], "exodes-agent");
    let post = |path: &str| format!("POST {path} HTTP/1.1\r\n");
    assert_eq!(
        lines_from(&fake, asked),
        [
            OWN_TOKEN_LINE.to_owned(),
            post("/api/v1/namespaces"),
            post("/api/v1/namespaces/exodes/serviceaccounts"),
            post("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"),
            OWN_TOKEN_LINE.to_owned(),
        ]
    );
    // The record is written before the cluster is changed, and then what came of it.
    let all = records(&audit);
    assert_eq!(all.len(), kept + 2);
    assert_eq!((all[1].outcome, all[1].expires_ms), (Outcome::Ok, None));
    assert_eq!((all[0].outcome, all[0].expires_ms), (Outcome::Ok, Some(NOW + 600_000)));
}

#[test]
fn a_lost_pair_is_asked_for_once_more_only() {
    let (fixture, audit) = clusters_fixture();
    let fake = Fake::start();
    assert_eq!(import_without_pairs(&fixture, &kubeconfig(&fake)).status, 200);
    let (_, token) = fixture.consumer("agent", "");
    // Still not there after it was made: told, and nothing more is tried.
    let made = vec![created_reply(201); 3];
    let cases = [
        ([vec![created_reply(404)], made, vec![created_reply(404)]].concat(), 5),
        // It cannot be made: no second request for a token.
        (vec![created_reply(404), created_reply(403)], 2),
    ];
    for (replies, calls) in cases {
        let asked = fake.seen().len();
        fake.first(replies);
        let response = ask(&fixture, &token, &without_pair("one"));
        assert_eq!(code(&response), is(503, "upstream_error"), "{}", text(&response));
        assert_eq!(fake.seen().len(), asked + calls);
        assert_eq!(records(&audit)[0].error_code.as_deref(), Some("upstream_error"));
    }
}

#[test]
fn a_lost_pair_of_its_own_is_not_made_without_a_record() {
    let fake = Fake::start();
    let gate = Arc::new(Gate::default());
    let fixture = fixture_with(Arc::new(MemorySecretStore::new()), gate.clone());
    assert_eq!(import_without_pairs(&fixture, &kubeconfig(&fake)).status, 200);
    let (_, token) = fixture.consumer("agent", "");
    let asked = fake.seen().len();
    fake.first(vec![created_reply(404)]);
    gate.loses_one.store(true, Ordering::SeqCst);
    let response = ask(&fixture, &token, &without_pair("one"));
    assert_eq!(code(&response), is(503, "audit_unavailable"), "{}", text(&response));
    assert_eq!(fake.seen().len(), asked + 1);
}

#[test]
fn a_lost_pair_is_not_made_when_the_setting_is_off() {
    let (mut fixture, audit) = clusters_fixture();
    let off = [("EXODES_KUBE_RECREATE".into(), "off".into())];
    fixture.state.kube = Limits::of(&crate::settings::load(off).ok().unwrap());
    let fake = Fake::start();
    // The import makes the pair all the same: three objects and the proof.
    assert_eq!(import_without_pairs(&fixture, &kubeconfig(&fake)).status, 200);
    assert_eq!(fake.seen().len(), 4);
    let (_, token) = fixture.consumer("agent", "");
    let kept = records(&audit).len();
    fake.first(vec![created_reply(404)]);
    let body = without_pair("one");
    let (response, line) = send_for_line(&fixture.state, CONSUMER, CONTEXT, &token, &body);
    assert_eq!(code(&response), is(503, "upstream_error"), "{}", text(&response));
    assert!(line.contains(&cause("\"kubernetes\"", "\"status\"", "404")), "{line}");
    assert_eq!(lines_from(&fake, 4), [OWN_TOKEN_LINE.to_owned()]);
    let all = records(&audit);
    assert_eq!(all.len(), kept + 1);
    assert_eq!(all[0].error_code.as_deref(), Some("upstream_error"));
}

#[test]
fn a_lost_pair_that_the_operator_named_is_not_made() {
    let fake = Fake::start();
    let (fixture, _, _, token) = with_cluster(&fake);
    // Exodes' own names, but beside another pair: the operator's words.
    let named = "[{\"namespace\":\"exodes\",\"service_account\":\"exodes-agent\"},\
                  {\"namespace\":\"apps\",\"service_account\":\"reader\"}]";
    let response =
        fixture.admin("POST", CLUSTERS, &import_body("two", &kubeconfig(&fake), named));
    assert_eq!(response.status, 200, "{}", text(&response));
    for body in [
        context_body("one", "apps", "reader", ""),
        context_body("two", "apps", "reader", ""),
        context_body("two", "exodes", "exodes-agent", ""),
    ] {
        let asked = fake.seen().len();
        fake.first(vec![created_reply(404)]);
        assert_eq!(code(&ask(&fixture, &token, &body)), is(503, "upstream_error"), "{body}");
        assert_eq!(fake.seen().len(), asked + 1, "{body}");
    }
}
