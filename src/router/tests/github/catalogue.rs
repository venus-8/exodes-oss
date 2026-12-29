//! `getCatalogue` against the fake of GitHub.

use super::fake::installation;
use super::*;
use crate::router::tests::clusters::store_one;
use std::io::Write;
use std::time::Instant;
use storage::Outcome;

const CATALOGUE: &str = "/v1/catalogue";
const LIST: &str = "GET /app/installations";
const TTL: &str = "\"kube_ttl_seconds\":{\"minimum\":600,\"default\":600,\"maximum\":3600}";

impl World {
    fn consumer(&self) -> String {
        self.fixture.consumer("agent", "").1
    }

    fn get(&self, consumer: &str) -> Response {
        let header = bearer(consumer);
        send(&self.fixture.state, CONSUMER, "GET", CATALOGUE, Some(&header), "")
    }

    fn catalogue(&self, consumer: &str) -> String {
        let response = self.get(consumer);
        assert_eq!(response.status, 200, "{}", text(&response));
        text(&response)
    }

    /// The pages of installations GitHub was asked for since the last look, as App and path.
    fn listings(&self) -> Vec<(String, String)> {
        self.fake
            .take()
            .into_iter()
            .filter(|seen| seen.path.starts_with("/app/installations"))
            .map(|seen| (seen.bearer, seen.path))
            .collect()
    }

    fn github_at(&mut self, url: String, timeout: Duration) {
        self.fixture.state.github = GitHub::new(url, timeout, Duration::from_secs(300));
    }
}

/// How an App is shown when its accounts are not known.
fn unknown(name: &str, app_id: u64) -> String {
    format!("{{\"name\":\"{name}\",\"app_id\":{app_id},\"owners\":[],\"owners_known\":false}}")
}

fn known(name: &str, app_id: u64, owners: &str) -> String {
    format!("{{\"name\":\"{name}\",\"app_id\":{app_id},\"owners\":[{owners}],\"owners_known\":true}}")
}

fn whole(apps: &[String]) -> String {
    format!("{{\"github_apps\":[{}],\"clusters\":[],{TTL}}}", apps.join(","))
}

#[test]
fn an_empty_server_has_an_empty_catalogue_and_leaves_a_record() {
    let world = World::new(&[]);
    let consumer = world.consumer();
    assert_eq!(world.catalogue(&consumer), whole(&[]));
    assert!(world.fake.take().is_empty());
    let record = world.newest();
    assert_eq!((record.operation.as_str(), record.outcome), ("getCatalogue", Outcome::Ok));
    assert_eq!(record.consumer_name.as_deref(), Some("agent"));
    assert_eq!(record.reason, None);
}

#[test]
fn apps_and_clusters_are_listed_without_a_secret() {
    let mut world = World::new(&[(7, &["someone", "org-x", "off-y"]), (8, &[])]);
    assert_eq!(world.import("one", 7).status, 200);
    assert_eq!(world.import("two", 8).status, 200);
    let cluster = store_one(&world.fixture);
    world.fixture.state.kube.default_ttl = Duration::from_secs(700);
    world.fixture.state.kube.max_ttl = Duration::from_secs(1800);
    let consumer = world.consumer();
    world.fake.take();

    let shown = world.catalogue(&consumer);
    let pairs: Vec<String> = cluster
        .allowed
        .iter()
        .map(|pair| {
            format!(
                "{{\"namespace\":\"{}\",\"service_account\":\"{}\"}}",
                pair.namespace, pair.service_account
            )
        })
        .collect();
    let expected = format!(
        "{{\"github_apps\":[{},{}],\"clusters\":[{{\"name\":\"kept\",\"allowed\":[{}]}}],\
         \"kube_ttl_seconds\":{{\"minimum\":600,\"default\":700,\"maximum\":1800}}}}",
        // The suspended installation gives no token.
        known("one", 7, "\"someone\",\"org-x\""),
        known("two", 8, ""),
        pairs.join(",")
    );
    assert_eq!(shown, expected);
    let path = "/app/installations?per_page=100&page=1".to_owned();
    assert_eq!(world.listings(), [("7".to_owned(), path.clone()), ("8".to_owned(), path)]);
    for secret in ["PRIVATE KEY", "eyJ", "master.token", cluster.server.as_str()] {
        assert!(!shown.contains(secret), "{secret}: {shown}");
    }
}

#[test]
fn the_app_id_and_the_pairs_are_those_inside_the_encrypted_value() {
    let world = World::new(&[(7, &[])]);
    assert_eq!(world.import("one", 7).status, 200);
    let cluster = store_one(&world.fixture);
    let consumer = world.consumer();
    let before = world.catalogue(&consumer);

    // What someone who can write to the file could do.
    let secrets = &world.fixture.state.secrets;
    let (mut app, sealed) = secrets.github_app("one").unwrap();
    secrets.delete_github_app("one").unwrap();
    app.app_id = 99;
    secrets.add_github_app(&app, &sealed).unwrap();
    let (mut changed, sealed) = secrets.cluster("kept").unwrap();
    secrets.delete_cluster("kept").unwrap();
    changed.allowed = vec![storage::Pair {
        namespace: "kube-system".to_owned(),
        service_account: "admin".to_owned(),
    }];
    assert!(changed.allowed != cluster.allowed);
    secrets.add_cluster(&changed, &sealed).unwrap();

    assert_eq!(world.catalogue(&consumer), before);
}

#[test]
fn the_installations_are_read_page_after_page() {
    let world = World::new(&[(7, &["first"])]);
    world.fake.github.lock().unwrap().more = 149;
    assert_eq!(world.import("one", 7).status, 200);
    let consumer = world.consumer();
    world.fake.take();

    let mut quoted = vec!["\"first\"".to_owned()];
    quoted.extend((0..149).map(|at| format!("\"more-{at}\"")));
    assert_eq!(world.catalogue(&consumer), whole(&[known("one", 7, &quoted.join(","))]));
    let pages: Vec<String> = world.listings().into_iter().map(|(_, path)| path).collect();
    assert_eq!(
        pages,
        ["/app/installations?per_page=100&page=1", "/app/installations?per_page=100&page=2"]
    );

    // A list that does not end is not shown in part.
    let full: Vec<String> = (0..100).map(|at| installation(at, "again")).collect();
    world.fake.instead(LIST, answer(200, &format!("[{}]", full.join(","))));
    assert_eq!(world.catalogue(&consumer), whole(&[unknown("one", 7)]));
    assert_eq!(world.listings().len(), 20);
}

#[test]
fn a_github_that_refuses_an_app_or_answers_nonsense_costs_only_its_owners() {
    let world = World::new(&[(7, &["a"]), (8, &["b"]), (9, &["c"])]);
    for (name, id) in [("one", 7), ("two", 8), ("three", 9)] {
        assert_eq!(world.import(name, id).status, 200);
    }
    let consumer = world.consumer();
    // GitHub does not take the key of the second App any more.
    world.fake.github.lock().unwrap().apps.retain(|(id, _)| *id != 8);
    let expected = whole(&[known("one", 7, "\"a\""), unknown("two", 8), known("three", 9, "\"c\"")]);
    assert_eq!(world.catalogue(&consumer), expected);

    let all = whole(&[unknown("one", 7), unknown("two", 8), unknown("three", 9)]);
    for broken in [
        answer(200, "not json"),
        answer(200, "{}"),
        answer(200, "[1]"),
        answer(200, "[{\"id\":1}]"),
        answer(500, "[]"),
        "nonsense".to_owned(),
    ] {
        world.fake.instead(LIST, broken.clone());
        world.fake.take();
        assert_eq!(world.catalogue(&consumer), all, "{broken}");
        // GitHub answered, so each App is asked.
        assert_eq!(world.listings().len(), 3, "{broken}");
    }
}

#[test]
fn a_github_that_is_not_reached_is_asked_for_one_app_only() {
    let mut world = World::new(&[(7, &["a"]), (8, &["b"])]);
    assert_eq!(world.import("one", 7).status, 200);
    assert_eq!(world.import("two", 8).status, 200);
    let consumer = world.consumer();
    world.fake.take();
    let both = whole(&[unknown("one", 7), unknown("two", 8)]);

    world.github_at(world.fake.url.clone(), Duration::from_millis(500));
    world.fake.github.lock().unwrap().delay = Some(Duration::from_secs(5));
    assert_eq!(world.catalogue(&consumer), both);
    let asked: Vec<String> = world.listings().into_iter().map(|(app, _)| app).collect();
    assert_eq!(asked, ["7"]);

    // A handshake that fails at once costs no time, and is still not tried for the next App.
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", elsewhere.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    // Ends with the process of the test.
    thread::spawn(move || {
        for socket in elsewhere.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = socket.unwrap().write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });
    world.github_at(url, Duration::from_secs(5));
    assert_eq!(world.catalogue(&consumer), both);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // Nothing listens there.
    world.github_at("http://127.0.0.1:9".to_owned(), Duration::from_secs(5));
    assert_eq!(world.catalogue(&consumer), both);
}

#[test]
fn a_slow_github_is_not_asked_about_every_app() {
    let mut world = World::new(&[(7, &["a"]), (8, &["b"]), (9, &["c"]), (10, &["d"])]);
    for (name, id) in [("one", 7), ("two", 8), ("three", 9), ("four", 10)] {
        assert_eq!(world.import(name, id).status, 200);
    }
    let consumer = world.consumer();
    world.fake.take();
    // Each call ends in time, all of them together would not.
    world.github_at(world.fake.url.clone(), Duration::from_millis(1000));
    world.fake.github.lock().unwrap().delay = Some(Duration::from_millis(600));
    let shown = world.catalogue(&consumer);
    assert!(shown.contains(&known("one", 7, "\"a\"")), "{shown}");
    for app in [unknown("three", 9), unknown("four", 10)] {
        assert!(shown.contains(&app), "{shown}");
    }
    assert!(world.listings().len() <= 2);
}

#[test]
fn a_seal_and_a_deletion_do_not_wait_for_github() {
    let world = World::new(&[(7, &["a"])]);
    assert_eq!(world.import("one", 7).status, 200);
    let consumer = world.consumer();
    let (arrived, go) = world.fake.hold(LIST);
    thread::scope(|scope| {
        let asking = scope.spawn(|| world.get(&consumer));
        arrived.recv_timeout(Duration::from_secs(10)).unwrap();
        let start = Instant::now();
        assert_eq!(world.delete("one").status, 200);
        let sealed = world.fixture.admin("POST", "/v1/seal/seal", "{\"reason\":\"r\"}");
        assert_eq!(sealed.status, 200);
        assert!(start.elapsed() < Duration::from_secs(10));
        go.send(()).unwrap();
        // It holds no secret, so what was known is given.
        let response = asking.join().unwrap();
        assert_eq!(response.status, 200, "{}", text(&response));
    });
    assert_eq!(code(&world.get(&consumer)), is(503, "sealed"));
}

#[test]
fn the_catalogue_is_for_consumers_and_needs_its_record() {
    let world = World::new(&[(7, &["a"])]);
    assert_eq!(world.import("one", 7).status, 200);
    let consumer = world.consumer();
    world.fake.take();
    let records = || world.audit.search(&AuditFilter::default(), None, 100).unwrap().records.len();
    let before = records();

    let of_admin = world.get(&world.fixture.admin);
    assert_eq!(code(&of_admin), is(401, "unauthorized"));
    let there = world.fixture.admin("GET", CATALOGUE, "");
    assert_eq!(code(&there), is(404, "not_found"));
    let posted = world.post(&consumer, CATALOGUE, "{}");
    assert_eq!(code(&posted), is(405, "method_not_allowed"));
    assert_eq!(records(), before);

    world.break_audit(true);
    assert_eq!(code(&world.get(&consumer)), is(503, "audit_unavailable"));
    assert!(world.fake.take().is_empty());
}
