//! The check of the upstreams against both fakes, read from the lines that it writes.

use super::clusters::fake::{self, Reply};
use super::clusters::{PAIRS, import, kubeconfig};
use super::github::World;
use super::github::fake::answer;
use super::*;
use crate::check::{round, watch};
use crate::github::GitHub;
use crate::log::{Captured, Log};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;
use storage::AuditFilter;

const APP: &str = "\"level\":\"info\",\"check\":\"github_app\",\"name\":\"main\",\
                   \"result\":\"ok\",\"status\":200";
const SKIPPED: &str = "\"level\":\"warn\",\"check\":\"round\",\"result\":\"skipped\",\
                       \"cause\":\"sealed\"";

/// The line of a pair of the cluster `one`.
fn pair(level: &str, namespace: &str, account: &str, result: &str) -> String {
    format!(
        "\"level\":\"{level}\",\"check\":\"cluster\",\"name\":\"one\",\
         \"namespace\":\"{namespace}\",\"service_account\":\"{account}\",{result}"
    )
}

fn reader() -> String {
    pair("info", "apps", "reader", "\"result\":\"ok\",\"status\":200")
}

fn log_reader() -> String {
    pair("info", "web.apps", "log-reader", "\"result\":\"ok\",\"status\":200")
}

/// The App `main` and the cluster `one` with its two pairs, which answers any GET with 200.
fn upstreams() -> (World, fake::Fake) {
    let world = World::new(&[(7, &[])]);
    assert_eq!(world.import("main", 7).status, 200);
    let cluster = fake::Fake::start();
    let response = import(&world.fixture, "one", &kubeconfig(&cluster));
    assert_eq!(response.status, 200, "{}", text(&response));
    cluster.reply(Reply::Answer(200, "{\"kind\":\"ServiceAccount\"}".to_owned()));
    world.fake.take();
    (world, cluster)
}

/// The lines without their time and duration, which differ from run to run.
fn lines(captured: &Captured, log: &Log) -> Vec<String> {
    captured
        .text(log)
        .lines()
        .map(|line| {
            assert!(json::parse(line.as_bytes()).is_some(), "{line}");
            let after = &line[line.find("\"level\":").unwrap()..];
            let end = after.find(",\"duration_ms\":").unwrap_or(after.len() - 1);
            after[..end].to_owned()
        })
        .collect()
}

/// What one round writes.
fn checked(state: &State) -> Vec<String> {
    let (captured, log) = Captured::new();
    round(state, &log, &AtomicBool::new(false));
    lines(&captured, &log)
}

#[test]
fn every_upstream_gets_a_line_and_nothing_else_is_done() {
    let (world, cluster) = upstreams();
    let records = || {
        let audit = &world.fixture.state.audit;
        audit.search(&AuditFilter::default(), None, 1000).unwrap().records.len()
    };
    let before = records();
    assert_eq!(checked(&world.fixture.state), [reader(), log_reader(), APP.to_owned()]);
    assert_eq!(records(), before);

    // The first request is that of the import.
    let seen = cluster.seen();
    assert_eq!(seen.len(), 3);
    for (request, path) in seen[1..].iter().zip([
        "apps/serviceaccounts/reader",
        "web.apps/serviceaccounts/log-reader",
    ]) {
        let line = format!("GET /api/v1/namespaces/{path} HTTP/1.1\r\n");
        assert!(request.head.starts_with(&line), "{}", request.head);
        assert!(request.head.contains("\r\nAuthorization: Bearer "), "{}", request.head);
    }
    let seen = world.fake.take();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("GET", "/app"));
    assert_eq!(seen[0].bearer, "7");
}

#[test]
fn a_missing_pair_is_reported_with_its_status() {
    let (world, cluster) = upstreams();
    cluster.first(vec![Reply::Answer(404, "{\"message\":\"MARKER\"}".to_owned())]);
    let missing = pair("error", "apps", "reader", "\"result\":\"status\",\"status\":404");
    assert_eq!(checked(&world.fixture.state), [missing, log_reader(), APP.to_owned()]);
}

#[test]
fn a_refused_credential_is_reported_without_what_the_upstream_said() {
    let (world, cluster) = upstreams();
    cluster.first(vec![
        Reply::Answer(401, "{\"message\":\"MARKER\"}".to_owned()),
        Reply::Answer(403, "{\"message\":\"MARKER\"}".to_owned()),
    ]);
    world.fake.instead("GET /app", answer(401, "{\"message\":\"MARKER\"}"));
    let app = "\"level\":\"error\",\"check\":\"github_app\",\"name\":\"main\",\
               \"result\":\"status\",\"status\":401";
    assert_eq!(
        checked(&world.fixture.state),
        [
            pair("error", "apps", "reader", "\"result\":\"status\",\"status\":401"),
            pair("error", "web.apps", "log-reader", "\"result\":\"status\",\"status\":403"),
            app.to_owned(),
        ]
    );
}

#[test]
fn an_upstream_that_cannot_be_reached_is_reported() {
    let (mut world, cluster) = upstreams();
    cluster.close();
    // Nothing listens there.
    world.fixture.state.github = GitHub::new(
        "http://127.0.0.1:9".to_owned(),
        Duration::from_secs(5),
        Duration::from_secs(300),
    );
    let result = "\"result\":\"unreachable\",\"status\":null";
    let app = format!("\"level\":\"error\",\"check\":\"github_app\",\"name\":\"main\",{result}");
    assert_eq!(
        checked(&world.fixture.state),
        [
            pair("error", "apps", "reader", result),
            pair("error", "web.apps", "log-reader", result),
            app,
        ]
    );
}

#[test]
fn a_sealed_server_skips_the_round_and_asks_nobody() {
    let (world, cluster) = upstreams();
    world.fixture.state.seal.seal();
    assert_eq!(checked(&world.fixture.state), [SKIPPED]);
    assert_eq!(cluster.seen().len(), 1);
    assert!(world.fake.take().is_empty());
}

/// Ends the check also when an assert fails, so that the test does not wait for it for ever.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn the_check_runs_at_the_unseal_and_ends_at_the_stop() {
    let (world, _cluster) = upstreams();
    let state = &world.fixture.state;
    state.seal.seal();
    let (captured, log) = Captured::new();
    let stopping = AtomicBool::new(false);
    let written = |count: usize| {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let written = lines(&captured, &log);
            if written.len() >= count {
                return written;
            }
            assert!(Instant::now() < end, "{written:?}");
            thread::sleep(Duration::from_millis(10));
        }
    };
    thread::scope(|scope| {
        let stop = Stop(&stopping);
        // The interval does not pass in this test.
        scope.spawn(|| watch(state, &log, Duration::from_secs(3600), &stopping));
        assert_eq!(written(1), [SKIPPED]);
        for share in &world.fixture.shares[..2] {
            state.seal.submit(share.as_bytes()).unwrap();
        }
        assert_eq!(
            written(4),
            [SKIPPED.to_owned(), reader(), log_reader(), APP.to_owned()]
        );
        drop(stop);
    });
}

#[test]
fn a_zero_interval_is_no_check() {
    let (world, cluster) = upstreams();
    let (captured, log) = Captured::new();
    watch(&world.fixture.state, &log, Duration::ZERO, &AtomicBool::new(false));
    assert_eq!(captured.text(&log), "");
    assert_eq!(cluster.seen().len(), 1);
}
