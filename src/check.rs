//! The check of every upstream: each stored cluster and GitHub App is asked whether the server
//! could still issue from it, and each answer is a line on standard output. It issues no secret,
//! creates and repairs nothing and writes no audit record.

use crate::clusters::{self, Failure};
use crate::github;
use crate::log::{Checked, Level, Log};
use crate::router::State;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How often a waiting check looks for the stop and, after a skipped round, for the unseal.
const STEP: Duration = Duration::from_millis(200);

/// One round after another, `interval` after the end of the one before, until `stopping`. A round
/// skipped for the seal is followed by one at the unseal. A zero `interval` is no check at all.
pub fn watch(state: &State, log: &Log, interval: Duration, stopping: &AtomicBool) {
    if interval.is_zero() {
        return;
    }
    while !stopping.load(Ordering::SeqCst) {
        let whole = round(state, log, stopping);
        let end = Instant::now() + interval;
        while Instant::now() < end
            && !stopping.load(Ordering::SeqCst)
            && (whole || sealed(state))
        {
            std::thread::sleep(STEP);
        }
    }
}

/// Checks everything once. `false` when the seal kept the round from being done, which a line says.
pub fn round(state: &State, log: &Log, stopping: &AtomicBool) -> bool {
    let whole = !sealed(state)
        && check_clusters(state, log, stopping)
        && check_apps(state, log, stopping);
    if !whole {
        log.check_skipped();
    }
    whole
}

fn sealed(state: &State) -> bool {
    state.seal.with_openers(|_| ()).is_err()
}

/// A GET of the ServiceAccount of each allowed pair. `false` when the server is sealed.
fn check_clusters(state: &State, log: &Log, stopping: &AtomicBool) -> bool {
    let Ok(stored) = state.secrets.clusters() else {
        log.message(Level::Error, "the upstream check cannot list the stored clusters");
        return true;
    };
    for cluster in stored.iter() {
        if stopping.load(Ordering::SeqCst) {
            return true;
        }
        let opened = match clusters::load(state, &cluster.name) {
            Ok((opened, _)) => opened,
            Err(refusal) if refusal.code == "sealed" => return false,
            // Deleted since it was listed.
            Err(refusal) if refusal.status == 404 => continue,
            // The pairs are inside the value that cannot be opened.
            Err(_) => {
                log.check(&Checked {
                    check: "cluster",
                    name: &cluster.name,
                    pair: None,
                    failure: Some(Failure::NotSent.kind()),
                    status: None,
                    duration: Duration::ZERO,
                });
                continue;
            }
        };
        for pair in opened.allowed.iter() {
            if stopping.load(Ordering::SeqCst) {
                return true;
            }
            // The credential is not used once the server is sealed.
            if sealed(state) {
                return false;
            }
            let path = format!(
                "/api/v1/namespaces/{}/serviceaccounts/{}",
                pair.namespace, pair.service_account
            );
            let started = Instant::now();
            let (failure, status) =
                match clusters::get(&opened.master, &path, state.kube.timeout) {
                    Ok(200) => (None, Some(200)),
                    Ok(status) => (Some(Failure::Status(status).kind()), Some(status)),
                    Err(failure) => (Some(failure.kind()), failure.status()),
                };
            log.check(&Checked {
                check: "cluster",
                name: &cluster.name,
                pair: Some((&pair.namespace, &pair.service_account)),
                failure,
                status,
                duration: started.elapsed(),
            });
        }
    }
    true
}

/// `GET /app` as each App. `false` when the server is sealed.
fn check_apps(state: &State, log: &Log, stopping: &AtomicBool) -> bool {
    let Ok(apps) = state.secrets.github_apps() else {
        log.message(Level::Error, "the upstream check cannot list the stored GitHub Apps");
        return true;
    };
    for app in apps.iter() {
        if stopping.load(Ordering::SeqCst) {
            return true;
        }
        let started = Instant::now();
        let (failure, status) = match github::identify(state, &app.name, true) {
            Ok(Some((_, Some(jwt)))) => match state.github.check(jwt.as_bytes()) {
                Ok(200) => (None, Some(200)),
                Ok(status) => (Some(Failure::Status(status).kind()), Some(status)),
                Err(error) => (Some(Failure::from(error).kind()), None),
            },
            // Deleted since it was listed.
            Ok(None) => continue,
            Err(refusal) if refusal.code == "sealed" => return false,
            // The stored key cannot be opened or does not sign.
            Ok(Some((_, None))) | Err(_) => (Some(Failure::NotSent.kind()), None),
        };
        log.check(&Checked {
            check: "github_app",
            name: &app.name,
            pair: None,
            failure,
            status,
            duration: started.elapsed(),
        });
    }
    true
}
