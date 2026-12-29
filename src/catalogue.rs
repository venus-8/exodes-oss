//! `getCatalogue`: what a consumer can ask for. It holds no secret. A name is bound to its
//! encrypted value, and the `app_id` and the allowed pairs shown are those inside it, since the
//! clear columns can be changed by whoever can write to the file.

use crate::audit::{Answer, Entry};
use crate::buffer::Buffer;
use crate::clusters;
use crate::github::{self, Unlisted};
use crate::http::Refusal;
use crate::json;
use crate::router::State;
use std::time::Instant;
use storage::Pair;

struct App {
    name: String,
    app_id: u64,
    /// `None`: not known.
    owners: Option<Vec<String>>,
}

pub fn get(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    // First, so that a log that takes no record costs GitHub no call.
    let written = entry.write()?;
    // Before GitHub is asked: a seal meanwhile must not take back what is already known.
    let clusters = clusters_of(state)?;
    let apps = apps_of(state)?;

    let mut out = Buffer::new();
    out.push(b"{\"github_apps\":[");
    for (at, app) in apps.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        out.push(b"{\"name\":");
        json::push_string(&mut out, &app.name);
        out.push(format!(",\"app_id\":{},\"owners\":[", app.app_id).as_bytes());
        for (at, owner) in app.owners.iter().flatten().enumerate() {
            if at > 0 {
                out.push(b",");
            }
            json::push_string(&mut out, owner);
        }
        out.push(if app.owners.is_some() {
            b"],\"owners_known\":true}"
        } else {
            b"],\"owners_known\":false}"
        });
    }
    out.push(b"],\"clusters\":[");
    for (at, (name, allowed)) in clusters.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        out.push(b"{\"name\":");
        json::push_string(&mut out, name);
        out.push(b",\"allowed\":");
        clusters::push_pairs(&mut out, allowed);
        out.push(b"}");
    }
    out.push(
        format!(
            "],\"kube_ttl_seconds\":{{\"minimum\":{},\"default\":{},\"maximum\":{}}}}}",
            clusters::MINIMUM_SECONDS,
            state.kube.default_ttl.as_secs(),
            state.kube.max_ttl.as_secs()
        )
        .as_bytes(),
    );
    Ok((written, out))
}

/// The clusters in the order of the store.
fn clusters_of(state: &State) -> Result<Vec<(String, Vec<Pair>)>, Refusal> {
    let listed = state.secrets.clusters().map_err(|_| Refusal::internal())?;
    let mut out = Vec::with_capacity(listed.len());
    for cluster in listed {
        // `None`: removed since the list was read.
        if let Some(allowed) = clusters::allowed(state, &cluster.name)? {
            out.push((cluster.name, allowed));
        }
    }
    Ok(out)
}

/// The Apps in import order, each with the accounts it is installed on. A GitHub that fails costs
/// only those accounts.
fn apps_of(state: &State) -> Result<Vec<App>, Refusal> {
    let listed = state.secrets.github_apps().map_err(|_| Refusal::internal())?;
    // No call starts after this, so however many the Apps, GitHub is waited for at most twice as
    // long as for one call: a client does not wait for ever.
    let until = Instant::now() + state.github.call_time();
    // False once GitHub is not reached: the next App would wait just as long for the same.
    let mut reached = true;
    let mut apps = Vec::with_capacity(listed.len());
    for app in listed {
        let ask = reached && Instant::now() < until;
        // `None`: deleted since the list was read.
        let Some((app_id, jwt)) = github::identify(state, &app.name, ask)? else {
            continue;
        };
        let owners = match jwt.map(|jwt| state.github.owners(jwt.as_bytes(), until)) {
            Some(Ok(owners)) => Some(owners),
            Some(Err(Unlisted::NotReached)) => {
                reached = false;
                None
            }
            Some(Err(Unlisted::NoList)) | None => None,
        };
        apps.push(App { name: app.name, app_id, owners });
    }
    Ok(apps)
}
