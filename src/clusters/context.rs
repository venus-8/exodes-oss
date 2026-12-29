//! `issueKubeContext`: a short token of an allowed pair, in a kubeconfig of its own. The answer
//! holds nothing of the master credential.

use super::token_request::{self, Failure, MINIMUM_SECONDS};
use super::{Limits, Stored, caused, kube_name, load, own};
use crate::audit::{self, Answer, Entry};
use crate::buffer::Buffer;
use crate::fields::{self, required};
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::time;
use kubeconfig::{Issued, Master};
use storage::{Error, Pair};

/// The cluster gets the request first and the record is written after: it names the expiry, which
/// only the cluster knows. Without the record the token is dropped, as it is when the server was
/// sealed or the cluster removed during the call. It cannot be revoked, so the record of that
/// refusal names it too.
pub fn context(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let cluster = required(body, "cluster")?;
    if !fields::is_name(cluster) {
        return Err(Refusal::bad_form("cluster"));
    }
    entry.record.cluster = Some(cluster.to_owned());
    // Both or neither: without them the cluster's only allowed pair is meant.
    let named = match (body.get("namespace"), body.get("service_account")) {
        (None, None) => None,
        _ => {
            let namespace = kube_name(body, "namespace")?;
            entry.record.namespace = Some(namespace.to_owned());
            let service_account = kube_name(body, "service_account")?;
            entry.record.service_account = Some(service_account.to_owned());
            Some(Pair {
                namespace: namespace.to_owned(),
                service_account: service_account.to_owned(),
            })
        }
    };
    let seconds = lifetime(body, &state.kube)?;

    let (Stored { master, allowed }, sealed_body) = load(state, cluster)?;
    // What an import without `allowed` stores; beside another pair the operator named it.
    let made_here = allowed == [own::pair()];
    let pair = match named {
        Some(pair) if allowed.contains(&pair) => pair,
        Some(_) => {
            return Err(Refusal::new(
                403,
                "pair_not_allowed",
                "Ask for a namespace and ServiceAccount pair that the operator allowed.",
            ));
        }
        None => match <[Pair; 1]>::try_from(allowed) {
            Ok([pair]) => pair,
            Err(_) => {
                return Err(Refusal::bad_request(
                    "The cluster has more than one allowed pair: send \"namespace\" and \
                     \"service_account\".",
                ));
            }
        },
    };
    let namespace = pair.namespace.as_str();
    let service_account = pair.service_account.as_str();
    entry.record.namespace = Some(namespace.to_owned());
    entry.record.service_account = Some(service_account.to_owned());
    let ask = || {
        token_request::request(&master, namespace, service_account, seconds, state.kube.timeout)
    };
    let issued = match ask() {
        // The cluster has lost what the import made: it is made again and asked once more.
        Err(Failure::Status(404)) if made_here && state.kube.recreate => {
            // The cluster is changed, so the record is written before.
            entry.write()?;
            own::create(&master, state.kube.timeout).map_err(|(_, failure)| refused(failure))?;
            ask()
        }
        answer => answer,
    }
    .map_err(refused)?;
    // The token lives from here on, so the record of a later refusal says which and how long.
    entry.token_exists = true;
    entry.record.expires_ms = issued.expires_ms;
    entry.record.token_fingerprint = Some(audit::fingerprint(issued.token.as_bytes())?);
    let now = state.clock.now_ms();
    let expires_ms = issued.lasting(now).ok_or_else(|| refused(Failure::BadAnswer))?;
    // The kubeconfig needs the server and the CA only: the credential is wiped here.
    let Master { server, ca_pem, credential } = master;
    drop(credential);
    let kubeconfig = kubeconfig::write(&Issued {
        cluster,
        user: service_account,
        server: &server,
        ca_pem: &ca_pem,
        namespace,
        token: &issued.token,
    })
    .map_err(|error| match error.refusal {
        kubeconfig::Refusal::Token => refused(Failure::BadAnswer),
        _ => Refusal::internal(),
    })?;
    let text = std::str::from_utf8(kubeconfig.as_bytes()).map_err(|_| Refusal::internal())?;

    // Under the seal, so that `seal` answers only after this record and a sealed server gives
    // nothing; under the lock of the removal, so that `deleteCluster` does the same.
    state
        .seal
        .with_openers(|_| {
            let _kept = state.kube.deletion.read().unwrap();
            match state.secrets.cluster(cluster) {
                Ok((_, sealed)) if sealed.body == sealed_body => {}
                Ok(_) | Err(Error::NotFound) => return Err(removed()),
                Err(_) => return Err(Refusal::internal()),
            }
            let written = entry.write()?;

            let mut out = Buffer::new();
            out.push(b"{\"kubeconfig\":");
            json::push_string(&mut out, text);
            out.push(b",\"expires_at\":");
            json::push_string(&mut out, &time::format(expires_ms));
            out.push(b",\"cluster\":");
            json::push_string(&mut out, cluster);
            out.push(b",\"namespace\":");
            json::push_string(&mut out, namespace);
            out.push(b",\"service_account\":");
            json::push_string(&mut out, service_account);
            out.push(b"}");
            Ok((written, out))
        })
        .map_err(|_| Refusal::of_status(503))?
}

fn removed() -> Refusal {
    Refusal::new(404, "cluster_not_found", "The cluster was removed during this request. Ask again.")
}

/// `ttl_seconds`, an integer within the bounds, or the default.
fn lifetime(body: &Object, limits: &Limits) -> Result<u64, Refusal> {
    let text = match body.get("ttl_seconds") {
        None => return Ok(limits.default_ttl.as_secs()),
        Some(Value::Number(text)) => std::str::from_utf8(text.as_bytes()).unwrap_or_default(),
        Some(_) => return Err(Refusal::bad_form("ttl_seconds")),
    };
    let digits = text.strip_prefix('-').unwrap_or(text);
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Refusal::bad_form("ttl_seconds"));
    }
    let maximum = limits.max_ttl.as_secs();
    match text.parse::<u64>() {
        Ok(seconds) if seconds >= MINIMUM_SECONDS && seconds <= maximum => Ok(seconds),
        _ => Err(Refusal::new(
            400,
            "ttl_out_of_range",
            &format!("Send \"ttl_seconds\" from {MINIMUM_SECONDS} to {maximum}."),
        )),
    }
}

/// Fixed texts: nothing the cluster answered is in them.
fn refused(failure: Failure) -> Refusal {
    let message = match failure {
        Failure::Status(_) => "The cluster refused to create the token. Tell the operator.",
        Failure::NotSent | Failure::Tls => {
            "The TLS connection to the cluster failed. Tell the operator."
        }
        Failure::TimedOut | Failure::Unreachable => "The cluster did not answer. Try again later.",
        Failure::BadAnswer => "The cluster did not answer with a usable token.",
    };
    caused(message, failure)
}
