//! The cluster operations of the admin API, and what the server keeps of a cluster.
//!
//! The address of the API server, its CA, the credential and the allowed pairs are one encrypted
//! value, and a call uses that copy only. The clear columns of the database are bound to nothing,
//! so whoever can write to the file could otherwise send the credential to a host of their own or
//! allow another pair. The clear columns serve listing only.

mod context;
mod own;
mod token_request;

pub use context::context;
pub use token_request::{Failure, MINIMUM_SECONDS, get};

use crate::audit::{Answer, Entry};
use crate::buffer::Buffer;
use crate::fields::{self, required};
use crate::http::{Cause, Refusal};
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::settings::Settings;
use crate::time;
use envelope::Secret;
use kubeconfig::{Credential, Master};
use std::sync::RwLock;
use std::time::Duration;
use storage::{Cluster, Error, Kind, Pair};

/// How often a new value is sealed again because a rewrap replaced the key.
const ATTEMPTS: usize = 3;

/// What the cluster operations share: what the settings say of them, and their one lock.
pub struct Limits {
    /// Of one call to an API server.
    pub timeout: Duration,
    /// Asked for when a request names no lifetime.
    pub default_ttl: Duration,
    /// The longest a request may ask for.
    pub max_ttl: Duration,
    /// Whether a context makes a lost pair of [`own`] again. An import makes it either way.
    pub recreate: bool,
    /// Read while a context is recorded, written while a cluster is removed: a removal answers
    /// only when no context of that cluster can follow. Taken inside the seal's lock, never around
    /// it.
    pub deletion: RwLock<()>,
}

impl Limits {
    pub fn of(settings: &Settings) -> Self {
        Self {
            timeout: settings.upstream_timeout,
            default_ttl: settings.kube_token_default,
            max_ttl: settings.kube_token_max,
            recreate: settings.kube_recreate,
            deletion: RwLock::new(()),
        }
    }
}

/// The content of the encrypted value.
pub struct Stored {
    pub master: Master,
    pub allowed: Vec<Pair>,
}

/// `listClusters`.
pub fn list(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    let clusters = state.secrets.clusters().map_err(|_| Refusal::internal())?;
    let written = entry.write()?;
    let mut out = Buffer::new();
    out.push(b"{\"clusters\":[");
    for (at, cluster) in clusters.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        push_cluster(&mut out, cluster);
    }
    out.push(b"]}");
    Ok((written, out))
}

/// `importCluster`. Without `allowed` the pair of [`own`] is made and allowed. Nothing is stored
/// unless the API server gives a token for the first pair.
pub fn import(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let name = required(body, "name")?;
    if !fields::is_name(name) {
        return Err(Refusal::bad_form("name"));
    }
    entry.record.cluster = Some(name.to_owned());
    let text = required(body, "kubeconfig")?;
    let given = pairs(body)?;
    let make_own = given.is_none();
    let allowed = given.unwrap_or_else(|| vec![own::pair()]);
    let Some(first) = allowed.first() else {
        return Err(Refusal::bad_form("allowed"));
    };
    entry.record.namespace = Some(first.namespace.clone());
    entry.record.service_account = Some(first.service_account.clone());

    // The limit of a request body holds already.
    let master = kubeconfig::read(text, text.len())
        .map_err(|error| unusable(&error.to_string()))?;
    let value = encode(&master, &allowed).ok_or_else(|| unusable("a PEM block is not text"))?;
    // Before the call, so that a taken name costs none.
    if exists(state, name)? {
        return Err(name_taken());
    }
    // Making the pair changes the cluster, so its record is written before.
    let mut written = None;
    if make_own {
        written = Some(entry.write()?);
        own::create(&master, state.kube.timeout)
            .map_err(|(object, failure)| not_created(&object, failure))?;
    }
    // The token of this proof is dropped, and so wiped.
    token_request::request(
        &master,
        &first.namespace,
        &first.service_account,
        token_request::MINIMUM_SECONDS,
        state.kube.timeout,
    )
    .and_then(|token| token.lasting(state.clock.now_ms()).ok_or(Failure::BadAnswer))
    .map_err(not_proven)?;

    let cluster = Cluster {
        name: name.to_owned(),
        server: master.server.clone(),
        allowed,
        created_ms: state.clock.now_ms(),
    };
    let written = match written {
        Some(written) => written,
        None => entry.write()?,
    };
    add(state, &cluster, value.as_bytes())?;

    let mut out = Buffer::new();
    push_cluster(&mut out, &cluster);
    Ok((written, out))
}

/// `deleteCluster`.
pub fn delete(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let name = required(body, "name")?;
    if !fields::is_name(name) {
        return Err(Refusal::bad_form("name"));
    }
    entry.record.cluster = Some(name.to_owned());
    let written = entry.write()?;
    let _removing = state.kube.deletion.write().unwrap();
    state.secrets.delete_cluster(name).map_err(|error| match error {
        Error::NotFound => not_found(),
        _ => Refusal::internal(),
    })?;
    Ok((written, Buffer::from_slice(b"{\"deleted\":true}")))
}

fn exists(state: &State, name: &str) -> Result<bool, Refusal> {
    match state.secrets.cluster(name) {
        Ok(_) => Ok(true),
        Err(Error::NotFound) => Ok(false),
        Err(_) => Err(Refusal::internal()),
    }
}

/// Seals the value and stores it. The store refuses one that a rewrap left on the old key, and it
/// is sealed again for the new one.
fn add(state: &State, cluster: &Cluster, value: &[u8]) -> Result<(), Refusal> {
    let record = seal::record(Kind::Cluster, &cluster.name, 1);
    for _ in 0..ATTEMPTS {
        let sealed = state
            .seal
            .with_public_key(|key| envelope::seal(key, &record, value))
            .map_err(|_| Refusal::of_status(503))?
            .map_err(|_| Refusal::internal())?;
        let sealed = storage::Sealed {
            key_id: sealed.key_id,
            wrapped_key: sealed.wrapped_key,
            body: sealed.body,
        };
        match state.secrets.add_cluster(cluster, &sealed) {
            Ok(()) => return Ok(()),
            Err(Error::Conflict) => {
                if exists(state, &cluster.name)? {
                    return Err(name_taken());
                }
            }
            Err(_) => return Err(Refusal::internal()),
        }
    }
    Err(Refusal::new(503, "busy", "Writes kept coming in. Try again."))
}

/// The decrypted value of a cluster, and the sealed body it came from, which a rewrap keeps and a
/// new import does not. The seal is not held after this returns, so that nobody waits for a cluster
/// to answer.
pub fn load(state: &State, name: &str) -> Result<(Stored, Vec<u8>), Refusal> {
    // Read inside, so that a rewrap does not replace the key between the two.
    let (value, body) = state
        .seal
        .with_openers(|keys| {
            let (_, sealed) = state.secrets.cluster(name).map_err(|error| match error {
                Error::NotFound => not_found(),
                _ => Refusal::internal(),
            })?;
            let body = sealed.body.clone();
            let sealed = envelope::Sealed {
                key_id: sealed.key_id,
                wrapped_key: sealed.wrapped_key,
                body: sealed.body,
            };
            let value = envelope::open(keys, &seal::record(Kind::Cluster, name, 1), &sealed)
                .map_err(|_| Refusal::internal())?;
            Ok::<_, Refusal>((value, body))
        })
        .map_err(|_| Refusal::of_status(503))??;
    let stored = decode(value.as_bytes()).ok_or_else(Refusal::internal)?;
    Ok((stored, body))
}

/// The allowed pairs of a cluster as its encrypted value has them; `None` when there is no such
/// cluster.
pub fn allowed(state: &State, name: &str) -> Result<Option<Vec<Pair>>, Refusal> {
    match load(state, name) {
        Ok((stored, _)) => Ok(Some(stored.allowed)),
        Err(refusal) if refusal.status == 404 => Ok(None),
        Err(refusal) => Err(refusal),
    }
}

/// `None` when a PEM block or the token is not text.
fn encode(master: &Master, allowed: &[Pair]) -> Option<Buffer> {
    let text = |bytes| std::str::from_utf8(bytes).ok();
    let mut out = Buffer::new();
    out.push(b"{\"server\":");
    json::push_string(&mut out, &master.server);
    out.push(b",\"ca\":");
    json::push_string(&mut out, text(&master.ca_pem)?);
    match &master.credential {
        Credential::Token(token) => {
            out.push(b",\"token\":");
            json::push_string(&mut out, text(token.as_bytes())?);
        }
        Credential::ClientCertificate { certificate_pem, key_pem } => {
            out.push(b",\"certificate\":");
            json::push_string(&mut out, text(certificate_pem)?);
            out.push(b",\"key\":");
            json::push_string(&mut out, text(key_pem.as_bytes())?);
        }
    }
    out.push(b",\"allowed\":");
    push_pairs(&mut out, allowed);
    out.push(b"}");
    Some(out)
}

/// What `encode` wrote.
fn decode(value: &[u8]) -> Option<Stored> {
    let Some(Value::Object(object)) = json::parse(value) else {
        return None;
    };
    let bytes = |name: &str| match object.get(name) {
        Some(Value::String(text)) => Some(text.as_bytes()),
        _ => None,
    };
    let server = std::str::from_utf8(bytes("server")?).ok()?.to_owned();
    let ca_pem = bytes("ca")?.to_vec();
    let credential = match bytes("token") {
        Some(token) => Credential::Token(Secret::copy_of(token)),
        None => Credential::ClientCertificate {
            certificate_pem: bytes("certificate")?.to_vec(),
            key_pem: Secret::copy_of(bytes("key")?),
        },
    };
    let allowed = match object.get("allowed") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Object(pair) => read_pair(pair).ok(),
                _ => None,
            })
            .collect::<Option<Vec<Pair>>>()?,
        _ => return None,
    };
    Some(Stored { master: Master { server, ca_pem, credential }, allowed })
}

/// The member `allowed` of an import; `None` when it is absent.
fn pairs(body: &Object) -> Result<Option<Vec<Pair>>, Refusal> {
    let items = match body.get("allowed") {
        Some(Value::Array(items)) if !items.is_empty() => items,
        Some(_) => return Err(Refusal::bad_form("allowed")),
        None => return Ok(None),
    };
    items
        .iter()
        .map(|item| match item {
            Value::Object(pair) => {
                fields::only(pair, &["namespace", "service_account"])?;
                read_pair(pair)
            }
            _ => Err(Refusal::bad_form("allowed")),
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

fn read_pair(pair: &Object) -> Result<Pair, Refusal> {
    Ok(Pair {
        namespace: kube_name(pair, "namespace")?.to_owned(),
        service_account: kube_name(pair, "service_account")?.to_owned(),
    })
}

/// A member of the schema `KubeName`. Such a name goes into the path of a URL: it holds no slash
/// and starts and ends with a letter or a digit, so it is no dot segment.
fn kube_name<'a>(body: &'a Object, name: &str) -> Result<&'a str, Refusal> {
    let text = required(body, name)?;
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = text.as_bytes();
    let good = bytes.len() >= 1
        && bytes.len() <= 253
        && plain(&bytes[0])
        && plain(&bytes[bytes.len() - 1])
        && bytes.iter().all(|byte| plain(byte) || *byte == b'-' || *byte == b'.');
    if good { Ok(text) } else { Err(Refusal::bad_form(name)) }
}

fn push_cluster(out: &mut Buffer, cluster: &Cluster) {
    out.push(b"{\"name\":");
    json::push_string(out, &cluster.name);
    out.push(b",\"server\":");
    json::push_string(out, &cluster.server);
    out.push(b",\"allowed\":");
    push_pairs(out, &cluster.allowed);
    out.push(b",\"created_at\":");
    json::push_string(out, &time::format(cluster.created_ms));
    out.push(b"}");
}

pub fn push_pairs(out: &mut Buffer, pairs: &[Pair]) {
    out.push(b"[");
    for (at, pair) in pairs.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        out.push(b"{\"namespace\":");
        json::push_string(out, &pair.namespace);
        out.push(b",\"service_account\":");
        json::push_string(out, &pair.service_account);
        out.push(b"}");
    }
    out.push(b"]");
}

fn not_found() -> Refusal {
    Refusal::new(404, "cluster_not_found", "Use the name of an imported cluster.")
}

fn name_taken() -> Refusal {
    Refusal::new(409, "name_taken", "Choose another name.")
}

/// `rule` is a text of this program or of the reader, never anything of the file.
fn unusable(rule: &str) -> Refusal {
    Refusal::new(422, "kubeconfig_refused", &format!("The kubeconfig is refused: {rule}."))
}

/// Why the pair of exodes' own could not be made; `object` is one of its three.
fn not_created(object: &str, failure: Failure) -> Refusal {
    match failure {
        Failure::Status(401) => not_proven(failure),
        Failure::Status(status) if status >= 400 && status < 500 && status != 429 => Refusal::new(
            422,
            "pair_check_failed",
            &format!(
                "The API server refused to create the {object}. Import a kubeconfig that may, \
                 or name existing pairs in \"allowed\"."
            ),
        ),
        Failure::Status(_) | Failure::BadAnswer => {
            caused(&format!("The API server did not create the {object}."), failure)
        }
        _ => not_proven(failure),
    }
}

/// The cluster as the upstream that failed; what the call did goes to the line of the request.
fn caused(message: &str, failure: Failure) -> Refusal {
    Refusal::upstream(
        message,
        Cause { upstream: "kubernetes", failure: failure.kind(), status: failure.status() },
    )
}

/// Why an import was not proven. The messages are fixed texts: nothing the cluster answered is in
/// them.
fn not_proven(failure: Failure) -> Refusal {
    let refused = |message| Refusal::new(422, "pair_check_failed", message);
    let upstream = |message| caused(message, failure);
    match failure {
        Failure::Status(401) => refused("The API server does not accept the credential."),
        Failure::Status(403) => refused(
            "The credential may not create a token for the first allowed pair. Check its RBAC.",
        ),
        Failure::Status(404) => refused(
            "The namespace or the ServiceAccount of the first allowed pair does not exist.",
        ),
        Failure::Status(status) if status >= 400 && status < 500 && status != 429 => {
            refused("The API server refused a token for the first allowed pair.")
        }
        Failure::NotSent => unusable("its server or its credential cannot be used for a call"),
        Failure::Tls => upstream(
            "The TLS connection to the API server failed. Check the server address, the CA and the \
             client certificate.",
        ),
        Failure::TimedOut | Failure::Unreachable => upstream("The API server did not answer."),
        Failure::Status(_) | Failure::BadAnswer => {
            upstream("The API server did not answer with a token.")
        }
    }
}
