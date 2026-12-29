//! GitHub Apps: the admin operations, and what an App's stored credential is. The private key is
//! opened for one request at a time and leaves in no answer.

mod api;
mod cache;
mod token;

pub use api::Unlisted;
pub use token::{issue, revoke};

use crate::audit::{Answer, Entry};
use crate::buffer::Buffer;
use crate::fields::{self, required, string};
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::time;
use envelope::Secret;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use storage::{Error, GithubApp, Kind, Sealed};
use upstream::KeyError;

/// How often an import seals again because a rewrap replaced the key in between.
const ATTEMPTS: usize = 3;
/// The bytes of the App id in front of the private key.
const ID_BYTES: usize = 8;

/// What the GitHub operations work with beyond the stores.
pub struct GitHub {
    url: String,
    /// Of one call.
    timeout: Duration,
    /// How long a kept token must still live to be given out again.
    least: Duration,
    cache: cache::Cache,
    /// Read while a token is handed out, written while an App is deleted or a revoked token is
    /// dropped: neither has answered while such a token is still to be given out. Taken after the
    /// key of the seal.
    apps: RwLock<()>,
}

impl GitHub {
    /// `url` is the base of the API without a final slash, as the settings check it.
    pub fn new(url: String, timeout: Duration, least: Duration) -> Self {
        let cache = cache::Cache::default();
        Self { url, timeout, least, cache, apps: RwLock::new(()) }
    }

    /// Holds the Apps alone while `meanwhile` runs and drops `token` before letting them go, as a
    /// revocation that comes first does.
    #[cfg(test)]
    pub fn forget_under_hold(&self, token: &[u8], meanwhile: impl FnOnce()) {
        let _apps = self.apps.write().unwrap();
        meanwhile();
        self.cache.forget_token(token);
    }

    /// Drops the kept tokens: a sealed server holds none.
    pub fn forget_all(&self) {
        self.cache.forget_all();
    }

    fn least_ms(&self) -> i64 {
        i64::try_from(self.least.as_millis()).unwrap_or(i64::MAX)
    }

    fn api(&self) -> api::Api<'_> {
        api::Api { base: &self.url, timeout: self.timeout }
    }

    /// The status GitHub answers the App of `jwt` with when asked about itself.
    pub fn check(&self, jwt: &[u8]) -> Result<u16, upstream::Error> {
        self.api().app_status(jwt)
    }

    /// The longest one call to GitHub takes.
    pub fn call_time(&self) -> Duration {
        self.timeout
    }

    /// The accounts the App of `jwt` is installed on; no call starts at or after `until`.
    pub fn owners(&self, jwt: &[u8], until: Instant) -> Result<Vec<String>, Unlisted> {
        self.api().owners(jwt, until)
    }
}

/// What is encrypted for an App: its id, big-endian, and the PEM of its private key. The id is
/// kept inside because the column of the database is bound to nothing: whoever can write to the
/// file could change it.
struct Credential(Secret);

impl Credential {
    fn new(app_id: u64, private_key: &[u8]) -> Self {
        let mut plain = Secret::zeroed(ID_BYTES + private_key.len());
        plain.as_bytes_mut()[..ID_BYTES].copy_from_slice(&app_id.to_be_bytes());
        plain.as_bytes_mut()[ID_BYTES..].copy_from_slice(private_key);
        Self(plain)
    }

    fn app_id(&self) -> Option<u64> {
        let bytes = self.0.as_bytes();
        if bytes.len() < ID_BYTES {
            return None;
        }
        let mut id = [0u8; ID_BYTES];
        id.copy_from_slice(&bytes[..ID_BYTES]);
        Some(u64::from_be_bytes(id))
    }

    /// The proof of being the App, good for a few minutes.
    fn jwt(&self, now_ms: i64) -> Result<Secret, KeyError> {
        let id = self.app_id().ok_or(KeyError::Unreadable)?;
        let seconds = u64::try_from(now_ms / 1000).map_err(|_| KeyError::Failed)?;
        upstream::sign_app_jwt(&self.0.as_bytes()[ID_BYTES..], id, seconds)
    }
}

/// The id of an App as its encrypted value has it, and, when `sign`, the proof of being it;
/// `None` when there is no such App. The private key is dropped before this returns.
pub fn identify(
    state: &State,
    name: &str,
    sign: bool,
) -> Result<Option<(u64, Option<Secret>)>, Refusal> {
    let Some((credential, _)) = open(state, name)? else {
        return Ok(None);
    };
    let app_id = credential.app_id().ok_or_else(Refusal::internal)?;
    let jwt = if sign {
        Some(credential.jwt(state.clock.now_ms()).map_err(|_| Refusal::internal())?)
    } else {
        None
    };
    Ok(Some((app_id, jwt)))
}

/// `listGithubApps`: the clear columns, in import order.
pub fn list(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    let apps = state.secrets.github_apps().map_err(|_| Refusal::internal())?;
    let written = entry.write()?;
    let mut out = Buffer::new();
    out.push(b"{\"github_apps\":[");
    for (at, app) in apps.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        push_app(&mut out, app);
    }
    out.push(b"]}");
    Ok((written, out))
}

/// `importGithubApp`. GitHub is asked before anything is stored.
pub fn import(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let name = app_name(required(body, "name")?, "name")?;
    entry.record.github_app = Some(name.to_owned());
    let app_id = app_id(body)?;
    let private_key = match body.get("private_key") {
        Some(Value::String(text)) => text.as_bytes(),
        _ => return Err(missing_or_bad(body, "private_key")),
    };
    upstream::check_app_key(private_key).map_err(|error| match error {
        KeyError::Failed => Refusal::internal(),
        _ => refused("Send the RSA private key of the App as GitHub gave it: PEM, no password."),
    })?;
    if taken(state, name)? {
        return Err(name_taken());
    }

    let now = state.clock.now_ms();
    let credential = Credential::new(app_id, private_key);
    let jwt = credential.jwt(now).map_err(|_| Refusal::internal())?;
    if state.github.api().app_id(jwt.as_bytes())? != Some(app_id) {
        return Err(refused("GitHub refused the key for this app_id. Check both."));
    }

    let app = GithubApp {
        name: name.to_owned(),
        // Checked to fit.
        app_id: app_id as i64,
        created_ms: now,
    };
    let written = entry.write()?;
    store(state, &app, &credential)?;

    let mut out = Buffer::new();
    push_app(&mut out, &app);
    Ok((written, out))
}

/// `deleteGithubApp`.
pub fn delete(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let name = app_name(required(body, "name")?, "name")?;
    entry.record.github_app = Some(name.to_owned());
    let written = entry.write()?;
    {
        let _apps = state.github.apps.write().unwrap();
        state.secrets.delete_github_app(name).map_err(|error| match error {
            Error::NotFound => app_not_found(),
            _ => Refusal::internal(),
        })?;
        state.github.cache.forget_app(name);
    }
    Ok((written, Buffer::from_slice(b"{\"deleted\":true}")))
}

fn store(state: &State, app: &GithubApp, credential: &Credential) -> Result<(), Refusal> {
    let place = seal::record(Kind::GithubApp, &app.name, 1);
    for _ in 0..ATTEMPTS {
        let sealed = state
            .seal
            .with_public_key(|key| envelope::seal(key, &place, credential.0.as_bytes()))
            .map_err(|_| Refusal::of_status(503))?
            .map_err(|_| Refusal::internal())?;
        let sealed = Sealed {
            key_id: sealed.key_id,
            wrapped_key: sealed.wrapped_key,
            body: sealed.body,
        };
        match state.secrets.add_github_app(app, &sealed) {
            Ok(()) => return Ok(()),
            // Either the name, or a rewrap replaced the key in between.
            Err(Error::Conflict) => {
                if taken(state, &app.name)? {
                    return Err(name_taken());
                }
            }
            Err(_) => return Err(Refusal::internal()),
        }
    }
    Err(Refusal::new(503, "busy", "Writes kept coming in. Try again."))
}

/// The credential of an App and the encrypted body it came from, `None` when there is no such
/// App. A copy: no network call may wait while the key is lent.
fn open(state: &State, name: &str) -> Result<Option<(Credential, Vec<u8>)>, Refusal> {
    let opened = state.seal.with_openers(|keys| {
        let (_, sealed) = match state.secrets.github_app(name) {
            Ok(found) => found,
            Err(Error::NotFound) => return Ok(None),
            Err(_) => return Err(Refusal::internal()),
        };
        let sealed = envelope::Sealed {
            key_id: sealed.key_id,
            wrapped_key: sealed.wrapped_key,
            body: sealed.body,
        };
        let place = seal::record(Kind::GithubApp, name, 1);
        envelope::open(keys, &place, &sealed)
            .map(|plain| Some((Credential(plain), sealed.body)))
            .map_err(|_| Refusal::internal())
    });
    opened.map_err(|_| Refusal::of_status(503))?
}

fn taken(state: &State, name: &str) -> Result<bool, Refusal> {
    let apps = state.secrets.github_apps().map_err(|_| Refusal::internal())?;
    Ok(apps.iter().any(|app| app.name == name))
}

fn app_name<'a>(text: &'a str, field: &str) -> Result<&'a str, Refusal> {
    if fields::is_name(text) { Ok(text) } else { Err(Refusal::bad_form(field)) }
}

/// An integer from 1 on that the database can hold, written in digits only.
fn app_id(body: &Object) -> Result<u64, Refusal> {
    let Some(Value::Number(text)) = body.get("app_id") else {
        return Err(missing_or_bad(body, "app_id"));
    };
    std::str::from_utf8(text.as_bytes())
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|id| *id >= 1 && *id <= i64::MAX as u64)
        .ok_or_else(|| Refusal::bad_form("app_id"))
}

fn missing_or_bad(body: &Object, name: &str) -> Refusal {
    match body.get(name) {
        None => Refusal::bad_request(&format!("Send the \"{name}\" field.")),
        Some(_) => Refusal::bad_form(name),
    }
}

fn push_app(out: &mut Buffer, app: &GithubApp) {
    out.push(b"{\"name\":");
    json::push_string(out, &app.name);
    out.push(format!(",\"app_id\":{},\"created_at\":", app.app_id).as_bytes());
    json::push_string(out, &time::format(app.created_ms));
    out.push(b"}");
}

fn refused(message: &str) -> Refusal {
    Refusal::new(422, "app_refused", message)
}

fn name_taken() -> Refusal {
    Refusal::new(409, "name_taken", "Choose another name.")
}

fn app_not_found() -> Refusal {
    Refusal::new(404, "app_not_found", "Use a name from GET /v1/admin/github-apps.")
}
