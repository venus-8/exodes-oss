//! `issueGithubToken` and `revokeGithubToken`. A token is asked for as narrow as the consumer says
//! or not given at all, and it leaves only with its record.

use super::api::{Asked, Issued, MAX_TOKEN};
use super::cache::Key;
use super::{app_name, open};
use crate::audit::{self, Answer, Entry};
use crate::buffer::Buffer;
use crate::fields::{required, string};
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::time;
use envelope::Secret;
use storage::Error;

/// The limits of the contract.
const MAX_OWNER: usize = 39;
const MAX_REPOSITORIES: usize = 500;
const MAX_REPOSITORY: usize = 100;

/// The App that serves a request, as it was when it was chosen.
struct Chosen {
    app: String,
    /// The body of its encrypted credential: another one under the same name is another App.
    sealed: Vec<u8>,
    jwt: Secret,
    installation: u64,
    /// The owner as GitHub spells it.
    login: String,
}

pub fn issue(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let owner = required(body, "owner")?;
    if !is_owner(owner) {
        return Err(Refusal::bad_form("owner"));
    }
    entry.record.github_owner = Some(owner.to_owned());
    let named = match string(body, "app")? {
        None => None,
        Some(name) => Some(app_name(name, "app")?),
    };
    entry.record.github_app = named.map(str::to_owned);
    let asked = Asked { repositories: repositories(body)?, permissions: permissions(body)? };
    entry.record.github_repositories = asked.repositories.clone();
    entry.record.github_permissions = asked.permissions.clone();
    let consumer = entry.record.consumer_id.clone().ok_or_else(Refusal::internal)?;

    let github = &state.github;
    // Before the App is read: a clearing from here on keeps the new token out of the cache.
    let generation = github.cache.generation();
    let chosen = choose(state, named, owner)?;
    entry.record.github_app = Some(chosen.app.clone());
    entry.record.github_owner = Some(chosen.login.clone());
    let key = Key {
        consumer,
        app: chosen.app.clone(),
        installation: chosen.installation,
        asked,
    };

    let now = state.clock.now_ms();
    let least = github.least_ms();
    // Read only under the Apps, which `revoke` takes alone to drop a token: one that was dropped
    // until then is not given out, and a later revocation waits for this answer.
    let kept = while_valid(state, &chosen, || {
        let token = github.cache.get(&key, now, least);
        token.map(|token| answer(entry, &chosen.app, owner, &token, true)).transpose()
    })?;
    if let Some(kept) = kept {
        return Ok(kept);
    }
    let (jwt, installation) = (chosen.jwt.as_bytes(), chosen.installation);
    let token = github.api().create_token(jwt, installation, &key.asked, &state.clock)?;
    let given = while_valid(state, &chosen, || {
        let done = answer(entry, &chosen.app, owner, &token, false)?;
        // Here, so that a seal or a deletion that comes after clears it too.
        github.cache.insert(generation, key, token.copy(), now, least);
        Ok(done)
    });
    if given.is_err() {
        // Nobody gets it, so it should not live. Its end comes within the hour anyway.
        let _ = github.api().revoke(token.token.as_bytes());
    }
    given
}

/// Runs `give` only while the server is unsealed and the chosen App is there. The key is lent and
/// the Apps are held meanwhile, so a seal, a deletion and a revocation wait for what `give` writes.
/// `give` must not call the seal, and nothing here calls GitHub.
fn while_valid<T, G>(state: &State, chosen: &Chosen, give: G) -> Result<T, Refusal>
where
    G: FnOnce() -> Result<T, Refusal>,
{
    let given = state.seal.with_openers(|_| {
        let _apps = state.github.apps.read().unwrap();
        match state.secrets.github_app(&chosen.app) {
            Ok((_, sealed)) if sealed.body == chosen.sealed => give(),
            Ok(_) | Err(Error::NotFound) => Err(Refusal::new(
                404,
                "app_not_found",
                "The App was deleted or replaced meanwhile. Ask again.",
            )),
            Err(_) => Err(Refusal::internal()),
        }
    });
    given.map_err(|_| Refusal::of_status(503))?
}

/// The token is that of the caller: no rule says whose tokens one may revoke.
pub fn revoke(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let token = required(body, "token")?;
    if token.is_empty()
        || token.len() > MAX_TOKEN
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(Refusal::bad_form("token"));
    }
    entry.record.token_fingerprint = Some(audit::fingerprint(token.as_bytes())?);
    let written = entry.write()?;
    // Before the call: whatever comes of it, the token is not given out again. With the Apps alone,
    // so that a request that is giving it out has answered first.
    {
        let _apps = state.github.apps.write().unwrap();
        state.github.cache.forget_token(token.as_bytes());
    }
    if !state.github.api().revoke(token.as_bytes())? {
        return Err(Refusal::new(
            404,
            "token_unknown",
            "GitHub does not accept this token: it has expired or is revoked.",
        ));
    }
    Ok((written, Buffer::from_slice(b"{\"revoked\":true}")))
}

/// The App that serves `owner`: the named one, or the first in import order that is installed.
fn choose(state: &State, named: Option<&str>, owner: &str) -> Result<Chosen, Refusal> {
    let apps = state.secrets.github_apps().map_err(|_| Refusal::internal())?;
    let mut names: Vec<String> = apps.into_iter().map(|app| app.name).collect();
    if let Some(named) = named {
        names.retain(|name| name == named);
        if names.is_empty() {
            return Err(Refusal::new(
                404,
                "app_not_found",
                "No App has this name. Check it, or leave \"app\" out.",
            ));
        }
    }
    for name in names {
        // The private key is dropped here, before GitHub is asked anything.
        let (jwt, sealed) = {
            // `None`: deleted since the list was read.
            let Some((credential, sealed)) = open(state, &name)? else {
                continue;
            };
            let now = state.clock.now_ms();
            (credential.jwt(now).map_err(|_| Refusal::internal())?, sealed)
        };
        if let Some((installation, login)) =
            state.github.api().installation(jwt.as_bytes(), owner)?
        {
            return Ok(Chosen { app: name, sealed, jwt, installation, login });
        }
    }
    Err(super::api::not_installed())
}

/// Writes the record of the issue and gives the answer.
fn answer(
    entry: &mut Entry,
    app: &str,
    owner: &str,
    token: &Issued,
    cached: bool,
) -> Result<Answer, Refusal> {
    let text = std::str::from_utf8(token.token.as_bytes()).map_err(|_| Refusal::internal())?;
    entry.record.github_repositories = token.repositories.clone();
    entry.record.github_permissions = Some(token.permissions.clone());
    entry.record.expires_ms = Some(token.expires_ms);
    entry.record.token_fingerprint = Some(audit::fingerprint(token.token.as_bytes())?);
    let written = entry.write()?;

    let mut out = Buffer::with_capacity(1024);
    out.push(b"{\"token\":");
    json::push_string(&mut out, text);
    out.push(b",\"expires_at\":");
    json::push_string(&mut out, &time::format(token.expires_ms));
    out.push(b",\"app\":");
    json::push_string(&mut out, app);
    out.push(b",\"owner\":");
    json::push_string(&mut out, owner);
    out.push(b",\"repositories\":");
    match &token.repositories {
        None => out.push(b"null"),
        Some(names) => {
            out.push(b"[");
            for (at, name) in names.iter().enumerate() {
                if at > 0 {
                    out.push(b",");
                }
                json::push_string(&mut out, name);
            }
            out.push(b"]");
        }
    }
    out.push(b",\"permissions\":{");
    for (at, (name, level)) in token.permissions.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        json::push_string(&mut out, name);
        out.push(b":");
        json::push_string(&mut out, level);
    }
    out.push(if cached { b"},\"cached\":true}" } else { b"},\"cached\":false}" });
    Ok((written, out))
}

/// The owner becomes a part of a path at GitHub, so only what a login can hold is taken.
fn is_owner(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_OWNER
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Sorted and without doubles, so that two orders of one request are one request.
fn repositories(body: &Object) -> Result<Option<Vec<String>>, Refusal> {
    let bad = || Refusal::bad_form("repositories");
    let items = match body.get("repositories") {
        None => return Ok(None),
        Some(Value::Array(items)) if !items.is_empty() && items.len() <= MAX_REPOSITORIES => items,
        Some(_) => return Err(bad()),
    };
    let mut names = Vec::with_capacity(items.len());
    for item in items.iter() {
        let Value::String(name) = item else {
            return Err(bad());
        };
        let name = std::str::from_utf8(name.as_bytes()).map_err(|_| bad())?;
        if name.is_empty() || name.chars().count() > MAX_REPOSITORY {
            return Err(bad());
        }
        names.push(name.to_owned());
    }
    names.sort();
    names.dedup();
    Ok(Some(names))
}

/// Sorted by name. An empty object is refused: to GitHub it could mean everything.
fn permissions(body: &Object) -> Result<Option<Vec<(String, String)>>, Refusal> {
    let bad = || Refusal::bad_form("permissions");
    let object = match body.get("permissions") {
        None => return Ok(None),
        Some(Value::Object(object)) if !object.members().is_empty() => object,
        Some(_) => return Err(bad()),
    };
    let mut pairs = Vec::new();
    for (name, level) in object.members().iter() {
        let Value::String(level) = level else {
            return Err(bad());
        };
        let name = std::str::from_utf8(name.as_bytes()).map_err(|_| bad())?;
        let level = std::str::from_utf8(level.as_bytes()).map_err(|_| bad())?;
        if name.is_empty() || !matches!(level, "read" | "write" | "admin") {
            return Err(bad());
        }
        pairs.push((name.to_owned(), level.to_owned()));
    }
    pairs.sort();
    Ok(Some(pairs))
}
