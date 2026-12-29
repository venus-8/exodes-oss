//! The calls to the GitHub API. What GitHub answers is read here and goes into no message and no
//! log line. A redirect is an answer like any other status that is not expected.

use crate::buffer::Buffer;
use crate::clusters::Failure;
use crate::http::{Cause, Refusal};
use crate::json::{self, Object, Value};
use crate::time::{self, Clock};
use envelope::Secret;
use std::time::{Duration, Instant};
use upstream::{Client, Error, Header, Method, Request, Trust};

/// The longest answer that is taken when it names no repository.
const ANSWER: usize = 256 * 1024;
/// What GitHub says about one repository of a narrowed token, with room to spare.
const PER_REPOSITORY: usize = 8 * 1024;
/// The longest token that is taken from GitHub or given to it, as the contract says.
pub const MAX_TOKEN: usize = 4096;
/// The longest login taken from GitHub into the audit log.
const MAX_LOGIN: usize = 100;
/// GitHub's longest page.
const PER_PAGE: usize = 100;
/// The pages of installations that are read. A longer list is not known: a part of it would read
/// as all of it.
const MAX_PAGES: usize = 20;
/// What GitHub says about one installation, with room to spare.
const PER_INSTALLATION: usize = 8 * 1024;

/// Why the accounts of an App are not known.
pub enum Unlisted {
    /// GitHub was not reached or did not answer in time, which holds for any App.
    NotReached,
    /// No complete list: a refusal, an answer that cannot be read, too many pages or no time left.
    NoList,
}

/// What a token is narrowed to, sorted; `None` leaves that side as the installation has it.
#[derive(Clone, PartialEq, Eq)]
pub struct Asked {
    pub repositories: Option<Vec<String>>,
    /// Name and level.
    pub permissions: Option<Vec<(String, String)>>,
}

/// A token as GitHub gave it. No `Debug`: it holds the token.
pub struct Issued {
    pub token: Secret,
    pub expires_ms: i64,
    /// `None`: every repository of the installation.
    pub repositories: Option<Vec<String>>,
    pub permissions: Vec<(String, String)>,
}

impl Issued {
    pub fn copy(&self) -> Issued {
        Issued {
            token: Secret::copy_of(self.token.as_bytes()),
            expires_ms: self.expires_ms,
            repositories: self.repositories.clone(),
            permissions: self.permissions.clone(),
        }
    }
}

pub fn not_installed() -> Refusal {
    Refusal::new(
        404,
        "not_installed",
        "The App is not installed on this owner. Check the owner, or install the App there.",
    )
}

pub struct Api<'a> {
    pub base: &'a str,
    /// Of one call.
    pub timeout: Duration,
}

/// `failure` is for the line of the request.
pub fn upstream_error(failure: Failure) -> Refusal {
    let message = "GitHub did not answer as expected. Try again later.";
    Refusal::upstream(
        message,
        Cause { upstream: "github", failure: failure.kind(), status: failure.status() },
    )
}

/// An answer that cannot be read or is not what was asked for.
fn bad_answer() -> Refusal {
    upstream_error(Failure::BadAnswer)
}

impl Api<'_> {
    /// The id of the App that `jwt` speaks for; `None` when GitHub refuses the JWT.
    pub fn app_id(&self, jwt: &[u8]) -> Result<Option<u64>, Refusal> {
        let answer = self.send(Method::Get, "/app", jwt, None, ANSWER)?;
        match answer.status {
            200 => Ok(Some(id_of(&object(answer.body.as_bytes())?)?)),
            // 404: no App has this id.
            401 | 404 => Ok(None),
            status => Err(upstream_error(Failure::Status(status))),
        }
    }

    /// The installation of the App of `jwt` on `owner` and the login as GitHub spells it, `None`
    /// when it has none. GitHub has one path for users and one for organisations. An answer about
    /// another account is not taken.
    pub fn installation(&self, jwt: &[u8], owner: &str) -> Result<Option<(u64, String)>, Refusal> {
        for kind in ["users", "orgs"] {
            let path = format!("/{kind}/{owner}/installation");
            let answer = self.send(Method::Get, &path, jwt, None, ANSWER)?;
            match answer.status {
                200 => {
                    let found = installation_of(&object(answer.body.as_bytes())?)?;
                    // Logins differ in more than letter case when they differ.
                    if !found.1.eq_ignore_ascii_case(owner) {
                        return Err(bad_answer());
                    }
                    return Ok(Some(found));
                }
                404 => {}
                status => return Err(upstream_error(Failure::Status(status))),
            }
        }
        Ok(None)
    }

    /// The accounts the App of `jwt` is installed on, without the suspended installations, which
    /// give no token. No call starts at or after `until`.
    pub fn owners(&self, jwt: &[u8], until: Instant) -> Result<Vec<String>, Unlisted> {
        let limit = ANSWER + PER_PAGE * PER_INSTALLATION;
        let mut owners = Vec::new();
        for page in 1..=MAX_PAGES {
            if Instant::now() >= until {
                return Err(Unlisted::NoList);
            }
            let path = format!("/app/installations?per_page={PER_PAGE}&page={page}");
            let answer = self.call(Method::Get, &path, jwt, None, limit).map_err(|error| {
                match error {
                    Error::Unreachable | Error::Tls | Error::TimedOut => Unlisted::NotReached,
                    _ => Unlisted::NoList,
                }
            })?;
            if answer.status != 200 {
                return Err(Unlisted::NoList);
            }
            let Some(Value::Array(items)) = json::parse(answer.body.as_bytes()) else {
                return Err(Unlisted::NoList);
            };
            for item in items.iter() {
                let Value::Object(installation) = item else {
                    return Err(Unlisted::NoList);
                };
                if matches!(installation.get("suspended_at"), Some(Value::String(_))) {
                    continue;
                }
                let (_, login) = installation_of(installation).map_err(|_| Unlisted::NoList)?;
                owners.push(login);
            }
            if items.len() < PER_PAGE {
                return Ok(owners);
            }
        }
        Err(Unlisted::NoList)
    }

    /// A new token of an installation, narrowed to `asked`. An answer that is wider or narrower
    /// than that, that does not say what it gave or whose end has passed is not passed on: its
    /// token is revoked.
    pub fn create_token(
        &self,
        jwt: &[u8],
        installation: u64,
        asked: &Asked,
        clock: &Clock,
    ) -> Result<Issued, Refusal> {
        let path = format!("/app/installations/{installation}/access_tokens");
        let body = token_request(asked);
        let repositories = asked.repositories.as_ref().map_or(0, |names| names.len());
        let limit = ANSWER + repositories * PER_REPOSITORY;
        let answer = self.send(Method::Post, &path, jwt, Some(body.as_bytes()), limit)?;
        match answer.status {
            200 | 201 => {}
            422 => {
                return Err(Refusal::new(
                    422,
                    "permission_refused",
                    "GitHub refused the repositories or permissions. Ask for what the App has there.",
                ));
            }
            // Gone since it was looked up.
            404 => return Err(not_installed()),
            status => return Err(upstream_error(Failure::Status(status))),
        }
        let object = object(answer.body.as_bytes())?;
        let token = match object.get("token") {
            Some(Value::String(token))
                if token.len() >= 1
                    && token.len() <= MAX_TOKEN
                    && token.as_bytes().iter().all(|byte| byte.is_ascii_graphic()) =>
            {
                Secret::copy_of(token.as_bytes())
            }
            _ => return Err(bad_answer()),
        };
        match granted(&object, asked).filter(|(expires_ms, ..)| *expires_ms > clock.now_ms()) {
            Some((expires_ms, repositories, permissions)) => {
                Ok(Issued { token, expires_ms, repositories, permissions })
            }
            None => {
                let _ = self.revoke(token.as_bytes());
                Err(bad_answer())
            }
        }
    }

    /// Revokes an installation token; `false` when GitHub does not accept it any more.
    pub fn revoke(&self, token: &[u8]) -> Result<bool, Refusal> {
        let answer = self.send(Method::Delete, "/installation/token", token, None, ANSWER)?;
        match answer.status {
            204 => Ok(true),
            401 => Ok(false),
            status => Err(upstream_error(Failure::Status(status))),
        }
    }

    fn send(
        &self,
        method: Method,
        path: &str,
        bearer: &[u8],
        body: Option<&[u8]>,
        answer_limit: usize,
    ) -> Result<upstream::Answer, Refusal> {
        self.call(method, path, bearer, body, answer_limit)
            .map_err(|error| upstream_error(error.into()))
    }

    fn call(
        &self,
        method: Method,
        path: &str,
        bearer: &[u8],
        body: Option<&[u8]>,
        answer_limit: usize,
    ) -> Result<upstream::Answer, Error> {
        let url = format!("{}{path}", self.base);
        let mut authorization = Buffer::with_capacity(bearer.len() + 7);
        authorization.push(b"Bearer ");
        authorization.push(bearer);
        let mut headers = vec![
            Header { name: "Authorization", value: authorization.as_bytes() },
            Header { name: "Accept", value: b"application/vnd.github+json" },
            Header { name: "X-GitHub-Api-Version", value: b"2022-11-28" },
            // GitHub refuses a request without one.
            Header { name: "User-Agent", value: b"exodes" },
        ];
        if body.is_some() {
            headers.push(Header { name: "Content-Type", value: b"application/json" });
        }
        // Plain http reaches a loopback address only, as the setting allows.
        let client = Client::with_loopback_http(Trust::System, None, self.timeout, answer_limit);
        client.send(&Request { method, url: &url, headers: &headers, body })
    }
}

fn token_request(asked: &Asked) -> Buffer {
    let mut out = Buffer::from_slice(b"{");
    if let Some(names) = &asked.repositories {
        out.push(b"\"repositories\":[");
        for (at, name) in names.iter().enumerate() {
            if at > 0 {
                out.push(b",");
            }
            json::push_string(&mut out, name);
        }
        out.push(b"]");
    }
    if let Some(pairs) = &asked.permissions {
        if asked.repositories.is_some() {
            out.push(b",");
        }
        out.push(b"\"permissions\":{");
        for (at, (name, level)) in pairs.iter().enumerate() {
            if at > 0 {
                out.push(b",");
            }
            json::push_string(&mut out, name);
            out.push(b":");
            json::push_string(&mut out, level);
        }
        out.push(b"}");
    }
    out.push(b"}");
    out
}

/// When a token ends and what it is good for; `None` when the answer does not say so or gives
/// more or less than `asked`.
fn granted(
    answer: &Object,
    asked: &Asked,
) -> Option<(i64, Option<Vec<String>>, Vec<(String, String)>)> {
    let expires_ms = time::parse(string(answer.get("expires_at")?)?)?;
    let Value::Object(map) = answer.get("permissions")? else {
        return None;
    };
    let mut permissions = Vec::new();
    for (name, level) in map.members().iter() {
        let name = std::str::from_utf8(name.as_bytes()).ok()?;
        let level = string(level)?;
        if let Some(wanted) = &asked.permissions {
            let within = match wanted.iter().find(|(known, _)| known == name) {
                Some((_, most)) => rank(level).is_some_and(|level| Some(level) <= rank(most)),
                // GitHub adds it to every token.
                None => name == "metadata" && level == "read",
            };
            if !within {
                return None;
            }
        }
        permissions.push((name.to_owned(), level.to_owned()));
    }
    permissions.sort();
    // Nothing asked for is missing and nothing is lower; higher was refused above.
    if let Some(wanted) = &asked.permissions {
        if !wanted.iter().all(|pair| permissions.contains(pair)) {
            return None;
        }
    }
    let Some(wanted) = &asked.repositories else {
        return Some((expires_ms, None, permissions));
    };
    if string(answer.get("repository_selection")?)? != "selected" {
        return None;
    }
    let Value::Array(items) = answer.get("repositories")? else {
        return None;
    };
    let mut names = Vec::new();
    for item in items.iter() {
        let Value::Object(repository) = item else {
            return None;
        };
        let name = string(repository.get("name")?)?;
        // GitHub compares names without case and answers with its own.
        if !wanted.iter().any(|wanted| wanted.eq_ignore_ascii_case(name)) {
            return None;
        }
        names.push(name.to_owned());
    }
    // Every one asked for is there: `asked` holds one at least.
    let given = |wanted: &String| names.iter().any(|name| wanted.eq_ignore_ascii_case(name));
    if !wanted.iter().all(given) {
        return None;
    }
    names.sort();
    Some((expires_ms, Some(names), permissions))
}

fn rank(level: &str) -> Option<u8> {
    match level {
        "read" => Some(1),
        "write" => Some(2),
        "admin" => Some(3),
        _ => None,
    }
}

fn string(value: &Value) -> Option<&str> {
    match value {
        Value::String(text) => std::str::from_utf8(text.as_bytes()).ok(),
        _ => None,
    }
}

fn installation_of(answer: &Object) -> Result<(u64, String), Refusal> {
    let login = match answer.get("account") {
        Some(Value::Object(account)) => account.get("login").and_then(string),
        _ => None,
    };
    match login {
        Some(login) if !login.is_empty() && login.len() <= MAX_LOGIN => {
            Ok((id_of(answer)?, login.to_owned()))
        }
        _ => Err(bad_answer()),
    }
}

fn object(body: &[u8]) -> Result<Object, Refusal> {
    match json::parse(body) {
        Some(Value::Object(object)) => Ok(object),
        _ => Err(bad_answer()),
    }
}

fn id_of(object: &Object) -> Result<u64, Refusal> {
    let Some(Value::Number(text)) = object.get("id") else {
        return Err(bad_answer());
    };
    std::str::from_utf8(text.as_bytes())
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or_else(bad_answer)
}

impl Api<'_> {
    /// The status of `GET /app` with `jwt`; nothing else of the answer is used.
    pub fn app_status(&self, jwt: &[u8]) -> Result<u16, Error> {
        self.call(Method::Get, "/app", jwt, None, ANSWER).map(|answer| answer.status)
    }
}
