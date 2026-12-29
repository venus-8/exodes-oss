//! The consumer operations of the admin API.

use crate::audit::{self, Answer, Entry};
use crate::auth::{self, Role};
use crate::buffer::Buffer;
use crate::fields::{self, required, string};
use crate::http::Refusal;
use crate::json::{self, Object};
use crate::router::State;
use crate::time;
use storage::{Consumer, Error};

/// The answer of `listConsumers`.
pub fn list(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    let consumers = state.secrets.consumers().map_err(|_| Refusal::internal())?;
    let written = entry.write()?;
    let mut out = Buffer::new();
    out.push(b"{\"consumers\":[");
    for (at, consumer) in consumers.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        push_consumer(&mut out, consumer);
    }
    out.push(b"]}");
    Ok((written, out))
}

/// `createConsumer`. The token is in this answer and nowhere else.
pub fn create(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let name = required(body, "name")?;
    if !fields::is_name(name) {
        return Err(Refusal::bad_form("name"));
    }
    let now = state.clock.now_ms();
    let expires_ms = match string(body, "expires_at")? {
        None => None,
        Some(text) => {
            let expires = time::parse(text).ok_or_else(|| Refusal::bad_form("expires_at"))?;
            if expires <= now {
                return Err(Refusal::bad_request("\"expires_at\" must be in the future."));
            }
            Some(expires)
        }
    };

    let token = auth::new_token(Role::Consumer).map_err(|_| Refusal::internal())?;
    let hash = envelope::sha256(token.as_bytes()).map_err(|_| Refusal::internal())?;
    let consumer = Consumer {
        id: new_id()?,
        name: name.to_owned(),
        created_ms: now,
        expires_ms,
        revoked_ms: None,
    };
    entry.record.target_consumer_id = Some(consumer.id.clone());
    entry.record.expires_ms = expires_ms;
    entry.record.token_fingerprint = Some(audit::fingerprint(token.as_bytes())?);
    let written = entry.write()?;
    state.secrets.add_consumer(&consumer, &hash).map_err(|error| match error {
        // The id and the token are random, so what collides is the name.
        Error::Conflict => Refusal::new(409, "name_taken", "Choose another name."),
        _ => Refusal::internal(),
    })?;

    let mut out = Buffer::with_capacity(512);
    out.push(b"{\"consumer\":");
    push_consumer(&mut out, &consumer);
    // A token is a prefix and hex digits: nothing to escape.
    out.push(b",\"token\":\"");
    out.push(token.as_bytes());
    out.push(b"\"}");
    Ok((written, out))
}

/// `revokeConsumer`. A second revocation answers as the first and keeps its time.
pub fn revoke(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let id = required(body, "id")?;
    if !fields::is_id(id) {
        return Err(Refusal::bad_form("id"));
    }
    entry.record.target_consumer_id = Some(id.to_owned());
    let written = entry.write()?;
    state.secrets.revoke_consumer(id, state.clock.now_ms()).map_err(|error| match error {
        Error::NotFound => {
            Refusal::new(404, "consumer_not_found", "Use an id from GET /v1/admin/consumers.")
        }
        _ => Refusal::internal(),
    })?;
    Ok((written, Buffer::from_slice(b"{\"revoked\":true}")))
}

fn new_id() -> Result<String, Refusal> {
    let mut id = Buffer::from_slice(b"con_");
    auth::random_hex(&mut id, 16).map_err(|_| Refusal::internal())?;
    String::from_utf8(id.as_bytes().to_vec()).map_err(|_| Refusal::internal())
}

fn push_consumer(out: &mut Buffer, consumer: &Consumer) {
    out.push(b"{\"id\":");
    json::push_string(out, &consumer.id);
    out.push(b",\"name\":");
    json::push_string(out, &consumer.name);
    out.push(b",\"created_at\":");
    push_time(out, Some(consumer.created_ms));
    out.push(b",\"expires_at\":");
    push_time(out, consumer.expires_ms);
    out.push(b",\"revoked_at\":");
    push_time(out, consumer.revoked_ms);
    out.push(b"}");
}

fn push_time(out: &mut Buffer, ms: Option<i64>) {
    match ms {
        Some(ms) => json::push_string(out, &time::format(ms)),
        None => out.push(b"null"),
    }
}
