//! The KV operations. A path holds keys, each with one value, which a write replaces. Consumers
//! read and list; only admins write and delete. A value is sealed before it is stored and is opened
//! into wiped buffers only; no record, message or log line holds one.

use crate::audit::{Answer, Entry, Written};
use crate::buffer::Buffer;
use crate::fields::{self, required, string};
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::time;
use std::time::Duration;
use storage::{Error, Kind, KvFound, WriteError};

pub const WRITE_FIELDS: &[&str] = &["path", "data", "reason"];
pub const READ_FIELDS: &[&str] = &["path", "key", "reason"];
pub const LIST_FIELDS: &[&str] = &["prefix", "after", "limit", "reason"];
pub const DELETE_FIELDS: &[&str] = &["path", "key", "reason"];

/// The most keys that one write takes.
const MAX_KEYS: usize = 100;
/// How often a write takes the public key again because a rewrap replaced it.
const ATTEMPTS: u64 = 5;
/// Times the number of the try, waited before a further one.
const PAUSE_MS: u64 = 10;
/// In characters.
const MAX_PREFIX: usize = 256;
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;

/// `adminWriteKv`. A value is sealed while the store holds the write open, and the record is
/// written there: without it nothing is written.
pub fn write(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let path = path_of(entry, body)?;
    let members = match body.get("data") {
        Some(Value::Object(data)) => data.members(),
        Some(_) => return Err(Refusal::bad_form("data")),
        None => return Err(Refusal::bad_request("Send the \"data\" field.")),
    };
    if members.is_empty() || members.len() > MAX_KEYS {
        return Err(Refusal::bad_form("data"));
    }
    let mut pairs: Vec<(&str, &Value)> = Vec::with_capacity(members.len());
    for (name, value) in members.iter() {
        let name = std::str::from_utf8(name.as_bytes())
            .ok()
            .filter(|name| fields::is_kv_key(name))
            .ok_or_else(|| Refusal::bad_form("data"))?;
        pairs.push((name, value));
    }
    // In byte order, as the answer and the record give them. A name stands once: the parser.
    pairs.sort_by(|one, other| one.0.cmp(other.0));
    let mut names: Vec<&str> = Vec::with_capacity(pairs.len());
    let mut named: Vec<String> = Vec::with_capacity(pairs.len());
    for (name, _) in pairs.iter() {
        names.push(*name);
        named.push((*name).to_owned());
    }
    // What is written is what was named.
    entry.record.kv_keys = Some(named);
    let mut values: Vec<&[u8]> = Vec::with_capacity(pairs.len());
    for (_, value) in pairs.iter() {
        match value {
            Value::String(value) => values.push(value.as_bytes()),
            _ => return Err(Refusal::bad_form("data")),
        }
    }
    let now = state.clock.now_ms();

    for attempt in 0..ATTEMPTS {
        // The store takes the new key a moment before the seal lends it: a try made at once can
        // get in ahead of the rewrap every time.
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(PAUSE_MS * attempt));
        }
        let mut written = None;
        let mut failure = None;
        // The callback runs while the store is locked: it may not call the store or the seal.
        let result = state
            .seal
            .with_public_key(|key| {
                state.secrets.kv_write(path, &names, now, key.id(), &mut |versions| {
                    let mut all = Vec::with_capacity(values.len());
                    for at in 0..values.len() {
                        let name = storage::kv_name(path, names[at]);
                        let place = seal::record(Kind::KvValue, &name, versions[at]);
                        let Ok(sealed) = envelope::seal(key, &place, values[at]) else {
                            failure = Some(Refusal::internal());
                            return None;
                        };
                        all.push(storage::Sealed {
                            key_id: sealed.key_id,
                            wrapped_key: sealed.wrapped_key,
                            body: sealed.body,
                        });
                    }
                    match entry.write() {
                        Ok(proof) => written = Some(proof),
                        Err(refusal) => {
                            failure = Some(refusal);
                            return None;
                        }
                    }
                    Some(all)
                })
            })
            // Sealed in the meantime.
            .map_err(|_| Refusal::of_status(503))?;
        match result {
            Ok(()) => {
                let Some(written) = written else {
                    return Err(Refusal::internal());
                };
                let at = time::format(now);
                let mut out = Buffer::with_capacity(512);
                push_path(&mut out, path);
                out.push(b",\"keys\":[");
                for (place, name) in names.iter().enumerate() {
                    push_key(&mut out, place, name);
                    out.push(b",\"created_at\":");
                    json::push_string(&mut out, &at);
                    out.push(b"}");
                }
                out.push(b"]}");
                return Ok((written, out));
            }
            Err(WriteError::Store(Error::Conflict)) => continue,
            Err(WriteError::Aborted) => return Err(failure.unwrap_or_else(Refusal::internal)),
            Err(WriteError::Store(_)) => return Err(Refusal::internal()),
        }
    }
    Err(Refusal::new(503, "busy", "The server's encryption key kept changing. Try again."))
}

/// `readKv` and `adminReadKv`: one key, or without `key` every key of the path.
pub fn read(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let path = path_of(entry, body)?;
    let wanted = key_of(entry, body)?;

    // The values are loaded, recorded and answered while the keys are lent: a rewrap cannot
    // replace a key between the load and the opening, and once `seal` has answered no value leaves.
    state
        .seal
        .with_openers(|openers| {
            let found = match state.secrets.kv_read(path, wanted) {
                Ok(KvFound::Found(found)) => found,
                Ok(KvFound::NoPath) => return Err(path_not_found()),
                Ok(KvFound::NoKey) => return Err(key_not_found()),
                Err(_) => return Err(Refusal::internal()),
            };
            // All are opened before the record: it names only what can be answered.
            let mut values = Vec::with_capacity(found.len());
            let mut read = Vec::with_capacity(found.len());
            let mut length = 512;
            for one in found.iter() {
                let name = storage::kv_name(path, &one.key);
                let place = seal::record(Kind::KvValue, &name, one.version);
                let sealed = envelope::Sealed {
                    key_id: one.sealed.key_id.clone(),
                    wrapped_key: one.sealed.wrapped_key.clone(),
                    body: one.sealed.body.clone(),
                };
                let value =
                    envelope::open(openers, &place, &sealed).map_err(|_| Refusal::internal())?;
                length += value.as_bytes().len() + 512;
                values.push(value);
                read.push(one.key.clone());
            }
            // The keys that were read, which the request may not have named.
            let written = record(entry, read)?;

            // Escaping can make a value longer; the buffer then grows and wipes what it leaves.
            let mut out = Buffer::with_capacity(length);
            push_path(&mut out, path);
            out.push(b",\"data\":{");
            for (at, value) in values.iter().enumerate() {
                let text =
                    std::str::from_utf8(value.as_bytes()).map_err(|_| Refusal::internal())?;
                if at > 0 {
                    out.push(b",");
                }
                json::push_string(&mut out, &found[at].key);
                out.push(b":");
                json::push_string(&mut out, text);
            }
            out.push(b"},\"keys\":[");
            for (at, one) in found.iter().enumerate() {
                push_key(&mut out, at, &one.key);
                out.push(b",\"created_at\":");
                json::push_string(&mut out, &time::format(one.created_ms));
                out.push(b"}");
            }
            out.push(b"]}");
            Ok((written, out))
        })
        .map_err(|_| Refusal::of_status(503))?
}

/// `listKv` and `adminListKv`: paths, their keys and what is known of them, never a value.
pub fn list(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let prefix = string(body, "prefix")?.unwrap_or("");
    if prefix.chars().count() > MAX_PREFIX {
        return Err(Refusal::bad_form("prefix"));
    }
    let after = string(body, "after")?;
    if after.is_some_and(|after| !fields::is_kv_path(after)) {
        return Err(Refusal::bad_form("after"));
    }
    let limit = match body.get("limit") {
        None => DEFAULT_LIMIT,
        Some(value) => number(value)
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| *limit >= 1 && *limit <= MAX_LIMIT)
            .ok_or_else(|| Refusal::bad_form("limit"))?,
    };
    let page = state
        .secrets
        .kv_list(prefix, after, limit)
        .map_err(|_| Refusal::internal())?;
    let written = entry.write()?;

    let mut out = Buffer::with_capacity(1024);
    out.push(b"{\"entries\":[");
    for (at, found) in page.entries.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        push_path(&mut out, &found.path);
        out.push(b",\"keys\":[");
        for (place, key) in found.keys.iter().enumerate() {
            push_key(&mut out, place, &key.key);
            out.push(b",\"created_at\":");
            json::push_string(&mut out, &time::format(key.created_ms));
            out.push(b",\"updated_at\":");
            json::push_string(&mut out, &time::format(key.updated_ms));
            out.push(b"}");
        }
        out.push(b"]}");
    }
    out.push(b"],\"next_after\":");
    match &page.next_after {
        Some(path) => json::push_string(&mut out, path),
        None => out.push(b"null"),
    }
    out.push(b"}");
    Ok((written, out))
}

/// `adminDeleteKv`: removes keys, for good. Which keys go is known only while the store holds the
/// delete open, so the record is written there: without it nothing is deleted.
pub fn delete(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let path = path_of(entry, body)?;
    let key = key_of(entry, body)?;
    let mut written = None;
    let mut failure = None;
    let result = state.secrets.kv_delete(path, key, &mut |deleted| {
        match record(entry, deleted.to_vec()) {
            Ok(proof) => {
                written = Some(proof);
                true
            }
            Err(refusal) => {
                failure = Some(refusal);
                false
            }
        }
    });
    match result {
        Ok(KvFound::Found(deleted)) => {
            let Some(written) = written else {
                return Err(Refusal::internal());
            };
            let mut out = Buffer::with_capacity(512);
            push_path(&mut out, path);
            out.push(b",\"keys\":[");
            for (at, one) in deleted.iter().enumerate() {
                push_key(&mut out, at, one);
                out.push(b"}");
            }
            out.push(b"]}");
            Ok((written, out))
        }
        Ok(KvFound::NoPath) => Err(path_not_found()),
        Ok(KvFound::NoKey) => Err(key_not_found()),
        Err(WriteError::Aborted) => Err(failure.unwrap_or_else(Refusal::internal)),
        Err(WriteError::Store(_)) => Err(Refusal::internal()),
    }
}

/// Writes the record of what is done to `keys`. The entry then holds again what the request named,
/// which is what the record of a refusal that follows says.
fn record(entry: &mut Entry, keys: Vec<String>) -> Result<Written, Refusal> {
    let named = std::mem::replace(&mut entry.record.kv_keys, Some(keys));
    let written = entry.write();
    entry.record.kv_keys = named;
    written
}

fn one_key(key: &str) -> Vec<String> {
    let mut keys = Vec::new();
    keys.push(key.to_owned());
    keys
}

/// The `path` of the body, which the record then names.
fn path_of<'a>(entry: &mut Entry, body: &'a Object) -> Result<&'a str, Refusal> {
    let path = required(body, "path")?;
    if !fields::is_kv_path(path) {
        return Err(Refusal::bad_form("path"));
    }
    entry.record.kv_path = Some(path.to_owned());
    Ok(path)
}

/// The `key` of the body when there is one, which the record then names.
fn key_of<'a>(entry: &mut Entry, body: &'a Object) -> Result<Option<&'a str>, Refusal> {
    let Some(key) = string(body, "key")? else {
        return Ok(None);
    };
    if !fields::is_kv_key(key) {
        return Err(Refusal::bad_form("key"));
    }
    entry.record.kv_keys = Some(one_key(key));
    Ok(Some(key))
}

/// A JSON number that is a whole number in digits alone.
fn number(value: &Value) -> Option<u64> {
    let Value::Number(text) = value else {
        return None;
    };
    std::str::from_utf8(text.as_bytes()).ok()?.parse().ok()
}

/// `{"path":"..."`, to be closed by the caller.
fn push_path(out: &mut Buffer, path: &str) {
    out.push(b"{\"path\":");
    json::push_string(out, path);
}

/// `{"key":"..."` as the item at `at` of a list, to be closed by the caller.
fn push_key(out: &mut Buffer, at: usize, key: &str) {
    if at > 0 {
        out.push(b",");
    }
    out.push(b"{\"key\":");
    json::push_string(out, key);
}

fn path_not_found() -> Refusal {
    Refusal::new(404, "path_not_found", "Use a path from the KV list.")
}

fn key_not_found() -> Refusal {
    Refusal::new(404, "key_not_found", "Use a key from the KV list.")
}
