//! The seal operations: initialisation, shares, sealing and rewrap. Shares and the first admin
//! token pass through wiped buffers only, and neither a record nor a message holds a share or says
//! which one was wrong.

use crate::audit::{self, Answer, Entry};
use crate::auth::{self, Role};
use crate::buffer::Buffer;
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use envelope::Secret;
use seal::{Error, Status};

/// The longest share text of the contract.
const MAX_SHARE: usize = 512;

pub fn unsealed(state: &State) -> bool {
    state.seal.with_openers(|_| ()).is_ok()
}

/// `getSealStatus`: no token and no record.
pub fn status(state: &State) -> Result<Buffer, Refusal> {
    Ok(status_body(&state.seal.status().map_err(refusal)?))
}

/// `initSeal`. The shares and the admin token are in this answer and nowhere else.
pub fn init(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    if state.seal.status().map_err(refusal)?.initialised {
        return Err(refusal(Error::AlreadyInitialised));
    }
    let token = auth::new_token(Role::Admin).map_err(|_| Refusal::internal())?;
    let hash = envelope::sha256(token.as_bytes()).map_err(|_| Refusal::internal())?;
    entry.record.token_fingerprint = Some(audit::fingerprint(token.as_bytes())?);
    let written = entry.write()?;
    // Of two at once, the store takes one.
    let shares = state
        .seal
        .initialise(state.share_count, state.share_threshold, &hash)
        .map_err(refusal)?;

    let mut out = shares_body(&shares, state);
    out.push(b",\"admin_token\":\"");
    out.push(token.as_bytes());
    out.push(b"\"}");
    Ok((written, out))
}

/// `submitShare`. The record follows the submission, which alone tells what happened; a server
/// that cannot keep the record does not stay open.
pub fn submit(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let share = match body.get("share") {
        Some(share) => share_text(share)?,
        None => return Err(Refusal::bad_request("Send the \"share\" field.")),
    };
    let was_unsealed = unsealed(state);
    let status = state.seal.submit(share).map_err(refusal)?;
    match entry.write() {
        Ok(written) => Ok((written, status_body(&status))),
        Err(unwritten) => {
            // Not when it was open before and still is: a request without a token must not close
            // a server on which it changed nothing.
            if !was_unsealed || status.sealed {
                state.seal.seal();
                state.github.forget_all();
            }
            Err(unwritten)
        }
    }
}

/// `seal`.
pub fn close(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    let written = entry.write()?;
    state.seal.seal();
    state.github.forget_all();
    Ok((written, status(state)?))
}

/// `beginRewrap`.
pub fn begin_rewrap(state: &State, entry: &mut Entry) -> Result<Answer, Refusal> {
    let written = entry.write()?;
    let shares = state
        .seal
        .begin_rewrap(state.share_count, state.share_threshold)
        .map_err(refusal)?;
    let mut out = shares_body(&shares, state);
    out.push(b"}");
    Ok((written, out))
}

/// `commitRewrap`.
pub fn commit_rewrap(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let items = match body.get("shares") {
        Some(Value::Array(items)) if items.len() >= 2 && items.len() <= 255 => items,
        Some(_) => return Err(Refusal::bad_form("shares")),
        None => return Err(Refusal::bad_request("Send the \"shares\" field.")),
    };
    let mut shares: Vec<&[u8]> = Vec::with_capacity(items.len());
    for item in items.iter() {
        shares.push(share_text(item)?);
    }
    let written = entry.write()?;
    let committed = state.seal.commit_rewrap(&shares).map_err(refusal)?;

    let mut out = Buffer::with_capacity(128);
    out.push(b"{\"key_id\":");
    json::push_string(&mut out, &committed.key_id);
    out.push(format!(",\"rewrapped\":{}}}", committed.rewrapped).as_bytes());
    Ok((written, out))
}

/// The bytes of the request's own wiped buffer: no copy of a share is made here.
fn share_text(value: &Value) -> Result<&[u8], Refusal> {
    match value {
        Value::String(text) if text.len() >= 1 && text.len() <= MAX_SHARE => Ok(text.as_bytes()),
        _ => Err(Refusal::bad_form("share")),
    }
}

/// `{"shares":[..],"share_count":n,"threshold":t`, to be closed by the caller. A share is a
/// prefix and hex digits: nothing to escape.
fn shares_body(shares: &[Secret], state: &State) -> Buffer {
    let length: usize = shares.iter().map(|share| share.as_bytes().len() + 3).sum();
    let mut out = Buffer::with_capacity(length + 256);
    out.push(b"{\"shares\":[");
    for (at, share) in shares.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        out.push(b"\"");
        out.push(share.as_bytes());
        out.push(b"\"");
    }
    out.push(
        format!(
            "],\"share_count\":{},\"threshold\":{}",
            state.share_count, state.share_threshold
        )
        .as_bytes(),
    );
    out
}

fn status_body(status: &Status) -> Buffer {
    let count = |number: u32| {
        if status.initialised { number.to_string() } else { "null".to_owned() }
    };
    Buffer::from_slice(
        format!(
            "{{\"initialized\":{},\"sealed\":{},\"share_count\":{},\"threshold\":{},\
             \"progress\":{}}}",
            status.initialised,
            status.sealed,
            count(status.share_count),
            count(status.threshold),
            status.progress
        )
        .as_bytes(),
    )
}

fn refusal(error: Error) -> Refusal {
    match error {
        Error::NotInitialised => {
            Refusal::new(409, "not_initialized", "Initialise the server: POST /v1/seal/init.")
        }
        Error::AlreadyInitialised => Refusal::new(
            409,
            "already_initialized",
            "This server is initialised. Submit shares: POST /v1/seal/share.",
        ),
        Error::Sealed => Refusal::of_status(503),
        Error::Malformed => Refusal::bad_request("A share has a bad form. Send it as given."),
        Error::ShareRejected => Refusal::new(
            400,
            "share_rejected",
            "The shares do not give the key. Check them and send them again.",
        ),
        Error::NoPendingRewrap => {
            Refusal::new(409, "no_pending_rewrap", "Start again: POST /v1/admin/rewrap.")
        }
        Error::Busy => Refusal::new(503, "busy", "Writes kept coming in. Try again."),
        // The counts are checked at start, so what is left is the server's own failure.
        Error::BadThreshold | Error::Store(_) | Error::Envelope(_) => Refusal::internal(),
    }
}
