//! The members of a request body, as every operation reads them.

use crate::http::Refusal;
use crate::json::{Object, Value};

/// The longest reason, in characters.
const MAX_REASON: usize = 500;

pub fn only(body: &Object, known: &[&str]) -> Result<(), Refusal> {
    match body.unknown(known) {
        None => Ok(()),
        Some(name) => Err(Refusal::unknown_field(name)),
    }
}

/// A member that may be absent and is a string when there.
pub fn string<'a>(body: &'a Object, name: &str) -> Result<Option<&'a str>, Refusal> {
    match body.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => match std::str::from_utf8(text.as_bytes()) {
            Ok(text) => Ok(Some(text)),
            Err(_) => Err(Refusal::bad_form(name)),
        },
        Some(_) => Err(Refusal::bad_request(&format!("Send \"{name}\" as a string."))),
    }
}

pub fn required<'a>(body: &'a Object, name: &str) -> Result<&'a str, Refusal> {
    string(body, name)?.ok_or_else(|| Refusal::bad_request(&format!("Send the \"{name}\" field.")))
}

pub fn reason(body: &Object) -> Result<&str, Refusal> {
    let missing = || {
        Refusal::new(
            400,
            "reason_required",
            "Send a non-empty \"reason\" field that says why you need this.",
        )
    };
    let text = string(body, "reason")?.ok_or_else(missing)?;
    if text.trim().is_empty() {
        return Err(missing());
    }
    if text.chars().count() > MAX_REASON {
        return Err(Refusal::bad_request("Send a \"reason\" of at most 500 characters."));
    }
    Ok(text)
}

/// The schema `Name` of openapi.yaml.
pub fn is_name(text: &str) -> bool {
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = text.as_bytes();
    bytes.len() >= 1
        && bytes.len() <= 63
        && plain(&bytes[0])
        && bytes.iter().all(|byte| plain(byte) || *byte == b'-')
}

/// The schema `Id`.
pub fn is_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 1
        && bytes.len() <= 64
        && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// The schema `KvKey`.
pub fn is_kv_key(text: &str) -> bool {
    let plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"._-".contains(byte);
    text.len() >= 1 && text.len() <= 128 && text.as_bytes().iter().all(|byte| plain(byte))
}

/// The schema `KvPath`.
pub fn is_kv_path(text: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    text.len() <= 256
        && text.as_bytes().split(|byte| *byte == b'/').all(|part| {
            !part.is_empty() && part.iter().all(|byte| plain(*byte))
        })
}
