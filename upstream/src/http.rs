//! Safe calls into native/http.c.
//!
//! One call is one connection. The peer and its name are always verified, a redirect is an answer
//! like any other, and nothing of the environment (a proxy, netrc, a key log) changes a call.
//!
//! libcurl makes copies of its own of the headers, the bodies and the client key. It gets an
//! allocator that wipes every block it frees, so those copies do not outlive the call. What OpenSSL
//! holds is left to OpenSSL, which is told to wipe its plain text.

use std::ffi::{c_char, c_int, c_long};
use std::ptr::null;
use std::time::Duration;

use envelope::Secret;

unsafe extern "C" {
    fn exodes_upstream_init() -> c_int;
    fn exodes_upstream_call(call: *mut RawCall) -> c_int;
}

/// `struct exodes_call` of native/http.c.
#[repr(C)]
struct RawCall {
    url: *const c_char,
    headers: *const *const c_char,
    header_count: usize,
    body: *const u8,
    body_len: usize,
    ca: *const u8,
    ca_len: usize,
    certificate: *const u8,
    certificate_len: usize,
    key: *const u8,
    key_len: usize,
    answer: *mut u8,
    answer_room: usize,
    answer_len: usize,
    timeout_ms: c_long,
    status: c_long,
    method: c_int,
    loopback_http: c_int,
    too_large: c_int,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get = 0,
    Post = 1,
    Delete = 2,
}

/// Why there is no answer. Nothing the peer sent is part of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The name does not resolve or no connection is made.
    Unreachable,
    /// The handshake failed, or a certificate, a key or the CA bundle was refused.
    Tls,
    TimedOut,
    /// The body of the answer is over the limit of the client.
    TooLarge,
    /// The URL, a header, the body or a setting of the client is not allowed. Nothing was sent.
    BadInput,
    /// The exchange broke off or was not HTTP. A server that does not accept the client
    /// certificate of TLS 1.3 also ends here: it says so only after the handshake.
    Broken,
}

/// Whom a client believes about the certificate of the server.
#[derive(Clone, Copy)]
pub enum Trust<'a> {
    /// The roots of the system.
    System,
    /// The certificates of this PEM bundle and no others.
    Bundle(&'a [u8]),
}

/// A client certificate and its key, both PEM. A key with a password is refused.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub certificate: &'a [u8],
    pub key: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

pub struct Request<'a> {
    pub method: Method,
    pub url: &'a str,
    pub headers: &'a [Header<'a>],
    /// Not with `Get`. A `Post` without a `Content-Type` header is sent as a form.
    pub body: Option<&'a [u8]>,
}

/// Neither `Clone` nor `Debug`: the body may carry a secret.
pub struct Answer {
    pub status: u16,
    pub body: Secret,
}

#[derive(Clone, Copy)]
pub struct Client<'a> {
    trust: Trust<'a>,
    identity: Option<Identity<'a>>,
    time: Duration,
    answer_limit: usize,
    loopback_http: bool,
}

/// Sets the libraries up. A program calls it before it starts threads; a call of a client does it
/// too.
pub fn init() -> Result<(), Error> {
    // SAFETY: the function takes nothing and runs its work once.
    if unsafe { exodes_upstream_init() } == 1 { Ok(()) } else { Err(Error::Broken) }
}

impl<'a> Client<'a> {
    /// A client for `https` URLs. `time` is for a whole call, from the name lookup to the last
    /// byte. `answer_limit` is the longest body taken; each call sets that much memory aside.
    pub fn new(
        trust: Trust<'a>,
        identity: Option<Identity<'a>>,
        time: Duration,
        answer_limit: usize,
    ) -> Self {
        Self { trust, identity, time, answer_limit, loopback_http: false }
    }

    /// As `new`, and the client also takes `http` URLs whose host is a loopback address:
    /// 127.0.0.0/8, `[::1]` or `localhost`.
    pub fn with_loopback_http(
        trust: Trust<'a>,
        identity: Option<Identity<'a>>,
        time: Duration,
        answer_limit: usize,
    ) -> Self {
        Self { loopback_http: true, ..Self::new(trust, identity, time, answer_limit) }
    }

    pub fn send(&self, request: &Request<'_>) -> Result<Answer, Error> {
        // Graphic ASCII only, so no NUL, line break or space reaches the parser.
        if !request.url.bytes().all(|byte| byte.is_ascii_graphic())
            || (request.method == Method::Get && request.body.is_some())
            || self.time.is_zero()
        {
            return Err(Error::BadInput);
        }
        let url = terminated(&[request.url.as_bytes()]);
        let mut lines = Vec::with_capacity(request.headers.len());
        for header in request.headers {
            lines.push(line(header)?);
        }
        let pointers: Vec<*const c_char> =
            lines.iter().map(|line| line.as_bytes().as_ptr().cast()).collect();
        let (ca, ca_len) = match self.trust {
            Trust::System => (null(), 0),
            Trust::Bundle(bundle) => given(bundle)?,
        };
        let (certificate, certificate_len, key, key_len) = match self.identity {
            None => (null(), 0, null(), 0),
            Some(identity) => {
                let (certificate, certificate_len) = given(identity.certificate)?;
                let (key, key_len) = given(identity.key)?;
                (certificate, certificate_len, key, key_len)
            }
        };
        let mut answer = Secret::zeroed(self.answer_limit);
        let mut call = RawCall {
            url: url.as_bytes().as_ptr().cast(),
            headers: pointers.as_ptr(),
            header_count: pointers.len(),
            body: request.body.map_or(null(), |body| body.as_ptr()),
            body_len: request.body.map_or(0, |body| body.len()),
            ca,
            ca_len,
            certificate,
            certificate_len,
            key,
            key_len,
            answer: answer.as_bytes_mut().as_mut_ptr(),
            answer_room: self.answer_limit,
            answer_len: 0,
            timeout_ms: millis(self.time),
            status: 0,
            method: request.method as c_int,
            loopback_http: c_int::from(self.loopback_http),
            too_large: 0,
        };
        // SAFETY: every pointer is null or points to as many bytes as its length says, the URL
        // and the header lines are NUL-terminated, and all of it lives through the call. `answer`
        // has `answer_room` bytes that the call may write.
        let result = unsafe { exodes_upstream_call(&mut call) };
        match result {
            0 => Ok(Answer {
                status: u16::try_from(call.status).map_err(|_| Error::Broken)?,
                body: Secret::copy_of(&answer.as_bytes()[..call.answer_len]),
            }),
            1 => Err(Error::Unreachable),
            2 => Err(Error::Tls),
            3 => Err(Error::TimedOut),
            4 => Err(Error::TooLarge),
            5 => Err(Error::BadInput),
            _ => Err(Error::Broken),
        }
    }
}

/// An empty PEM text is a mistake of the caller, and null would mean that there is none.
fn given(bytes: &[u8]) -> Result<(*const u8, usize), Error> {
    if bytes.is_empty() {
        return Err(Error::BadInput);
    }
    Ok((bytes.as_ptr(), bytes.len()))
}

/// The parts one after another with a NUL at the end. A `Secret`, since a header may carry one.
fn terminated(parts: &[&[u8]]) -> Secret {
    let mut out = Secret::zeroed(parts.iter().map(|part| part.len()).sum::<usize>() + 1);
    let mut at = 0;
    for part in parts {
        out.as_bytes_mut()[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    out
}

fn line(header: &Header<'_>) -> Result<Secret, Error> {
    // A token of RFC 9110. libcurl reads `;` or `:` in a name as its own syntax.
    let name = !header.name.is_empty()
        && header.name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
        });
    // libcurl takes a header with an empty value as an order to leave that header out.
    let value = header.value.iter().any(|&byte| byte != b' ' && byte != b'\t')
        && !header.value.iter().any(|&byte| matches!(byte, b'\r' | b'\n' | 0));
    if !name || !value {
        return Err(Error::BadInput);
    }
    Ok(terminated(&[header.name.as_bytes(), b": ", header.value]))
}

/// Rounded up: libcurl takes 0 for no limit.
fn millis(time: Duration) -> c_long {
    let millis = time.as_nanos().div_ceil(1_000_000);
    c_long::try_from(millis).unwrap_or(c_long::MAX)
}

#[cfg(test)]
mod tests;
