//! HTTP/1.1 request parsing and responses: one request per connection. The parser takes only
//! what has one reading, so that nothing in front of the server can read a request another way.

use crate::buffer::Buffer;
use crate::json;
use envelope::Secret;
use std::io::{self, Read, Write};
use std::net::SocketAddr;

/// The most one read takes.
const CHUNK: usize = 4096;

/// The token and the body are secrets: each is in a buffer that is wiped on drop.
pub struct Request {
    pub method: String,
    /// The path as sent, without the query.
    pub path: String,
    /// The value of the `Authorization` header.
    pub authorization: Option<Secret>,
    pub body: Secret,
    pub client: SocketAddr,
    pub request_id: String,
}

/// Why a request is refused: what an error answer is made of.
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    /// What to do next. Never holds anything a client sent but a plain field name.
    pub message: String,
    /// The value of the `Allow` header.
    pub allow: Option<String>,
    /// For the line of the request only, not for the answer.
    pub cause: Option<Cause>,
}

/// The call to an upstream that failed: fixed words and a number, nothing the upstream sent.
#[derive(Clone, Copy)]
pub struct Cause {
    /// `kubernetes` or `github`.
    pub upstream: &'static str,
    /// A word of `Failure::kind`.
    pub failure: &'static str,
    /// Of an answer that failed by its status.
    pub status: Option<u16>,
}

impl Refusal {
    pub fn new(status: u16, code: &'static str, message: &str) -> Self {
        Self { status, code, message: message.to_owned(), allow: None, cause: None }
    }

    pub fn because(mut self, cause: Cause) -> Self {
        self.cause = Some(cause);
        self
    }

    /// An upstream refused, answered unexpectedly or did not answer. Not 502: a proxy in front of
    /// the server may replace the body of a 502 with its own.
    pub fn upstream(message: &str, cause: Cause) -> Self {
        Self::new(503, "upstream_error", message).because(cause)
    }

    /// The refusal that needs no more words than its status.
    pub fn of_status(status: u16) -> Self {
        let (code, message) = match status {
            400 => ("bad_request", "Send a well-formed HTTP/1.1 request."),
            401 => ("unauthorized", "Send a valid bearer token of this API."),
            404 => ("not_found", "No such path. See openapi.yaml."),
            405 => ("method_not_allowed", "Use a method named in the Allow header."),
            408 => ("timeout", "Send the whole request sooner."),
            413 => ("too_large", "Send a shorter request body."),
            431 => ("header_too_large", "Send a shorter request head."),
            503 => ("sealed", "The server is sealed. Try again after it is unsealed."),
            _ => ("internal", "Try again and report the request_id."),
        };
        Self::new(status, code, message)
    }

    pub fn internal() -> Self {
        Self::of_status(500)
    }

    pub fn bad_request(message: &str) -> Self {
        Self::new(400, "bad_request", message)
    }

    /// The field is named, its value never.
    pub fn bad_form(field: &str) -> Self {
        Self::bad_request(&format!("\"{field}\" has a bad form. See openapi.yaml."))
    }

    /// The name is the client's text, so only one that looks like a field name is repeated.
    pub fn unknown_field(name: &[u8]) -> Self {
        let plain = !name.is_empty()
            && name.len() <= 32
            && name.iter().all(|byte| byte.is_ascii_lowercase() || *byte == b'_');
        match std::str::from_utf8(name) {
            Ok(name) if plain => Self::bad_request(&format!("Remove the field \"{name}\".")),
            _ => Self::bad_request("Remove the fields that openapi.yaml does not name."),
        }
    }

    pub fn allow(mut self, methods: String) -> Self {
        self.allow = Some(methods);
        self
    }
}

pub struct Response {
    pub status: u16,
    /// The value of the `Allow` header.
    pub allow: Option<String>,
    /// The `code` of an error answer.
    pub code: Option<&'static str>,
    /// May hold a secret.
    pub body: Buffer,
}

impl Response {
    pub fn json(status: u16, body: Buffer) -> Self {
        Self { status, allow: None, code: None, body }
    }

    /// An error in the one shape of openapi.yaml: `code`, `message`, `request_id`.
    pub fn refusal(refusal: Refusal, request_id: &str) -> Self {
        let mut body = Buffer::with_capacity(256);
        body.push(b"{\"code\":");
        json::push_string(&mut body, refusal.code);
        body.push(b",\"message\":");
        json::push_string(&mut body, &refusal.message);
        body.push(b",\"request_id\":");
        json::push_string(&mut body, request_id);
        body.push(b"}");
        Self { status: refusal.status, allow: refusal.allow, code: Some(refusal.code), body }
    }

    pub fn error(status: u16, request_id: &str) -> Self {
        Self::refusal(Refusal::of_status(status), request_id)
    }
}

/// What the head of a request says.
struct Head {
    method: String,
    path: String,
    authorization: Option<Secret>,
    content_length: usize,
}

/// Reads one request. `max_header` bounds the request line and the headers with their line ends,
/// `max_body` the body. The error is the status to answer with; a read that fails as `TimedOut`
/// is 408.
pub fn read_request<S: Read>(
    stream: &mut S,
    max_header: usize,
    max_body: usize,
    client: SocketAddr,
    request_id: String,
) -> Result<Request, u16> {
    // Holds the token, and the start of the body when both arrive together.
    let mut bytes = Buffer::with_capacity(CHUNK);
    let mut checked = 0;
    let end = loop {
        if let Some(end) = head_end(bytes.as_bytes(), &mut checked)? {
            break end;
        }
        if bytes.len() >= max_header {
            return Err(431);
        }
        // In place, so that no copy of what was read stays behind.
        let count = read_some(stream, &mut bytes.spare(CHUNK)[..CHUNK])?;
        bytes.advance(count);
    };
    if end > max_header {
        return Err(431);
    }
    let head = parse(&bytes.as_bytes()[..end - 4])?;
    if head.content_length > max_body {
        return Err(413);
    }
    // The length is known and bounded, so the body has one buffer and never moves.
    let mut body = Secret::zeroed(head.content_length);
    let early = &bytes.as_bytes()[end..];
    let mut filled = early.len().min(head.content_length);
    body.as_bytes_mut()[..filled].copy_from_slice(&early[..filled]);
    while filled < head.content_length {
        filled += read_some(stream, &mut body.as_bytes_mut()[filled..])?;
    }
    Ok(Request {
        method: head.method,
        path: head.path,
        authorization: head.authorization,
        body,
        client,
        request_id,
    })
}

/// At least one byte into `into`, which is not empty.
fn read_some<S: Read>(stream: &mut S, into: &mut [u8]) -> Result<usize, u16> {
    loop {
        match stream.read(into) {
            Ok(0) => return Err(400),
            Ok(count) => return Ok(count),
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Err(408),
                _ => return Err(400),
            },
        }
    }
}

/// The length of the head with its empty line, once that line is there. A CR or LF on its own is
/// refused at once. `checked` keeps the place, so that each byte is looked at once even when the
/// client sends one at a time.
fn head_end(bytes: &[u8], checked: &mut usize) -> Result<Option<usize>, u16> {
    while *checked < bytes.len() {
        let at = *checked;
        let after_cr = at > 0 && bytes[at - 1] == b'\r';
        if (bytes[at] == b'\n') != after_cr {
            return Err(400);
        }
        *checked = at + 1;
        if after_cr && at >= 3 && bytes[at - 2] == b'\n' && bytes[at - 3] == b'\r' {
            return Ok(Some(at + 1));
        }
    }
    Ok(None)
}

/// `head` is the request line and the header lines, without the line end of the last one.
fn parse(head: &[u8]) -> Result<Head, u16> {
    let mut lines = head.split(|byte| *byte == b'\n').map(|line| match line.split_last() {
        Some((&b'\r', rest)) => rest,
        _ => line,
    });

    let mut words = lines.next().ok_or(400u16)?.split(|byte| *byte == b' ');
    let method = words.next().ok_or(400u16)?;
    let target = words.next().ok_or(400u16)?;
    let version = words.next().ok_or(400u16)?;
    if words.next().is_some() || !is_token(method) || version != &b"HTTP/1.1"[..] {
        return Err(400);
    }
    if target.first() != Some(&b'/') || !target.iter().all(|byte| byte.is_ascii_graphic()) {
        return Err(400);
    }
    let path = match target.iter().position(|byte| *byte == b'?') {
        Some(query) => &target[..query],
        None => target,
    };

    let mut authorization = None;
    let mut content_length = None;
    for line in lines {
        let colon = line.iter().position(|byte| *byte == b':').ok_or(400u16)?;
        let name = &line[..colon];
        let value = &line[colon + 1..];
        // A name that is a token also refuses a space before the colon and a folded line.
        if !is_token(name) || value.iter().any(|byte| *byte != b'\t' && byte.is_ascii_control()) {
            return Err(400);
        }
        let value = trim(value);
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(400);
            }
            content_length = Some(length(value)?);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(400);
        } else if name.eq_ignore_ascii_case(b"authorization") {
            if authorization.is_some() || !value.is_ascii() {
                return Err(400);
            }
            authorization = Some(Secret::copy_of(value));
        }
    }

    Ok(Head {
        method: text(method)?,
        path: text(path)?,
        authorization,
        content_length: content_length.unwrap_or(0),
    })
}

fn text(bytes: &[u8]) -> Result<String, u16> {
    String::from_utf8(bytes.to_vec()).map_err(|_| 400u16)
}

fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
}

/// Without the spaces and tabs around.
fn trim(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(|byte| *byte == b' ' || *byte == b'\t') {
        value = &value[1..];
    }
    while value.last().is_some_and(|byte| *byte == b' ' || *byte == b'\t') {
        value = &value[..value.len() - 1];
    }
    value
}

/// Digits only. A number too large to hold is larger than every limit.
fn length(value: &[u8]) -> Result<usize, u16> {
    if value.is_empty() || !value.iter().all(|byte| byte.is_ascii_digit()) {
        return Err(400);
    }
    let mut length: usize = 0;
    for byte in value.iter() {
        length = length.saturating_mul(10).saturating_add(usize::from(*byte - b'0'));
    }
    Ok(length)
}

pub fn write_response<S: Write>(
    stream: &mut S,
    response: Response,
    request_id: &str,
    head_only: bool,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Request-Id: {}\r\n",
        response.status,
        reason(response.status),
        response.body.len(),
        request_id
    );
    if let Some(methods) = &response.allow {
        head.push_str("Allow: ");
        head.push_str(methods);
        head.push_str("\r\n");
    }
    if response.status == 401 {
        head.push_str("WWW-Authenticate: Bearer\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    // One write, so the answer is in one buffer with its head; it is wiped like the body.
    let mut message = Buffer::with_capacity(head.len() + response.body.len());
    message.push(head.as_bytes());
    if !head_only {
        message.push(response.body.as_bytes());
    }
    stream.write_all(message.as_bytes())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_with<S: Read>(stream: &mut S, max_header: usize, max_body: usize) -> Result<Request, u16> {
        let client = "[::1]:5".parse().unwrap();
        read_request(stream, max_header, max_body, client, "req_1".to_owned())
    }

    fn read(bytes: &[u8]) -> Result<Request, u16> {
        let mut stream = bytes;
        read_with(&mut stream, 1024, 4096)
    }

    fn status(result: Result<Request, u16>) -> u16 {
        match result {
            Ok(_) => 0,
            Err(status) => status,
        }
    }

    /// Gives one byte per read, then fails as a stalled client does.
    struct Slow {
        bytes: &'static [u8],
        at: usize,
    }

    impl Read for Slow {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.at == self.bytes.len() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            buffer[0] = self.bytes[self.at];
            self.at += 1;
            Ok(1)
        }
    }

    #[test]
    fn a_request_is_read() {
        let request = read(
            b"POST /v1/x?a=1 HTTP/1.1\r\nHost: a\r\nauthorization:  Bearer t \r\n\
              Content-Length: 3\r\n\r\nabcdef",
        )
        .ok()
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/x");
        assert_eq!(request.authorization.as_ref().unwrap().as_bytes(), &b"Bearer t"[..]);
        assert_eq!(request.body.as_bytes(), &b"abc"[..]);
        assert_eq!(request.client, "[::1]:5".parse().unwrap());
        assert_eq!(request.request_id, "req_1");
    }

    #[test]
    fn without_a_length_there_is_no_body() {
        let request = read(b"POST / HTTP/1.1\r\n\r\nabc").ok().unwrap();
        assert!(request.body.as_bytes().is_empty());
        assert!(request.authorization.is_none());
    }

    #[test]
    fn a_request_may_arrive_one_byte_at_a_time() {
        let mut slow =
            Slow { bytes: b"GET / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi", at: 0 };
        assert_eq!(read_with(&mut slow, 1024, 4096).ok().unwrap().body.as_bytes(), &b"hi"[..]);
    }

    #[test]
    fn a_client_that_stalls_is_a_timeout() {
        for bytes in [
            &b""[..],
            &b"GET / HT"[..],
            &b"GET / HTTP/1.1\r\n\r"[..],
            &b"GET / HTTP/1.1\r\nContent-Length: 2\r\n\r\nh"[..],
        ] {
            let mut slow = Slow { bytes, at: 0 };
            assert_eq!(status(read_with(&mut slow, 1024, 4096)), 408);
        }
    }

    #[test]
    fn a_request_that_ends_early_is_refused() {
        assert_eq!(status(read(b"")), 400);
        assert_eq!(status(read(b"GET / HTTP/1.1\r\n")), 400);
        assert_eq!(status(read(b"GET / HTTP/1.1\r\nContent-Length: 4\r\n\r\nabc")), 400);
    }

    #[test]
    fn what_has_two_readings_is_refused() {
        let cases: &[&[u8]] = &[
            b"\r\n\r\n",
            b"GET /\r\n\r\n",
            b"GET / HTTP/1.0\r\n\r\n",
            b"GET / HTTP/2\r\n\r\n",
            b"GET  / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1 \r\n\r\n",
            b"GET\t/ HTTP/1.1\r\n\r\n",
            b"GET healthz HTTP/1.1\r\n\r\n",
            b"GET http://a/ HTTP/1.1\r\n\r\n",
            b"GET /a\x00 HTTP/1.1\r\n\r\n",
            b"G(T / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\n\n",
            b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\n Host: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost\r\n\r\n",
            b"GET / HTTP/1.1\r\n: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 2\r\n\r\nab",
            b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length: 0x1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length: 1 1\r\n\r\na",
            b"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\ntransfer-encoding: identity\r\nContent-Length: 1\r\n\r\na",
            b"GET / HTTP/1.1\r\nAuthorization: a\r\nAuthorization: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nAuthorization: \xc3\xa9\r\n\r\n",
        ];
        for case in cases.iter() {
            assert_eq!(status(read(case)), 400, "{:?}", String::from_utf8_lossy(case));
        }
    }

    #[test]
    fn a_bare_line_feed_is_refused_without_waiting_for_more() {
        let mut slow = Slow { bytes: b"GET / HTTP/1.1\n", at: 0 };
        assert_eq!(status(read_with(&mut slow, 1024, 4096)), 400);
    }

    #[test]
    fn the_head_limit_is_exact() {
        let head = b"GET / HTTP/1.1\r\nX: abc\r\n\r\n";
        let mut stream = &head[..];
        assert!(read_with(&mut stream, head.len(), 4096).is_ok());
        let mut stream = &head[..];
        assert_eq!(status(read_with(&mut stream, head.len() - 1, 4096)), 431);
        // No end of the head in sight.
        let endless = vec![b'a'; 5000];
        assert_eq!(status(read(&endless)), 431);
    }

    #[test]
    fn the_body_limit_is_exact_and_holds_before_the_body_arrives() {
        let mut request = b"POST / HTTP/1.1\r\nContent-Length: 4096\r\n\r\n".to_vec();
        request.extend_from_slice(&vec![b'a'; 4096]);
        assert_eq!(read(&request).ok().unwrap().body.as_bytes(), &[b'a'; 4096][..]);
        assert_eq!(status(read(b"POST / HTTP/1.1\r\nContent-Length: 4097\r\n\r\n")), 413);
        assert_eq!(
            status(read(b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n")),
            413
        );
    }

    #[test]
    fn an_answer_has_its_length_and_request_id() {
        let mut answer = Vec::new();
        let response = Response::error(404, "req_7");
        let length = response.body.len();
        write_response(&mut answer, response, "req_7", false).unwrap();
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"), "{answer}");
        assert!(answer.contains(&format!("\r\nContent-Length: {length}\r\n")), "{answer}");
        assert!(answer.contains("\r\nX-Request-Id: req_7\r\n"), "{answer}");
        assert!(answer.contains("\r\n\r\n{\"code\":\"not_found\",\"message\":\""), "{answer}");
        assert!(answer.ends_with("\",\"request_id\":\"req_7\"}"), "{answer}");
    }

    #[test]
    fn an_answer_to_head_has_no_body() {
        let mut answer = Vec::new();
        let empty = Response::json(200, Buffer::from_slice(b"{}"));
        write_response(&mut answer, empty, "req_7", true).unwrap();
        assert!(String::from_utf8(answer).unwrap().ends_with("\r\n\r\n"));
    }
}
