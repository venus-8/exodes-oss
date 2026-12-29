//! The calls to a Kubernetes API server: a POST with the master credential, and the TokenRequest
//! for a ServiceAccount.

use crate::buffer::Buffer;
use crate::json::{self, Value};
use crate::time;
use envelope::Secret;
use kubeconfig::{Credential, Master};
use std::time::Duration;
use upstream::{Client, Header, Identity, Method, Request, Trust};

/// The shortest lifetime the API server takes.
pub const MINIMUM_SECONDS: u64 = 600;

/// A TokenRequest answer is a few kilobytes, and so is that of a created object.
const ANSWER_LIMIT: usize = 64 * 1024;

/// What the API server issued. No `Debug`: it is a secret.
pub struct Token {
    pub token: Secret,
    /// What the API server says, whatever was asked for; `None` when it says nothing readable.
    pub expires_ms: Option<i64>,
}

impl Token {
    /// The expiry of a token that is of use: one that is still to come.
    pub fn lasting(&self, now_ms: i64) -> Option<i64> {
        self.expires_ms.filter(|end| *end > now_ms)
    }
}

/// Why there is no token. Nothing of the answer is in it but the status.
#[derive(Clone, Copy)]
pub enum Failure {
    /// The request could not be made of what was given.
    NotSent,
    Unreachable,
    Tls,
    TimedOut,
    Status(u16),
    /// An answer that no token can be read from, or, to the caller of [`Token::lasting`], one
    /// whose token has no expiry that is still to come.
    BadAnswer,
}

impl Failure {
    /// The fixed word for it in a line of the log.
    pub fn kind(&self) -> &'static str {
        match self {
            Failure::NotSent => "not_sent",
            Failure::Unreachable => "unreachable",
            Failure::Tls => "tls",
            Failure::TimedOut => "timed_out",
            Failure::Status(_) => "status",
            Failure::BadAnswer => "bad_answer",
        }
    }

    /// The HTTP status of the upstream's answer, when that is what failed.
    pub fn status(&self) -> Option<u16> {
        match self {
            Failure::Status(status) => Some(*status),
            _ => None,
        }
    }
}

impl From<upstream::Error> for Failure {
    fn from(error: upstream::Error) -> Self {
        match error {
            upstream::Error::BadInput => Failure::NotSent,
            upstream::Error::Unreachable => Failure::Unreachable,
            upstream::Error::Tls => Failure::Tls,
            upstream::Error::TimedOut => Failure::TimedOut,
            upstream::Error::TooLarge | upstream::Error::Broken => Failure::BadAnswer,
        }
    }
}

/// Asks for a token of `seconds`. The names are of the schema `KubeName`. A token that the answer
/// holds is returned whatever its expiry: it exists in the cluster.
pub fn request(
    master: &Master,
    namespace: &str,
    service_account: &str,
    seconds: u64,
    timeout: Duration,
) -> Result<Token, Failure> {
    let path = format!("/api/v1/namespaces/{namespace}/serviceaccounts/{service_account}/token");
    let body = format!(
        "{{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenRequest\",\
         \"spec\":{{\"expirationSeconds\":{seconds}}}}}"
    );
    let answer = post(master, &path, &body, timeout)?;
    if answer.status != 200 && answer.status != 201 {
        return Err(Failure::Status(answer.status));
    }
    read(answer.body.as_bytes()).ok_or(Failure::BadAnswer)
}

/// Posts a JSON body to the API server of `master` with its credential. An answer of any status is
/// returned.
pub fn post(
    master: &Master,
    path: &str,
    body: &str,
    timeout: Duration,
) -> Result<upstream::Answer, Failure> {
    let url = format!("{}{path}", master.server.trim_end_matches('/'));
    let mut authorization = Buffer::new();
    let identity = match &master.credential {
        Credential::Token(token) => {
            authorization.push(b"Bearer ");
            authorization.push(token.as_bytes());
            None
        }
        Credential::ClientCertificate { certificate_pem, key_pem } => {
            Some(Identity { certificate: certificate_pem, key: key_pem.as_bytes() })
        }
    };
    let mut headers = vec![
        Header { name: "Content-Type", value: b"application/json" },
        Header { name: "Accept", value: b"application/json" },
    ];
    if authorization.len() > 0 {
        headers.push(Header { name: "Authorization", value: authorization.as_bytes() });
    }
    // The CA of the cluster is the only trust, and the client follows no redirect.
    let client = Client::new(Trust::Bundle(&master.ca_pem), identity, timeout, ANSWER_LIMIT);
    let request = Request {
        method: Method::Post,
        url: &url,
        headers: &headers,
        body: Some(body.as_bytes()),
    };
    client.send(&request).map_err(Failure::from)
}

/// `status.token` and `status.expirationTimestamp`.
fn read(body: &[u8]) -> Option<Token> {
    let Some(Value::Object(answer)) = json::parse(body) else {
        return None;
    };
    let Some(Value::Object(status)) = answer.get("status") else {
        return None;
    };
    let Some(Value::String(token)) = status.get("token") else {
        return None;
    };
    if token.len() == 0 {
        return None;
    }
    let expires_ms = match status.get("expirationTimestamp") {
        Some(Value::String(expiry)) => {
            std::str::from_utf8(expiry.as_bytes()).ok().and_then(time::parse)
        }
        _ => None,
    };
    Some(Token { token: Secret::copy_of(token.as_bytes()), expires_ms })
}

/// The status the API server of `master` answers a GET of `path` with, asked with its credential.
/// Nothing else of the answer is used.
pub fn get(master: &Master, path: &str, timeout: Duration) -> Result<u16, Failure> {
    let url = format!("{}{path}", master.server.trim_end_matches('/'));
    let mut authorization = Buffer::new();
    let identity = match &master.credential {
        Credential::Token(token) => {
            authorization.push(b"Bearer ");
            authorization.push(token.as_bytes());
            None
        }
        Credential::ClientCertificate { certificate_pem, key_pem } => {
            Some(Identity { certificate: certificate_pem, key: key_pem.as_bytes() })
        }
    };
    let mut headers = vec![Header { name: "Accept", value: b"application/json" }];
    if authorization.len() > 0 {
        headers.push(Header { name: "Authorization", value: authorization.as_bytes() });
    }
    // As for a POST: the CA of the cluster is the only trust.
    let client = Client::new(Trust::Bundle(&master.ca_pem), identity, timeout, ANSWER_LIMIT);
    let request = Request { method: Method::Get, url: &url, headers: &headers, body: None };
    client.send(&request).map(|answer| answer.status).map_err(Failure::from)
}
