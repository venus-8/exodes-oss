//! The two kubeconfigs of the product: the master one an operator imports, read strictly, and the
//! one issued to a consumer.
//!
//! The reader accepts one cluster, one user and one context, with everything inline. It refuses
//! whatever would make the server run a program, read a file of its own host, send the credential
//! elsewhere or trust a server it did not check. A file without `certificate-authority-data` is
//! refused: the server never falls back to the system's root certificates without being told.
//!
//! A certificate field takes `CERTIFICATE` blocks and nothing else: the CA goes to every consumer,
//! so a key beside it would too. A key is checked for the shape of a PEM block only. Whether they
//! work is for the TLS side to find out.

mod base64;
mod write;
mod yaml;

use envelope::Secret;
use yaml::{Entry, Node, Scalar};

pub use write::{write, Issued};

const MAX_SERVER: usize = 2048;

/// What the server keeps of a master kubeconfig. No `Debug` and no `Clone`: it holds secrets.
pub struct Master {
    pub server: String,
    pub ca_pem: Vec<u8>,
    pub credential: Credential,
}

pub enum Credential {
    Token(Secret),
    ClientCertificate { certificate_pem: Vec<u8>, key_pem: Secret },
}

/// Never holds anything of the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error {
    pub refusal: Refusal,
    /// 0: about the file as a whole.
    pub line: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    TooLarge,
    ControlCharacter,
    Syntax,
    Indentation,
    Tab,
    Anchor,
    Alias,
    Tag,
    MergeKey,
    DuplicateKey,
    SeveralDocuments,
    TooDeep,
    UnterminatedQuote,
    Escape,
    NotKubeconfig,
    UnknownKey,
    Value,
    ContextCount,
    ClusterCount,
    UserCount,
    MissingCluster,
    MissingUser,
    CurrentContext,
    Server,
    MissingCa,
    FilePath,
    Base64,
    Pem,
    Token,
    NoCredential,
    TwoCredentials,
    IncompleteCertificate,
    Exec,
    AuthProvider,
    BasicAuth,
    InsecureSkipTlsVerify,
    ProxyUrl,
    TlsServerName,
    Impersonation,
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::TooLarge => "the kubeconfig is too large",
            Refusal::ControlCharacter => "a control character or an unusual line break",
            Refusal::Syntax => "YAML that is not supported here",
            Refusal::Indentation => "unexpected indentation; a value must be on one line",
            Refusal::Tab => "a tab where only spaces are allowed",
            Refusal::Anchor => "YAML anchors are not supported",
            Refusal::Alias => "YAML aliases are not supported",
            Refusal::Tag => "YAML tags are not supported",
            Refusal::MergeKey => "YAML merge keys are not supported",
            Refusal::DuplicateKey => "the same key twice",
            Refusal::SeveralDocuments => "more than one YAML document",
            Refusal::TooDeep => "nested too deeply",
            Refusal::UnterminatedQuote => "a quoted value is not closed on its line",
            Refusal::Escape => "an escape that is not supported",
            Refusal::NotKubeconfig => "not a kubeconfig of version v1",
            Refusal::UnknownKey => "a key that is not accepted",
            Refusal::Value => "a value is missing or of the wrong type",
            Refusal::ContextCount => "there must be exactly one context",
            Refusal::ClusterCount => "there must be exactly one cluster",
            Refusal::UserCount => "there must be exactly one user",
            Refusal::MissingCluster => "the context names a cluster that is not in the file",
            Refusal::MissingUser => "the context names a user that is not in the file",
            Refusal::CurrentContext => "current-context names a context that is not in the file",
            Refusal::Server => "the server must be an https URL with a host and no user info, query or fragment",
            Refusal::MissingCa => "certificate-authority-data is required",
            Refusal::FilePath => "file paths are not accepted: put certificates, keys and tokens inline",
            Refusal::Base64 => "invalid base64",
            Refusal::Pem => {
                "a certificate field takes whole CERTIFICATE blocks and blank lines only, a key field \
                 one whole PEM block"
            }
            Refusal::Token => "the token holds a character a token cannot have",
            Refusal::NoCredential => "the user has neither a token nor a client certificate",
            Refusal::TwoCredentials => "the user has both a token and a client certificate",
            Refusal::IncompleteCertificate => "a client certificate and its key are needed together",
            Refusal::Exec => "exec credential plugins are not accepted",
            Refusal::AuthProvider => "auth-provider is not accepted",
            Refusal::BasicAuth => "username and password are not accepted",
            Refusal::InsecureSkipTlsVerify => "insecure-skip-tls-verify is not accepted",
            Refusal::ProxyUrl => "proxy-url is not accepted",
            Refusal::TlsServerName => "tls-server-name is not accepted",
            Refusal::Impersonation => "impersonation is not accepted",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            f.write_str(self.refusal.text())
        } else {
            write!(f, "line {}: {}", self.line, self.refusal.text())
        }
    }
}

impl std::error::Error for Error {}

fn refuse<T>(refusal: Refusal, line: u32) -> Result<T, Error> {
    Err(Error { refusal, line })
}

fn mapping<'n, 'a>(node: &'n Node<'a>, line: u32) -> Result<&'n [Entry<'a>], Error> {
    match node {
        Node::Mapping(entries) => Ok(entries),
        _ => refuse(Refusal::Value, line),
    }
}

/// `None` for an empty value, which is how `kubectl` reads it.
fn scalar<'a>(entry: &Entry<'a>) -> Result<Option<Scalar<'a>>, Error> {
    match &entry.value {
        Node::Null => Ok(None),
        Node::Scalar(value) if value.len() == 0 => Ok(None),
        Node::Scalar(value) => Ok(Some(*value)),
        _ => refuse(Refusal::Value, entry.line),
    }
}

/// The name and the body of the only element of `clusters`, `users` or `contexts`.
fn only<'n, 'a>(
    list: Option<&'n Entry<'a>>,
    body_key: &str,
    count: Refusal,
) -> Result<(String, &'n [Entry<'a>], u32), Error> {
    let Some(list) = list else { return refuse(count, 0) };
    let Node::Sequence(items) = &list.value else { return refuse(count, list.line) };
    let [item] = items.as_slice() else { return refuse(count, list.line) };
    let mut name = None;
    let mut body = None;
    for entry in mapping(&item.value, item.line)? {
        if entry.key == "name" {
            name = scalar(entry)?.map(|value| value.text());
        } else if entry.key == body_key {
            body = Some((mapping(&entry.value, entry.line)?, entry.line));
        } else {
            return refuse(Refusal::UnknownKey, entry.line);
        }
    }
    match (name, body) {
        (Some(name), Some((body, line))) => Ok((name, body, line)),
        _ => refuse(Refusal::Value, item.line),
    }
}

/// Reads a master kubeconfig, YAML or JSON. The text stays the caller's to wipe.
pub fn read(text: &str, max_bytes: usize) -> Result<Master, Error> {
    if text.len() > max_bytes {
        return refuse(Refusal::TooLarge, 0);
    }
    let root = yaml::parse(text)?;
    let Node::Mapping(root) = &root else { return refuse(Refusal::NotKubeconfig, 0) };
    let (mut clusters, mut users, mut contexts, mut current) = (None, None, None, None);
    for entry in root {
        match entry.key {
            "apiVersion" | "kind" => {
                let expected = if entry.key == "kind" { "Config" } else { "v1" };
                if scalar(entry)?.is_some_and(|value| value.text() != expected) {
                    return refuse(Refusal::NotKubeconfig, entry.line);
                }
            }
            "clusters" => clusters = Some(entry),
            "users" => users = Some(entry),
            "contexts" => contexts = Some(entry),
            "current-context" => current = scalar(entry)?.map(|value| (value.text(), entry.line)),
            "preferences" | "extensions" => {}
            _ => return refuse(Refusal::UnknownKey, entry.line),
        }
    }

    let (context_name, context, context_line) = only(contexts, "context", Refusal::ContextCount)?;
    let (cluster_name, cluster, cluster_line) = only(clusters, "cluster", Refusal::ClusterCount)?;
    let (user_name, user, user_line) = only(users, "user", Refusal::UserCount)?;

    let (mut named_cluster, mut named_user) = (None, None);
    for entry in context {
        match entry.key {
            "cluster" => named_cluster = scalar(entry)?.map(|value| value.text()),
            "user" => named_user = scalar(entry)?.map(|value| value.text()),
            "namespace" | "extensions" => {}
            _ => return refuse(Refusal::UnknownKey, entry.line),
        }
    }
    if named_cluster != Some(cluster_name) {
        return refuse(Refusal::MissingCluster, context_line);
    }
    if named_user != Some(user_name) {
        return refuse(Refusal::MissingUser, context_line);
    }
    if let Some((current, line)) = current {
        if current != context_name {
            return refuse(Refusal::CurrentContext, line);
        }
    }

    let (server, ca_pem) = read_cluster(cluster, cluster_line)?;
    let credential = read_user(user, user_line)?;
    Ok(Master { server, ca_pem, credential })
}

fn read_cluster(cluster: &[Entry<'_>], line: u32) -> Result<(String, Vec<u8>), Error> {
    let (mut server, mut ca) = (None, None);
    for entry in cluster {
        match entry.key {
            "server" => server = scalar(entry)?.map(|value| (value, entry.line)),
            "certificate-authority-data" => ca = scalar(entry)?.map(|value| (value, entry.line)),
            "certificate-authority" => return refuse(Refusal::FilePath, entry.line),
            "insecure-skip-tls-verify" => {
                let off = scalar(entry)?.is_none_or(|value| matches!(value.text().as_str(), "false" | "False" | "FALSE"));
                if !off {
                    return refuse(Refusal::InsecureSkipTlsVerify, entry.line);
                }
            }
            "proxy-url" => return refuse(Refusal::ProxyUrl, entry.line),
            "tls-server-name" => return refuse(Refusal::TlsServerName, entry.line),
            "extensions" => {}
            _ => return refuse(Refusal::UnknownKey, entry.line),
        }
    }
    let Some((server, server_line)) = server else { return refuse(Refusal::Server, line) };
    if server.len() > MAX_SERVER {
        return refuse(Refusal::Server, server_line);
    }
    let server = server.text();
    check_server(&server).or_else(|refusal| refuse(refusal, server_line))?;
    let Some((ca, ca_line)) = ca else { return refuse(Refusal::MissingCa, line) };
    Ok((server, certificates(&ca, ca_line)?))
}

fn read_user(user: &[Entry<'_>], line: u32) -> Result<Credential, Error> {
    let (mut token, mut certificate, mut key) = (None, None, None);
    for entry in user {
        let refusal = match entry.key {
            "token" => {
                token = scalar(entry)?.map(|value| (value, entry.line));
                continue;
            }
            "client-certificate-data" => {
                certificate = scalar(entry)?.map(|value| (value, entry.line));
                continue;
            }
            "client-key-data" => {
                key = scalar(entry)?.map(|value| (value, entry.line));
                continue;
            }
            "extensions" => continue,
            "client-certificate" | "client-key" | "tokenFile" => Refusal::FilePath,
            "exec" => Refusal::Exec,
            "auth-provider" => Refusal::AuthProvider,
            "username" | "password" => Refusal::BasicAuth,
            "as" | "as-groups" | "as-uid" | "as-user-extra" => Refusal::Impersonation,
            _ => Refusal::UnknownKey,
        };
        return refuse(refusal, entry.line);
    }
    match (token, certificate, key) {
        (Some((token, token_line)), None, None) => {
            let mut secret = Secret::zeroed(token.len());
            fill(secret.as_bytes_mut(), |sink| token.for_each_byte(sink));
            check_token(secret.as_bytes()).or_else(|refusal| refuse(refusal, token_line))?;
            Ok(Credential::Token(secret))
        }
        (Some(_), _, _) => refuse(Refusal::TwoCredentials, line),
        (None, Some((certificate, certificate_line)), Some((key, key_line))) => {
            let certificate_pem = certificates(&certificate, certificate_line)?;
            let mut key_pem = Secret::zeroed(decoded_len(&key, key_line)?);
            decode_into(&key, key_pem.as_bytes_mut());
            if !pem_shaped(key_pem.as_bytes()) {
                return refuse(Refusal::Pem, key_line);
            }
            Ok(Credential::ClientCertificate { certificate_pem, key_pem })
        }
        (None, None, None) => refuse(Refusal::NoCredential, line),
        _ => refuse(Refusal::IncompleteCertificate, line),
    }
}

fn fill(out: &mut [u8], produce: impl FnOnce(&mut dyn FnMut(u8))) {
    let mut slots = out.iter_mut();
    produce(&mut |byte| {
        if let Some(slot) = slots.next() {
            *slot = byte;
        }
    });
}

/// Validates on the way, so that the buffer can be made at its final size.
fn decoded_len(value: &Scalar<'_>, line: u32) -> Result<usize, Error> {
    let mut decoder = base64::Decoder::default();
    let mut len = 0;
    value.for_each_byte(&mut |byte| decoder.push(byte, &mut |_| len += 1));
    if !decoder.valid() {
        return refuse(Refusal::Base64, line);
    }
    Ok(len)
}

fn decode_into(value: &Scalar<'_>, out: &mut [u8]) {
    let mut decoder = base64::Decoder::default();
    fill(out, |sink| value.for_each_byte(&mut |byte| decoder.push(byte, sink)));
}

/// The content of a certificate field. It is decoded into a wiped buffer, so that a key put into
/// such a field leaves no copy.
fn certificates(value: &Scalar<'_>, line: u32) -> Result<Vec<u8>, Error> {
    let mut decoded = Secret::zeroed(decoded_len(value, line)?);
    decode_into(value, decoded.as_bytes_mut());
    if !certificates_only(decoded.as_bytes()) {
        return refuse(Refusal::Pem, line);
    }
    Ok(decoded.as_bytes().to_vec())
}

/// At least one whole `CERTIFICATE` block, and nothing but whitespace around the blocks. Inside a
/// block only base64 and whitespace, so no other block hides in one.
fn certificates_only(data: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let base64 = |byte: &u8| byte.is_ascii_alphanumeric() || byte.is_ascii_whitespace() || b"+/=".contains(byte);
    let mut rest = data.trim_ascii_start();
    let mut blocks = 0;
    while !rest.is_empty() {
        let Some(block) = rest.strip_prefix(BEGIN) else { return false };
        let Some(end) = block.windows(END.len()).position(|window| window == END) else { return false };
        if !block[..end].iter().all(base64) {
            return false;
        }
        rest = block[end + END.len()..].trim_ascii_start();
        blocks += 1;
    }
    blocks > 0
}

/// A header first and a footer last: a value cut short fails here.
fn pem_shaped(data: &[u8]) -> bool {
    let text = data.trim_ascii_end();
    let last_line = text.rsplit(|&byte| byte == b'\n').next().unwrap_or_default();
    data.starts_with(b"-----BEGIN ") && last_line.starts_with(b"-----END ") && last_line.ends_with(b"-----")
}

/// The token goes into an HTTP header: visible ASCII only.
fn check_token(token: &[u8]) -> Result<(), Refusal> {
    if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
        return Err(Refusal::Token);
    }
    Ok(())
}

/// `https://host[:port][/path]`. Narrower than a URL, so that no other reader of the same string can
/// find another host in it.
fn check_server(server: &str) -> Result<(), Refusal> {
    let good = || {
        if server.len() > MAX_SERVER || !server.bytes().all(|b| b.is_ascii_graphic() && !b"?#\\".contains(&b)) {
            return None;
        }
        let rest = server.strip_prefix("https://")?;
        let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
        let port = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (address, after) = bracketed.split_once(']')?;
                address.parse::<std::net::Ipv6Addr>().ok()?;
                if after.is_empty() { None } else { Some(after.strip_prefix(':')?) }
            }
            None => {
                let (host, port) = match authority.split_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (authority, None),
                };
                let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
                if !host.bytes().all(allowed) || !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
                    return None;
                }
                port
            }
        };
        match port {
            Some(port) if !port.bytes().all(|b| b.is_ascii_digit()) => None,
            Some(port) => port.parse::<u16>().ok().filter(|&port| port > 0).map(|_| ()),
            None => Some(()),
        }
    };
    good().ok_or(Refusal::Server)
}

#[cfg(test)]
mod tests;
