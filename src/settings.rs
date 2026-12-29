//! The settings, taken from the environment as strictly as settings/env.md says: a server that
//! runs on a misread value is worse than one that does not start.

use crate::settings_table::{Kind, Setting, SETTINGS};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

const PREFIX: &[u8] = b"EXODES_";

/// Every setting is read and checked at start. Not every one has a reader yet: the features that
/// take the others do not exist.
#[allow(dead_code)]
pub struct Settings {
    pub consumer_listen: ListenAddress,
    pub consumer_listen_defaulted: bool,
    pub admin_listen: ListenAddress,
    pub tls_certificate: TlsCertificate,
    pub secrets_db_file: PathBuf,
    pub audit_db_file: PathBuf,
    pub share_count: u64,
    pub share_threshold: u64,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub max_connections: usize,
    pub request_timeout: Duration,
    pub upstream_timeout: Duration,
    /// Zero: no check.
    pub upstream_check_interval: Duration,
    pub github_api_url: String,
    pub github_min_remaining: Duration,
    pub kube_token_default: Duration,
    pub kube_token_max: Duration,
    /// Whether a lost pair of exodes' own is made again.
    pub kube_recreate: bool,
    pub log_level: String,
}

/// The certificate of both listeners.
#[derive(Debug, PartialEq, Eq)]
pub enum TlsCertificate {
    /// Neither file is given: a new one is made at start and kept in memory.
    Generated,
    Files { certificate: PathBuf, key: PathBuf },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenAddress {
    Ip(SocketAddr),
    Localhost(u16),
}

impl From<SocketAddr> for ListenAddress {
    fn from(address: SocketAddr) -> Self {
        Self::Ip(address)
    }
}

impl ListenAddress {
    pub fn port(self) -> u16 {
        match self {
            Self::Ip(address) => address.port(),
            Self::Localhost(port) => port,
        }
    }
}

impl std::fmt::Display for ListenAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(address) => std::fmt::Display::fmt(address, formatter),
            Self::Localhost(port) => write!(formatter, "localhost:{port}"),
        }
    }
}

/// The error is one line that names the variable. It never repeats a value.
pub fn load<I>(variables: I) -> Result<Settings, String>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut given: Vec<(OsString, OsString)> = Vec::new();
    for (name, value) in variables {
        if !name.as_bytes().starts_with(PREFIX) {
            continue;
        }
        if !SETTINGS.iter().any(|setting| setting.name.as_bytes() == name.as_bytes()) {
            // Debug form: a name may hold a line break.
            return Err(format!("unknown variable {name:?}"));
        }
        given.push((name, value));
    }

    let consumer_listen_defaulted =
        !given.iter().any(|(name, _)| name.as_bytes() == b"EXODES_CONSUMER_LISTEN");
    let mut checked: Vec<(&'static str, String)> = Vec::new();
    for setting in SETTINGS.iter() {
        let value = given.iter().find(|(name, _)| name.as_bytes() == setting.name.as_bytes());
        let text = match value {
            Some((_, value)) => value.to_str(),
            None if setting.required => {
                return Err(format!("{} is required: give {}", setting.name, expected(setting)));
            }
            // A default is read like a value from the environment. A setting without one is
            // left out.
            None => match setting.default {
                Some(default) => Some(default),
                None => continue,
            },
        };
        let text = text.filter(|text| fits(setting, text)).ok_or_else(|| {
            format!("{} has a bad value: give {}", setting.name, expected(setting))
        })?;
        checked.push((setting.name, text.to_owned()));
    }
    let checked = Checked(checked);

    let tls_certificate = match (
        checked.optional_path("EXODES_TLS_CERT_FILE"),
        checked.optional_path("EXODES_TLS_KEY_FILE"),
    ) {
        (None, None) => TlsCertificate::Generated,
        (Some(certificate), Some(key)) => TlsCertificate::Files { certificate, key },
        (Some(_), None) => {
            return Err("EXODES_TLS_KEY_FILE is required when EXODES_TLS_CERT_FILE is set".to_owned());
        }
        (None, Some(_)) => {
            return Err("EXODES_TLS_CERT_FILE is required when EXODES_TLS_KEY_FILE is set".to_owned());
        }
    };

    let settings = Settings {
        consumer_listen: checked.address("EXODES_CONSUMER_LISTEN")?,
        consumer_listen_defaulted,
        admin_listen: checked.address("EXODES_ADMIN_LISTEN")?,
        tls_certificate,
        secrets_db_file: checked.path("EXODES_SECRETS_DB_FILE")?,
        audit_db_file: checked.path("EXODES_AUDIT_DB_FILE")?,
        share_count: checked.number("EXODES_SHARE_COUNT")?,
        share_threshold: checked.number("EXODES_SHARE_THRESHOLD")?,
        max_header_bytes: checked.size("EXODES_MAX_HEADER_BYTES")?,
        max_body_bytes: checked.size("EXODES_MAX_BODY_BYTES")?,
        max_connections: checked.size("EXODES_MAX_CONNECTIONS")?,
        request_timeout: checked.seconds("EXODES_REQUEST_TIMEOUT_SECONDS")?,
        upstream_timeout: checked.seconds("EXODES_UPSTREAM_TIMEOUT_SECONDS")?,
        upstream_check_interval: checked.seconds("EXODES_UPSTREAM_CHECK_INTERVAL_SECONDS")?,
        github_api_url: checked.text("EXODES_GITHUB_API_URL")?.to_owned(),
        github_min_remaining: checked.seconds("EXODES_GITHUB_MIN_REMAINING_SECONDS")?,
        kube_token_default: checked.seconds("EXODES_KUBE_TOKEN_DEFAULT_SECONDS")?,
        kube_token_max: checked.seconds("EXODES_KUBE_TOKEN_MAX_SECONDS")?,
        kube_recreate: checked.text("EXODES_KUBE_RECREATE")? == "on",
        log_level: checked.text("EXODES_LOG_LEVEL")?.to_owned(),
    };

    // The rules between variables, as settings/env.md lists them.
    if settings.share_threshold > settings.share_count {
        return Err("EXODES_SHARE_THRESHOLD is greater than EXODES_SHARE_COUNT".to_owned());
    }
    if settings.kube_token_default > settings.kube_token_max {
        return Err("EXODES_KUBE_TOKEN_DEFAULT_SECONDS is greater than \
                    EXODES_KUBE_TOKEN_MAX_SECONDS"
            .to_owned());
    }
    if settings.secrets_db_file == settings.audit_db_file {
        return Err("EXODES_SECRETS_DB_FILE and EXODES_AUDIT_DB_FILE are the same path".to_owned());
    }
    // Ports, not addresses: each API has a port of its own on every address.
    if settings.consumer_listen.port() == settings.admin_listen.port() {
        return Err("EXODES_CONSUMER_LISTEN and EXODES_ADMIN_LISTEN have the same port".to_owned());
    }
    Ok(settings)
}

/// The texts of all settings, each one already checked against its kind.
struct Checked(Vec<(&'static str, String)>);

impl Checked {
    fn text(&self, name: &str) -> Result<&str, String> {
        self.0
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, text)| text.as_str())
            .ok_or_else(|| format!("{name} is not in the table of settings"))
    }

    fn address(&self, name: &str) -> Result<ListenAddress, String> {
        address(self.text(name)?).ok_or_else(|| format!("{name} is not an address"))
    }

    fn path(&self, name: &str) -> Result<PathBuf, String> {
        Ok(PathBuf::from(self.text(name)?))
    }

    /// Of a setting without a default: none when the variable is not set.
    fn optional_path(&self, name: &str) -> Option<PathBuf> {
        self.text(name).ok().map(PathBuf::from)
    }

    fn number(&self, name: &str) -> Result<u64, String> {
        number(self.text(name)?).ok_or_else(|| format!("{name} is not a number"))
    }

    fn size(&self, name: &str) -> Result<usize, String> {
        usize::try_from(self.number(name)?).map_err(|_| format!("{name} is too large"))
    }

    fn seconds(&self, name: &str) -> Result<Duration, String> {
        Ok(Duration::from_secs(self.number(name)?))
    }
}

fn fits(setting: &Setting, text: &str) -> bool {
    match setting.kind {
        Kind::Address => address(text).is_some(),
        Kind::Path => is_path(text),
        Kind::Url => is_url(text),
        Kind::Int => number(text).is_some_and(|number| {
            setting.min.is_none_or(|min| number >= min)
                && setting.max.is_none_or(|max| number <= max)
        }),
        Kind::Choice => setting.values.iter().any(|value| *value == text),
    }
}

fn expected(setting: &Setting) -> String {
    match setting.kind {
        Kind::Address => "IPv4:port, [IPv6]:port, or localhost:port (port 1..65535)".to_owned(),
        Kind::Path => "an absolute file path".to_owned(),
        Kind::Url => "an https URL without a trailing slash, or http for loopback".to_owned(),
        Kind::Int => format!(
            "an integer {}..{} in digits only",
            setting.min.unwrap_or(0),
            setting.max.unwrap_or(u64::MAX)
        ),
        Kind::Choice => format!("one of {}", setting.values.join(", ")),
    }
}

/// Decimal digits only: the parser of the standard library also takes `+5`.
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn is_port(text: &str) -> bool {
    !text.starts_with('0') && number(text).is_some_and(|port| port >= 1 && port <= 65535)
}

fn address(text: &str) -> Option<ListenAddress> {
    if let Some(port) = text.strip_prefix("localhost:") {
        if !is_port(port) {
            return None;
        }
        return Some(ListenAddress::Localhost(number(port)? as u16));
    }
    let (host, port) = text.rsplit_once(':')?;
    // The parser of the standard library also takes a zone (`%1`) and a port written as `08443`.
    if host.contains('%') || !is_port(port) {
        return None;
    }
    text.parse().ok().map(ListenAddress::Ip)
}

fn is_path(text: &str) -> bool {
    text.len() >= 2
        && text.starts_with('/')
        && !text.ends_with('/')
        && !text.bytes().any(|byte| byte == b'\n' || byte == 0)
}

/// `https://` to any host, `http://` to a loopback one only; no query, fragment or final slash.
fn is_url(text: &str) -> bool {
    if text.bytes().any(|byte| byte <= b' ' || byte == 0x7f || byte == b'?' || byte == b'#') {
        return false;
    }
    let (rest, plain) = if let Some(rest) = text.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (rest, true)
    } else {
        return false;
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    if path.ends_with('/') {
        return false;
    }
    if !plain {
        return !authority.is_empty() && !authority.contains('@');
    }
    ["[::1]", "127.0.0.1", "localhost"].iter().any(|host| match authority.strip_prefix(*host) {
        Some("") => true,
        Some(port) => port.strip_prefix(':').is_some_and(is_port),
        None => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    const TLS_FILES: [(&str, &str); 2] = [
        ("EXODES_TLS_CERT_FILE", "/etc/tls/tls.crt"),
        ("EXODES_TLS_KEY_FILE", "/etc/tls/tls.key"),
    ];

    /// The two TLS files, with `changes` put over them.
    fn with(changes: &[(&str, &str)]) -> Result<Settings, String> {
        let mut variables: Vec<(OsString, OsString)> = Vec::new();
        for (name, value) in TLS_FILES.iter() {
            if !changes.iter().any(|(changed, _)| changed == name) {
                variables.push((OsString::from(*name), OsString::from(*value)));
            }
        }
        for (name, value) in changes.iter() {
            variables.push((OsString::from(*name), OsString::from(*value)));
        }
        load(variables)
    }

    fn message(result: Result<Settings, String>) -> String {
        match result {
            Ok(_) => String::new(),
            Err(message) => message,
        }
    }

    #[test]
    fn the_defaults_are_those_of_the_table() {
        let settings = with(&[]).ok().unwrap();
        assert_eq!(settings.consumer_listen, ListenAddress::Ip("[::]:8443".parse().unwrap()));
        assert!(settings.consumer_listen_defaulted);
        assert_eq!(settings.admin_listen, ListenAddress::Localhost(8444));
        assert_eq!(settings.secrets_db_file, PathBuf::from("/var/lib/exodes/secrets.db"));
        assert_eq!(settings.audit_db_file, PathBuf::from("/var/lib/exodes/audit.db"));
        assert_eq!((settings.share_count, settings.share_threshold), (5, 3));
        assert_eq!(settings.max_header_bytes, 8192);
        assert_eq!(settings.max_body_bytes, 65536);
        assert_eq!(settings.max_connections, 128);
        assert_eq!(settings.request_timeout, Duration::from_secs(30));
        assert_eq!(settings.upstream_timeout, Duration::from_secs(10));
        assert_eq!(settings.upstream_check_interval, Duration::from_secs(300));
        assert_eq!(settings.github_api_url, "https://api.github.com");
        assert_eq!(settings.github_min_remaining, Duration::from_secs(300));
        assert_eq!(settings.kube_token_default, Duration::from_secs(600));
        assert_eq!(settings.kube_token_max, Duration::from_secs(3600));
        assert!(settings.kube_recreate);
        assert_eq!(settings.log_level, "info");
    }

    #[test]
    fn good_values_are_taken() {
        let settings = with(&[
            ("EXODES_CONSUMER_LISTEN", "127.0.0.1:9000"),
            ("EXODES_ADMIN_LISTEN", "[::1]:65535"),
            ("EXODES_MAX_CONNECTIONS", "1"),
            ("EXODES_MAX_HEADER_BYTES", "65536"),
            ("EXODES_GITHUB_API_URL", "http://[::1]:8099/api/v3"),
            ("EXODES_LOG_LEVEL", "debug"),
            ("EXODES_KUBE_RECREATE", "off"),
        ])
        .ok()
        .unwrap();
        assert_eq!(settings.consumer_listen, ListenAddress::Ip("127.0.0.1:9000".parse().unwrap()));
        assert!(!settings.consumer_listen_defaulted);
        assert_eq!(settings.admin_listen, ListenAddress::Ip("[::1]:65535".parse().unwrap()));
        assert_eq!(settings.max_connections, 1);
        assert_eq!(settings.max_header_bytes, 65536);
        assert_eq!(settings.github_api_url, "http://[::1]:8099/api/v3");
        assert_eq!(settings.log_level, "debug");
        assert!(!settings.kube_recreate);
        for url in ["https://ghe.example/api/v3", "http://localhost", "http://127.0.0.1:1"] {
            assert!(with(&[("EXODES_GITHUB_API_URL", url)]).is_ok(), "{url}");
        }
    }

    #[test]
    fn an_explicit_consumer_wildcard_is_distinguished_from_the_default() {
        let settings = with(&[("EXODES_CONSUMER_LISTEN", "[::]:8443")]).ok().unwrap();
        assert_eq!(settings.consumer_listen, ListenAddress::Ip("[::]:8443".parse().unwrap()));
        assert!(!settings.consumer_listen_defaulted);
    }

    #[test]
    fn a_bad_value_is_refused_and_named() {
        let cases: &[(&str, &str)] = &[
            ("EXODES_CONSUMER_LISTEN", ""),
            ("EXODES_CONSUMER_LISTEN", "8443"),
            ("EXODES_CONSUMER_LISTEN", "localhost"),
            ("EXODES_CONSUMER_LISTEN", "localhost:0"),
            ("EXODES_CONSUMER_LISTEN", "localhost:08443"),
            ("EXODES_CONSUMER_LISTEN", "localhost.example:8443"),
            ("EXODES_CONSUMER_LISTEN", "::1:8443"),
            ("EXODES_CONSUMER_LISTEN", "[::]:0"),
            ("EXODES_CONSUMER_LISTEN", "[::]:08443"),
            ("EXODES_CONSUMER_LISTEN", "[::]:65536"),
            ("EXODES_CONSUMER_LISTEN", "[fe80::1%1]:8443"),
            ("EXODES_ADMIN_LISTEN", "[::]:+1"),
            ("EXODES_TLS_CERT_FILE", ""),
            ("EXODES_TLS_CERT_FILE", "tls.crt"),
            ("EXODES_TLS_KEY_FILE", "/"),
            ("EXODES_TLS_KEY_FILE", "/etc/tls/"),
            ("EXODES_SECRETS_DB_FILE", "/var/a\nb"),
            ("EXODES_AUDIT_DB_FILE", "audit.db"),
            ("EXODES_SHARE_COUNT", "1"),
            ("EXODES_SHARE_COUNT", "256"),
            ("EXODES_SHARE_THRESHOLD", "1"),
            ("EXODES_MAX_HEADER_BYTES", "1023"),
            ("EXODES_MAX_BODY_BYTES", "64k"),
            ("EXODES_MAX_CONNECTIONS", "100000"),
            ("EXODES_MAX_CONNECTIONS", "+5"),
            ("EXODES_MAX_CONNECTIONS", " 5"),
            ("EXODES_REQUEST_TIMEOUT_SECONDS", "301"),
            ("EXODES_REQUEST_TIMEOUT_SECONDS", ""),
            ("EXODES_UPSTREAM_TIMEOUT_SECONDS", "99999999999999999999999"),
            ("EXODES_GITHUB_API_URL", "api.github.com"),
            ("EXODES_GITHUB_API_URL", "https://"),
            ("EXODES_GITHUB_API_URL", "https://api.github.com/"),
            ("EXODES_GITHUB_API_URL", "https://api.github.com?a=1"),
            ("EXODES_GITHUB_API_URL", "https://user@api.github.com"),
            ("EXODES_GITHUB_API_URL", "http://api.example.com"),
            ("EXODES_GITHUB_API_URL", "http://localhost.example.com"),
            ("EXODES_GITHUB_API_URL", "http://localhost:0"),
            ("EXODES_GITHUB_MIN_REMAINING_SECONDS", "59"),
            ("EXODES_KUBE_TOKEN_DEFAULT_SECONDS", "599"),
            ("EXODES_KUBE_TOKEN_MAX_SECONDS", "86401"),
            ("EXODES_KUBE_RECREATE", "false"),
            ("EXODES_LOG_LEVEL", "trace"),
            ("EXODES_LOG_LEVEL", "INFO"),
        ];
        for (name, value) in cases.iter() {
            let message = message(with(&[(*name, *value)]));
            assert!(message.starts_with(&format!("{name} has a bad value: ")), "{value:?}: {message:?}");
            assert!(!message.contains('\n'), "{message:?}");
        }
    }

    #[test]
    fn a_value_that_is_not_utf_8_is_bad() {
        let mut variables: Vec<(OsString, OsString)> = Vec::new();
        for (name, value) in TLS_FILES.iter() {
            variables.push((OsString::from(*name), OsString::from(*value)));
        }
        variables.push((OsString::from("EXODES_LOG_LEVEL"), OsString::from_vec(vec![0xff])));
        let message = message(load(variables));
        assert!(message.starts_with("EXODES_LOG_LEVEL has a bad value"), "{message:?}");
    }

    #[test]
    fn without_the_tls_files_the_certificate_is_generated() {
        let loaded = load(Vec::new());
        let settings = match loaded {
            Ok(settings) => settings,
            Err(message) => panic!("{message}"),
        };
        assert_eq!(settings.tls_certificate, TlsCertificate::Generated);
    }

    #[test]
    fn one_tls_file_without_the_other_is_refused() {
        for (given, missing) in [(TLS_FILES[0], TLS_FILES[1].0), (TLS_FILES[1], TLS_FILES[0].0)] {
            let variables = vec![(OsString::from(given.0), OsString::from(given.1))];
            let message = message(load(variables));
            assert!(message.starts_with(&format!("{missing} is required")), "{message:?}");
        }
    }

    #[test]
    fn both_tls_files_are_taken() {
        let settings = with(&[]).ok().unwrap();
        let files = TlsCertificate::Files {
            certificate: PathBuf::from("/etc/tls/tls.crt"),
            key: PathBuf::from("/etc/tls/tls.key"),
        };
        assert_eq!(settings.tls_certificate, files);
    }

    #[test]
    fn an_unknown_name_with_the_prefix_is_refused() {
        for name in ["EXODES_NO_SUCH", "EXODES_", "EXODES_LOG_LEVEL_", "EXODES_KV_VERSIONS_KEPT", "EXODES_A\nB"] {
            let message = message(with(&[(name, "secret-value")]));
            assert!(message.starts_with("unknown variable"), "{name:?}: {message:?}");
            assert!(!message.contains('\n') && !message.contains("secret-value"), "{message:?}");
        }
        assert!(with(&[("EXODE", "1"), ("PATH", "/bin"), ("exodes_log_level", "x")]).is_ok());
    }

    #[test]
    fn the_rules_between_variables_hold() {
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[("EXODES_SHARE_COUNT", "2")], "EXODES_SHARE_THRESHOLD"),
            (&[("EXODES_KUBE_TOKEN_DEFAULT_SECONDS", "3601")], "EXODES_KUBE_TOKEN_DEFAULT_SECONDS"),
            (&[("EXODES_AUDIT_DB_FILE", "/var/lib/exodes/secrets.db")], "EXODES_AUDIT_DB_FILE"),
            (&[("EXODES_SECRETS_DB_FILE", "/var/lib//exodes/audit.db")], "EXODES_SECRETS_DB_FILE"),
            (&[("EXODES_ADMIN_LISTEN", "[::]:8443")], "EXODES_ADMIN_LISTEN"),
            (&[("EXODES_CONSUMER_LISTEN", "[0::0]:8444")], "EXODES_CONSUMER_LISTEN"),
            (&[("EXODES_ADMIN_LISTEN", "[::1]:8443")], "EXODES_ADMIN_LISTEN"),
            (&[("EXODES_ADMIN_LISTEN", "localhost:8443")], "EXODES_ADMIN_LISTEN"),
            (
                &[("EXODES_CONSUMER_LISTEN", "127.0.0.1:9000"), ("EXODES_ADMIN_LISTEN", "[::1]:9000")],
                "EXODES_ADMIN_LISTEN",
            ),
        ];
        for (changes, name) in cases.iter() {
            let message = message(with(changes));
            assert!(message.contains(name), "{message:?}");
        }
        let swapped = [("EXODES_CONSUMER_LISTEN", "[::]:8444"), ("EXODES_ADMIN_LISTEN", "[::]:8443")];
        assert!(with(&swapped).is_ok());
        assert!(with(&[("EXODES_SHARE_COUNT", "3")]).is_ok());
        assert!(with(&[("EXODES_KUBE_TOKEN_DEFAULT_SECONDS", "3600")]).is_ok());
    }
}
