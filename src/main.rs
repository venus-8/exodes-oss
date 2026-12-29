//! exodes: two HTTPS listeners, one for consumers and one for the operator.

mod audit;
mod auth;
mod buffer;
mod catalogue;
mod check;
mod clusters;
mod consumers;
mod fields;
mod github;
mod http;
mod json;
mod kv;
mod log;
mod router;
mod sealing;
mod search;
mod server;
mod settings;
// Generated from settings/exodes.cue.
mod settings_table;
mod stop;
mod time;
mod version;

use crate::log::{Level, Log};
use crate::server::{Listener, Server};
use crate::settings::{Settings, TlsCertificate};
use std::io::Read;
use std::sync::Arc;
use storage::sqlite::{SqliteAuditStore, SqliteSecretStore};

fn main() {
    // Before any thread and any key: no core dumps, a process that is not dumpable and a locked
    // heap for keys.
    let protected = seal::protect_process();
    // Before any thread exists, so that every thread has the stop signals blocked: the thread of
    // the log is the first.
    let blocked = stop::block_signals();
    // Before any thread exists: it sets up the libraries of the outbound calls.
    let outbound = upstream::init();
    let log = match Log::new(Box::new(std::io::stdout())) {
        Ok(log) => Arc::new(log),
        Err(error) => {
            eprintln!("exodes: cannot start: {error}");
            std::process::exit(1);
        }
    };
    let result = protected
        .map_err(|error| format!("cannot start: {error}"))
        .and_then(|()| blocked.map_err(|error| error.to_string()))
        .and_then(|()| outbound.map_err(|error| format!("cannot start: {error:?}")))
        .and_then(|()| run(&log));
    if let Err(message) = &result {
        log.message(Level::Error, message);
    }
    log.flush();
    if result.is_err() {
        std::process::exit(1);
    }
}

/// Returns after a stop signal. The error is the line to print.
fn run(log: &Arc<Log>) -> Result<(), String> {
    let settings = settings::load(std::env::vars_os())?;
    log.set_level(&settings.log_level);
    let tls = load_tls(&settings)?;
    if settings.tls_certificate == TlsCertificate::Generated {
        log.message(
            Level::Info,
            "the TLS certificate was generated at start and is kept in memory only; \
             EXODES_TLS_CERT_FILE and EXODES_TLS_KEY_FILE give an own one",
        );
    }
    let (secrets, audit) = open_stores(&settings)?;
    let server = Server::new(&settings, tls, Arc::new(secrets), Arc::new(audit), log.clone())
        .map_err(|error| format!("cannot start: {error}"))?;
    let server = Arc::new(server);

    let consumer_result = if settings.consumer_listen_defaulted {
        Listener::bind_default_consumer(settings.consumer_listen, std::net::TcpListener::bind)
    } else {
        Listener::bind(settings.consumer_listen, router::CONSUMER)
    };
    let consumer = consumer_result.map_err(|error| {
        format!("cannot listen on EXODES_CONSUMER_LISTEN {}: {error}", settings.consumer_listen)
    })?;
    let admin = Listener::bind(settings.admin_listen, router::ADMIN).map_err(|error| {
        format!("cannot listen on EXODES_ADMIN_LISTEN {}: {error}", settings.admin_listen)
    })?;
    let listeners = [Arc::new(consumer), Arc::new(admin)];

    for (name, listener) in ["consumer", "admin"].iter().zip(listeners.iter()) {
        let addresses = listener.addresses().map_err(|error| error.to_string())?;
        for (index, address) in addresses.iter().enumerate() {
            log.message(Level::Info, &format!("listening https {name} {address}"));
            let (server, listener, log) = (server.clone(), listener.clone(), log.clone());
            std::thread::Builder::new()
                .spawn(move || {
                    if let Err(error) = server::serve(&server, &listener, index) {
                        log.message(Level::Error, &format!("a listener is broken: {error}"));
                        log.flush();
                        std::process::exit(1);
                    }
                })
                .map_err(|error| format!("cannot start: {error}"))?;
        }
    }

    let (checked, interval) = (server.clone(), settings.upstream_check_interval);
    std::thread::Builder::new()
        .spawn(move || server::check_upstreams(&checked, interval))
        .map_err(|error| format!("cannot start: {error}"))?;

    stop::wait().map_err(|error| error.to_string())?;
    log.message(Level::Info, "stopping");
    server::stop(&server, &listeners);
    Ok(())
}

/// Both files are created when missing; their directory is not. The error names the variable.
fn open_stores(settings: &Settings) -> Result<(SqliteSecretStore, SqliteAuditStore), String> {
    let secrets = SqliteSecretStore::open(&settings.secrets_db_file).map_err(|error| {
        let file = &settings.secrets_db_file;
        format!("cannot open the secret store at EXODES_SECRETS_DB_FILE {file:?}: {error:?}")
    })?;
    let audit = SqliteAuditStore::open(&settings.audit_db_file).map_err(|error| {
        let file = &settings.audit_db_file;
        format!("cannot open the audit log at EXODES_AUDIT_DB_FILE {file:?}: {error:?}")
    })?;
    Ok((secrets, audit))
}

/// The error names the file and its variable, never what the file holds.
fn load_tls(settings: &Settings) -> Result<tls::Context, String> {
    let (certificate, key) = match &settings.tls_certificate {
        TlsCertificate::Generated => {
            return tls::Context::generated().map_err(|_| {
                "cannot generate a TLS certificate: OpenSSL 3.5 or later is needed".to_owned()
            });
        }
        TlsCertificate::Files { certificate, key } => (certificate, key),
    };
    tls::Context::load(certificate, key).map_err(|error| match error {
        tls::Error::Certificate => format!(
            "cannot read a PEM certificate chain from EXODES_TLS_CERT_FILE {certificate:?}"
        ),
        // OpenSSL does not say whether the file or what it holds is at fault, so it is asked here:
        // one byte, which keeps the key out of ordinary memory.
        tls::Error::Key => match std::fs::File::open(key).and_then(|mut file| file.read(&mut [0])) {
            Err(error) => format!("cannot open or read EXODES_TLS_KEY_FILE {key:?}: {error}"),
            Ok(_) => format!(
                "cannot read a PEM private key without password from EXODES_TLS_KEY_FILE {key:?}"
            ),
        },
        tls::Error::Mismatch => format!(
            "the key of EXODES_TLS_KEY_FILE {key:?} does not match the certificate of \
             EXODES_TLS_CERT_FILE {certificate:?}"
        ),
        tls::Error::Setup => "OpenSSL cannot be set up: version 3.5 or later is needed".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::Path;
    use tls_testing::certificate;

    fn settings(certificate: &Path, key: &Path) -> Settings {
        let variables = vec![
            (OsString::from("EXODES_TLS_CERT_FILE"), certificate.as_os_str().to_owned()),
            (OsString::from("EXODES_TLS_KEY_FILE"), key.as_os_str().to_owned()),
        ];
        settings::load(variables).ok().unwrap()
    }

    #[test]
    fn a_store_that_cannot_be_opened_is_named() {
        let files = certificate("start-stores");
        let mut settings = settings(&files.certificate, &files.key);
        let directory = files.certificate.parent().unwrap().to_owned();
        let good = directory.join("start-stores-secrets.db");
        let missing = directory.join("start-stores-none").join("x.db");
        settings.secrets_db_file = missing.clone();
        let message = open_stores(&settings).err().unwrap();
        assert!(message.contains("EXODES_SECRETS_DB_FILE"), "{message}");
        settings.secrets_db_file = good;
        settings.audit_db_file = missing;
        let message = open_stores(&settings).err().unwrap();
        assert!(message.contains("EXODES_AUDIT_DB_FILE"), "{message}");
    }

    #[test]
    fn a_key_of_another_certificate_refuses_the_start() {
        let one = certificate("start-one");
        let other = certificate("start-other");
        assert!(load_tls(&settings(&one.certificate, &one.key)).is_ok());
        let message = load_tls(&settings(&one.certificate, &other.key)).err().unwrap();
        assert!(message.contains("EXODES_TLS_KEY_FILE"), "{message}");
        assert!(message.contains("does not match"), "{message}");
        assert!(!message.contains("BEGIN") && !message.contains('\n'), "{message}");
    }

    #[test]
    fn a_key_that_cannot_be_read_is_not_said_to_need_a_password() {
        let files = certificate("start-unreadable");
        // One cannot be opened and one is opened and not read, whoever runs the test.
        let missing = files.key.with_extension("missing");
        let directory = files.key.parent().unwrap().to_owned();
        for key in [&missing, &directory] {
            let message = load_tls(&settings(&files.certificate, key)).err().unwrap();
            assert!(message.contains("cannot open or read EXODES_TLS_KEY_FILE"), "{message}");
            assert!(!message.contains("password"), "{message}");
        }
        let junk = files.key.with_extension("junk");
        std::fs::write(&junk, "not-a-key").unwrap();
        let message = load_tls(&settings(&files.certificate, &junk)).err().unwrap();
        assert!(message.contains("PEM private key without password"), "{message}");
    }

    #[test]
    fn a_file_that_is_not_pem_is_named_and_not_quoted() {
        let files = certificate("start-junk");
        let junk = files.certificate.with_extension("junk");
        std::fs::write(&junk, "not-a-key").unwrap();
        for (settings, name) in [
            (settings(&junk, &files.key), "EXODES_TLS_CERT_FILE"),
            (settings(&files.certificate, &junk), "EXODES_TLS_KEY_FILE"),
        ] {
            let message = load_tls(&settings).err().unwrap();
            assert!(message.contains(name), "{message}");
            assert!(!message.contains("not-a-key"), "{message}");
        }
    }
}
