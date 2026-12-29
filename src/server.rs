//! The two listeners: one thread and one request per connection, and a clean stop.

use crate::check;
use crate::github::GitHub;
use crate::clusters;
use crate::http::{self, Response};
use crate::log::{Level, Line, Log};
use crate::router::{self, Api, Note, State};
use crate::settings::{ListenAddress, Settings};
use crate::stop;
use crate::time::Clock;
use crate::version::{self, Version};
use seal::Seal;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use storage::{AuditStore, SecretStore};

/// Linux EBADF, EINVAL, ENOTSOCK: the listening descriptor itself is unusable.
const BROKEN_LISTENER: [i32; 3] = [9, 22, 88];
/// Linux EAFNOSUPPORT and EADDRNOTAVAIL: the family or its local address is absent.
const UNAVAILABLE_ADDRESS: [i32; 2] = [97, 99];
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Open requests get this long after a stop.
const DRAIN: Duration = Duration::from_secs(10);
const DRAIN_STEP: Duration = Duration::from_millis(20);

/// What the listeners share.
pub struct Server {
    tls: tls::Context,
    state: State,
    log: Arc<Log>,
    max_header: usize,
    max_body: usize,
    /// Per listener.
    max_connections: usize,
    timeout: Duration,
    /// Random for each start, so that a request id of one run is not met again in the next.
    start: u64,
    requests: AtomicU64,
    stopping: AtomicBool,
}

impl Server {
    /// Sealed, on the system clock.
    pub fn new(
        settings: &Settings,
        tls: tls::Context,
        secrets: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditStore>,
        log: Arc<Log>,
    ) -> io::Result<Self> {
        let mut random = [0u8; 8];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        Ok(Self {
            tls,
            state: State {
                seal: Seal::new(secrets.clone()),
                clock: Clock::system(),
                secrets,
                audit,
                // The settings are checked to be within 2..=255.
                share_count: settings.share_count as u32,
                share_threshold: settings.share_threshold as u32,
                // Checked to be within 1..=1000.
                github: GitHub::new(
                    settings.github_api_url.clone(),
                    settings.upstream_timeout,
                    settings.github_min_remaining,
                ),
                kube: clusters::Limits::of(settings),
                version: Version::read(version::FILE),
            },
            log,
            max_header: settings.max_header_bytes,
            max_body: settings.max_body_bytes,
            max_connections: settings.max_connections,
            timeout: settings.request_timeout,
            start: u64::from_le_bytes(random),
            requests: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        })
    }

    fn request_id(&self) -> String {
        let number = self.requests.fetch_add(1, Ordering::Relaxed) + 1;
        format!("req_{:016x}_{number}", self.start)
    }
}

pub struct Listener {
    sockets: Vec<TcpListener>,
    api: Api,
    open: AtomicUsize,
}

impl Listener {
    pub fn bind(address: impl Into<ListenAddress>, api: Api) -> io::Result<Self> {
        let sockets = match address.into() {
            ListenAddress::Ip(address) => vec![TcpListener::bind(address)?],
            ListenAddress::Localhost(port) => bind_loopbacks(port, TcpListener::bind)?,
        };
        Ok(Self { sockets, api, open: AtomicUsize::new(0) })
    }

    /// `bind` is `TcpListener::bind`; a test gives one that lacks IPv6.
    pub fn bind_default_consumer(
        address: ListenAddress,
        mut bind: impl FnMut(SocketAddr) -> io::Result<TcpListener>,
    ) -> io::Result<Self> {
        let sockets = match address {
            ListenAddress::Ip(address) => vec![match (address, bind(address)) {
                (SocketAddr::V6(asked), Err(error))
                    if asked.ip().is_unspecified() && unavailable_address(&error) =>
                {
                    bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), asked.port()))?
                }
                (_, result) => result?,
            }],
            ListenAddress::Localhost(port) => bind_loopbacks(port, bind)?,
        };
        Ok(Self { sockets, api: router::CONSUMER, open: AtomicUsize::new(0) })
    }

    pub fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        self.sockets.iter().map(TcpListener::local_addr).collect()
    }
}

fn unavailable_address(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| UNAVAILABLE_ADDRESS.contains(&code))
}

fn bind_loopbacks(
    mut port: u16,
    mut bind: impl FnMut(SocketAddr) -> io::Result<TcpListener>,
) -> io::Result<Vec<TcpListener>> {
    let mut sockets = Vec::new();
    for ip in [IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)] {
        match bind(SocketAddr::new(ip, port)) {
            Ok(socket) => {
                // In tests the first socket can take a system-assigned port for both sockets.
                if port == 0 {
                    port = socket.local_addr()?.port();
                }
                sockets.push(socket);
            }
            Err(error) if unavailable_address(&error) => {}
            Err(error) => return Err(error),
        }
    }
    if sockets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no loopback address is available",
        ));
    }
    Ok(sockets)
}

/// The place of one connection among those of its listener, given back on drop.
struct Slot(Arc<Listener>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts until `stop`. `Err` means that the listener is broken.
pub fn serve(server: &Arc<Server>, listener: &Arc<Listener>, socket_index: usize) -> io::Result<()> {
    let socket = &listener.sockets[socket_index];
    loop {
        let accepted = socket.accept();
        if server.stopping.load(Ordering::SeqCst) {
            return Ok(());
        }
        let (socket, client) = match accepted {
            Ok(connection) => connection,
            Err(error) => {
                accept_failed(&server.log, error)?;
                continue;
            }
        };
        // Closed here, before the handshake, which is the costly part.
        let reserved = listener.open.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |open| {
            (open < server.max_connections).then(|| open + 1)
        });
        if reserved.is_err() {
            continue;
        }
        let slot = Slot(listener.clone());
        // The stopping thread may have checked the count before this slot was reserved.
        if server.stopping.load(Ordering::SeqCst) {
            return Ok(());
        }
        let server = server.clone();
        let log = server.log.clone();
        // A thread that does not start drops the closure, and with it the slot and the socket.
        if let Err(error) = std::thread::Builder::new().spawn(move || {
            handle(&server, slot.0.api, socket, client);
            drop(slot);
        }) {
            log.message(Level::Error, &format!("HTTP connection could not start: {error}"));
        }
    }
}

/// Checks the upstreams every `interval` until `stop`; see `check::watch`.
pub fn check_upstreams(server: &Server, interval: Duration) {
    check::watch(&server.state, &server.log, interval, &server.stopping);
}

/// Stops accepting, then waits for the open requests, at most `DRAIN`.
pub fn stop(server: &Server, listeners: &[Arc<Listener>]) {
    server.stopping.store(true, Ordering::SeqCst);
    for listener in listeners.iter() {
        for socket in listener.sockets.iter() {
            if let Err(error) = stop::stop_listening(socket) {
                server.log.message(Level::Error, &format!("HTTP: {error}"));
            }
        }
    }
    let end = Instant::now() + DRAIN;
    while listeners.iter().any(|listener| listener.open.load(Ordering::SeqCst) > 0)
        && Instant::now() < end
    {
        std::thread::sleep(DRAIN_STEP);
    }
}

/// Linux also returns from `accept` the errors of the new connection (EPROTO, ENETUNREACH, ...)
/// and passing shortages (EMFILE, ENOBUFS, ...): one log line and a pause, then `Ok` to go on.
/// `Err` ends the loop, and with it the process.
fn accept_failed(log: &Log, error: io::Error) -> io::Result<()> {
    if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) {
        return Ok(());
    }
    if error.raw_os_error().is_some_and(|code| BROKEN_LISTENER.contains(&code)) {
        return Err(error);
    }
    log.message(Level::Error, &format!("HTTP accept failed: {error}"));
    std::thread::sleep(ACCEPT_PAUSE);
    Ok(())
}

fn handle(server: &Server, api: Api, socket: TcpStream, client: SocketAddr) {
    let deadline = Instant::now() + server.timeout;
    // Without a handshake there is nothing to answer in.
    let Ok(mut stream) = server.tls.accept(socket, deadline) else {
        return;
    };
    let id = server.request_id();
    let started = Instant::now();
    let read = http::read_request(
        &mut stream,
        server.max_header,
        server.max_body,
        client,
        id.clone(),
    );
    let (response, note, head_only) = match read {
        Ok(request) => {
            let (response, note) = router::route(api, &request, &server.state);
            (response, note, request.method == "HEAD")
        }
        Err(status) => (Response::error(status, &id), Note::default(), false),
    };
    let line = line_of(&id, api, client, &response, &note, started.elapsed());
    server.log.request(&line, note.health);
    // A client that went away is not an event.
    if http::write_response(&mut stream, response, &id, head_only).is_ok() {
        stream.close();
    }
}

/// The line of the request that got `response`.
pub fn line_of<'a>(
    id: &'a str,
    api: Api,
    client: SocketAddr,
    response: &Response,
    note: &'a Note,
    duration: Duration,
) -> Line<'a> {
    Line {
        request_id: id,
        listener: api.name(),
        client: client.to_string(),
        operation: note.operation,
        status: response.status,
        error_code: response.code,
        cause: note.cause,
        caller: note.caller.as_deref(),
        duration,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{self, Value};
    use crate::settings;
    use std::ffi::OsString;
    use crate::log::Captured;
    use storage::memory::{MemoryAuditStore, MemorySecretStore};
    use storage::sqlite::{SqliteAuditStore, SqliteSecretStore};
    use std::io::Write;
    use std::thread;
    use tls_testing::{Client, TLS12, TLS13, certificate, connect};

    #[test]
    fn localhost_skips_an_absent_family_and_refuses_a_conflict() {
        let socket = TcpListener::bind("[::1]:0".parse::<SocketAddr>().unwrap())
            .or_else(|_| TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap()))
            .unwrap();
        for ipv6 in [true, false] {
            for code in [97, 99, 98, 13] {
                let result = bind_loopbacks(8444, |address| {
                    if address.is_ipv6() == ipv6 {
                        Err(io::Error::from_raw_os_error(code))
                    } else {
                        socket.try_clone()
                    }
                });
                if code == 97 || code == 99 {
                    assert_eq!(result.unwrap().len(), 1);
                } else {
                    assert_eq!(result.err().unwrap().raw_os_error(), Some(code));
                }
            }
        }
        let neither = bind_loopbacks(8444, |_| Err(io::Error::from_raw_os_error(99)));
        assert_eq!(neither.err().unwrap().kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn the_default_consumer_falls_back_to_ipv4_only_without_ipv6() {
        let socket = TcpListener::bind("[::1]:0".parse::<SocketAddr>().unwrap())
            .or_else(|_| TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap()))
            .unwrap();
        let wildcard: SocketAddr = "[::]:8443".parse().unwrap();
        let fallback: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        // EAFNOSUPPORT and EADDRNOTAVAIL mean no IPv6; a port in use or not allowed does not.
        // An address other than the wildcard stays as it is.
        for (address, code, falls_back) in [
            (wildcard, 97, true),
            (wildcard, 99, true),
            (wildcard, 98, false),
            (wildcard, 13, false),
            ("[::1]:8443".parse().unwrap(), 99, false),
        ] {
            let mut asked = Vec::new();
            let result = Listener::bind_default_consumer(ListenAddress::Ip(address), |address| {
                asked.push(address);
                if address.is_ipv6() {
                    Err(io::Error::from_raw_os_error(code))
                } else {
                    socket.try_clone()
                }
            });
            if falls_back {
                assert_eq!(result.unwrap().sockets.len(), 1);
                assert_eq!(asked, [address, fallback]);
            } else {
                assert_eq!(result.err().unwrap().raw_os_error(), Some(code));
                assert_eq!(asked, [address]);
            }
        }
    }

    struct Running {
        server: Arc<Server>,
        listeners: [Arc<Listener>; 2],
        threads: Vec<thread::JoinHandle<io::Result<()>>>,
        consumer: SocketAddr,
        admin: SocketAddr,
        stdout: Captured,
    }

    /// Both listeners on loopback ports of the system's choice, with these settings.
    fn start(name: &str, changes: &[(&str, &str)]) -> Running {
        let secrets = Arc::new(MemorySecretStore::new());
        start_on(name, changes, secrets, Arc::new(MemoryAuditStore::new()))
    }

    fn start_on(
        name: &str,
        changes: &[(&str, &str)],
        secrets: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditStore>,
    ) -> Running {
        let loopback: SocketAddr = "[::1]:0".parse().unwrap();
        let listeners = [
            Listener::bind(loopback, router::CONSUMER).unwrap(),
            Listener::bind(loopback, router::ADMIN).unwrap(),
        ];
        start_with_listeners(name, changes, secrets, audit, listeners)
    }

    fn start_with_listeners(
        name: &str,
        changes: &[(&str, &str)],
        secrets: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditStore>,
        listeners: [Listener; 2],
    ) -> Running {
        seal::protect_process().unwrap();
        let files = certificate(name);
        let mut variables = vec![
            (
                OsString::from("EXODES_TLS_CERT_FILE"),
                files.certificate.clone().into_os_string(),
            ),
            (OsString::from("EXODES_TLS_KEY_FILE"), files.key.clone().into_os_string()),
        ];
        for (name, value) in changes.iter() {
            variables.push((OsString::from(*name), OsString::from(*value)));
        }
        let settings = settings::load(variables).ok().unwrap();
        let tls = tls::Context::load(&files.certificate, &files.key).ok().unwrap();
        run_server(&settings, tls, secrets, audit, listeners)
    }

    fn run_server(
        settings: &settings::Settings,
        tls: tls::Context,
        secrets: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditStore>,
        listeners: [Listener; 2],
    ) -> Running {
        let (stdout, log) = Captured::new();
        let server =
            Arc::new(Server::new(settings, tls, secrets, audit, Arc::new(log)).unwrap());
        let listeners = listeners.map(Arc::new);
        let consumer = listeners[0].sockets[0].local_addr().unwrap();
        let admin = listeners[1].sockets[0].local_addr().unwrap();
        let mut threads = Vec::new();
        for listener in listeners.iter() {
            for index in 0..listener.sockets.len() {
                let (server, listener) = (server.clone(), listener.clone());
                threads.push(thread::spawn(move || serve(&server, &listener, index)));
            }
        }
        Running { server, listeners, threads, consumer, admin, stdout }
    }

    fn client(address: SocketAddr) -> io::Result<Client> {
        connect(address, TLS13, "X25519MLKEM768:X25519")
    }

    /// All that the server sends until it closes.
    fn answer(client: &mut Client) -> String {
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        String::from_utf8(answer).unwrap()
    }

    fn ask(address: SocketAddr, request: &[u8]) -> String {
        let mut client = client(address).unwrap();
        client.write_all(request).unwrap();
        answer(&mut client)
    }

    const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";

    fn header<'a>(answer: &'a str, name: &str) -> &'a str {
        answer
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or("")
    }

    fn assert_status(answer: &str, status: u16) {
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{status} expected: {answer}");
    }

    #[test]
    fn both_listeners_answer() {
        let running = start("both", &[]);
        for address in [running.consumer, running.admin] {
            let health = ask(address, HEALTHZ);
            assert_status(&health, 200);
            assert!(health.ends_with("\r\n\r\n{\"status\":\"ok\"}"), "{health}");
            let ready = ask(address, b"GET /readyz HTTP/1.1\r\n\r\n");
            assert_status(&ready, 503);
            assert!(ready.contains("{\"code\":\"sealed\","), "{ready}");
        }
    }

    #[test]
    fn a_sealed_server_answers_its_version() {
        let running = start("version", &[]);
        for address in [running.consumer, running.admin] {
            let version = ask(address, b"GET /version HTTP/1.1\r\n\r\n");
            assert_status(&version, 200);
            for name in ["version", "commit", "build_time"] {
                assert!(!member(&version, name).is_empty(), "{version}");
            }
        }
    }

    #[test]
    fn both_listeners_answer_with_a_generated_certificate() {
        seal::protect_process().unwrap();
        let settings = settings::load(Vec::new()).ok().unwrap();
        assert_eq!(settings.tls_certificate, settings::TlsCertificate::Generated);
        let loopback: SocketAddr = "[::1]:0".parse().unwrap();
        let listeners = [
            Listener::bind(loopback, router::CONSUMER).unwrap(),
            Listener::bind(loopback, router::ADMIN).unwrap(),
        ];
        let secrets = Arc::new(MemorySecretStore::new());
        let audit = Arc::new(MemoryAuditStore::new());
        let tls = tls::Context::generated().ok().unwrap();
        let running = run_server(&settings, tls, secrets, audit, listeners);
        for address in [running.consumer, running.admin] {
            assert_status(&ask(address, HEALTHZ), 200);
        }
    }

    #[test]
    fn a_request_id_is_new_each_time_and_nothing_of_the_request_comes_back() {
        let running = start("ids", &[]);
        let request = b"GET /marker-path HTTP/1.1\r\nX-Marker: marker-value\r\n\r\n";
        let first = ask(running.consumer, request);
        let second = ask(running.consumer, request);
        assert_status(&first, 404);
        assert!(!first.contains("marker"), "{first}");
        let id = header(&first, "X-Request-Id: ");
        assert!(id.starts_with("req_"), "{first}");
        assert!(first.ends_with(&format!("\"request_id\":\"{id}\"}}")), "{first}");
        assert!(id != header(&second, "X-Request-Id: "), "{first} {second}");
    }

    #[test]
    fn a_head_or_a_body_over_its_limit_is_refused() {
        let running = start(
            "limits",
            &[("EXODES_MAX_HEADER_BYTES", "1024"), ("EXODES_MAX_BODY_BYTES", "4096")],
        );
        let mut long = b"GET /healthz HTTP/1.1\r\nX: ".to_vec();
        long.extend_from_slice(&vec![b'a'; 2000]);
        long.extend_from_slice(b"\r\n\r\n");
        assert_status(&ask(running.consumer, &long), 431);
        // The body is sent whole, so the server has unread bytes when it closes.
        let mut large = b"POST /healthz HTTP/1.1\r\nContent-Length: 20000\r\n\r\n".to_vec();
        large.extend_from_slice(&vec![b'a'; 20000]);
        assert_status(&ask(running.consumer, &large), 413);
    }

    #[test]
    fn a_stalled_request_is_answered_at_the_deadline() {
        let running = start("stalled", &[("EXODES_REQUEST_TIMEOUT_SECONDS", "1")]);
        let started = Instant::now();
        let answer = ask(running.consumer, b"GET /healthz HT");
        assert_status(&answer, 408);
        assert!(answer.contains("{\"code\":\"timeout\","), "{answer}");
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[test]
    fn a_connection_over_the_limit_is_closed_while_the_others_work() {
        let running = start("full", &[("EXODES_MAX_CONNECTIONS", "2")]);
        // A finished handshake shows that the server counted the connection.
        let mut first = client(running.consumer).unwrap();
        let mut second = client(running.consumer).unwrap();
        assert!(client(running.consumer).is_err());
        // The other listener has its own count.
        assert_status(&ask(running.admin, HEALTHZ), 200);
        for open in [&mut first, &mut second] {
            open.write_all(HEALTHZ).unwrap();
            assert_status(&answer(open), 200);
        }
    }

    #[test]
    fn localhost_binds_available_loopbacks_with_one_limit_and_stop() {
        let expected: Vec<IpAddr> = ["::1", "127.0.0.1"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .filter(|ip| match TcpListener::bind(SocketAddr::new(*ip, 0)) {
                Ok(_) => true,
                Err(error) if matches!(error.raw_os_error(), Some(97) | Some(99)) => false,
                Err(error) => panic!("cannot check {ip}: {error}"),
            })
            .collect();
        assert!(!expected.is_empty(), "no test loopback available");
        let consumer = Listener::bind(SocketAddr::new(expected[0], 0), router::CONSUMER).unwrap();
        // The selected ephemeral port may already be occupied on the other family.
        let admin = (0..16)
            .find_map(|_| match Listener::bind(ListenAddress::Localhost(0), router::ADMIN) {
                Ok(listener) => Some(listener),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => None,
                Err(error) => panic!("cannot bind localhost: {error}"),
            })
            .expect("cannot find a port free on the loopbacks");
        let addresses = admin.addresses().unwrap();
        assert_eq!(addresses.iter().map(SocketAddr::ip).collect::<Vec<_>>(), expected);
        assert!(addresses.iter().all(|address| address.port() == addresses[0].port()));

        let running = start_with_listeners(
            "admin-loopbacks",
            &[("EXODES_MAX_CONNECTIONS", "1")],
            Arc::new(MemorySecretStore::new()),
            Arc::new(MemoryAuditStore::new()),
            [consumer, admin],
        );
        let mut open = client(addresses[0]).unwrap();
        for address in addresses.iter().skip(1) {
            assert!(client(*address).is_err());
        }
        open.write_all(HEALTHZ).unwrap();
        assert_status(&answer(&mut open), 200);
        let end = Instant::now() + Duration::from_secs(5);
        while running.listeners[1].open.load(Ordering::SeqCst) != 0 {
            assert!(Instant::now() < end, "the admin slot was not given back");
            thread::sleep(DRAIN_STEP);
        }
        for address in addresses.iter().skip(1) {
            assert_status(&ask(*address, HEALTHZ), 200);
        }
        stop(&running.server, &running.listeners);
        for thread in running.threads {
            thread.join().unwrap().unwrap();
        }
        for address in addresses {
            assert!(TcpStream::connect(address).is_err());
        }
    }

    #[test]
    fn a_stalled_client_gives_its_slot_back_at_the_deadline() {
        let running = start(
            "slot",
            &[("EXODES_MAX_CONNECTIONS", "1"), ("EXODES_REQUEST_TIMEOUT_SECONDS", "1")],
        );
        // The first never starts a handshake, the second finishes it and never sends.
        for handshake in [false, true] {
            let silent_socket;
            let silent_client;
            if handshake {
                silent_client = Some(client(running.consumer).unwrap());
                silent_socket = None;
            } else {
                silent_socket = Some(TcpStream::connect(running.consumer).unwrap());
                silent_client = None;
            }
            assert!(client(running.consumer).is_err(), "the slot is taken");
            let end = Instant::now() + Duration::from_secs(15);
            while running.listeners[0].open.load(Ordering::SeqCst) > 0 {
                assert!(Instant::now() < end, "the slot was not given back");
                thread::sleep(DRAIN_STEP);
            }
            assert_status(&ask(running.consumer, HEALTHZ), 200);
            // The listener counts the answered connection until its thread ends.
            while running.listeners[0].open.load(Ordering::SeqCst) > 0 {
                assert!(Instant::now() < end, "the slot was not given back");
                thread::sleep(DRAIN_STEP);
            }
            drop(silent_socket);
            drop(silent_client);
        }
    }

    /// The answer to a request on the admin listener.
    fn admin(running: &Running, method: &str, path: &str, token: &str, body: &str) -> String {
        ask(running.admin, &request(method, path, token, body))
    }

    /// The member `name` of the answer, an array of strings.
    fn strings(answer: &str, name: &str) -> Vec<String> {
        let body = &answer[answer.find("\r\n\r\n").unwrap() + 4..];
        let Some(Value::Object(object)) = json::parse(body.as_bytes()) else {
            panic!("not an object: {answer}");
        };
        let Some(Value::Array(items)) = object.get(name) else {
            panic!("no {name}: {answer}");
        };
        items
            .iter()
            .map(|item| {
                let Value::String(text) = item else { panic!("a string") };
                String::from_utf8(text.as_bytes().to_vec()).unwrap()
            })
            .collect()
    }

    const REASON: &str = "{\"reason\":\"a test\"}";

    /// The admin token and the shares of a new installation.
    fn initialise(running: &Running) -> (String, Vec<String>) {
        let answer = admin(running, "POST", "/v1/seal/init", "", REASON);
        assert_status(&answer, 200);
        (member(&answer, "admin_token").to_owned(), strings(&answer, "shares"))
    }

    fn submit(running: &Running, share: &str) -> String {
        let body = format!("{{\"share\":\"{share}\",\"reason\":\"a test\"}}");
        admin(running, "POST", "/v1/seal/share", "", &body)
    }

    fn open(running: &Running, shares: &[String]) {
        for share in &shares[..3] {
            assert_status(&submit(running, share), 200);
        }
        assert_status(&ask(running.admin, b"GET /readyz HTTP/1.1\r\n\r\n"), 200);
    }

    fn unseal(running: &Running) -> (String, Vec<String>) {
        let (token, shares) = initialise(running);
        open(running, &shares);
        (token, shares)
    }

    fn request(method: &str, path: &str, token: &str, body: &str) -> Vec<u8> {
        let authorization = if token.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {token}\r\n")
        };
        let length = body.len();
        format!("{method} {path} HTTP/1.1\r\n{authorization}Content-Length: {length}\r\n\r\n{body}")
            .into_bytes()
    }

    /// The text of the member `name` in an answer.
    fn member<'a>(answer: &'a str, name: &str) -> &'a str {
        let start = format!("\"{name}\":\"");
        let rest = &answer[answer.find(&start).unwrap() + start.len()..];
        &rest[..rest.find('"').unwrap()]
    }

    #[test]
    fn a_consumer_is_made_used_listed_and_revoked_over_tls() {
        let running = start("consumers", &[]);
        let (admin, _) = unseal(&running);
        let create = request(
            "POST",
            "/v1/admin/consumers",
            &admin,
            "{\"name\":\"agent\",\"reason\":\"a test\"}",
        );
        let created = ask(running.admin, &create);
        assert_status(&created, 200);
        let (token, id) = (member(&created, "token"), member(&created, "id"));
        assert!(token.starts_with("exo_c_"), "{token}");

        // The consumer listener has no admin path, so its token shows on the admin one.
        let list = request("GET", "/v1/admin/consumers", &admin, "");
        let listed = ask(running.admin, &list);
        assert_status(&listed, 200);
        assert!(listed.contains("\"name\":\"agent\"") && !listed.contains(token), "{listed}");
        let wrong = ask(running.admin, &request("GET", "/v1/admin/consumers", token, ""));
        assert_status(&wrong, 401);
        assert_eq!(header(&wrong, "WWW-Authenticate: "), "Bearer");

        let revoke = format!("{{\"id\":\"{id}\",\"reason\":\"done\"}}");
        let revoke = request("POST", "/v1/admin/consumers/revoke", &admin, &revoke);
        assert!(ask(running.admin, &revoke).ends_with("{\"revoked\":true}"));

        let other = request("PUT", "/v1/admin/consumers", &admin, "");
        let refused = ask(running.admin, &other);
        assert_status(&refused, 405);
        assert_eq!(header(&refused, "Allow: "), "GET, POST");
        assert_status(&ask(running.consumer, &list), 404);
    }

    fn database(name: &str) -> std::path::PathBuf {
        let directory = std::env::var("TEST_TMPDIR")
            .map_or_else(|_| std::env::temp_dir(), std::path::PathBuf::from);
        directory.join(format!("{name}-{}.db", std::process::id()))
    }

    /// A server on these two files, as after a start.
    fn start_on_files(name: &str, secrets: &std::path::Path, audit: &std::path::Path) -> Running {
        let secrets = Arc::new(SqliteSecretStore::open(secrets).unwrap());
        start_on(name, &[], secrets, Arc::new(SqliteAuditStore::open(audit).unwrap()))
    }

    #[test]
    fn neither_the_database_files_nor_the_output_holds_a_share_or_a_token() {
        let (secrets, audit) = (database("grep-secrets"), database("grep-audit"));
        let running = start_on_files("grep", &secrets, &audit);
        let (token, shares) = unseal(&running);
        let create = "{\"name\":\"agent\",\"reason\":\"reason-marker\"}";
        let created = admin(&running, "POST", "/v1/admin/consumers", &token, create);
        assert_status(&created, 200);
        let (consumer, id) = (member(&created, "token"), member(&created, "id"));
        // The same name again is a refusal after the first record of it.
        let taken = admin(&running, "POST", "/v1/admin/consumers", &token, create);
        assert_status(&taken, 409);
        let revoke = format!("{{\"id\":\"{id}\",\"reason\":\"done\"}}");
        for (method, path, token, body) in [
            ("GET", "/v1/admin/consumers", token.as_str(), ""),
            ("POST", "/v1/admin/consumers/revoke", token.as_str(), revoke.as_str()),
            ("POST", "/v1/admin/audit/search", token.as_str(), "{}"),
            // Tokens where they do not belong: refused, and written nowhere.
            ("GET", "/v1/admin/consumers", consumer, ""),
            ("GET", "/healthz", token.as_str(), ""),
            ("GET", "/readyz", "", ""),
            ("GET", "/path-marker?query-marker", consumer, ""),
            ("POST", "/v1/seal/seal", token.as_str(), REASON),
        ] {
            admin(&running, method, path, token, body);
        }
        ask(running.admin, b"junk\r\n\r\n");

        let mut bytes = Vec::new();
        for file in [&secrets, &audit] {
            bytes.extend(std::fs::read(file).unwrap());
            let mut wal = file.clone().into_os_string();
            wal.push("-wal");
            bytes.extend(std::fs::read(&wal).unwrap());
        }
        let stdout = running.stdout.text(&running.server.log);
        let holds = |needle: &str| {
            bytes.windows(needle.len()).any(|window| window == needle.as_bytes())
        };
        // Both are the ones written.
        assert!(holds("reason-marker") && holds("agent"));
        assert!(stdout.contains("\"operation\":\"createConsumer\",\"status\":409"), "{stdout}");
        // Without the prefix, which alone says nothing; of a share without its head too.
        let mut secret_texts = vec![&token[6..], &consumer[6..]];
        secret_texts.extend(shares.iter().map(|share| &share[10..]));
        assert_eq!(secret_texts.len(), 7);
        for secret in secret_texts {
            assert!(!holds(secret));
            assert!(!stdout.contains(secret), "{stdout}");
        }
        for marker in ["reason-marker", "path-marker", "query-marker", "Bearer", "exo_"] {
            assert!(!stdout.contains(marker), "{marker}: {stdout}");
        }
        // One line for each request but the health checks, those of the unsealing included.
        assert_eq!(stdout.lines().count(), 13, "{stdout}");
        assert!(!stdout.contains("\"operation\":\"healthz\""), "{stdout}");
        assert!(!stdout.contains("\"operation\":\"readyz\""), "{stdout}");
    }

    /// An answer without what differs from request to request.
    fn without_id(answer: &str) -> (String, String) {
        let status = answer.lines().next().unwrap().to_owned();
        let body = &answer[answer.find("\r\n\r\n").unwrap() + 4..];
        (status, body[..body.find(",\"request_id\"").unwrap()].to_owned())
    }

    /// Another value of the same share: one digit in the middle of it.
    fn wrong(share: &str) -> String {
        let mut bytes = share.as_bytes().to_vec();
        bytes[40] = if bytes[40] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_server_is_initialised_unsealed_and_sealed_over_tls() {
        let running = start("seal", &[]);
        let status = || admin(&running, "GET", "/v1/seal/status", "", "");
        assert!(status().ends_with(
            "{\"initialized\":false,\"sealed\":true,\"share_count\":null,\"threshold\":null,\
             \"progress\":0}"
        ));
        let early = submit(&running, &format!("exo_s_0101{}", "0".repeat(64)));
        assert!(early.contains("{\"code\":\"not_initialized\","), "{early}");

        let (token, shares) = initialise(&running);
        assert_eq!(shares.len(), 5);
        assert!(token.starts_with("exo_a_"));
        let again = admin(&running, "POST", "/v1/seal/init", "", REASON);
        assert_status(&again, 409);
        assert!(again.contains("{\"code\":\"already_initialized\","), "{again}");

        let create = "{\"name\":\"agent\",\"reason\":\"a test\"}";
        let sealed = || {
            for (method, path, body) in [
                ("GET", "/readyz", ""),
                ("GET", "/v1/admin/consumers", ""),
                ("POST", "/v1/admin/consumers", create),
                ("POST", "/v1/admin/audit/search", "{}"),
                ("POST", "/v1/admin/rewrap", REASON),
                ("POST", "/v1/seal/seal", REASON),
            ] {
                let answer = admin(&running, method, path, &token, body);
                assert!(answer.contains("{\"code\":\"sealed\","), "{path}: {answer}");
            }
        };
        sealed();

        // Below the threshold, and one share twice.
        assert!(submit(&running, &shares[0]).contains("\"sealed\":true,"));
        assert!(submit(&running, &shares[0]).ends_with("\"progress\":1}"));
        assert!(submit(&running, &shares[1]).ends_with("\"progress\":2}"));
        sealed();
        let refused = without_id(&submit(&running, &wrong(&shares[2])));
        assert!(refused.1.starts_with("{\"code\":\"share_rejected\","), "{refused:?}");
        assert!(status().ends_with("\"progress\":0}"));
        // The same answer wherever the wrong one stood.
        for at in 0..2 {
            let mut three = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
            three[at] = wrong(&three[at]);
            assert_status(&submit(&running, &three[0]), 200);
            assert_status(&submit(&running, &three[1]), 200);
            assert_eq!(without_id(&submit(&running, &three[2])), refused);
        }

        open(&running, &shares);
        // An unsealed server answers a share with its status and keeps nothing.
        assert!(submit(&running, &shares[4]).ends_with("\"sealed\":false,\"share_count\":5,\
             \"threshold\":3,\"progress\":0}"));
        assert_status(&admin(&running, "POST", "/v1/admin/consumers", &token, create), 200);
        let done = admin(&running, "POST", "/v1/seal/seal", &token, REASON);
        assert_status(&done, 200);
        assert!(done.contains("\"sealed\":true,"), "{done}");
        sealed();
    }

    #[test]
    fn a_restart_is_sealed_and_a_rewrap_changes_the_shares() {
        let (secrets, audit) = (database("restart-secrets"), database("restart-audit"));
        let first = start_on_files("restart-one", &secrets, &audit);
        let (token, old) = unseal(&first);

        let second = start_on_files("restart-two", &secrets, &audit);
        let answer = admin(&second, "GET", "/v1/admin/consumers", &token, "");
        assert!(answer.contains("{\"code\":\"sealed\","), "{answer}");
        open(&second, &old);

        let rewrap = |running: &Running, shares: &[String]| {
            let body = format!(
                "{{\"shares\":[\"{}\",\"{}\",\"{}\"],\"reason\":\"a test\"}}",
                shares[0], shares[1], shares[2]
            );
            admin(running, "POST", "/v1/admin/rewrap/commit", &token, &body)
        };
        let early = rewrap(&second, &old);
        assert!(early.contains("{\"code\":\"no_pending_rewrap\","), "{early}");
        let begun = admin(&second, "POST", "/v1/admin/rewrap", &token, REASON);
        assert_status(&begun, 200);
        let new = strings(&begun, "shares");
        assert_eq!(new.len(), 5);
        let mistaken = rewrap(&second, &old);
        assert!(mistaken.contains("{\"code\":\"share_rejected\","), "{mistaken}");
        let committed = rewrap(&second, &new);
        assert_status(&committed, 200);
        assert!(committed.ends_with(",\"rewrapped\":0}"), "{committed}");

        let third = start_on_files("restart-three", &secrets, &audit);
        for share in &old[..2] {
            assert_status(&submit(&third, share), 200);
        }
        assert!(submit(&third, &old[2]).contains("{\"code\":\"share_rejected\","));
        open(&third, &new);
        assert_status(&admin(&third, "GET", "/v1/admin/consumers", &token, ""), 200);
    }

    #[test]
    fn of_two_initialisations_at_once_one_wins() {
        let (secrets, audit) = (database("race-secrets"), database("race-audit"));
        let running = start_on_files("race", &secrets, &audit);
        let address = running.admin;
        let both: Vec<_> = (0..2)
            .map(|_| {
                thread::spawn(move || {
                    ask(address, &request("POST", "/v1/seal/init", "", REASON))
                })
            })
            .collect();
        let mut answers: Vec<String> = both.into_iter().map(|one| one.join().unwrap()).collect();
        answers.sort();
        assert_status(&answers[0], 200);
        assert_status(&answers[1], 409);
        open(&running, &strings(&answers[0], "shares"));
    }

    #[test]
    fn a_value_as_large_as_a_body_comes_back_whole_over_tls() {
        let running = start("large", &[("EXODES_MAX_BODY_BYTES", "1048576")]);
        let (admin, _) = unseal(&running);
        let create = "{\"name\":\"agent\",\"reason\":\"a test\"}";
        let create = request("POST", "/v1/admin/consumers", &admin, create);
        let created = ask(running.admin, &create);
        let token = member(&created, "token");

        // A line break takes two bytes on the way in and six on the way out.
        let value = "\\n".repeat(520_000);
        let body = format!("{{\"path\":\"p\",\"data\":{{\"k\":\"{value}\"}},\"reason\":\"a test\"}}");
        let written = ask(running.admin, &request("POST", "/v1/admin/kv/write", &admin, &body));
        assert_status(&written, 200);
        let body = "{\"path\":\"p\",\"reason\":\"a test\"}";
        let read = ask(running.consumer, &request("POST", "/v1/kv/read", token, body));
        assert_status(&read, 200);
        let content = &read[read.find("\r\n\r\n").unwrap() + 4..];
        assert_eq!(header(&read, "Content-Length: "), content.len().to_string());
        let expected = format!("\"data\":{{\"k\":\"{}\"}},", "\\u000a".repeat(520_000));
        assert!(content.contains(&expected), "the value is not whole");

        let body = "a".repeat(1_048_577);
        let over = ask(running.admin, &request("POST", "/v1/admin/kv/write", &admin, &body));
        assert_status(&over, 413);
    }

    #[test]
    fn tls_1_2_is_refused() {
        let running = start("old", &[]);
        // Groups that the server takes, so that the version alone is refused.
        assert!(connect(running.consumer, TLS12, "secp384r1:secp256r1").is_err());
        assert!(connect(running.admin, TLS12, "secp384r1:secp256r1").is_err());
    }

    #[test]
    fn a_stop_lets_an_open_request_finish() {
        let running = start("stop", &[]);
        let mut open = client(running.consumer).unwrap();
        open.write_all(b"GET /healthz HT").unwrap();
        let (server, listeners) = (running.server.clone(), running.listeners.clone());
        let started = Instant::now();
        let stopping = thread::spawn(move || stop(&server, &listeners));
        for thread in running.threads {
            assert!(thread.join().unwrap().is_ok());
        }
        assert!(TcpStream::connect(running.consumer).is_err());
        assert!(TcpStream::connect(running.admin).is_err());
        thread::sleep(Duration::from_millis(200));
        assert!(!stopping.is_finished(), "the stop did not wait for the open request");
        open.write_all(b"TP/1.1\r\n\r\n").unwrap();
        assert_status(&answer(&mut open), 200);
        drop(open);
        stopping.join().unwrap();
        assert!(started.elapsed() < DRAIN, "the stop did not end with the last request");
    }
}
