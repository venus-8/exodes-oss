use std::ffi::{CString, c_char, c_int};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::Instant;

use tls_testing::{Certificate, authority, certificate, issued};

use super::*;

unsafe extern "C" {
    fn exodes_test_client_certificate_server(
        listener: c_int,
        certificate: *const c_char,
        key: *const c_char,
        authority: *const c_char,
    ) -> c_int;
}

/// A call of a test that should succeed waits no longer than this.
const PATIENCE: Duration = Duration::from_secs(20);
const LIMIT: usize = 64 * 1024;
/// What a server certificate is issued for, so that it fits every loopback URL of the tests.
const LOOPBACK: &str = "DNS:localhost,IP:127.0.0.1,IP:::1";

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

/// A certificate authority and the certificate of a server that it issued.
fn site(name: &str) -> (Vec<u8>, Certificate) {
    let authority = authority(name);
    let server = issued(&authority, "server", LOOPBACK);
    (std::fs::read(&authority.certificate).unwrap(), server)
}

/// The head of a request and the body that its `Content-Length` announces.
fn read_request(stream: &mut impl Read) -> io::Result<String> {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        request.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&request).into_owned();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok(head + &String::from_utf8_lossy(&body))
}

/// A TLS server for one connection. It reads a request and writes `answer` as it is. The thread
/// gives the request, or an error when none arrived.
fn serve(server: &Certificate, answer: Vec<u8>) -> (SocketAddr, JoinHandle<io::Result<String>>) {
    let context = tls::Context::load(&server.certificate, &server.key).ok().unwrap();
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (socket, _) = listener.accept()?;
        let mut stream = context.accept(socket, Instant::now() + PATIENCE)?;
        let request = read_request(&mut stream)?;
        // The client may leave before it has taken all of it.
        let _ = stream.write_all(&answer);
        stream.close();
        Ok(request)
    });
    (address, thread)
}

/// As `serve`, without TLS.
fn serve_plain(address: &str, answer: Vec<u8>) -> (SocketAddr, JoinHandle<io::Result<String>>) {
    let listener = TcpListener::bind(address).unwrap();
    let address = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(PATIENCE))?;
        let request = read_request(&mut socket)?;
        socket.write_all(&answer)?;
        Ok(request)
    });
    (address, thread)
}

fn client(authority: &[u8]) -> Client<'_> {
    Client::new(Trust::Bundle(authority), None, PATIENCE, LIMIT)
}

fn get(url: &str) -> Request<'_> {
    Request { method: Method::Get, url, headers: &[], body: None }
}

/// The status and the body, or the error.
fn fetch(client: &Client<'_>, url: &str) -> Result<(u16, Vec<u8>), Error> {
    client.send(&get(url)).map(|answer| (answer.status, answer.body.as_bytes().to_vec()))
}

fn hello() -> Result<(u16, Vec<u8>), Error> {
    Ok((200, b"hello".to_vec()))
}

#[test]
fn a_server_of_the_given_authority_answers() {
    let (ca, server) = site("right");
    for host in ["[::1]", "localhost"] {
        let (address, thread) = serve(&server, OK.to_vec());
        let url = format!("https://{host}:{}/path?query=1", address.port());
        assert_eq!(fetch(&client(&ca), &url), hello(), "{host}");
        let request = thread.join().unwrap().unwrap();
        assert!(request.starts_with("GET /path?query=1 HTTP/1.1\r\n"), "{request}");
    }
}

#[test]
fn methods_headers_and_bodies_arrive() {
    let (ca, server) = site("methods");
    for (method, name, body) in [
        (Method::Get, "GET", None),
        (Method::Post, "POST", Some(&b"{\"a\":1}"[..])),
        (Method::Post, "POST", None),
        (Method::Delete, "DELETE", None),
        (Method::Delete, "DELETE", Some(&b"gone"[..])),
    ] {
        let (address, thread) = serve(&server, OK.to_vec());
        let url = format!("https://{address}/item");
        let headers = [
            Header { name: "Authorization", value: b"Bearer abc.def" },
            Header { name: "Content-Type", value: b"application/json" },
        ];
        let request = Request { method, url: &url, headers: &headers, body };
        assert_eq!(client(&ca).send(&request).map(|answer| answer.status).ok(), Some(200));
        let got = thread.join().unwrap().unwrap();
        assert!(got.starts_with(&format!("{name} /item HTTP/1.1\r\n")), "{got}");
        assert!(got.contains("\r\nAuthorization: Bearer abc.def\r\n"), "{got}");
        assert!(got.contains("\r\nContent-Type: application/json\r\n"), "{got}");
        assert!(!got.contains("Expect:"), "{got}");
        assert!(!got.contains("Accept-Encoding"), "{got}");
        let sent = body.map_or(String::new(), |body| String::from_utf8_lossy(body).into_owned());
        assert!(got.ends_with(&format!("\r\n\r\n{sent}")), "{got}");
    }
}

#[test]
fn a_server_of_another_authority_is_refused() {
    let (_, server) = site("real");
    let (other, _) = site("other");
    let (address, thread) = serve(&server, OK.to_vec());
    assert_eq!(fetch(&client(&other), &format!("https://{address}/")), Err(Error::Tls));
    assert!(thread.join().unwrap().is_err());
}

#[test]
fn with_a_bundle_the_directory_of_the_system_is_not_trusted() {
    unsafe extern "C" {
        fn exodes_test_system_directory_holds(authority: *const c_char);
    }
    let held = authority("in-the-system");
    let server = issued(&held, "server", LOOPBACK);
    let (bundle, _) = site("given");
    let held = c_name(&held.certificate);
    // SAFETY: the name is NUL-terminated and outlives every call of this test, and no other thread
    // of this process runs yet.
    unsafe { exodes_test_system_directory_holds(held.as_ptr()) };

    // Without a bundle the directory is what makes this server known: the stand-in is met.
    let (address, thread) = serve(&server, OK.to_vec());
    let system = Client::new(Trust::System, None, PATIENCE, LIMIT);
    assert_eq!(fetch(&system, &format!("https://{address}/")), hello());
    assert!(thread.join().unwrap().is_ok());

    let (address, thread) = serve(&server, OK.to_vec());
    assert_eq!(fetch(&client(&bundle), &format!("https://{address}/")), Err(Error::Tls));
    assert!(thread.join().unwrap().is_err());
}

#[test]
fn a_certificate_for_another_host_is_refused() {
    let authority = authority("names");
    let ca = std::fs::read(&authority.certificate).unwrap();
    let server = issued(&authority, "elsewhere", "DNS:other.invalid,IP:192.0.2.1");
    for host in ["[::1]", "localhost"] {
        let (address, thread) = serve(&server, OK.to_vec());
        let url = format!("https://{host}:{}/", address.port());
        assert_eq!(fetch(&client(&ca), &url), Err(Error::Tls), "{host}");
        assert!(thread.join().unwrap().is_err());
    }
}

#[test]
fn a_self_signed_server_is_refused_with_the_roots_of_the_system() {
    let server = certificate("self-signed");
    let (address, thread) = serve(&server, OK.to_vec());
    let client = Client::new(Trust::System, None, PATIENCE, LIMIT);
    let url = format!("https://localhost:{}/", address.port());
    assert_eq!(fetch(&client, &url), Err(Error::Tls));
    assert!(thread.join().unwrap().is_err());
}

#[test]
fn a_bundle_that_is_none_is_refused() {
    let (_, server) = site("bundle");
    let (address, thread) = serve(&server, OK.to_vec());
    let url = format!("https://{address}/");
    assert_eq!(fetch(&client(b""), &url), Err(Error::BadInput));
    assert_eq!(fetch(&client(b"not a certificate"), &url), Err(Error::Tls));
    assert!(thread.join().unwrap().is_err());
}

fn c_name(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

/// A server that requires a client certificate of `clients`. The thread gives 1 when it got one.
fn serve_asking(server: &Certificate, clients: &Certificate) -> (SocketAddr, JoinHandle<c_int>) {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    let certificate = c_name(&server.certificate);
    let key = c_name(&server.key);
    let authority = c_name(&clients.certificate);
    let thread = thread::spawn(move || {
        // SAFETY: the descriptor is that of `listener`, which lives through the call, and the
        // names are NUL-terminated.
        unsafe {
            exodes_test_client_certificate_server(
                listener.as_raw_fd(),
                certificate.as_ptr(),
                key.as_ptr(),
                authority.as_ptr(),
            )
        }
    });
    (address, thread)
}

#[test]
fn a_client_certificate_arrives() {
    let (ca, server) = site("mutual");
    let clients = authority("clients");
    let identity = issued(&clients, "the-client", "DNS:client.invalid");
    let pem = std::fs::read(&identity.certificate).unwrap();
    let key = std::fs::read(&identity.key).unwrap();
    let (address, thread) = serve_asking(&server, &clients);
    let identity = Identity { certificate: &pem, key: &key };
    let client = Client::new(Trust::Bundle(&ca), Some(identity), PATIENCE, LIMIT);
    assert_eq!(fetch(&client, &format!("https://{address}/")), Ok((200, b"the-client".to_vec())));
    assert_eq!(thread.join().unwrap(), 1);
}

#[test]
fn without_the_client_certificate_the_server_refuses() {
    let (ca, server) = site("unknown");
    let clients = authority("clients");
    let (address, thread) = serve_asking(&server, &clients);
    // TLS 1.3 says it after the handshake of the client.
    assert_eq!(fetch(&client(&ca), &format!("https://{address}/")), Err(Error::Broken));
    assert_eq!(thread.join().unwrap(), 0);
}

#[test]
fn a_client_certificate_that_cannot_be_used_is_refused() {
    let (ca, server) = site("unusable");
    let clients = authority("clients");
    let one = issued(&clients, "one", "DNS:client.invalid");
    let other = issued(&clients, "other", "DNS:client.invalid");
    let pem = std::fs::read(&one.certificate).unwrap();
    let other_key = std::fs::read(&other.key).unwrap();
    for (name, key) in [
        ("the key of another", &other_key[..]),
        ("no key", b"not a key"),
        ("a key with a password", protected_key()),
    ] {
        let (address, thread) = serve_asking(&server, &clients);
        let identity = Identity { certificate: &pem, key };
        let client = Client::new(Trust::Bundle(&ca), Some(identity), PATIENCE, LIMIT);
        assert_eq!(fetch(&client, &format!("https://{address}/")), Err(Error::Tls), "{name}");
        // The server still waits if the client never connected to it.
        let _ = TcpStream::connect(address);
        assert_eq!(thread.join().unwrap(), 0, "{name}");
    }
}

/// An EC key that asks for a password, made at test time.
fn protected_key() -> &'static [u8] {
    unsafe extern "C" {
        fn exodes_test_key(
            bits: c_int,
            traditional: c_int,
            password: *const c_char,
            private_out: *mut u8,
            private_room: usize,
            public_out: *mut u8,
            public_room: usize,
            public_len: *mut c_int,
        ) -> c_int;
    }
    let mut private = vec![0u8; 4096];
    let mut public = vec![0u8; 1024];
    let mut public_len: c_int = 0;
    // SAFETY: the password is NUL-terminated and each buffer is given with its length.
    let length = unsafe {
        exodes_test_key(
            0,
            0,
            c"secret".as_ptr(),
            private.as_mut_ptr(),
            private.len(),
            public.as_mut_ptr(),
            public.len(),
            &mut public_len,
        )
    };
    assert!(length > 0, "cannot make a test key");
    private.truncate(length as usize);
    private.leak()
}

#[test]
fn a_redirect_is_the_answer_and_is_not_followed() {
    let (ca, server) = site("redirect");
    let elsewhere = TcpListener::bind("[::1]:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let target = elsewhere.local_addr().unwrap();
    let answer = format!(
        "HTTP/1.1 302 Found\r\nLocation: https://{target}/\r\nContent-Length: 0\r\n\r\n"
    );
    let (address, thread) = serve(&server, answer.into_bytes());
    assert_eq!(fetch(&client(&ca), &format!("https://{address}/")), Ok((302, Vec::new())));
    assert!(thread.join().unwrap().is_ok());
    assert_eq!(
        elsewhere.accept().err().map(|error| error.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
}

#[test]
fn the_time_limit_holds_against_a_silent_server() {
    let time = Duration::from_millis(500);
    // The kernel takes the connection, and nobody ever answers the handshake or the request.
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = Client::with_loopback_http(Trust::System, None, time, LIMIT);
    for url in [format!("https://{address}/"), format!("http://{address}/")] {
        let start = Instant::now();
        assert_eq!(fetch(&client, &url), Err(Error::TimedOut), "{url}");
        assert!(start.elapsed() >= time, "{url}");
        assert!(start.elapsed() < PATIENCE, "{url}");
    }
}

#[test]
fn the_time_limit_holds_against_a_server_that_drips() {
    let (ca, server) = site("drip");
    let context = tls::Context::load(&server.certificate, &server.key).ok().unwrap();
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = context.accept(socket, Instant::now() + PATIENCE).unwrap();
        read_request(&mut stream).unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n").unwrap();
        // Ends when the client is gone.
        let mut sent = 0;
        while sent < 1000 && stream.write_all(b"x").is_ok() {
            sent += 1;
            thread::sleep(Duration::from_millis(50));
        }
        sent
    });
    let time = Duration::from_millis(700);
    let client = Client::new(Trust::Bundle(&ca), None, time, LIMIT);
    let start = Instant::now();
    assert_eq!(fetch(&client, &format!("https://{address}/")), Err(Error::TimedOut));
    assert!(start.elapsed() >= time);
    assert!(start.elapsed() < PATIENCE);
    assert!(thread.join().unwrap() < 1000);
}

#[test]
fn an_answer_over_the_limit_is_an_error() {
    let (ca, server) = site("limit");
    let client = Client::new(Trust::Bundle(&ca), None, PATIENCE, 1000);
    let body = "x".repeat(1001);
    let announced = format!("HTTP/1.1 200 OK\r\nContent-Length: 1001\r\n\r\n{body}");
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e9\r\n{body}\r\n0\r\n\r\n"
    );
    for answer in [announced, chunked] {
        let (address, thread) = serve(&server, answer.into_bytes());
        assert_eq!(fetch(&client, &format!("https://{address}/")), Err(Error::TooLarge));
        assert!(thread.join().unwrap().is_ok());
    }
    let fits = format!("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{}", &body[1..]);
    let (address, thread) = serve(&server, fits.into_bytes());
    let answer = fetch(&client, &format!("https://{address}/")).unwrap();
    assert_eq!(answer.1, body.as_bytes()[1..].to_vec());
    assert!(thread.join().unwrap().is_ok());
}

#[test]
fn an_answer_that_is_cut_off_is_an_error() {
    let (ca, server) = site("cut");
    for answer in [&b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf"[..], b"nonsense", b""] {
        let (address, thread) = serve(&server, answer.to_vec());
        assert_eq!(fetch(&client(&ca), &format!("https://{address}/")), Err(Error::Broken));
        assert!(thread.join().unwrap().is_ok());
    }
}

#[test]
fn nothing_listening_is_unreachable() {
    let address = TcpListener::bind("[::1]:0").unwrap().local_addr().unwrap();
    let client = Client::new(Trust::System, None, PATIENCE, LIMIT);
    assert_eq!(fetch(&client, &format!("https://{address}/")), Err(Error::Unreachable));
}

#[test]
fn plain_http_is_for_loopback_and_only_when_asked_for() {
    let time = PATIENCE;
    let asked = Client::with_loopback_http(Trust::System, None, time, LIMIT);
    for (bind, host) in
        [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "[::1]"), ("127.0.0.1:0", "localhost")]
    {
        let (address, thread) = serve_plain(bind, OK.to_vec());
        let url = format!("http://{host}:{}/", address.port());
        assert_eq!(fetch(&asked, &url), hello(), "{url}");
        assert!(thread.join().unwrap().is_ok());
    }
    let not_asked = Client::new(Trust::System, None, time, LIMIT);
    for url in ["http://127.0.0.1/", "http://[::1]/", "http://localhost/"] {
        assert_eq!(fetch(&not_asked, url), Err(Error::BadInput), "{url}");
    }
    for url in [
        "http://192.0.2.1/",
        "http://[2001:db8::1]/",
        "http://example.invalid/",
        "http://127.0.0.1.example.invalid/",
        "http://localhost.example.invalid/",
        "http://0.0.0.0/",
        "http://[::]/",
    ] {
        assert_eq!(fetch(&asked, url), Err(Error::BadInput), "{url}");
    }
}

#[test]
fn input_that_could_change_the_request_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let client = Client::with_loopback_http(Trust::System, None, Duration::from_millis(500), LIMIT);
    let good = format!("http://{address}/");
    for url in [
        format!("{good}a\r\nX: 1"),
        format!("{good}a\nb"),
        format!("{good}a\0b"),
        format!("{good}a b"),
        format!("http://user:password@{address}/"),
        format!("http://user@{address}/"),
        format!("ftp://{address}/"),
        format!("file:///etc/hostname"),
        format!("{address}/"),
        String::new(),
    ] {
        assert_eq!(fetch(&client, &url), Err(Error::BadInput), "{url:?}");
    }
    for (name, value) in [
        ("X-A", &b"a\r\nX-B: b"[..]),
        ("X-A", b"a\nb"),
        ("X-A", b"a\rb"),
        ("X-A", b"a\0b"),
        ("X-A", b""),
        ("X-A", b" \t"),
        ("X-A\r\nX-B", b"a"),
        ("X A", b"a"),
        ("X-A:", b"a"),
        ("X-A;", b"a"),
        ("", b"a"),
    ] {
        let headers = [Header { name, value }];
        let request = Request { method: Method::Get, url: &good, headers: &headers, body: None };
        assert_eq!(client.send(&request).err(), Some(Error::BadInput), "{name:?} {value:?}");
    }
    let request = Request { method: Method::Get, url: &good, headers: &[], body: Some(b"a") };
    assert_eq!(client.send(&request).err(), Some(Error::BadInput));
    let no_time = Client::with_loopback_http(Trust::System, None, Duration::ZERO, LIMIT);
    assert_eq!(fetch(&no_time, &good), Err(Error::BadInput));
    // None of the refused calls reached the server.
    assert_eq!(listener.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
}

/// The runner gives every test a process of its own, so a variable set here reaches no other test.
/// It is set before the test starts a thread.
fn set_environment(name: &str, value: &str) {
    unsafe extern "C" {
        fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    }
    let name = CString::new(name).unwrap();
    let value = CString::new(value).unwrap();
    // SAFETY: both are NUL-terminated, and no other thread of this process reads the environment
    // yet.
    assert_eq!(unsafe { setenv(name.as_ptr(), value.as_ptr(), 1) }, 0);
}

#[test]
fn a_proxy_in_the_environment_changes_nothing() {
    // Nothing listens there, so a call that goes to the proxy fails.
    let proxy = "http://127.0.0.1:9";
    for name in ["http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"] {
        set_environment(name, proxy);
    }
    set_environment("no_proxy", "");
    set_environment("NO_PROXY", "");
    let (ca, server) = site("proxy");
    let (address, thread) = serve(&server, OK.to_vec());
    assert_eq!(fetch(&client(&ca), &format!("https://{address}/")), hello());
    assert!(thread.join().unwrap().is_ok());
    let (address, thread) = serve_plain("127.0.0.1:0", OK.to_vec());
    let client = Client::with_loopback_http(Trust::System, None, PATIENCE, LIMIT);
    assert_eq!(fetch(&client, &format!("http://{address}/")), hello());
    assert!(thread.join().unwrap().unwrap().starts_with("GET / HTTP/1.1\r\n"));
}

#[test]
fn the_environment_cannot_ask_for_the_session_keys() {
    let directory = std::env::var_os("TEST_TMPDIR")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let log = directory.join(format!("keys-{}", std::process::id()));
    set_environment("SSLKEYLOGFILE", log.to_str().unwrap());
    let (ca, server) = site("keylog");
    let (address, thread) = serve(&server, OK.to_vec());
    assert_eq!(fetch(&client(&ca), &format!("https://{address}/")), hello());
    assert!(thread.join().unwrap().is_ok());
    assert_eq!(std::fs::read(&log).unwrap_or_default(), Vec::<u8>::new());
}
