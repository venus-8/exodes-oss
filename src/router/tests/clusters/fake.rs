//! A local TLS server in the place of a Kubernetes API server.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tls_testing::{Certificate, accept, authority, issued};

/// The token that the fake issues.
pub const SHORT_TOKEN: &str = "eyJ.the-short-token";

/// What one request brought.
#[derive(Clone)]
pub struct Seen {
    pub head: String,
    pub body: String,
    /// The name of the client certificate.
    pub client: Option<String>,
}

#[derive(Clone)]
pub enum Reply {
    Answer(u16, String),
    /// Bytes as they are.
    Raw(String),
    /// Nothing for this long.
    Silent(Duration),
    /// The second answer once the flag is set, or after 20 seconds.
    Held(Arc<AtomicBool>, Box<Reply>),
}

struct Shape {
    server: Certificate,
    asks_for_certificate: bool,
    reply: Reply,
    /// The answers to the next requests, before `reply`.
    first: VecDeque<Reply>,
}

pub struct Fake {
    pub url: String,
    /// The CA of the certificate that the fake starts with.
    pub ca: Vec<u8>,
    /// Who issues client certificates that the fake takes.
    pub clients: Certificate,
    shape: Arc<Mutex<Shape>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    listener: TcpListener,
}

/// The answer of a TokenRequest, with the members a real one has beside the two that count.
pub fn token_answer(expires: &str) -> Reply {
    Reply::Answer(
        201,
        format!(
            "{{\"kind\":\"TokenRequest\",\"apiVersion\":\"authentication.k8s.io/v1\",\
             \"metadata\":{{\"name\":\"a\",\"creationTimestamp\":null,\"managedFields\":\
             [{{\"fieldsV1\":{{\"f:spec\":{{\"f:expirationSeconds\":{{}}}}}}}}]}},\
             \"spec\":{{\"audiences\":[\"api\"],\"expirationSeconds\":600,\
             \"boundObjectRef\":null}},\"status\":{{\"token\":\"{SHORT_TOKEN}\",\
             \"expirationTimestamp\":\"{expires}\"}}}}\n"
        ),
    )
}

fn server_certificate(name: &str) -> (Vec<u8>, Certificate) {
    let authority = authority(name);
    let server = issued(&authority, "api-server", "DNS:localhost,IP:::1");
    (std::fs::read(&authority.certificate).unwrap(), server)
}

impl Fake {
    pub fn start() -> Fake {
        let (ca, server) = server_certificate("cluster-ca");
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let shape = Arc::new(Mutex::new(Shape {
            server,
            asks_for_certificate: false,
            reply: token_answer("2030-01-01T12:10:00Z"),
            first: VecDeque::new(),
        }));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let clients = authority("client-ca");
        let asked_of = Certificate {
            certificate: clients.certificate.clone(),
            key: clients.key.clone(),
        };
        let asked_of = Arc::new(asked_of);
        let (of_thread, seen_of_thread) = (shape.clone(), seen.clone());
        let closing = listener.try_clone().unwrap();
        // It ends with the test program, or at `close`.
        thread::spawn(move || {
            for socket in listener.incoming() {
                let socket = match socket {
                    Ok(socket) => socket,
                    // EINVAL: it does not listen any more.
                    Err(error) if error.raw_os_error() == Some(22) => break,
                    Err(_) => continue,
                };
                let (shape, seen, clients) =
                    (of_thread.clone(), seen_of_thread.clone(), asked_of.clone());
                // One thread each, so that a silent answer holds no other back. A client that
                // leaves early is what some tests are about.
                thread::spawn(move || {
                    let _ = serve(socket, &shape, &seen, &clients);
                });
            }
        });
        Fake { url, ca, clients, shape, seen, listener: closing }
    }

    /// No new connection is taken from now on.
    pub fn close(&self) {
        crate::stop::stop_listening(&self.listener).unwrap();
    }

    pub fn reply(&self, reply: Reply) {
        self.shape.lock().unwrap().reply = reply;
    }

    /// The next requests get these, one each, and the ones after them the usual answer.
    pub fn first(&self, replies: Vec<Reply>) {
        self.shape.lock().unwrap().first = replies.into();
    }

    pub fn ask_for_certificate(&self) {
        self.shape.lock().unwrap().asks_for_certificate = true;
    }

    /// From now on the certificate is one of an authority that no kubeconfig names.
    pub fn change_authority(&self) {
        let (_, server) = server_certificate("another-ca");
        self.shape.lock().unwrap().server = server;
    }

    /// Every request so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn serve(
    socket: TcpStream,
    shape: &Mutex<Shape>,
    seen: &Mutex<Vec<Seen>>,
    clients: &Certificate,
) -> io::Result<()> {
    let (mut stream, reply) = {
        let mut shape = shape.lock().unwrap();
        let reply = shape.first.pop_front().unwrap_or_else(|| shape.reply.clone());
        let clients = if shape.asks_for_certificate { Some(clients) } else { None };
        (accept(socket, &shape.server, clients)?, reply)
    };
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    seen.lock().unwrap().push(Seen {
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
        client: stream.peer_name(),
    });
    let reply = match reply {
        Reply::Held(release, then) => {
            let end = Instant::now() + Duration::from_secs(20);
            while !release.load(Ordering::SeqCst) && Instant::now() < end {
                thread::sleep(Duration::from_millis(10));
            }
            *then
        }
        reply => reply,
    };
    let bytes = match reply {
        Reply::Answer(status, body) => format!(
            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        Reply::Raw(bytes) => bytes,
        Reply::Silent(time) => {
            thread::sleep(time);
            return Ok(());
        }
        // Held in a held answer is not a case of any test.
        Reply::Held(..) => return Ok(()),
    };
    stream.write_all(bytes.as_bytes())
}
