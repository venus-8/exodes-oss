//! A GitHub API on loopback, with the few calls the server makes. It tells the Apps apart by the
//! issuer of the JWT, and it keeps what it was asked.

use crate::buffer::Buffer;
use crate::json::{self, Object, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// One request as it arrived.
#[derive(Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub head: String,
    /// The issuer of the JWT, or the token.
    pub bearer: String,
    pub body: String,
}

#[derive(Default)]
pub struct Github {
    /// The id of an App and the owners it is installed on. One that starts with `org-` is an
    /// organisation, the installation of one that starts with `off-` is suspended.
    pub apps: Vec<(u64, Vec<&'static str>)>,
    /// How many more installations the list of each App has, `more-0` and on.
    pub more: usize,
    pub seen: Vec<Seen>,
    /// The tokens that are not revoked.
    pub live: Vec<String>,
    pub made: usize,
    /// The answer to any request whose line starts so, as raw bytes.
    pub instead: Option<(&'static str, String)>,
    /// How long each answer waits.
    pub delay: Option<Duration>,
    /// The next request whose line starts so waits: it says that it is there and goes on when
    /// told.
    pub hold: Option<(&'static str, Sender<()>, Receiver<()>)>,
}

pub struct Fake {
    pub url: String,
    pub github: Arc<Mutex<Github>>,
}

pub fn answer(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

impl Fake {
    pub fn start(apps: &[(u64, &[&'static str])]) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let github = Arc::new(Mutex::new(Github {
            apps: apps.iter().map(|(id, owners)| (*id, owners.to_vec())).collect(),
            ..Github::default()
        }));
        let shared = github.clone();
        // Ends with the process of the test.
        thread::spawn(move || {
            loop {
                let (socket, _) = listener.accept().unwrap();
                let shared = shared.clone();
                thread::spawn(move || serve(&shared, socket));
            }
        });
        Fake { url, github }
    }

    pub fn instead(&self, line: &'static str, raw: String) {
        self.github.lock().unwrap().instead = Some((line, raw));
    }

    pub fn normal(&self) {
        let mut github = self.github.lock().unwrap();
        github.instead = None;
        github.delay = None;
    }

    /// Holds the answer to the next such request. The first end says that it arrived, the second
    /// lets it go.
    pub fn hold(&self, line: &'static str) -> (Receiver<()>, Sender<()>) {
        let (there, arrived) = mpsc::channel();
        let (go, told) = mpsc::channel();
        self.github.lock().unwrap().hold = Some((line, there, told));
        (arrived, go)
    }

    /// The requests since the last call of this.
    pub fn take(&self) -> Vec<Seen> {
        std::mem::take(&mut self.github.lock().unwrap().seen)
    }

    pub fn live(&self) -> Vec<String> {
        self.github.lock().unwrap().live.clone()
    }
}

fn serve(github: &Mutex<Github>, mut socket: TcpStream) {
    socket.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if socket.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    let mut words = head.split(' ');
    let method = words.next().unwrap().to_owned();
    let path = words.next().unwrap().to_owned();
    let bearer = head
        .lines()
        .find_map(|line| line.strip_prefix("Authorization: Bearer "))
        .unwrap_or("")
        .to_owned();
    let bearer = issuer(&bearer).unwrap_or(bearer);
    let seen = Seen { method, path, head, bearer, body: String::from_utf8(body).unwrap() };

    let (raw, delay, held) = {
        let mut github = github.lock().unwrap();
        github.seen.push(seen.clone());
        let line = format!("{} {}", seen.method, seen.path);
        let raw = match &github.instead {
            Some((start, raw)) if line.starts_with(start) => raw.clone(),
            _ => respond(&mut github, &seen),
        };
        let held = match &github.hold {
            Some((start, _, _)) if line.starts_with(start) => github.hold.take(),
            _ => None,
        };
        (raw, github.delay, held)
    };
    if let Some((_, there, told)) = held {
        // A test that failed has dropped its ends.
        let _ = there.send(());
        let _ = told.recv_timeout(Duration::from_secs(20));
    }
    if let Some(delay) = delay {
        thread::sleep(delay);
    }
    // The client may have left.
    let _ = socket.write_all(raw.as_bytes());
}

fn respond(github: &mut Github, seen: &Seen) -> String {
    // As GitHub does.
    if !seen.head.contains("\r\nUser-Agent: ") {
        return answer(403, "{}");
    }
    if seen.method == "DELETE" && seen.path == "/installation/token" {
        let before = github.live.len();
        github.live.retain(|token| *token != seen.bearer);
        return if github.live.len() < before { answer(204, "") } else { answer(401, "{}") };
    }
    let app = seen.bearer.parse::<u64>().ok();
    let found = github.apps.iter().find(|(id, _)| Some(*id) == app);
    let Some((app, owners)) = found.cloned() else {
        return answer(401, "{\"message\":\"A JSON web token could not be decoded\"}");
    };
    let parts: Vec<&str> = seen.path.split('/').collect();
    match (seen.method.as_str(), &parts[1..]) {
        ("GET", ["app"]) => answer(200, &format!("{{\"id\":{app},\"name\":\"an app\"}}")),
        ("GET", [kind, owner, "installation"]) => {
            // A login is found in any letter case and answered in its own.
            match owners.iter().position(|installed| installed.eq_ignore_ascii_case(owner)) {
                Some(at) if (*kind == "orgs") == owners[at].starts_with("org-") => {
                    let id = app * 1000 + at as u64;
                    let login = owners[at];
                    answer(200, &format!("{{\"id\":{id},\"account\":{{\"login\":\"{login}\"}}}}"))
                }
                _ => answer(404, "{\"message\":\"Not Found\"}"),
            }
        }
        ("GET", ["app", list]) if list.starts_with("installations?") => {
            let number = |name: &str| -> usize {
                let after = list.split_once(name).expect("a paged request").1;
                after.split('&').next().unwrap().parse().unwrap()
            };
            let (per_page, page) = (number("per_page="), number("&page="));
            let mut logins: Vec<String> = owners.iter().map(|owner| (*owner).to_owned()).collect();
            logins.extend((0..github.more).map(|at| format!("more-{at}")));
            let items: Vec<String> = logins
                .iter()
                .enumerate()
                .skip((page - 1) * per_page)
                .take(per_page)
                .map(|(at, login)| installation(app * 1000 + at as u64, login))
                .collect();
            answer(200, &format!("[{}]", items.join(",")))
        }
        ("POST", ["app", "installations", id, "access_tokens"]) => {
            let id: u64 = id.parse().unwrap();
            if id / 1000 != app || id % 1000 >= owners.len() as u64 {
                return answer(404, "{}");
            }
            create(github, &seen.body)
        }
        _ => answer(404, "{}"),
    }
}

/// One item of the list of installations.
pub fn installation(id: u64, login: &str) -> String {
    let suspended =
        if login.starts_with("off-") { "\"2030-01-01T00:00:00Z\"" } else { "null" };
    format!("{{\"id\":{id},\"account\":{{\"login\":\"{login}\"}},\"suspended_at\":{suspended}}}")
}

/// A token with what was asked for, `metadata` added as GitHub does. A repository or permission
/// named `forbidden` is one the installation does not have.
fn create(github: &mut Github, body: &str) -> String {
    let Some(Value::Object(asked)) = json::parse(body.as_bytes()) else {
        return answer(400, "{}");
    };
    if body.contains("forbidden") {
        return answer(422, "{\"message\":\"There is at least one repository that does not exist\"}");
    }
    github.made += 1;
    let token = format!("ghs_fake_{}", github.made);
    github.live.push(token.clone());

    let mut permissions = match asked.get("permissions") {
        Some(Value::Object(object)) => pairs(object),
        _ => vec!["\"contents\":\"write\"".to_owned(), "\"issues\":\"write\"".to_owned()],
    };
    permissions.push("\"metadata\":\"read\"".to_owned());
    let repositories = match asked.get("repositories") {
        Some(Value::Array(items)) => {
            let listed: Vec<String> = items
                .iter()
                .map(|item| match item {
                    Value::String(name) => format!("{{\"id\":1,\"name\":\"{}\"}}", text(name)),
                    _ => panic!("a repository is a name"),
                })
                .collect();
            format!(
                ",\"repository_selection\":\"selected\",\"repositories\":[{}]",
                listed.join(",")
            )
        }
        _ => ",\"repository_selection\":\"all\"".to_owned(),
    };
    answer(
        201,
        &format!(
            "{{\"token\":\"{token}\",\"expires_at\":\"2030-01-01T13:00:00Z\",\
             \"permissions\":{{{}}}{repositories}}}",
            permissions.join(",")
        ),
    )
}

fn text(buffer: &Buffer) -> String {
    String::from_utf8(buffer.as_bytes().to_vec()).unwrap()
}

fn pairs(object: &Object) -> Vec<String> {
    object
        .members()
        .iter()
        .map(|(name, level)| match level {
            Value::String(level) => format!("\"{}\":\"{}\"", text(name), text(level)),
            _ => panic!("a level is a string"),
        })
        .collect()
}

/// The `iss` of a JWT, `None` for what is not one.
fn issuer(bearer: &str) -> Option<String> {
    let claims = bearer.split('.').nth(1)?;
    let (mut bits, mut count) = (0u32, 0);
    let mut decoded = Vec::new();
    for byte in claims.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = ((bits << 6) | u32::from(value)) & 0xffff;
        count += 6;
        if count >= 8 {
            count -= 8;
            decoded.push((bits >> count) as u8);
        }
    }
    let claims = String::from_utf8(decoded).ok()?;
    let (_, after) = claims.split_once("\"iss\":\"")?;
    Some(after.split('"').next()?.to_owned())
}
