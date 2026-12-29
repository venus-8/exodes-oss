//! What the program says on standard output: one JSON object in a line. A thread of its own
//! writes the lines, so that a standard output that nobody reads, or that is closed, holds up no
//! request and ends nothing: a line that finds the queue full is dropped.

use crate::buffer::Buffer;
use crate::http::Cause;
use crate::json;
use crate::time::{self, Clock};
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

/// Lines that wait for the writer.
const QUEUE: usize = 1024;
/// The longest a `flush` waits.
const FLUSH: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    fn rank(self) -> u8 {
        match self {
            Level::Error => 0,
            Level::Warn => 1,
            Level::Info => 2,
            Level::Debug => 3,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

/// What the line of a request says. It has no place for a header, a body, a reason, a query or a
/// path, so that none of them can get there.
pub struct Line<'a> {
    pub request_id: &'a str,
    pub listener: &'static str,
    pub client: String,
    pub operation: Option<&'static str>,
    pub status: u16,
    pub error_code: Option<&'static str>,
    pub cause: Option<Cause>,
    pub caller: Option<&'a str>,
    pub duration: Duration,
}

/// What the line of a check of an upstream says: names and numbers that this server holds.
pub struct Checked<'a> {
    /// `cluster` or `github_app`.
    pub check: &'static str,
    pub name: &'a str,
    /// The namespace and the ServiceAccount, of a cluster.
    pub pair: Option<(&'a str, &'a str)>,
    /// The kind of the failure; `None` when the upstream is fine.
    pub failure: Option<&'static str>,
    /// Of the answer, when there was one.
    pub status: Option<u16>,
    pub duration: Duration,
}

enum Message {
    Line(Vec<u8>),
    Flush(SyncSender<()>),
}

pub struct Log {
    queue: SyncSender<Message>,
    /// The rank of the most detailed level that is written.
    level: AtomicU8,
    clock: Clock,
}

impl Log {
    /// At the level `info`. The error is that of the thread that does not start.
    pub fn new(out: Box<dyn Write + Send>) -> io::Result<Self> {
        let (queue, lines) = sync_channel(QUEUE);
        std::thread::Builder::new().spawn(move || write(lines, out))?;
        Ok(Self { queue, level: AtomicU8::new(Level::Info.rank()), clock: Clock::system() })
    }

    /// `name` is a value of EXODES_LOG_LEVEL.
    pub fn set_level(&self, name: &str) {
        let level = match name {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "debug" => Level::Debug,
            _ => Level::Info,
        };
        self.level.store(level.rank(), Ordering::SeqCst);
    }

    /// What the program says of itself.
    pub fn message(&self, level: Level, text: &str) {
        let Some(mut out) = self.start(level) else {
            return;
        };
        out.push(b",\"message\":");
        json::push_string(&mut out, text);
        self.send(out);
    }

    /// The level follows the status. A health check is written at `debug` only, unless it is
    /// answered 503.
    pub fn request(&self, line: &Line, health: bool) {
        let level = match line.status {
            _ if health && line.status != 503 => Level::Debug,
            500.. => Level::Error,
            400.. => Level::Warn,
            _ => Level::Info,
        };
        let Some(mut out) = self.start(level) else {
            return;
        };
        out.push(b",\"request_id\":");
        json::push_string(&mut out, line.request_id);
        out.push(b",\"listener\":");
        json::push_string(&mut out, line.listener);
        out.push(b",\"client\":");
        json::push_string(&mut out, &line.client);
        out.push(b",\"operation\":");
        push_optional(&mut out, line.operation);
        out.push(format!(",\"status\":{},\"error_code\":", line.status).as_bytes());
        push_optional(&mut out, line.error_code);
        out.push(b",\"upstream\":");
        push_optional(&mut out, line.cause.map(|cause| cause.upstream));
        out.push(b",\"upstream_failure\":");
        push_optional(&mut out, line.cause.map(|cause| cause.failure));
        out.push(b",\"upstream_status\":");
        match line.cause.and_then(|cause| cause.status) {
            Some(status) => out.push(status.to_string().as_bytes()),
            None => out.push(b"null"),
        }
        out.push(b",\"caller\":");
        push_optional(&mut out, line.caller);
        out.push(format!(",\"duration_ms\":{}", line.duration.as_millis()).as_bytes());
        self.send(out);
    }

    /// Waits until the lines given so far are written, at most `FLUSH`: a process that ends takes
    /// its queue with it.
    pub fn flush(&self) {
        let end = Instant::now() + FLUSH;
        let (done, wait) = sync_channel(1);
        let mut message = Message::Flush(done);
        loop {
            match self.queue.try_send(message) {
                Ok(()) => break,
                Err(TrySendError::Full(again)) if Instant::now() < end => {
                    message = again;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        }
        let _ = wait.recv_timeout(end.saturating_duration_since(Instant::now()));
    }

    /// At `info` when the upstream is fine and at `error` when not.
    pub fn check(&self, line: &Checked) {
        let level = if line.failure.is_none() { Level::Info } else { Level::Error };
        let Some(mut out) = self.start(level) else {
            return;
        };
        out.push(b",\"check\":");
        json::push_string(&mut out, line.check);
        out.push(b",\"name\":");
        json::push_string(&mut out, line.name);
        if line.check == "cluster" {
            out.push(b",\"namespace\":");
            push_optional(&mut out, line.pair.map(|pair| pair.0));
            out.push(b",\"service_account\":");
            push_optional(&mut out, line.pair.map(|pair| pair.1));
        }
        out.push(b",\"result\":");
        json::push_string(&mut out, line.failure.unwrap_or("ok"));
        match line.status {
            Some(status) => out.push(format!(",\"status\":{status}").as_bytes()),
            None => out.push(b",\"status\":null"),
        }
        out.push(format!(",\"duration_ms\":{}", line.duration.as_millis()).as_bytes());
        self.send(out);
    }

    /// A round of checks that the seal kept from being done.
    pub fn check_skipped(&self) {
        let Some(mut out) = self.start(Level::Warn) else {
            return;
        };
        out.push(b",\"check\":\"round\",\"result\":\"skipped\",\"cause\":\"sealed\"");
        self.send(out);
    }

    fn start(&self, level: Level) -> Option<Buffer> {
        if level.rank() > self.level.load(Ordering::SeqCst) {
            return None;
        }
        let mut out = Buffer::with_capacity(256);
        out.push(b"{\"time\":");
        json::push_string(&mut out, &time::format(self.clock.now_ms()));
        out.push(b",\"level\":");
        json::push_string(&mut out, level.name());
        Some(out)
    }

    fn send(&self, mut out: Buffer) {
        out.push(b"}\n");
        let _ = self.queue.try_send(Message::Line(out.as_bytes().to_vec()));
    }
}

fn push_optional(out: &mut Buffer, text: Option<&str>) {
    match text {
        Some(text) => json::push_string(out, text),
        None => out.push(b"null"),
    }
}

fn write(messages: Receiver<Message>, mut out: Box<dyn Write + Send>) {
    for message in messages {
        match message {
            // A standard output that is gone is no reason to stop.
            Message::Line(line) => {
                let _ = out.write_all(&line);
                let _ = out.flush();
            }
            Message::Flush(done) => {
                let _ = done.try_send(());
            }
        }
    }
}

/// An output that keeps what is written, for the tests.
#[cfg(test)]
#[derive(Clone)]
pub struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(test)]
impl Captured {
    pub fn new() -> (Self, Log) {
        let captured = Captured(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
        let log = Log::new(Box::new(captured.clone())).unwrap();
        (captured, log)
    }

    pub fn text(&self, log: &Log) -> String {
        log.flush();
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(test)]
impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(status: u16) -> Line<'static> {
        Line {
            request_id: "req_1",
            listener: "admin",
            client: "[::1]:5".to_owned(),
            operation: Some("createConsumer"),
            status,
            error_code: None,
            cause: None,
            caller: None,
            duration: Duration::from_millis(7),
        }
    }

    #[test]
    fn a_line_is_one_object_at_the_level_of_its_status() {
        let (captured, log) = Captured::new();
        log.request(&line(200), false);
        log.request(&line(404), false);
        log.request(&line(503), false);
        log.message(Level::Info, "a \"quoted\"\nword");
        let text = captured.text(&log);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        for (line, level) in lines.iter().zip(["info", "warn", "error", "info"]) {
            assert!(json::parse(line.as_bytes()).is_some(), "{line}");
            assert!(line.contains(&format!("\"level\":\"{level}\"")), "{line}");
        }
        assert!(lines[0].ends_with(
            "\"request_id\":\"req_1\",\"listener\":\"admin\",\"client\":\"[::1]:5\",\
             \"operation\":\"createConsumer\",\"status\":200,\"error_code\":null,\
             \"upstream\":null,\"upstream_failure\":null,\"upstream_status\":null,\
             \"caller\":null,\"duration_ms\":7}"
        ), "{text}");
    }

    #[test]
    fn a_health_check_and_a_level_below_the_setting_are_left_out() {
        let (captured, log) = Captured::new();
        log.request(&line(200), true);
        log.set_level("warn");
        log.request(&line(200), false);
        log.message(Level::Info, "start");
        assert_eq!(captured.text(&log), "");
        log.set_level("debug");
        log.request(&line(200), true);
        assert!(captured.text(&log).contains("\"level\":\"debug\""));
    }

    #[test]
    fn a_health_check_answered_503_is_written_at_info() {
        let (captured, log) = Captured::new();
        log.request(&line(200), true);
        log.request(&line(503), true);
        let text = captured.text(&log);
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("\"level\":\"error\""), "{text}");
        assert!(text.contains("\"status\":503"), "{text}");
    }

    /// Takes no byte, as a pipe that nobody reads, or refuses every one, as a closed one.
    struct Dead(bool);

    impl Write for Dead {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            if self.0 {
                std::thread::sleep(Duration::from_secs(3600));
            }
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_blocked_or_closed_output_holds_up_nobody() {
        for blocked in [true, false] {
            let log = Log::new(Box::new(Dead(blocked))).unwrap();
            let started = Instant::now();
            for _ in 0..3 * QUEUE {
                log.request(&line(200), false);
            }
            log.flush();
            assert!(started.elapsed() < Duration::from_secs(30), "{blocked}");
        }
    }
}
