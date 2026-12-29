//! Server TLS through OpenSSL: a context made from PEM files or with a certificate generated in
//! memory, and for each accepted socket a stream with one deadline over the handshake and every
//! read and write. TLS 1.3 only.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn exodes_tls_context(
        certificate: *const c_char,
        key: *const c_char,
        failure: *mut c_int,
    ) -> *mut c_void;
    fn exodes_tls_generated_context() -> *mut c_void;
    fn exodes_tls_accept(
        context: *mut c_void,
        fd: c_int,
        timeout_ms: c_int,
        timed_out: *mut c_int,
    ) -> *mut c_void;
    fn exodes_tls_read(tls: *mut c_void, buffer: *mut u8, length: c_int, timeout_ms: c_int) -> c_int;
    fn exodes_tls_write(tls: *mut c_void, buffer: *const u8, length: c_int, timeout_ms: c_int)
    -> c_int;
    fn exodes_tls_shutdown(tls: *mut c_void);
    fn SSL_CTX_free(context: *mut c_void);
    fn SSL_free(tls: *mut c_void);
}

/// How long a closing connection waits for the client to close its side.
const LINGER: Duration = Duration::from_secs(1);

/// Why there is no context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The certificate chain cannot be read.
    Certificate,
    /// The private key cannot be read.
    Key,
    /// The private key is not the one of the certificate.
    Mismatch,
    /// OpenSSL does not give what the server asks of it.
    Setup,
}

pub struct Context(*mut c_void);

// SAFETY: the context is configured before it is handed out and not changed after. OpenSSL lets
// threads make their connections from one shared context.
unsafe impl Send for Context {}
// SAFETY: as above.
unsafe impl Sync for Context {}

impl Context {
    /// `certificate` is a PEM chain, `key` the PEM private key of its first certificate.
    pub fn load(certificate: &Path, key: &Path) -> Result<Context, Error> {
        let certificate = CString::new(certificate.as_os_str().as_bytes())
            .map_err(|_| Error::Certificate)?;
        let key = CString::new(key.as_os_str().as_bytes()).map_err(|_| Error::Key)?;
        let mut failure: c_int = 0;
        // SAFETY: both names are NUL-terminated and live through the call, and `failure` is a
        // valid place for the number.
        let context = unsafe { exodes_tls_context(certificate.as_ptr(), key.as_ptr(), &mut failure) };
        if !context.is_null() {
            return Ok(Context(context));
        }
        Err(match failure {
            2 => Error::Certificate,
            3 => Error::Key,
            4 => Error::Mismatch,
            _ => Error::Setup,
        })
    }

    /// A new ECDSA P-384 key with a self-signed certificate, both kept in memory and nowhere else.
    /// Every call makes a new pair. It protects the channel; no client can know the server by it.
    pub fn generated() -> Result<Context, Error> {
        // SAFETY: the call takes nothing and gives a context of its own, or null.
        let context = unsafe { exodes_tls_generated_context() };
        if context.is_null() {
            return Err(Error::Setup);
        }
        Ok(Context(context))
    }

    /// Does the handshake. `deadline` holds for it and for all that follows on the stream.
    pub fn accept(&self, socket: TcpStream, deadline: Instant) -> io::Result<Stream> {
        socket.set_nonblocking(true)?;
        let mut timed_out: c_int = 0;
        // SAFETY: the context is live, the descriptor is that of `socket`, which the stream keeps
        // for as long as the connection, and `timed_out` is a valid place.
        let tls = unsafe {
            exodes_tls_accept(self.0, socket.as_raw_fd(), millis(left(deadline)), &mut timed_out)
        };
        if tls.is_null() {
            return Err(if timed_out != 0 {
                io::Error::from(io::ErrorKind::TimedOut)
            } else {
                io::Error::from(io::ErrorKind::ConnectionAborted)
            });
        }
        Ok(Stream { tls, socket, deadline })
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `exodes_tls_context` or `exodes_tls_generated_context` and
        // is freed once. A connection holds its own reference.
        unsafe { SSL_CTX_free(self.0) };
    }
}

/// One connection. A read at or after the deadline is `TimedOut`; a write then still sends what
/// the socket takes without waiting.
pub struct Stream {
    tls: *mut c_void,
    socket: TcpStream,
    deadline: Instant,
}

// SAFETY: a connection is not tied to the thread that made it, and it has no `Sync`, so one
// thread uses it at a time.
unsafe impl Send for Stream {}

impl Stream {
    /// Ends the connection so that the client gets the whole answer: a socket closed with unread
    /// bytes in it sends a reset, which can destroy an answer that is still on its way.
    pub fn close(mut self) {
        // SAFETY: `tls` is live until the drop.
        unsafe { exodes_tls_shutdown(self.tls) };
        let wait = left(self.deadline);
        if wait.is_zero()
            || self.socket.shutdown(Shutdown::Write).is_err()
            || self.socket.set_nonblocking(false).is_err()
        {
            return;
        }
        let end = Instant::now() + if wait < LINGER { wait } else { LINGER };
        let mut unread = [0u8; 4096];
        loop {
            let wait = left(end);
            if wait.is_zero() || self.socket.set_read_timeout(Some(wait)).is_err() {
                return;
            }
            match self.socket.read(&mut unread) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: `tls` came from `exodes_tls_accept` and is freed once, before its socket.
        unsafe { SSL_free(self.tls) };
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let wait = left(self.deadline);
        // Asked here and not only at a wait: a client that keeps sending never makes one.
        if wait.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let length = buffer.len().min(c_int::MAX as usize) as c_int;
        // SAFETY: `buffer` has `length` bytes that the call may write.
        moved(unsafe { exodes_tls_read(self.tls, buffer.as_mut_ptr(), length, millis(wait)) })
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer.len().min(c_int::MAX as usize) as c_int;
        // SAFETY: `buffer` has `length` bytes, which are only read.
        moved(unsafe {
            exodes_tls_write(self.tls, buffer.as_ptr(), length, millis(left(self.deadline)))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Rounded up, so that the C side does not give up before the deadline.
fn millis(time: Duration) -> c_int {
    let millis = time.as_nanos().div_ceil(1_000_000);
    if millis > c_int::MAX as u128 { c_int::MAX } else { millis as c_int }
}

fn moved(result: c_int) -> io::Result<usize> {
    match result {
        -2 => Err(io::Error::from(io::ErrorKind::TimedOut)),
        count if count < 0 => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        count => Ok(count as usize),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use tls_testing::{Client, TLS12, TLS13, certificate, connect};

    /// Serves one connection: reads four bytes and sends them back.
    fn echo_once(name: &str) -> (std::net::SocketAddr, thread::JoinHandle<io::Result<()>>) {
        let files = certificate(name);
        serve_echo(Context::load(&files.certificate, &files.key).ok().unwrap())
    }

    fn serve_echo(context: Context) -> (std::net::SocketAddr, thread::JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept()?;
            let mut stream = context.accept(socket, Instant::now() + Duration::from_secs(20))?;
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes)?;
            stream.write_all(&bytes)?;
            stream.close();
            Ok(())
        });
        (address, server)
    }

    fn echo(client: &mut Client) {
        client.write_all(b"ping").unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, b"ping".to_vec());
    }

    /// Does one handshake with a client of these groups, and checks the group that it got.
    fn negotiates(name: &str, groups: &str, group: &str) {
        let (address, server) = echo_once(name);
        let mut client = connect(address, TLS13, groups).unwrap();
        assert_eq!(client.group().to_ascii_lowercase(), group.to_ascii_lowercase(), "{groups}");
        echo(&mut client);
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn secp384r1_is_preferred() {
        // A client sends a key share for the first group of its list only, or for those of the
        // default of OpenSSL.
        for (name, groups) in [
            ("default", "DEFAULT"),
            ("hybrid-first", "X25519MLKEM768:secp384r1"),
            ("x25519-first", "X25519:secp384r1"),
            ("p256-first", "secp256r1:secp384r1"),
        ] {
            negotiates(name, groups, "secp384r1");
        }
    }

    #[test]
    fn each_group_alone_is_taken() {
        for (name, group) in [
            ("p384", "secp384r1"),
            ("hybrid", "X25519MLKEM768"),
            ("x25519", "X25519"),
            ("p256", "secp256r1"),
        ] {
            negotiates(name, group, group);
        }
    }

    #[test]
    fn without_secp384r1_the_hybrid_group_is_preferred() {
        for (name, groups) in
            [("over-x25519", "X25519:X25519MLKEM768"), ("over-p256", "secp256r1:X25519MLKEM768")]
        {
            negotiates(name, groups, "X25519MLKEM768");
        }
    }

    #[test]
    fn other_groups_and_tls_1_2_are_refused() {
        // TLS 1.2 is offered groups that would do, the one of the certificate among them.
        for (name, version, groups) in
            [("x448", TLS13, "X448"), ("tls12", TLS12, "secp384r1:secp256r1")]
        {
            let (address, server) = echo_once(name);
            assert!(connect(address, version, groups).is_err(), "{name}");
            assert!(server.join().unwrap().is_err(), "{name}");
        }
    }

    #[test]
    fn no_session_ticket_is_given() {
        let (address, server) = echo_once("ticket");
        let mut client = connect(address, TLS13, "secp384r1").unwrap();
        // A ticket of TLS 1.3 arrives after the handshake, ahead of the data.
        echo(&mut client);
        assert!(!client.has_ticket());
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn files_that_do_not_fit_are_told_apart() {
        let one = certificate("one");
        let other = certificate("other");
        let missing = one.certificate.with_extension("missing");
        let load = |certificate: &Path, key: &Path| Context::load(certificate, key).err();
        assert_eq!(load(&one.certificate, &one.key), None);
        assert_eq!(load(&one.certificate, &other.key), Some(Error::Mismatch));
        assert_eq!(load(&missing, &one.key), Some(Error::Certificate));
        assert_eq!(load(&one.key, &one.key), Some(Error::Certificate));
        assert_eq!(load(&one.certificate, &missing), Some(Error::Key));
        assert_eq!(load(&one.certificate, &one.certificate), Some(Error::Key));
    }

    #[test]
    fn a_generated_context_serves_tls_1_3() {
        let (address, server) = serve_echo(Context::generated().ok().unwrap());
        let mut client = connect(address, TLS13, "X25519MLKEM768:secp384r1").unwrap();
        assert_eq!(client.peer_name().as_deref(), Some("exodes"));
        assert_eq!(client.peer_curve().as_deref(), Some("secp384r1"));
        echo(&mut client);
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn every_generated_context_has_a_key_of_its_own() {
        let key = || {
            let (address, server) = serve_echo(Context::generated().ok().unwrap());
            let mut client = connect(address, TLS13, "secp384r1").unwrap();
            let key = client.peer_key().unwrap();
            echo(&mut client);
            assert!(server.join().unwrap().is_ok());
            key
        };
        assert_ne!(key(), key());
    }

    #[test]
    fn a_silent_client_ends_at_the_deadline() {
        let files = certificate("silent");
        let context = Context::load(&files.certificate, &files.key).ok().unwrap();
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let start = Instant::now();
        let result = context.accept(socket, start + Duration::from_millis(200));
        assert_eq!(result.err().map(|error| error.kind()), Some(io::ErrorKind::TimedOut));
        assert!(start.elapsed() >= Duration::from_millis(200));
        drop(client);
    }
}
