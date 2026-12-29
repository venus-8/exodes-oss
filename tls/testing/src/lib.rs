//! For tests only: certificates made at test time, a TLS client and the server's end of a
//! connection.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

unsafe extern "C" {
    fn exodes_test_certificate(certificate: *const c_char, key: *const c_char) -> c_int;
    fn exodes_test_authority(
        name: *const c_char,
        certificate: *const c_char,
        key: *const c_char,
    ) -> c_int;
    fn exodes_test_issue(
        authority: *const c_char,
        authority_key: *const c_char,
        name: *const c_char,
        alternative: *const c_char,
        certificate: *const c_char,
        key: *const c_char,
    ) -> c_int;
    fn exodes_test_connect(fd: c_int, version: c_int, groups: *const c_char) -> *mut c_void;
    fn exodes_test_read(tls: *mut c_void, buffer: *mut u8, length: c_int) -> c_int;
    fn exodes_test_write(tls: *mut c_void, buffer: *const u8, length: c_int) -> c_int;
    fn exodes_test_group(tls: *mut c_void) -> *const c_char;
    fn exodes_test_has_ticket(tls: *mut c_void) -> c_int;
    fn exodes_test_free(tls: *mut c_void);
    fn exodes_test_accept(
        fd: c_int,
        certificate: *const c_char,
        key: *const c_char,
        authority: *const c_char,
    ) -> *mut c_void;
    fn exodes_test_peer_name(tls: *mut c_void, name: *mut u8, size: c_int) -> c_int;
    fn exodes_test_peer_key(tls: *mut c_void, key: *mut u8, size: c_int) -> c_int;
    fn exodes_test_peer_curve(tls: *mut c_void, name: *mut u8, size: c_int) -> c_int;
}

pub const TLS12: i32 = 0x0303;
pub const TLS13: i32 = 0x0304;

/// A client waits no longer than this, so that a test fails and does not hang.
const PATIENCE: Duration = Duration::from_secs(20);

pub struct Certificate {
    pub certificate: PathBuf,
    pub key: PathBuf,
}

/// Where the files of a new certificate go: the directory of the test run.
fn new_files(name: &str) -> Certificate {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::var_os("TEST_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let stem = format!(
        "{name}-{}-{}",
        std::process::id(),
        MADE.fetch_add(1, Ordering::Relaxed)
    );
    Certificate {
        certificate: directory.join(format!("{stem}.certificate.pem")),
        key: directory.join(format!("{stem}.key.pem")),
    }
}

fn c_name(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

/// Writes a new self-signed certificate and its key into the directory of the test run.
pub fn certificate(name: &str) -> Certificate {
    let files = new_files(name);
    let (certificate, key) = (c_name(&files.certificate), c_name(&files.key));
    // SAFETY: both names are NUL-terminated and live through the call.
    let made = unsafe { exodes_test_certificate(certificate.as_ptr(), key.as_ptr()) };
    assert!(made == 1, "cannot make a test certificate");
    files
}

/// A new certificate authority, in files like those of `certificate`.
pub fn authority(name: &str) -> Certificate {
    let files = new_files(name);
    let (certificate, key) = (c_name(&files.certificate), c_name(&files.key));
    let name = CString::new(name).unwrap();
    // SAFETY: all three are NUL-terminated and live through the call.
    let made = unsafe { exodes_test_authority(name.as_ptr(), certificate.as_ptr(), key.as_ptr()) };
    assert!(made == 1, "cannot make a test authority");
    files
}

/// A certificate that `authority` signs, for a server or a client. `alternative` has its subject
/// alternative names in the form of OpenSSL.
pub fn issued(authority: &Certificate, name: &str, alternative: &str) -> Certificate {
    let files = new_files(name);
    let (certificate, key) = (c_name(&files.certificate), c_name(&files.key));
    let (authority, authority_key) = (c_name(&authority.certificate), c_name(&authority.key));
    let name = CString::new(name).unwrap();
    let alternative = CString::new(alternative).unwrap();
    // SAFETY: all six are NUL-terminated and live through the call.
    let made = unsafe {
        exodes_test_issue(
            authority.as_ptr(),
            authority_key.as_ptr(),
            name.as_ptr(),
            alternative.as_ptr(),
            certificate.as_ptr(),
            key.as_ptr(),
        )
    };
    assert!(made == 1, "cannot issue a test certificate");
    files
}

pub struct Client {
    tls: *mut c_void,
    socket: TcpStream,
}

// SAFETY: a connection is not tied to the thread that made it, and it has no `Sync`.
unsafe impl Send for Client {}

/// Connects and does the handshake. `groups` is a list in the form of OpenSSL.
pub fn connect(address: SocketAddr, version: i32, groups: &str) -> io::Result<Client> {
    let socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(PATIENCE))?;
    socket.set_write_timeout(Some(PATIENCE))?;
    let groups = CString::new(groups).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the descriptor is that of `socket`, which the client keeps, and `groups` is
    // NUL-terminated.
    let tls = unsafe { exodes_test_connect(socket.as_raw_fd(), version, groups.as_ptr()) };
    if tls.is_null() {
        return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
    }
    Ok(Client { tls, socket })
}

/// The server's end of the connection on `socket`, read and written like a client's. With
/// `clients`, a certificate of that authority is required of the client.
pub fn accept(
    socket: TcpStream,
    server: &Certificate,
    clients: Option<&Certificate>,
) -> io::Result<Client> {
    socket.set_read_timeout(Some(PATIENCE))?;
    socket.set_write_timeout(Some(PATIENCE))?;
    let (certificate, key) = (c_name(&server.certificate), c_name(&server.key));
    let authority = clients.map(|clients| c_name(&clients.certificate));
    let authority_pointer = authority.as_ref().map_or(std::ptr::null(), |name| name.as_ptr());
    // SAFETY: the descriptor is that of `socket`, which the connection keeps, and the names are
    // NUL-terminated or null.
    let tls = unsafe {
        exodes_test_accept(socket.as_raw_fd(), certificate.as_ptr(), key.as_ptr(), authority_pointer)
    };
    if tls.is_null() {
        return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
    }
    Ok(Client { tls, socket })
}

impl Client {
    /// The common name of the certificate that the other end showed.
    pub fn peer_name(&self) -> Option<String> {
        let mut name = [0u8; 128];
        // SAFETY: `tls` is live and `name` has as many bytes as is said.
        let length =
            unsafe { exodes_test_peer_name(self.tls, name.as_mut_ptr(), name.len() as c_int) };
        let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
        Some(String::from_utf8_lossy(&name[..length]).into_owned())
    }

    /// The public key of the certificate that the other end showed, in DER.
    pub fn peer_key(&self) -> Option<Vec<u8>> {
        let mut key = [0u8; 512];
        // SAFETY: `tls` is live and `key` has as many bytes as is said.
        let length = unsafe { exodes_test_peer_key(self.tls, key.as_mut_ptr(), key.len() as c_int) };
        let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
        Some(key[..length].to_vec())
    }

    /// The curve of the key of the certificate that the other end showed, such as `secp384r1`.
    pub fn peer_curve(&self) -> Option<String> {
        let mut name = [0u8; 64];
        // SAFETY: `tls` is live and `name` has as many bytes as is said.
        let length =
            unsafe { exodes_test_peer_curve(self.tls, name.as_mut_ptr(), name.len() as c_int) };
        let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
        Some(String::from_utf8_lossy(&name[..length]).into_owned())
    }

    /// The key exchange group that was negotiated.
    pub fn group(&self) -> String {
        // SAFETY: `tls` is live; the name is a static string of OpenSSL, or null.
        let name = unsafe { exodes_test_group(self.tls) };
        if name.is_null() {
            return String::new();
        }
        // SAFETY: not null, so NUL-terminated.
        unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned()
    }

    pub fn has_ticket(&self) -> bool {
        // SAFETY: `tls` is live.
        unsafe { exodes_test_has_ticket(self.tls) != 0 }
    }

    pub fn socket(&self) -> &TcpStream {
        &self.socket
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: `tls` came from `exodes_test_connect` and is freed once.
        unsafe { exodes_test_free(self.tls) };
    }
}

impl Read for Client {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(c_int::MAX as usize) as c_int;
        // SAFETY: `buffer` has `length` bytes that the call may write.
        let read = unsafe { exodes_test_read(self.tls, buffer.as_mut_ptr(), length) };
        usize::try_from(read).map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))
    }
}

impl Write for Client {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer.len().min(c_int::MAX as usize) as c_int;
        // SAFETY: `buffer` has `length` bytes, which are only read.
        let written = unsafe { exodes_test_write(self.tls, buffer.as_ptr(), length) };
        usize::try_from(written).map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
