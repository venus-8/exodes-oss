//! What stop.c gives: the stop signals and the end of listening.

use std::ffi::c_int;
use std::io;
use std::net::TcpListener;
use std::os::fd::AsRawFd;

unsafe extern "C" {
    fn exodes_block_stop_signals() -> c_int;
    fn exodes_wait_stop_signal() -> c_int;
    fn exodes_stop_listening(fd: c_int) -> c_int;
}

/// Blocks SIGTERM and SIGINT in this thread and in those it makes later, so it is called before
/// the first thread starts. `wait` then takes them.
pub fn block_signals() -> io::Result<()> {
    // SAFETY: the call takes nothing and changes the signal mask of this thread only.
    match unsafe { exodes_block_stop_signals() } {
        0 => Ok(()),
        _ => Err(io::Error::other("cannot block the stop signals")),
    }
}

/// Returns when SIGTERM or SIGINT arrives.
pub fn wait() -> io::Result<()> {
    // SAFETY: the call takes nothing and waits for signals that `block_signals` blocked.
    match unsafe { exodes_wait_stop_signal() } {
        -1 => Err(io::Error::other("cannot wait for the stop signals")),
        _ => Ok(()),
    }
}

/// The blocked `accept` of this listener returns with an error, and no new client gets in.
pub fn stop_listening(listener: &TcpListener) -> io::Result<()> {
    // SAFETY: the descriptor is that of a live listener.
    match unsafe { exodes_stop_listening(listener.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::other("cannot stop listening")),
    }
}
