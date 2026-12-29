//! What the process does to itself before the first key exists.

use std::fmt;
use std::sync::OnceLock;

unsafe extern "C" {
    fn exodes_protect_process() -> i32;
}

/// The step that failed. A server must not start after any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectError {
    SecureHeap,
    CoreDumps,
    Dumpable,
}

impl fmt::Display for ProtectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProtectError::SecureHeap => "cannot set up a locked secure heap for keys (check the memory lock limit)",
            ProtectError::CoreDumps => "cannot turn core dumps off",
            ProtectError::Dumpable => "cannot make the process not dumpable",
        })
    }
}

/// Sets up the locked heap that keys live in, turns core dumps off and makes the process not
/// dumpable. Call it before any key exists. It acts once; later calls give the first answer, so a
/// heap that could not be locked is never taken for a good one.
pub fn protect_process() -> Result<(), ProtectError> {
    static STATUS: OnceLock<i32> = OnceLock::new();
    // SAFETY: the function takes nothing and only changes settings of this process.
    match *STATUS.get_or_init(|| unsafe { exodes_protect_process() }) {
        0 => Ok(()),
        1 => Err(ProtectError::SecureHeap),
        2 => Err(ProtectError::CoreDumps),
        _ => Err(ProtectError::Dumpable),
    }
}
