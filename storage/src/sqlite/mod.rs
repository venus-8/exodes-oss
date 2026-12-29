//! Both stores in SQLite, in two files. All SQL of the crate is below this module.
//!
//! Each store has one connection behind a lock: there is one writer. Both files use a
//! write-ahead log that is synced at every commit, so what was committed survives a killed
//! process and a lost power supply.

mod audit;
mod ffi;
mod secrets;

pub use audit::SqliteAuditStore;
pub use secrets::SqliteSecretStore;

#[cfg(test)]
mod tests;
