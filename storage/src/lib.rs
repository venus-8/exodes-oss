//! What the server keeps: a secret store and an audit log, each behind a trait.
//!
//! `sqlite` keeps them in two files, `memory` in the process. Both behave the same.

mod api;
pub mod memory;
pub mod sqlite;

pub use api::*;

#[cfg(test)]
mod contract;
