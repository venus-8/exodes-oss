//! The audit record of a request. No record, no secret and no change.
//!
//! The router makes one `Entry` for every audited request. An operation returns an answer only
//! with a `Written`, which nothing but a record that the store kept gives. An operation that
//! changes something writes first and changes then; when the change fails, the router writes a
//! second record with the same request id, so the last record of a request id is the truth. The
//! router also writes the record of a request that was refused.

use crate::auth::Caller;
use crate::buffer::Buffer;
use crate::http::Refusal;
use std::net::SocketAddr;
use storage::{AuditRecord, AuditStore, Outcome};

/// How much of the SHA-256 of a token a record keeps: enough to find the record of a token that
/// turned up somewhere.
const FINGERPRINT_BYTES: usize = 8;

/// The proof that the record of a request is kept.
pub struct Written(());

/// What an operation answers with.
pub type Answer = (Written, Buffer);

pub struct Entry<'a> {
    store: &'a dyn AuditStore,
    /// An operation fills in what it works on before it writes.
    pub record: AuditRecord,
    /// Set when the token of the record lives whatever becomes of the record, as one that another
    /// service has issued does: the record of a later refusal then keeps its expiry.
    pub token_exists: bool,
}

impl<'a> Entry<'a> {
    pub fn new(
        store: &'a dyn AuditStore,
        time_ms: i64,
        request_id: &str,
        client: SocketAddr,
        operation: &str,
        caller: Option<&Caller>,
    ) -> Self {
        let (consumer_id, consumer_name) = match caller {
            Some(Caller::Consumer { id, name }) => (Some(id.clone()), Some(name.clone())),
            Some(Caller::Admin) | None => (None, None),
        };
        let record = AuditRecord {
            time_ms,
            request_id: request_id.to_owned(),
            consumer_id,
            consumer_name,
            client_address: client.to_string(),
            operation: operation.to_owned(),
            reason: None,
            outcome: Outcome::Ok,
            error_code: None,
            github_app: None,
            github_owner: None,
            github_repositories: None,
            github_permissions: None,
            cluster: None,
            namespace: None,
            service_account: None,
            kv_path: None,
            kv_keys: None,
            target_consumer_id: None,
            expires_ms: None,
            token_fingerprint: None,
        };
        Self { store, record, token_exists: false }
    }

    /// Writes the record with the outcome ok: before the change, or before the secret leaves.
    pub fn write(&mut self) -> Result<Written, Refusal> {
        self.record.outcome = Outcome::Ok;
        self.record.error_code = None;
        self.append()
    }

    /// Writes that the request got `refusal`.
    pub fn refused(&mut self, refusal: &Refusal) -> Result<Written, Refusal> {
        self.record.outcome =
            if refusal.status >= 500 { Outcome::Error } else { Outcome::Refused };
        self.record.error_code = Some(refusal.code.to_owned());
        // Nothing was issued, so nothing expires.
        if !self.token_exists {
            self.record.expires_ms = None;
        }
        self.append()
    }

    fn append(&self) -> Result<Written, Refusal> {
        match self.store.append(&self.record) {
            Ok(_) => Ok(Written(())),
            Err(_) => Err(unavailable()),
        }
    }
}

pub fn unavailable() -> Refusal {
    Refusal::new(503, "audit_unavailable", "The audit log is not available. Try again later.")
}

/// The first 16 hex digits of the SHA-256 of a token.
pub fn fingerprint(token: &[u8]) -> Result<String, Refusal> {
    let hash = envelope::sha256(token).map_err(|_| Refusal::internal())?;
    Ok(hash[..FINGERPRINT_BYTES].iter().map(|byte| format!("{byte:02x}")).collect())
}
