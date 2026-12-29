//! `searchAudit`: reading the audit log.

use crate::audit::{self, Answer, Entry};
use crate::buffer::Buffer;
use crate::fields::{self, string};
use crate::http::Refusal;
use crate::json::{self, Object, Value};
use crate::router::State;
use crate::time;
use storage::{AuditEntry, AuditFilter, Outcome};

pub const FIELDS: &[&str] = &[
    "from",
    "to",
    "consumer_id",
    "operation",
    "outcome",
    "github_owner",
    "cluster",
    "kv_path",
    "token_fingerprint",
    "request_id",
    "limit",
    "cursor",
];

/// The schema `Operation`. No operation is `writeKv`, `deleteKv`, `historyKv` or `adminHistoryKv`:
/// records of older releases carry these names, so the filter takes them.
const OPERATIONS: &[&str] = &[
    "issueGithubToken",
    "revokeGithubToken",
    "issueKubeContext",
    "writeKv",
    "adminWriteKv",
    "readKv",
    "listKv",
    "historyKv",
    "deleteKv",
    "adminReadKv",
    "adminListKv",
    "adminHistoryKv",
    "adminDeleteKv",
    "createConsumer",
    "listConsumers",
    "revokeConsumer",
    "importGithubApp",
    "listGithubApps",
    "deleteGithubApp",
    "importCluster",
    "listClusters",
    "deleteCluster",
    "getCatalogue",
    "searchAudit",
    "beginRewrap",
    "commitRewrap",
    "initSeal",
    "submitShare",
    "seal",
];

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;

/// The records are read before the record of the search is written, so it is not among them.
pub fn search(state: &State, entry: &mut Entry, body: &Object) -> Result<Answer, Refusal> {
    let filter = filter(body)?;
    let limit = limit(body)?;
    let cursor = match string(body, "cursor")? {
        None => None,
        Some(text) => Some(text.parse::<u64>().map_err(|_| Refusal::bad_form("cursor"))?),
    };
    let page =
        state.audit.search(&filter, cursor, limit).map_err(|_| audit::unavailable())?;
    let written = entry.write()?;

    let mut out = Buffer::with_capacity(1024);
    out.push(b"{\"records\":[");
    for (at, record) in page.records.iter().enumerate() {
        if at > 0 {
            out.push(b",");
        }
        push_record(&mut out, record);
    }
    out.push(b"],\"next_cursor\":");
    push_string(&mut out, page.next_cursor.map(|id| id.to_string()).as_deref());
    out.push(b"}");
    Ok((written, out))
}

fn filter(body: &Object) -> Result<AuditFilter, Refusal> {
    let time = |name: &str| match string(body, name)? {
        None => Ok(None),
        Some(text) => time::parse(text).map(Some).ok_or_else(|| Refusal::bad_form(name)),
    };
    let text = |name: &str, good: fn(&str) -> bool| match string(body, name)? {
        None => Ok(None),
        Some(text) if good(text) => Ok(Some(text.to_owned())),
        Some(_) => Err(Refusal::bad_form(name)),
    };
    let any = |_: &str| true;
    Ok(AuditFilter {
        from_ms: time("from")?,
        // A time is shown to the second, so the whole of the last second is included.
        to_ms: time("to")?.map(|ms| ms + 999),
        consumer_id: text("consumer_id", fields::is_id)?,
        operation: text("operation", |name| OPERATIONS.contains(&name))?,
        outcome: match string(body, "outcome")? {
            None => None,
            Some("ok") => Some(Outcome::Ok),
            Some("refused") => Some(Outcome::Refused),
            Some("error") => Some(Outcome::Error),
            Some(_) => return Err(Refusal::bad_form("outcome")),
        },
        github_owner: text("github_owner", any)?,
        cluster: text("cluster", fields::is_name)?,
        kv_path: text("kv_path", fields::is_kv_path)?,
        token_fingerprint: text("token_fingerprint", any)?,
        request_id: text("request_id", any)?,
    })
}

fn limit(body: &Object) -> Result<usize, Refusal> {
    let text = match body.get("limit") {
        None => return Ok(DEFAULT_LIMIT),
        Some(Value::Number(text)) => text,
        Some(_) => return Err(Refusal::bad_form("limit")),
    };
    std::str::from_utf8(text.as_bytes())
        .ok()
        .and_then(|text| text.parse::<usize>().ok())
        .filter(|limit| *limit >= 1 && *limit <= MAX_LIMIT)
        .ok_or_else(|| Refusal::bad_form("limit"))
}

fn push_record(out: &mut Buffer, entry: &AuditEntry) {
    let record = &entry.record;
    out.push(format!("{{\"id\":{},\"time\":", entry.id).as_bytes());
    json::push_string(out, &time::format(record.time_ms));
    out.push(b",\"request_id\":");
    json::push_string(out, &record.request_id);
    out.push(b",\"consumer_id\":");
    push_string(out, record.consumer_id.as_deref());
    out.push(b",\"consumer_name\":");
    push_string(out, record.consumer_name.as_deref());
    out.push(b",\"client_address\":");
    json::push_string(out, &record.client_address);
    out.push(b",\"operation\":");
    json::push_string(out, &record.operation);
    out.push(b",\"reason\":");
    push_string(out, record.reason.as_deref());
    out.push(b",\"outcome\":");
    json::push_string(
        out,
        match record.outcome {
            Outcome::Ok => "ok",
            Outcome::Refused => "refused",
            Outcome::Error => "error",
        },
    );
    out.push(b",\"error_code\":");
    push_string(out, record.error_code.as_deref());
    out.push(b",\"github_app\":");
    push_string(out, record.github_app.as_deref());
    out.push(b",\"github_owner\":");
    push_string(out, record.github_owner.as_deref());
    out.push(b",\"github_repositories\":");
    match &record.github_repositories {
        None => out.push(b"null"),
        Some(names) => {
            out.push(b"[");
            for (at, name) in names.iter().enumerate() {
                if at > 0 {
                    out.push(b",");
                }
                json::push_string(out, name);
            }
            out.push(b"]");
        }
    }
    out.push(b",\"github_permissions\":");
    match &record.github_permissions {
        None => out.push(b"null"),
        Some(pairs) => {
            out.push(b"{");
            for (at, (name, level)) in pairs.iter().enumerate() {
                if at > 0 {
                    out.push(b",");
                }
                json::push_string(out, name);
                out.push(b":");
                json::push_string(out, level);
            }
            out.push(b"}");
        }
    }
    out.push(b",\"cluster\":");
    push_string(out, record.cluster.as_deref());
    out.push(b",\"namespace\":");
    push_string(out, record.namespace.as_deref());
    out.push(b",\"service_account\":");
    push_string(out, record.service_account.as_deref());
    out.push(b",\"kv_path\":");
    push_string(out, record.kv_path.as_deref());
    out.push(b",\"kv_keys\":");
    match &record.kv_keys {
        None => out.push(b"null"),
        Some(keys) => {
            out.push(b"[");
            for (at, key) in keys.iter().enumerate() {
                if at > 0 {
                    out.push(b",");
                }
                out.push(b"{\"key\":");
                json::push_string(out, key);
                out.push(b"}");
            }
            out.push(b"]");
        }
    }
    out.push(b",\"target_consumer_id\":");
    push_string(out, record.target_consumer_id.as_deref());
    out.push(b",\"expires_at\":");
    push_string(out, record.expires_ms.map(time::format).as_deref());
    out.push(b",\"token_fingerprint\":");
    push_string(out, record.token_fingerprint.as_deref());
    out.push(b"}");
}

fn push_string(out: &mut Buffer, text: Option<&str>) {
    match text {
        Some(text) => json::push_string(out, text),
        None => out.push(b"null"),
    }
}
