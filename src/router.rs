//! The route table of each listener, what the operations share and what a request gets.

use crate::audit::{Answer, Entry};
use crate::auth::{self, Caller, Denial, Role};
use crate::buffer::Buffer;
use crate::catalogue;
use crate::clusters;
use crate::consumers;
use crate::fields;
use crate::github;
use crate::http::{Cause, Refusal, Request, Response};
use crate::json::{self, Object, Value};
use crate::kv;
use crate::sealing;
use crate::search;
use crate::time::Clock;
use crate::version::Version;
use seal::Seal;
use std::sync::Arc;
use storage::{AuditStore, SecretStore};

/// What the operations work on.
pub struct State {
    pub seal: Seal,
    pub clock: Clock,
    pub secrets: Arc<dyn SecretStore>,
    pub audit: Arc<dyn AuditStore>,
    /// Of the next initialisation or rewrap.
    pub share_count: u32,
    pub share_threshold: u32,
    pub github: github::GitHub,
    pub kube: clusters::Limits,
    pub version: Version,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Healthz,
    Readyz,
    GetVersion,
    ListConsumers,
    CreateConsumer,
    RevokeConsumer,
    SearchAudit,
    GetSealStatus,
    InitSeal,
    SubmitShare,
    Seal,
    BeginRewrap,
    CommitRewrap,
    AdminWriteKv,
    ReadKv,
    ListKv,
    AdminReadKv,
    AdminListKv,
    AdminDeleteKv,
    ListGithubApps,
    ImportGithubApp,
    DeleteGithubApp,
    IssueGithubToken,
    RevokeGithubToken,
    ListClusters,
    ImportCluster,
    DeleteCluster,
    IssueKubeContext,
    GetCatalogue,
}

/// What an operation takes as its body.
enum Form {
    None,
    /// A JSON object with these members and a `reason`.
    Reason(&'static [&'static str]),
    /// A JSON object with these members only: it reads no secret, so it takes no reason.
    Filters(&'static [&'static str]),
}

impl Operation {
    /// The operationId of the contract.
    pub fn id(self) -> &'static str {
        match self {
            Operation::Healthz => "healthz",
            Operation::Readyz => "readyz",
            Operation::GetVersion => "getVersion",
            Operation::ListConsumers => "listConsumers",
            Operation::CreateConsumer => "createConsumer",
            Operation::RevokeConsumer => "revokeConsumer",
            Operation::SearchAudit => "searchAudit",
            Operation::GetSealStatus => "getSealStatus",
            Operation::InitSeal => "initSeal",
            Operation::SubmitShare => "submitShare",
            Operation::Seal => "seal",
            Operation::BeginRewrap => "beginRewrap",
            Operation::CommitRewrap => "commitRewrap",
            Operation::AdminWriteKv => "adminWriteKv",
            Operation::ReadKv => "readKv",
            Operation::ListKv => "listKv",
            Operation::AdminReadKv => "adminReadKv",
            Operation::AdminListKv => "adminListKv",
            Operation::AdminDeleteKv => "adminDeleteKv",
            Operation::ListGithubApps => "listGithubApps",
            Operation::ImportGithubApp => "importGithubApp",
            Operation::DeleteGithubApp => "deleteGithubApp",
            Operation::IssueGithubToken => "issueGithubToken",
            Operation::RevokeGithubToken => "revokeGithubToken",
            Operation::ListClusters => "listClusters",
            Operation::ImportCluster => "importCluster",
            Operation::DeleteCluster => "deleteCluster",
            Operation::IssueKubeContext => "issueKubeContext",
            Operation::GetCatalogue => "getCatalogue",
        }
    }

    fn form(self) -> Form {
        match self {
            Operation::Healthz
            | Operation::Readyz
            | Operation::GetVersion
            | Operation::ListConsumers
            | Operation::GetSealStatus
            | Operation::ListGithubApps => Form::None,
            Operation::InitSeal | Operation::Seal | Operation::BeginRewrap => {
                Form::Reason(&["reason"])
            }
            Operation::SubmitShare => Form::Reason(&["share", "reason"]),
            Operation::CommitRewrap => Form::Reason(&["shares", "reason"]),
            Operation::CreateConsumer => Form::Reason(&["name", "expires_at", "reason"]),
            Operation::RevokeConsumer => Form::Reason(&["id", "reason"]),
            Operation::SearchAudit => Form::Filters(search::FIELDS),
            Operation::AdminWriteKv => Form::Reason(kv::WRITE_FIELDS),
            Operation::ReadKv | Operation::AdminReadKv => Form::Reason(kv::READ_FIELDS),
            Operation::ListKv | Operation::AdminListKv => Form::Reason(kv::LIST_FIELDS),
            Operation::AdminDeleteKv => Form::Reason(kv::DELETE_FIELDS),
            Operation::ImportGithubApp => {
                Form::Reason(&["name", "app_id", "private_key", "reason"])
            }
            Operation::DeleteGithubApp => Form::Reason(&["name", "reason"]),
            Operation::IssueGithubToken => {
                Form::Reason(&["owner", "app", "repositories", "permissions", "reason"])
            }
            Operation::RevokeGithubToken => Form::Reason(&["token", "reason"]),
            Operation::ListClusters => Form::None,
            Operation::GetCatalogue => Form::None,
            Operation::ImportCluster => {
                Form::Reason(&["name", "kubeconfig", "allowed", "reason"])
            }
            Operation::DeleteCluster => Form::Reason(&["name", "reason"]),
            Operation::IssueKubeContext => Form::Reason(&[
                "cluster",
                "namespace",
                "service_account",
                "ttl_seconds",
                "reason",
            ]),
        }
    }

    /// Whether the operation answers on a sealed server.
    fn open_when_sealed(self) -> bool {
        matches!(
            self,
            Operation::Healthz
                | Operation::GetVersion
                | Operation::GetSealStatus
                | Operation::InitSeal
                | Operation::SubmitShare
        )
    }

    fn takes_token(self) -> bool {
        !matches!(
            self,
            Operation::Healthz
                | Operation::Readyz
                | Operation::GetVersion
                | Operation::GetSealStatus
                | Operation::InitSeal
                | Operation::SubmitShare
        )
    }
}

pub struct Route {
    path: &'static str,
    method: &'static str,
    operation: Operation,
}

/// The routes of a listener and whose tokens it takes.
#[derive(Clone, Copy)]
pub struct Api {
    role: Role,
    routes: &'static [Route],
}

impl Api {
    pub fn name(self) -> &'static str {
        match self.role {
            Role::Consumer => "consumer",
            Role::Admin => "admin",
        }
    }
}

const HEALTHZ: Route = Route { path: "/healthz", method: "GET", operation: Operation::Healthz };
const READYZ: Route = Route { path: "/readyz", method: "GET", operation: Operation::Readyz };
const VERSION: Route = Route { path: "/version", method: "GET", operation: Operation::GetVersion };
const LIST_CONSUMERS: Route =
    Route { path: "/v1/admin/consumers", method: "GET", operation: Operation::ListConsumers };
const CREATE_CONSUMER: Route =
    Route { path: "/v1/admin/consumers", method: "POST", operation: Operation::CreateConsumer };
const REVOKE_CONSUMER: Route = Route {
    path: "/v1/admin/consumers/revoke",
    method: "POST",
    operation: Operation::RevokeConsumer,
};
const SEARCH_AUDIT: Route =
    Route { path: "/v1/admin/audit/search", method: "POST", operation: Operation::SearchAudit };

const fn seal_route(path: &'static str, method: &'static str, operation: Operation) -> Route {
    Route { path, method, operation }
}

const SEAL_STATUS: Route = seal_route("/v1/seal/status", "GET", Operation::GetSealStatus);
const SEAL_INIT: Route = seal_route("/v1/seal/init", "POST", Operation::InitSeal);
const SEAL_SHARE: Route = seal_route("/v1/seal/share", "POST", Operation::SubmitShare);
const SEAL: Route = seal_route("/v1/seal/seal", "POST", Operation::Seal);
const BEGIN_REWRAP: Route = seal_route("/v1/admin/rewrap", "POST", Operation::BeginRewrap);
const COMMIT_REWRAP: Route =
    seal_route("/v1/admin/rewrap/commit", "POST", Operation::CommitRewrap);
const LIST_CLUSTERS: Route =
    Route { path: "/v1/admin/clusters", method: "GET", operation: Operation::ListClusters };
const IMPORT_CLUSTER: Route =
    Route { path: "/v1/admin/clusters", method: "POST", operation: Operation::ImportCluster };
const DELETE_CLUSTER: Route = Route {
    path: "/v1/admin/clusters/delete",
    method: "POST",
    operation: Operation::DeleteCluster,
};

const KUBE_CONTEXT: Route =
    Route { path: "/v1/kube/context", method: "POST", operation: Operation::IssueKubeContext };

const fn github_route(path: &'static str, method: &'static str, operation: Operation) -> Route {
    Route { path, method, operation }
}

const LIST_GITHUB_APPS: Route =
    github_route("/v1/admin/github-apps", "GET", Operation::ListGithubApps);
const IMPORT_GITHUB_APP: Route =
    github_route("/v1/admin/github-apps", "POST", Operation::ImportGithubApp);
const DELETE_GITHUB_APP: Route =
    github_route("/v1/admin/github-apps/delete", "POST", Operation::DeleteGithubApp);

const ISSUE_GITHUB_TOKEN: Route =
    github_route("/v1/github/token", "POST", Operation::IssueGithubToken);
const REVOKE_GITHUB_TOKEN: Route =
    github_route("/v1/github/token/revoke", "POST", Operation::RevokeGithubToken);

const fn kv_route(path: &'static str, operation: Operation) -> Route {
    Route { path, method: "POST", operation }
}

const ADMIN_WRITE_KV: Route = kv_route("/v1/admin/kv/write", Operation::AdminWriteKv);
const READ_KV: Route = kv_route("/v1/kv/read", Operation::ReadKv);
const LIST_KV: Route = kv_route("/v1/kv/list", Operation::ListKv);
const ADMIN_READ_KV: Route = kv_route("/v1/admin/kv/read", Operation::AdminReadKv);
const ADMIN_LIST_KV: Route = kv_route("/v1/admin/kv/list", Operation::AdminListKv);
const ADMIN_DELETE_KV: Route = kv_route("/v1/admin/kv/delete", Operation::AdminDeleteKv);

const CATALOGUE: Route =
    Route { path: "/v1/catalogue", method: "GET", operation: Operation::GetCatalogue };

/// A path that is not in the table of a listener does not exist on it.
pub const CONSUMER: Api = Api {
    role: Role::Consumer,
    routes: &[
        HEALTHZ,
        READYZ,
        VERSION,
        ISSUE_GITHUB_TOKEN,
        REVOKE_GITHUB_TOKEN,
        KUBE_CONTEXT,
        READ_KV,
        LIST_KV,
        CATALOGUE,
    ],
};
pub const ADMIN: Api = Api {
    role: Role::Admin,
    routes: &[
        HEALTHZ,
        READYZ,
        VERSION,
        LIST_CONSUMERS,
        CREATE_CONSUMER,
        REVOKE_CONSUMER,
        SEARCH_AUDIT,
        SEAL_STATUS,
        SEAL_INIT,
        SEAL_SHARE,
        SEAL,
        BEGIN_REWRAP,
        COMMIT_REWRAP,
        LIST_GITHUB_APPS,
        IMPORT_GITHUB_APP,
        DELETE_GITHUB_APP,
        LIST_CLUSTERS,
        IMPORT_CLUSTER,
        DELETE_CLUSTER,
        ADMIN_WRITE_KV,
        ADMIN_READ_KV,
        ADMIN_LIST_KV,
        ADMIN_DELETE_KV,
    ],
};

/// What the line of a request says beyond its answer.
#[derive(Default)]
pub struct Note {
    /// Set once the path and the method name an operation.
    pub operation: Option<&'static str>,
    /// The name of the consumer; an admin token has none.
    pub caller: Option<String>,
    pub health: bool,
    /// Of a request that an upstream failed.
    pub cause: Option<Cause>,
}

/// The order of the refusals: 404, 503 sealed, 405, 401, then the body.
pub fn route(api: Api, request: &Request, state: &State) -> (Response, Note) {
    let mut note = Note::default();
    let response = match answer(api, request, state, &mut note) {
        Ok(body) => Response::json(200, body),
        Err(refusal) => {
            note.cause = refusal.cause;
            Response::refusal(refusal, &request.request_id)
        }
    };
    (response, note)
}

fn answer(api: Api, request: &Request, state: &State, note: &mut Note) -> Result<Buffer, Refusal> {
    let here = || api.routes.iter().filter(|route| route.path == request.path);
    let Some(first) = here().next() else {
        return Err(Refusal::of_status(404));
    };
    let route = here().find(|route| route.method == request.method);
    note.operation = route.map(|route| route.operation.id());
    note.health = matches!(first.operation, Operation::Healthz | Operation::Readyz);
    // While the server is sealed only the health check and the way out of that state answer,
    // whatever else is asked.
    if !first.operation.open_when_sealed() && !sealing::unsealed(state) {
        return Err(Refusal::of_status(503));
    }
    let Some(route) = route else {
        let methods: Vec<&str> = here().map(|route| route.method).collect();
        return Err(Refusal::of_status(405).allow(methods.join(", ")));
    };
    // The health checks, the version and the seal status take no token and leave no record.
    match route.operation {
        Operation::Healthz => return Ok(Buffer::from_slice(b"{\"status\":\"ok\"}")),
        Operation::Readyz => return Ok(Buffer::from_slice(b"{\"status\":\"ready\"}")),
        Operation::GetVersion => return Ok(state.version.body()),
        Operation::GetSealStatus => return sealing::status(state),
        _ => {}
    }
    // Initialisation and the shares take no token and are recorded without a caller.
    let caller = if route.operation.takes_token() {
        let authorization = request.authorization.as_ref().map(|value| value.as_bytes());
        let now = state.clock.now_ms();
        let caller = auth::authenticate(&*state.secrets, api.role, authorization, now).map_err(
            |denial| match denial {
                Denial::Unauthorized => Refusal::of_status(401),
                Denial::Internal => Refusal::internal(),
            },
        )?;
        Some(caller)
    } else {
        None
    };
    if let Some(Caller::Consumer { name, .. }) = &caller {
        note.caller = Some(name.clone());
    }

    // From here on no answer leaves without a record: `run` gives a body only together with the
    // proof that it is written, and every refusal is written here.
    let mut entry = Entry::new(
        &*state.audit,
        state.clock.now_ms(),
        &request.request_id,
        request.client,
        route.operation.id(),
        caller.as_ref(),
    );
    match run(route.operation, state, &mut entry, request.body.as_bytes()) {
        Ok((_written, body)) => Ok(body),
        Err(refusal) => {
            entry.refused(&refusal)?;
            Err(refusal)
        }
    }
}

/// The body as its operation takes it. A good reason goes into the record even when something
/// else is refused.
fn body_of(form: Form, entry: &mut Entry, body: &[u8]) -> Result<Option<Object>, Refusal> {
    let (known, with_reason) = match form {
        Form::None => return Ok(None),
        Form::Reason(known) => (known, true),
        Form::Filters(known) => (known, false),
    };
    let Some(Value::Object(object)) = json::parse(body) else {
        return Err(Refusal::bad_request("Send one JSON object as the body."));
    };
    if with_reason {
        if let Ok(reason) = fields::reason(&object) {
            entry.record.reason = Some(reason.to_owned());
        }
    }
    fields::only(&object, known)?;
    if with_reason {
        fields::reason(&object)?;
    }
    Ok(Some(object))
}

/// No operation reads the caller yet: an admin operation is the same for every admin token.
fn run(
    operation: Operation,
    state: &State,
    entry: &mut Entry,
    body: &[u8],
) -> Result<Answer, Refusal> {
    let body = body_of(operation.form(), entry, body)?;
    match (operation, body.as_ref()) {
        (Operation::ListConsumers, _) => consumers::list(state, entry),
        (Operation::CreateConsumer, Some(body)) => consumers::create(state, entry, body),
        (Operation::RevokeConsumer, Some(body)) => consumers::revoke(state, entry, body),
        (Operation::SearchAudit, Some(body)) => search::search(state, entry, body),
        (Operation::InitSeal, _) => sealing::init(state, entry),
        (Operation::SubmitShare, Some(body)) => sealing::submit(state, entry, body),
        (Operation::Seal, _) => sealing::close(state, entry),
        (Operation::BeginRewrap, _) => sealing::begin_rewrap(state, entry),
        (Operation::CommitRewrap, Some(body)) => sealing::commit_rewrap(state, entry, body),
        (Operation::AdminWriteKv, Some(body)) => kv::write(state, entry, body),
        (Operation::ReadKv | Operation::AdminReadKv, Some(body)) => kv::read(state, entry, body),
        (Operation::ListKv | Operation::AdminListKv, Some(body)) => kv::list(state, entry, body),
        (Operation::AdminDeleteKv, Some(body)) => kv::delete(state, entry, body),
        (Operation::ListGithubApps, _) => github::list(state, entry),
        (Operation::ImportGithubApp, Some(body)) => github::import(state, entry, body),
        (Operation::DeleteGithubApp, Some(body)) => github::delete(state, entry, body),
        (Operation::IssueGithubToken, Some(body)) => github::issue(state, entry, body),
        (Operation::RevokeGithubToken, Some(body)) => github::revoke(state, entry, body),
        (Operation::ListClusters, _) => clusters::list(state, entry),
        (Operation::ImportCluster, Some(body)) => clusters::import(state, entry, body),
        (Operation::DeleteCluster, Some(body)) => clusters::delete(state, entry, body),
        (Operation::IssueKubeContext, Some(body)) => clusters::context(state, entry, body),
        (Operation::GetCatalogue, _) => catalogue::get(state, entry),
        _ => Err(Refusal::internal()),
    }
}

#[cfg(test)]
mod tests;
