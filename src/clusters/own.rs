//! The pair of exodes' own, which an import without `allowed` makes in the cluster: a
//! ServiceAccount bound to `cluster-admin`. Each object is created when it is absent, and one that
//! is there already is taken as it is.

use super::token_request::{self, Failure};
use kubeconfig::Master;
use std::time::Duration;
use storage::Pair;

const NAMESPACE: &str = "exodes";
/// The ServiceAccount, and the ClusterRoleBinding of it.
const ACCOUNT: &str = "exodes-agent";

pub fn pair() -> Pair {
    Pair { namespace: NAMESPACE.to_owned(), service_account: ACCOUNT.to_owned() }
}

/// The first object that could not be created, and why.
pub fn create(master: &Master, timeout: Duration) -> Result<(), (String, Failure)> {
    let objects = [
        (
            format!("namespace \"{NAMESPACE}\""),
            "/api/v1/namespaces".to_owned(),
            format!(
                "{{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\
                 \"metadata\":{{\"name\":\"{NAMESPACE}\"}}}}"
            ),
        ),
        (
            format!("ServiceAccount \"{ACCOUNT}\""),
            format!("/api/v1/namespaces/{NAMESPACE}/serviceaccounts"),
            format!(
                "{{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\
                 \"metadata\":{{\"name\":\"{ACCOUNT}\"}}}}"
            ),
        ),
        (
            format!("ClusterRoleBinding \"{ACCOUNT}\""),
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings".to_owned(),
            format!(
                "{{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRoleBinding\",\
                 \"metadata\":{{\"name\":\"{ACCOUNT}\"}},\"roleRef\":{{\"apiGroup\":\
                 \"rbac.authorization.k8s.io\",\"kind\":\"ClusterRole\",\"name\":\"cluster-admin\"}},\
                 \"subjects\":[{{\"kind\":\"ServiceAccount\",\"name\":\"{ACCOUNT}\",\
                 \"namespace\":\"{NAMESPACE}\"}}]}}"
            ),
        ),
    ];
    for (object, path, body) in objects {
        let status = token_request::post(master, &path, &body, timeout)
            .map(|answer| answer.status);
        match status {
            // 409: it is there already.
            Ok(200 | 201 | 409) => {}
            Ok(status) => return Err((object, Failure::Status(status))),
            Err(failure) => return Err((object, failure)),
        }
    }
    Ok(())
}
