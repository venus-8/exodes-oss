# exodes

A server that issues secrets to AI models with no person in the loop.

**Status: research preview.** The upstream Rattle toolchain describes itself as a research preview. This project has not been security audited and is not for production use. The server can be initialised, unsealed with key shares, sealed and moved to a new key; the operator can make and revoke consumers, read the audit log, store GitHub Apps and import Kubernetes clusters; the operator can write, read, list and delete the values of the key-value store and a consumer can read and list them; a consumer can see what can be requested, get and revoke GitHub installation tokens and get a short Kubernetes context.

## Why

An AI agent that works on its own needs secrets: a token to push to a repository, access to a cluster, a database password. A person who unlocks a vault, approves a request or pastes a token stops the work, and a long-lived master credential left next to the agent gives it everything for good. exodes lets agents that run unattended get what they need, with no person involved in a request.

- **Short credentials instead of master ones.** The GitHub App key and the cluster credential stay on the server: an agent gets an installation token, narrowed when it asks, or a kubeconfig with a short ServiceAccount token. Values of the key-value store are given as stored.
- **The operator writes, agents read.** A consumer token cannot add, change or delete a stored secret.
- **No record, no secret.** A secret is recorded, with the consumer and the reason it gave, before it leaves.
- **Sealed after every start.** Stored secrets are encrypted with the server's public key; the private key is given as Shamir shares and held in memory only.

What it is not: a vault for people (no UI), a drop-in replacement for HashiCorp Vault or Infisical (none of their APIs), or an audited product. Know this before you use it:

- **No access rules per consumer.** Any consumer token can read every stored value, and can request tokens from every imported GitHub App and every allowed cluster pair. The control is the audit log.
- **Database rows are not authenticated.** Whoever can write to the database file can get the secrets of an unsealed server. Reading the file alone gives none.

## Set it up through your agent

exodes is made for agents, and an agent can set it up too. Give your agent this repository and tell it:

```text
Set up exodes from this repository by its README.md: the Rattle toolchain at the pinned commit, then build, test and start the server, with its two databases in a directory I name. Do not call /v1/seal/init or /v1/seal/share and do not ask me for the shares or the admin token: I do those steps myself. Give me the commands for them.
```

These steps stay with a person:

- **Initialise and unseal.** Keep the shares and the admin token where no agent reads them, and submit the threshold of shares after every start ([how](#initialise-unseal-and-use-the-key-value-store)).
- **Bring the master credentials.** Create the GitHub App and its private key, get a kubeconfig for each cluster, and import them with the admin token ([API](openapi.yaml)).
- **Give each agent its consumer token.**

## What works now

There are two listeners, each on a port of its own: the consumer API, by default `[::]:8443` (every interface, IPv6 and, where the system allows it, IPv4), and the admin API, by default `localhost:8444` (IPv4 and IPv6 loopback when available; at least one family must bind). If the default consumer wildcard cannot bind IPv6 because that family is unavailable, it falls back to `0.0.0.0` on the same port. An explicit IP address stays literal; `EXODES_ADMIN_LISTEN` can open the admin API wider. Both answer `GET /healthz` with 200, and `GET /readyz` with 200 on an unsealed server and 503, code `sealed`, on a sealed one. Both also answer `GET /version`, sealed or not and without a token, with the `version`, `commit` and `build_time` of the image, as `/app/version.txt` holds them; a program built outside the image says `unknown`. The consumer API also has `GET /v1/catalogue`, the three reading key-value operations under `/v1/kv/`, the two paths of the GitHub tokens and `POST /v1/kube/context`. The admin API has five key-value operations under `/v1/admin/kv/`, and the operator's operations listed below.

**Seal** (admin API). A server is sealed after every start.

| Request | Token | What it does |
|---|---|---|
| `GET /v1/seal/status` | none | says whether the server is initialised and sealed, and how many shares are in |
| `POST /v1/seal/init` | none | once: makes the key pair and answers with the shares and the first admin token, this once |
| `POST /v1/seal/share` | none | takes one share; at the threshold the server unseals |
| `POST /v1/seal/seal` | admin | wipes the private key from memory |
| `POST /v1/admin/rewrap` | admin | makes a new key pair and answers with its shares; nothing stored changes |
| `POST /v1/admin/rewrap/commit` | admin | with the threshold of new shares, moves the stored data keys to the new key; the old shares stop working |

A share carries no checksum and no signature: a wrong one shows only when the key that the shares give does not fit the stored public key. X25519 ignores some bits of a private key, so a share altered in a way that changes only those bits of the rebuilt key is accepted: the key is the same key.

**Consumers and audit** (admin API, unsealed server):

| Request | What it does |
|---|---|
| `GET /v1/admin/consumers` | lists the consumers, revoked and expired ones included, never a token |
| `POST /v1/admin/consumers` | creates a consumer and answers with its token, this once |
| `POST /v1/admin/consumers/revoke` | revokes a consumer's token from the next request on |
| `POST /v1/admin/audit/search` | answers with the audit records that match the filters, newest first |

**GitHub Apps** (admin API, unsealed server):

| Request | What it does |
|---|---|
| `GET /v1/admin/github-apps` | lists the Apps in import order, never a key |
| `POST /v1/admin/github-apps` | asks GitHub whether the key is that of the `app_id` and stores it encrypted |
| `POST /v1/admin/github-apps/delete` | removes an App and its cached tokens |

**GitHub tokens** (consumer API, unsealed server):

| Request | What it does |
|---|---|
| `POST /v1/github/token` | answers with an installation token for an owner, narrowed to `repositories` and `permissions` when given, from the named App or the first imported one that is installed there |
| `POST /v1/github/token/revoke` | revokes the given token at GitHub |

A narrowed request gets that or nothing: what GitHub refuses is 422 `permission_refused`, and an answer of GitHub that is wider or narrower than asked is revoked and not passed on. So is a token whose `expires_at` is not in the future. An installation that GitHub names for another account than `owner` (letter case aside) gets no token: 503 `upstream_error`. A token leaves only after its record. The same consumer asking again, after an answer, for the same App, owner, repositories and permissions gets the same token while it lives at least `EXODES_GITHUB_MIN_REMAINING_SECONDS`, while identical requests made at the same time may each get a new one; tokens are cached in memory only and dropped when the server is sealed, their App is deleted or they are revoked. A revocation waits for a request that is giving the same token out at that moment, so no answer made after it holds that token. Each request for a token asks GitHub for the installation of each App it tries, a cached token too. Any consumer may revoke any token it holds.

A token is given out only while the server is unsealed and its App is still there: a seal or a deletion that happens while GitHub is asked ends in a refusal; no new token is asked for after it, and one that GitHub was already making is revoked, as is one whose record cannot be written or that is wider or narrower than asked. **Limits:** when that revocation fails, nothing reports it, and the token lives until its end, an hour at most. The same holds for a token whose answer never arrives or is too long: an answer of GitHub is read up to 256 KiB, plus 8 KiB for each repository named in the request, and a longer one is 503 `upstream_error`.

**Kubernetes** (unsealed server):

| Request | Listener, token | What it does |
|---|---|---|
| `GET /v1/admin/clusters` | admin | lists the clusters with their server address and allowed pairs, never a credential |
| `POST /v1/admin/clusters` | admin | imports a kubeconfig, with the allowed namespace and ServiceAccount pairs or without them |
| `POST /v1/admin/clusters/delete` | admin | removes a cluster and its credential; tokens already given out stay valid until they expire |
| `POST /v1/kube/context` | consumer | answers with a kubeconfig that holds a short token of an allowed pair; a cluster with one allowed pair needs no `namespace` and `service_account` |

An import needs a `name`, a `kubeconfig` and a `reason`. Without `allowed`, the server creates in the cluster, each only if absent, the namespace `exodes`, the ServiceAccount `exodes-agent` in it and the ClusterRoleBinding `exodes-agent` of that ServiceAccount to `cluster-admin`, and allows that pair: **every consumer can then get a token with full rights on the cluster.** The credential needs the right to create all three; when the cluster refuses one, the import is refused and names it. The record of such an import is written before the cluster is changed. **Limits:** an object of that name that is there already is taken as it is, whatever it grants; a failed import and `POST /v1/admin/clusters/delete` leave the created objects in the cluster; the import makes four calls to the API server, which on a slow cluster can together outlast `EXODES_REQUEST_TIMEOUT_SECONDS`, so that the client gets no answer (list the clusters to see what came of it).

A cluster can lose that namespace or ServiceAccount later. When a request for a context for such a cluster is answered 404 by the API server, the server creates the three objects again, as the import does, and asks for the token once more. It does so only for a cluster whose one allowed pair is `exodes`/`exodes-agent`, which includes one where `allowed` named exactly that pair; a pair named beside another, and every other pair, is never created. `EXODES_KUBE_RECREATE=off` (`on` by default) switches this off: the 404 is then answered 503 `upstream_error`, its line on standard output says `kubernetes`, `status` and 404, and the cluster is not changed. An import without `allowed` creates the objects either way. The record is written before the cluster is changed, so such a request that succeeds leaves two records with one request id, and the last one holds. **Limits:** a namespace that is still terminating takes no new object, so the request is 503 `upstream_error` until the cluster has removed it; a lost ClusterRoleBinding alone is not noticed, since the token is still given; such a request makes five calls to the API server, which on a slow cluster can together outlast `EXODES_REQUEST_TIMEOUT_SECONDS`.

The imported kubeconfig has one context, with a token or a client certificate and the CA inline; a certificate field holds `CERTIFICATE` blocks and blank lines only, so a file with comment lines or a key beside the certificate is refused. What else it may not hold is refused with the rule that it breaks. The import asks the API server for one token of the first allowed pair and stores nothing when that fails; the other pairs are not tried. The credential there needs the right to create `serviceaccounts/token` for the allowed pairs, which have to exist when `allowed` names them. The server address, the CA, the credential and the allowed pairs are stored as one encrypted value, and only that copy is used: a change of the readable columns of the database changes the listing and nothing else. A call to an API server trusts the CA of its kubeconfig only and follows no redirect.

A server sealed, or a cluster deleted, while the API server is being asked gives no context. A context lives at least 600 seconds and cannot be revoked. `expires_at` is what the cluster said, and the API server may take the token for a short while after it. The token is created in the cluster before its audit record is written, so a token whose record fails exists there until it expires, though nobody got it; the same holds for the token of an import. When a request for a context is refused after the cluster's answer gave the token (a seal, a removal, an unusable token or expiry, a record that failed), the record of the refusal holds its fingerprint, and its expiry when that can be read. **Limits:** while the audit log takes no record, none names the token. Nor does one when the answer never arrives, is cut off, is longer than 64 KiB or has no token that can be read, although the cluster may have made one.

**Key-value store** (unsealed server). A path such as `example/shop` holds keys such as `db_user` and `db_password`, each with one string value: a write replaces it, and no request returns a value that is not the current one. Every request is a POST with a `reason`. **The operator writes and deletes; a consumer reads.** The consumer API takes a consumer token and the admin API the admin token; where both have a request, its body, answer and rules are the same, over one store:

| Consumer API | Admin API | What it does |
|---|---|---|
| none | `POST /v1/admin/kv/write` | adds or replaces the values of the keys named in `data`; **the other keys of the path stay** |
| `POST /v1/kv/read` | `POST /v1/admin/kv/read` | answers with every key of a path, or with one `key` |
| `POST /v1/kv/list` | `POST /v1/admin/kv/list` | lists paths with their key names and metadata, never a value |
| none | `POST /v1/admin/kv/delete` | removes one `key`, or without it every key of the path, for good |

Values are stored encrypted with the server's public key. **A delete is final and cannot be undone:** afterwards every request answers as for a key that never existed. A wrong write is corrected by writing again. The encrypted bytes of a replaced or deleted value may stay in the database files until they are overwritten or the server starts again, which rebuilds the file; no API call returns them. A value that was read cannot be taken back.

**Limit:** the number of keys of one path is not bounded; a read without `key` and a list grow with it, and a path of thousands of keys slows the server.

An audit record names the keys in `kv_keys`. The admin calls are the operations `adminWriteKv`, `adminReadKv`, `adminListKv` and `adminDeleteKv`, with null `consumer_id` and `consumer_name`; who wrote a value, and why, is in these records.

**Upgrading from 0.2.6 or earlier drops the stored key-value values**: they were one value per path and are not converted. GitHub Apps, clusters, consumers and audit records stay.

**Upgrading from 0.2.7, 0.2.8 or 0.2.9 keeps the current value of each key and removes the older versions from the database file for good**, at the first start; a copy of the file made before still holds them. `EXODES_KV_VERSIONS_KEPT` is no setting any more: a server that is given it does not start.

**Catalogue** (consumer API, unsealed server):

| Request | What it does |
|---|---|
| `GET /v1/catalogue` | answers with the GitHub Apps and the accounts each is installed on, the clusters with their allowed pairs and the Kubernetes lifetime bounds; it holds no secret and takes no `reason` |

The request leaves an audit record. `app_id` and the allowed pairs are those inside the encrypted values, and a value that cannot be opened fails the whole request. GitHub is asked for the accounts on every request; suspended installations are left out. An App whose accounts GitHub does not give (a refusal, a broken answer, more than 20 pages of 100 installations) has `owners: []` and `owners_known: false`, and the rest is answered. When GitHub is not reached or does not answer in time, the Apps that follow are not asked.

**Limits with many Apps:** they are asked one after another, and no call starts once `EXODES_UPSTREAM_TIMEOUT_SECONDS` have passed since the asking began, so GitHub is waited for at most twice that long (20 seconds by default, within the 30 of `EXODES_REQUEST_TIMEOUT_SECONDS`). The Apps that are left, the last ones in import order, are `owners_known: false`, on every request for as long as GitHub takes that long for the ones before them. With settings where twice the first is not below the second, a client can be left without an answer.

An error answer is JSON with `code`, `message` and `request_id`, as `openapi.yaml` describes; every answer has the request id in `X-Request-Id`. `openapi.yaml` is the contract of the API.

**Audit log.** No record, no secret and no change: an operation whose record cannot be written is refused with 503 `audit_unavailable`, sealing included. The operations of these tables leave a record, a refused one too, once the token is accepted or where none is taken; the seal status leaves none. An operation that changes something writes the record first, and a failed change adds a second record with the same request id, which is the one that holds. Submitting a share is the exception: the share is taken first, and its record follows to say what came of it; when that record cannot be written, a server that the request found sealed is left sealed, and the shares submitted so far are dropped. No record holds a token, a share, a credential or a value of the key-value store; a record of an issued or revoked token holds its fingerprint. `openapi.yaml` describes the fields.

**Standard output** gets one JSON object per line: the program's own messages, and for each request its time, level, request id, listener, client address, operation, status, error code, consumer name and duration. A request that ends as 503 `upstream_error` also says in `upstream` which one failed (`kubernetes` or `github`), in `upstream_failure` how (`status`: it answered with an HTTP status that was not the expected one; `not_sent`: no request could be made of the address or the credential; `tls`; `timed_out`; `unreachable`; `bad_answer`: an answer that cannot be read or is not what was asked for) and in `upstream_status` that HTTP status, for `status` only; on every other line of a request the three are null. Nothing else that the upstream sent is in them. Never a header, a body, a reason, a query or a path. Health checks are written at the level `debug` only, except one answered 503, which is written like any other 503, at the level `error`: a probe that asks a sealed server for `/readyz` leaves a line each time. A line that cannot be written is dropped and the request is answered all the same.

**Key.** The private key exists only in the memory of an unsealed process, in a locked heap; the process turns core dumps off and makes itself not dumpable, and refuses to start when it cannot. The database holds the public key only. Root on the host can still read the memory of the process.

**Limits.** `init` and `share` take no token: whoever reaches the admin listener first initialises a new server, and whoever reaches it later can spoil the shares submitted so far and fill the audit log with records. Keep that listener reachable by the operator only: the default address keeps other machines out, not the other users and processes of this one. The audit record of an import names the first allowed pair only; `GET /v1/admin/clusters` shows all of them.

**Tokens.** `Authorization: Bearer <token>`. A token is `exo_c_` (consumer) or `exo_a_` (admin) and 32 random bytes in hex; the server stores the SHA-256 of it. A missing, malformed, unknown, revoked or expired token and a token of the other listener all get 401 `unauthorized`. The first admin token comes from initialisation; it does not expire.

**Bodies** are one JSON object; duplicate and unknown fields and wrong types are refused. The token, the request body, the values read from it and the answer are kept in buffers that are wiped when dropped. The TLS library is told to wipe its own copy of what it decrypts once the program has read it; nothing else in its memory is covered by this.

**TLS.** Version 1.3 only, with the key exchange groups `secp384r1` (the default), `X25519MLKEM768`, `X25519` and `secp256r1`, no others. A client that offers `secp384r1` gets it, also when its key share was for another group, which costs a second round trip. A client without it gets `X25519MLKEM768` if it offers that, else `X25519` or `secp256r1`. No client certificates, session tickets or early data. Without `EXODES_TLS_CERT_FILE` and `EXODES_TLS_KEY_FILE` the server makes an ECDSA P-384 key and a self-signed certificate (`CN=exodes`, for `localhost`, `127.0.0.1` and `::1`, valid ten years) at every start, keeps both in memory only and says so on standard output. That protects the channel; no client can know the server by such a certificate. A reverse proxy in front reaches the listener over HTTPS, and an own certificate is given with the two variables. One of the two without the other refuses the start, and so does a key that does not match the certificate.

**Requests.** One request per connection, HTTP/1.1. A body needs `Content-Length`; `Transfer-Encoding`, a repeated `Content-Length` or `Authorization`, a bare CR or LF and a space before a header's colon are refused with 400. A request head over its limit is 431, a body over its limit 413, a request that does not arrive in time 408. A connection over the limit of its listener is closed before the TLS handshake, without an answer. `EXODES_MAX_CONNECTIONS` counts for each listener alone and is not compared with the limit of open file descriptors of the process: with a value near that limit, connections to the consumer listener can keep the admin listener from accepting, so that the operator cannot seal.

**Stop.** SIGTERM and SIGINT stop accepting, give the open requests at most 10 seconds and end the program with status 0. With a request still open the program ends about ten seconds after the signal, so the stop timeout of a container has to be longer than that.

**Check of the upstreams.** Every `EXODES_UPSTREAM_CHECK_INTERVAL_SECONDS` (300 by default, counted from the end of the check before; 0 switches it off) the server checks what it issues from and writes a line about each to standard output: for each allowed pair of each stored cluster a GET of the ServiceAccount with the stored credential, and for each stored GitHub App `GET /app` with its key. It issues no token, creates and repairs nothing and leaves no audit record. The first check runs at start, on a sealed server at the unseal. A sealed server checks nothing and writes a `skipped` line, at start and after each interval.

```json
{"time":"…","level":"info","check":"cluster","name":"prod","namespace":"apps","service_account":"reader","result":"ok","status":200,"duration_ms":12}
{"time":"…","level":"error","check":"cluster","name":"prod","namespace":"apps","service_account":"reader","result":"status","status":404,"duration_ms":9}
{"time":"…","level":"error","check":"github_app","name":"main","result":"unreachable","status":null,"duration_ms":3}
{"time":"…","level":"warn","check":"round","result":"skipped","cause":"sealed"}
```

`result` is `ok`, `status` (answered with another status than 200, which `status` holds), `not_sent` (no request could be made of what is stored), `tls`, `timed_out`, `unreachable` or `bad_answer`. A cluster whose stored value cannot be opened gets one line with `null` for the pair. Nothing the upstream answered is in a line. **Limits:** the GET proves the credential and that the ServiceAccount is there, not that the credential may create its token; a credential that may create tokens and may not read ServiceAccounts is reported with 403. A GitHub App is asked about its key only, not about its installations. The calls are made one after another, each limited by `EXODES_UPSTREAM_TIMEOUT_SECONDS`, so upstreams that do not answer delay the lines of the ones after them.

**Settings** come only from environment variables; [`settings/env.md`](settings/env.md) lists them. All are read and checked at start, and an unknown `EXODES_` name, a bad value or one TLS file without the other refuses it with a line that names the variable. These have an effect:

- `EXODES_TLS_CERT_FILE`, `EXODES_TLS_KEY_FILE` (both or neither; neither means a generated certificate)
- `EXODES_CONSUMER_LISTEN`, `EXODES_ADMIN_LISTEN`
- `EXODES_MAX_HEADER_BYTES`, `EXODES_MAX_BODY_BYTES`, `EXODES_MAX_CONNECTIONS`, `EXODES_REQUEST_TIMEOUT_SECONDS`
- `EXODES_SECRETS_DB_FILE`, `EXODES_AUDIT_DB_FILE` (SQLite files, created when missing; their directory is not)
- `EXODES_LOG_LEVEL`
- `EXODES_SHARE_COUNT`, `EXODES_SHARE_THRESHOLD` (of the next initialisation or rewrap)
- `EXODES_GITHUB_API_URL`, `EXODES_GITHUB_MIN_REMAINING_SECONDS`, `EXODES_UPSTREAM_TIMEOUT_SECONDS` (the time limit of one call to GitHub or to an API server of a cluster)
- `EXODES_KUBE_TOKEN_DEFAULT_SECONDS`, `EXODES_KUBE_TOKEN_MAX_SECONDS`, `EXODES_KUBE_RECREATE`
- `EXODES_UPSTREAM_CHECK_INTERVAL_SECONDS`

The program writes the bound addresses to standard output.

## Language and platform

It is written in [Rattle](https://github.com/anthropics/rattle), a Rust-like verified language. Rattle targets linux/amd64 only, so the server runs there only. The code is not formally verified: every target is built with `proved = False`.

## Build and test

You need:

- linux/amd64 with a C toolchain;
- the development files of OpenSSL 3.5 or later, of SQLite and of libcurl;
- Bazel 9.4.0, the version in `.bazelversion`;
- a checkout of Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Follow the [compiler build instructions at that commit](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source) to produce `rattle/build/rattle`.

From the exodes source root, link the `rattle/` directory of that checkout:

```sh
ln -sfn /path/to/rattle-checkout/rattle rattle
```

Then build and test:

```sh
bazel build //:exodes
bazel test --build_tests_only //...
```

To check the environment schema and its generated files, install CUE and Bun and run:

```sh
cue vet settings/exodes.cue
bun settings/generate.ts --check
bun test ./settings
```

To run it for a test, start the server without a certificate:

```sh
EXODES_SECRETS_DB_FILE=/tmp/exodes-test-secrets.db EXODES_AUDIT_DB_FILE=/tmp/exodes-test-audit.db \
  bazel-bin/exodes
```

The consumer API then listens on every interface and the admin API on both loopback families when available.

From another terminal (`-k` because the generated certificate cannot be verified):

```sh
curl -gk 'https://[::1]:8443/healthz'
curl -k 'https://127.0.0.1:8444/readyz'
curl -gk 'https://[::1]:8444/readyz'
```

## Initialise, unseal, and use the key-value store

Use Bash with `jq` installed. Turn off shell tracing with `set +x` before starting. The one-time initialisation response, shares, and tokens stay in shell variables; credentials are passed through file descriptors, not command arguments. Keep the shares and tokens secure: without the threshold number of shares, stored values cannot be recovered. The admin token does not expire. After each server restart, submit the threshold number of different shares again.

Set the URL of the admin API, then initialise once:

```sh
A='https://[::1]:8444'
INIT_JSON=$(curl -gk --silent --show-error --fail \
  --header 'Content-Type: application/json' \
  --data-binary '{"reason":"Initialise this test server."}' "$A/v1/seal/init")
IFS= read -r ADMIN_TOKEN < <(printf '%s' "$INIT_JSON" | jq -r '.admin_token')
mapfile -t SHARES < <(printf '%s' "$INIT_JSON" | jq -r '.shares[]')
```

Load the returned shares and submit the first three (the defaults are five shares and a threshold of three):

```sh
for SHARE in "${SHARES[@]:0:3}"; do
  curl -gk --silent --show-error --fail \
    --header 'Content-Type: application/json' \
    --data-binary @<(jq -n --arg reason 'Unseal the test server.' \
      --rawfile share <(printf '%s' "$SHARE") '{share:$share,reason:$reason}') \
    "$A/v1/seal/share" | jq .
done
```

Create a consumer using the admin token. Read the one-time consumer token into a shell variable without printing it:

```sh
CONSUMER_JSON=$(curl -gk --silent --show-error --fail \
  --header 'Content-Type: application/json' \
  --header @<(printf 'Authorization: Bearer %s\n' "$ADMIN_TOKEN") \
  --data-binary '{"name":"example-agent","reason":"Create a consumer for the KV example."}' \
  "$A/v1/admin/consumers")
IFS= read -r CONSUMER_TOKEN < <(printf '%s' "$CONSUMER_JSON" | jq -r '.token')
```

The consumer listener defaults to port 8443. With the admin token, write two keys under one path and change one of them; with the consumer token, read both back. `reason` is mandatory and is stored in the audit log. The path, keys and values are sent in the JSON body, not in the URL. Values read from the store cannot be taken back.

```sh
K='https://[::1]:8443'
DB_PASSWORD='example-not-a-secret'
NEW_DB_PASSWORD='example-new-not-a-secret'
kv() { # $1: token; $2: URL of the operation; the body comes on standard input
  curl -gk --silent --show-error --fail \
    --header 'Content-Type: application/json' \
    --header @<(printf 'Authorization: Bearer %s\n' "$1") \
    --data-binary @- "$2"
}
jq -n --rawfile password <(printf '%s' "$DB_PASSWORD") \
  '{path:"example/shop",data:{db_user:"shop",db_password:$password},reason:"Store the database login of the example shop."}' \
  | kv "$ADMIN_TOKEN" "$A/v1/admin/kv/write" | jq .
# Only db_password is named, so db_user stays as it is.
jq -n --rawfile password <(printf '%s' "$NEW_DB_PASSWORD") \
  '{path:"example/shop",data:{db_password:$password},reason:"The database password was changed."}' \
  | kv "$ADMIN_TOKEN" "$A/v1/admin/kv/write" | jq .
jq -n '{path:"example/shop",reason:"Connect to the database of the example shop."}' \
  | kv "$CONSUMER_TOKEN" "$K/v1/kv/read" \
  | jq -e --rawfile password <(printf '%s' "$NEW_DB_PASSWORD") \
    '.data == {db_user:"shop",db_password:$password}' >/dev/null
curl -gk --silent --show-error --fail \
  --header 'Content-Type: application/json' \
  --header @<(printf 'Authorization: Bearer %s\n' "$ADMIN_TOKEN") \
  --data-binary '{"reason":"Seal the test server."}' "$A/v1/seal/seal" >/dev/null
unset INIT_JSON ADMIN_TOKEN SHARES SHARE CONSUMER_JSON CONSUMER_TOKEN DB_PASSWORD NEW_DB_PASSWORD
unset -f kv
```

The read check returns success without printing the stored value. This example discards the shares, so use fresh, disposable databases and remove them after stopping the server. To keep data across restarts, store the admin token and separate shares securely before clearing the shell variables.

## Container image

Use an Ubuntu 26.04 toolchain image with the dependencies from the native build and set `RATTLE_BUILD_IMAGE` to its name and tag. If the Rattle module is at a different path inside the image, add `--build-arg RATTLE_ROOT=/path/to/rattle`. Run the Bazel tests before building a release image.

The runtime image exposes the ports 8443 and 8444. A certificate and key file are optional. If supplied, both must be readable by user 65532. Mount a volume at `/var/lib/exodes` to retain the databases. Inside a container the default admin listener binds both loopbacks when available, so `kubectl port-forward` clients using either family can reach it. The admin API can also be reached with host networking. On a container bridge, set `EXODES_ADMIN_LISTEN=[::]:8444` and publish the host port on loopback only. Other containers on the same network can reach the admin API with that listener. The image runs as a non-root user and records the build metadata in `/app/version.txt`.

```sh
docker build --platform linux/amd64 \
  --build-arg RATTLE_BUILD_IMAGE="${RATTLE_BUILD_IMAGE:?set the toolchain image name}" \
  --build-arg BUILD_ID=local --build-arg CI_COMMIT_SHORT_SHA="${CI_COMMIT_SHORT_SHA:-unknown}" \
  --build-arg CI_COMMIT_REF_NAME="${CI_COMMIT_REF_NAME:-unknown}" \
  --build-arg CI_COMMIT_TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -t exodes .
```

## Licence

[MITNC-1.0](LICENSE). Read its exclusion section before use.
