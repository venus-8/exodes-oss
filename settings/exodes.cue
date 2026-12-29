// Every setting of the server. Settings come only from environment variables named EXODES_*;
// there is no configuration file and no command-line option.
//
// A default is written here and nowhere else. `bun settings/generate.ts` writes env.md and
// ../src/settings_table.rs from this file; `bun settings/generate.ts --check` fails when they differ.
package settings

import "regexp"

#Setting: {
	// address: IPv4:port, [IPv6]:port, or localhost:port. path: absolute file path. url: https base URL.
	// int: decimal integer within min..max. choice: one of values.
	kind:     "address" | "path" | "url" | "int" | "choice"
	// A setting is required, has a default, or is a path that may be left out.
	required: *false | true
	default?: string | int
	min?:     int & >=0
	max?:     int & >=0
	values?: [string, ...string]
	meaning: string & !=""
}

settings: [=~"^EXODES_[A-Z0-9_]+$"]: #Setting
settings: {
	EXODES_CONSUMER_LISTEN: {kind: "address", default: "[::]:8443", meaning: "Listen address of the consumer API. [::] takes IPv6 and, where the system allows it, IPv4."}
	EXODES_ADMIN_LISTEN: {kind: "address", default: "localhost:8444", meaning: "Listen address of the admin and seal API. localhost binds IPv4 and IPv6 loopback when available; set an IP address to choose one address or open it wider."}
	EXODES_TLS_CERT_FILE: {kind: "path", meaning: "PEM file with the TLS certificate chain of both listeners, the server certificate first. When neither this nor EXODES_TLS_KEY_FILE is set, the server generates a self-signed certificate at every start and keeps it in memory."}
	EXODES_TLS_KEY_FILE: {kind: "path", meaning: "PEM file with the private key of that certificate, without a password. Set both variables or neither."}
	EXODES_SECRETS_DB_FILE: {kind: "path", default: "/var/lib/exodes/secrets.db", meaning: "Database file of the encrypted secrets, consumers and seal data. Created when missing."}
	EXODES_AUDIT_DB_FILE: {kind: "path", default: "/var/lib/exodes/audit.db", meaning: "Database file of the audit log. Created when missing."}
	EXODES_SHARE_COUNT: {kind: "int", default: 5, min: 2, max: 255, meaning: "Number of key shares made by initialisation and by rewrap. It does not change shares already made."}
	EXODES_SHARE_THRESHOLD: {kind: "int", default: 3, min: 2, max: 255, meaning: "Number of shares that unseal, for shares made by initialisation and by rewrap. It does not change shares already made."}
	EXODES_MAX_HEADER_BYTES: {kind: "int", default: 8192, min: 1024, max: 65536, meaning: "Largest request line and headers taken together; a larger request is refused."}
	EXODES_MAX_BODY_BYTES: {kind: "int", default: 65536, min: 4096, max: 1048576, meaning: "Largest request body; a larger request is refused. It also bounds a KV value."}
	EXODES_MAX_CONNECTIONS: {kind: "int", default: 128, min: 1, max: 4096, meaning: "Open connections per listener; one more is refused."}
	EXODES_REQUEST_TIMEOUT_SECONDS: {kind: "int", default: 30, min: 1, max: 300, meaning: "Time a client has to send one request and to take its answer."}
	EXODES_UPSTREAM_TIMEOUT_SECONDS: {kind: "int", default: 10, min: 1, max: 120, meaning: "Time limit of one call to the GitHub API or a Kubernetes API server."}
	EXODES_UPSTREAM_CHECK_INTERVAL_SECONDS: {kind: "int", default: 300, min: 0, max: 86400, meaning: "Time from the end of one check of every stored cluster and GitHub App to the start of the next; the result of each goes to standard output. The first check runs at start, or at the unseal. 0 switches the check off."}
	EXODES_GITHUB_API_URL: {kind: "url", default: "https://api.github.com", meaning: "Base URL of the GitHub API, without a trailing slash. Plain http is accepted for a loopback address only, for a local fake in tests."}
	EXODES_GITHUB_MIN_REMAINING_SECONDS: {kind: "int", default: 300, min: 60, max: 3000, meaning: "A cached GitHub token is given out again only while it still lives at least this long; otherwise a new one is issued."}
	EXODES_KUBE_TOKEN_DEFAULT_SECONDS: {kind: "int", default: 600, min: 600, max: 86400, meaning: "Lifetime asked for a Kubernetes token when the request names none."}
	EXODES_KUBE_TOKEN_MAX_SECONDS: {kind: "int", default: 3600, min: 600, max: 86400, meaning: "Longest lifetime a request may ask for a Kubernetes token."}
	EXODES_KUBE_RECREATE: {kind: "choice", default: "on", values: ["on", "off"], meaning: "off stops the server from creating its namespace exodes, ServiceAccount and ClusterRoleBinding exodes-agent again when the cluster answers 404 to a context request for that pair. An import without allowed creates them either way."}
	EXODES_LOG_LEVEL: {kind: "choice", default: "info", values: ["error", "warn", "info", "debug"], meaning: "Level of the lines on standard output. No level prints a secret. It does not affect the audit log."}
}

// Rules between settings; #Env below enforces each.
rules: [
	"EXODES_TLS_CERT_FILE and EXODES_TLS_KEY_FILE are set together or not at all.",
	"EXODES_SHARE_THRESHOLD is not greater than EXODES_SHARE_COUNT.",
	"EXODES_KUBE_TOKEN_DEFAULT_SECONDS is not greater than EXODES_KUBE_TOKEN_MAX_SECONDS.",
	"EXODES_SECRETS_DB_FILE and EXODES_AUDIT_DB_FILE are different paths.",
	"EXODES_CONSUMER_LISTEN and EXODES_ADMIN_LISTEN have different ports, whatever their addresses.",
]

#port: "([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
#text: {
	address: string & =~"^(localhost|\\[[0-9A-Fa-f:.]+\\]|((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])):\(#port)$"
	path:    string & =~"^/.*[^/]$"
	url:     string & =~"^(https://[^/?#@[:space:]]+|http://(\\[::1\\]|127\\.0\\.0\\.1|localhost)(:\(#port))?)(/[^?#[:space:]]*[^/?#[:space:]])?$"
}

// The environment of the server, with integers already read from their decimal text:
//   cue vet -c -d '#Env' settings/exodes.cue env.json
// It is closed: an EXODES_ name that is not listed is refused.
#Env: {
	for name, s in settings if s.required {
		(name)!: #text[s.kind]
	}
	for name, s in settings if !s.required && s.kind == "int" {
		(name): *s.default | (int & >=s.min & <=s.max)
	}
	for name, s in settings if !s.required && s.kind == "choice" {
		(name): *s.default | or(s.values)
	}
	for name, s in settings if !s.required && s.default != _|_ && s.kind != "int" && s.kind != "choice" {
		(name): *s.default | #text[s.kind]
	}
	for name, s in settings if !s.required && s.default == _|_ {
		(name)?: #text[s.kind]
	}

	EXODES_TLS_CERT_FILE?: _
	EXODES_TLS_KEY_FILE?:  _
	if EXODES_TLS_CERT_FILE != _|_ {
		EXODES_TLS_KEY_FILE!: _
	}
	if EXODES_TLS_KEY_FILE != _|_ {
		EXODES_TLS_CERT_FILE!: _
	}

	EXODES_SHARE_COUNT:                _
	EXODES_SHARE_THRESHOLD:            <=EXODES_SHARE_COUNT
	EXODES_KUBE_TOKEN_MAX_SECONDS:     _
	EXODES_KUBE_TOKEN_DEFAULT_SECONDS: <=EXODES_KUBE_TOKEN_MAX_SECONDS
	EXODES_SECRETS_DB_FILE:            _
	EXODES_AUDIT_DB_FILE:              !=EXODES_SECRETS_DB_FILE
	EXODES_CONSUMER_LISTEN:            _
	// Ports, not addresses: each API has a port of its own on every address.
	EXODES_ADMIN_LISTEN: !~":\(regexp.ReplaceAll("^.*:", EXODES_CONSUMER_LISTEN, ""))$"
}
