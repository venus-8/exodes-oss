import { afterEach, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const here = import.meta.dir;
const cue = process.env.CUE || "cue";
const temps: string[] = [];

afterEach(() => {
  for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "exodes-settings-"));
  temps.push(dir);
  return dir;
}

const run = (cmd: string[], cwd: string) => Bun.spawnSync({ cmd, cwd, stdout: "pipe", stderr: "pipe" });

// A copy of the settings and the table, so a planted change does not touch the tree.
function copy(): string {
  const root = temp();
  cpSync(here, join(root, "settings"), { recursive: true });
  mkdirSync(join(root, "src"));
  cpSync(join(here, "../src/settings_table.rs"), join(root, "src/settings_table.rs"));
  return root;
}

const check = (root: string) => run(["bun", "settings/generate.ts", "--check"], root);

function plant(root: string, file: string, from: string, to: string) {
  const path = join(root, file);
  const old = readFileSync(path, "utf8");
  expect(old).toContain(from);
  writeFileSync(path, old.replace(from, to));
}

function vet(env: Record<string, unknown>) {
  const data = join(temp(), "env.json");
  writeFileSync(data, JSON.stringify(env));
  return run([cue, "vet", "-c", "-d", "#Env", "exodes.cue", data], here);
}

const files = { EXODES_TLS_CERT_FILE: "/etc/tls/tls.crt", EXODES_TLS_KEY_FILE: "/etc/tls/tls.key" };

test("the generated files are equal to the CUE", () => {
  const r = check(copy());
  expect(r.stderr.toString()).toBe("");
  expect(r.exitCode).toBe(0);
});

test.each([
  ["a changed default in the CUE", "settings/exodes.cue", 'default: 10, min: 1', 'default: 11, min: 1'],
  ["a changed default in the code", "src/settings_table.rs", 'default: Some("10")', 'default: Some("11")'],
  ["a changed page", "settings/env.md", "`10`", "`11`"],
])("--check fails on %s", (_, file, from, to) => {
  const root = copy();
  plant(root, file, from, to);
  const r = check(root);
  expect(r.exitCode).toBe(1);
  expect(r.stderr.toString()).toContain("differs from exodes.cue");
});

test.each<[string, Record<string, unknown>]>([
  ["an empty environment", {}],
  ["the two TLS files", files],
])("%s is valid", (_, env) => {
  const r = vet(env);
  expect(r.stderr.toString()).toBe("");
  expect(r.exitCode).toBe(0);
});

test("other good values pass", () => {
  const r = vet({
    ...files,
    EXODES_CONSUMER_LISTEN: "127.0.0.1:9000",
    EXODES_ADMIN_LISTEN: "localhost:8444",
    EXODES_GITHUB_API_URL: "http://[::1]:8099",
    EXODES_SHARE_COUNT: 3,
    EXODES_LOG_LEVEL: "debug",
  });
  expect(r.stderr.toString()).toBe("");
  expect(r.exitCode).toBe(0);
});

test("the listeners may swap their default ports", () => {
  const r = vet({ ...files, EXODES_CONSUMER_LISTEN: "[::]:8444", EXODES_ADMIN_LISTEN: "[::]:8443" });
  expect(r.stderr.toString()).toBe("");
  expect(r.exitCode).toBe(0);
});

test("the default listen addresses", () => {
  const data = join(temp(), "env.json");
  writeFileSync(data, JSON.stringify(files));
  const r = run([cue, "export", "-d", "#Env", "exodes.cue", data], here);
  expect(r.stderr.toString()).toBe("");
  expect(JSON.parse(r.stdout.toString())).toMatchObject({
    EXODES_CONSUMER_LISTEN: "[::]:8443",
    EXODES_ADMIN_LISTEN: "localhost:8444",
  });
});

test.each<[string, Record<string, unknown>]>([
  ["an unknown name", { EXODES_NO_SUCH: "1" }],
  ["a number below its range", { EXODES_SHARE_THRESHOLD: 1 }],
  ["a number above its range", { EXODES_MAX_CONNECTIONS: 100000 }],
  ["a value outside the choice", { EXODES_LOG_LEVEL: "trace" }],
  ["a relative path", { EXODES_AUDIT_DB_FILE: "audit.db" }],
  ["a port above 65535", { EXODES_ADMIN_LISTEN: "[::]:70000" }],
  ["a malformed localhost address", { EXODES_ADMIN_LISTEN: "localhost:08444" }],
  ["plain http to another host", { EXODES_GITHUB_API_URL: "http://api.example.com" }],
  ["a threshold above the count", { EXODES_SHARE_COUNT: 2 }],
  ["a default lifetime above the maximum", { EXODES_KUBE_TOKEN_DEFAULT_SECONDS: 7200 }],
  ["one file for both databases", { EXODES_AUDIT_DB_FILE: "/var/lib/exodes/secrets.db" }],
  ["one address for both listeners", { EXODES_ADMIN_LISTEN: "[::]:8443" }],
  ["the consumer port on another admin address", { EXODES_ADMIN_LISTEN: "[::1]:8443" }],
  ["the default admin port for the consumers", { EXODES_CONSUMER_LISTEN: "[::]:8444" }],
  ["one port on an IPv4 and an IPv6 address", { EXODES_CONSUMER_LISTEN: "127.0.0.1:9000", EXODES_ADMIN_LISTEN: "[::1]:9000" }],
])("refuses %s", (_, env) => {
  expect(vet({ ...files, ...env }).exitCode).not.toBe(0);
});

test.each(Object.entries(files))("refuses %s without the other TLS file", (name, path) => {
  expect(vet({ [name]: path }).exitCode).not.toBe(0);
});
