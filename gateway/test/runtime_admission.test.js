/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once, EventEmitter } from "node:events";
import { chmodSync, chownSync, linkSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { RuntimeAdmission, RuntimeAdmissionError } from "../src/runtime/admission.js";
import { createHandler } from "../src/http/handler.js";
import { DirectTerminalSessions } from "../src/ssh/direct-terminal.js";

const linux = process.platform === "linux" && process.getuid() === 0;
const TOKEN = "Bearer " + "t".repeat(43);
const PREFIX = "/api/v1/browser-ssh/";
async function call(handler, path = "host-key", payload = {}) {
  const req = Readable.from([Buffer.from(JSON.stringify(payload))]);
  req.method = "POST";
  req.url = PREFIX + path;
  req.headers = { host: "example.test", origin: "https://example.test", "x-forwarded-proto": "https",
    "x-sovagrid-client-ip": "192.0.2.1", "content-type": "application/json", authorization: TOKEN };
  const result = {};
  const res = Object.assign(new EventEmitter(), { destroyed: false,
    writeHead(status) { result.status = status; }, end(text) { result.body = JSON.parse(text); } });
  await handler(req, res);
  return result;
}
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "sg-admission-"));
  const path = join(dir, "runtime.lock");
  writeFileSync(path, "", { mode: 0o444 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { path, gate: new RuntimeAdmission({ path }) };
}
function exclusive(path) {
  const result = spawnSync("/usr/bin/flock", ["--exclusive", "--nonblock", path, "/bin/true"]);
  assert.ok([0, 1].includes(result.status));
  return result.status === 0;
}
async function until(check) {
  for (let n = 0; n < 200; n++) {
    if (check()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.fail("Timed out waiting for lease lifecycle");
}
async function holdExclusive(path) {
  const child = spawn("/usr/bin/flock", ["--no-fork", "--exclusive", "--nonblock", path, "/bin/cat"]);
  child.stdin.write("ready\n");
  assert.equal((await once(child.stdout, "data"))[0].toString(), "ready\n");
  return async () => { const closed = once(child, "close"); child.stdin.end(); await closed; };
}

test("absent configuration preserves health; configured invalid admission fails closed", async () => {
  assert.deepEqual(new RuntimeAdmission().health(), { ok: true });
  const invalid = new RuntimeAdmission({ path: "" });
  assert.throws(() => invalid.health(), RuntimeAdmissionError);
  await assert.rejects(invalid.acquire(), RuntimeAdmissionError);
  let called = false;
  const reply = await call(createHandler({ runtimeAdmission: invalid, inspect: async () => { called = true; } }));
  assert.deepEqual(reply, { status: 503, body: { error: "BUSY" } });
  assert.equal(called, false);
});

test("ordinary Hub login owns only its in-flight request, not the resulting login lifetime", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  assert.deepEqual(gate.health(), { ok: true, runtime_admission: "flock-v1" });
  let finish, started = false;
  const handler = createHandler({ runtimeAdmission: gate, login: async () => {
    started = true;
    return new Promise(resolve => { finish = resolve; });
  } });
  const unlock = await holdExclusive(path);
  assert.equal((await call(handler, "login")).status, 503);
  assert.equal(started, false);
  await unlock();
  const pending = call(handler, "login");
  await until(() => started);
  assert.equal(exclusive(path), false);
  finish({ grant: "synthetic-grant" });
  assert.equal((await pending).status, 200);
  assert.equal(gate.requests, 0);
  assert.equal(exclusive(path), true);
});

test("independent leases and retained sessions do not unlock each other, and capacity is bounded", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  const leases = [];
  try {
    for (let i = 0; i < 8; i++) leases.push(await gate.acquire());
    await assert.rejects(gate.acquire(), RuntimeAdmissionError);
    const retained = leases.slice(0, 4).map(lease => lease.retainSession());
    assert.throws(() => leases[4].retainSession(), RuntimeAdmissionError);
    for (const lease of leases) await lease.release();
    assert.equal(gate.requests, 0);
    assert.equal(gate.sessions, 4);
    assert.equal(exclusive(path), false);
    for (const lease of retained.slice(0, 3)) await lease.release();
    assert.equal(exclusive(path), false);
    await retained[3].release();
    assert.equal(exclusive(path), true);
  } finally { await Promise.all(leases.map(lease => lease.release())); }
});

test("pending SSH owns SH before connect, transfers it without a gap, and releases on remote close", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  let client;
  const stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter(), close() {} });
  const terminals = new DirectTerminalSessions({ clientFactory: () => {
    assert.equal(exclusive(path), false);
    client = Object.assign(new EventEmitter(), { connect() {}, shell(_dimensions, done) { done(null, stream); },
      end() {}, destroy() {} });
    return client;
  } });
  t.after(() => { for (const id of terminals.sessions.keys()) terminals.remove(id); });
  const request = call(createHandler({ runtimeAdmission: gate, directTerminals: terminals, admin: async () => {} }),
    "direct-terminal/open", { host: "example.test", port: 22, username: "root", method: "password",
      password: "synthetic", private_key: "", passphrase: "", fingerprint: "SHA256:" + "A".repeat(43) });
  await until(() => Boolean(client));
  assert.equal(terminals.pending.size, 1);
  assert.equal(gate.requests, 1);
  assert.equal(gate.sessions, 1);
  assert.equal(exclusive(path), false);
  client.emit("ready");
  const opened = await request;
  assert.equal(opened.status, 200);
  assert.equal(gate.requests, 0);
  assert.equal(gate.sessions, 1);
  assert.equal(exclusive(path), false);
  stream.emit("close");
  await until(() => exclusive(path));
  assert.equal(gate.sessions, 0);
  assert.equal(terminals.sessions.size, 1); // Closed output retention does not block updates.
});

test("failed pending SSH releases its retained lease", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  const terminals = new DirectTerminalSessions({ clientFactory: () => { throw new Error("fixture failure"); } });
  const reply = await call(createHandler({ runtimeAdmission: gate, directTerminals: terminals, admin: async () => {} }),
    "direct-terminal/open", { host: "example.test", port: 22, username: "root", method: "password",
      password: "synthetic", private_key: "", passphrase: "", fingerprint: "SHA256:" + "A".repeat(43) });
  assert.equal(reply.status, 503);
  assert.equal(gate.sessions, 0);
  assert.equal(gate.requests, 0);
  assert.equal(exclusive(path), true);
});

test("passive terminal long poll does not acquire a request lease", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  let finish;
  const handler = createHandler({ runtimeAdmission: gate, admin: async () => {},
    directTerminals: { readEvents: () => new Promise(resolve => { finish = resolve; }) } });
  const pending = call(handler, "direct-terminal/events");
  await until(() => Boolean(finish));
  assert.equal(gate.requests, 0);
  assert.equal(exclusive(path), true);
  finish({ events: [], closed: true });
  assert.equal((await pending).status, 200);
});

test("writable and missing lock files do not advertise guarded readiness", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  chmodSync(path, 0o644);
  assert.throws(() => gate.health(), RuntimeAdmissionError);
  await assert.rejects(gate.acquire(), RuntimeAdmissionError);
  rmSync(path);
  assert.throws(() => gate.health(), RuntimeAdmissionError);
});

test("non-root owner/group, hard links and symlinks are rejected", { skip: !linux }, async t => {
  const { path, gate } = fixture(t);
  for (const [uid, gid] of [[10003, 0], [0, 10003]]) {
    chownSync(path, uid, gid);
    assert.throws(() => gate.health(), RuntimeAdmissionError);
    await assert.rejects(gate.acquire(), RuntimeAdmissionError);
  }
  chownSync(path, 0, 0);
  const alias = path + ".alias";
  linkSync(path, alias);
  assert.throws(() => gate.health(), RuntimeAdmissionError);
  rmSync(alias);
  symlinkSync(path, alias);
  assert.throws(() => new RuntimeAdmission({ path: alias }).health(), RuntimeAdmissionError);
  assert.deepEqual(gate.health(), { ok: true, runtime_admission: "flock-v1" });
});

test("unexpected helper death terminates the gateway process rather than allowing unguarded SSH", { skip: !linux }, async t => {
  const { path } = fixture(t);
  const source = `import {RuntimeAdmission} from ${JSON.stringify(new URL("../src/runtime/admission.js", import.meta.url).href)};
    import {readFileSync} from 'node:fs';
    const lease = await new RuntimeAdmission({path:${JSON.stringify(path)}}).acquire();
    console.log(readFileSync('/proc/self/task/'+process.pid+'/children','utf8').trim());`;
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => child.kill("SIGKILL"));
  const helper = Number((await once(child.stdout, "data"))[0].toString().trim());
  assert.ok(helper > 1);
  const closed = once(child, "close");
  process.kill(helper, "SIGKILL");
  assert.equal((await closed)[0], 70);
  assert.equal(exclusive(path), true);
});
