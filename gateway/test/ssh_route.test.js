/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import net from "node:net";
import test from "node:test";
import ssh2 from "ssh2";
import { createHandler, DirectTerminalSessions } from "../server.js";
import { hostKey } from "../src/protocol/connection.js";
import { MAX_SSH_HOPS, withSshRouteSocket } from "../src/ssh/route.js";
import { probeTargetReadOnly } from "../src/ssh/transport.js";

const HOST = "127.0.0.1";
const loopback = (port) => ({ host: HOST, port });

function login(username, port, fingerprint = `SHA256:${"A".repeat(43)}`) {
  return { ...loopback(port), username, fingerprint, method: "password", password: `${username}-secret`,
    private_key: "", passphrase: "" };
}

function fixture(t) {
  const trace = [], servers = [], peers = new Map(), upstreams = new Set();
  t.after(async () => {
    for (const upstream of upstreams) upstream.destroy();
    for (const peer of peers.keys()) peer.end();
    await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  });
  async function startNode(username, destination) {
    const { privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const parsed = ssh2.utils.parseKey(privateKey);
    assert(!(parsed instanceof Error), parsed.message);
    const fingerprint = hostKey(parsed.getPublicSSH()).fingerprint;
    const server = new ssh2.Server({ hostKeys: [privateKey] }, (peer) => {
      peers.set(peer, username);
      peer.on("close", () => peers.delete(peer));
      peer.on("error", () => {});
      peer.on("authentication", (ctx) => {
        if (ctx.method === "password" && ctx.username === username && ctx.password === `${username}-secret`) {
          trace.push(`auth ${username}`);
          ctx.accept();
        } else ctx.reject();
      });
      peer.on("ready", () => {
        if (!destination) {
          peer.on("session", (accept) => {
            const session = accept();
            session.on("exec", (acceptExec, rejectExec, info) => {
              if (info.command !== "printf check" && !info.command.startsWith("sh -c '")) { rejectExec(); return; }
              trace.push("operation");
              const channel = acceptExec();
              channel.on("data", () => {});
              channel.on("end", () => {
                channel.write(info.command === "printf check" ? "check" : "SG_STATUS_V1:agent_only\n");
                channel.exit(0);
                channel.end();
              });
            });
            session.on("pty", (acceptPty) => acceptPty());
            session.on("shell", (acceptShell) => {
              trace.push("shell");
              const channel = acceptShell();
              channel.write("ready\r\n");
              channel.on("data", (chunk) => channel.write(Buffer.concat([Buffer.from("echo:"), chunk])));
            });
          });
          return;
        }
        peer.on("tcpip", (accept, reject, info) => {
          if (info.destIP !== HOST || info.destPort !== destination.port) { reject(); return; }
          trace.push(`forward ${username}`);
          const upstream = net.connect({ host: HOST, port: destination.port });
          upstreams.add(upstream);
          upstream.on("close", () => upstreams.delete(upstream));
          upstream.once("error", () => { reject(); upstream.destroy(); });
          upstream.once("connect", () => {
            const channel = accept();
            channel.once("close", () => upstream.destroy());
            channel.pipe(upstream).pipe(channel);
          });
        });
      });
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, HOST, resolve);
    });
    servers.push(server);
    const { port } = server.address();
    return () => login(username, port, fingerprint);
  }
  return { trace, peers, startNode };
}

test("open a real ssh2 route through two pinned intermediaries and stop at a changed key", { timeout: 8000 }, async (t) => {
  const { trace, startNode } = fixture(t);
  const target = await startNode("target");
  const relay = await startNode("relay", target());
  const entry = await startNode("entry", relay());
  const hops = [entry(), relay()];
  const result = await withSshRouteSocket(hops, target(), {}, (sock) =>
    probeTargetReadOnly(target(), { sock }, { command: "printf check", input: "", failureCode: "FAILED",
      parse: (output, code) => (code === 0 ? output.toString() : null) }));
  assert.equal(result, "check");
  assert.deepEqual(trace, ["auth entry", "forward entry", "auth relay", "forward relay", "auth target", "operation"]);
  assert.deepEqual(hops.map((hop) => hop.password), ["", ""]);

  trace.length = 0;
  const changedRoute = [entry(), { ...relay(), fingerprint: entry().fingerprint }];
  await assert.rejects(withSshRouteSocket(changedRoute, target(), {},
    () => assert.fail("target must not be contacted after a mismatching relay key")), /HOST_KEY_CHANGED/);
  assert.deepEqual(trace, ["auth entry", "forward entry"]);
  assert.deepEqual(changedRoute.map((hop) => hop.password), ["", ""]);
});

test("Web verifies each key and opens a live terminal through two SSH jumps", { timeout: 12000 }, async (t) => {
  const { trace, peers, startNode } = fixture(t);
  const target = await startNode("target");
  const relay = await startNode("relay", target());
  const entry = await startNode("entry", relay());
  const terminals = new DirectTerminalSessions();
  const bearer = "Bearer " + "t".repeat(43);
  let denied = false;
  const gateway = http.createServer(createHandler({ directTerminals: terminals, admin: async (authorization) => {
    if (authorization !== bearer) throw new Error("AUTH_REQUIRED");
    if (denied) throw new Error("ADMIN_FORBIDDEN");
  } }));
  await new Promise((resolve, reject) => {
    gateway.once("error", reject);
    gateway.listen(0, HOST, resolve);
  });
  t.after(async () => {
    terminals.closeOwned(bearer);
    await new Promise((resolve) => gateway.close(resolve));
  });
  const base = `http://${HOST}:${gateway.address().port}`;
  const post = async (action, payload, extra = {}) => {
    const response = await fetch(base + "/api/v1/browser-ssh/" + action, { method: "POST",
      body: JSON.stringify(payload), headers: { "Content-Type": "application/json",
        "X-Forwarded-Proto": "http", "X-SovaGrid-Client-IP": HOST, origin: base,
        authorization: bearer, ...extra } });
    return { status: response.status, body: await response.json() };
  };
  assert.equal((await post("route-capabilities", {}, { authorization: "" })).status, 401);
  assert.equal((await post("route-capabilities", {}, { origin: "https://different.example" })).status, 404);
  assert.deepEqual(await post("route-capabilities", {}), { status: 200, body: {
    protocol: 1, operations: ["target-host-key", "target-status", "direct-terminal"],
    max_hops: 16, max_body_bytes: 1228800,
  } });

  const summary = ({ host, port, fingerprint }) => ({ host, port, fingerprint });
  for (const [node, prefix] of [[entry, []], [relay, [entry()]], [target, [entry(), relay()]]]) {
    trace.length = 0;
    const { host, port, fingerprint, username } = node();
    const result = await post("target-host-key", { host, port, hops: prefix });
    assert.equal(result.status, 200);
    assert.equal(result.body.fingerprint, fingerprint);
    assert.deepEqual(result.body.hops, prefix.map(summary));
    assert.ok(!trace.includes(`auth ${username}`));
  }
  trace.length = 0;
  const changed = { ...target(), hops: [entry(), { ...relay(), fingerprint: entry().fingerprint }] };
  assert.deepEqual(await post("target-status", changed), { status: 409,
    body: { error: "HOST_KEY_CHANGED", hop: 2 } });
  assert.deepEqual(trace, ["auth entry", "forward entry"]);
  assert.deepEqual(await post("target-status", { ...target(), hops: [], jump: entry() }),
    { status: 400, body: { error: "INVALID_INPUT" } });
  assert.deepEqual(await post("target-status", { ...target(), hops: Array.from({ length: 17 }, entry) }),
    { status: 400, body: { error: "INVALID_INPUT" } });
  const status = await post("target-status", { ...target(), hops: [entry(), relay()] });
  assert.equal(status.status, 200);
  assert.equal(status.body.kind, "agent_only");
  assert.deepEqual(status.body.hops, [summary(entry()), summary(relay())]);

  const opened = await post("direct-terminal/open", { ...target(), hops: [entry(), relay()] });
  assert.equal(opened.status, 200);
  assert.deepEqual(opened.body.hops, status.body.hops);
  const session = { session_id: opened.body.session_id };
  assert.equal((await post("direct-terminal/input", { ...session,
    data: Buffer.from("ping\n").toString("base64") })).status, 200);
  let cursor = 0, output = "";
  for (let attempt = 0; attempt < 25 && !output.includes("echo:ping\n"); attempt++) {
    const read = await post("direct-terminal/events", { ...session, cursor });
    assert.equal(read.status, 200);
    cursor = read.body.next_cursor;
    output += read.body.events.map((event) => Buffer.from(event.data, "base64").toString()).join("");
    if (!output.includes("echo:ping\n")) await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.match(output, /ready\r\n/);
  assert.match(output, /echo:ping\n/);

  const liveRelay = [...peers].filter(([, username]) => username === "relay").at(-1)?.[0];
  assert.ok(liveRelay);
  liveRelay.end();
  for (let attempt = 0; attempt < 25 && !terminals.sessions.get(session.session_id).closed; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  const disconnected = await post("direct-terminal/events", { ...session, cursor });
  assert.equal(disconnected.body.closed, true);
  assert.equal(disconnected.body.reason, "SSH_DISCONNECTED");
  assert.deepEqual(await post("direct-terminal/close", session), { status: 200, body: { closed: true } });

  denied = true;
  assert.equal((await post("target-host-key", { ...loopback(target().port), hops: [] })).status, 403);
});

test("direct routes need no jump clients and invalid chains stop before dialing", async () => {
  const options = { jumpClientFactory() { assert.fail("no jump client should be allocated"); } };
  assert.equal(await withSshRouteSocket([], loopback(22), options, (sock) => {
    assert.equal(sock, undefined);
    return "direct";
  }), "direct");
  const invalid = [login("entry", 22001), login("relay", -1)];
  await assert.rejects(withSshRouteSocket(invalid, loopback(22), options, assert.fail), /INVALID_INPUT/);
  assert.deepEqual(invalid.map((hop) => hop.password), ["", ""]);
  const tooLong = Array.from({ length: MAX_SSH_HOPS + 1 }, () => login("relay", 22002));
  await assert.rejects(withSshRouteSocket(tooLong, loopback(22), options, assert.fail), /INVALID_INPUT/);
});

test("close each opened resource in reverse order and destroy a late forward result", async () => {
  const cleanup = [];
  let index = 0;
  function fakeClientFactory() {
    const id = ++index;
    const client = new EventEmitter();
    client.connect = (config) => {
      assert.equal(config.sock?.id, id === 1 ? undefined : id - 1);
      queueMicrotask(() => client.emit("ready"));
    };
    client.forwardOut = (_sourceHost, _sourcePort, _host, _port, callback) => {
      callback(null, { id, destroy: () => cleanup.push(`channel ${id}`) });
    };
    client.end = () => cleanup.push(`end ${id}`);
    client.destroy = () => cleanup.push(`destroy ${id}`);
    return client;
  }
  await assert.rejects(withSshRouteSocket([login("entry", 22001), login("relay", 22002)], loopback(22),
    { jumpClientFactory: fakeClientFactory }, () => { throw new Error("OPERATION_FAILED"); }), /OPERATION_FAILED/);
  assert.deepEqual(cleanup, ["channel 2", "end 2", "destroy 2", "channel 1", "end 1", "destroy 1"]);

  const delayed = new EventEmitter();
  delayed.end = () => cleanup.push("end delayed");
  delayed.connect = () => queueMicrotask(() => delayed.emit("ready"));
  let deliver;
  delayed.forwardOut = (...args) => { deliver = args.at(-1); };
  await assert.rejects(withSshRouteSocket([login("entry", 22001)], loopback(22),
    { jumpClientFactory: () => delayed, timeoutMs: 50 }, assert.fail), /SSH_UNAVAILABLE/);
  deliver(null, { destroy: () => cleanup.push("destroy late channel") });
  assert.deepEqual(cleanup.slice(-2), ["end delayed", "destroy late channel"]);
});
