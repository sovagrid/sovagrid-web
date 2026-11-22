/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import http from "node:http";
import test from "node:test";
import { createHandler, DirectTerminalSessions, previewTargetInstall } from "../server.js";
import { MAX_SSH_HOPS, withSshRouteSocket } from "../src/ssh/route.js";
import { probeTargetReadOnly } from "../src/ssh/transport.js";

import { fixture, HOST, login, loopback } from "./fixtures/ssh-route.js";

test("open a real ssh2 route through two pinned intermediaries and stop at a changed key", { timeout: 8000 }, async (t) => {
  const { trace, startNode } = fixture((cleanup) => t.after(cleanup));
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

test("Agent preflight reaches the target twice through the verified chain with independent credentials", { timeout: 12000 }, async (t) => {
  const { trace, startNode } = fixture((cleanup) => t.after(cleanup));
  const hubEndpoint = { host: "192.0.2.10", port: 2222 };
  const target = await startNode("target", null, { targetKind: "missing", hubEndpoint });
  const relay = await startNode("relay", target());
  const entry = await startNode("entry", relay());
  const knownRoute = () => ({ ...target(), hops: [entry(), relay()], name: "Test agent",
    hub_host: hubEndpoint.host, hub_port: hubEndpoint.port, local_port: 8765 });
  const input = knownRoute();
  const summary = input.hops.map(({ host, port, fingerprint }) => ({ host, port, fingerprint }));
  const reply = await previewTargetInstall(input);
  assert.deepEqual(reply, {
    protocol: 1, action: "install_preview", writes: false, scope: "entered_target",
    host: HOST, port: target().port, name: "Test agent",
    hub_endpoint: { ...hubEndpoint, local_port: 8765 }, target_kind: "missing",
    hub_route: "reachable", preflight_passed: true, source_verification_required: true,
    reverify_required: true, host_key_fingerprint: target().fingerprint, hops: summary,
  });
  const once = ["auth entry", "forward entry", "auth relay", "forward relay", "auth target", "operation"];
  assert.deepEqual(trace, [...once, ...once]);
  assert.deepEqual([input.password, ...input.hops.map((hop) => hop.password)], ["", "", ""]);

  trace.length = 0;
  const changed = knownRoute();
  changed.hops[1].fingerprint = entry().fingerprint;
  await assert.rejects(previewTargetInstall(changed), /HOST_KEY_CHANGED/);
  assert.deepEqual(trace, ["auth entry", "forward entry"]);
  assert.deepEqual([changed.password, ...changed.hops.map((hop) => hop.password)], ["", "", ""]);
});

test("Web verifies each key and opens a live terminal through two SSH jumps", { timeout: 12000 }, async (t) => {
  const { trace, peers, startNode } = fixture((cleanup) => t.after(cleanup));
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
