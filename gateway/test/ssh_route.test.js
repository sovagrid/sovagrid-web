/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { EventEmitter } from "node:events";
import net from "node:net";
import test from "node:test";
import ssh2 from "ssh2";
import { hostKey } from "../src/protocol/connection.js";
import { MAX_SSH_HOPS, withSshRouteSocket } from "../src/ssh/route.js";
import { probeTargetReadOnly } from "../src/ssh/transport.js";

const HOST = "127.0.0.1";
const loopback = (port) => ({ host: HOST, port });

function login(username, port, fingerprint = `SHA256:${"A".repeat(43)}`) {
  return { ...loopback(port), username, fingerprint, method: "password", password: `${username}-secret`,
    private_key: "", passphrase: "" };
}

test("open a real ssh2 route through two pinned intermediaries and stop at a changed key", { timeout: 8000 }, async (t) => {
  const trace = [], servers = [], peers = new Set(), upstreams = new Set();
  t.after(async () => {
    for (const upstream of upstreams) upstream.destroy();
    for (const peer of peers) peer.end();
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
      peers.add(peer);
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
          peer.on("session", (accept) => accept().on("exec", (acceptExec, rejectExec, info) => {
            if (info.command !== "printf check") { rejectExec(); return; }
            trace.push("operation");
            const channel = acceptExec();
            channel.write("check");
            channel.exit(0);
            channel.end();
          }));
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
