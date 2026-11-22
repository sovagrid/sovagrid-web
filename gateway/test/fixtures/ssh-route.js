/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import net from "node:net";
import ssh2 from "ssh2";
import { hostKey } from "../../src/protocol/connection.js";
import { HUB_ROUTE_COMMAND, STATUS_COMMAND } from "../../src/ssh/status-script.js";

export const HOST = "127.0.0.1";
export const loopback = (port) => ({ host: HOST, port });

export function login(username, port, fingerprint = `SHA256:${"A".repeat(43)}`) {
  return { ...loopback(port), username, fingerprint, method: "password", password: `${username}-secret`,
    private_key: "", passphrase: "" };
}

export function fixture(registerCleanup) {
  const trace = [], servers = [], peers = new Map(), upstreams = new Set();
  registerCleanup(async () => {
    for (const upstream of upstreams) upstream.destroy();
    for (const peer of peers.keys()) peer.end();
    await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  });
  async function startNode(username, destination, { targetKind = "agent_only", hubEndpoint } = {}) {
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
              const hubProbe = info.command === HUB_ROUTE_COMMAND;
              if (info.command !== "printf check" && info.command !== STATUS_COMMAND && !hubProbe) {
                rejectExec();
                return;
              }
              trace.push("operation");
              const channel = acceptExec();
              let input = "";
              channel.on("data", (chunk) => { if (hubProbe) input += chunk.toString("utf8"); });
              channel.on("end", () => {
                if (hubProbe) {
                  const matches = hubEndpoint && input === JSON.stringify(hubEndpoint);
                  channel.write(matches ? "SG_HUB_ROUTE_V1:reachable\n" : "SG_HUB_ROUTE_V1:unreachable\n");
                } else {
                  channel.write(info.command === "printf check" ? "check" : `SG_STATUS_V1:${targetKind}\n`);
                }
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
