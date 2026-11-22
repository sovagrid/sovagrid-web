/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { performance } from "node:perf_hooks";
import { hostKey, sameFingerprint, validateTargetHostKey, validateTargetStatus } from "../protocol/connection.js";
import { Client } from "./config.js";
import { clearCredentials, passwordChallenge } from "./credentials.js";

export const MAX_SSH_HOPS = 16;

function destroyChannel(channel) {
  try { channel?.destroy?.(); } catch { /* The forwarded channel may already be closed. */ }
}

async function withForwardedSocket(jump, target, { clientFactory, timeoutMs, sock }, operation) {
  const privateKey = jump.method === "private_key" ? Buffer.from(jump.private_key, "utf8") : null;
  let client;
  try { client = clientFactory(); }
  catch {
    privateKey?.fill(0);
    clearCredentials(jump);
    throw new Error("SSH_UNAVAILABLE");
  }
  let socket;
  try {
    socket = await new Promise((resolve, reject) => {
      let settled = false, keyVerified = false, keyChanged = false, keyboardAnswered = false;
      const finish = (error, result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) reject(error); else resolve(result);
      };
      const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
      const disconnected = () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      client.on("error", disconnected);
      client.on("close", disconnected);
      if (jump.method === "password") {
        client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
          const accepted = !settled && !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
            prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
          if (accepted) keyboardAnswered = true;
          done(accepted ? [jump.password] : []);
        });
      }
      client.once("ready", () => {
        if (settled) return;
        try {
          client.forwardOut("127.0.0.1", 0, target.host, target.port,
            (error, channel) => {
              if (settled || error || !channel) {
                destroyChannel(channel);
                finish(new Error("SSH_UNAVAILABLE"));
                return;
              }
              finish(null, channel);
            });
        } catch { finish(new Error("SSH_UNAVAILABLE")); }
      });
      try {
        client.connect({ host: jump.host, port: jump.port, ...(sock ? { sock } : {}),
          username: jump.username,
          readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: jump.method === "password",
          ...(jump.method === "password" ? { password: jump.password } :
            { privateKey, passphrase: jump.passphrase || undefined }),
          hostVerifier: (key) => {
            try {
              if (sameFingerprint(hostKey(key).fingerprint, jump.fingerprint)) {
                keyVerified = true;
                return true;
              }
            } catch { /* Malformed jump key is never trusted. */ }
            keyChanged = true;
            return false;
          },
        });
      } catch { finish(new Error("SSH_UNAVAILABLE")); }
    });
    return await operation(socket);
  } finally {
    destroyChannel(socket);
    try { client.end(); } catch { /* Cleanup must continue. */ }
    try { client.destroy?.(); } catch { /* A stalled jump must not retain credentials. */ }
    privateKey?.fill(0);
    clearCredentials(jump);
  }
}

/** Own each intermediate connection until the operation using the last channel finishes. */
export async function withSshRouteSocket(hops, target, options, operation) {
  if (!Array.isArray(hops)) throw new Error("INVALID_INPUT");
  const nodes = [];
  try {
    if (hops.length > MAX_SSH_HOPS) throw new Error("INVALID_INPUT");
    if (!hops.length) return await operation();

    // Complete validation first so invalid settings for a later hop never
    // initiate a partial route using the earlier nodes' credentials.
    for (const hop of hops) nodes.push(validateTargetStatus(hop));
    const destination = validateTargetHostKey({ host: target?.host, port: target?.port });
    const clientFactory = options.jumpClientFactory ?? options.clientFactory ?? (() => new Client());
    const deadline = performance.now() + (options.timeoutMs ?? 20000);
    const through = (index, sock) => {
      const timeoutMs = Math.ceil(deadline - performance.now());
      if (timeoutMs <= 0) throw new Error("SSH_UNAVAILABLE");
      if (index === nodes.length) return operation(sock);
      return withForwardedSocket(nodes[index], nodes[index + 1] ?? destination,
        { clientFactory, timeoutMs, sock }, (channel) => through(index + 1, channel));
    };
    return await through(0);
  } finally {
    for (const node of nodes) clearCredentials(node);
    for (const hop of hops) clearCredentials(hop);
  }
}

export async function withJumpSocket(jump, target, options, operation) {
  // Existing VPN route validation also binds a host-key blob for later
  // confirmation. The transport below needs only its validated fingerprint.
  const { host_key_blob: _blob, ...pinnedLogin } = jump;
  try { return await withSshRouteSocket([pinnedLogin], target, options, operation); }
  finally { clearCredentials(jump); }
}
