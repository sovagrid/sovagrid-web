/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { performance } from "node:perf_hooks";
import { hostKey, sameFingerprint, validateTargetHostKey, validateTargetStatus } from "../protocol/connection.js";
import { MAX_SSH_HOPS } from "../protocol/constants.js";
import { Client } from "./config.js";
import { clearCredentials, passwordChallenge } from "./credentials.js";

export { MAX_SSH_HOPS } from "../protocol/constants.js";

export class SshHopError extends Error {
  constructor(code, hop) {
    super(code);
    this.hop = hop;
  }
}

function destroyChannel(channel) {
  try { channel?.destroy?.(); } catch { /* The forwarded channel may already be closed. */ }
}

async function forwardSocket(link, jump, target, { timeoutMs, sock, signal, onDisconnect }) {
  const { client } = link;
  const privateKey = jump.method === "private_key" ? Buffer.from(jump.private_key, "utf8") : null;
  try {
    await new Promise((resolve, reject) => {
      let settled = false, keyVerified = false, keyChanged = false, keyboardAnswered = false;
      const finish = (error, result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal.removeEventListener("abort", aborted);
        if (error) reject(error); else resolve(result);
      };
      const aborted = () => finish(signal.reason);
      const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
      signal.addEventListener("abort", aborted, { once: true });
      if (signal.aborted) { aborted(); return; }
      const disconnected = () => {
        if (link.socket) onDisconnect();
        else finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
          keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      };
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
              link.socket = channel;
              channel.on?.("error", disconnected);
              channel.once?.("close", disconnected);
              finish(null);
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
  } finally {
    privateKey?.fill(0);
    clearCredentials(jump);
  }
}

/** Return a live, owned route. The caller closes it after the target connection. */
export async function openSshRouteSocket(hops, target, options = {}) {
  if (!Array.isArray(hops)) throw new Error("INVALID_INPUT");
  const nodes = [], links = [];
  const abort = new AbortController();
  function close(error = new Error("SSH_UNAVAILABLE")) {
    if (abort.signal.aborted) return;
    abort.abort(error);
    for (let index = links.length - 1; index >= 0; index--) {
      const { client, socket } = links[index];
      destroyChannel(socket);
      try { client.end(); } catch { /* Cleanup must continue. */ }
      try { client.destroy?.(); } catch { /* A stalled jump must not retain credentials. */ }
    }
  }

  try {
    if (hops.length > MAX_SSH_HOPS) throw new Error("INVALID_INPUT");
    if (!hops.length) return { socket: undefined, close };

    // Complete validation first so invalid settings for a later hop never
    // initiate a partial route using the earlier nodes' credentials.
    for (const hop of hops) nodes.push(validateTargetStatus(hop));
    const destination = validateTargetHostKey({ host: target?.host, port: target?.port });
    const clientFactory = options.jumpClientFactory ?? options.clientFactory ?? (() => new Client());
    const deadline = performance.now() + (options.timeoutMs ?? 20000);
    let sock;
    for (let index = 0; index < nodes.length; index++) {
      const timeoutMs = Math.ceil(deadline - performance.now());
      const hop = index + 1;
      if (timeoutMs <= 0) throw new SshHopError("SSH_UNAVAILABLE", hop);
      try {
        const link = { client: clientFactory(), socket: null };
        links.push(link);
        await forwardSocket(link, nodes[index], nodes[index + 1] ?? destination, {
          timeoutMs, sock, signal: abort.signal, onDisconnect: () => {
            if (abort.signal.aborted) return;
            close(new SshHopError("SSH_UNAVAILABLE", hop));
            options.onDisconnect?.();
          },
        });
        abort.signal.throwIfAborted();
        sock = link.socket;
      } catch (error) {
        if (abort.signal.aborted) throw abort.signal.reason;
        throw new SshHopError(["HOST_KEY_CHANGED", "AUTH_FAILED"].includes(error?.message) ?
          error.message : "SSH_UNAVAILABLE", hop);
      }
    }
    return { socket: sock, close };
  } catch (error) {
    close();
    throw error;
  } finally {
    for (const node of nodes) clearCredentials(node);
    for (const hop of hops) clearCredentials(hop);
  }
}

export async function withSshRouteSocket(hops, target, options, operation) {
  const route = await openSshRouteSocket(hops, target, options);
  try { return await operation(route.socket); }
  finally { route.close(); }
}

export async function withJumpSocket(jump, target, options, operation) {
  // Existing VPN route validation also binds a host-key blob for later
  // confirmation. The transport below needs only its validated fingerprint.
  const { host_key_blob: _blob, ...pinnedLogin } = jump;
  try { return await withSshRouteSocket([pinnedLogin], target, options, operation); }
  finally { clearCredentials(jump); }
}
