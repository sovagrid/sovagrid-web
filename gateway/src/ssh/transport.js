/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { hostKey, sameFingerprint, validateTargetStatus } from "../protocol/connection.js";
import { MAX_STATUS_OUTPUT } from "../protocol/constants.js";
import { Client } from "./config.js";
import { clearCredentials, passwordChallenge } from "./credentials.js";

export { withJumpSocket } from "./route.js";

export function probeTargetReadOnly(raw, { clientFactory = () => new Client(), timeoutMs = 20000,
  sock = null } = {},
  { command, input, failureCode, parse }) {
  let value;
  try { value = validateTargetStatus(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  return new Promise((resolve, reject) => {
    const privateKey = value.method === "private_key" ? Buffer.from(value.private_key, "utf8") : null;
    let client;
    try { client = clientFactory(); }
    catch {
      privateKey?.fill(0);
      clearCredentials(value);
      clearCredentials(raw);
      reject(new Error("SSH_UNAVAILABLE"));
      return;
    }
    let settled = false;
    let keyChanged = false;
    let keyVerified = false;
    let authenticated = false;
    let keyboardAnswered = false;
    let stream;
    const output = Buffer.alloc(MAX_STATUS_OUTPUT);
    let outputBytes = 0;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { stream?.close?.(); } catch { /* Closing an already closed channel is harmless. */ }
      try { client.end(); } catch { /* Other cleanup must still run. */ }
      if (error) {
        try { client.destroy?.(); } catch { /* A stalled socket must not block cleanup. */ }
      }
      privateKey?.fill(0);
      output.fill(0);
      clearCredentials(value);
      clearCredentials(raw);
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error(authenticated ? failureCode : "SSH_UNAVAILABLE")), timeoutMs);
    client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
      authenticated ? failureCode : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
    client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
      authenticated ? failureCode : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
    if (value.method === "password") {
      client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
        // Some Ubuntu SSH servers offer password only through keyboard-interactive.
        // Never answer a second-factor, echoed, or multi-question challenge.
        const oneSecretPrompt = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
          prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
        if (oneSecretPrompt) keyboardAnswered = true;
        done(oneSecretPrompt ? [value.password] : []);
      });
    }
    client.on("ready", () => {
      authenticated = true;
      try { client.exec(command, { pty: false }, (error, channel) => {
        if (settled) { channel?.close?.(); return; }
        if (error || !channel) { finish(new Error(failureCode)); return; }
        stream = channel;
        let stderrBytes = 0;
        stream.stderr.on("data", (chunk) => {
          stderrBytes += Buffer.byteLength(chunk);
          if (stderrBytes > 1024) finish(new Error(failureCode));
        });
        stream.on("data", (chunk) => {
          if (settled) return;
          const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (outputBytes + piece.length > MAX_STATUS_OUTPUT) {
            finish(new Error(failureCode));
          } else {
            piece.copy(output, outputBytes);
            outputBytes += piece.length;
          }
        });
        stream.on("error", () => finish(new Error(failureCode)));
        stream.on("close", (code, signal) => {
          if (settled) return;
          try { finish(null, parse(output.subarray(0, outputBytes), code, signal, value)); }
          catch { finish(new Error(failureCode)); }
        });
        try { stream.end(input); }
        catch { finish(new Error(failureCode)); }
      }); }
      catch { finish(new Error(failureCode)); }
    });
    try {
      client.connect({ host: value.host, port: value.port, ...(sock ? { sock } : {}),
        username: value.username,
        readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: value.method === "password",
        ...(value.method === "password" ? { password: value.password } :
          { privateKey, passphrase: value.passphrase || undefined }),
        hostVerifier: (key) => {
          try {
            if (sameFingerprint(hostKey(key).fingerprint, value.fingerprint)) {
              keyVerified = true;
              return true;
            }
          } catch { /* Reject malformed host key. */ }
          keyChanged = true;
          return false;
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}
