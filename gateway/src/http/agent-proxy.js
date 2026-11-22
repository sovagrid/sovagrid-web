/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { agentFeaturesMatchesRequest, safeAgentResult } from "../protocol/agent.js";
import { exactFields } from "../protocol/common.js";
import { AGENT_ACTIONS, AGENT_ERRORS, AGENT_SOCKET, MAX_AGENT_REPLY, MAX_AGENT_ROUTE_FRAME,
  MAX_JUMP_BODY, RESTORE_ERRORS, UUID, VPN_JUMP_RESULT_FIELDS } from "../protocol/constants.js";
import { safeRestoreResult, validateRestorePayload } from "../protocol/restore.js";
import net from "node:net";

export function agentTimeoutMs(action) {
  if (action === "managed-monitoring-preview") return 36000;
  if (action === "managed-monitoring-apply") return 305000;
  if (action === "agent-features-preview") return 240000;
  if (action === "agent-features-apply") return 480000;
  if (action === "amnezia-provision-preview") return 120000;
  if (action === "amnezia-provision-apply") return 480000;
  if (action === "amnezia-provision-recover") return 180000;
  if (action === "wg-control-preview") return 120000;
  if (action === "wg-control-apply") return 720000;
  if (action === "wg-control-recover") return 450000;
  return ["status", "list", "interrupt", "capabilities"].includes(action) ? 10000 : 720000;
}

export function proxyAgent(action, payload, token, { socketPath = AGENT_SOCKET,
  timeoutMs = agentTimeoutMs(action) } = {}) {
  if (!AGENT_ACTIONS.has(action) || typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new Error("AUTH_REQUIRED");
  }
  const enrollment = action === "prepare" || action === "resume";
  const hopCount = enrollment && Array.isArray(payload?.hops) ? payload.hops.length : undefined;
  const request = Buffer.from(JSON.stringify({ action, session_token: token, payload }) + "\n", "utf8");
  if (request.length > (hopCount === undefined ? MAX_JUMP_BODY : MAX_AGENT_ROUTE_FRAME)) {
    request.fill(0);
    throw new Error("INVALID_INPUT");
  }
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    let output = Buffer.alloc(0);
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      request.fill(0);
      output.fill(0);
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    };
    socket.setTimeout(timeoutMs, () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("error", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("close", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("connect", () => socket.end(request));
    socket.on("data", (chunk) => {
      if (settled) return;
      if (output.length + chunk.length > MAX_AGENT_REPLY) {
        finish(new Error("INSTALLER_UNAVAILABLE"));
        return;
      }
      output = Buffer.concat([output, chunk]);
      const newline = output.indexOf(0x0a);
      if (newline === -1) return;
      if (newline !== output.length - 1) {
        finish(new Error("INSTALLER_UNAVAILABLE"));
        return;
      }
      try {
        const response = JSON.parse(output.subarray(0, newline).toString("utf8"));
        if (!response || typeof response !== "object" || Array.isArray(response)) throw new Error();
        if (response.ok === true && Object.keys(response).length === 2 && Object.hasOwn(response, "result")) {
          const result = safeAgentResult(action, response.result);
          if (enrollment && result.hop_count !== hopCount) throw new Error("INSTALLER_UNAVAILABLE");
          const agentFeatures = action.startsWith("agent-features-");
          if ((agentFeatures || action.startsWith("vpn-source-") || action.startsWith("wg-control-") ||
               action.startsWith("amnezia-provision-")) &&
              (result.host !== payload.host || result.port !== payload.port ||
               result.host_key_fingerprint !== payload.fingerprint ||
               (payload.jump ?
                 result.jump_host !== payload.jump.host || result.jump_port !== payload.jump.port ||
                   result.jump_host_key_fingerprint !== payload.jump.fingerprint :
                 VPN_JUMP_RESULT_FIELDS.some((field) => Object.hasOwn(result, field))))) {
            throw new Error("INSTALLER_UNAVAILABLE");
          }
          if (agentFeatures && !agentFeaturesMatchesRequest(result, payload)) {
            throw new Error("INSTALLER_UNAVAILABLE");
          }
          if ((action === "amnezia-provision-preview" && result.state_revision !== undefined) ||
              action === "amnezia-provision-apply") {
            if (result.listen_port !== payload.listen_port || result.subnet !== payload.subnet ||
                result.route_mode !== payload.route_mode) throw new Error("INSTALLER_UNAVAILABLE");
          }
          finish(null, result);
        } else if (response.ok === false && typeof response.error === "string" &&
                   AGENT_ERRORS.has(response.error) &&
                   Object.keys(response).every((key) => ["ok", "error", "request_id"].includes(key)) &&
                   (response.request_id === undefined ||
                     typeof response.request_id === "string" && UUID.test(response.request_id))) {
          const error = new Error(response.error);
          if (response.request_id !== undefined) error.requestId = response.request_id;
          finish(error);
        } else throw new Error();
      } catch (error) {
        finish(error?.message === "INSTALLER_UNAVAILABLE" ? error : new Error("INSTALLER_UNAVAILABLE"));
      }
    });
  });
}

export function proxyRestore(action, payload, token, { binary = null, socketPath = AGENT_SOCKET, timeoutMs = 600000 } = {}) {
  validateRestorePayload(action, payload);
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error("AUTH_REQUIRED");
  if (action === "import-chunk" && (!Buffer.isBuffer(binary) || binary.length !== payload.length) ||
      action !== "import-chunk" && binary !== null) throw new Error("INVALID_INPUT");
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    const header = Buffer.from(JSON.stringify({ action: `restore-${action}`, session_token: token, payload }) + "\n");
    let output = Buffer.alloc(0), settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true; header.fill(0); output.fill(0); socket.destroy();
      if (error) reject(error); else resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("error", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("close", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("connect", () => { socket.write(header); socket.end(binary || undefined); });
    socket.on("data", (part) => {
      if (output.length + part.length > MAX_AGENT_REPLY) { finish(new Error("INSTALLER_UNAVAILABLE")); return; }
      output = Buffer.concat([output, part]);
      const end = output.indexOf(10);
      if (end < 0) return;
      if (end !== output.length - 1) { finish(new Error("INSTALLER_UNAVAILABLE")); return; }
      try {
        const result = JSON.parse(output.subarray(0, end).toString("utf8"));
        if (exactFields(result, ["ok", "result"]) && result.ok === true) finish(null, safeRestoreResult(action, result.result));
        else if (exactFields(result, ["ok", "error"]) && result.ok === false && RESTORE_ERRORS.has(result.error))
          finish(new Error(result.error));
        else throw new Error();
      } catch { finish(new Error("INSTALLER_UNAVAILABLE")); }
    });
  });
}
