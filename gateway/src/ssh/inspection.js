/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { hostKey, publicRouteHops, validateTargetHostKey, validateTargetInstallPreview, validateTargetRouteStatus } from "../protocol/connection.js";
import { exactFields } from "../protocol/common.js";
import { VPN_CREDENTIAL_FIELDS } from "../protocol/constants.js";
import { Client, PORT, TARGET } from "./config.js";
import { clearCredentials } from "./credentials.js";
import { withSshRouteSocket } from "./route.js";
import { HUB_ROUTE_COMMAND, STATUS_COMMAND, STATUS_SCRIPT } from "./status-script.js";
import { probeTargetReadOnly, withJumpSocket } from "./transport.js";

export function inspectSSHHostKey(host, port, { clientFactory = () => new Client(), timeoutMs = 8000,
  sock = null } = {}) {
  return new Promise((resolve, reject) => {
    const client = clientFactory();
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      queueMicrotask(() => client.end());
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
    client.on("error", () => finish(new Error("SSH_UNAVAILABLE")));
    client.on("close", () => finish(new Error("SSH_UNAVAILABLE")));
    try {
      client.connect({ host, port, ...(sock ? { sock } : {}), username: "sovagrid-probe",
        readyTimeout: Math.min(timeoutMs, 7000), tryKeyboard: false,
        hostVerifier: (key) => {
          try { finish(null, { protocol: 1, port, ...hostKey(key),
            host_key_blob: key.toString("base64") }); }
          catch { finish(new Error("SSH_UNAVAILABLE")); }
          return false; // Inspection never authenticates.
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

export function inspectHostKey(options = {}) {
  return inspectSSHHostKey(TARGET, PORT, options);
}

function runOnRoute(route, target, options, run) {
  if (route.hops) return withSshRouteSocket(route.hops, target, options, run);
  return route.jump ? withJumpSocket(route.jump, target, options, run) : run();
}

function routeSummary(route) {
  return { ...publicRouteHops(route.hops), ...(route.jump ? {
    jump_host: route.jump.host, jump_port: route.jump.port, jump_host_key_fingerprint: route.jump.fingerprint,
  } : {}) };
}

export async function inspectTargetHostKey(raw, options = {}) {
  let target;
  try {
    target = validateTargetHostKey(raw, { allowHops: true });
    const inspect = (sock) => inspectSSHHostKey(target.host, target.port,
      { ...options, ...(sock ? { sock } : {}) });
    const key = await runOnRoute(target, target, options, inspect);
    // The probe never authenticates to the target. Subsequent connections
    // verify every SSH host key again against the administrator's pins.
    return { ...key, scope: "entered_target", host: target.host, reverify_required: true,
      ...routeSummary(target) };
  } finally {
    clearCredentials(target);
    clearCredentials(raw);
  }
}

export function targetStatusKind(output, code, signal) {
  if (code !== 0 || signal) return "unknown";
  const match = /^SG_STATUS_V1:(managed|agent_only|missing|conflict|unsupported|unknown)\n?$/.exec(
    output.toString("utf8"));
  return match?.[1] ?? "unknown";
}

export function probeTargetStatus(raw, options = {}) {
  let route;
  try { route = validateTargetRouteStatus(raw, { allowHops: true }); }
  catch (error) { clearCredentials(raw); throw error; }
  const run = (sock) => probeTargetReadOnly(route.target, { ...options, ...(sock ? { sock } : {}) },
    { command: STATUS_COMMAND, input: STATUS_SCRIPT,
      failureCode: "STATUS_UNAVAILABLE", parse: (output, code, signal, value) =>
        ({ protocol: 1, scope: "entered_target", host: value.host, port: value.port,
          kind: targetStatusKind(output, code, signal), host_key_fingerprint: value.fingerprint,
          ...routeSummary(route) }) });
  return runOnRoute(route, route.target, options, run).finally(() => {
    clearCredentials(route?.target);
    clearCredentials(route);
    clearCredentials(raw);
  });
}

export function probeTargetHubRoute(raw, endpoint, options = {}) {
  let route;
  try { route = validateTargetRouteStatus(raw, { allowHops: true }); }
  catch (error) { clearCredentials(raw); throw error; }
  const run = (sock) => probeTargetReadOnly(route.target, { ...options, ...(sock ? { sock } : {}) },
    { command: HUB_ROUTE_COMMAND,
    input: JSON.stringify({ host: endpoint.host, port: endpoint.port }),
    failureCode: "ROUTE_UNAVAILABLE", parse: (output, code, signal) => {
      if (code !== 0 || signal) throw new Error("ROUTE_UNAVAILABLE");
      const match = /^SG_HUB_ROUTE_V1:(reachable|unreachable)\n?$/.exec(output.toString("utf8"));
      if (!match) throw new Error("ROUTE_UNAVAILABLE");
      return match[1];
    } });
  return runOnRoute(route, route.target, options, run).finally(() => {
    clearCredentials(route.target);
    clearCredentials(route);
    clearCredentials(raw);
  });
}

function copyProbeCredentials(route) {
  return {
    ...Object.fromEntries(VPN_CREDENTIAL_FIELDS.map((key) => [key, route[key]])),
    ...(route.jump ? { jump: { ...route.jump } } : {}),
    ...(route.hops ? { hops: route.hops.map((hop) => ({ ...hop })) } : {}),
  };
}

function sameRouteSummary(actual, expected) {
  return Array.isArray(actual) && actual.length === expected.length &&
    expected.every(({ host, port, fingerprint }, index) => {
      const hop = actual[index];
      return exactFields(hop, ["host", "port", "fingerprint"]) &&
        hop.host === host && hop.port === port && hop.fingerprint === fingerprint;
    });
}

export async function previewTargetInstall(raw, { status = probeTargetStatus,
  route = probeTargetHubRoute, clientFactory = () => new Client(),
  jumpClientFactory = clientFactory, timeoutMs = 20000 } = {}) {
  let selected;
  try { selected = validateTargetInstallPreview(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  const target = copyProbeCredentials(selected);
  const routeTarget = copyProbeCredentials(selected);
  const summary = routeSummary(selected);
  try {
    const inventory = await status(target, { clientFactory, jumpClientFactory, timeoutMs });
    if (!inventory || inventory.protocol !== 1 || inventory.scope !== "entered_target" ||
        inventory.host !== selected.host || inventory.port !== selected.port ||
        inventory.host_key_fingerprint !== selected.fingerprint ||
        (selected.jump && (inventory.jump_host !== summary.jump_host ||
          inventory.jump_port !== summary.jump_port ||
          inventory.jump_host_key_fingerprint !== summary.jump_host_key_fingerprint)) ||
        (selected.hops && !sameRouteSummary(inventory.hops, summary.hops)) ||
        !["managed", "agent_only", "missing", "conflict", "unsupported", "unknown"].includes(inventory.kind)) {
      throw new Error("STATUS_UNAVAILABLE");
    }
    let hubRoute = "not_checked";
    if (inventory.kind === "missing") {
      hubRoute = await route(routeTarget, selected.hub_endpoint,
        { clientFactory, jumpClientFactory, timeoutMs: Math.min(timeoutMs, 12000) });
      if (!["reachable", "unreachable"].includes(hubRoute)) throw new Error("ROUTE_UNAVAILABLE");
    }
    return { protocol: 1, action: "install_preview", writes: false, scope: "entered_target",
      host: selected.host, port: selected.port, name: selected.name,
      hub_endpoint: selected.hub_endpoint, target_kind: inventory.kind,
      hub_route: hubRoute, preflight_passed: hubRoute === "reachable",
      source_verification_required: true, reverify_required: true,
      host_key_fingerprint: selected.fingerprint, ...summary };
  } finally {
    clearCredentials(target); clearCredentials(routeTarget); clearCredentials(selected); clearCredentials(raw);
  }
}
