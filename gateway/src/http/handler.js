/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { validateAgentPayload } from "../protocol/agent.js";
import { validateTargetHostKey, validateTargetRouteStatus } from "../protocol/connection.js";
import { exactFields } from "../protocol/common.js";
import { AGENT_ERRORS, BEARER, MAX_BODY, MAX_JUMP_BODY, MAX_ROUTE_BODY, MAX_SSH_HOPS, RESTORE_ERRORS, UUID } from "../protocol/constants.js";
import { validateRestorePayload } from "../protocol/restore.js";
import { enrollAmneziaSetup, mutateAmneziaSetup, previewAmneziaEnrollment, previewAmneziaSetup } from "../ssh/amnezia.js";
import { clearCredentials } from "../ssh/credentials.js";
import { DirectTerminalSessions } from "../ssh/direct-terminal.js";
import { issueGrant } from "../ssh/grants.js";
import { inspectHostKey, inspectTargetHostKey, previewTargetInstall, probeTargetStatus } from "../ssh/inspection.js";
import { SshHopError } from "../ssh/route.js";
import { proxyAgent, proxyRestore } from "./agent-proxy.js";
import { requireUnrestrictedAdmin } from "./authorization.js";
import { body, json, restoreBinaryBody, sizedJsonBody } from "./body.js";
import { WindowLimit } from "./rate-limit.js";
import net from "node:net";
import { RuntimeAdmission, RuntimeAdmissionError } from "../runtime/admission.js";

export function createHandler({ inspect = inspectHostKey, inspectTarget = inspectTargetHostKey,
  targetStatus = probeTargetStatus, login = issueGrant,
  preview = previewAmneziaSetup, enrollPreview = previewAmneziaEnrollment,
  enroll = enrollAmneziaSetup, vpnMutate = mutateAmneziaSetup,
  installPreview = previewTargetInstall,
  agent = proxyAgent, restore = proxyRestore, admin = requireUnrestrictedAdmin,
  directTerminals = new DirectTerminalSessions(), runtimeAdmission = new RuntimeAdmission() } = {}) {
  const probes = new WindowLimit(20, 60);
  const reads = new WindowLimit(60, 60);
  const attempts = new WindowLimit(5, 60);
  const stages = new WindowLimit(5, 60);
  const wgStages = new WindowLimit(8, 60);
  const provisionStages = new WindowLimit(8, 60);
  const featureStages = new WindowLimit(8, 60);
  const terminalReads = new WindowLimit(360, 60);
  const terminalWrites = new WindowLimit(1200, 60);
  const restoreChunks = new WindowLimit(1200, 60);
  const restoreStages = new WindowLimit(16, 60);
  let active = 0;
  let activeTerminalReads = 0;
  let activeRouteReads = 0;
  async function readRoute(operation, request) {
    if (!request?.hops) return operation(request);
    if (activeRouteReads >= 4) throw new Error("BUSY");
    activeRouteReads++;
    try { return await operation(request); }
    finally { activeRouteReads--; }
  }
  return async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") {
      try { json(res, 200, runtimeAdmission.health()); }
      catch { json(res, 503, { error: "BUSY" }); }
      return;
    }
    const origin = req.headers.origin;
    const host = req.headers.host;
    const proto = req.headers["x-forwarded-proto"];
    const address = req.headers["x-sovagrid-client-ip"];
    const vpnAction = /^\/api\/v1\/browser-ssh\/vpn-setup\/(preview|enroll-preview|enroll|install|arm)$/.exec(req.url || "")?.[1];
    const isTargetProbe = req.url === "/api/v1/browser-ssh/target-host-key";
    const isTargetStatus = req.url === "/api/v1/browser-ssh/target-status";
    const isRouteCapabilities = req.url === "/api/v1/browser-ssh/route-capabilities";
    const isInstallPreview = req.url === "/api/v1/browser-ssh/target-install-preview";
    const agentAction = /^\/api\/v1\/browser-ssh\/agent\/(prepare|apply|resume|cleanup|interrupt|status|list|capabilities)$/.exec(req.url || "")?.[1];
    const isAgentEnrollment = agentAction === "prepare" || agentAction === "resume";
    const agentFeaturesAction = /^\/api\/v1\/browser-ssh\/agent-features\/(preview|apply)$/.exec(req.url || "")?.[1];
    const managedMonitoringAction = /^\/api\/v1\/browser-ssh\/managed-monitoring\/(preview|apply)$/.exec(req.url || "")?.[1];
    const vpnSourceAction = /^\/api\/v1\/browser-ssh\/vpn-source\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const wgControlAction = /^\/api\/v1\/browser-ssh\/wg-control\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const provisionAction = /^\/api\/v1\/browser-ssh\/amnezia-provision\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const directAction = /^\/api\/v1\/browser-ssh\/direct-terminal\/(open|events|input|resize|close)$/.exec(req.url || "")?.[1];
    const restoreAction = /^\/api\/v1\/browser-ssh\/restore\/(import-init|import-status|import-chunk|import-delete|prepare|status|list|inspect|preview|start|recover|retry)$/.exec(req.url || "")?.[1];
    const usesAgentBroker = Boolean(agentAction || agentFeaturesAction || managedMonitoringAction || vpnSourceAction ||
      wgControlAction || provisionAction);
    const isAdminRoute = Boolean(vpnAction || directAction || restoreAction) ||
      isRouteCapabilities || isTargetProbe || isTargetStatus || isInstallPreview || usesAgentBroker;
    if (req.method !== "POST" || (!["/api/v1/browser-ssh/host-key", "/api/v1/browser-ssh/login",
        "/api/v1/browser-ssh/route-capabilities", "/api/v1/browser-ssh/target-host-key", "/api/v1/browser-ssh/target-status",
        "/api/v1/browser-ssh/target-install-preview"].includes(req.url) && !usesAgentBroker && !vpnAction && !directAction && !restoreAction) ||
        typeof host !== "string" || !/^[-.A-Za-z0-9:[\]]+(?::[0-9]{1,5})?$/.test(host) ||
        !["http", "https"].includes(proto) || origin !== proto + "://" + host ||
        typeof address !== "string" || net.isIP(address) === 0 ||
        (isAdminRoute && proto !== "https" && !/^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/.test(host))) {
      json(res, 404, { error: "NOT_FOUND" });
      return;
    }
    const isProbe = req.url === "/api/v1/browser-ssh/host-key" || isTargetProbe;
    const isAgentRead = ["status", "list", "interrupt", "capabilities"].includes(agentAction);
    if (!(restoreAction === "import-chunk" ? restoreChunks : restoreAction ?
          ["status", "list", "inspect", "preview", "import-status"].includes(restoreAction) ? reads : restoreStages :
          isRouteCapabilities ? reads : isProbe ? probes : directAction === "events" ? terminalReads :
          directAction && directAction !== "open" ? terminalWrites :
          agentFeaturesAction || managedMonitoringAction ? featureStages : provisionAction ? provisionStages : wgControlAction ? wgStages : vpnSourceAction ? stages : isAgentRead ||
          ["preview", "enroll-preview"].includes(vpnAction) ? reads : attempts)
      .take(address)) {
      json(res, 429, { error: "RATE_LIMIT" });
      return;
    }
    const waitingForTerminal = directAction === "events";
    if (waitingForTerminal ? activeTerminalReads >= 4 : active >= 8) {
      json(res, 503, { error: "BUSY" });
      return;
    }
    if (waitingForTerminal) activeTerminalReads++;
    else active++;
    let explicitRoute = false;
    let runtimeLease;
    const bodyTimer = setTimeout(() => req.destroy(), restoreAction === "import-chunk" ? 300000 : 10000);
    try {
      if (waitingForTerminal) runtimeAdmission.health();
      else runtimeLease = await runtimeAdmission.acquire();
      if (isAdminRoute) await admin(req.headers.authorization);
      if (restoreAction) {
        let selected, binary = null;
        try {
          if (restoreAction === "import-chunk") {
            const metadata = req.headers["x-sovagrid-restore-meta"];
            if (typeof metadata !== "string" || metadata.length > 4096) throw new Error("INVALID_INPUT");
            try { selected = validateRestorePayload(restoreAction, JSON.parse(decodeURIComponent(metadata))); }
            catch { throw new Error("INVALID_INPUT"); }
            binary = await restoreBinaryBody(req, selected.length);
          } else selected = validateRestorePayload(restoreAction, await body(req, MAX_JUMP_BODY));
          clearTimeout(bodyTimer);
          await admin(req.headers.authorization);
          const token = BEARER.exec(req.headers.authorization || "")?.[1];
          if (!token) throw new Error("AUTH_REQUIRED");
          json(res, 200, await restore(restoreAction, selected, token, { binary }));
        } finally {
          clearCredentials(selected);
          if (binary) binary.fill(0);
        }
        return;
      }
      const legacyMaximum = (isTargetStatus || isInstallPreview ||
        isAgentEnrollment || agentFeaturesAction || vpnSourceAction ||
        wgControlAction || provisionAction || vpnAction || directAction === "open") ?
        MAX_JUMP_BODY : MAX_BODY;
      const allowsChain = isTargetProbe || isTargetStatus || isInstallPreview || isAgentEnrollment ||
        directAction === "open";
      const { value, size } = await sizedJsonBody(req, allowsChain ? MAX_ROUTE_BODY : legacyMaximum);
      clearTimeout(bodyTimer);
      try {
        explicitRoute = allowsChain && Object.hasOwn(value ?? {}, "hops");
        if (size > legacyMaximum && !explicitRoute) throw new Error("INVALID_INPUT");
        // A role or session can change while the body is being read. The
        // Agent broker checks the current session itself on receipt.
        if (isAdminRoute && (!usesAgentBroker || managedMonitoringAction)) await admin(req.headers.authorization);
        if (directAction) {
          if (directAction === "open") {
            const opened = await directTerminals.open(value, req.headers.authorization,
              { recheckAdmin: () => admin(req.headers.authorization),
                retainRuntimeLease: () => runtimeLease?.retainSession() });
            // The SSH handshake can take seconds. Recheck the role before returning
            // a live shell in case the administrator lost access meanwhile.
            await admin(req.headers.authorization);
            if (res.destroyed) { directTerminals.remove(opened.session_id); return; }
            json(res, 200, opened);
          } else if (waitingForTerminal) {
            const controller = new AbortController();
            const disconnected = () => controller.abort();
            res.once("close", disconnected);
            try {
              if (res.destroyed) controller.abort();
              const output = await directTerminals.readEvents(value, req.headers.authorization,
                { signal: controller.signal });
              if (res.destroyed) return;
              await admin(req.headers.authorization);
              if (!res.destroyed) json(res, 200, output);
            } finally { res.off("close", disconnected); }
          } else {
            json(res, 200, directTerminals.operate(directAction, value, req.headers.authorization));
          }
        } else if (usesAgentBroker) {
          const token = BEARER.exec(req.headers.authorization || "")?.[1];
          if (!token) throw new Error("AUTH_REQUIRED");
          const action = agentAction || (managedMonitoringAction ? `managed-monitoring-${managedMonitoringAction}` :
            agentFeaturesAction ? `agent-features-${agentFeaturesAction}` : vpnSourceAction ? `vpn-source-${vpnSourceAction}` :
            wgControlAction ? `wg-control-${wgControlAction}` : `amnezia-provision-${provisionAction}`);
          const selected = validateAgentPayload(action, value);
          try { json(res, 200, await agent(action, selected, token)); }
          finally { clearCredentials(selected); }
        } else if (isRouteCapabilities) {
          if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
          json(res, 200, { protocol: 1, operations: ["target-host-key", "target-status", "direct-terminal"],
            max_hops: MAX_SSH_HOPS, max_body_bytes: MAX_ROUTE_BODY });
        } else if (isTargetProbe) {
          const selected = validateTargetHostKey(value, { allowHops: true });
          try { json(res, 200, await readRoute(inspectTarget, selected)); }
          finally { clearCredentials(selected); }
        } else if (isTargetStatus) {
          const { target, jump, hops } = validateTargetRouteStatus(value, { allowHops: true });
          const selected = { ...target, ...(jump ? { jump } : {}), ...(hops ? { hops } : {}) };
          clearCredentials(target);
          try { json(res, 200, await readRoute(targetStatus, selected)); }
          finally { clearCredentials(selected); }
        } else if (isInstallPreview) {
          json(res, 200, await readRoute(installPreview, value));
        } else if (isProbe) {
          if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length) {
            throw new Error("INVALID_INPUT");
          }
          json(res, 200, await inspect());
        } else if (vpnAction === "preview") {
          json(res, 200, await preview(value));
        } else if (vpnAction === "enroll-preview") {
          json(res, 200, await enrollPreview(value));
        } else if (vpnAction === "enroll") {
          json(res, 200, await enroll(value,
            { recheckAdmin: () => admin(req.headers.authorization) }));
        } else if (vpnAction === "install" || vpnAction === "arm") {
          json(res, 200, await vpnMutate(value, vpnAction,
            { recheckAdmin: () => admin(req.headers.authorization) }));
        } else {
          json(res, 200, await login(value));
        }
      } finally {
        clearCredentials(value);
      }
    } catch (error) {
      if (directAction && ["AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE"].includes(error?.message)) {
        directTerminals.closeOwned(req.headers.authorization);
      }
      if (res.destroyed) return;
      const code = error instanceof RuntimeAdmissionError ? "BUSY" : ["INVALID_INPUT", "SSH_UNAVAILABLE", "HOST_KEY_CHANGED", "AUTH_FAILED",
        "GRANT_UNAVAILABLE", "AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE",
        "SETUP_UNAVAILABLE", "SETUP_CHANGED", "SETUP_UNCERTAIN", "STATUS_UNAVAILABLE",
        "ROUTE_UNAVAILABLE", "UNSUPPORTED_AUTH_METHOD", "DIRECT_SESSION_NOT_FOUND",
        "DIRECT_SESSION_CLOSED", "DIRECT_CURSOR_EXPIRED",
        ...AGENT_ERRORS, ...RESTORE_ERRORS]
        .includes(error?.message) ? error.message : "SSH_UNAVAILABLE";
      const status = error instanceof RuntimeAdmissionError ? 503 : code === "INVALID_INPUT" || code.startsWith("INVALID_") &&
        code !== "INVALID_JOURNAL" ? 400 :
        ["HOST_KEY_CHANGED", "HOST_KEY_MISMATCH", "DIRECT_SESSION_CLOSED", "DIRECT_CURSOR_EXPIRED",
          "SETUP_CHANGED", "STALE_REVISION", "RESUME_REQUIRED",
          "RECOVERY_REQUIRED", "ALREADY_ACTIVE", "TARGET_CHANGED", "BUSY", "SOURCE_CHANGED",
          "STATE_CONFLICT", "OWNERSHIP_CONFLICT", "STALE_PREVIEW", "PREVIEW_STALE",
          "ALREADY_INSTALLED", "CONTAINER_EXISTS", "UDP_PORT_BUSY", "SOURCE_BUSY", "CONTROL_ACTIVE",
          "INSTALLATION_DRIFT",
          "STAGE_CLEANUP_REQUIRED", "UNSAFE_LOCK", "SOURCE_INCOMPLETE", "TARGET_CHANGED",
          "RESTORE_RESPONSE_UNCERTAIN"].includes(code) ? 409 :
        ["NOT_FOUND", "DIRECT_SESSION_NOT_FOUND"].includes(code) ? 404 :
        ["UNSUPPORTED_AUTH_METHOD", "ROOT_REQUIRED", "SOURCE_NOT_PREPARED", "SOURCE_UNTRUSTED",
          "UNSUPPORTED_PLATFORM", "TUN_UNAVAILABLE", "MANUAL_RECOVERY_REQUIRED",
          "AGENT_UNAVAILABLE", "DEPENDENCIES_UNAVAILABLE", "AGENT_NOT_ENROLLED", "AGENT_UPDATE_REQUIRED"].includes(code) ? 422 :
        ["AUTH_FAILED", "AUTH_REQUIRED"].includes(code) ? 401 :
          code === "ADMIN_FORBIDDEN" ? 403 : 503;
      const problem = { error: code };
      if (error?.requestId && UUID.test(error.requestId)) problem.request_id = error.requestId;
      if (explicitRoute && error instanceof SshHopError) problem.hop = error.hop;
      json(res, status, problem);
    } finally {
      clearTimeout(bodyTimer);
      await runtimeLease?.release();
      if (waitingForTerminal) activeTerminalReads--;
      else active--;
    }
  };
}
