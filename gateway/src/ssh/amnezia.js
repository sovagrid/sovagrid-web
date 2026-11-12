/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";

import { amneziaIdentity, amneziaReviewRouteFields, exactAmneziaIdentity, safeAmneziaEnrollmentPreview, safeAmneziaPreview, safeControlResult, safeEnrollmentResult, sameSetupReview, validateAmneziaEnrollment, validateAmneziaPreview, validateAmneziaSetupAction } from "../protocol/amnezia.js";
import { hostKey, sameFingerprint, validateLogin } from "../protocol/connection.js";
import { AMNEZIA_CONFIRM, ENROLL_PREVIEW_FIELDS, MAX_AMNEZIA_PREVIEW_OUTPUT } from "../protocol/constants.js";
import { AMNEZIA_ADMIN_COMMAND, AMNEZIA_CONTROL_COMMAND, AMNEZIA_PREVIEW_COMMAND, Client, PORT, TARGET } from "./config.js";
import { clearCredentials, passwordChallenge } from "./credentials.js";
import { withJumpSocket } from "./transport.js";

export async function previewAmneziaSetup(raw, options = {}) {
  let selected;
  try {
    selected = validateAmneziaPreview(raw);
    const login = { ...selected.login };
    const exact = (login.username === "root" ? "" : "/usr/bin/sudo -n -- ") +
      AMNEZIA_PREVIEW_COMMAND + selected.target;
    return await executeFixedAmnezia(login, exact,
      (output) => amneziaIdentity(safeAmneziaPreview(output, selected.target), selected),
      { ...options, endpoint: selected.endpoint, jump: selected.jump });
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

export function executeFixedAmnezia(login, exact, parse, { clientFactory = () => new Client(),
  timeoutMs = 60000, mutation = false, endpoint = null, jump = null,
  jumpClientFactory = clientFactory, sock = null } = {}) {
  validateLogin(login);
  if (jump) return withJumpSocket({ ...jump }, endpoint,
    { clientFactory, jumpClientFactory, timeoutMs }, (channel) => executeFixedAmnezia(
      login, exact, parse, { clientFactory, timeoutMs, mutation, endpoint, sock: channel }))
    .finally(() => clearCredentials(login));
  return new Promise((resolve, reject) => {
    const privateKey = login.method === "private_key" ? Buffer.from(login.private_key, "utf8") : null;
    let client;
    try { client = clientFactory(); }
    catch {
      privateKey?.fill(0); clearCredentials(login);
      reject(new Error("SSH_UNAVAILABLE")); return;
    }
    const output = Buffer.alloc(MAX_AMNEZIA_PREVIEW_OUTPUT);
    let bytes = 0;
    let settled = false;
    let keyChanged = false;
    let keyVerified = false;
    let authenticated = false;
    let commandStarted = false;
    let keyboardAnswered = false;
    let stream;
    const failure = () => commandStarted && mutation ? "SETUP_UNCERTAIN" :
      authenticated ? "SETUP_UNAVAILABLE" : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE";
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { stream?.close?.(); } catch { /* The channel may already have closed. */ }
      try { client.end(); } catch { /* A broken SSH socket must not retain secrets. */ }
      if (error) try { client.destroy?.(); } catch { /* Best effort. */ }
      privateKey?.fill(0); output.fill(0); clearCredentials(login);
      if (error) reject(error); else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error(failure())), timeoutMs);
    client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : failure())));
    client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : failure())));
    if (login.method === "password") {
      client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
        const accepted = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
          prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
        if (accepted) keyboardAnswered = true;
        done(accepted ? [login.password] : []);
      });
    }
    client.on("ready", () => {
      authenticated = true;
      try { client.exec(exact, { pty: false }, (error, channel) => {
        if (settled) { channel?.close?.(); return; }
        if (error || !channel) { finish(new Error("SETUP_UNAVAILABLE")); return; }
        stream = channel;
        commandStarted = true;
        let stderrBytes = 0;
        stream.stderr.on("data", (chunk) => {
          stderrBytes += Buffer.byteLength(chunk);
          if (stderrBytes > 1024) finish(new Error(failure()));
        });
        stream.on("data", (chunk) => {
          if (settled) return;
          const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (bytes + piece.length > output.length) finish(new Error(failure()));
          else { piece.copy(output, bytes); bytes += piece.length; }
        });
        stream.on("error", () => finish(new Error(failure())));
        stream.on("close", (code, signal) => {
          if (settled) return;
          if (code !== 0 || signal) { finish(new Error(failure())); return; }
          try { finish(null, parse(output.subarray(0, bytes).toString("utf8"))); }
          catch { finish(new Error(failure())); }
        });
      }); } catch { finish(new Error("SETUP_UNAVAILABLE")); }
    });
    try {
      client.connect({ host: endpoint?.host ?? TARGET, port: endpoint?.port ?? PORT,
        ...(sock ? { sock } : {}),
        username: login.username,
        readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: login.method === "password",
        ...(login.method === "password" ? { password: login.password } :
          { privateKey, passphrase: login.passphrase || undefined }),
        hostVerifier: (key) => {
          try {
            if (sameFingerprint(hostKey(key).fingerprint, login.fingerprint)) {
              keyVerified = true; return true;
            }
          } catch { /* Reject malformed host key. */ }
          keyChanged = true; return false;
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

export function amneziaLogin(selected) {
  return { ...selected.login };
}

export function adminCommand(username, action, target, pins = null) {
  // Every interpolated byte is validated as an enum or lowercase SHA-256 hex.
  const prefix = "cd /opt/sovagrid-vpn && " +
    (username === "root" ? "" : "/usr/bin/sudo -n -- ") + AMNEZIA_ADMIN_COMMAND;
  if (action === "enroll-preview") return prefix + "enroll-preview " + target;
  if (action === "enroll") return prefix + "enroll " + target +
    " --confirm-container-id " + pins.container_id +
    " --confirm-image-id " + pins.image_id +
    " --confirm-config-sha256 " + pins.config_sha256 +
    " --confirm-table-sha256 " + pins.table_sha256;
  throw new Error("INVALID_INPUT");
}

export async function enrollmentPreview(selected, options) {
  // adminCommand includes its own fixed sudo prefix after the fixed cd.
  const login = amneziaLogin(selected);
  return executeFixedAmnezia(login, adminCommand(login.username, "enroll-preview", selected.target),
    (raw) => amneziaIdentity(safeAmneziaEnrollmentPreview(raw, selected.target,
      login.fingerprint, selected.endpoint), selected),
    { ...options, endpoint: selected.endpoint, jump: selected.jump });
}

export async function previewAmneziaEnrollment(raw, options = {}) {
  let selected;
  try {
    selected = validateAmneziaPreview(raw);
    return await enrollmentPreview(selected, options);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

export async function enrollAmneziaSetup(raw, { recheckAdmin = async () => {}, ...options } = {}) {
  let selected;
  try {
    selected = validateAmneziaEnrollment(raw);
    const fresh = await enrollmentPreview(selected, options);
    if ([...ENROLL_PREVIEW_FIELDS, ...amneziaReviewRouteFields(selected)]
      .some((key) => fresh[key] !== selected.reviewed[key])) {
      throw new Error("SETUP_CHANGED");
    }
    await recheckAdmin();
    const login = amneziaLogin(selected);
    await executeFixedAmnezia(login, adminCommand(login.username, "enroll", selected.target,
      selected.reviewed), (output) => safeEnrollmentResult(output, selected.reviewed),
    { ...options, timeoutMs: options.timeoutMs ?? 120000, mutation: true,
      endpoint: selected.endpoint, jump: selected.jump });
    const statusInput = setupReadInput(selected);
    let after;
    try { after = await previewAmneziaSetup(statusInput, options); }
    catch { throw new Error("SETUP_UNCERTAIN"); }
    finally { clearCredentials(statusInput); }
    if (!after.enrolled || after.container_id !== selected.reviewed.container_id ||
        !exactAmneziaIdentity(after, selected)) {
      throw new Error("SETUP_UNCERTAIN");
    }
    return amneziaIdentity({ protocol: 1, action: "enrolled", target: selected.target, enrolled: true,
      container_id: after.container_id, configured_clients: after.configured_clients,
      setup: after }, selected);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

export function setupReadInput(selected) {
  return { ...selected.login, target: selected.target, ...(selected.endpoint ?? {}),
    ...(selected.jump ? { host_key_blob: selected.host_key_blob, jump: { ...selected.jump } } : {}) };
}

export async function setupPreview(selected, options) {
  const input = setupReadInput(selected);
  try { return await previewAmneziaSetup(input, options); }
  finally { clearCredentials(input); }
}

export async function mutateAmneziaSetup(raw, action,
  { recheckAdmin = async () => {}, ...options } = {}) {
  let selected;
  try {
    selected = validateAmneziaSetupAction(raw, action);
    const fresh = await setupPreview(selected, options);
    if (!sameSetupReview(fresh, selected.reviewed, selected)) throw new Error("SETUP_CHANGED");
    await recheckAdmin();
    const suffix = action === "install" ? "install" : "arm --target " + selected.target +
      " --confirm-container-id " + selected.reviewed.container_id +
      " --confirm-maintenance-window " + AMNEZIA_CONFIRM[selected.target];
    const login = amneziaLogin(selected);
    const exact = (login.username === "root" ? "" : "/usr/bin/sudo -n -- ") +
      AMNEZIA_CONTROL_COMMAND + suffix;
    await executeFixedAmnezia(login, exact,
      (output) => safeControlResult(output, action, selected.target),
      { ...options, timeoutMs: options.timeoutMs ?? 150000, mutation: true,
        endpoint: selected.endpoint, jump: selected.jump });
    let after;
    try { after = await setupPreview(selected, options); }
    catch { throw new Error("SETUP_UNCERTAIN"); }
    if (!exactAmneziaIdentity(after, selected) ||
        after.container_id !== selected.reviewed.container_id ||
        (action === "install" && !after.installed_current) ||
        (action === "arm" && (after.marker !== "valid" || !after.socket_active ||
          !after.enrolled))) {
      throw new Error("SETUP_UNCERTAIN");
    }
    return amneziaIdentity({ protocol: 1, action: action === "install" ? "installed" : "armed",
      target: selected.target, setup: after }, selected);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}
