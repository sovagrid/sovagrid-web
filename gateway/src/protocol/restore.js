/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";

import { exactFields } from "./common.js";
import { validateVpnActionRoute } from "./connection.js";
import { FINGERPRINT, HEX_SHA, RESTORE_ACTIONS, RESTORE_CHUNK, RESTORE_ERRORS, RESTORE_ID, RESTORE_LIMITS, USERNAME } from "./constants.js";

export function restoreArtifacts(value, received = false) {
  if (!exactFields(value, Object.keys(RESTORE_LIMITS))) throw new Error("INVALID_INPUT");
  for (const [part, item] of Object.entries(value)) {
    if (!exactFields(item, received ? ["bytes", "sha256", "received", "complete"] : ["bytes", "sha256"]) ||
        !Number.isSafeInteger(item.bytes) || item.bytes < 1 || item.bytes > RESTORE_LIMITS[part] ||
        typeof item.sha256 !== "string" || !HEX_SHA.test(item.sha256) ||
        received && (!Number.isSafeInteger(item.received) || item.received < 0 || item.received > item.bytes ||
          typeof item.complete !== "boolean" || item.complete !== (item.received === item.bytes))) {
      throw new Error("INVALID_INPUT");
    }
  }
  if (Object.values(value).reduce((total, item) => total + item.bytes, 0) > 16 * 1024 ** 3)
    throw new Error("INVALID_INPUT");
  return value;
}

export function validateRestorePayload(action, value) {
  if (!RESTORE_ACTIONS.has(action)) throw new Error("INVALID_INPUT");
  const id = (item) => typeof item === "string" && RESTORE_ID.test(item);
  if (action === "list") {
    if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
    return {};
  }
  if (action === "import-init") {
    if (!exactFields(value, ["source_id", "archive_id", "artifacts"]) ||
        !id(value.source_id) || !id(value.archive_id)) throw new Error("INVALID_INPUT");
    restoreArtifacts(value.artifacts);
    return value;
  }
  if (action === "import-chunk") {
    if (!exactFields(value, ["source_id", "part", "offset", "length", "sha256"]) ||
        !id(value.source_id) || !Object.hasOwn(RESTORE_LIMITS, value.part) ||
        !Number.isSafeInteger(value.offset) || value.offset < 0 ||
        !Number.isSafeInteger(value.length) || value.length < 1 || value.length > RESTORE_CHUNK ||
        value.offset + value.length > RESTORE_LIMITS[value.part] ||
        typeof value.sha256 !== "string" || !HEX_SHA.test(value.sha256)) throw new Error("INVALID_INPUT");
    return value;
  }
  if (["status", "import-status", "import-delete"].includes(action)) {
    const key = action === "status" ? "operation_id" : "source_id";
    if (!exactFields(value, [key, ...(action === "import-delete" ? ["confirm"] : [])]) ||
        !id(value[key]) || action === "import-delete" && value.confirm !== true) throw new Error("INVALID_INPUT");
    return value;
  }
  const fields = ["operation_id", ...(action === "prepare" ? ["source"] :
    ["start", "recover", "retry"].includes(action) ? ["expected_revision", "confirm",
      ...(action === "start" ? ["apply_review_sha256"] : action === "retry" ? ["terminal_sha256"] : [])] : [])];
  const selected = validateVpnActionRoute(value, fields);
  if (!id(value.operation_id)) throw new Error("INVALID_INPUT");
  if (action === "prepare" && (!exactFields(value.source, ["kind", "id"]) ||
      !["backup", "upload"].includes(value.source.kind) || !id(value.source.id))) throw new Error("INVALID_INPUT");
  if (["start", "recover", "retry"].includes(action)) {
    if (value.confirm !== true || typeof value.expected_revision !== "string" || !HEX_SHA.test(value.expected_revision) ||
        action === "start" && (typeof value.apply_review_sha256 !== "string" || !HEX_SHA.test(value.apply_review_sha256)) ||
        action === "retry" && (typeof value.terminal_sha256 !== "string" || !HEX_SHA.test(value.terminal_sha256))) throw new Error("INVALID_INPUT");
  }
  return { ...selected, ...Object.fromEntries(fields.map((key) => [key, value[key]])) };
}

export function safeRestoreResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.protocol !== "sovagrid-web-restore-v1") throw new Error("INSTALLER_UNAVAILABLE");
  if (action === "list") {
    if (!exactFields(value, ["protocol", "operations"]) || !Array.isArray(value.operations) || value.operations.length > 8)
      throw new Error("INSTALLER_UNAVAILABLE");
    return { protocol: value.protocol, operations: value.operations.map((item) => safeRestoreResult("status", item)) };
  }
  if (action.startsWith("import-")) {
    if (typeof value.source_id !== "string" || !RESTORE_ID.test(value.source_id)) throw new Error("INSTALLER_UNAVAILABLE");
    if (action === "import-delete") {
      if (!exactFields(value, ["protocol", "source_id", "deleted"]) || value.deleted !== true) throw new Error("INSTALLER_UNAVAILABLE");
      return value;
    }
    try { restoreArtifacts(value.artifacts, true); } catch { throw new Error("INSTALLER_UNAVAILABLE"); }
    if (!exactFields(value, ["protocol", "source_id", "archive_id", "max_chunk_bytes", "pending_chunk", "complete", "artifacts"]) ||
        typeof value.archive_id !== "string" || !RESTORE_ID.test(value.archive_id) ||
        value.max_chunk_bytes !== RESTORE_CHUNK || typeof value.complete !== "boolean" ||
        value.complete !== Object.values(value.artifacts).every((item) => item.complete)) throw new Error("INSTALLER_UNAVAILABLE");
    if (value.pending_chunk !== null) {
      try { validateRestorePayload("import-chunk", { source_id: value.source_id, ...value.pending_chunk }); }
      catch { throw new Error("INSTALLER_UNAVAILABLE"); }
    }
    return value;
  }
  const fields = ["protocol", "operation_id", "created_at", "source", "archive_id", "route", "phase", "worker_active",
    "progress", "target", "error", "expected_revision"];
  if (!exactFields(value, fields) || typeof value.operation_id !== "string" || !RESTORE_ID.test(value.operation_id) ||
      typeof value.archive_id !== "string" || !RESTORE_ID.test(value.archive_id) ||
      !Number.isSafeInteger(value.created_at) || value.created_at < 1 || value.created_at > 253402300799 ||
      !exactFields(value.source, ["kind", "id"]) || !["backup", "upload"].includes(value.source.kind) ||
      typeof value.source.id !== "string" || !RESTORE_ID.test(value.source.id) ||
      typeof value.phase !== "string" || !/^[a-z_]{1,48}$/.test(value.phase) ||
      typeof value.worker_active !== "boolean" || typeof value.progress !== "string" || value.progress.length > 256 ||
      typeof value.expected_revision !== "string" || !HEX_SHA.test(value.expected_revision) ||
      value.error !== null && !RESTORE_ERRORS.has(value.error)) throw new Error("INSTALLER_UNAVAILABLE");
  const routeFields = ["host", "port", "username", "fingerprint"];
  const route = value.route;
  if (!exactFields(route, [...routeFields, ...(Object.hasOwn(route ?? {}, "jump") ? ["jump"] : [])]) ||
      typeof route.host !== "string" || route.host.length > 253 || !Number.isSafeInteger(route.port) ||
      route.port < 1 || route.port > 65535 || typeof route.username !== "string" || !USERNAME.test(route.username) ||
      typeof route.fingerprint !== "string" || !FINGERPRINT.test(route.fingerprint) ||
      route.jump && (!exactFields(route.jump, routeFields) || typeof route.jump.host !== "string" ||
        route.jump.host.length > 253 || !Number.isSafeInteger(route.jump.port) || route.jump.port < 1 || route.jump.port > 65535 ||
        typeof route.jump.username !== "string" || !USERNAME.test(route.jump.username) ||
        typeof route.jump.fingerprint !== "string" || !FINGERPRINT.test(route.jump.fingerprint))) throw new Error("INSTALLER_UNAVAILABLE");
  if (value.target !== null) {
    const target = value.target;
    const allowed = ["protocol", "operation_id", "archive_id", "request_sha256", "registered", "phase", "backend_supported",
      "target_ready", "apply_available", "blockers", "apply_review_sha256", "worker_active", "retry_available",
      "retry_in_progress", "terminal_sha256", "error", "preview"];
    if (!target || typeof target !== "object" || Array.isArray(target) || Object.keys(target).some((key) => !allowed.includes(key)) ||
        target.protocol !== "sovagrid-portable-restore-target-v1" || target.operation_id !== value.operation_id ||
        target.archive_id !== value.archive_id || typeof target.request_sha256 !== "string" || !HEX_SHA.test(target.request_sha256) ||
        typeof target.phase !== "string" || !/^[a-z_]{1,48}$/.test(target.phase) ||
        ["registered", "worker_active", "retry_available", "retry_in_progress"].some((key) =>
          Object.hasOwn(target, key) && typeof target[key] !== "boolean") ||
        ["apply_review_sha256", "terminal_sha256"].some((key) => Object.hasOwn(target, key) && target[key] !== null &&
          (typeof target[key] !== "string" || !HEX_SHA.test(target[key]))) ||
        target.error !== undefined && target.error !== null &&
          (typeof target.error !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(target.error)) ||
        !["backend_supported", "target_ready", "apply_available"].every((key) => typeof target[key] === "boolean") ||
        !Array.isArray(target.blockers) || target.blockers.length > 256 ||
        target.blockers.some((code) => typeof code !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(code)) ||
        target.apply_available && (!target.backend_supported || !target.target_ready || target.blockers.length ||
          typeof target.apply_review_sha256 !== "string" || !HEX_SHA.test(target.apply_review_sha256))) throw new Error("INSTALLER_UNAVAILABLE");
    if (target.preview !== undefined) {
      const preview = target.preview;
      if (!preview || typeof preview !== "object" || Array.isArray(preview) ||
          Object.keys(preview).some((key) => !["target_free_bytes", "required_free_bytes", "target_empty", "policy"].includes(key)) ||
          ["target_free_bytes", "required_free_bytes"].some((key) => Object.hasOwn(preview, key) &&
            (!Number.isSafeInteger(preview[key]) || preview[key] < 0)) ||
          Object.hasOwn(preview, "target_empty") && typeof preview.target_empty !== "boolean") throw new Error("INSTALLER_UNAVAILABLE");
      // The root adapter validates the full/v2 Core policy and exposes only
      // this public subset. Internal fields or extensions must not pass here.
      if (preview.policy !== undefined && (!exactFields(preview.policy,
          ["queued_jobs", "telegram_confirmations", "vpn", "public_address_override"]) ||
          preview.policy.queued_jobs !== "cancel" || preview.policy.telegram_confirmations !== "cancel" ||
          preview.policy.vpn !== "restore_configuration_down" || preview.policy.public_address_override !== false))
        throw new Error("INSTALLER_UNAVAILABLE");
    }
  }
  return value;
}
