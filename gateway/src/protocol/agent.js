/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { SOVAGRID_MIN_PYTHON, SOVAGRID_MIN_SYSTEMD } from "./platform.js";
import { canonicalPrivate24, exactFields, validAgentFeatures } from "./common.js";
import { pinnedHostKeyBlob, validateTargetHostKey, validateTargetInstallPreview, validateTargetStatus, validateVpnActionRoute } from "./connection.js";
import { AGENT_ACTIONS, FINGERPRINT, HEX_SHA, PROVISION_FULL_REASONS, PROVISION_REASONS, UUID, VPN_JUMP_RESULT_FIELDS, WG_DEPENDENCIES, WG_REASONS } from "./constants.js";

export function validateAgentPayload(action, value) {
  if (!AGENT_ACTIONS.has(action)) throw new Error("INVALID_INPUT");
  if (action === "managed-monitoring-preview") {
    if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
    return {};
  }
  if (action === "managed-monitoring-apply") {
    if (!exactFields(value, ["confirm", "expected_review_sha256"]) || value.confirm !== true ||
        typeof value.expected_review_sha256 !== "string" || !HEX_SHA.test(value.expected_review_sha256)) {
      throw new Error("INVALID_INPUT");
    }
    return { confirm: true, expected_review_sha256: value.expected_review_sha256 };
  }
  if (action.startsWith("agent-features-")) {
    const apply = action === "agent-features-apply";
    const terminal = Object.hasOwn(value ?? {}, "permission");
    const selection = terminal ? ["permission", "terminal_enabled"] : ["features"];
    const target = validateVpnActionRoute(value, ["server_id", ...selection,
      ...(apply ? ["expected_review_sha256", "confirm"] : [])]);
    const validSelection = terminal ? value.permission === "terminal" &&
      (typeof value.terminal_enabled === "boolean" || value.terminal_enabled === null && !apply) :
      value.features === null && !apply || validAgentFeatures(value.features);
    if (typeof value.server_id !== "string" || !UUID.test(value.server_id) ||
        !validSelection ||
        apply && (value.confirm !== true || typeof value.expected_review_sha256 !== "string" ||
          !HEX_SHA.test(value.expected_review_sha256))) throw new Error("INVALID_INPUT");
    return { ...target, server_id: value.server_id,
      ...(terminal ? { permission: "terminal", terminal_enabled: value.terminal_enabled } :
        { features: value.features === null ? null : { ...value.features } }),
      ...(apply ? { expected_review_sha256: value.expected_review_sha256, confirm: true } : {}) };
  }
  if (action.startsWith("amnezia-provision-")) {
    const configFields = ["listen_port", "subnet", "route_mode"];
    const fields = action === "amnezia-provision-apply" ?
      [...configFields, "expected_state", "confirm"] :
      action === "amnezia-provision-recover" ? ["confirm"] : configFields;
    const target = validateVpnActionRoute(value, fields);
    if (action === "amnezia-provision-recover") {
      if (value.confirm !== true) throw new Error("INVALID_INPUT");
      return { ...target, confirm: true };
    }
    if (!Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
        !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode)) {
      throw new Error("INVALID_INPUT");
    }
    const configured = { ...target, listen_port: value.listen_port,
      subnet: value.subnet, route_mode: value.route_mode };
    if (action === "amnezia-provision-preview") return configured;
    if (typeof value.expected_state !== "string" || !HEX_SHA.test(value.expected_state) ||
        value.confirm !== true) throw new Error("INVALID_INPUT");
    return { ...configured, expected_state: value.expected_state, confirm: true };
  }
  if (action.startsWith("wg-control-")) {
    const fields = action === "wg-control-apply" ? ["expected", "confirm"] :
      action === "wg-control-recover" ? ["confirm"] : [];
    const target = validateVpnActionRoute(value, fields);
    if (action === "wg-control-preview") return target;
    if (value.confirm !== true) throw new Error("INVALID_INPUT");
    if (action === "wg-control-recover") return { ...target, confirm: true };
    if (!exactFields(value.expected, ["state_revision", "source_revision"]) ||
        !["state_revision", "source_revision"].every((key) =>
          typeof value.expected[key] === "string" && HEX_SHA.test(value.expected[key]))) {
      throw new Error("INVALID_INPUT");
    }
    return { ...target, expected: { state_revision: value.expected.state_revision,
      source_revision: value.expected.source_revision }, confirm: true };
  }
  if (action.startsWith("vpn-source-")) {
    const maintenance = Object.hasOwn(value ?? {}, "maintenance");
    const fields = action === "vpn-source-apply" ? ["expected", ...(maintenance ? ["maintenance"] : [])] : [];
    if (maintenance && value.maintenance !== true) throw new Error("INVALID_INPUT");
    const target = validateVpnActionRoute(value, fields);
    if (action !== "vpn-source-apply") return target;
    const expectedFields = ["source_manifest_sha256", "installed_sha256", "state_sha256", "candidate_sha256"];
    if (!exactFields(value.expected, expectedFields) ||
        expectedFields.some((key) => typeof value.expected[key] !== "string" || !HEX_SHA.test(value.expected[key]))) {
      throw new Error("INVALID_INPUT");
    }
    return { ...target, expected: Object.fromEntries(expectedFields.map((key) => [key, value.expected[key]])),
      ...(maintenance ? { maintenance: true } : {}) };
  }
  if (action === "prepare") {
    const withJump = Object.hasOwn(value ?? {}, "jump");
    const preview = withJump ? Object.fromEntries(Object.entries(value)
      .filter(([key]) => key !== "host_key_blob" && key !== "jump")) : value;
    if (withJump) preview.jump = Object.fromEntries(Object.entries(value.jump ?? {})
      .filter(([key]) => key !== "host_key_blob"));
    const selected = validateTargetInstallPreview(preview);
    if (withJump && (!exactFields(value.jump, ["host", "port", "username", "method",
          "fingerprint", "password", "private_key", "passphrase", "host_key_blob"]) ||
        Object.keys(value).length !== 14 || !Object.hasOwn(value, "host_key_blob"))) {
      throw new Error("INVALID_INPUT");
    }
    if (withJump) {
      pinnedHostKeyBlob(value.host_key_blob, selected.fingerprint);
      pinnedHostKeyBlob(value.jump.host_key_blob, selected.jump.fingerprint);
    }
    return { host: selected.host, port: selected.port, username: selected.username,
      method: selected.method, fingerprint: selected.fingerprint,
      password: selected.password, private_key: selected.private_key, passphrase: selected.passphrase,
      name: selected.name, hub_host: selected.hub_endpoint.host,
      hub_port: selected.hub_endpoint.port, local_port: selected.hub_endpoint.local_port,
      ...(withJump ? { host_key_blob: value.host_key_blob,
        jump: { ...selected.jump, host_key_blob: value.jump.host_key_blob } } : {}) };
  }
  if (action === "resume") {
    const fields = ["request_id", "host", "port", "username", "method", "fingerprint",
      "password", "private_key", "passphrase"];
    const withJump = Object.hasOwn(value ?? {}, "jump");
    if (!exactFields(value, withJump ? [...fields, "host_key_blob", "jump"] : fields) ||
        typeof value.request_id !== "string" ||
        !UUID.test(value.request_id)) throw new Error("INVALID_INPUT");
    const target = validateTargetStatus(Object.fromEntries(fields.slice(1).map((key) => [key, value[key]])));
    if (!withJump) return { request_id: value.request_id, ...target };
    if (!exactFields(value.jump, ["host", "port", "username", "method", "fingerprint",
      "password", "private_key", "passphrase", "host_key_blob"])) throw new Error("INVALID_INPUT");
    const jump = validateTargetStatus(Object.fromEntries(fields.slice(1).map((key) =>
      [key, value.jump[key]])));
    pinnedHostKeyBlob(value.host_key_blob, target.fingerprint);
    pinnedHostKeyBlob(value.jump.host_key_blob, jump.fingerprint);
    return { request_id: value.request_id, ...target, host_key_blob: value.host_key_blob,
      jump: { ...jump, host_key_blob: value.jump.host_key_blob } };
  }
  if (action === "apply" || action === "cleanup") {
    if (!exactFields(value, ["request_id", "expected_revision"]) ||
        typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
        !Number.isSafeInteger(value.expected_revision) || value.expected_revision < 1) {
      throw new Error("INVALID_INPUT");
    }
    return { request_id: value.request_id, expected_revision: value.expected_revision };
  }
  if (action === "status" || action === "interrupt") {
    if (action === "interrupt" && exactFields(value, [])) return {};
    if (!exactFields(value, ["request_id"]) ||
        typeof value.request_id !== "string" || !UUID.test(value.request_id)) {
      throw new Error("INVALID_INPUT");
    }
    return { request_id: value.request_id };
  }
  if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
  return {};
}

export function safeAgentRecord(value) {
  const phases = ["prepared", "transport_ready", "registered", "active"];
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
      typeof value.name !== "string" || !value.name || value.name.length > 80 ||
      !phases.includes(value.phase) || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Number.isSafeInteger(value.created_at) || value.created_at < 1 ||
      !Number.isSafeInteger(value.updated_at) || value.updated_at < value.created_at ||
      typeof value.cleanup_required !== "boolean" || typeof value.recoverable !== "boolean" ||
      value.server_id !== null && (typeof value.server_id !== "string" || !UUID.test(value.server_id)) ||
      value.registration_state !== null && !["pending", "active", "cancelled"].includes(value.registration_state)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { protocol: 1, request_id: value.request_id, name: value.name, phase: value.phase,
    revision: value.revision, created_at: value.created_at, updated_at: value.updated_at,
    cleanup_required: value.cleanup_required, server_id: value.server_id,
    registration_state: value.registration_state, recoverable: value.recoverable };
}

export function safeVpnJumpPins(value) {
  const count = VPN_JUMP_RESULT_FIELDS.filter((field) => Object.hasOwn(value, field)).length;
  if (count === 0) return { fields: [], values: {} };
  if (count !== VPN_JUMP_RESULT_FIELDS.length ||
      typeof value.jump_host !== "string" ||
      !Number.isSafeInteger(value.jump_port) || value.jump_port < 1 || value.jump_port > 65535 ||
      typeof value.jump_host_key_fingerprint !== "string" ||
      !FINGERPRINT.test(value.jump_host_key_fingerprint)) throw new Error("INSTALLER_UNAVAILABLE");
  const endpoint = validateTargetHostKey({ host: value.jump_host, port: value.jump_port });
  return { fields: VPN_JUMP_RESULT_FIELDS,
    values: { jump_host: endpoint.host, jump_port: value.jump_port,
      jump_host_key_fingerprint: value.jump_host_key_fingerprint } };
}

export function safeVpnSourceResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.protocol !== 1 || value.scope !== "entered_target" ||
      typeof value.host !== "string" || !Number.isSafeInteger(value.port) ||
      value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" ||
      !FINGERPRINT.test(value.host_key_fingerprint)) throw new Error("INSTALLER_UNAVAILABLE");
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  if (action === "vpn-source-preview") {
    const hashes = ["source_manifest_sha256", "candidate_sha256", "installed_sha256", "state_sha256"];
    const maintenance = Object.hasOwn(value, "maintenance_required");
    if (!exactFields(value, [...baseFields, ...hashes, "expected", "change",
          "temporary_writes", "activation_writes", "cleanup_required", ...(maintenance ? ["maintenance_required"] : [])]) ||
        (maintenance && (value.maintenance_required !== true || value.change !== "update")) ||
        hashes.some((key) => typeof value[key] !== "string" || !HEX_SHA.test(value[key])) ||
        !exactFields(value.expected, hashes) ||
        hashes.some((key) => value.expected[key] !== value[key]) ||
        !["install", "update", "current"].includes(value.change) ||
        value.temporary_writes !== true || value.activation_writes !== false ||
        typeof value.cleanup_required !== "boolean") throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, ...Object.fromEntries(hashes.map((key) => [key, value[key]])),
      expected: Object.fromEntries(hashes.map((key) => [key, value[key]])),
      change: value.change, temporary_writes: true, activation_writes: false,
      cleanup_required: value.cleanup_required, ...(maintenance ? { maintenance_required: true } : {}) };
  }
  if (action === "vpn-source-apply") {
    if (!exactFields(value, [...baseFields, "installed", "changed", "cleanup_required",
          "source_manifest_sha256", "candidate_sha256"]) ||
        value.installed !== true || typeof value.changed !== "boolean" ||
        typeof value.cleanup_required !== "boolean" ||
        typeof value.source_manifest_sha256 !== "string" || !HEX_SHA.test(value.source_manifest_sha256) ||
        typeof value.candidate_sha256 !== "string" || !HEX_SHA.test(value.candidate_sha256)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, installed: true, changed: value.changed,
      cleanup_required: value.cleanup_required,
      source_manifest_sha256: value.source_manifest_sha256,
      candidate_sha256: value.candidate_sha256 };
  }
  if (!exactFields(value, [...baseFields, "recovered"]) ||
      value.recovered !== true && value.recovered !== false) throw new Error("INSTALLER_UNAVAILABLE");
  return { ...base, recovered: value.recovered };
}

export function safeWgControlResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      value.scope !== "entered_target" || typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" || !FINGERPRINT.test(value.host_key_fingerprint)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  if (action === "wg-control-preview") {
    const fullFields = ["schema_version", "action", "writes", "state_revision", "source_revision",
      "installed_current", "socket_active", "service_active", "socket_enabled", "pending_recovery",
      "inventory_timer_active", "inventory_timer_enabled", "inventory_snapshot_present",
      "missing_dependencies", "apparmor_profile_present", "can_apply", "requires_service_restart"];
    const full = exactFields(value, [...baseFields, ...fullFields]) ||
      exactFields(value, [...baseFields, ...fullFields, "reason"]);
    if (value.schema_version !== 1 || value.action !== "preview" || value.writes !== false) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    if (full) {
      const booleanFields = ["installed_current", "socket_active", "service_active", "socket_enabled",
        "pending_recovery", "inventory_timer_active", "inventory_timer_enabled",
        "inventory_snapshot_present", "apparmor_profile_present", "can_apply", "requires_service_restart"];
      if (!["state_revision", "source_revision"].every((key) => typeof value[key] === "string" && HEX_SHA.test(value[key])) ||
          booleanFields.some((key) => typeof value[key] !== "boolean") ||
          !Array.isArray(value.missing_dependencies) || value.missing_dependencies.length > WG_DEPENDENCIES.size ||
          new Set(value.missing_dependencies).size !== value.missing_dependencies.length ||
          value.missing_dependencies.some((name) => !WG_DEPENDENCIES.has(name)) ||
          (Object.hasOwn(value, "reason") ?
            !["RECOVERY_REQUIRED", "CONTROL_ACTIVE"].includes(value.reason) || value.can_apply !== false :
            value.can_apply !== true)) throw new Error("INSTALLER_UNAVAILABLE");
      return { ...base, ...Object.fromEntries(fullFields.map((key) => [key, value[key]])),
        ...(Object.hasOwn(value, "reason") ? { reason: value.reason } : {}) };
    }
    if (!exactFields(value, [...baseFields, "schema_version", "action", "writes",
          "can_apply", "pending_recovery", "reason"]) || value.can_apply !== false ||
        typeof value.pending_recovery !== "boolean" || !WG_REASONS.has(value.reason)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, schema_version: 1, action: "preview", writes: false,
      can_apply: false, pending_recovery: value.pending_recovery, reason: value.reason };
  }
  if (action === "wg-control-apply") {
    if (!exactFields(value, [...baseFields, "action", "socket_active", "service_active",
          "vpn_interface_changed", "inventory_timer_active", "inventory_snapshot_present", "source_revision"]) ||
        value.action !== "installed" || value.socket_active !== true || value.service_active !== true ||
        value.vpn_interface_changed !== false || value.inventory_timer_active !== true ||
        value.inventory_snapshot_present !== true || typeof value.source_revision !== "string" ||
        !HEX_SHA.test(value.source_revision)) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, action: "installed", socket_active: true, service_active: true,
      vpn_interface_changed: false, inventory_timer_active: true, inventory_snapshot_present: true,
      source_revision: value.source_revision };
  }
  if (!exactFields(value, [...baseFields, "action", "changed"]) ||
      value.action !== "recovered" || typeof value.changed !== "boolean") {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...base, action: "recovered", changed: value.changed };
}

export function safeAmneziaProvisionResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      value.scope !== "entered_target" || typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" || !FINGERPRINT.test(value.host_key_fingerprint)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  const common = [...baseFields, "schema_version", "action"];
  if (value.schema_version !== 1) throw new Error("INSTALLER_UNAVAILABLE");
  if (action === "amnezia-provision-preview") {
    const fullFields = ["writes", "target", "container", "listen_port", "subnet", "route_mode",
      "image_digest", "image_cached", "state_revision", "can_apply"];
    const full = exactFields(value, [...common, ...fullFields]) ||
      exactFields(value, [...common, ...fullFields, "reason"]);
    if (value.action !== "preview" || value.writes !== false || value.target !== "awg2" ||
        value.container !== "amnezia-awg2" || typeof value.can_apply !== "boolean") {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    if (full) {
      if (!Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
          !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode) ||
          typeof value.image_digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.image_digest) ||
          typeof value.image_cached !== "boolean" ||
          typeof value.state_revision !== "string" || !HEX_SHA.test(value.state_revision) ||
          (value.can_apply ? Object.hasOwn(value, "reason") : !PROVISION_FULL_REASONS.has(value.reason))) {
        throw new Error("INSTALLER_UNAVAILABLE");
      }
      return { ...base, schema_version: 1, action: "preview", writes: false, target: "awg2",
        container: "amnezia-awg2", listen_port: value.listen_port, subnet: value.subnet,
        route_mode: value.route_mode, image_digest: value.image_digest,
        image_cached: value.image_cached, state_revision: value.state_revision,
        can_apply: value.can_apply, ...(value.reason ? { reason: value.reason } : {}) };
    }
    if (!exactFields(value, [...common, "writes", "target", "container", "can_apply", "reason"]) ||
        value.can_apply !== false || !PROVISION_REASONS.has(value.reason)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, schema_version: 1, action: "preview", writes: false, target: "awg2",
      container: "amnezia-awg2", can_apply: false, reason: value.reason };
  }
  if (action === "amnezia-provision-apply") {
    if (!exactFields(value, [...common, "target", "container", "container_id", "image_id",
          "listen_port", "subnet", "route_mode", "recovery_required"]) ||
        value.action !== "installed" || value.target !== "awg2" || value.container !== "amnezia-awg2" ||
        typeof value.container_id !== "string" || !HEX_SHA.test(value.container_id) ||
        typeof value.image_id !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.image_id) ||
        !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
        !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode) ||
        value.recovery_required !== false) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, schema_version: 1, action: "installed", target: "awg2",
      container: "amnezia-awg2", container_id: value.container_id, image_id: value.image_id,
      listen_port: value.listen_port, subnet: value.subnet, route_mode: value.route_mode,
      recovery_required: false };
  }
  if (!exactFields(value, [...common, "changed", "installed"]) &&
      !exactFields(value, [...common, "changed", "installed", "container_id"]) ||
      value.action !== "recovered" || typeof value.changed !== "boolean" ||
      typeof value.installed !== "boolean" ||
      (Object.hasOwn(value, "container_id") &&
        (value.installed !== true || typeof value.container_id !== "string" || !HEX_SHA.test(value.container_id)))) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...base, schema_version: 1, action: "recovered", changed: value.changed,
    installed: value.installed, ...(value.container_id ? { container_id: value.container_id } : {}) };
}

export function safeAgentFeaturesResult(action, value) {
  const operation = action === "agent-features-preview" ? "preview" : "applied";
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("INSTALLER_UNAVAILABLE");
  const route = safeVpnJumpPins(value);
  const terminal = Object.hasOwn(value, "permission");
  const baseFields = ["protocol", "action", "scope", "host", "port", "host_key_fingerprint", ...route.fields,
    "server_id", "kind", "current", "desired", "hub_enabled", "hub_revision", "source_manifest_sha256",
    ...(terminal ? ["permission", "terminal_access"] : [])];
  const fields = operation === "preview" ? ["can_apply", "change_required", "recovery_required",
    "pending_features", "review_sha256", "temporary_writes", "activation_writes"] :
    ["applied", "changed", "fresh_metric_verified", "cleanup_required"];
  if (!exactFields(value, [...baseFields, ...fields]) || value.protocol !== 1 || value.action !== operation ||
      value.scope !== "entered_target" || value.kind !== "agent_only" ||
      typeof value.server_id !== "string" || !UUID.test(value.server_id) ||
      !FINGERPRINT.test(value.host_key_fingerprint) || !validAgentFeatures(value.current, terminal) ||
      !validAgentFeatures(value.desired, terminal) || typeof value.hub_enabled !== "boolean" ||
      !Number.isSafeInteger(value.hub_revision) || value.hub_revision < 0 ||
      typeof value.source_manifest_sha256 !== "string" || !HEX_SHA.test(value.source_manifest_sha256)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const policy = value.terminal_access;
  if (terminal && (value.permission !== "terminal" || !exactFields(policy, ["enabled", "mode"]) ||
      typeof policy.enabled !== "boolean" || !["legacy", "explicit"].includes(policy.mode) ||
      (policy.mode === "legacy" && policy.enabled !== value.hub_enabled) ||
      ["commands", "files"].some((key) => value.current[key] !== value.desired[key]))) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  if (operation === "preview" ?
      ["can_apply", "change_required", "recovery_required"].some((key) => typeof value[key] !== "boolean") ||
      value.pending_features !== null && !validAgentFeatures(value.pending_features, terminal) ||
      value.review_sha256 !== null && (typeof value.review_sha256 !== "string" || !HEX_SHA.test(value.review_sha256)) ||
      value.can_apply && value.review_sha256 === null ||
      value.temporary_writes !== true || value.activation_writes !== false :
      value.applied !== true || typeof value.changed !== "boolean" || value.fresh_metric_verified !== true ||
      value.cleanup_required !== false ||
      (terminal ? policy.mode !== "explicit" || policy.enabled !== value.desired.terminal :
        value.hub_enabled !== value.desired.commands) ||
      ["commands", "terminal", "files"].some((key) => value.current[key] !== value.desired[key])) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...Object.fromEntries([...baseFields, ...fields].map((key) => [key, value[key]])),
    host: endpoint.host, ...route.values };
}

export function agentFeaturesMatchesRequest(result, payload) {
  if (result.permission !== payload.permission || result.server_id !== payload.server_id) return false;
  const terminal = payload.permission === "terminal";
  const selected = terminal ? payload.terminal_enabled : payload.features;
  if (selected === null) return result.action === "preview" && result.can_apply === false &&
    result.review_sha256 === null;
  if (terminal) return result.desired.terminal === selected;
  return ["commands", "terminal", "files"].every((key) => result.desired[key] === selected[key]);
}

export function validServerPlatform(platform) {
  if (!platform || typeof platform !== "object" || Array.isArray(platform)) return false;
  const legacy = Object.hasOwn(platform, "ubuntu_version");
  const keys = legacy ? ["ubuntu_version", "python_version", "systemd_version"] :
    ["distribution", "version", "python_version", "systemd_version"];
  if (Object.keys(platform).length !== keys.length || keys.some((key) =>
      !Object.hasOwn(platform, key) || typeof platform[key] !== "string" || platform[key].length > 64)) return false;
  const distribution = legacy ? "ubuntu" : platform.distribution;
  const version = legacy ? platform.ubuntu_version : platform.version;
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(distribution) ||
      !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version)) return false;
  const [minimumMajor, minimumMinor] = SOVAGRID_MIN_PYTHON.split(".").map(Number);
  const python = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$/.exec(platform.python_version);
  if (!python || python.slice(1).filter((part) => part !== undefined).some((part) => !Number.isSafeInteger(Number(part))) ||
      Number(python[1]) < minimumMajor || Number(python[1]) === minimumMajor && Number(python[2]) < minimumMinor) return false;
  return /^(0|[1-9][0-9]*)$/.test(platform.systemd_version) &&
    Number.isSafeInteger(Number(platform.systemd_version)) && Number(platform.systemd_version) >= Number(SOVAGRID_MIN_SYSTEMD);
}

export function safeAgentResult(action, value) {
  if (action.startsWith("managed-monitoring-")) {
    const preview = action === "managed-monitoring-preview";
    const fields = ["protocol", "action", "state", "image_version", ...(preview ? ["review_sha256"] : [])];
    if (!exactFields(value, fields) || value.protocol !== 1 || value.image_version !== "3.16.0" ||
        (preview ? value.action !== "preview" || !["absent", "ready", "needs_reconcile"].includes(value.state) ||
          typeof value.review_sha256 !== "string" || !HEX_SHA.test(value.review_sha256) :
          value.action !== "applied" || value.state !== "ready")) throw new Error("INSTALLER_UNAVAILABLE");
    return Object.fromEntries(fields.map((key) => [key, value[key]]));
  }
  if (action.startsWith("agent-features-")) return safeAgentFeaturesResult(action, value);
  if (action.startsWith("amnezia-provision-")) return safeAmneziaProvisionResult(action, value);
  if (action.startsWith("wg-control-")) return safeWgControlResult(action, value);
  if (action.startsWith("vpn-source-")) return safeVpnSourceResult(action, value);
  if (action === "list") {
    if (!Array.isArray(value) || value.length > 256) throw new Error("INSTALLER_UNAVAILABLE");
    return value.map(safeAgentRecord);
  }
  if (action === "interrupt") {
    if (!value || value.protocol !== 1 || value.cancel_requested !== true ||
        value.request_id !== null && (typeof value.request_id !== "string" || !UUID.test(value.request_id))) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { protocol: 1, request_id: value.request_id, cancel_requested: true };
  }
  if (action === "cleanup" && value?.removed === true) {
    if (value.protocol !== 1 || typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
        value.active !== false) throw new Error("INSTALLER_UNAVAILABLE");
    return { protocol: 1, request_id: value.request_id, removed: true, active: false };
  }
  const record = safeAgentRecord(value);
  if (action === "prepare" || action === "resume") {
    if (value.writes !== true || value.activation_writes !== false ||
        typeof value.hub_fingerprint !== "string" ||
        !FINGERPRINT.test(value.hub_fingerprint) || !validServerPlatform(value.platform) ||
        !value.source_commits || typeof value.source_commits !== "object" ||
        Array.isArray(value.source_commits)) throw new Error("INSTALLER_UNAVAILABLE");
    const components = ["sovagrid-blueprint", "sovagrid-hub", "sovagrid-web",
      "sovagrid-agent", "sovagrid-vpn"];
    if (Object.keys(value.source_commits).length !== components.length ||
        components.some((key) => !/^[0-9a-f]{40}$/.test(value.source_commits[key]))) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...record, writes: true, activation_writes: false,
      hub_fingerprint: value.hub_fingerprint,
      platform: { ...value.platform },
      source_commits: Object.fromEntries(components.map((key) => [key, value.source_commits[key]])) };
  }
  if (action === "cleanup") {
    if (value.removed !== false || value.active !== true) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...record, removed: false, active: true };
  }
  return record;
}
