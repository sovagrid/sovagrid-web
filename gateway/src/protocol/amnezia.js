/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";

import { canonicalSubnet, exactFields } from "./common.js";
import { validateLogin, validateTargetHostKey, validateVpnActionRoute } from "./connection.js";
import { AMNEZIA_CONFIRM, ENROLL_PREVIEW_FIELDS, FINGERPRINT, HEX_SHA, IMAGE_SHA, JUMP_REVIEW_FIELDS, REMOTE_REVIEW_FIELDS, SETUP_REVIEW_FIELDS } from "./constants.js";

export function validateAmneziaPreview(value) {
  const fields = amneziaConnectionFields(value);
  const remote = value && typeof value === "object" && !Array.isArray(value) &&
    (Object.hasOwn(value, "host") || Object.hasOwn(value, "port"));
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      !exactFields(value, fields) ||
      !["awg2", "wireguard"].includes(value.target)) {
    throw new Error("INVALID_INPUT");
  }
  const login = Object.fromEntries(["username", "method", "fingerprint", "password", "private_key", "passphrase"]
    .map((key) => [key, value[key]]));
  validateLogin(login);
  const route = Object.hasOwn(value, "jump") ? validateVpnActionRoute(value, ["target"]) : null;
  return { login, target: value.target,
    ...(remote ? { endpoint: validateTargetHostKey({ host: value.host, port: value.port }) } : {}),
    ...(route ? { jump: route.jump, host_key_blob: route.host_key_blob } : {}) };
}

export function amneziaConnectionFields(value) {
  return ["username", "method", "fingerprint", "password", "private_key", "passphrase", "target",
    ...(Object.hasOwn(value ?? {}, "host") || Object.hasOwn(value ?? {}, "port") ? ["host", "port"] : []),
    ...(Object.hasOwn(value ?? {}, "jump") ? ["host_key_blob", "jump"] : [])];
}

export function amneziaReviewRouteFields(selected) {
  return [...(selected.endpoint ? REMOTE_REVIEW_FIELDS : []),
    ...(selected.jump ? JUMP_REVIEW_FIELDS : [])];
}

export function amneziaIdentity(value, selected) {
  if (!selected.endpoint) return value;
  return { ...value, scope: "entered_target", host: selected.endpoint.host,
    port: selected.endpoint.port, host_key_fingerprint: selected.login.fingerprint,
    ...(selected.jump ? { jump_host: selected.jump.host, jump_port: selected.jump.port,
      jump_host_key_fingerprint: selected.jump.fingerprint } : {}) };
}

export function exactAmneziaIdentity(reviewed, selected) {
  return !selected.endpoint || (reviewed.scope === "entered_target" &&
    reviewed.host === selected.endpoint.host && reviewed.port === selected.endpoint.port &&
    reviewed.host_key_fingerprint === selected.login.fingerprint &&
    (selected.jump ? reviewed.jump_host === selected.jump.host &&
      reviewed.jump_port === selected.jump.port &&
      reviewed.jump_host_key_fingerprint === selected.jump.fingerprint :
      JUMP_REVIEW_FIELDS.every((key) => !Object.hasOwn(reviewed, key))));
}

export function safeAmneziaEnrollmentPreview(raw, target, fingerprint, endpoint = null) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNAVAILABLE"); }
  const identity = target === "awg2" ? ["amneziawg", "awg0"] : ["wireguard", "wg0"];
  const fields = ["target", "container_id", "image_id", "config_sha256", "table_sha256",
    "configured_clients", "protocol", "interface", "listen_port", "server_subnet"];
  if (!exactFields(value, fields) || value.target !== target || !HEX_SHA.test(value.container_id) ||
      !IMAGE_SHA.test(value.image_id) || !HEX_SHA.test(value.config_sha256) ||
      !HEX_SHA.test(value.table_sha256) || !Number.isSafeInteger(value.configured_clients) ||
      value.configured_clients < 0 || value.configured_clients > 4096 ||
      value.protocol !== identity[0] || value.interface !== identity[1] ||
      !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 ||
      value.listen_port > 65535 || !canonicalSubnet(value.server_subnet) ||
      !FINGERPRINT.test(fingerprint)) throw new Error("SETUP_UNAVAILABLE");
  return { protocol: 1, action: "enroll_preview", writes: false, target,
    container_id: value.container_id, image_id: value.image_id,
    config_sha256: value.config_sha256, table_sha256: value.table_sha256,
    configured_clients: value.configured_clients, vpn_protocol: value.protocol,
    interface: value.interface, listen_port: value.listen_port,
    server_subnet: value.server_subnet, host_key_fingerprint: fingerprint,
    reverify_required: true,
    ...(endpoint ? { scope: "entered_target", host: endpoint.host, port: endpoint.port } : {}) };
}

export function validateEnrollmentReview(value, selected) {
  const { target, login, endpoint } = selected;
  if (!exactFields(value, [...ENROLL_PREVIEW_FIELDS, ...amneziaReviewRouteFields(selected)]) || value.protocol !== 1 ||
      value.action !== "enroll_preview" || value.writes !== false ||
      value.reverify_required !== true || value.target !== target ||
      value.host_key_fingerprint !== login.fingerprint || !exactAmneziaIdentity(value, selected) ||
      !HEX_SHA.test(value.container_id) ||
      !IMAGE_SHA.test(value.image_id) || !HEX_SHA.test(value.config_sha256) ||
      !HEX_SHA.test(value.table_sha256) || !Number.isSafeInteger(value.configured_clients) ||
      value.configured_clients < 0 || value.configured_clients > 4096 ||
      value.vpn_protocol !== (target === "awg2" ? "amneziawg" : "wireguard") ||
      value.interface !== (target === "awg2" ? "awg0" : "wg0") ||
      !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 ||
      value.listen_port > 65535 || !canonicalSubnet(value.server_subnet)) {
    throw new Error("INVALID_INPUT");
  }
  return value;
}

export function validateAmneziaEnrollment(value) {
  const connectionFields = amneziaConnectionFields(value);
  if (!exactFields(value, [...connectionFields, "reviewed", "confirm"]) ||
      value.confirm !== "ENROLL_EXISTING_CONTAINER") {
    throw new Error("INVALID_INPUT");
  }
  const selected = validateAmneziaPreview(Object.fromEntries(connectionFields
    .map((key) => [key, value[key]])));
  return { ...selected, reviewed: validateEnrollmentReview(value.reviewed, selected) };
}

export function safeAmneziaPreview(raw, expectedTarget) {
  let value;
  try { value = JSON.parse(raw); }
  catch { throw new Error("SETUP_UNAVAILABLE"); }
  const target = value?.target;
  const marker = ["absent", "valid", "unsafe"];
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.schema_version !== 1 || value.action !== "preview" || value.writes !== false ||
      value.selected_target !== expectedTarget || !marker.includes(value.marker) ||
      !marker.includes(value.other_marker) ||
      ["socket_active", "service_active", "installer_ready", "installed_current", "can_arm"]
        .some((key) => typeof value[key] !== "boolean") ||
      !target || typeof target !== "object" || Array.isArray(target) ||
      typeof target.ready !== "boolean") {
    throw new Error("SETUP_UNAVAILABLE");
  }
  const result = { protocol: 1, target: expectedTarget, enrolled: target.ready,
    marker: value.marker, other_marker: value.other_marker,
    socket_active: value.socket_active, service_active: value.service_active,
    installer_ready: value.installer_ready, installed_current: value.installed_current,
    can_arm: value.can_arm };
  if (target.ready) {
    if (typeof target.container_id !== "string" || !/^[a-f0-9]{64}$/.test(target.container_id) ||
        !Number.isSafeInteger(target.configured_clients) || target.configured_clients < 0 ||
        !Array.isArray(target.owned_clients) || target.owned_clients.length > target.configured_clients) {
      throw new Error("SETUP_UNAVAILABLE");
    }
    result.container_id = target.container_id;
    result.configured_clients = target.configured_clients;
    result.owned_clients = target.owned_clients.length;
  } else {
    result.reason = target.reason === (expectedTarget === "awg2" ? "AWG2" : "WireGuard") + " is not enrolled"
      ? "NOT_ENROLLED" : "UNAVAILABLE";
  }
  return result;
}

export function safeEnrollmentResult(raw, reviewed) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNCERTAIN"); }
  if (!exactFields(value, ["target", "enrolled", "configured_clients"]) ||
      value.target !== reviewed.target || value.enrolled !== true ||
      value.configured_clients !== reviewed.configured_clients) throw new Error("SETUP_UNCERTAIN");
  return value;
}

export function validateAmneziaSetupAction(raw, action) {
  const connectionFields = amneziaConnectionFields(raw);
  if (!["install", "arm"].includes(action) ||
      !exactFields(raw, [...connectionFields, "reviewed", "confirm"])) {
    throw new Error("INVALID_INPUT");
  }
  const selected = validateAmneziaPreview(Object.fromEntries(connectionFields
    .map((key) => [key, raw[key]])));
  const value = raw.reviewed;
  if (raw.confirm !== (action === "install" ? "INSTALL_AMNEZIA_BROKER" :
      AMNEZIA_CONFIRM[selected.target]) ||
      !exactFields(value, [...SETUP_REVIEW_FIELDS, ...amneziaReviewRouteFields(selected),
        ...(selected.endpoint ? ["host_key_fingerprint"] : [])]) ||
      !exactAmneziaIdentity(value, selected) ||
      value.protocol !== 1 || value.target !== selected.target || value.enrolled !== true ||
      !HEX_SHA.test(value.container_id) || !["absent", "valid", "unsafe"].includes(value.marker) ||
      !["absent", "valid", "unsafe"].includes(value.other_marker) ||
      ["socket_active", "service_active", "installer_ready", "installed_current", "can_arm"]
        .some((key) => typeof value[key] !== "boolean") ||
      !Number.isSafeInteger(value.configured_clients) || value.configured_clients < 0 ||
      value.configured_clients > 100000 || !Number.isSafeInteger(value.owned_clients) ||
      value.owned_clients < 0 || value.owned_clients > value.configured_clients ||
      (action === "install" && (!value.installer_ready || value.installed_current ||
        value.marker !== "absent" || value.other_marker !== "absent" ||
        value.socket_active || value.service_active)) ||
      (action === "arm" && (!value.can_arm || !value.installed_current ||
        value.marker !== "absent"))) {
    throw new Error("INVALID_INPUT");
  }
  return { ...selected, reviewed: value };
}

export function sameSetupReview(current, reviewed, selected) {
  return [...SETUP_REVIEW_FIELDS, ...amneziaReviewRouteFields(selected),
    ...(selected.endpoint ? ["host_key_fingerprint"] : [])]
    .every((key) => current[key] === reviewed[key]);
}

export function safeControlResult(raw, action, target) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNCERTAIN"); }
  if (action === "install" && exactFields(value,
    ["action", "socket_active", "marker", "target_changed"]) &&
      value.action === "installed" && value.socket_active === false &&
      value.marker === "absent" && value.target_changed === false) return value;
  if (action === "arm" && exactFields(value,
    ["action", "socket_active", "marker", "selected_target", "target_changed"]) &&
      value.action === "armed" && value.socket_active === true &&
      value.marker === "valid" && value.selected_target === target &&
      value.target_changed === false) return value;
  throw new Error("SETUP_UNCERTAIN");
}
