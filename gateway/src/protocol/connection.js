/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { exactFields } from "./common.js";
import { FINGERPRINT, MAX_SSH_HOPS, USERNAME, VPN_CREDENTIAL_FIELDS } from "./constants.js";
import { createHash, timingSafeEqual } from "node:crypto";
import net from "node:net";

export function hostKey(key) {
  if (!Buffer.isBuffer(key) || key.length < 8 || key.length > 8192) {
    throw new Error("Invalid SSH host key");
  }
  const length = key.readUInt32BE(0);
  if (length < 4 || length > 96 || 4 + length > key.length) {
    throw new Error("Invalid SSH host key type");
  }
  const type = key.subarray(4, 4 + length).toString("ascii");
  if (!/^[A-Za-z0-9@._-]+$/.test(type)) throw new Error("Invalid SSH host key type");
  return { key_type: type, fingerprint: "SHA256:" + createHash("sha256").update(key).digest("base64").replace(/=+$/, "") };
}

export function sameFingerprint(actual, expected) {
  if (!FINGERPRINT.test(expected)) return false;
  return timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
}

export function pinnedHostKeyBlob(blob, fingerprint) {
  if (typeof blob !== "string" || blob.length < 12 || blob.length > 10924 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(blob)) throw new Error("INVALID_INPUT");
  const key = Buffer.from(blob, "base64");
  if (key.toString("base64") !== blob) throw new Error("INVALID_INPUT");
  let actual;
  try { actual = hostKey(key).fingerprint; }
  catch { throw new Error("INVALID_INPUT"); }
  if (!sameFingerprint(actual, fingerprint)) throw new Error("HOST_KEY_CHANGED");
  return blob;
}

export function validateLogin(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      !["username", "method", "fingerprint", "password", "private_key", "passphrase"].every((key) =>
        Object.hasOwn(value, key)) || Object.keys(value).length !== 6 ||
      typeof value.username !== "string" || !USERNAME.test(value.username) ||
      typeof value.fingerprint !== "string" || !FINGERPRINT.test(value.fingerprint) ||
      !["password", "private_key"].includes(value.method) ||
      typeof value.password !== "string" || typeof value.private_key !== "string" ||
      typeof value.passphrase !== "string") {
    throw new Error("INVALID_INPUT");
  }
  if (value.method === "password") {
    if (!value.password || value.password.length > 1024 || value.private_key || value.passphrase) {
      throw new Error("INVALID_INPUT");
    }
  } else if (!value.private_key || Buffer.byteLength(value.private_key, "utf8") > 65536 ||
             value.password || value.passphrase.length > 1024) {
    throw new Error("INVALID_INPUT");
  }
  return value;
}

function routeField(value, allowHops) {
  if (Object.hasOwn(value ?? {}, "hops") && allowHops) return "hops";
  return Object.hasOwn(value ?? {}, "jump") ? "jump" : null;
}

export function withRouteFields(fields, value, allowHops = false) {
  const field = routeField(value, allowHops);
  return field ? [...fields, field] : fields;
}

function validateRoutePrefix(value, allowHops) {
  switch (routeField(value, allowHops)) {
    case "jump":
      return { jump: validateTargetStatus(value.jump) };
    case "hops":
      if (!Array.isArray(value.hops) || value.hops.length > MAX_SSH_HOPS) {
        throw new Error("INVALID_INPUT");
      }
      return { hops: value.hops.map(validateTargetStatus) };
    default:
      return {};
  }
}

export function publicRouteHops(hops) {
  return hops ? { hops: hops.map(({ host, port, fingerprint }) => ({ host, port, fingerprint })) } : {};
}

export function validateTargetHostKey(value, { allowHops = false } = {}) {
  if (!exactFields(value, withRouteFields(["host", "port"], value, allowHops)) ||
      typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535) {
    throw new Error("INVALID_INPUT");
  }
  const host = value.host;
  if (!host || host.length > 253 || host !== host.trim() || host.includes("%") ||
      host.includes("[") || host.includes("]")) {
    throw new Error("INVALID_INPUT");
  }
  if (net.isIP(host) === 0) {
    // A hostname is an ASCII DNS name or a single-label local name. A
    // numeric-only string is ambiguous in resolver APIs and must be an IP.
    const labels = host.split(".");
    if (/^[0-9.]+$/.test(host) || labels.some((label) => label.length < 1 ||
        label.length > 63 || !/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label))) {
      throw new Error("INVALID_INPUT");
    }
  }
  const canonicalHost = net.isIP(host) === 6 ?
    new URL(`http://[${host}]/`).hostname.slice(1, -1) : host.toLowerCase();
  return { host: canonicalHost, port: value.port, ...validateRoutePrefix(value, allowHops) };
}

export function validateTargetStatus(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== 8 ||
      !["host", "port", "username", "method", "fingerprint", "password", "private_key", "passphrase"]
        .every((key) => Object.hasOwn(value, key))) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetHostKey({ host: value.host, port: value.port });
  if (typeof value.method === "string" && !["password", "private_key"].includes(value.method)) {
    throw new Error("UNSUPPORTED_AUTH_METHOD");
  }
  const login = Object.fromEntries(["username", "method", "fingerprint", "password", "private_key", "passphrase"]
    .map((key) => [key, value[key]]));
  validateLogin(login);
  return { ...target, ...login };
}

export function validateTargetRouteStatus(value, { allowHops = false } = {}) {
  const fields = ["host", "port", "username", "method", "fingerprint", "password",
    "private_key", "passphrase"];
  if (!exactFields(value, withRouteFields(fields, value, allowHops))) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetStatus(Object.fromEntries(fields.map((key) => [key, value[key]])));
  return { target, jump: null, ...validateRoutePrefix(value, allowHops) };
}

export function validateTargetInstallPreview(value) {
  const fields = ["host", "port", "username", "method", "fingerprint", "password",
    "private_key", "passphrase", "name", "hub_host", "hub_port", "local_port"];
  const withJump = Object.hasOwn(value ?? {}, "jump");
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== fields.length + Number(withJump) ||
      fields.some((key) => !Object.hasOwn(value, key))) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetStatus(Object.fromEntries(fields.slice(0, 8).map((key) => [key, value[key]])));
  const jump = withJump ? validateTargetStatus(value.jump) : null;
  if (typeof value.name !== "string" || value.name.length < 1 || value.name.length > 80 ||
      value.name !== value.name.trim() || value.name.includes("PRIVATE KEY") ||
      [...value.name].some((char) => char !== " " && /[\p{C}\p{Z}]/u.test(char))) {
    throw new Error("INVALID_INPUT");
  }
  const hubHost = value.hub_host;
  const version = typeof hubHost === "string" ? net.isIP(hubHost) : 0;
  if (!version || hubHost !== hubHost.trim() || hubHost.includes("%") || hubHost.length > 45 ||
      !Number.isSafeInteger(value.hub_port) || value.hub_port < 1 || value.hub_port > 65535 ||
      !Number.isSafeInteger(value.local_port) || value.local_port < 1024 || value.local_port > 65535) {
    throw new Error("INVALID_INPUT");
  }
  let normalizedHubHost = hubHost;
  if (version === 4) {
    const first = Number(hubHost.split(".")[0]);
    if (first === 0 || first === 127 || first >= 224) throw new Error("INVALID_INPUT");
  } else {
    try { normalizedHubHost = new URL("http://[" + hubHost + "]/").hostname.slice(1, -1); }
    catch { throw new Error("INVALID_INPUT"); }
    if (normalizedHubHost === "::" || normalizedHubHost === "::1" ||
        /^ff[0-9a-f]{2}(?=:|$)/.test(normalizedHubHost) ||
        normalizedHubHost.startsWith("::ffff:")) throw new Error("INVALID_INPUT");
  }
  return { ...target, ...(jump ? { jump } : {}), name: value.name,
    hub_endpoint: { host: normalizedHubHost, port: value.hub_port, local_port: value.local_port } };
}

export function validateVpnActionRoute(value, extraFields) {
  const withJump = Object.hasOwn(value ?? {}, "jump");
  if (!exactFields(value, [...VPN_CREDENTIAL_FIELDS, ...extraFields,
        ...(withJump ? ["host_key_blob", "jump"] : [])])) throw new Error("INVALID_INPUT");
  const target = validateTargetStatus(Object.fromEntries(VPN_CREDENTIAL_FIELDS.map((key) =>
    [key, value[key]])));
  if (!withJump) return target;
  if (!exactFields(value.jump, [...VPN_CREDENTIAL_FIELDS, "host_key_blob"])) {
    throw new Error("INVALID_INPUT");
  }
  const jump = validateTargetStatus(Object.fromEntries(VPN_CREDENTIAL_FIELDS.map((key) =>
    [key, value.jump[key]])));
  pinnedHostKeyBlob(value.host_key_blob, target.fingerprint);
  pinnedHostKeyBlob(value.jump.host_key_blob, jump.fingerprint);
  return { ...target, host_key_blob: value.host_key_blob,
    jump: { ...jump, host_key_blob: value.jump.host_key_blob } };
}
