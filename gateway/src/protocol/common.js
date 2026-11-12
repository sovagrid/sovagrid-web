/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";

import net from "node:net";

export function canonicalPrivate24(value) {
  if (typeof value !== "string" || value.length > 18) return false;
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.0\/24$/.exec(value);
  if (!match || match.slice(1).some((octet) => String(Number(octet)) !== octet || Number(octet) > 255)) {
    return false;
  }
  const [first, second] = match.slice(1).map(Number);
  return first === 10 || first === 172 && second >= 16 && second <= 31 ||
    first === 192 && second === 168;
}

export function canonicalSubnet(value) {
  if (typeof value !== "string" || value.length > 32) return false;
  const match = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d|[12]\d|3[0-2])$/.exec(value);
  if (!match || net.isIP(match[1]) !== 4 || match[1].split(".").some((part) =>
    String(Number(part)) !== part)) return false;
  const prefix = Number(match[2]);
  const address = match[1].split(".").reduce((number, octet) => (number * 256 + Number(octet)) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (address & mask) >>> 0 === address;
}

export function exactFields(value, fields) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key));
}

export function validAgentFeatures(value) {
  return exactFields(value, ["commands", "terminal", "files"]) &&
    ["commands", "terminal", "files"].every((key) => typeof value[key] === "boolean") &&
    (value.commands || !value.terminal && !value.files);
}
