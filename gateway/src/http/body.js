/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { MAX_BODY, RESTORE_CHUNK } from "../protocol/constants.js";

export async function restoreBinaryBody(req, expected) {
  if (req.headers["content-type"] !== "application/octet-stream") throw new Error("INVALID_INPUT");
  const parts = []; let size = 0;
  for await (const part of req) {
    size += part.length;
    if (size > expected || size > RESTORE_CHUNK) throw new Error("INVALID_INPUT");
    parts.push(part);
  }
  if (size !== expected) throw new Error("INVALID_INPUT");
  return Buffer.concat(parts, size);
}

export function json(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

export async function body(req, maximum = MAX_BODY) {
  const { value } = await sizedJsonBody(req, maximum);
  return value;
}

export async function sizedJsonBody(req, maximum) {
  if (!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers["content-type"] || "")) {
    throw new Error("INVALID_INPUT");
  }
  const length = Number(req.headers["content-length"]);
  if (req.headers["content-length"] !== undefined &&
      (!Number.isSafeInteger(length) || length < 0 || length > maximum)) {
    throw new Error("INVALID_INPUT");
  }
  const chunks = [];
  let total = 0;
  let raw;
  try {
    for await (const chunk of req) {
      chunks.push(chunk);
      total += chunk.length;
      if (total > maximum) throw new Error("INVALID_INPUT");
    }
    raw = Buffer.concat(chunks);
    try { return { value: JSON.parse(raw.toString("utf8")), size: total }; }
    catch { throw new Error("INVALID_INPUT"); }
  }
  finally {
    raw?.fill(0);
    for (const chunk of chunks) chunk.fill(0);
  }
}
