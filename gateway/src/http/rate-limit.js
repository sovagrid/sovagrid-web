/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";



export class WindowLimit {
  constructor(limit, seconds) {
    this.limit = limit;
    this.windowMs = seconds * 1000;
    this.entries = new Map();
  }
  take(ip) {
    const now = Date.now();
    for (const [key, record] of this.entries) {
      if (record.until <= now) this.entries.delete(key);
    }
    if (this.entries.size > 4096) {
      this.entries.delete(this.entries.keys().next().value);
    }
    const record = this.entries.get(ip);
    if (record && record.count >= this.limit && record.until > now) return false;
    this.entries.set(ip, { count: (record?.until > now ? record.count : 0) + 1,
      until: record?.until > now ? record.until : now + this.windowMs });
    return true;
  }
}
