/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.resolve(__dirname, '../..');
const entrypoints = JSON.parse(fs.readFileSync(path.join(ROOT, 'assets/entrypoints.json'), 'utf8'));

// Existing feature harnesses exercise the same ordered classic scripts as the
// browser, while keeping their independent DOM/network fixtures unchanged.
function readWebSource(filename, encoding) {
  const absolute = path.resolve(filename);
  const relative = path.relative(ROOT, absolute).split(path.sep).join('/');
  const source = entrypoints[relative];
  if (Array.isArray(source)) {
    const text = source.map((file) => fs.readFileSync(path.join(ROOT, file), 'utf8')).join('\n');
    return encoding ? text : Buffer.from(text);
  }
  return fs.readFileSync(entrypoints.assets[relative] ? path.join(ROOT, entrypoints.assets[relative]) : filename, encoding);
}
function assertPackagedAsset(name) {
  const assert = require('node:assert/strict');
  const files = entrypoints[name] || [entrypoints.assets[name] || name];
  const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
  const copies = dockerfile.split('\n').filter((line) => line.startsWith('COPY '))
    .flatMap((line) => line.slice(5).trim().split(/\s+/).slice(0, -1));
  for (const file of files) {
    assert.ok(fs.statSync(path.join(ROOT, file)).isFile(), `${file} must exist`);
    assert.ok(copies.some((source) => source === file || file.startsWith(source + '/')),
      `${file} must be copied into the Web image`);
  }
}
module.exports = { readWebSource, assertPackagedAsset, entrypoints, ROOT };
