/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { readWebSource } = require('./helpers/web-source.cjs');
const assert = require('node:assert/strict');
const test = require('node:test');

test('xterm can insert renderer styles while script and style attributes remain restricted', () => {
  const html = readWebSource('index.html', 'utf8');
  const policy = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  const directives = Object.fromEntries(policy.split(';').map((part) => part.trim().split(/\s+/))
    .map(([name, ...values]) => [name, values]));
  assert.deepEqual(directives['style-src-elem'], ["'self'", "'unsafe-inline'"]);
  assert.deepEqual(directives['style-src'], ["'self'"]);
  assert.deepEqual(directives['script-src'], ["'self'"]);
  assert.deepEqual(directives['default-src'], ["'none'"]);
});

test('both local Caddy listeners send anti-framing headers', () => {
  const source = readWebSource('deploy/Caddyfile.container', 'utf8');
  const blocks = source.split(/(?=^:8080 \{|^localhost:8443 \{)/m).slice(1);
  assert.equal(blocks.length, 2);
  for (const block of blocks) {
    assert.match(block, /header \{\s*Content-Security-Policy "frame-ancestors 'none'"\s*X-Frame-Options "DENY"\s*\}/);
  }
});
