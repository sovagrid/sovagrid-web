/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const { readWebSource, entrypoints, ROOT } = require('./helpers/web-source.cjs');

test('HTML loads each extracted application part once and in its declared order', () => {
  const html = readWebSource('index.html', 'utf8');
  const worker = readWebSource('sw.js', 'utf8');
  const shell = new Set(JSON.parse(worker.match(/const SHELL = (\[[^;]+?\])\.map\(/s)[1]));
  const scripts = [...html.matchAll(/<script src="([^"]+)"([^>]*)>/g)]
    .map((match) => ({ file: match[1].split('?')[0], url: match[1], attributes: match[2] }));
  for (const name of ['app.js', 'amnezia.js']) {
    let previous = -1;
    for (const file of entrypoints[name]) {
      const matches = scripts.filter((script) => script.file === file);
      assert.equal(matches.length, 1, `${file} must load exactly once`);
      const index = scripts.findIndex((script) => script.file === file);
      assert.ok(index > previous, `${file} must preserve execution order`);
      assert.match(matches[0].attributes, /\bdefer\b/);
      assert.ok(shell.has('/' + matches[0].url), `${file} must be present offline`);
      previous = index;
    }
    assert.equal(fs.existsSync(path.join(ROOT, name)), false, 'no duplicate monolithic runtime source');
  }
  assert.equal(scripts[0].file, entrypoints.assets['theme.js']);
  assert.doesNotMatch(scripts[0].attributes, /\bdefer\b/, 'device theme resolves before first paint');
});

test('stylesheet parts preserve their cascade order and ship in the offline shell', () => {
  const html = readWebSource('index.html', 'utf8');
  const worker = readWebSource('sw.js', 'utf8');
  const shell = new Set(JSON.parse(worker.match(/const SHELL = (\[[^;]+?\])\.map\(/s)[1]));
  const styles = [...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map((match) => match[1]);
  let previous = -1;
  for (const file of entrypoints['styles.css']) {
    const matches = styles.filter((url) => url.split('?')[0] === file);
    assert.equal(matches.length, 1, `${file} must load exactly once`);
    const index = styles.indexOf(matches[0]);
    assert.ok(index > previous, `${file} must preserve the stylesheet cascade`);
    previous = index;
  }
  for (const url of styles) {
    assert.ok(shell.has('/' + url), `${url} must be available offline`);
    assert.ok(fs.statSync(path.join(ROOT, url.split('?')[0])).isFile(), `${url} must exist`);
  }
});

test('separate classic scripts initialize the same shared application context', () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: '', textContent: '', hidden: false,
      dataset: {}, style: {}, addEventListener() {}, setAttribute() {},
      replaceChildren() {}, append() {} });
    return elements.get(id);
  };
  const context = vm.createContext({ URL, AbortController, TextEncoder, TextDecoder,
    Uint8Array, btoa, atob, setTimeout, clearTimeout, setInterval() {}, clearInterval() {},
    document: { getElementById: element, createElement: () => element(Symbol()),
      querySelectorAll: () => [], addEventListener() {} },
    navigator: {}, location: { protocol: 'file:' },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    fetch() { throw new Error('loading the application must not send credentials'); },
  });
  for (const name of ['app.js', 'amnezia.js']) {
    for (const file of entrypoints[name]) {
      vm.runInContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), context, { filename: file });
    }
  }
  assert.equal(vm.runInContext('state.token', context), '');
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 1);
  assert.equal(typeof context.serverSetupInspect, 'function');
  assert.equal(typeof context.amneziaSourcePreview, 'function');
  assert.equal(typeof context.amneziaProvisionAction, 'function');
});
