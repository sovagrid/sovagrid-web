/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const { entrypoints, ROOT } = require('./helpers/web-source.cjs');

// Execute real files separately: concatenating them would hoist declarations
// from a script that the browser may still be downloading or fail to load.
function harness() {
  const elements = new Map(), requests = [];
  function element(id) {
    if (!elements.has(id)) {
      const listeners = new Map();
      elements.set(id, { value: '', textContent: '', hidden: false, disabled: false,
        checked: false, open: false, dataset: {}, style: {}, children: [], listeners,
        classList: { toggle() {}, add() {}, remove() {} },
        addEventListener(type, listener) { listeners.set(type, listener); },
        setAttribute() {}, removeAttribute() {}, replaceChildren() {}, append() {},
        focus() {}, close() {}, querySelectorAll: () => [],
      });
    }
    return elements.get(id);
  }
  const context = vm.createContext({ URL, AbortController, TextEncoder, TextDecoder,
    Uint8Array, atob, btoa,
    setTimeout() { return 1; }, clearTimeout() {}, setInterval() {}, clearInterval() {},
    document: { getElementById: element, createElement: () => element(Symbol()),
      querySelectorAll: () => [], addEventListener() {} },
    navigator: {}, location: new URL('https://hub.example/sovagrid/monitoring/'),
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    fetch(url, options) { requests.push({ url, options }); return Promise.resolve({ ok: true }); },
  });
  return { context, requests, element,
    load(file) { vm.runInContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), context,
      { filename: file }); },
    run(source) { return vm.runInContext(source, context); },
  };
}

for (let count = 0; count < entrypoints['amnezia.js'].length; count++) {
  test(`logout works when Amnezia loading stops after ${count} scripts`, () => {
    const page = harness();
    for (const file of entrypoints['app.js']) page.load(file);
    for (const file of entrypoints['amnezia.js'].slice(0, count)) page.load(file);
    for (const hook of ['amneziaReset', 'amneziaTargetChanged', 'amneziaVpnJumpChanged']) {
      assert.equal(typeof page.context[hook], 'undefined',
        `${hook} must not advertise a partially initialized feature`);
    }
    page.run('state.token = "test-session"; state.base = "https://hub.example";');
    assert.doesNotThrow(() => page.run('logout()'));
    assert.equal(page.run('state.token'), '');
    assert.equal(page.requests.length, 1);
    assert.equal(page.requests[0].url, 'https://hub.example/api/v1/session');
    assert.equal(page.requests[0].options.method, 'DELETE');
    assert.equal(page.requests[0].options.headers.Authorization, 'Bearer test-session');
  });
}

test('fully initialized Amnezia hooks still reset state and clear SSH credentials', () => {
  const page = harness();
  for (const file of [...entrypoints['app.js'], ...entrypoints['amnezia.js']]) page.load(file);
  for (const hook of ['amneziaReset', 'amneziaTargetChanged', 'amneziaVpnJumpChanged'])
    assert.equal(typeof page.context[hook], 'function');
  page.element('amneziaSetupScopeRemote').checked = true;
  page.element('amneziaSetupViaJump').checked = true;
  page.element('amneziaSetupPassword').value = 'test-password';
  page.element('amneziaSetupPrivateKey').value = 'test-private-key';
  page.element('amneziaSetupPassphrase').value = 'test-passphrase';
  assert.doesNotThrow(() => page.context.amneziaVpnJumpChanged());
  for (const name of ['amneziaSetupPassword', 'amneziaSetupPrivateKey', 'amneziaSetupPassphrase'])
    assert.equal(page.element(name).value, '');
  assert.doesNotThrow(() => page.context.amneziaTargetChanged());
  page.run('state.token = "test-session";');
  assert.doesNotThrow(() => page.run('logout(false)'));
  assert.equal(page.run('state.token'), '');
  assert.equal(page.requests.length, 0);
});

test('application login bindings wait for the extracted core dependencies', async () => {
  const page = harness();
  let activeBoundaries = 0;
  for (const file of entrypoints['app.js']) {
    page.load(file);
    if (!page.element('loginForm').listeners.has('submit')) continue;
    activeBoundaries++;
    assert.equal(page.context.hubCanAdmin(), true);
    assert.equal(page.context.hubCanAcknowledge(), true);
    assert.equal(page.context.hubCanGlobalAdmin(), true);
    assert.equal(await page.context.sovagridRedeemNativeSSHGrant('invalid'), false);
    await assert.rejects(page.context.sovagridRedeemBrowserSSHGrant('invalid'));
    assert.doesNotThrow(() => page.run('logout(false)'));
  }
  assert.ok(activeBoundaries > 0);
  assert.equal(page.requests.length, 0);
});
