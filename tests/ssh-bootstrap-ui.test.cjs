/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { readWebSource } = require('./helpers/web-source.cjs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const test = require('node:test');

const GRANT = 'A'.repeat(43);

function harness(url, broker = { grant: GRANT }, hub = {
  token: 'private-session',
  user: { id: 'admin-id', username: 'admin', role: 'admin', enabled: true },
}) {
  const location = new URL(url);
  const elements = new Map();
  const storage = new Map();
  const calls = [];
  const removed = [];
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, {
      value: '', hidden: false, disabled: false, textContent: '',
      addEventListener() {}, setAttribute() {}, replaceChildren() {},
    });
    return elements.get(id);
  };
  const context = vm.createContext({
    URL, AbortController, setTimeout, clearTimeout, setInterval: () => 1, clearInterval() {},
    document: { getElementById: element, querySelectorAll: () => [], addEventListener() {} },
    localStorage: {
      getItem: (key) => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: (key) => storage.delete(key),
    },
    location, navigator: {},
    history: { state: null, replaceState(_state, _unused, path) { removed.push(path); location.hash = ''; } },
    fetch: async (target, options) => {
      calls.push({ target, options });
      if (String(target).endsWith('/grant')) return { ok: broker !== null, json: async () => broker };
      const payload = typeof hub === 'function' ? await hub(target, options) : hub;
      return { ok: payload !== null, status: payload === null ? 403 : payload?.challenge ? 202 : 200,
        text: async () => JSON.stringify(payload ?? { error: 'expired' }) };
    },
  });
  vm.runInContext(readWebSource('app.js', 'utf8'), context);
  context.refresh = async () => {};
  return { context, calls, removed, element, storage,
    pending: vm.runInContext('sshBootstrapPending', context) };
}

test('SSH handoff clears fragment before network work and enters the local Hub without storing credentials', async () => {
  const h = harness('http://127.0.0.1:49152/#sg-bootstrap=49310');
  assert.deepEqual(h.removed, ['/']);
  assert.equal(h.element('loginButton').disabled, true);
  await h.pending;
  assert.equal(h.calls.length, 2);
  assert.equal(h.calls[0].target, 'http://127.0.0.1:49310/grant');
  assert.equal(h.calls[0].options.credentials, 'omit');
  assert.equal(h.calls[0].options.cache, 'no-store');
  assert.equal(h.calls[0].options.mode, 'cors');
  assert.equal(h.calls[1].target, 'http://127.0.0.1:49152/api/v1/session/ssh-grant');
  assert.equal(h.calls[1].options.method, 'POST');
  assert.equal(h.calls[1].options.body, JSON.stringify({ grant: GRANT }));
  assert.equal(h.element('loginView').hidden, true);
  assert.equal(h.element('appView').hidden, false);
  assert.equal(h.element('sessionIdentity').textContent, 'admin · Администратор');
  assert.equal(h.element('loginButton').disabled, false);
  assert.equal(h.storage.size, 0);
  assert.ok(!JSON.stringify(h.removed).includes(GRANT));
});

test('expired or malformed grants leave the password form usable', async () => {
  for (const broker of [null, { grant: 'short' }, { grant: GRANT, unexpected: 1 }]) {
    const h = harness('http://127.0.0.1:49152/#sg-bootstrap=49310', broker);
    await h.pending;
    assert.equal(h.element('loginView').hidden, false);
    assert.equal(h.element('loginButton').disabled, false);
    assert.match(h.element('loginNotice').textContent, /локальному паролю/);
    assert.equal(h.calls.some((call) => String(call.target).includes('/api/v1/session/ssh-grant')), false);
  }
  const h = harness('http://127.0.0.1:49152/#sg-bootstrap=49310', null);
  await h.pending;
  assert.equal(h.element('hubUrl').value, 'http://127.0.0.1:49152');
  h.element('username').value = 'admin';
  h.element('password').value = 'local-password';
  await h.context.login({ preventDefault() {} });
  assert.equal(h.element('appView').hidden, false);
  assert.equal(h.element('password').value, '');
});

test('hostile origin and invalid port cannot request a local SSH grant', async () => {
  for (const url of [
    'https://panel.example/#sg-bootstrap=49310',
    'http://localhost:49152/#sg-bootstrap=49310',
    'http://127.0.0.1:49152/#sg-bootstrap=0',
    'http://127.0.0.1:49152/#sg-bootstrap=65536',
    'http://127.0.0.1:49152/#sg-bootstrap=49310%26x',
  ]) {
    const h = harness(url);
    await h.pending;
    assert.equal(h.calls.length, 0, url);
    assert.equal(h.removed.length, 1, url);
    assert.equal(h.element('loginButton').disabled, false, url);
  }
});

test('an older Hub without SSH grant redemption keeps manual login available', async () => {
  const h = harness('http://127.0.0.1:49152/#sg-bootstrap=49310', { grant: GRANT }, null);
  await h.pending;
  assert.equal(h.calls.length, 2);
  assert.equal(h.element('loginView').hidden, false);
  assert.equal(h.element('loginButton').disabled, false);
  assert.match(h.element('loginNotice').textContent, /локальному паролю/);
});

test('a native WebView may redeem a validated SSH grant in memory on its loopback panel', async () => {
  const h = harness('http://127.0.0.1:49152/');
  assert.equal(await h.context.sovagridRedeemNativeSSHGrant(GRANT), true);
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].target, 'http://127.0.0.1:49152/api/v1/session/ssh-grant');
  assert.equal(h.calls[0].options.body, JSON.stringify({ grant: GRANT }));
  assert.equal(h.element('appView').hidden, false);
  assert.equal(h.storage.size, 0);
  assert.equal(await h.context.sovagridRedeemNativeSSHGrant(GRANT), false);
  assert.equal(h.calls.length, 1);
});

test('native grants are rejected off loopback or with an invalid value', async () => {
  for (const [origin, grant] of [
    ['https://panel.example/', GRANT], ['http://localhost:49152/', GRANT],
    ['http://127.0.0.1:49152/', 'short'],
  ]) {
    const h = harness(origin);
    assert.equal(await h.context.sovagridRedeemNativeSSHGrant(grant), false);
    assert.equal(h.calls.length, 0);
    assert.equal(h.element('appView').hidden, false);
  }
  const failed = harness('http://127.0.0.1:49152/', { grant: GRANT }, null);
  assert.equal(await failed.context.sovagridRedeemNativeSSHGrant(GRANT), false);
  assert.equal(failed.element('loginButton').disabled, false);
  assert.match(failed.element('loginNotice').textContent, /локальному паролю/);
});

test('a protected SSH bootstrap waits for a second factor before receiving a session', async () => {
  const challenge = { id: 'B'.repeat(43), methods: ['totp', 'recovery_code'], expires_at: 1234567890 };
  const h = harness('http://127.0.0.1:49152/', { grant: GRANT }, (target) =>
    String(target).endsWith('/challenge') ? { token: 'after-second-factor' } : { challenge });
  assert.equal(await h.context.sovagridRedeemNativeSSHGrant(GRANT), true);
  assert.equal(vm.runInContext('state.token', h.context), '');
  assert.equal(h.element('mfaLoginView').hidden, false);
  assert.equal(h.element('primaryLogin').hidden, true);
  assert.equal(h.calls.length, 1);
  h.element('mfaLoginCode').value = '005924';
  await h.context.submitMfaLogin({ preventDefault() {} });
  assert.deepEqual(JSON.parse(h.calls[1].options.body), { id: challenge.id, method: 'totp', code: '005924' });
  assert.equal(h.calls[1].options.headers.Authorization, undefined);
  assert.equal(h.calls[1].options.redirect, 'error');
  assert.equal(h.element('mfaLoginCode').value, '');
  assert.equal(h.element('mfaLoginView').hidden, true);
  assert.equal(vm.runInContext('state.token', h.context), 'after-second-factor');
  assert.equal(h.storage.size, 0);
});

test('cancelling a pending code refuses a reply that arrives afterwards', async () => {
  const challenge = { id: 'C'.repeat(43), methods: ['totp', 'recovery_code'], expires_at: 1234567890 };
  let reply;
  const pending = new Promise((resolve) => { reply = resolve; });
  const h = harness('http://127.0.0.1:49152/', { grant: GRANT },
    (target) => String(target).endsWith('/challenge') ? pending : { challenge });
  await h.context.sovagridRedeemNativeSSHGrant(GRANT);
  h.element('mfaLoginCode').value = '005924';
  const submission = h.context.submitMfaLogin({ preventDefault() {} });
  h.context.cancelMfaLogin();
  reply({ token: 'discarded-session' });
  await submission;
  assert.equal(vm.runInContext('state.token', h.context), '');
  assert.equal(h.calls[1].options.signal.aborted, true);
  assert.equal(h.element('mfaLoginView').hidden, true);
  assert.equal(h.element('primaryLogin').hidden, false);
});
