/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const test = require('node:test');

function harness() {
  const elements = new Map(), events = new Map(), copies = [];
  const node = (id) => {
    if (!elements.has(id)) elements.set(id, { value: '', checked: false, files: [], open: false,
      addEventListener(name, callback) { events.set(`${id}:${name}`, callback); } });
    return elements.get(id);
  };
  const state = { token: 'owner-token', base: 'https://panel.example', user: { id: 'owner-one' } };
  let restore = async () => true;
  const context = vm.createContext({ state, URL, location: new URL(state.base),
    serverSetup: { mode: 'ssh' }, serverSetupAllowed: () => Boolean(state.token),
    serverSetupUsernamePattern: /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/,
    serverSetupSshAddress: (host, port) => ({ host, port: Number(port) }),
    localStorage: { getItem: () => null },
    document: { getElementById: node, hidden: false,
      addEventListener: (name, callback) => events.set(name, callback) },
    addEventListener: (name, callback) => events.set(name, callback),
    DataTransfer: class { constructor() { this.files = []; this.items = { add: (file) => this.files.push(file) }; } },
    openAddServer() {
      context.sovagridConsoleRoute.reset(); node('addServerDialog').open = true;
      for (const id of ['serverSetupPassword', 'serverSetupPrivateKey', 'serverSetupPassphrase']) node(id).value = '';
    },
    serverSetupError: (message) => { node('serverSetupError').value = message; }, serverSetupRender() {},
    sovagridSshRoute: { restore: (...args) => restore(...args) },
    sovagridSSHKeygen: { copySelection: (...args) => { copies.push(args); return true; } },
  });
  for (const name of ['shell-profiles', 'console-route']) vm.runInContext(fs.readFileSync(
    `assets/js/features/terminal/${name}.js`, 'utf8'), context);
  const snapshot = { host: 'target.example', port: '2222', username: 'ubuntu', method: 'password', password: 'target-secret' };
  return { context, state, node, events, copies, snapshot, api: context.sovagridConsoleRoute,
    setRestore: (callback) => { restore = callback; } };
}

test('the console draft transfers password or File to the wizard and survives internal trust invalidation', async () => {
  for (const method of ['password', 'private_key']) {
    const h = harness(), file = { name: 'selected-key', size: 100 };
    const value = { ...h.snapshot, method, file: method === 'private_key' ? file : null,
      passphrase: method === 'private_key' ? 'key-passphrase' : '' };
    assert.equal(await h.api.open(value), true);
    assert.equal(h.node('serverSetupHost').value, 'target.example');
    assert.equal(h.node('serverSetupPort').value, '2222');
    assert.equal(h.node('serverSetupUsername').value, 'ubuntu');
    h.node('serverSetupPassword').value = ''; h.node('serverSetupPrivateKey').files = [];
    h.api.restoreCredentials();
    if (method === 'password') assert.equal(h.node('serverSetupPassword').value, 'target-secret');
    else {
      assert.equal(h.node('serverSetupPrivateKey').files[0], file);
      assert.equal(h.node('serverSetupPassphrase').value, 'key-passphrase');
    }
    h.api.consumeCredentials(); h.node('serverSetupPassword').value = '';
    h.node('serverSetupPrivateKey').files = []; h.api.restoreCredentials();
    assert.equal(h.node('serverSetupPassword').value, '');
    assert.equal(h.node('serverSetupPrivateKey').files.length, 0);
  }
});

test('explicit edits and owner/page boundaries never resurrect handed-off credentials', async () => {
  for (const boundary of ['edit', 'owner', 'close', 'hidden', 'pagehide']) {
    const h = harness(); await h.api.open(h.snapshot);
    if (boundary === 'edit') h.events.get('serverSetupPassword:input')();
    if (boundary === 'owner') { h.state.user.id = 'owner-two'; h.state.token = 'new-token'; }
    if (boundary === 'close') h.node('addServerDialog').open = false;
    if (boundary === 'hidden') { h.context.document.hidden = true; h.events.get('visibilitychange')(); }
    if (boundary === 'pagehide') h.events.get('pagehide')();
    h.node('serverSetupPassword').value = ''; h.api.restoreCredentials();
    assert.equal(h.node('serverSetupPassword').value, '');
  }
});

test('an asynchronous route restore cannot copy a key or credentials into a different owners wizard', async () => {
  const h = harness(); let release;
  h.setRestore(() => new Promise((resolve) => { release = resolve; }));
  const profile = { ...h.snapshot, hops: [1, 2].map((number) => ({ host: `jump-${number}.example`,
    port: 22, username: 'relay', method: 'password' })) };
  const pending = h.api.open({ ...h.snapshot, profile, generatedRevision: 7 });
  h.state.user.id = 'owner-two'; h.state.token = 'new-token';
  release(true); assert.equal(await pending, false);
  assert.equal(h.copies.length, 0);
  assert.equal(h.node('serverSetupPassword').value, '');
});

test('a late failed restore cannot consume a newer drafts credentials', async () => {
  const h = harness(); let release;
  h.setRestore(() => new Promise((resolve) => { release = resolve; }));
  const profile = { ...h.snapshot, hops: [1, 2].map((number) => ({ host: `jump-${number}.example`,
    port: 22, username: 'relay', method: 'password' })) };
  const previous = h.api.open({ ...h.snapshot, profile });
  await h.api.open({ ...h.snapshot, password: 'new-draft-password' });
  release(false); assert.equal(await previous, false);
  h.node('serverSetupPassword').value = ''; h.api.restoreCredentials();
  assert.equal(h.node('serverSetupPassword').value, 'new-draft-password');
});

test('route association only survives for the original validated route, never a changed target or hop', async () => {
  const h = harness();
  const profile = h.context.SovaGridShellProfiles.validate({ ...h.snapshot, serverId: 'managed-a',
    hops: [{ host: 'relay.example', port: 22, username: 'relay', method: 'private_key' }] });
  await h.api.open({ ...h.snapshot, profile });
  assert.equal(h.node('directSshJumpHost').value, 'relay.example');
  assert.equal(h.node('directSshJumpAuthKey').checked, true);
  assert.equal(h.api.serverIdFor(profile), 'managed-a');
  const changed = h.context.SovaGridShellProfiles.validate({ ...profile, host: 'other.example' });
  assert.equal(h.api.serverIdFor(changed), null);
  assert.equal(h.node('directSshJumpPassword').value, '');
  assert.equal(h.node('directSshJumpTrust').checked, false);
});
