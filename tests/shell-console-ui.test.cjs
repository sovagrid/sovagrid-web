/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const { webcrypto } = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const FP = `SHA256:${'A'.repeat(43)}`;
const CHANGED = `SHA256:${'B'.repeat(43)}`;
const deferred = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };

function harness({ crypto = webcrypto } = {}) {
  const elements = new Map(), storage = new Map(), calls = [], clients = [], terminals = [], listeners = new Map();
  const element = (id) => {
    if (!elements.has(id)) {
      const handlers = new Map(), styles = new Map();
      elements.set(id, { value: id === 'shellPort' ? '22' : id === 'shellAuthMethod' ? 'password' : '',
        textContent: '', hidden: false, disabled: false, checked: false, files: [], children: [], dataset: {},
        style: { setProperty: (key, value) => styles.set(key, value), removeProperty: (key) => styles.delete(key), styles },
        addEventListener(name, callback) {
          const previous = handlers.get(name);
          handlers.set(name, previous ? (event) => { previous(event); return callback(event); } : callback);
        },
        emit(name, event = {}) { return handlers.get(name)?.(event); },
        dispatchEvent(event) { return this.emit(event.type, event); },
        append(...items) { this.children.push(...items); }, replaceChildren(...items) { this.children = items; },
        setAttribute(name, value) { this[name] = value; }, focus() { this.focused = true; },
        getBoundingClientRect() { return { width: 800, height: 480 }; } });
    }
    return elements.get(id);
  };
  class Terminal {
    constructor(options) { this.options = options; this.cols = 80; this.rows = 24; this.output = []; terminals.push(this); }
    loadAddon() {} open() {} focus() { this.focused = true; } dispose() { this.disposed = true; }
    onData(callback) { this.input = callback; } write(bytes) { this.output.push(Buffer.from(bytes).toString()); }
  }
  const state = { token: 'token-one', base: 'https://panel.example', selectedId: null, firstLoad: false,
    user: { id: 'owner-one', username: 'owner', role: 'admin' }, access: { unrestricted_admin: true },
    view: 'commands', servers: [] };
  let fingerprint = FP, fetchHook = null, openHook = null;
  const context = vm.createContext({ URL, AbortController, setTimeout, clearTimeout, TextEncoder,
    Uint8Array, btoa, Blob, crypto, isSecureContext: true, confirm: () => true,
    Event: class { constructor(type) { this.type = type; } },
    navigator: { clipboard: { writeText: async () => {} } },
    location: new URL(state.base), state, Terminal, FitAddon: { FitAddon: class { fit() {} } },
    document: { getElementById: element, createElement: () => element(Symbol()), querySelectorAll: () => [] },
    localStorage: { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
    terminalPalette: () => ({ background: '#fff' }),
    addEventListener(name, callback) {
      const callbacks = listeners.get(name) || []; callbacks.push(callback); listeners.set(name, callbacks);
    },
    normalizeServerSearch: (value) => String(value).normalize('NFC').toLowerCase(),
    renderServerFilterStatus(total, visible, filtered) { element('serverFilterStatus').textContent = `${total}/${visible}/${filtered}`; },
    clearError(node) { node.textContent = ''; node.hidden = true; },
    showError(node, message) { node.textContent = message; node.hidden = false; },
    isLoopback: (url) => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname),
    setView(view) { state.view = view; context.sovagridShellConsole.activate(); },
    openAddServer() { calls.push({ installer: true }); },
    fetch: async (url, options) => {
      const body = JSON.parse(options.body); calls.push({ url, options, body });
      if (fetchHook) return fetchHook(url, options);
      return { ok: true, status: 200, json: async () => ({ protocol: 1, scope: 'entered_target',
        reverify_required: true, ...body, key_type: 'ssh-ed25519', fingerprint }) };
    },
    createSshTerminalClient(options) {
      const client = { options, phase: 'idle', sessionId: null, sent: [], sizes: [], closed: false,
        async open(payload) {
          this.payload = JSON.parse(JSON.stringify(payload));
          this.phase = 'opening'; options.onState({ phase: this.phase });
          const reply = openHook ? await openHook(this.payload) : { session_id: 'shell-one' };
          if (!options.isCurrent()) return reply;
          this.phase = 'active'; this.sessionId = reply.session_id;
          options.onState({ phase: this.phase });
          options.onOutput(new TextEncoder().encode('login$ '));
          return reply;
        },
        async send(data) { this.sent.push(data); return true; },
        async resize(cols, rows) { this.sizes.push([cols, rows]); },
        async resume() { this.phase = 'active'; options.onState({ phase: 'active' }); },
        close() { this.closed = true; this.phase = 'closed'; },
      };
      clients.push(client); return client;
    },
  });
  const setup = fs.readFileSync(path.join(ROOT, 'assets/js/features/servers/setup.js'), 'utf8');
  vm.runInContext(`const serverSetupUsernamePattern = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;` +
    setup.slice(setup.indexOf('function serverSetupAllowed('), setup.indexOf('function serverSetupClearSecrets(')) +
    setup.slice(setup.indexOf('function serverSetupSshAddress('), setup.indexOf('async function serverSetupApi(')), context);
  context.directSshHostKeyReplyValid = (reply, target) => reply?.protocol === 1 && reply.scope === 'entered_target' &&
    reply.host === target.host && reply.port === target.port && /^SHA256:[A-Za-z0-9+/]{43}$/.test(reply.fingerprint);
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'assets/js/features/keys/ssh-keygen.js'), 'utf8'), context);
  for (const file of ['shell-profiles.js', 'shell-console.js']) vm.runInContext(fs.readFileSync(
    path.join(ROOT, 'assets/js/features/terminal', file), 'utf8'), context, { filename: file });
  const api = context.sovagridShellConsole;
  api.activate();
  const form = (password = 'fixture-password') => {
    element('shellHost').value = 'server.example'; element('shellPort').value = '22';
    element('shellUsername').value = 'ubuntu'; element('shellPassword').value = password;
  };
  return { context, state, element, storage, calls, clients, terminals, api, form,
    pagehide: () => listeners.get('pagehide')?.forEach((callback) => callback()),
    submit: () => element('shellConnectForm').emit('submit', { preventDefault() {} }),
    trust: () => element('shellTrustButton').emit('click'),
    pin: (value) => context.serverSetupSavePin('server.example', 22, value),
    setFingerprint: (value) => { fingerprint = value; },
    setFetchHook: (hook) => { fetchHook = hook; }, setOpenHook: (hook) => { openHook = hook; } };
}

async function until(predicate) {
  for (let count = 0; count < 100; count++) {
    if (predicate()) return;
    await new Promise(setImmediate);
  }
  assert.fail('console step did not finish');
}

test('a fresh server needs only SSH credentials and one host-key consent before ordinary typing', async () => {
  const h = harness(); h.form();
  await h.submit();
  assert.equal(h.clients.length, 0);
  assert.equal(h.element('shellKeyReview').hidden, false);
  assert.equal(h.element('shellKeyFingerprint').textContent, FP);
  assert.equal(h.element('shellPassword').value, '');
  assert.equal(h.calls[0].url, '/api/v1/browser-ssh/target-host-key');
  assert.deepEqual(h.calls[0].body, { host: 'server.example', port: 22 });
  h.trust();
  await until(() => h.context.SovaGridShellProfiles.read().length === 1);
  const client = h.clients[0];
  assert.equal(client.payload.password, 'fixture-password');
  assert.equal(client.payload.fingerprint, FP);
  assert.equal(h.element('shellTerminalPanel').hidden, false);
  assert.equal(h.element('shellConnectPanel').hidden, true);
  h.terminals[0].input('cd /tmp\r');
  h.terminals[0].input('pwd\r');
  assert.deepEqual(client.sent, ['cd /tmp\r', 'pwd\r']);
  assert.equal(h.element('shellTarget').textContent, 'ubuntu@server.example:22');
  assert.ok(h.calls.every((call) => call.url === '/api/v1/browser-ssh/target-host-key'));
  assert.equal(h.storage.get('sovagrid.target-ssh-host-key:https://panel.example:server.example:22'), FP);
  const saved = h.context.SovaGridShellProfiles.read()[0];
  assert.deepEqual({ ...saved }, { id: '["server.example",22,"ubuntu"]', host: 'server.example', port: 22,
    username: 'ubuntu', method: 'password', serverId: null });
  assert.ok([...h.storage.values()].every((value) => !value.includes('fixture-password') && !value.includes('login$')));
  h.api.reset();
  assert.equal(client.closed, true);
  assert.equal(h.terminals[0].disposed, true);
});

test('known fingerprints connect directly; changed fingerprints require new consent', async () => {
  const h = harness(); h.pin(FP); h.form();
  await h.submit();
  assert.equal(h.clients.length, 1);
  assert.equal(h.element('shellKeyReview').hidden, true);
  h.api.newConnection();
  h.setFingerprint(CHANGED); h.form();
  await h.submit();
  assert.equal(h.clients.length, 1);
  assert.equal(h.element('shellKeyReview').hidden, false);
  assert.equal(h.element('shellKeyChanged').hidden, false);
  assert.equal(h.storage.get('sovagrid.target-ssh-host-key:https://panel.example:server.example:22'), FP);
  h.element('shellCancelTrustButton').emit('click');
  assert.equal(h.element('shellPassword').value, '');
  assert.equal(h.element('shellKeyReview').hidden, true);
  assert.equal(h.clients.length, 1);
});

test('logout and changed owners discard a pending review or a late SSH response', async () => {
  const h = harness(); const wait = deferred(); h.pin(FP); h.form('temporary-secret');
  h.setOpenHook(() => wait.promise);
  const connecting = h.submit();
  await until(() => h.clients.length === 1);
  h.state.token = 'new-token';
  h.state.user = { id: 'other-owner', username: 'other', role: 'admin' };
  h.api.accessChanged();
  wait.resolve({ session_id: 'old-shell' });
  await connecting;
  assert.equal(h.clients[0].closed, true);
  assert.equal(h.element('shellTerminalPanel').hidden, true);
  assert.equal(h.element('shellPassword').value, '');
  assert.equal(h.context.SovaGridShellProfiles.read().length, 0);
  assert.equal([...h.storage.keys()].some((key) => key.startsWith('sovagrid.ssh.profiles:')), false);
});

test('private-key reads are discarded if the target changes before reading completes', async () => {
  const h = harness(); const wait = deferred(); h.form();
  h.element('shellAuthMethod').value = 'private_key';
  h.element('shellPrivateKey').files = [{ size: 100, text: () => wait.promise }];
  const connecting = h.submit();
  h.api.newConnection();
  wait.resolve('fixture-private-key');
  await connecting;
  assert.equal(h.calls.length, 0);
  assert.equal(h.clients.length, 0);
  assert.equal(h.element('shellPrivateKey').value, '');
  assert.ok([...h.storage.values()].every((value) => !value.includes('fixture-private-key')));
});

test('changing the target during host-key inspection discards its late reply and credentials', async () => {
  const h = harness(); const wait = deferred(); h.form('old-target-password');
  h.setFetchHook(() => wait.promise);
  const connecting = h.submit();
  h.element('shellHost').value = 'another.example';
  h.element('shellHost').emit('input');
  wait.resolve({ ok: true, json: async () => ({ protocol: 1, scope: 'entered_target', host: 'server.example',
    port: 22, fingerprint: FP }) });
  await connecting;
  assert.equal(h.element('shellKeyReview').hidden, true);
  assert.equal(h.element('shellHost').value, 'another.example');
  assert.equal(h.element('shellPassword').value, '');
  assert.equal(h.clients.length, 0);
});

test('private-key authentication stores only explicit nonsecret connection metadata', async () => {
  const h = harness(); h.pin(FP); h.form();
  h.element('shellAuthMethod').value = 'private_key';
  h.element('shellPrivateKey').files = [{ size: 100, text: async () => 'fixture-private-key' }];
  h.element('shellPassphrase').value = 'fixture-key-passphrase';
  await h.submit();
  assert.equal(h.clients[0].payload.private_key, 'fixture-private-key');
  assert.equal(h.clients[0].payload.passphrase, 'fixture-key-passphrase');
  assert.equal(h.context.SovaGridShellProfiles.read()[0].method, 'private_key');
  assert.equal(h.element('shellPrivateKey').value, '');
  assert.equal(h.element('shellPassphrase').value, '');
  assert.ok([...h.storage.values()].every((value) => !value.includes('fixture-private-key') && !value.includes('fixture-key-passphrase')));
});

test('a locally generated key connects without file import and still needs host-key consent', async () => {
  const h = harness(); h.form();
  await h.element('shellGenerateKey').emit('click');
  const generated = h.context.sovagridSSHKeygen.get('console');
  assert.equal(h.element('shellAuthMethod').value, 'private_key');
  assert.equal(h.element('shellPrivateKey').files.length, 0);
  assert.equal(h.element('shellPassphrase').disabled, true);
  await h.element('shellCopyPublicKey').emit('click');
  assert.equal(h.calls.length, 0);
  assert.equal(h.clients.length, 0);
  await h.submit();
  assert.equal(h.clients.length, 0);
  assert.equal(h.element('shellKeyReview').hidden, false);
  assert.equal(h.element('shellGenerateKey').disabled, true);
  h.trust();
  await until(() => h.context.SovaGridShellProfiles.read().length === 1);
  assert.equal(h.clients[0].payload.private_key, generated.privateKey);
  assert.equal(h.clients[0].payload.password, '');
  assert.equal(h.clients[0].payload.passphrase, '');
  assert.equal(h.clients[0].payload.fingerprint, FP);
  assert.ok([...h.storage.values()].every((value) => !value.includes('PRIVATE KEY') &&
    !value.includes(generated.privateKey)));
  assert.equal(h.context.sovagridSSHKeygen.get('console').privateKey, generated.privateKey);
});

test('cancelled trust and failed authentication retain the selected generated key for explicit retry', async () => {
  const h = harness(); h.form();
  await h.element('shellGenerateKey').emit('click');
  const original = h.context.sovagridSSHKeygen.get('console').privateKey;
  await h.submit();
  h.element('shellCancelTrustButton').emit('click');
  assert.equal(h.clients.length, 0);
  assert.equal(h.context.sovagridSSHKeygen.get('console').privateKey, original);
  h.pin(FP);
  h.setOpenHook(() => { throw new Error('AUTH_FAILED'); });
  await h.submit();
  assert.equal(h.element('shellConnectPanel').hidden, false);
  assert.equal(h.context.sovagridSSHKeygen.get('console').privateKey, original);
  assert.equal(h.element('shellGenerateKey').disabled, false);
  h.setOpenHook(null); await h.submit();
  assert.equal(h.clients[1].payload.private_key, original);
});

test('logout, owner replacement and pagehide clear generated credentials and pending attempts', async () => {
  for (const boundary of ['reset', 'owner', 'pagehide']) {
    const h = harness(); h.form();
    await h.element('shellGenerateKey').emit('click');
    await h.submit();
    assert.equal(h.element('shellKeyReview').hidden, false);
    if (boundary === 'owner') {
      h.state.user = { id: 'other-owner', username: 'other', role: 'admin' };
      h.api.accessChanged();
    } else if (boundary === 'pagehide') h.pagehide();
    else h.api.reset();
    assert.equal(h.context.sovagridSSHKeygen.get('console'), null);
    assert.equal(h.element('shellGeneratedPublicKey').value, '');
    h.trust(); await new Promise(setImmediate);
    assert.equal(h.clients.length, 0);
  }
});

test('late key generation after an account boundary cannot put another owners key into the form', async () => {
  const pair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const waiting = deferred();
  const h = harness({ crypto: { subtle: {
    generateKey: () => waiting.promise,
    exportKey: (format, key) => webcrypto.subtle.exportKey(format, key),
  }, getRandomValues: (array) => webcrypto.getRandomValues(array) } });
  h.form();
  const generating = h.element('shellGenerateKey').emit('click');
  h.state.user = { id: 'other-owner', username: 'other', role: 'admin' };
  h.api.accessChanged();
  waiting.resolve(pair); await generating;
  assert.equal(h.context.sovagridSSHKeygen.get('console'), null);
  assert.equal(h.element('shellGeneratedPublicKey').value, '');
  assert.equal(h.element('shellAuthMethod').value, 'password');
});

test('the same connection survives visiting metrics; saved addresses stay scoped to the account', async () => {
  const h = harness(); h.pin(FP); h.form(); await h.submit();
  const client = h.clients[0];
  h.state.view = 'overview'; h.api.viewChanged();
  h.state.view = 'commands'; h.api.activate();
  assert.equal(h.clients.length, 1);
  assert.equal(client.closed, false);
  h.api.renderProfiles();
  assert.equal(h.element('sshServerList').children.length, 1);
  assert.equal(h.element('serverCount').textContent, '1');
  h.api.newConnection();
  h.element('sshServerList').children[0].emit('click');
  assert.equal(h.element('shellHost').value, 'server.example');
  assert.equal(h.element('shellUsername').value, 'ubuntu');
  assert.equal(h.element('shellPassword').value, '');
  h.state.user = { id: 'another-owner', username: 'another', role: 'admin' };
  h.api.accessChanged();
  assert.equal(h.element('sshServerList').children.length, 0);
});

test('selecting the same managed server replaces an unrelated SSH profile with its exact saved address', async () => {
  const h = harness(); const server = { id: 'managed-one', name: 'Never use this name as a host' };
  h.state.servers = [server]; h.state.selectedId = server.id;
  h.context.SovaGridShellProfiles.save({ host: 'managed.example', port: 2222, username: 'operator',
    method: 'private_key', serverId: server.id });
  h.api.newConnection(); h.pin(FP); h.form(); await h.submit();
  assert.equal(h.clients[0].payload.host, 'server.example');
  assert.equal(h.context.SovaGridShellProfiles.read()[0].serverId, null);
  h.api.selectionChanged(server);
  assert.equal(h.clients[0].closed, true);
  assert.equal(h.element('shellHost').value, 'managed.example');
  assert.equal(h.element('shellPort').value, '2222');
  assert.equal(h.element('shellUsername').value, 'operator');
  assert.equal(h.element('shellAuthMethod').value, 'private_key');
});

test('a selected Agent without an SSH profile does not bind an unrelated console connection', async () => {
  const h = harness();
  const server = { id: 'managed-agent-a', name: 'Selected Agent' };
  h.state.servers = [server]; h.state.selectedId = server.id;
  h.api.reset(); h.api.activate();
  h.pin(FP); h.form(); await h.submit();
  const saved = h.context.SovaGridShellProfiles.read()[0];
  assert.equal(saved.serverId, null);
  assert.equal(h.element('sshServerList').children.length, 1);
  assert.equal(h.context.SovaGridShellProfiles.forServer(server.id), null);
});

test('editing a loaded managed SSH endpoint detaches the new connection from that Agent', async () => {
  const h = harness();
  const server = { id: 'managed-agent-a', name: 'Selected Agent' };
  h.state.servers = [server]; h.state.selectedId = server.id;
  h.context.SovaGridShellProfiles.save({ host: 'managed.example', port: 22, username: 'ubuntu',
    method: 'password', serverId: server.id });
  h.api.selectionChanged(server);
  h.form(); h.element('shellHost').emit('input');
  h.pin(FP); await h.submit();
  assert.equal(h.context.SovaGridShellProfiles.read()[0].serverId, null);
  assert.equal(h.context.SovaGridShellProfiles.forServer(server.id).host, 'managed.example');
  assert.equal(h.element('sshServerList').children.length, 1);
});

test('saved SSH routes distinguish identical targets behind different hops and persist no credentials', () => {
  const h = harness();
  const target = { host: '127.0.0.1', port: 2223, username: 'ubuntu', method: 'private_key',
    password: 'target-secret', private_key: 'private-secret', passphrase: 'phrase-secret', fingerprint: FP };
  for (const host of ['jump-a.example', 'jump-b.example']) {
    h.context.SovaGridShellProfiles.save({ ...target, hops: [{ host, port: 22, username: 'relay',
      method: 'password', password: 'relay-secret', fingerprint: FP }] });
  }
  const routes = h.context.SovaGridShellProfiles.read();
  assert.equal(routes.length, 2);
  assert.deepEqual({ ...routes[0].hops[0] }, { host: 'jump-b.example', port: 22, username: 'relay', method: 'password' });
  assert.notEqual(routes[0].id, routes[1].id);
  const saved = [...h.storage.values()].join('\n');
  for (const forbidden of ['secret', 'fingerprint', FP, 'passphrase']) assert.ok(!saved.includes(forbidden));
});

test('route profiles never enter the legacy direct-profile key used by shipped Web clients', () => {
  const h = harness(), profiles = h.context.SovaGridShellProfiles;
  const direct = { host: 'direct.example', port: 22, username: 'ubuntu', method: 'password', serverId: 'managed-a' };
  const route = { host: '127.0.0.1', port: 2223, username: 'ubuntu', method: 'private_key',
    hops: [{ host: 'relay.example', port: 22, username: 'relay', method: 'password' }] };
  profiles.save(direct); profiles.save(route);
  const legacy = JSON.parse(h.storage.get(`sovagrid.ssh.profiles:${profiles.owner()}`) || '[]');
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].host, 'direct.example');
  assert.ok(legacy.every((value) => !value.hops));
  const routes = JSON.parse(h.storage.get(`sovagrid.ssh.routes:${profiles.owner()}`) || '[]');
  assert.equal(routes.length, 1);
  assert.equal(routes[0].hops[0].host, 'relay.example');
  assert.equal(profiles.read().length, 2);
  assert.equal(profiles.forServer('managed-a').host, 'direct.example');
  h.state.user.id = 'other-owner';
  assert.equal(profiles.read().length, 0);
  h.state.user.id = 'owner-one';
  assert.equal(profiles.read().length, 2);
});

test('each profile namespace rejects the other format and stays bounded independently', () => {
  const h = harness(), profiles = h.context.SovaGridShellProfiles;
  const direct = { host: 'direct.example', port: 22, username: 'ubuntu', method: 'password' };
  const route = { ...direct, host: '127.0.0.1', hops: [{ ...direct, host: 'relay.example' }] };
  h.storage.set(`sovagrid.ssh.profiles:${profiles.owner()}`, JSON.stringify([route]));
  h.storage.set(`sovagrid.ssh.routes:${profiles.owner()}`, JSON.stringify([direct]));
  assert.equal(profiles.read().length, 0);
  for (let index = 0; index < 25; index++) {
    profiles.save({ ...direct, port: 2200 + index });
    profiles.save({ ...route, port: 2200 + index });
  }
  assert.equal(profiles.read().filter((value) => value.hops).length, 20);
  assert.equal(profiles.read().filter((value) => !value.hops).length, 20);
});

test('leaving the console cancels pending trust and clears typed secrets, preserving active shells', async () => {
  const h = harness(); h.form();
  h.state.view = 'overview'; h.api.viewChanged();
  assert.equal(h.element('shellPassword').value, '');
  h.state.view = 'commands'; h.form(); await h.submit();
  assert.equal(h.element('shellKeyReview').hidden, false);
  h.state.view = 'overview'; h.api.viewChanged();
  assert.equal(h.element('shellKeyReview').hidden, true);
  h.trust();
  await new Promise(setImmediate);
  assert.equal(h.clients.length, 0);
  h.state.view = 'commands'; h.pin(FP); h.form(); await h.submit();
  h.state.view = 'overview'; h.api.viewChanged();
  assert.equal(h.clients[0].closed, false);
  h.state.view = 'commands'; h.api.activate();
  assert.equal(h.element('shellTerminalPanel').hidden, false);
});

test('an uncertain command is visible in the terminal; resuming reads without sending it again', async () => {
  const h = harness(); h.pin(FP); h.form(); await h.submit();
  const client = h.clients[0];
  h.terminals[0].input('touch marker\r');
  client.phase = 'disconnected';
  client.options.onState({ phase: 'disconnected', error: new Error('SSH_TIMEOUT'), inputUncertain: true });
  assert.equal(h.element('shellTerminalError').hidden, false);
  assert.match(h.element('shellTerminalError').textContent, /Команда могла выполниться\. Проверьте вывод перед повтором\./);
  assert.equal(h.element('shellResumeButton').hidden, false);
  h.element('shellResumeButton').emit('click');
  assert.deepEqual(client.sent, ['touch marker\r']);
  assert.equal(h.element('shellTerminalError').textContent, 'Команда могла выполниться. Проверьте вывод перед повтором.');
  h.api.newConnection();
  assert.equal(h.element('shellTerminalError').hidden, true);
});

test('invalid SSH address is explained locally without a network request', async () => {
  const h = harness(); h.form(); h.element('shellHost').value = 'https://fixture.example/path';
  await h.submit();
  assert.equal(h.calls.length, 0);
  assert.equal(h.clients.length, 0);
  assert.match(h.element('shellConnectError').textContent, /адрес и порт SSH/);
});

test('restricted or insecure sessions cannot send SSH credentials', async () => {
  for (const change of [(h) => { h.state.access.unrestricted_admin = false; },
    (h) => { h.state.base = 'https://another-panel.example'; }]) {
    const h = harness(); change(h); h.form();
    await h.submit();
    assert.equal(h.calls.length, 0);
    assert.equal(h.clients.length, 0);
    h.api.reset();
    assert.equal(h.element('shellPassword').value, '');
  }
});
