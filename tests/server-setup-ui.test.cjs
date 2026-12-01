/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { readWebSource, assertHTMLShellAsset } = require('./helpers/web-source.cjs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const test = require('node:test');

const FINGERPRINT = `SHA256:${'A'.repeat(43)}`;
const CHANGED = `SHA256:${'B'.repeat(43)}`;
const TOKEN = 't'.repeat(43);
const hostKey = (fingerprint = FINGERPRINT) => ({ protocol: 1, scope: 'entered_target',
  host: 'server.example', port: 22, key_type: 'ssh-ed25519', fingerprint, reverify_required: true });
const status = (kind = 'missing', fingerprint = FINGERPRINT) => ({ protocol: 1, scope: 'entered_target',
  host: 'server.example', port: 22, kind, host_key_fingerprint: fingerprint });
const REQUEST_ID = '11111111-1111-4111-8111-111111111111';
const job = (phase = 'prepared') => ({ protocol: 1, request_id: REQUEST_ID, name: 'server.example', phase,
  revision: 4, created_at: 1, updated_at: 2, cleanup_required: false,
  server_id: null, registration_state: null, recoverable: phase !== 'active',
  writes: true, activation_writes: false, hub_fingerprint: FINGERPRINT,
  platform: { ubuntu_version: '24.04', python_version: '3.12', systemd_version: '255' },
  source_commits: { 'sovagrid-agent': 'a'.repeat(40) } });
const installPreview = (route = 'reachable') => ({ protocol: 1, action: 'install_preview',
  writes: false, scope: 'entered_target', host: 'server.example', port: 22,
  host_key_fingerprint: FINGERPRINT, target_kind: 'missing',
  hub_route: route, preflight_passed: route === 'reachable' });
const deferred = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };

function harness({ page = 'https://panel.example/sovagrid/monitoring/', base = 'https://panel.example',
  role = 'admin', unrestricted = true, savedPin = null, fingerprint = FINGERPRINT,
  statusReply = status(), hostKeyReply = null, statusError = null, agentReplies = {}, jobsReply = [] } = {}) {
  const elements = new Map(), calls = [], jobCalls = [], storage = new Map(), documentListeners = new Map(), intervals = [];
  const location = new URL(page);
  if (savedPin) storage.set(`sovagrid.target-ssh-host-key:${location.origin}:server.example:22`, savedPin);
  const element = (id) => {
    if (!elements.has(id)) {
      const listeners = new Map();
      elements.set(id, { value: '', textContent: '', hidden: false, disabled: false,
        checked: id === 'serverSetupAuthPassword', files: [], open: false, listeners,
        addEventListener(name, handler) { listeners.set(name, handler); },
        setAttribute(name, value) { this[name] = value; }, focus() {},
        showModal() { this.open = true; },
        close() { this.open = false; listeners.get('close')?.({}); },
        replaceChildren(...children) { this.children = children; }, append(child) { (this.children ??= []).push(child); },
      });
    }
    return elements.get(id);
  };
  const document = { hidden: false, getElementById: element, createElement: () => element(Symbol()),
    querySelectorAll: () => [], addEventListener(name, handler) { documentListeners.set(name, handler); },
    body: { append() {} } };
  const context = vm.createContext({
    URL, AbortController, TextEncoder, TextDecoder, Uint8Array, btoa, atob,
    setTimeout, clearTimeout, setInterval: (callback) => { intervals.push(callback); return intervals.length; }, clearInterval() {},
    location, navigator: {}, confirm: () => true,
    document,
    localStorage: { getItem: (key) => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, value), removeItem: (key) => storage.delete(key) },
    fetch: async (path, options) => {
      if (path === '/api/v1/browser-ssh/agent/list') {
        jobCalls.push({ path, options });
        return { ok: true, status: 200, json: async () => jobsReply };
      }
      calls.push({ path, options, secretAtFetch: element('serverSetupPassword').value,
        keyAtFetch: element('serverSetupPrivateKey').value,
        phraseAtFetch: element('serverSetupPassphrase').value });
      const probe = path === '/api/v1/browser-ssh/target-host-key';
      const agent = Object.hasOwn(agentReplies, path);
      const configured = agent ? agentReplies[path] : null;
      const reply = probe ? (hostKeyReply ?? hostKey(fingerprint)) :
        agent ? configured?.body ?? configured : statusError?.body ?? statusReply;
      const error = configured?.error ?? (!agent && !probe ? statusError : null);
      return { ok: !error, status: error?.code ?? 200,
        json: async () => reply, text: async () => JSON.stringify(reply) };
    },
  });
  vm.runInContext(readWebSource('app.js', 'utf8'), context);
  vm.runInContext(readWebSource('assets/js/features/terminal/shell-profiles.js', 'utf8'), context);
  const state = vm.runInContext('state', context);
  state.base = base; state.token = TOKEN;
  state.user = { username: 'admin', role, enabled: true };
  state.access = { mode: 'all', unrestricted_admin: unrestricted, revision: 1 };
  context.openAddServer();
  element('serverSetupHost').value = 'server.example';
  element('serverSetupPort').value = '22';
  return { context, state, element, calls, jobCalls, storage, document, documentListeners, intervals };
}

test('add-server dialog has guided SSH path and separate manual Agent registration', () => {
  const html = readWebSource('index.html', 'utf8');
  const shell = readWebSource('sw.js', 'utf8');
  assert.match(html, /id="serverSetupSshTab"/);
  assert.match(html, /id="serverSetupAgentTab"/);
  assert.match(html, /id="serverSetupTrust"/);
  assert.match(html, /id="addServerForm"/);
  assert.match(html, /Проверить состояние без изменений/);
  assert.match(html, /id="serverSetupInstallPanel"/);
  assert.match(html, /id="serverSetupRecovery"/);
  assertHTMLShellAsset('assets/js/app/bootstrap.js');
  assertHTMLShellAsset('styles.css');

});

test('manual Agent tab remains available and closing the dialog discards SSH credentials', async () => {
  const h = harness();
  assert.equal(h.element('serverSetupSshPanel').hidden, false);
  h.element('serverSetupAgentTab').listeners.get('click')();
  assert.equal(h.element('serverSetupSshPanel').hidden, true);
  assert.equal(h.element('serverSetupAgentPanel').hidden, false);
  assert.equal(h.element('serverSetupAgentTab')['aria-selected'], 'true');
  assert.equal(typeof h.element('addServerForm').listeners.get('submit'), 'function');
  h.element('serverSetupSshTab').listeners.get('click')();
  await h.context.serverSetupInspect();
  h.element('serverSetupPassword').value = 'temporary';
  h.element('addServerDialog').close();
  assert.equal(h.element('serverSetupPassword').value, '');
  assert.equal(h.element('serverSetupReview').hidden, true);
  assert.equal(h.element('serverSetupHost').value, '');
});

test('hiding the page clears typed SSH secrets while retaining the reviewed public key', async () => {
  const h = harness();
  await h.context.serverSetupInspect();
  h.element('serverSetupPassword').value = 'temporary';
  h.element('serverSetupPassphrase').value = 'phrase';
  h.document.hidden = true;
  h.documentListeners.get('visibilitychange')();
  assert.equal(h.element('serverSetupPassword').value, '');
  assert.equal(h.element('serverSetupPassphrase').value, '');
  assert.equal(h.element('serverSetupFingerprint').textContent, FINGERPRINT);
  assert.equal(h.element('serverSetupReview').hidden, false);
});

test('SSH status requires fingerprint consent and clears password before same-origin request', async () => {
  const h = harness();
  assert.equal(h.element('serverSetupStatusForm').hidden, true);
  assert.equal(h.element('serverSetupStatusButton').disabled, true);
  await h.context.serverSetupInspect();
  assert.equal(h.element('serverSetupStatusForm').hidden, false);
  assert.equal(h.calls[0].path, '/api/v1/browser-ssh/target-host-key');
  assert.deepEqual(JSON.parse(h.calls[0].options.body), { host: 'server.example', port: 22 });
  assert.equal(h.calls[0].options.credentials, 'omit');
  assert.equal(h.calls[0].options.headers.Authorization, `Bearer ${TOKEN}`);
  assert.equal(h.element('serverSetupFingerprint').textContent, FINGERPRINT);
  assert.equal(h.element('serverSetupStatusButton').disabled, true);
  h.element('serverSetupTrust').checked = true;
  h.context.serverSetupRender();
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'temporary SSH password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.calls[1].path, '/api/v1/browser-ssh/target-status');
  assert.equal(h.calls[1].secretAtFetch, '');
  assert.equal(h.calls[1].options.credentials, 'omit');
  assert.deepEqual(JSON.parse(h.calls[1].options.body), { host: 'server.example', port: 22,
    username: 'root', method: 'password', fingerprint: FINGERPRINT,
    password: 'temporary SSH password', private_key: '', passphrase: '' });
  assert.equal(h.element('serverSetupPassword').value, '');
  assert.equal(h.element('serverSetupResult').hidden, false);
  assert.match(h.element('serverSetupResultTitle').textContent, /не обнаружен/);
  assert.deepEqual([...h.storage.entries()],
    [[`sovagrid.target-ssh-host-key:${h.context.location.origin}:server.example:22`, FINGERPRINT]]);
});

test('SSH setup allows a directly opened Hub on IPv6 loopback', () => {
  const h = harness({ page: 'http://[::1]:8766/sovagrid/monitoring/', base: 'http://[::1]:8766' });
  assert.equal(h.context.serverSetupAllowed(), true);
  assert.equal(h.element('serverSetupInspect').disabled, false);
});

test('private-key status clears file and passphrase and labels agent-only result', async () => {
  const h = harness({ statusReply: status('agent_only') });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupAuthPassword').checked = false;
  h.element('serverSetupAuthKey').checked = true;
  h.element('serverSetupUsername').value = 'ubuntu';
  h.element('serverSetupPrivateKey').files = [{ size: 30, text: async () => 'PRIVATE KEY' }];
  h.element('serverSetupPrivateKey').value = '/fake/key';
  h.element('serverSetupPassphrase').value = 'phrase';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.deepEqual(JSON.parse(h.calls[1].options.body), { host: 'server.example', port: 22,
    username: 'ubuntu', method: 'private_key', fingerprint: FINGERPRINT,
    password: '', private_key: 'PRIVATE KEY', passphrase: 'phrase' });
  assert.equal(h.calls[1].keyAtFetch, '');
  assert.equal(h.calls[1].phraseAtFetch, '');
  assert.equal(h.element('serverSetupPrivateKey').value, '');
  assert.equal(h.element('serverSetupPassphrase').value, '');
  assert.match(h.element('serverSetupResultTitle').textContent, /Agent/);
});

for (const [source, downloadRequested, backupRequired] of [['saved setup', true, true], ['transferred Console', false, false]]) {
  test(`${source} generated SSH key is used for both target status and installation credentials`, async () => {
    const h = harness({ agentReplies: {
      '/api/v1/browser-ssh/target-install-preview': installPreview(),
      '/api/v1/browser-ssh/agent/prepare': job(),
    } });
    const privateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----\n';
    const cleared = [];
    h.context.sovagridSSHKeygen = {
      get: (name) => name === 'setup' ? { privateKey, revision: 3, downloadRequested, backupRequired } : null,
      clear: (name) => { cleared.push(name); },
    };
    await h.context.serverSetupInspect();
    h.element('serverSetupTrust').checked = true;
    h.element('serverSetupAuthPassword').checked = false;
    h.element('serverSetupAuthKey').checked = true;
    h.element('serverSetupUsername').value = 'root';
    h.element('serverSetupPassphrase').value = 'not used for generated key';
    await h.context.serverSetupStatus({ preventDefault() {} });
    assert.equal(h.calls[1]?.path, '/api/v1/browser-ssh/target-status', 'selected key must reach status without a file export');
    const payload = JSON.parse(h.calls[1].options.body);
    assert.equal(payload.method, 'private_key');
    assert.equal(payload.private_key, privateKey);
    assert.equal(payload.passphrase, '');
    const reviewed = vm.runInContext('serverSetup.reviewed', h.context);
    const seq = vm.runInContext('serverSetup.seq', h.context);
    const installCredentials = await h.context.serverSetupReadCredentials(seq, reviewed);
    assert.equal(installCredentials.private_key, privateKey);
    assert.equal(installCredentials.passphrase, '');
    h.element('serverSetupHubHost').value = '192.0.2.25';
    await h.context.serverSetupPrepare();
    const prepareCall = h.calls.find((call) => call.path.endsWith('/agent/prepare'));
    assert.ok(prepareCall, 'selected key must reach Agent prepare without a file export');
    const prepare = JSON.parse(prepareCall.options.body);
    assert.equal(prepare.method, 'private_key');
    assert.equal(prepare.private_key, privateKey);
    assert.equal(prepare.passphrase, '');
    assert.equal(prepareCall.keyAtFetch, '');
    assert.equal(h.element('serverSetupApplyButton').disabled, true);
    h.element('addServerDialog').close();
    assert.deepEqual(cleared, ['setup']);
  });
}

test('generated key must be downloaded before target status', async () => {
  const h = harness();
  h.context.sovagridSSHKeygen = { get: () => ({ privateKey: 'key', revision: 1,
    downloadRequested: false }) };
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupAuthPassword').checked = false;
  h.element('serverSetupAuthKey').checked = true;
  h.element('serverSetupUsername').value = 'root';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.calls.length, 1);
  assert.match(h.element('serverSetupError').textContent, /Скачать приватный/);
  const reviewed = vm.runInContext('serverSetup.reviewed', h.context);
  const seq = vm.runInContext('serverSetup.seq', h.context);
  await assert.rejects(h.context.serverSetupReadCredentials(seq, reviewed), /KEY_NOT_SAVED/);
});

test('target status disables key generation for the full in-flight SSH request', async () => {
  const waiting = deferred();
  const h = harness({ statusReply: waiting.promise });
  const busyStates = [];
  h.context.sovagridSSHKeygen = { setBusy: (name, busy) => { busyStates.push([name, busy]); } };
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'temporary';
  const pending = h.context.serverSetupStatus({ preventDefault() {} });
  assert.deepEqual(busyStates.at(-1), ['setup', true]);
  waiting.resolve(status());
  await pending;
  assert.deepEqual(busyStates.at(-1), ['setup', false]);
});

test('remote Hub, plain remote HTTP and limited admin cannot inspect another server', async () => {
  for (const options of [
    { base: 'https://elsewhere.example' },
    { page: 'http://panel.example/sovagrid/monitoring/', base: 'http://panel.example' },
    { role: 'viewer' }, { unrestricted: false },
  ]) {
    const h = harness(options);
    await h.context.serverSetupInspect();
    assert.equal(h.calls.length, 0);
    assert.equal(h.element('serverSetupInspect').disabled, true);
    assert.equal(h.element('serverSetupStatusButton').disabled, true);
    assert.equal(h.element('serverSetupNotice').hidden, false);
  }
});

test('changed SSH key blocks status until independent replacement consent', async () => {
  const h = harness({ savedPin: FINGERPRINT, fingerprint: CHANGED, statusReply: status('managed', CHANGED) });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.context.serverSetupRender();
  assert.equal(h.element('serverSetupStatusButton').disabled, true);
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.calls.length, 1);
  h.element('serverSetupReplaceKey').listeners.get('click')();
  assert.equal(h.element('serverSetupTrust').checked, false);
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.calls.length, 2);
  assert.equal(h.storage.get('sovagrid.target-ssh-host-key:https://panel.example:server.example:22'), CHANGED);
  assert.match(h.element('serverSetupResultText').textContent, /не добавил сервер/);
});

test('target change during asynchronous key read drops stale status and clears secrets', async () => {
  const h = harness();
  await h.context.serverSetupInspect();
  const read = deferred();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupAuthPassword').checked = false;
  h.element('serverSetupAuthKey').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPrivateKey').files = [{ size: 20, text: () => read.promise }];
  h.element('serverSetupPrivateKey').value = '/fake/key';
  const pending = h.context.serverSetupStatus({ preventDefault() {} });
  h.element('serverSetupHost').value = 'changed.example';
  h.element('serverSetupHost').listeners.get('input')();
  read.resolve('PRIVATE KEY');
  await pending;
  assert.equal(h.calls.length, 1);
  assert.equal(h.element('serverSetupPrivateKey').value, '');
  assert.equal(h.element('serverSetupReview').hidden, true);
  assert.equal(h.element('serverSetupResult').hidden, true);
});

test('malformed status response and unsupported SSH method do not pin or claim enrollment', async () => {
  for (const options of [
    { statusReply: { ...status(), host: 'wrong.example' } },
    { statusError: { code: 422, body: { error: 'UNSUPPORTED_AUTH_METHOD' } } },
  ]) {
    const h = harness(options);
    await h.context.serverSetupInspect();
    h.element('serverSetupTrust').checked = true;
    h.element('serverSetupUsername').value = 'root';
    h.element('serverSetupPassword').value = 'password';
    await h.context.serverSetupStatus({ preventDefault() {} });
    assert.equal(h.element('serverSetupResult').hidden, true);
    assert.equal(h.element('serverSetupError').hidden, false);
    assert.equal(h.storage.size, 0);
    assert.equal(h.element('serverSetupPassword').value, '');
  }
});

test('SSH key change during authentication forces a fresh host-key inspection', async () => {
  const h = harness({ statusError: { code: 409, body: { error: 'HOST_KEY_CHANGED' } } });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.calls.length, 2);
  assert.equal(h.element('serverSetupReview').hidden, true);
  assert.equal(h.element('serverSetupStatusButton').disabled, true);
  assert.match(h.element('serverSetupError').textContent, /Ключ SSH изменился/);
  assert.equal(h.storage.size, 0);
});

test('missing Ubuntu offers an explicit prepare step and blocks an unreachable Hub route', async () => {
  const h = harness({ agentReplies: {
    '/api/v1/browser-ssh/target-install-preview': installPreview('unreachable'),
  } });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'status-password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  assert.equal(h.element('serverSetupInstallPanel').hidden, false);
  assert.match(h.element('serverSetupInstallPanel').hidden ? '' : h.element('serverSetupInstallIntro').textContent,
    /временный пакет/);
  h.element('serverSetupHubHost').value = '192.0.2.25';
  h.element('serverSetupPassword').value = 'install-password';
  await h.context.serverSetupPrepare();
  assert.equal(h.calls.at(-1).path, '/api/v1/browser-ssh/target-install-preview');
  assert.equal(h.calls.some((call) => call.path === '/api/v1/browser-ssh/agent/prepare'), false);
  assert.match(h.element('serverSetupError').textContent, /не может подключиться/);
  assert.equal(h.element('serverSetupPassword').value, '');
});

test('prepare reviews public facts before a separately confirmed apply', async () => {
  const h = harness({ agentReplies: {
    '/api/v1/browser-ssh/target-install-preview': installPreview(),
    '/api/v1/browser-ssh/agent/prepare': job(),
    '/api/v1/browser-ssh/agent/apply': job('active'),
  } });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'status-password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  h.element('serverSetupHubHost').value = '192.0.2.25';
  h.element('serverSetupPassword').value = 'install-password';
  await h.context.serverSetupPrepare();
  const previewCall = h.calls.find((call) => call.path.endsWith('/target-install-preview'));
  const prepareCall = h.calls.find((call) => call.path.endsWith('/agent/prepare'));
  assert.equal(previewCall.secretAtFetch, '');
  assert.equal(prepareCall.secretAtFetch, '');
  assert.equal(JSON.parse(prepareCall.options.body).password, 'install-password');
  assert.equal(JSON.parse(prepareCall.options.body).hub_host, '192.0.2.25');
  assert.equal(h.element('serverSetupJobReview').hidden, false);
  assert.equal(h.element('serverSetupApplyButton').disabled, true);
  assert.equal(h.element('serverSetupJobHubFingerprint').textContent, FINGERPRINT);
  h.element('serverSetupApplyConfirm').checked = true;
  h.context.serverSetupRender();
  await h.context.serverSetupApply();
  const applyCall = h.calls.find((call) => call.path.endsWith('/agent/apply'));
  assert.deepEqual(JSON.parse(applyCall.options.body), { request_id: REQUEST_ID, expected_revision: 4 });
  assert.match(h.element('serverSetupJobStatus').textContent, /установлен и подключён/);
  assert.equal(h.element('serverSetupPassword').value, '');
  assert.equal([...h.storage.keys()].some((key) => /password|private|agent.job/i.test(key)), false);
});

test('a successful current Agent installation binds its exact server ID to the verified SSH route', async () => {
  const serverId = '22222222-2222-4222-8222-222222222222';
  const h = harness({ agentReplies: { '/api/v1/browser-ssh/agent/apply': { ...job('active'), server_id: serverId } } });
  vm.runInContext('refresh = async () => {};', h.context);
  await h.context.serverSetupInspect();
  const setup = vm.runInContext('serverSetup', h.context);
  const hops = ['entry.example', 'relay.example'].map((host) => ({ host, port: 22, fingerprint: FINGERPRINT }));
  const metadata = hops.map(({ host, port }) => ({ host, port, username: 'relay', method: 'private_key' }));
  h.context.sovagridSshRoute = { enabled: () => true, confirmed: () => hops,
    matches: (left, right) => left === right, metadata: () => metadata, wipePayload() {} };
  setup.reviewed.hops = hops; setup.job = job();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupApplyConfirm').checked = true;
  const profiles = h.context.SovaGridShellProfiles;
  profiles.save({ host: 'server.example', port: 22, username: 'root', method: 'password', hops: metadata });
  assert.ok(h.context.serverSetupSshProfile(), 'verified route must produce nonsecret connection metadata');
  await h.context.serverSetupApply();
  assert.equal(setup.job.phase, 'active', h.element('serverSetupError').textContent);
  const saved = profiles.forServer(serverId);
  assert.ok(saved, 'active installation should bind the verified current route to its exact returned server ID');
  assert.equal(saved.host, 'server.example');
  assert.equal(saved.hops.length, 2);
  assert.equal(profiles.read().length, 1, 'existing unbound profile is updated in place');
});

test('stale sessions, unknown jobs and unverified targets cannot acquire an Agent SSH profile', async () => {
  for (const boundary of ['seq', 'owner', 'token', 'base', 'review', 'unknown-job', 'invalid-id', 'not-active', 'unverified']) {
    const answered = deferred(), serverId = '22222222-2222-4222-8222-222222222222';
    const h = harness({ agentReplies: { '/api/v1/browser-ssh/agent/apply': { body: answered.promise } } });
    vm.runInContext('refresh = async () => {};', h.context);
    await h.context.serverSetupInspect();
    const setup = vm.runInContext('serverSetup', h.context);
    setup.job = job(); h.element('serverSetupUsername').value = 'root';
    h.element('serverSetupTrust').checked = true; h.element('serverSetupApplyConfirm').checked = true;
    if (boundary === 'unverified') setup.reviewed = null;
    const pending = h.context.serverSetupApply();
    if (boundary === 'seq') setup.seq++;
    if (boundary === 'owner') h.state.user.username = 'another-owner';
    if (boundary === 'token') h.state.token = 'new-token';
    if (boundary === 'base') h.state.base = 'https://other.example';
    if (boundary === 'review') setup.reviewed = { ...setup.reviewed };
    answered.resolve({ ...job(boundary === 'not-active' ? 'registered' : 'active'),
      request_id: boundary === 'unknown-job' ? '33333333-3333-4333-8333-333333333333' : REQUEST_ID,
      server_id: boundary === 'invalid-id' ? 'invalid-server-id' : serverId });
    await pending;
    assert.equal([...h.storage.keys()].filter((name) => /^sovagrid\.ssh\.(profiles|routes):/.test(name)).length, 0, boundary);
  }
});

test('only the current apply poll can attach an active Agent, never an unrelated history poll', async () => {
  const serverId = '22222222-2222-4222-8222-222222222222', answered = deferred();
  const active = { ...job('active'), server_id: serverId };
  const h = harness({ agentReplies: { '/api/v1/browser-ssh/agent/apply': { body: answered.promise },
    '/api/v1/browser-ssh/agent/status': active } });
  vm.runInContext('refresh = async () => {};', h.context);
  await h.context.serverSetupInspect();
  const setup = vm.runInContext('serverSetup', h.context);
  setup.job = job(); setup.busy = true;
  h.element('serverSetupUsername').value = 'root'; h.element('serverSetupTrust').checked = true;
  await h.context.serverSetupPollStatus(setup.seq, REQUEST_ID);
  assert.equal(h.context.SovaGridShellProfiles.forServer(serverId), null);
  setup.job = job(); setup.busy = false; h.element('serverSetupApplyConfirm').checked = true;
  const pending = h.context.serverSetupApply();
  h.intervals.at(-1)(); await new Promise(setImmediate);
  assert.equal(h.context.SovaGridShellProfiles.forServer(serverId).host, 'server.example');
  answered.resolve(active); await pending;
  assert.equal(h.context.SovaGridShellProfiles.read().length, 1);
});

test('unfinished job can be selected and resumed only after a new pinned SSH review', async () => {
  const pending = job();
  const h = harness({ jobsReply: [pending], agentReplies: {
    '/api/v1/browser-ssh/agent/resume': job(),
  } });
  await h.context.serverSetupLoadJobs();
  assert.equal(h.element('serverSetupRecovery').hidden, false);
  h.element('serverSetupRecoverySelect').value = REQUEST_ID;
  h.context.serverSetupSelectRecovery();
  assert.equal(h.element('serverSetupInstallPanel').hidden, true);
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'fresh-password';
  h.context.serverSetupRender();
  assert.equal(h.element('serverSetupInstallPanel').hidden, false);
  await h.context.serverSetupPrepare();
  const resumeCall = h.calls.find((call) => call.path.endsWith('/agent/resume'));
  assert.equal(JSON.parse(resumeCall.options.body).request_id, REQUEST_ID);
  assert.equal(JSON.parse(resumeCall.options.body).password, 'fresh-password');
  assert.equal(h.calls.some((call) => call.path.endsWith('/target-install-preview')), false);
  assert.equal(h.element('serverSetupPassword').value, '');
  assert.equal(h.element('serverSetupJobReview').hidden, false);
});

test('cleanup removes a prepared job without offering apply again', async () => {
  const h = harness({ agentReplies: {
    '/api/v1/browser-ssh/target-install-preview': installPreview(),
    '/api/v1/browser-ssh/agent/prepare': job(),
    '/api/v1/browser-ssh/agent/cleanup': { protocol: 1, request_id: REQUEST_ID, removed: true, active: false },
  } });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'status-password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  h.element('serverSetupHubHost').value = '192.0.2.25';
  h.element('serverSetupPassword').value = 'install-password';
  await h.context.serverSetupPrepare();
  await h.context.serverSetupCleanup();
  const cleanupCall = h.calls.find((call) => call.path.endsWith('/agent/cleanup'));
  assert.deepEqual(JSON.parse(cleanupCall.options.body), { request_id: REQUEST_ID, expected_revision: 4 });
  assert.equal(h.element('serverSetupJobReview').hidden, true);
  assert.match(h.element('serverSetupResultTitle').textContent, /очищена/);
  assert.equal(h.calls.some((call) => call.path.endsWith('/agent/apply')), false);
});

test('uncertain prepare preserves the public recovery ID and never claims no changes', async () => {
  const h = harness({ agentReplies: {
    '/api/v1/browser-ssh/target-install-preview': installPreview(),
    '/api/v1/browser-ssh/agent/prepare': { error: { code: 503 },
      body: { error: 'PREPARE_UNCERTAIN', request_id: REQUEST_ID } },
  } });
  await h.context.serverSetupInspect();
  h.element('serverSetupTrust').checked = true;
  h.element('serverSetupUsername').value = 'root';
  h.element('serverSetupPassword').value = 'status-password';
  await h.context.serverSetupStatus({ preventDefault() {} });
  h.element('serverSetupHubHost').value = '192.0.2.25';
  h.element('serverSetupPassword').value = 'install-password';
  await h.context.serverSetupPrepare();
  assert.match(h.element('serverSetupError').textContent, /состояние установки неясно/);
  assert.match(h.element('serverSetupError').textContent, new RegExp(REQUEST_ID));
  assert.doesNotMatch(h.element('serverSetupError').textContent, /Ничего не изменено/);
});


test('prepared platform validates capabilities and displays optional generic OS metadata', () => {
  const h = harness();
  for (const platform of [
    { ubuntu_version: '40.04', python_version: '3.12', systemd_version: '255' },
    { distribution: 'debian', version: '13', python_version: '3.13', systemd_version: '257' },
    { distribution: 'arch', version: 'rolling', python_version: '3.13', systemd_version: '257' },
    { distribution: 'linux', version: 'unknown', python_version: '3.10', systemd_version: '247' },
  ]) {
    const reply = { ...job(), platform };
    assert.equal(h.context.serverSetupJobPreviewValid(reply), true);
    vm.runInContext("serverSetup", h.context).job = reply;
    h.context.serverSetupRenderJob();
    const name = platform.distribution ? platform.distribution[0].toUpperCase() + platform.distribution.slice(1) : 'Ubuntu';
    assert.equal(h.element('serverSetupJobUbuntu').textContent, `${name} ${platform.version || platform.ubuntu_version}`);
  }
  const platform = { distribution: 'arch', version: 'rolling', python_version: '3.11', systemd_version: '252' };
  for (const invalid of [
    { ...platform, distribution: 'Arch' }, { ...platform, distribution: 'unsafe/path' },
    { ...platform, version: 'unsafe value' }, { ...platform, ID_LIKE: 'debian' },
    { ...platform, ubuntu_version: '24.04' }, { ...platform, version: '' },
    { ...platform, python_version: '3.9' }, { ...platform, python_version: '3.11x' },
    { ...platform, systemd_version: '246' }, { ...platform, systemd_version: '252x' },
    { ...platform, secret: 'unexpected' }, { ...platform, python_version: undefined },
  ]) assert.equal(h.context.serverSetupJobPreviewValid({ ...job(), platform: invalid }), false);
});


test("unsupported dependency adapter has an actionable explanation", () => {
  const h = harness();
  assert.match(h.context.serverSetupExplain(new Error("UNSUPPORTED_DEPENDENCIES")), /OpenSSH.*Python.*CA.*Установите/);
});

test('a pending chain capability survives field edits and unlocks installation after target status', async () => {
  const answered = deferred();
  const capabilityPath = '/api/v1/browser-ssh/agent/capabilities';
  const h = harness({ agentReplies: { [capabilityPath]: { body: answered.promise } } });
  const setup = vm.runInContext('serverSetup', h.context);
  const probe = h.context.serverSetupLoadChainInstaller();

  h.element('serverSetupHost').value = 'edited.example';
  h.context.serverSetupInvalidate();
  const hops = [{ host: 'first.example', port: 22 }, { host: 'second.example', port: 22 }];
  h.context.sovagridSshRoute = { enabled: () => true, confirmed: () => hops, matches: (left, right) => left === right };
  setup.reviewed = { host: 'edited.example', port: 22, fingerprint: FINGERPRINT, hops };
  setup.kind = 'missing';
  h.element('serverSetupTrust').checked = true;
  h.context.serverSetupRender();
  assert.equal(h.element('serverSetupInstallPanel').hidden, true);
  answered.resolve({ protocol: 1, max_hops: 16, max_body_bytes: 1228800 });
  await probe;

  assert.equal(h.element('serverSetupInstallPanel').hidden, false);
  assert.equal(h.calls.find((call) => call.path === capabilityPath).options.signal.aborted, false);
});

test('closing and reopening the wizard discards the previous capability probe', async () => {
  const answered = deferred();
  const capabilityPath = '/api/v1/browser-ssh/agent/capabilities';
  const h = harness({ agentReplies: { [capabilityPath]: { body: answered.promise } } });
  const setup = vm.runInContext('serverSetup', h.context);
  const probe = h.context.serverSetupLoadChainInstaller();

  h.element('addServerDialog').close();
  h.context.openAddServer();
  answered.resolve({ protocol: 1, max_hops: 16, max_body_bytes: 1228800 });
  await probe;

  assert.equal(setup.chainInstaller, null);
  assert.equal(h.calls.find((call) => call.path === capabilityPath).options.signal.aborted, true);
});
