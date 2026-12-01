/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { readWebSource } = require('./helpers/web-source.cjs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { randomUUID } = require('node:crypto');
const test = require('node:test');

const response = (status, payload) => ({ ok: status >= 200 && status < 300, status,
  text: async () => JSON.stringify(payload) });
const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};
async function until(predicate) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (predicate()) return;
    await new Promise(setImmediate);
  }
  assert.fail('terminal step did not finish');
}

function harness() {
  const elements = new Map(), terminals = [], windowListeners = new Map();
  const element = (id) => {
    if (!elements.has(id)) {
      const listeners = new Map();
      elements.set(id, { textContent: '', value: '', hidden: false, disabled: false,
        open: false, children: [], listeners, style: {}, dataset: {}, attributes: {},
        addEventListener(name, handler) { listeners.set(name, handler); },
        setAttribute(name, value) { this.attributes[name] = value; },
        append(...children) { for (const child of children) child.parent = this; this.children.push(...children); },
        replaceChildren(...children) { for (const child of this.children) child.parent = null; this.children = []; this.append(...children); },
        remove() { if (this.parent) this.parent.children = this.parent.children.filter((child) => child !== this); this.parent = null; },
        focus() { this.focused = true; },
        querySelector(selector) { return selector.includes('aria-selected') ? this.children.flatMap((item) => item.children).find((child) => child.attributes?.['aria-selected'] === 'true') : null; },
        showModal() { this.open = true; },
        close() { this.open = false; listeners.get('close')?.({}); },
        getBoundingClientRect() { return { width: 720, height: 380 }; },
      });
    }
    return elements.get(id);
  };
  class FakeTerminal {
    constructor(options = {}) { this.cols = 80; this.rows = 24; this.options = options; this.writes = []; this.disposed = false; terminals.push(this); }
    loadAddon(addon) { this.addon = addon; }
    open(screen) { this.screen = screen; }
    onData(callback) { this.input = callback; }
    write(data) { this.writes.push(Buffer.from(data)); }
    focus() { this.focused = true; }
    dispose() { this.disposed = true; }
  }
  class FakeFit { fit() {} }
  let fetchHook = () => { throw new Error('unexpected fetch'); };
  const context = vm.createContext({
    URL, AbortController, TextEncoder, Uint8Array, btoa, atob, crypto: { randomUUID },
    Terminal: FakeTerminal, FitAddon: { FitAddon: FakeFit },
    setTimeout, clearTimeout, setInterval: () => 1, clearInterval() {},
    document: { documentElement: { dataset: { theme: 'dark' } }, getElementById: element, createElement: () => element(Symbol()),
      querySelectorAll: () => [], addEventListener() {}, body: { append() {} } },
    addEventListener: (name, handler) => windowListeners.set(name, handler),
    navigator: {}, localStorage: { getItem: () => null, setItem() {} },
    location: { protocol: 'file:' }, fetch: (...args) => fetchHook(...args),
  });
  vm.runInContext(readWebSource('app.js', 'utf8'), context);
  const state = vm.runInContext('state', context);
  const terminal = vm.runInContext('terminalClient', context);
  state.base = 'https://hub.example'; state.token = 'admin-token'; state.view = 'commands';
  state.servers = [{ id: 'server-A', name: 'Server A', online: true, remote_commands_enabled: true }];
  state.selectedId = 'server-A';
  context.renderTerminalControls();
  return { context, state, terminal, element, terminals,
    emitWindowEvent: (name) => windowListeners.get(name)?.(), setFetchHook: (hook) => { fetchHook = hook; } };
}

test('independent PTY permission takes precedence over the command permission', () => {
  const { context, element, state } = harness();
  const server = state.servers[0];
  server.remote_commands_enabled = false;
  server.terminal_access = { enabled: true, mode: 'explicit' };
  context.renderTerminalControls();
  assert.equal(element('terminalStartButton').disabled, false);
  assert.equal(element('terminalAgentFeaturesButton').hidden, true);

  server.remote_commands_enabled = true;
  server.terminal_access.enabled = false;
  context.renderTerminalControls();
  assert.equal(element('terminalStartButton').disabled, true);
  assert.match(element('terminalSetupStatus').textContent, /доступ к интерактивному терминалу выключен/i);

  server.terminal_access.enabled = 'true';
  context.renderTerminalControls();
  assert.equal(element('terminalStartButton').disabled, true);
  assert.match(element('terminalSetupStatus').textContent, /не удалось прочитать/i);
});

test('opening the terminal connects once and returning keeps the same shell', async () => {
  const { context, state, terminal, setFetchHook, element } = harness();
  const waiting = deferred();
  let starts = 0;
  setFetchHook((url, options) => {
    if (options.method === 'POST' && url.endsWith('/sessions')) {
      starts++;
      return Promise.resolve(response(201, { session: { id: 'persistent', server_id: 'server-A', state: 'active' } }));
    }
    if (url.includes('/events?')) return waiting.promise;
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected ${url}`);
  });
  context.openSelectedTerminal();
  context.openSelectedTerminal();
  await until(() => terminal.sessionId === 'persistent');
  assert.equal(starts, 1);
  assert.equal(element('terminalTabBar').hidden, true);
  state.view = 'overview';
  context.openSelectedTerminal();
  state.view = 'commands';
  context.openSelectedTerminal();
  assert.equal(starts, 1);
  assert.equal(element('terminalSetup').hidden, true);
  await context.closeTerminal();
  context.renderTerminalControls();
  assert.equal(starts, 1, 'a normal refresh must not reopen an explicitly closed shell');
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('selecting another server switches its console without sending input to the old one', async () => {
  const { context, state, terminal: first, setFetchHook, element } = harness();
  state.servers.push({ id: 'server-B', name: 'Server B', online: true, remote_commands_enabled: true });
  state.view = 'extras';
  element('agentTerminalTools').open = true;
  const held = [], starts = [], inputs = [];
  context.refresh = async () => {};
  setFetchHook((url, options) => {
    const server = new URL(url).pathname.split('/')[4];
    if (options.method === 'POST' && url.endsWith('/sessions')) {
      starts.push(server);
      return Promise.resolve(response(201, { session: { id: server, server_id: server, state: 'active' } }));
    }
    if (url.includes('/events?')) { const wait = deferred(); held.push(wait); return wait.promise; }
    if (url.endsWith('/input')) {
      inputs.push(server);
      return Promise.resolve(response(202, { accepted: true, next_seq: JSON.parse(options.body).seq }));
    }
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected ${url}`);
  });
  context.openSelectedTerminal();
  await until(() => first.sessionId === 'server-A');
  context.selectSidebarServer(state.servers[1]);
  const second = vm.runInContext('terminalClient', context);
  await until(() => second.sessionId === 'server-B');
  assert.equal(element('terminalTabBar').hidden, false);
  context.queueTerminalInput('pwd\r');
  context.flushTerminalInput();
  await until(() => inputs.length === 1);
  assert.deepEqual(inputs, ['server-B']);
  context.activateTerminalTab(first);
  assert.equal(state.selectedId, 'server-A');
  assert.deepEqual(starts, ['server-A', 'server-B']);
  context.resetAllTerminals();
  for (const wait of held) wait.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('enabling legacy access requires consent and uses the existing gate without SSH setup', async () => {
  const { context, state, terminal, element, setFetchHook } = harness();
  state.servers[0].remote_commands_enabled = false;
  context.renderTerminalControls();
  const calls = [];
  let consent = false;
  context.window = { confirm(message) { assert.match(message, /терминал и отдельные команды/); return consent; } };
  const waiting = deferred();
  setFetchHook((url, options) => {
    calls.push({ url, body: JSON.parse(options.body || '{}') });
    if (url.endsWith('/commands')) return Promise.resolve(response(200, { remote_commands_enabled: true }));
    if (url.endsWith('/sessions')) return Promise.resolve(response(201, { session: { id: 'enabled', server_id: 'server-A', state: 'active' } }));
    if (url.includes('/events?')) return waiting.promise;
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected ${url}`);
  });
  context.refresh = async () => { state.servers[0].remote_commands_enabled = true; context.renderTerminalControls(); };
  await context.enableTerminalAccess();
  assert.equal(calls.length, 0);
  consent = true;
  await context.enableTerminalAccess();
  await until(() => terminal.sessionId === 'enabled');
  assert.deepEqual(calls[0], { url: 'https://hub.example/api/v1/servers/server-A/commands', body: { enabled: true } });
  assert.equal(calls.some((call) => call.url.includes('browser-ssh')), false);
  assert.equal(element('terminalEnableButton').hidden, true);
  await context.closeTerminal();
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('four live shells never block entering the terminal to close an existing tab', () => {
  const { context, state, terminal, element } = harness();
  context.refresh = async () => {};
  state.servers = ['A', 'B', 'C', 'D', 'E'].map((name) => ({
    id: `server-${name}`, name, online: true, remote_commands_enabled: true,
  }));
  terminal.targetServerId = 'server-A';
  terminal.serverId = 'server-A';
  terminal.sessionId = 'sid-A';
  terminal.status = 'active';
  vm.runInContext(`for (const name of ['B', 'C', 'D']) {
    const item = newTerminalClient(terminalTabs.nextId++, 'server-' + name);
    item.serverId = item.targetServerId; item.sessionId = 'sid-' + name; item.status = 'active';
    terminalTabs.items.push(item);
  }`, context);
  state.view = 'overview';
  element('agentTerminalTools').open = true;
  state.selectedId = 'server-E';
  context.setView('extras');
  assert.equal(state.view, 'extras');
  assert.equal(state.selectedId, 'server-A', 'the sidebar and visible console must name the same host');
  assert.equal(element('terminalTabBar').hidden, false);
  assert.equal(element('terminalCapacityNote').hidden, false);
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 4);
  // An externally removed host must not strand the remaining sessions or
  // dereference its missing server while entering the console.
  state.servers = state.servers.filter((server) => server.id !== 'server-A');
  state.view = 'overview';
  state.selectedId = 'server-E';
  terminal.status = 'closed';
  let starts = 0;
  context.startTerminal = async () => { starts++; };
  context.setView('extras');
  assert.equal(state.view, 'extras');
  assert.equal(state.selectedId, 'server-E');
  assert.equal(terminal.targetServerId, 'server-E');
  assert.equal(terminal.sessionId, null);
  assert.equal(starts, 1);
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 4);
});

test('PTY start, byte output, mobile keys, resize, and close follow the exact HTTP contract', async () => {
  const { context, state, terminal, terminals, setFetchHook, element } = harness();
  const waiting = deferred(), sent = [];
  setFetchHook((url, options) => {
    const parsed = new URL(url);
    sent.push({ path: parsed.pathname + parsed.search, options });
    if (options.method === 'POST' && parsed.pathname.endsWith('/terminal/sessions')) {
      return Promise.resolve(response(201, { session: { id: 'sid-1', server_id: 'server-A', state: 'pending' } }));
    }
    if (parsed.pathname.endsWith('/events') && parsed.search === '?after=0') {
      return Promise.resolve(response(200, { events: [{ seq: 1, type: 'output', data: Buffer.from('prompt$ ').toString('base64url') }],
        next_after: 1, state: 'active', exit_code: null, reason: null }));
    }
    if (parsed.pathname.endsWith('/events')) return waiting.promise;
    if (['/input', '/resize'].some((suffix) => parsed.pathname.endsWith(suffix))) {
      return Promise.resolve(response(202, { accepted: true, next_seq: JSON.parse(options.body).seq }));
    }
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  await until(() => terminal.status === 'active' && terminals[0].writes.length === 1);
  assert.equal(sent[0].path, '/api/v1/servers/server-A/terminal/sessions');
  assert.equal(sent[0].options.headers.Authorization, 'Bearer admin-token');
  assert.match(sent[0].options.headers['Idempotency-Key'], /^[0-9a-f]{8}-/);
  assert.deepEqual(JSON.parse(sent[0].options.body), { cols: 80, rows: 24 });
  assert.equal(Buffer.concat(terminals[0].writes).toString(), 'prompt$ ');
  assert.equal(terminal.after, 1);
  terminals[0].input('echo hello\r');
  context.flushTerminalInput();
  await until(() => terminal.nextSeq === 2);
  terminals[0].cols = 90;
  context.fitTerminal();
  await until(() => terminal.nextSeq === 3);
  context.sendTerminalKey('ctrl-c');
  context.flushTerminalInput();
  await until(() => terminal.nextSeq === 4);
  const writes = sent.filter((item) => item.options.method === 'POST' && !item.path.endsWith('/sessions'));
  assert.deepEqual(writes.map((item) => [item.path.slice(item.path.lastIndexOf('/') + 1), JSON.parse(item.options.body).seq]),
    [['input', 1], ['resize', 2], ['input', 3]]);
  assert.equal(Buffer.from(JSON.parse(writes[0].options.body).data, 'base64url').toString(), 'echo hello\r');
  assert.deepEqual(JSON.parse(writes[1].options.body), { seq: 2, cols: 90, rows: 24 });
  assert.equal(Buffer.from(JSON.parse(writes[2].options.body).data, 'base64url').toString('hex'), '03');
  assert.equal(state.jobs.length, 0, 'PTY input/output must not enter generic job history');
  await context.closeTerminal();
  waiting.resolve(response(200, { events: [], next_after: 1, state: 'closed', exit_code: null, reason: 'closed' }));
  assert.equal(sent.at(-1).options.method, 'DELETE');
  assert.equal(terminal.sessionId, null);
  assert.equal(terminals[0].disposed, true);
  assert.equal(element('terminalScreen').children.length, 0);
});

test('phone input sends one explicit line, blocks multiline paste, and clears secrets on close', async () => {
  const { context, terminal, element, setFetchHook } = harness();
  const waiting = deferred(), inputs = [];
  let eventCount = 0;
  setFetchHook((url, options) => {
    if (options.method === 'POST' && url.endsWith('/terminal/sessions')) {
      return Promise.resolve(response(201, { session: { id: 'phone-sid', server_id: 'server-A', state: 'pending' } }));
    }
    if (url.includes('/events?') && ++eventCount === 1) {
      return Promise.resolve(response(200, { events: [], next_after: 0, state: 'active' }));
    }
    if (url.includes('/events?')) return waiting.promise;
    if (url.endsWith('/input')) {
      inputs.push(JSON.parse(options.body));
      return Promise.resolve(response(202, { accepted: true, next_seq: inputs.at(-1).seq }));
    }
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  assert.equal(element('terminalInput').disabled, true);
  await context.startTerminal();
  await until(() => terminal.status === 'active');
  assert.equal(element('terminalInput').disabled, false);
  const input = element('terminalInput');
  input.value = 'pasted secret';
  context.toggleTerminalLineVisibility();
  assert.equal(input.type, 'password');
  context.sendTerminalLine({ preventDefault() {} });
  assert.equal(input.value, '');
  context.flushTerminalInput();
  await until(() => inputs.length === 1);
  assert.equal(Buffer.from(inputs[0].data, 'base64url').toString(), 'pasted secret\r');
  context.sendTerminalLine({ preventDefault() {} });
  context.flushTerminalInput();
  await until(() => inputs.length === 2);
  assert.equal(Buffer.from(inputs[1].data, 'base64url').toString(), '\r', 'an empty Enter submits the shell line selected by history');
  let blocked = false;
  context.rejectMultilineTerminalPaste({ clipboardData: { getData: () => 'first\nsecond' },
    preventDefault() { blocked = true; } });
  assert.equal(blocked, true);
  assert.match(element('terminalInputError').textContent, /одну строку/);
  input.value = 'unsent password';
  await context.closeTerminal();
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
  assert.equal(input.value, '');
  assert.equal(input.type, 'text');
});

test('lost input acknowledgement retries the identical sequence and bytes after reconnect', async () => {
  const { context, terminal, terminals, setFetchHook } = harness();
  const heldPolls = [], inputPosts = [];
  let getCount = 0;
  setFetchHook((url, options) => {
    const parsed = new URL(url);
    if (options.method === 'POST' && parsed.pathname.endsWith('/terminal/sessions')) {
      return Promise.resolve(response(201, { session: { id: 'sid-2', server_id: 'server-A', state: 'pending' } }));
    }
    if (parsed.pathname.endsWith('/events')) {
      getCount++;
      if (getCount === 1) return Promise.resolve(response(200, { events: [], next_after: 0, state: 'active' }));
      if (getCount === 3) return Promise.resolve(response(200, { events: [], next_after: 0, state: 'active' }));
      const held = deferred(); heldPolls.push(held); return held.promise;
    }
    if (parsed.pathname.endsWith('/input')) {
      inputPosts.push(options.body);
      return inputPosts.length === 1 ? Promise.reject(new Error('network interrupted')) :
        Promise.resolve(response(200, { accepted: true, next_seq: 1 }));
    }
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  await until(() => terminal.status === 'active' && getCount >= 2);
  terminals[0].input('secret\r');
  context.flushTerminalInput();
  await until(() => terminal.status === 'disconnected');
  assert.equal(terminal.operations.length, 1);
  assert.equal(terminal.operations[0].seq, 1);
  context.reconnectTerminal();
  await until(() => inputPosts.length === 2 && terminal.nextSeq === 2);
  assert.equal(inputPosts[0], inputPosts[1]);
  assert.equal(terminal.after, 0, 'reconnect must resume from the previous acknowledged output cursor');
  await context.closeTerminal();
  for (const held of heldPolls) held.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('old terminal start cannot attach a session after logout', async () => {
  const { context, state, terminal, setFetchHook } = harness();
  const started = deferred();
  setFetchHook(() => started.promise);
  const pending = context.startTerminal();
  context.logout(false);
  state.token = 'another-session';
  started.resolve(response(201, { session: { id: 'old-sid', server_id: 'server-A', state: 'active' } }));
  await pending;
  assert.equal(terminal.sessionId, null);
  assert.equal(terminal.status, 'idle');
});

test('a screen resize while start is in flight is sent after session creation', async () => {
  const { context, terminal, terminals, setFetchHook } = harness();
  const started = deferred(), waiting = deferred(), resizes = [];
  setFetchHook((url, options) => {
    if (options.method === 'POST' && url.endsWith('/terminal/sessions')) return started.promise;
    if (url.includes('/events?')) return waiting.promise;
    if (url.endsWith('/resize')) {
      resizes.push(JSON.parse(options.body));
      return Promise.resolve(response(202, { accepted: true, next_seq: resizes.at(-1).seq }));
    }
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  const pending = context.startTerminal();
  terminals[0].cols = 110;
  context.fitTerminal();
  started.resolve(response(201, { session: { id: 'sid-resize', server_id: 'server-A', state: 'pending' } }));
  await pending;
  await until(() => resizes.length === 1);
  assert.deepEqual(resizes[0], { seq: 1, cols: 110, rows: 24 });
  await context.closeTerminal();
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
  assert.equal(terminal.sessionId, null);
});

test('expired output cursor closes the UI session without repeating output', async () => {
  const { context, terminal, setFetchHook, element } = harness();
  setFetchHook((url, options) => {
    if (options.method === 'POST') return Promise.resolve(response(201,
      { session: { id: 'sid-expired', server_id: 'server-A', state: 'pending' } }));
    if (url.includes('/events?')) return Promise.resolve(response(409, { error: 'Terminal output expired' }));
    if (options.method === 'DELETE') return Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  await until(() => terminal.status === 'closed');
  assert.match(element('terminalTarget').textContent, /Вывод устарел/);
  assert.equal(element('terminalStartButton').hidden, false);
  await context.closeTerminal();
});

test('slow Agent startup points to the local interactive-terminal permission', () => {
  const { context, terminal, element } = harness();
  terminal.serverId = 'server-A';
  terminal.status = 'pending';
  terminal.pendingSince = Date.now() - 31000;
  context.renderTerminalControls();
  assert.equal(element('terminalSetup').hidden, false);
  assert.match(element('terminalSetupStatus').textContent, /Agent не запустил терминал/);
});

test('terminal distinguishes an offline Agent from a blocked Hub permission without opening a session', async () => {
  const { context, state, element, setFetchHook } = harness();
  const server = state.servers[0];
  let requests = 0;
  setFetchHook(() => { requests++; throw new Error('blocked starts must remain local'); });
  server.online = false;
  await context.startTerminal();
  assert.equal(element('terminalStartButton').disabled, true);
  assert.match(element('terminalSetupStatus').textContent, /Agent не на связи/);
  server.online = true;
  server.remote_commands_enabled = false;
  await context.startTerminal();
  assert.match(element('terminalSetupStatus').textContent, /Доступ к серверу ещё не разрешён/);
  assert.equal(element('terminalEnableButton').hidden, false);
  assert.equal(requests, 0);
});

test('two server tabs keep output, input and close operations in their own sessions', async () => {
  const { context, state, terminal: first, terminals, element, setFetchHook } = harness();
  state.servers.push({ id: 'server-B', name: 'Server B', online: true, remote_commands_enabled: true });
  const held = new Map(), inputs = [], deletes = [], polls = new Map();
  setFetchHook((url, options) => {
    const parsed = new URL(url), server = parsed.pathname.split('/')[4];
    if (options.method === 'POST' && parsed.pathname.endsWith('/terminal/sessions')) {
      return Promise.resolve(response(201, { session: { id: `sid-${server}`, server_id: server, state: 'pending' } }));
    }
    if (parsed.pathname.endsWith('/events')) {
      const count = (polls.get(server) || 0) + 1; polls.set(server, count);
      if (count === 1) return Promise.resolve(response(200, { events: [{ seq: 1, type: 'output',
        data: Buffer.from(`${server}$ `).toString('base64url') }], next_after: 1, state: 'active' }));
      const wait = deferred(); held.set(server, wait); return wait.promise;
    }
    if (parsed.pathname.endsWith('/input')) {
      inputs.push({ server, body: JSON.parse(options.body) });
      return Promise.resolve(response(202, { accepted: true, next_seq: inputs.at(-1).body.seq }));
    }
    if (options.method === 'DELETE') {
      deletes.push(server); return Promise.resolve(response(200, { closed: true }));
    }
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  await until(() => first.status === 'active' && held.has('server-A'));
  state.selectedId = 'server-B';
  context.addTerminalTab();
  const second = vm.runInContext('terminalClient', context);
  await context.startTerminal();
  await until(() => second.status === 'active' && held.has('server-B'));
  assert.equal(terminals.length, 2);
  assert.equal(Buffer.concat(terminals[0].writes).toString(), 'server-A$ ');
  assert.equal(Buffer.concat(terminals[1].writes).toString(), 'server-B$ ');
  terminals[0].input('hidden input');
  context.queueTerminalInput('pwd\r'); context.flushTerminalInput();
  await until(() => inputs.length === 1);
  assert.equal(inputs[0].server, 'server-B');
  assert.equal(Buffer.from(inputs[0].body.data, 'base64url').toString(), 'pwd\r');
  held.get('server-A').resolve(response(200, { events: [{ seq: 2, type: 'output',
    data: Buffer.from('background').toString('base64url') }], next_after: 2, state: 'active' }));
  await until(() => first.after === 2);
  assert.equal(Buffer.concat(terminals[0].writes).toString(), 'server-A$ background');
  assert.equal(Buffer.concat(terminals[1].writes).toString(), 'server-B$ ');
  assert.equal(state.selectedId, 'server-B');
  assert.equal(element('commandServerName').textContent, 'Server B');
  await context.closeTerminalTab(first);
  assert.deepEqual(deletes, ['server-A']);
  assert.equal(terminals[0].disposed, true);
  assert.equal(terminals[1].disposed, false);
  assert.equal(second.status, 'active');
  assert.equal(element('terminalScreen').children.length, 1);
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 1);
  held.get('server-A').resolve(response(200, { events: [], next_after: 2, state: 'closed' }));
  held.get('server-B').resolve(response(200, { events: [], next_after: 1, state: 'closed' }));
});

test('failed close keeps the session visible for an explicit retry', async () => {
  const { context, terminal, element, setFetchHook } = harness();
  let polls = 0, closes = 0;
  const waiting = deferred();
  setFetchHook((url, options) => {
    if (options.method === 'POST') return Promise.resolve(response(201,
      { session: { id: 'sid-close', server_id: 'server-A', state: 'pending' } }));
    if (url.includes('/events?')) return ++polls === 1
      ? Promise.resolve(response(200, { events: [], next_after: 0, state: 'active' })) : waiting.promise;
    if (options.method === 'DELETE') return ++closes === 1
      ? Promise.reject(new Error('network lost')) : Promise.resolve(response(200, { closed: true }));
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  await until(() => terminal.status === 'active');
  element('terminalInput').value = 'unsent password';
  await context.closeTerminal();
  assert.equal(terminal.sessionId, 'sid-close');
  assert.equal(terminal.status, 'disconnected');
  assert.equal(element('terminalInput').value, '');
  assert.match(element('terminalTarget').textContent, /Повторите закрытие/);
  await context.closeTerminal();
  assert.equal(closes, 2);
  assert.equal(terminal.sessionId, null);
  assert.equal(element('terminalInput').value, '');
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('late creation response for a closed tab is deleted without attaching to another tab', async () => {
  const { context, state, terminal: first, setFetchHook } = harness();
  state.servers.push({ id: 'server-B', name: 'Server B', online: true, remote_commands_enabled: true });
  const waiting = deferred(), startedB = deferred(), deletes = [];
  setFetchHook((url, options) => {
    const parsed = new URL(url), server = parsed.pathname.split('/')[4];
    if (options.method === 'POST' && parsed.pathname.endsWith('/terminal/sessions')) {
      return server === 'server-B' ? startedB.promise : Promise.resolve(response(201,
        { session: { id: 'sid-A', server_id: 'server-A', state: 'pending' } }));
    }
    if (parsed.pathname.endsWith('/events')) return waiting.promise;
    if (options.method === 'DELETE') { deletes.push(server); return Promise.resolve(response(200, { closed: true })); }
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  state.selectedId = 'server-B'; context.addTerminalTab();
  const second = vm.runInContext('terminalClient', context);
  const pending = context.startTerminal();
  await until(() => second.pendingStart && second.startInFlight);
  await context.closeTerminalTab(second);
  startedB.resolve(response(201, { session: { id: 'sid-B', server_id: 'server-B', state: 'pending' } }));
  await pending;
  await until(() => deletes.includes('server-B'));
  assert.equal(first.sessionId, 'sid-A');
  assert.equal(vm.runInContext('terminalClient', context), first);
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 1);
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('logout disposes every tab and sends a close for each owned session', async () => {
  const { context, state, terminals, element, setFetchHook } = harness();
  state.servers.push({ id: 'server-B', name: 'Server B', online: true, remote_commands_enabled: true });
  const waiting = deferred(), deletes = [];
  setFetchHook((url, options) => {
    const parsed = new URL(url), server = parsed.pathname.split('/')[4];
    if (options.method === 'POST' && parsed.pathname.endsWith('/terminal/sessions')) return Promise.resolve(response(201,
      { session: { id: `sid-${server}`, server_id: server, state: 'pending' } }));
    if (parsed.pathname.endsWith('/events')) return waiting.promise;
    if (options.method === 'DELETE') { deletes.push(server); return Promise.resolve(response(200, { closed: true })); }
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  state.selectedId = 'server-B'; context.addTerminalTab();
  await context.startTerminal();
  element('terminalInput').value = 'unsubmitted secret';
  context.logout(false);
  assert.deepEqual(deletes.sort(), ['server-A', 'server-B']);
  assert.equal(terminals.every((item) => item.disposed), true);
  assert.equal(element('terminalInput').value, '');
  assert.equal(vm.runInContext('terminalTabs.items.length', context), 1);
  assert.equal(vm.runInContext('terminalClient.sessionId', context), null);
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});

test('theme changes repaint the live xterm canvas without closing its PTY session', async () => {
  const { context, terminal, terminals, emitWindowEvent, setFetchHook } = harness();
  const waiting = deferred(), deletes = [];
  setFetchHook((url, options) => {
    if (options.method === 'POST' && url.endsWith('/terminal/sessions')) return Promise.resolve(response(201,
      { session: { id: 'sid-theme', server_id: 'server-A', state: 'pending' } }));
    if (url.includes('/events?')) return waiting.promise;
    if (options.method === 'DELETE') { deletes.push(url); return Promise.resolve(response(200, { closed: true })); }
    throw new Error(`unexpected path ${url}`);
  });
  await context.startTerminal();
  assert.equal(terminals[0].options.theme.background, '#202226');
  context.document.documentElement.dataset.theme = 'light';
  emitWindowEvent('sovagridthemechange');
  assert.equal(terminals[0].options.theme.background, '#ffffff');
  assert.equal(terminal.sessionId, 'sid-theme');
  assert.equal(terminals[0].disposed, false);
  assert.equal(deletes.length, 0);
  await context.closeTerminal();
  waiting.resolve(response(200, { events: [], next_after: 0, state: 'closed' }));
});
