/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const FP = `SHA256:${'A'.repeat(43)}`;
const JUMP_FP = `SHA256:${'B'.repeat(43)}`;
const SID = 'fixture_session_1234567890';
const response = (payload, status = 200) => ({ ok: status < 400, status, json: async () => payload });
const deferred = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };
async function until(predicate) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  assert.fail('SSH client did not reach the expected state');
}
const connection = (extra = {}) => ({ host: 'server.example', port: 22, username: 'ubuntu',
  method: 'password', fingerprint: FP, password: 'fixture-password', private_key: '', passphrase: '',
  cols: 80, rows: 24, ...extra });
const openReply = (extra = {}) => ({ session_id: SID, next_cursor: 0, host_key_fingerprint: FP, ...extra });

function harness(t, hook) {
  const calls = [], output = [], states = [];
  let ownerCurrent = true;
  const context = vm.createContext({ TextEncoder, Uint8Array, AbortController, atob, btoa, setTimeout, clearTimeout,
    fetch: async (url, options) => {
      const call = { action: url.slice(url.lastIndexOf('/') + 1), body: JSON.parse(options.body), options };
      calls.push(call);
      const handled = hook?.(call);
      if (handled !== undefined) return handled;
      if (call.action === 'open') return response(openReply());
      if (call.action === 'events') return new Promise((_resolve, reject) => {
        options.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })), { once: true });
      });
      return response(call.action === 'close' ? { closed: true } : { accepted: true });
    },
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../assets/js/features/terminal/ssh-session-client.js'), 'utf8'), context);
  const client = context.createSshTerminalClient({ token: 'fixture-token', isCurrent: () => ownerCurrent,
    onOutput: (bytes) => output.push(Buffer.from(bytes).toString()), onState: (state) => states.push(state) });
  t.after(() => client.close());
  return { client, calls, output, states, revokeOwner: () => { ownerCurrent = false; } };
}

test('one client streams UTF-8 output, batches ordinary keys, resizes and closes with the same owner', async (t) => {
  let reads = 0;
  const h = harness(t, (call) => {
    if (call.action === 'events' && reads++ === 0) return response({ events: [
      { cursor: 1, data: Buffer.from('привет\r\n$ ').toString('base64') },
    ], next_cursor: 1, closed: false });
  });
  const reply = await h.client.open(connection());
  assert.equal(reply.session_id, SID);
  await until(() => h.output.length === 1);
  assert.deepEqual(h.output, ['привет\r\n$ ']);
  await h.client.send('a');
  await h.client.send('b');
  await h.client.send('\r');
  await until(() => h.calls.some((call) => call.action === 'input'));
  const input = h.calls.filter((call) => call.action === 'input');
  assert.equal(input.length, 1);
  assert.equal(Buffer.from(input[0].body.data, 'base64').toString(), 'ab\r');
  await h.client.resize(100, 30);
  assert.deepEqual(h.calls.find((call) => call.action === 'resize').body, { session_id: SID, cols: 100, rows: 30 });
  h.client.close();
  assert.equal(h.client.sessionId, null);
  assert.equal(h.calls.at(-1).action, 'close');
  for (const call of h.calls) {
    assert.equal(call.options.headers.Authorization, 'Bearer fixture-token');
    assert.equal(call.options.credentials, 'omit');
    assert.equal(call.options.cache, 'no-store');
    assert.equal(call.options.redirect, 'error');
    assert.equal(call.options.referrerPolicy, 'no-referrer');
  }
  assert.equal(h.calls.at(-1).options.keepalive, true);
});

test('wrong authenticated target, jump or route proof closes the returned session before reading output', async (t) => {
  for (const [payload, reply] of [
    [connection(), openReply({ host_key_fingerprint: JUMP_FP })],
    [connection({ jump: { fingerprint: JUMP_FP } }), openReply({ jump_host_key_fingerprint: FP })],
    [connection({ hops: [{ host: 'jump.example', port: 22, fingerprint: JUMP_FP }] }),
      openReply({ hops: [{ host: 'other.example', port: 22, fingerprint: JUMP_FP }] })],
  ]) {
    const h = harness(t, (call) => call.action === 'open' ? response(reply) : undefined);
    await assert.rejects(h.client.open(payload), /INVALID_RESPONSE/);
    assert.equal(h.client.phase, 'closed');
    assert.equal(h.calls.some((call) => call.action === 'events'), false);
    assert.deepEqual(h.output, []);
    assert.equal(h.calls.at(-1).action, 'close');
  }
});

test('a late open after close or owner revocation is cleaned up without attaching a session', async (t) => {
  for (const revoke of [false, true]) {
    const waiting = deferred();
    const h = harness(t, (call) => call.action === 'open' ? waiting.promise : undefined);
    const pending = h.client.open(connection());
    if (revoke) h.revokeOwner();
    else h.client.close();
    waiting.resolve(response(openReply()));
    await assert.rejects(pending, /STALE_REQUEST/);
    assert.equal(h.client.sessionId, null);
    assert.equal(h.calls.at(-1).action, 'close');
    assert.equal(h.calls.some((call) => call.action === 'events'), false);
  }
});

test('uncertain input is never replayed when output resumes from its last cursor', async (t) => {
  const cursors = [];
  let inputs = 0;
  const h = harness(t, (call) => {
    if (call.action === 'input' && inputs++ === 0) return Promise.reject(new Error('network unavailable'));
    if (call.action === 'events') {
      cursors.push(call.body.cursor);
      if (cursors.length === 1) return response({ events: [
        { cursor: 1, data: Buffer.from('$ ').toString('base64') },
      ], next_cursor: 1, closed: false });
      if (cursors.length === 2) return undefined;
      return response({ events: [], next_cursor: 1, closed: false });
    }
  });
  await h.client.open(connection());
  await until(() => h.output.length === 1);
  await h.client.send('first\r');
  await until(() => h.client.phase === 'disconnected');
  assert.equal(h.states.at(-1).inputUncertain, true);
  h.client.resume();
  await until(() => cursors.length >= 3);
  assert.equal(cursors.at(-1), 1);
  assert.equal(h.calls.filter((call) => call.action === 'input').length, 1);
  await h.client.send('second\r');
  await until(() => h.calls.filter((call) => call.action === 'input').length === 2);
  assert.deepEqual(h.calls.filter((call) => call.action === 'input').map((call) =>
    Buffer.from(call.body.data, 'base64').toString()), ['first\r', 'second\r']);
});

test('invalid output batches do not partially paint bytes that would repeat on resume', async (t) => {
  let reads = 0;
  const h = harness(t, (call) => {
    if (call.action !== 'events') return;
    if (reads++ === 0) return response({ events: [
      { cursor: 1, data: Buffer.from('once').toString('base64') },
      { cursor: 1, data: Buffer.from('twice').toString('base64') },
    ], next_cursor: 1, closed: false });
    if (reads === 2) return response({ events: [
      { cursor: 1, data: Buffer.from('once').toString('base64') },
    ], next_cursor: 1, closed: false });
  });
  await h.client.open(connection());
  await until(() => h.client.phase === 'disconnected');
  assert.deepEqual(h.output, []);
  assert.match(h.states.at(-1).error.message, /INVALID_RESPONSE/);
  h.client.resume();
  await until(() => h.output.length === 1);
  assert.deepEqual(h.output, ['once']);
});

test('open credentials are cleared immediately and route errors retain the failing hop', async (t) => {
  const waiting = deferred();
  const h = harness(t, (call) => call.action === 'open' ? waiting.promise : undefined);
  const payload = connection({ hops: [{ host: 'jump.example', port: 22, fingerprint: JUMP_FP,
    username: 'ubuntu', method: 'password', password: 'fixture-jump-password', private_key: '', passphrase: '' }] });
  const pending = h.client.open(payload);
  assert.equal(payload.password, '');
  assert.equal(payload.hops[0].password, '');
  assert.equal(h.calls[0].body.password, 'fixture-password');
  assert.equal(h.calls[0].body.hops[0].password, 'fixture-jump-password');
  waiting.resolve(response({ error: 'HOST_KEY_CHANGED', hop: 1, request_id: 'fixture-request' }, 409));
  await assert.rejects(pending, (error) => error.message === 'HOST_KEY_CHANGED' && error.hop === 1 &&
    error.requestId === 'fixture-request' && error.status === 409);
});

test('a stream failure also marks input uncertain when it interrupts an in-flight write', async (t) => {
  const stream = deferred(), input = deferred();
  const h = harness(t, (call) => call.action === 'events' ? stream.promise :
    call.action === 'input' ? input.promise : undefined);
  await h.client.open(connection());
  await until(() => h.calls.some((call) => call.action === 'events'));
  await h.client.send('fixture command\r');
  stream.resolve(response({ error: 'SSH_UNAVAILABLE' }, 503));
  await until(() => h.client.phase === 'disconnected');
  assert.equal(h.states.at(-1).inputUncertain, true);
  input.resolve(response({ accepted: true }));
});

test('closing a remote session preserves the uncertain-input warning for an in-flight write', async (t) => {
  for (const reply of [response({ error: 'DIRECT_CURSOR_EXPIRED' }, 409),
    response({ events: [], next_cursor: 0, closed: true, reason: 'REMOTE_CLOSED' })]) {
    const stream = deferred(), input = deferred();
    const h = harness(t, (call) => call.action === 'events' ? stream.promise :
      call.action === 'input' ? input.promise : undefined);
    await h.client.open(connection());
    await until(() => h.calls.some((call) => call.action === 'events'));
    await h.client.send('fixture command\r');
    stream.resolve(reply);
    await until(() => h.client.phase === 'closed');
    assert.equal(h.states.at(-1).inputUncertain, true);
    assert.equal(h.client.sessionId, null);
    h.client.resume();
    assert.equal(h.calls.filter((call) => call.action === 'input').length, 1);
    input.resolve(response({ accepted: true }));
  }
});

test('closing a live client rejects further input and ignores an already pending output reply', async (t) => {
  const waiting = deferred();
  const h = harness(t, (call) => call.action === 'events' ? waiting.promise : undefined);
  await h.client.open(connection());
  await until(() => h.calls.some((call) => call.action === 'events'));
  h.client.close();
  assert.equal(await h.client.send('must not run\r'), false);
  waiting.resolve(response({ events: [{ cursor: 1, data: Buffer.from('late').toString('base64') }],
    next_cursor: 1, closed: false }));
  await new Promise(setImmediate);
  assert.deepEqual(h.output, []);
  assert.equal(h.calls.filter((call) => call.action === 'input').length, 0);
});

test('input limits fail locally while the live terminal stays usable', async (t) => {
  const h = harness(t);
  await h.client.open(connection());
  assert.equal(await h.client.send('a'.repeat(4097)), false);
  assert.equal(h.client.phase, 'active');
  assert.equal(h.states.at(-1).error.message, 'INPUT_TOO_LARGE');
  assert.equal(h.calls.some((call) => call.action === 'input'), false);
  await h.client.send('\r');
  await until(() => h.calls.some((call) => call.action === 'input'));
});
