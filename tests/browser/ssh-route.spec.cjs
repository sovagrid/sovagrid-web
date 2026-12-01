/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { createHash } = require('node:crypto');
const http = require('node:http');
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

const prefix = '/api/v1/browser-ssh/';
const real = process.env.SOVAGRID_TEST_REAL_SSH_ROUTE === '1';

function syntheticNode(username, port) {
  return { host: '127.0.0.1', port, username, password: `${username}-secret`,
    fingerprint: 'SHA256:' + createHash('sha256').update(username).digest('base64').replace(/=+$/, '') };
}

async function lab(baseURL, cleanup) {
  if (!real) return syntheticLab();
  const { fixture, HOST } = await import('../../gateway/test/fixtures/ssh-route.js');
  const { createHandler, requireUnrestrictedAdmin } = await import('../../gateway/server.js');
  const { startNode } = fixture((stop) => cleanup.push(stop));
  const target = await startNode('target');
  const relay = await startNode('relay', target());
  const entry = await startNode('entry', relay());
  const gateway = http.createServer(createHandler({ admin: (authorization) =>
    requireUnrestrictedAdmin(authorization, { fetchImpl: (_url, options) =>
      fetch(baseURL + '/api/v1/session/access', options) }) }));
  await new Promise((resolve, reject) => {
    gateway.once('error', reject);
    gateway.listen(0, HOST, resolve);
  });
  cleanup.push(() => new Promise((resolve) => gateway.close(resolve)));
  const gatewayOrigin = `http://${HOST}:${gateway.address().port}`;
  return { nodes: [entry(), relay(), target()], async respond(action, payload, authorization) {
    const reply = await fetch(gatewayOrigin + prefix + action, { method: 'POST',
      body: JSON.stringify(payload), headers: { authorization, origin: gatewayOrigin,
        'Content-Type': 'application/json', 'X-Forwarded-Proto': 'http', 'X-SovaGrid-Client-IP': HOST } });
    return { status: reply.status, json: await reply.json() };
  } };
}

function syntheticLab() {
  const nodes = ['entry', 'relay', 'target'].map((name, index) => syntheticNode(name, 22001 + index));
  const summary = ({ host, port, fingerprint }) => ({ host, port, fingerprint });
  return { nodes, respond(action, payload) {
    const route = payload.hops?.map(summary);
    const jump = payload.jump ? { jump_host_key_fingerprint: payload.jump.fingerprint } : {};
    const node = nodes.find((item) => item.port === payload.port);
    if (action === 'route-capabilities') return { json: { protocol: 1, max_hops: 16, max_body_bytes: 1228800,
      operations: ['target-host-key', 'target-status', 'direct-terminal'] } };
    if (action === 'target-host-key') return { json: { protocol: 1, scope: 'entered_target',
      reverify_required: true, key_type: 'ssh-ed25519', ...summary(node), hops: route, ...jump } };
    if (action === 'target-status') return { json: { protocol: 1, scope: 'entered_target',
      kind: 'agent_only', host: node.host, port: node.port, host_key_fingerprint: node.fingerprint, hops: route } };
    if (action === 'direct-terminal/open') return { json: { session_id: 'a'.repeat(43),
      next_cursor: 0, host_key_fingerprint: node.fingerprint, hops: route, ...jump } };
    if (action === 'direct-terminal/events') return payload.cursor === 0 ?
      { json: { events: [{ cursor: 1, data: Buffer.from('ready\r\n').toString('base64') }],
        next_cursor: 1, closed: false } } : { json: { events: [], next_cursor: 1, closed: false } };
    return { json: { accepted: true } };
  } };
}

async function openWizard(page, baseURL) {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#hubUrl').fill(baseURL);
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'extras');
  await page.locator('#monitoringAddServerButton').click();
  await expect(page.locator('#addServerDialog')).toBeVisible();
}

function hopFields(page, index) {
  const row = page.locator('#sshRouteHops > li').nth(index);
  return (name) => row.locator(`[data-hop="${name}"]`);
}

async function verifyHopKey(hop, node) {
  await hop('host').fill(node.host);
  await hop('port').fill(String(node.port));
  await hop('inspect').click();
  await expect(hop('fingerprint')).toHaveText(node.fingerprint);
  await hop('trust').check();
}

test('Add Server verifies two hops and opens the terminal at a reverse-tunnel address', async ({ page, baseURL }, testInfo) => {
  const cleanup = [], traces = [];
  try {
    const { nodes: [entry, relay, target], respond } = await lab(baseURL, cleanup);
    await page.route('**/api/v1/browser-ssh/**', async (route) => {
      const action = new URL(route.request().url()).pathname.slice(prefix.length);
      if (action === 'agent/list') return route.fulfill({ json: [] });
      const payload = route.request().postDataJSON();
      if (payload.hops) traces.push({ action, ports: payload.hops.map(({ port }) => port) });
      const reply = await respond(action, payload, route.request().headers().authorization);
      await route.fulfill(reply);
    });
    await openWizard(page, baseURL);
    await page.locator('#sshRouteEnable').click();
    await expect(page.locator('#sshRoutePanel')).toBeVisible();
    await expect(page.locator('#sshRoutePreview')).toHaveText('Шлюз панели → Переход 1 → Переход 2 → Целевой сервер');
    const first = hopFields(page, 0), second = hopFields(page, 1);
    await expect(second('inspect')).toBeDisabled();
    await expect(page.locator('#serverSetupInspect')).toBeDisabled();
    await expect(first('addressHint')).toContainText('из сети Hub');
    const guide = page.locator('#sshRouteNext');
    await expect(guide).toContainText('Переход 1');
    await verifyHopKey(first, entry);
    const requestsAfterReview = traces.length;
    await expect(guide).toHaveText('Переход 1. Введите имя пользователя SSH.');
    await first('username').fill(entry.username);
    await expect(guide).toHaveText('Переход 1. Введите пароль SSH.');
    await first('method').selectOption('private_key');
    await expect(guide).toHaveText('Переход 1. Выберите приватный SSH-ключ.');
    await first('file').setInputFiles({ name: 'fixture.key', mimeType: 'text/plain', buffer: Buffer.from('synthetic') });
    await expect(guide).toContainText('Переход 2');
    await first('method').selectOption('password');
    await expect(guide).toHaveText('Переход 1. Введите пароль SSH.');
    await first('password').fill(entry.password);
    await expect(guide).toContainText('Переход 2');
    expect(traces).toHaveLength(requestsAfterReview);
    await expect(first('trust')).toBeChecked();
    await second('title').click();
    await expect(second('addressHint')).toContainText('из сети перехода 1');
    await verifyHopKey(second, relay);
    await expect(guide).toHaveText('Переход 2. Введите имя пользователя SSH.');
    await second('username').fill(relay.username);
    await second('password').fill(relay.password);
    await page.locator('#sshRouteReverse').click();
    await expect(page.locator('#serverSetupHost')).toHaveValue('127.0.0.1');
    await expect(page.locator('#serverSetupPort')).toHaveValue('');
    await expect(page.locator('#sshRouteReverseHelp')).toContainText(`«${relay.host}:${relay.port}»`);
    await page.locator('#serverSetupPort').fill(String(target.port));
    await expect(page.locator('#sshRoutePreview')).toHaveText(
      `Шлюз панели → ${entry.host}:${entry.port} → ${relay.host}:${relay.port} → ${target.host}:${target.port}`);
    await page.locator('#serverSetupInspect').click();
    await expect(page.locator('#serverSetupFingerprint')).toHaveText(target.fingerprint);
    await page.locator('#serverSetupTrust').check();
    await expect(page.locator('#sshRouteNext')).toContainText('По этой цепочке можно открыть терминал или проверить состояние.');
    await expect(page.locator('#sshRouteNext')).toContainText('Для установки Agent выберите прямой маршрут или режим одного перехода.');
    await page.locator('#sshRouteReverse').click();
    await expect(page.locator('#serverSetupPort')).toHaveValue(String(target.port));
    await expect(page.locator('#serverSetupTrust')).toBeChecked();
    expect(await page.locator('#addServerDialog').evaluate((dialog) =>
      dialog.scrollWidth - dialog.clientWidth)).toBeLessThanOrEqual(1);
    if (real) {
      await page.locator('#sshRouteHeading').scrollIntoViewIfNeeded();
      await page.screenshot({ path: testInfo.outputPath('route-editor.png') });
    }
    await page.locator('#serverSetupUsername').fill(target.username);
    await page.locator('#serverSetupPassword').fill(target.password);
    await page.locator('#serverSetupStatusButton').click();
    await expect(page.locator('#serverSetupResultTitle')).toHaveText('Найден отдельный Agent');
    await expect(page.locator('#sshRouteNext')).toContainText('снова введите SSH-доступ к цели и переходам');
    await expect(page.locator('#serverSetupInstallPanel')).toBeHidden();
    await expect(first('password')).toHaveValue('');
    await expect(second('password')).toHaveValue('');
    await first('title').click();
    await second('title').click();
    await first('password').fill(entry.password);
    await second('password').fill(relay.password);
    await page.locator('#serverSetupPassword').fill(target.password);
    await page.locator('#serverSetupDirectTerminalButton').click();
    await expect(page.locator('#directSshStatus')).toContainText('Соединение установлено');
    await expect(page.locator('#directSshConnectionMode')).toHaveText('SSH через цепочку');
    await expect(page.locator('#directSshScreen')).toContainText('ready');
    if (real) {
      await page.locator('#directSshLine').fill('ping');
      await page.locator('#directSshLineSend').click();
      await expect(page.locator('#directSshScreen')).toContainText('echo:ping');
    }
    await page.locator('#directSshClose').click();
    await expect(first('password')).toHaveValue('');
    await expect(second('password')).toHaveValue('');
    await expect(page.locator('#serverSetupPassword')).toHaveValue('');
    expect(traces).toEqual([
      { action: 'target-host-key', ports: [] },
      { action: 'target-host-key', ports: [entry.port] },
      { action: 'target-host-key', ports: [entry.port, relay.port] },
      { action: 'target-status', ports: [entry.port, relay.port] },
      { action: 'direct-terminal/open', ports: [entry.port, relay.port] },
    ]);
    await second('up').click();
    await expect(first('port')).toHaveValue(String(relay.port));
    await expect(first('trust')).not.toBeChecked();
    await expect(second('inspect')).toBeDisabled();
    await expect(page.locator('#serverSetupInspect')).toBeDisabled();
    await expect(page.locator('#sshRouteNext')).toContainText('Переход 1');
    await page.locator('#cancelAddButton').click();
    await openSection(page, 'servers');
    await page.locator('#sshServerList').getByRole('button', { name: new RegExp(`${target.username}@127\\.0\\.0\\.1:${target.port} через`) }).click();
    await expect(page.locator('#addServerDialog')).toBeVisible();
    await expect(page.locator('#sshRoutePanel')).toBeVisible();
    await expect(first('host')).toHaveValue(entry.host);
    await expect(first('port')).toHaveValue(String(entry.port));
    await expect(first('username')).toHaveValue(entry.username);
    await expect(first('method')).toHaveValue('password');
    await expect(second('port')).toHaveValue(String(relay.port));
    await expect(page.locator('#serverSetupHost')).toHaveValue(target.host);
    await expect(page.locator('#serverSetupUsername')).toHaveValue(target.username);
    await expect(first('password')).toHaveValue('');
    await expect(second('password')).toHaveValue('');
    await expect(page.locator('#serverSetupPassword')).toHaveValue('');
    await expect(first('trust')).not.toBeChecked();
    await expect(page.locator('#serverSetupTrust')).not.toBeChecked();
    await expect(page.locator('#serverSetupDirectTerminalButton')).toBeDisabled();
    const savedProfiles = await page.evaluate(() => Object.entries(localStorage)
      .filter(([name]) => name.startsWith('sovagrid.ssh.profiles:') || name.startsWith('sovagrid.ssh.routes:'))
      .map(([, value]) => value).join('\n'));
    expect(savedProfiles).toContain('"hops"');
    expect(savedProfiles).not.toContain('secret');
    expect(savedProfiles).not.toContain('fingerprint');
  } finally {
    for (const close of cleanup.reverse()) await close();
  }
});

test('An older gateway leaves the previous SSH modes available', async ({ page, baseURL }) => {
  const actions = [];
  await page.route('**/api/v1/browser-ssh/**', async (route) => {
    const action = new URL(route.request().url()).pathname.slice(prefix.length);
    actions.push(action);
    if (action === 'agent/list') return route.fulfill({ json: [] });
    await route.fulfill({ status: 404, json: { error: 'NOT_FOUND' } });
  });
  await openWizard(page, baseURL);
  await page.locator('#sshRouteEnable').click();
  await expect(page.locator('#sshRouteNotice')).toContainText('Цепочка требует обновления');
  await expect(page.locator('#sshRoutePanel')).toBeHidden();
  await expect(page.locator('#directSshUseJump')).toBeVisible();
  await expect(page.locator('#serverSetupInspect')).toBeEnabled();
  expect(actions).toEqual(['agent/list', 'route-capabilities']);
});

test('a reverse-tunnel preset uses one jump and asks for the actual tunnel port', async ({ page, baseURL }) => {
  const cleanup = [], actions = [];
  try {
    const { nodes: [, jump, target], respond } = await lab(baseURL, cleanup);
    await page.route('**/api/v1/browser-ssh/**', async (route) => {
      const action = new URL(route.request().url()).pathname.slice(prefix.length);
      actions.push(action);
      if (action === 'agent/list') return route.fulfill({ json: [] });
      const reply = await respond(action, route.request().postDataJSON(), route.request().headers().authorization);
      await route.fulfill(reply);
    });
    await openWizard(page, baseURL);
    await expect(page.locator('#sshRouteTargetHelp')).toContainText('напрямую');
    await page.locator('#sshRouteSingleReverse').click();
    await expect(page.locator('#directSshUseJump')).toBeChecked();
    await expect(page.locator('#serverSetupHost')).toHaveValue('127.0.0.1');
    await expect(page.locator('#serverSetupPort')).toHaveValue('');
    await expect(page.locator('#serverSetupInspect')).toBeDisabled();
    await expect(page.locator('#sshRouteReverseHelp')).toContainText('порт, на котором там уже слушает обратный туннель');
    await page.locator('#directSshUseJump').uncheck();
    await expect(page.locator('#serverSetupHost')).toHaveValue('');
    await expect(page.locator('#serverSetupPort')).toHaveValue('22');
    await expect(page.locator('#sshRouteReverseHelp')).toBeHidden();

    await page.locator('#sshRouteSingleReverse').click();
    await page.locator('#directSshJumpHost').fill(jump.host);
    await page.locator('#directSshJumpPort').fill(String(jump.port));
    await page.locator('#directSshJumpInspect').click();
    await expect(page.locator('#directSshJumpFingerprint')).toHaveText(jump.fingerprint);
    await page.locator('#directSshJumpTrust').check();
    await page.locator('#directSshJumpUsername').fill(jump.username);
    await page.locator('#directSshJumpPassword').fill(jump.password);
    await page.locator('#serverSetupPort').fill(String(target.port));
    await expect(page.locator('#sshRoutePreview')).toHaveText(
      `Шлюз панели → ${jump.host}:${jump.port} → ${target.host}:${target.port}`);
    await page.locator('#serverSetupInspect').click();
    await expect(page.locator('#serverSetupFingerprint')).toHaveText(target.fingerprint);
    await page.locator('#serverSetupTrust').check();
    await page.locator('#sshRouteSingleReverse').click();
    await expect(page.locator('#serverSetupPort')).toHaveValue(String(target.port));
    await expect(page.locator('#serverSetupTrust')).toBeChecked();
    await page.locator('#directSshJumpPassword').fill(jump.password);
    await page.locator('#serverSetupUsername').fill(target.username);
    await page.locator('#serverSetupPassword').fill(target.password);
    await page.locator('#serverSetupDirectTerminalButton').click();
    await expect(page.locator('#directSshStatus')).toContainText('Соединение установлено');
    await expect(page.locator('#directSshConnectionMode')).toHaveText('SSH через промежуточный узел');
    await page.locator('#directSshClose').click();
    expect(actions).not.toContain('route-capabilities');
  } finally {
    for (const close of cleanup.reverse()) await close();
  }
});
