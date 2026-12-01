/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

const target = 'example.test';
const fingerprint = `SHA256:${'A'.repeat(43)}`;
const hubFingerprint = `SHA256:${'B'.repeat(43)}`;
const requestId = '11111111-2222-4333-8444-555555555555';

test('SSH wizard requires host-key review and a separate install confirmation', async ({ page, baseURL }) => {
  const actions = [];
  const secret = 'temporary-browser-test-password';
  await page.route('**/api/v1/browser-ssh/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const body = route.request().postDataJSON();
    actions.push({ path, body });
    let reply;
    if (path.endsWith('/agent/list')) reply = [];
    else if (path.endsWith('/target-host-key')) reply = {
      protocol: 1, scope: 'entered_target', reverify_required: true,
      host: target, port: 22, key_type: 'ssh-ed25519', fingerprint,
    };
    else if (path.endsWith('/target-status')) reply = {
      protocol: 1, scope: 'entered_target', host: target, port: 22,
      host_key_fingerprint: fingerprint, kind: 'missing',
    };
    else if (path.endsWith('/target-install-preview')) reply = {
      protocol: 1, action: 'install_preview', host: target, port: 22,
      host_key_fingerprint: fingerprint, target_kind: 'missing',
      hub_route: 'reachable', preflight_passed: true, writes: false,
    };
    else if (path.endsWith('/agent/prepare')) reply = {
      protocol: 1, request_id: requestId, revision: 1, phase: 'prepared',
      name: 'Example', writes: true, activation_writes: false,
      hub_fingerprint: hubFingerprint, platform: { ubuntu_version: '24.04', python_version: '3.12', systemd_version: '255' },
      source_commits: { 'sovagrid-agent': 'a'.repeat(40) },
    };
    else if (path.endsWith('/agent/apply')) reply = {
      protocol: 1, request_id: requestId, revision: 2, phase: 'active',
    };
    else throw new Error(`Unexpected route ${path}`);
    await route.fulfill({ status: 200, contentType: 'application/json',
      headers: { 'Cache-Control': 'no-store' }, body: JSON.stringify(reply) });
  });

  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#hubUrl').fill(baseURL);
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'extras');
  await page.locator('#monitoringAddServerButton').click();
  await page.locator('#serverSetupHost').fill(target);
  await page.locator('#serverSetupInspect').click();
  await expect(page.locator('#serverSetupFingerprint')).toHaveText(fingerprint);
  await expect(page.locator('#serverSetupStatusButton')).toBeDisabled();
  await page.locator('#serverSetupTrust').check();
  await page.locator('#serverSetupUsername').fill('root');
  await page.locator('#serverSetupPassword').fill(secret);
  await page.locator('#serverSetupStatusButton').click();
  await expect(page.locator('#serverSetupInstallPanel')).toBeVisible();
  await expect(page.locator('#serverSetupPassword')).toHaveValue('');
  await page.locator('#serverSetupInstallName').fill('Example');
  await page.locator('#serverSetupHubHost').fill('192.0.2.1');
  await page.locator('#serverSetupPassword').fill(secret);
  await page.locator('#serverSetupPrepareButton').click();
  await expect(page.locator('#serverSetupJobReview')).toBeVisible();
  await expect(page.locator('#serverSetupJobHubFingerprint')).toHaveText(hubFingerprint);
  await expect(page.locator('#serverSetupApplyButton')).toBeDisabled();
  expect(actions.some(({ path }) => path.endsWith('/agent/apply'))).toBe(false);
  await page.locator('#serverSetupApplyConfirm').check();
  await page.locator('#serverSetupApplyButton').click();
  await expect(page.locator('#serverSetupJobStatus')).toContainText('установлен и подключён');

  expect(actions.filter(({ path }) => path.endsWith('/agent/prepare'))).toHaveLength(1);
  expect(actions.filter(({ path }) => path.endsWith('/agent/apply'))).toHaveLength(1);
  const preview = actions.find(({ path }) => path.endsWith('/target-install-preview'));
  expect(preview.body.password).toBe(secret);
  expect(actions.find(({ path }) => path.endsWith('/agent/apply')).body).toEqual({
    request_id: requestId, expected_revision: 1,
  });
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain(secret);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

function chainBrowserFixture() {
  const nodes = [
    { host: 'vps.example.test', port: 22, username: 'jump1', password: 'jump-one-fixture' },
    { host: 'relay.example.test', port: 2222, username: 'jump2', password: 'jump-two-fixture' },
    { host: '127.0.0.1', port: 22022, username: 'root', password: 'target-fixture' },
  ].map((node, index) => ({
    ...node, fingerprint: `SHA256:${'ABC'[index].repeat(43)}`,
    host_key_blob: Buffer.from(`browser-fixture-host-key-${index}`).toString('base64'),
  }));
  const setup = (body) => ({
    protocol: 1, scope: 'entered_target', host: body.host, port: body.port,
    host_key_fingerprint: nodes.find(({ host }) => host === body.host)?.fingerprint,
    hops: body.hops.map(({ host, port, fingerprint }) => ({ host, port, fingerprint })),
  });
  const job = {
    protocol: 1, request_id: requestId, revision: 1, phase: 'prepared',
    name: 'Chain fixture', recoverable: true, hop_count: 2,
    hub_fingerprint: hubFingerprint, platform: { distribution: 'ubuntu', version: '24.04',
      python_version: '3.12', systemd_version: '255' }, source_commits: { 'sovagrid-agent': 'a'.repeat(40) },
    writes: true, activation_writes: false,
  };
  return { nodes, setup, job };
}

async function enterChain(page, baseURL, nodes, recovery) {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#hubUrl').fill(baseURL);
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'extras');
  await page.locator('#monitoringAddServerButton').click();
  if (recovery) {
    await page.locator('#serverSetupRecoverySelect').selectOption(requestId);
    await expect(page.locator('#serverSetupRecoveryChoice')).toContainText('2 переходов');
  }
  await page.locator('#sshRouteEnable').click();
  const routePanel = page.locator('#sshRoutePanel');
  await expect(routePanel.getByText('Через эту цепочку можно проверить сервер, открыть терминал и установить Agent.')).toBeVisible();
  await expect(routePanel).not.toContainText('Для установки Agent выберите прямой маршрут или один переход.');
  for (const [index, node] of nodes.slice(0, -1).entries()) {
    const hop = (name) => page.locator('#sshRouteHops > li').nth(index).locator(`[data-hop="${name}"]`);
    if (index) await hop('title').click();
    await hop('host').fill(node.host);
    await hop('port').fill(String(node.port));
    await hop('inspect').click();
    await expect(hop('fingerprint')).toHaveText(node.fingerprint);
    await hop('trust').check();
    await hop('username').fill(node.username);
    await hop('password').fill(node.password);
  }
  const target = nodes.at(-1);
  await page.locator('#sshRouteReverse').click();
  await page.locator('#serverSetupPort').fill(String(target.port));
  await page.locator('#serverSetupInspect').click();
  await expect(page.locator('#serverSetupFingerprint')).toHaveText(target.fingerprint);
  await page.locator('#serverSetupTrust').check();
  await page.locator('#serverSetupUsername').fill(target.username);
  await page.locator('#serverSetupPassword').fill(target.password);
}

for (const recovery of [false, true]) {
  test(`Agent wizard ${recovery ? 'resumes a reviewed job' : 'prepares and applies'} through two checked SSH hops`, async ({ page, baseURL }) => {
    const { nodes, setup, job } = chainBrowserFixture();
    const writes = [];
    const target = nodes.at(-1);
    let preview = null;
    await page.route('**/api/v1/browser-ssh/**', async (route) => {
      const action = new URL(route.request().url()).pathname.split('/browser-ssh/')[1];
      const body = route.request().postDataJSON();
      let reply;
      switch (action) {
        case 'agent/capabilities':
          reply = { protocol: 1, max_hops: 16, max_body_bytes: 1228800 };
          break;
        case 'route-capabilities':
          reply = { protocol: 1, max_hops: 16, max_body_bytes: 1228800,
            operations: ['target-host-key', 'target-status', 'direct-terminal'] };
          break;
        case 'agent/list':
          reply = recovery ? [job] : [];
          break;
        case 'target-host-key': {
          const node = nodes.find(({ host }) => host === body.host);
          reply = { ...setup(body), fingerprint: node.fingerprint, host_key_blob: node.host_key_blob,
            reverify_required: true, key_type: 'ssh-ed25519' };
          break;
        }
        case 'target-status':
          reply = { ...setup(body), kind: 'missing' };
          break;
        case 'target-install-preview':
          preview = body;
          reply = { ...setup(body), action: 'install_preview', writes: false, target_kind: 'missing',
            hub_route: 'reachable', preflight_passed: true };
          break;
        case 'agent/prepare':
        case 'agent/resume':
          writes.push({ action, body });
          reply = job;
          break;
        case 'agent/apply':
          writes.push({ action, body });
          reply = { ...job, revision: 2, phase: 'active', recoverable: false };
          break;
        default: throw new Error(`Unexpected route ${action}`);
      }
      await route.fulfill({ json: reply });
    });
    await enterChain(page, baseURL, nodes, recovery);
    if (!recovery) {
      await page.locator('#serverSetupStatusButton').click();
      await expect(page.locator('#serverSetupInstallPanel')).toBeVisible();
      await page.locator('#serverSetupInstallName').fill('Chain fixture');
      await page.locator('#serverSetupHubHost').fill('192.0.2.5');
      await page.locator('#serverSetupPassword').fill(target.password);
      for (const [index, node] of nodes.slice(0, -1).entries()) {
        const hop = page.locator('#sshRouteHops > li').nth(index);
        if (await hop.locator('details').getAttribute('open') === null) {
          await hop.locator('[data-hop="title"]').click();
        }
        await hop.locator('[data-hop="password"]').fill(node.password);
      }
    } else {
      await expect(page.locator('#serverSetupInstallHeading')).toHaveText('Возобновить установку');
    }
    expect(writes).toEqual([]);
    await page.locator('#serverSetupPrepareButton').click();
    await expect(page.locator('#serverSetupJobRoute')).toContainText('vps.example.test:22 → relay.example.test:2222 → 127.0.0.1:22022');
    expect(writes.map(({ action }) => action)).toEqual([recovery ? 'agent/resume' : 'agent/prepare']);
    expect(writes[0].body.hops.map(({ host_key_blob, password }) => [host_key_blob, password]))
      .toEqual(nodes.slice(0, -1).map(({ host_key_blob, password }) => [host_key_blob, password]));
    expect(writes[0].body.host_key_blob).toBe(target.host_key_blob);
    if (recovery) expect(writes[0].body.request_id).toBe(requestId);
    else {
      expect(preview.hops.map(({ password }) => password)).toEqual(nodes.slice(0, -1).map(({ password }) => password));
      expect(preview.hops.every((item) => !Object.hasOwn(item, 'host_key_blob'))).toBe(true);
    }
    await expect(page.locator('#serverSetupApplyButton')).toBeDisabled();
    await page.locator('#serverSetupApplyConfirm').check();
    await page.locator('#serverSetupApplyButton').click();
    await expect(page.locator('#serverSetupJobStatus')).toContainText('Agent установлен и подключён');
    expect(writes.at(-1)).toEqual({ action: 'agent/apply', body: { request_id: requestId, expected_revision: 1 } });
  });
}
