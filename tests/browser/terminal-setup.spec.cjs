/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

async function loginToFixture(page) {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  const serversResponse = page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/v1/servers' && response.ok());
  await page.locator('#loginButton').click();
  const { servers } = await (await serversResponse).json();
  expect(servers).toHaveLength(1);
  return servers[0];
}

test('a standard installation offers one access action instead of an SSH setup wizard', async ({ page }) => {
  await loginToFixture(page);
  await openSection(page, 'commands');
  await expect(page.locator('#terminalSetupStatus')).toContainText('Доступ к серверу ещё не разрешён');
  await expect(page.getByRole('button', { name: 'Разрешить доступ' })).toBeVisible();
  await expect(page.locator('#terminalAgentFeaturesButton')).toBeHidden();
  await expect(page.locator('#terminalTabBar')).toBeHidden();
  await expect(page.locator('#commandForm')).toBeHidden();
  await expect(page.locator('#serviceControlForm')).toBeHidden();
  await expect(page.locator('#addServerDialog')).toBeHidden();
});

test('one consent connects a persistent console and input uses PTY rather than queued jobs', async ({ page }, testInfo) => {
  const server = await loginToFixture(page);
  const input = [];
  let starts = 0;
  // Only the PTY transport is synthetic; login and enabling access use the real Hub.
  await page.route('**/terminal/sessions', (route) => {
    starts++;
    return route.fulfill({ status: 201, json: { session: { id: 'browser-pty', server_id: server.id, state: 'active' } } });
  });
  await page.route('**/terminal/sessions/browser-pty/events?*', async (route) => {
    const first = new URL(route.request().url()).searchParams.get('after') === '0';
    if (!first) await new Promise((resolve) => setTimeout(resolve, 300));
    await route.fulfill({ json: { events: first ? [{ seq: 1, type: 'output', data: Buffer.from('fixture$ ').toString('base64url') }] : [],
      next_after: 1, state: 'active' } });
  });
  await page.route('**/terminal/sessions/browser-pty/input', (route) => {
    const body = route.request().postDataJSON();
    input.push(Buffer.from(body.data, 'base64url').toString());
    return route.fulfill({ status: 202, json: { accepted: true, next_seq: body.seq } });
  });
  await page.route('**/terminal/sessions/browser-pty/resize', (route) =>
    route.fulfill({ status: 202, json: { accepted: true, next_seq: route.request().postDataJSON().seq } }));
  await page.route('**/terminal/sessions/browser-pty', (route) => route.fulfill({ json: { closed: true } }));
  try {
    await openSection(page, 'commands');
    page.once('dialog', (dialog) => {
      expect(dialog.message()).toContain('терминал и отдельные команды');
      return dialog.accept();
    });
    await page.getByRole('button', { name: 'Разрешить доступ' }).click();
    await expect(page.locator('#terminalStatusBadge')).toHaveText('Подключён');
    await expect(page.locator('#terminalSetup')).toBeHidden();
    async function enterLine(line) {
      if (testInfo.project.name === 'webkit-phone') {
        await page.locator('#terminalInput').fill(line);
        await page.locator('#terminalInput').press('Enter');
      } else {
        await page.locator('.xterm-helper-textarea').focus();
        await page.keyboard.type(line);
        await page.keyboard.press('Enter');
      }
    }
    await enterLine('cd /tmp');
    await expect.poll(() => input.join('')).toBe('cd /tmp\r');
    await enterLine('pwd');
    await expect.poll(() => input.join('')).toBe('cd /tmp\rpwd\r');
    await enterLine('');
    await expect.poll(() => input.join('')).toBe('cd /tmp\rpwd\r\r');
    await expect(page.locator('#confirmCommandDialog')).toBeHidden();
    await openSection(page, 'overview');
    await openSection(page, 'commands');
    await expect(page.locator('#terminalStatusBadge')).toHaveText('Подключён');
    expect(starts).toBe(1);
    await expect(page.locator('#terminalTabBar')).toBeHidden();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.locator('#topThemeSelect').selectOption('light', { force: true });
    await page.screenshot({ path: testInfo.outputPath('console-light.png'), fullPage: true });
    if (testInfo.project.name === 'webkit-phone') {
      await page.locator('#topThemeSelect').selectOption('dark', { force: true });
      await page.screenshot({ path: testInfo.outputPath('console-dark.png'), fullPage: true });
    }
  } finally {
    await page.evaluate(async (id) => {
      await request(`/api/v1/servers/${encodeURIComponent(id)}/commands`, { method: 'POST', body: JSON.stringify({ enabled: false }) });
    }, server.id);
  }
});

test('the terminal-only wizard shows and applies only the reviewed terminal permission', async ({ page }) => {
  const server = await loginToFixture(page);
  expect(server.terminal_access).toEqual({ enabled: false, mode: 'legacy' });
  await page.route('**/api/v1/servers', async (route) => {
    const reply = await route.fetch();
    const payload = await reply.json();
    payload.servers[0].terminal_access = { enabled: false, mode: 'explicit' };
    await route.fulfill({ json: payload });
  });
  const fingerprint = `SHA256:${'A'.repeat(43)}`;
  const requests = [];
  await page.route('**/api/v1/agent-management', (route) => route.fulfill({
    json: { servers: [{ id: server.id, name: server.name }], truncated: false },
  }));
  await page.route('**/api/v1/browser-ssh/target-host-key', (route) => route.fulfill({
    json: { protocol: 1, scope: 'entered_target', reverify_required: true, host: 'fixture.example', port: 22,
      key_type: 'ssh-ed25519', fingerprint },
  }));
  await page.route('**/api/v1/browser-ssh/agent-features/*', (route) => {
    const body = route.request().postDataJSON();
    const applied = route.request().url().endsWith('/apply');
    requests.push({ permission: body.permission, desired: body.terminal_enabled, confirm: body.confirm,
      review: body.expected_review_sha256, features: Object.hasOwn(body, 'features') });
    const flags = { commands: false, terminal: body.terminal_enabled === true, files: false };
    return route.fulfill({ json: { protocol: 1, action: applied ? 'applied' : 'preview',
      scope: 'entered_target', kind: 'agent_only', host: 'fixture.example', port: 22,
      host_key_fingerprint: fingerprint, server_id: server.id, current: { ...flags, terminal: applied },
      desired: flags, permission: 'terminal', terminal_access: { enabled: applied, mode: applied ? 'explicit' : 'legacy' },
      hub_enabled: false, hub_revision: applied ? 2 : 0, source_manifest_sha256: 'a'.repeat(64),
      ...(applied ? { applied: true, changed: true, fresh_metric_verified: true, cleanup_required: false } :
        { can_apply: flags.terminal, change_required: flags.terminal, recovery_required: false,
          pending_features: null, review_sha256: flags.terminal ? 'b'.repeat(64) : null,
          temporary_writes: true, activation_writes: false }),
    } });
  });

  await openSection(page, 'commands');
  await page.getByRole('button', { name: 'Настроить на сервере' }).click();
  const wizard = page.getByRole('dialog', { name: 'Настроить терминал' });
  await wizard.locator('#serverSetupHost').fill('fixture.example');
  await wizard.locator('#serverSetupInspect').click();
  await wizard.locator('#serverSetupTrust').check();
  await wizard.locator('#serverSetupUsername').fill('fixture-admin');
  await wizard.locator('#serverSetupPassword').fill('fixture-ssh-password');
  await wizard.locator('#agentFeaturesRead').click();
  await expect(wizard.locator('#agentFeaturesCommandsRow')).toBeHidden();
  await expect(wizard.locator('#agentFeaturesFilesRow')).toBeHidden();
  await wizard.locator('#agentFeaturesTerminal').check();
  await wizard.locator('#agentFeaturesPreview').click();
  await expect(wizard.locator('#agentFeaturesChanges')).toContainText('Допуск терминала в Hub');
  await expect(wizard.locator('#agentFeaturesApply')).toBeDisabled();
  await wizard.locator('#agentFeaturesConfirm').check();
  await wizard.locator('#agentFeaturesApply').click();
  await expect(wizard.locator('#agentFeaturesNotice')).toContainText('Терминал включён');
  await wizard.getByRole('button', { name: 'Вернуться к терминалу' }).click();
  await expect(wizard).toBeHidden();
  expect(requests).toEqual([
    { permission: 'terminal', desired: null, confirm: undefined, review: undefined, features: false },
    { permission: 'terminal', desired: true, confirm: undefined, review: undefined, features: false },
    { permission: 'terminal', desired: true, confirm: true, review: 'b'.repeat(64), features: false },
  ]);
});
