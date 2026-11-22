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

test('a blocked terminal explains the Hub permission and opens the matching SSH setup', async ({ page }) => {
  const server = await loginToFixture(page);

  await openSection(page, 'commands');
  await expect(page.locator('#terminalSetupStatus')).toContainText('Hub пока не разрешает операции');
  await expect(page.locator('#terminalStartButton')).toBeDisabled();

  await page.route('**/api/v1/agent-management', (route) => route.fulfill({
    json: { servers: [{ id: server.id, name: server.name }], truncated: false },
  }));
  await page.getByRole('button', { name: 'Настроить терминал' }).click();
  const wizard = page.getByRole('dialog', { name: 'Настроить терминал' });
  await expect(wizard).toBeVisible();
  await expect(wizard.locator('#agentFeaturesServer')).toHaveValue(server.id);
  await expect(wizard.locator('#agentFeaturesServer')).toBeDisabled();
  await expect(wizard.locator('#agentFeaturesRead')).toBeDisabled();
  await expect(wizard.locator('#agentFeaturesOptions')).toBeHidden();
});

test('the terminal-only wizard shows and applies only the reviewed terminal permission', async ({ page }) => {
  const server = await loginToFixture(page);
  expect(server.terminal_access).toEqual({ enabled: false, mode: 'legacy' });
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
  await page.getByRole('button', { name: 'Настроить терминал' }).click();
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
