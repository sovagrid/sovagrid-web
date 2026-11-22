/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

test('a blocked terminal explains the Hub permission and opens the matching SSH setup', async ({ page }) => {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  const serversResponse = page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/v1/servers' && response.ok());
  await page.locator('#loginButton').click();
  const { servers } = await (await serversResponse).json();
  expect(servers).toHaveLength(1);

  await openSection(page, 'commands');
  await expect(page.locator('#terminalSetupStatus')).toContainText('Hub пока не разрешает операции');
  await expect(page.locator('#terminalStartButton')).toBeDisabled();

  const server = servers[0];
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
