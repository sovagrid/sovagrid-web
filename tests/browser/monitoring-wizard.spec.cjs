/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

test('the monitoring wizard validates bindings and confirms managed installation separately', async ({ page }) => {
  let managed = false, binding = { revision: 0, source_id: null, target: null, state: 'unbound' };
  const writes = [], review = 'a'.repeat(64);
  await page.route('**/api/v1/monitoring/detailed/sources', (route) => route.fulfill({ json: { sources: [
    { id: 'fixture-external', name: 'Существующий Prometheus', mode: 'existing' },
    ...(managed ? [{ id: 'sovagrid-managed', name: 'Prometheus SovaGrid', mode: 'managed' }] : []),
  ] } }));
  await page.route(/\/api\/v1\/servers\/[^/]+\/metrics\/detailed\/source(?:\/validate)?$/, (route) => {
    const server_id = new URL(route.request().url()).pathname.split('/')[4];
    if (route.request().method() === 'GET') return route.fulfill({ json: { server_id, ...binding } });
    const input = route.request().postDataJSON();
    const desired = { source_id: input.source_id, target: input.target ?? server_id };
    if (route.request().method() === 'POST') return route.fulfill({ json: { ...desired, available_metrics: ['cpu_percent', 'disk_percent'] } });
    writes.push(input);
    binding = { ...desired, state: 'bound', revision: binding.revision + 1 };
    return route.fulfill({ json: { server_id, ...binding } });
  });
  await page.route('**/api/v1/browser-ssh/managed-monitoring/*', (route) => {
    const input = route.request().postDataJSON();
    if (route.request().url().endsWith('/preview')) {
      expect(input).toEqual({});
      return route.fulfill({ json: { protocol: 1, action: 'preview', state: 'absent',
        image_version: '3.16.0', review_sha256: review } });
    }
    writes.push(input);
    managed = true;
    return route.fulfill({ json: { protocol: 1, action: 'applied', state: 'ready', image_version: '3.16.0' } });
  });

  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'settings');
  await page.getByRole('button', { name: 'Настроить Prometheus', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Настроить Prometheus' });
  const source = dialog.getByLabel('Доступные экземпляры Prometheus');
  await source.selectOption('fixture-external');
  await dialog.getByLabel('Метка server_id в Prometheus').fill('fixture-remote');
  await expect(dialog.getByRole('button', { name: 'Подключить источник' })).toBeDisabled();
  await dialog.getByRole('button', { name: 'Проверить источник' }).click();
  await expect(dialog.locator('#monitoringWizardPreview')).toContainText('CPU, Диск');
  await dialog.getByRole('button', { name: 'Подключить источник' }).click();
  await expect(dialog.locator('#monitoringWizardStatus')).toContainText('Подключён источник');
  await dialog.getByRole('button', { name: 'Развернуть Prometheus' }).click();
  await expect(dialog.locator('#monitoringDeployPlan')).toContainText('Запустить Prometheus');
  await expect(dialog.getByRole('button', { name: 'Установить Prometheus' })).toBeDisabled();
  await dialog.getByLabel('Подтверждаю установку на этом Hub').check();
  await dialog.getByRole('button', { name: 'Установить Prometheus' }).click();
  await expect(dialog.locator('#monitoringDeployStatus')).toContainText('Prometheus 3.16.0 работает');
  await source.selectOption('sovagrid-managed');
  await expect(dialog.locator('#monitoringWizardTargetRow')).toBeHidden();
  await dialog.getByRole('button', { name: 'Проверить источник' }).click();
  await dialog.getByRole('button', { name: 'Подключить источник' }).click();
  await expect(dialog.locator('#monitoringWizardStatus')).toContainText('Prometheus SovaGrid');
  expect(writes).toEqual([
    { source_id: 'fixture-external', target: 'fixture-remote', revision: 0 },
    { confirm: true, expected_review_sha256: review },
    { source_id: 'sovagrid-managed', target: null, revision: 1 },
  ]);
});

test('a new Hub can deploy Prometheus before it has a server to bind', async ({ page }) => {
  const review = 'b'.repeat(64);
  let installed = false;
  const unexpectedBindings = [];
  await page.route('**/api/v1/servers', (route) => route.fulfill({ json: { servers: [] } }));
  await page.route('**/api/v1/servers/*/metrics/detailed/source**', (route) => {
    unexpectedBindings.push(route.request().url());
    return route.abort();
  });
  await page.route('**/api/v1/monitoring/detailed/sources', (route) => route.fulfill({ json: {
    sources: installed ? [{ id: 'sovagrid-managed', name: 'Prometheus SovaGrid', mode: 'managed' }] : [],
  } }));
  await page.route('**/api/v1/browser-ssh/managed-monitoring/*', (route) => {
    if (route.request().url().endsWith('/preview')) {
      return route.fulfill({ json: { protocol: 1, action: 'preview', state: 'absent',
        image_version: '3.16.0', review_sha256: review } });
    }
    expect(route.request().postDataJSON()).toEqual({ confirm: true, expected_review_sha256: review });
    installed = true;
    return route.fulfill({ json: { protocol: 1, action: 'applied', state: 'ready', image_version: '3.16.0' } });
  });

  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'start');
  await page.locator('#startMonitoringWizard').click();
  const dialog = page.getByRole('dialog', { name: 'Настроить Prometheus' });
  await expect(dialog.locator('#monitoringSourceOptions')).toBeHidden();
  await dialog.getByRole('button', { name: 'Развернуть Prometheus' }).click();
  await dialog.getByLabel('Подтверждаю установку на этом Hub').check();
  await dialog.getByRole('button', { name: 'Установить Prometheus' }).click();
  await expect(dialog.locator('#monitoringDeployStatus')).toContainText(
    'Prometheus 3.16.0 работает. Графики можно настроить после добавления сервера.',
  );
  await expect(dialog.getByRole('button', { name: 'Проверить установку Prometheus' })).toBeEnabled();
  expect(unexpectedBindings).toEqual([]);
});
