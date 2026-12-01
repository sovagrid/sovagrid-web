/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

test('four primary sections stay visible on desktop and phone while tools live under Extras', async ({ page, baseURL }) => {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#hubUrl').fill(baseURL);
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();

  const navigation = page.locator('#workspaceNavigation');
  await expect(navigation).toBeVisible();
  await expect(page.locator('#navToggle')).toBeHidden();
  const links = navigation.locator('[data-view]');
  expect(await links.evaluateAll((items) => items.map((item) => item.dataset.view)))
    .toEqual(['servers', 'commands', 'overview', 'extras']);
  for (const link of await links.all()) await expect(link).toBeVisible();
  await expect(navigation.locator('[data-view="settings"]')).toHaveCount(0);
  await expect(page.locator('#settingsView')).toBeHidden();

  await openSection(page, 'extras');
  await expect(page.locator('#extrasView')).toBeVisible();
  await expect(page.locator('#extrasView [data-view="settings"]')).toBeVisible();
  await expect(page.locator('#workspaceServerSelect')).toBeHidden();
  await openSection(page, 'settings');
  await expect(page.locator('#settingsView')).toBeVisible();
  await expect(navigation).toBeVisible();
  await expect(navigation.locator('[data-view="extras"]')).toHaveAttribute('aria-current', 'page');

  await openSection(page, 'overview');
  const picker = page.locator('#workspaceServerSelect');
  await expect(picker).toBeVisible();
  const selected = await picker.inputValue();
  expect(selected).not.toBe('');
  await openSection(page, 'commands');
  await expect(picker).toBeHidden();
  await expect(page.locator('#shellConnectForm')).toBeVisible();
  await openSection(page, 'servers');
  await expect(page.locator('#serversView')).toBeVisible();
  await expect(picker).toBeHidden();
  await openSection(page, 'overview');
  await expect(picker).toHaveValue(selected);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('the server screen filters authorized servers without changing their selection', async ({ page }) => {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('reader');
  await page.locator('#password').fill('fixture-reader-passphrase');
  await page.locator('#loginButton').click();

  await openSection(page, 'servers');
  const search = page.getByRole('searchbox', { name: 'Поиск серверов по имени или ID' });
  const status = page.getByRole('combobox', { name: 'Состояние сервера' });
  const list = page.getByRole('navigation', { name: 'Серверы', exact: true });
  const selected = list.locator('[aria-current="page"]');
  await expect(selected).toBeVisible();
  const name = await selected.innerText();

  await search.fill(name.toUpperCase());
  await expect(selected).toBeVisible();
  await expect(page.locator('#serverFilterStatus')).toContainText('Показано');
  await search.fill('no-match-fleet-selector-qa');
  await expect(list.getByRole('button')).toHaveCount(0);
  await expect(page.locator('#serverFilterStatus')).toContainText('Серверы не найдены');
  await expect(page.locator('#serversView')).toBeVisible();

  await page.getByRole('button', { name: 'Сбросить фильтры' }).click();
  await expect(search).toBeFocused();
  await expect(selected).toBeVisible();
  await status.selectOption('pending');
  await expect(selected).toHaveCount(0);
  await expect(page.locator('#serversView')).toBeVisible();
  await status.selectOption('all');
  await expect(selected).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await selected.click();
  await expect(page.locator('[data-view-panel="overview"]')).toBeVisible();
  await expect(page.locator('#workspaceServerSelect').locator('option:checked')).toHaveText(name);
});
