/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

test('desktop navigation stays visible while phone navigation opens, dismisses and closes after selection', async ({ page }) => {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#hubUrl').fill('http://127.0.0.1:8900');
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();

  const toggle = page.locator('#navToggle');
  const navigation = page.locator('#workspaceNavigation');
  if (page.viewportSize().width > 760) {
    await expect(toggle).toBeHidden();
    await expect(navigation).toBeVisible();
    const links = navigation.locator('[data-view]');
    expect(await links.count()).toBeGreaterThan(0);
    for (const link of await links.all()) await expect(link).toBeVisible();
    await openSection(page, 'settings');
    await expect(page.locator('#settingsView')).toBeVisible();
    await expect(navigation).toBeVisible();
    return;
  }

  await expect(toggle).toBeVisible();
  await expect(toggle).toHaveAttribute('aria-controls', 'workspaceNavigation');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(navigation).toBeHidden();
  await expect(navigation.locator('[data-view="settings"]')).toBeHidden();

  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(navigation).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(navigation).toBeHidden();
  await expect(toggle).toBeFocused();

  await openSection(page, 'settings');
  await expect(page.locator('#settingsView')).toBeVisible();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(navigation).toBeHidden();
});

test('the sidebar filters authorized servers while keeping the selected overview open', async ({ page }) => {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('reader');
  await page.locator('#password').fill('fixture-reader-passphrase');
  await page.locator('#loginButton').click();

  const search = page.getByRole('searchbox', { name: 'Поиск серверов по имени или ID' });
  const status = page.getByRole('combobox', { name: 'Состояние сервера' });
  const list = page.getByRole('navigation', { name: 'Серверы', exact: true });
  const overview = page.getByRole('region', { name: 'Выбранный сервер' });
  const selected = list.locator('[aria-current="page"]');
  await expect(selected).toBeVisible();
  const name = await selected.innerText();

  await search.fill(name.toUpperCase());
  await expect(selected).toBeVisible();
  await expect(page.locator('#serverFilterStatus')).toContainText('Показано');
  await search.fill('no-match-fleet-selector-qa');
  await expect(list.getByRole('button')).toHaveCount(0);
  await expect(page.locator('#serverFilterStatus')).toContainText('Серверы не найдены');
  await expect(overview.getByRole('heading', { name, exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Сбросить фильтры' }).click();
  await expect(search).toBeFocused();
  await expect(selected).toBeVisible();
  await status.selectOption('pending');
  await expect(selected).toHaveCount(0);
  await expect(overview.getByRole('heading', { name, exact: true })).toBeVisible();
  await status.selectOption('all');
  await expect(selected).toBeVisible();
  await expect.poll(() => page.locator('#appSidebar').evaluate((node) => node.scrollWidth <= node.clientWidth + 1))
    .toBe(true);
});
