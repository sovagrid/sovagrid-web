/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { expect } = require('@playwright/test');

async function openNavigation(page) {
  await expect(page.locator('#workspaceNavigation')).toBeVisible();
}

async function openSection(page, view) {
  await openNavigation(page);
  const primary = ['servers', 'commands', 'overview', 'extras'].includes(view);
  if (!primary) await page.locator('#workspaceNavigation [data-view="extras"]').click();
  const section = page.locator(primary ? '#workspaceNavigation' : '#extrasView').locator(`[data-view="${view}"]`);
  await expect(section).toBeVisible();
  await section.click();
}

async function logout(page) {
  await openNavigation(page);
  await page.locator('#logoutButton').click();
  await expect(page.locator('#loginView')).toBeVisible();
}

module.exports = { openNavigation, openSection, logout };
