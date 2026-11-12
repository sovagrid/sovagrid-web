/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { expect } = require('@playwright/test');

async function openNavigation(page) {
  const toggle = page.locator('#navToggle');
  if (await toggle.isVisible()) {
    if (await toggle.getAttribute('aria-expanded') === 'false') await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  }
  await expect(page.locator('#workspaceNavigation')).toBeVisible();
}

async function openSection(page, view) {
  await openNavigation(page);
  const section = page.locator('#workspaceNavigation').locator(`[data-view="${view}"]`);
  await expect(section).toBeVisible();
  await section.click();
}

async function logout(page) {
  await openNavigation(page);
  await page.locator('#logoutButton').click();
  await expect(page.locator('#loginView')).toBeVisible();
}

module.exports = { openNavigation, openSection, logout };
