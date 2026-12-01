/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { logout, openSection } = require('./helpers/navigation.cjs');

async function login(page, baseURL, username) {
  await page.locator('#hubLoginMode').click();
  await expect(page.locator('#hubLoginMode')).toHaveAttribute('aria-selected', 'true');
  await page.locator('#hubUrl').fill(baseURL);
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(`fixture-${username}-passphrase`);
  await page.locator('#loginButton').click();
  await expect(page.locator('#appView')).toBeVisible();
}

test('install guidance stays in Extras for every role and both phone themes', async ({ page, baseURL }, info) => {
  await page.goto('/');
  await expect(page.locator('#loginView [data-install-open]')).toBeHidden();
  const entry = page.locator('#extrasInstallButton');
  for (const username of ['owner', 'operator', 'reader']) {
    await login(page, baseURL, username);
    await openSection(page, 'extras');
    await entry.click();
    await expect(page.locator('#installDialog')).toBeVisible();
    await expect(page.locator('#installOrigin')).toHaveText(new URL('/sovagrid/monitoring/', baseURL).href);
    await expect(page.locator('#installConnection')).toContainText('само SSH-соединение не создаёт');
    if (info.project.name === 'webkit-phone') {
      await expect(page.locator('#installGuideTitle')).toContainText('iPhone или iPad');
      await expect(page.locator('#installSteps')).toContainText('На экран Домой');
      await expect(page.locator('#installSteps')).toContainText('Открыть как веб-приложение');
      await expect(page.locator('#installConfirm')).toBeHidden();
    }
    await page.keyboard.press('Escape');
    await expect(page.locator('#installDialog')).toBeHidden();
    await expect(entry).toBeFocused();
    if (username !== 'reader') await logout(page);
  }
  for (const theme of ['light', 'dark']) {
    await openSection(page, 'settings');
    await page.locator('#settingsThemeSelect').selectOption(theme);
    await openSection(page, 'extras');
    await entry.click();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const box = await page.locator('#installDialog').boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(page.viewportSize().width);
    await page.screenshot({ path: info.outputPath(`installation-${theme}.png`) });
    await page.locator('#installClose').click();
  }
});

test('custom button invokes a captured browser event only on click and waits for completion', async ({ page, baseURL }, info) => {
  test.skip(info.project.name !== 'chromium-desktop', 'iPhone uses the real manual Safari guidance test');
  await page.goto('/');
  await login(page, baseURL, 'reader');
  await openSection(page, 'extras');
  // Browser UI integration only: CI cannot confirm an operating-system install.
  // The deferred browser event is simulated; no native OS prompt is claimed.
  await page.evaluate(() => {
    window.fixtureInstallCalls = 0;
    const event = new Event('beforeinstallprompt', { cancelable: true });
    Object.defineProperties(event, {
      prompt: { value: () => { window.fixtureInstallCalls++; return Promise.resolve({ outcome: 'accepted' }); } },
      userChoice: { value: Promise.resolve({ outcome: 'accepted' }) },
    });
    window.dispatchEvent(event);
  });
  expect(await page.evaluate(() => window.fixtureInstallCalls)).toBe(0);
  await page.locator('#extrasInstallButton').click();
  expect(await page.evaluate(() => window.fixtureInstallCalls)).toBe(0);
  await page.locator('#installConfirm').click();
  await expect(page.locator('#installStatus')).toContainText('Браузер принял запрос');
  await expect(page.locator('#installTitle')).not.toContainText('добавлен');
  expect(await page.evaluate(() => window.fixtureInstallCalls)).toBe(1);
  await expect(page.locator('#installConfirm')).toBeHidden();
  await page.evaluate(() => window.dispatchEvent(new Event('appinstalled')));
  await expect(page.locator('#installTitle')).toHaveText('SovaGrid добавлен на устройство');
});

test('configured path opens the same full panel and shows its PWA address', async ({ page, baseURL }) => {
  await page.goto('/sovagrid/monitoring/');
  await expect(page.locator('#loginView')).toBeVisible();
  await expect(page.locator('#sshLoginMode')).toHaveAttribute('aria-selected', 'true');
  await login(page, baseURL, 'reader');
  await openSection(page, 'extras');
  await page.locator('#extrasInstallButton').click();
  await expect(page.locator('#installOrigin')).toHaveText(new URL('/sovagrid/monitoring/', baseURL).href);
  const manifest = await page.evaluate(async () => (await fetch('manifest.webmanifest')).json());
  expect(new URL(manifest.start_url, page.url()).pathname).toBe('/sovagrid/monitoring/');
});

test.describe('PWA launch route after a configurable path', () => {
  test.use({ serviceWorkers: 'allow' });
  test('Chromium parses the custom-path manifest and opens the stable offline shell', async ({ page, context, baseURL }, info) => {
    test.skip(info.project.name !== 'chromium-desktop', 'manifest inspection uses Chromium DevTools');
    // The fixture uses localhost to model the public listener with an untouched root.
    const publicURL = new URL(baseURL);
    publicURL.hostname = 'localhost';
    const { origin } = publicURL;
    await page.goto(origin + '/ops/monitoring/');
    await expect(page.locator('#loginView')).toBeVisible();
    await login(page, origin, 'reader');
    await openSection(page, 'extras');
    await page.locator('#extrasInstallButton').click();
    await expect(page.locator('#installStableLink')).toBeVisible();
    await expect(page.locator('#installStableLink')).toHaveAttribute('href', origin + '/sovagrid/monitoring/');
    const report = await (await context.newCDPSession(page)).send('Page.getAppManifest');
    expect(report.errors).toEqual([]);
    const manifest = JSON.parse(report.data);
    const launch = new URL(manifest.start_url, report.url);
    expect(launch.pathname).toBe('/sovagrid/monitoring/');
    expect(manifest.scope).toBe('/');
    await expect.poll(() => page.evaluate(async () =>
      Boolean((await navigator.serviceWorker.getRegistration('/sovagrid/monitoring/'))?.active))).toBe(true);
    await page.goto(launch.href);
    await expect(page.locator('#loginView')).toBeVisible();
    await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
    expect(await page.evaluate(async () => Boolean(await navigator.serviceWorker.getRegistration('/')))).toBe(false);
    const root = await page.goto(origin + '/');
    expect(root.status()).toBe(404);
    await expect(page.locator('#loginView')).toHaveCount(0);
    await page.goto(launch.href);
    await expect(page.locator('#loginView')).toBeVisible();
    await context.setOffline(true);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#loginView')).toBeVisible();
    await context.setOffline(false);
  });
});

test.describe('actual public service worker cache', () => {
  test.use({ serviceWorkers: 'allow' });
  test('manifest, icons and offline shell do not cache authenticated API traffic', async ({ page, request, context, baseURL }, info) => {
    test.skip(info.project.name !== 'chromium-desktop', 'actual service-worker cache proof runs on Chromium');
    await page.goto('/sovagrid/monitoring/');
    await page.evaluate(() => navigator.serviceWorker.ready);
    await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
    await login(page, baseURL, 'reader');
    const keys = await page.evaluate(async () => {
      const names = await caches.keys();
      return Promise.all(names.map(async (name) => ({ name, urls: (await (await caches.open(name)).keys()).map((r) => r.url) })));
    });
    expect(keys.length).toBe(1);
    expect(keys[0].urls.length).toBeGreaterThan(10);
    expect(keys[0].urls.every((url) => !new URL(url).pathname.startsWith('/api/'))).toBe(true);
    expect(keys[0].urls.join(' ')).not.toMatch(/fixture-reader|passphrase|token=/);
    const manifest = await (await request.get('/manifest.webmanifest')).json();
    expect(manifest.id).toBe('/');
    expect(manifest.start_url).toBe('/sovagrid/monitoring/');
    expect(manifest.scope).toBe('/');
    for (const icon of manifest.icons)
      expect((await request.get(icon.src)).ok()).toBe(true);
    await openSection(page, 'extras');
    await expect(page.locator('#extrasInstallButton')).toBeVisible();
    await context.setOffline(true);
    await page.locator('#extrasInstallButton').click();
    await expect(page.locator('#installDialog')).toBeVisible();
    await page.locator('#installClose').click();
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#loginView')).toBeVisible();
    await expect(page.locator('#loginView [data-install-open]')).toBeHidden();
    await context.setOffline(false);
  });
});
