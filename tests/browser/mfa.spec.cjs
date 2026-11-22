/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { execFileSync } = require('node:child_process');
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

test.skip(process.env.SOVAGRID_TEST_MFA !== '1', 'Requires the Hub MFA fixture');

function authenticatorCode(secret) {
  return execFileSync('python3', ['-c', 'import pyotp, sys; print(pyotp.TOTP(sys.stdin.read().strip()).now())'],
    { input: secret, encoding: 'utf8' }).trim();
}

async function passwordLogin(page, browser) {
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill(`mfa-reader-${browser}`);
  await page.locator('#password').fill(`fixture-${browser}-mfa-passphrase`);
  await page.locator('#loginButton').click();
}

test('a viewer enrolls an authenticator, signs in using a recovery code and can disable 2FA', async ({ page, browserName }) => {
  await page.goto('/');
  await passwordLogin(page, browserName);
  await expect(page.locator('#appView')).toBeVisible();
  await openSection(page, 'settings');
  await expect(page.locator('#mfaSettingsStatus')).toHaveText('Выключена');
  await page.getByRole('button', { name: 'Подключить приложение' }).click();
  const settings = page.getByRole('dialog', { name: 'Подключить приложение-аутентификатор' });
  await settings.getByLabel('Пароль аккаунта Hub').fill(`fixture-${browserName}-mfa-passphrase`);
  await settings.getByRole('button', { name: 'Продолжить' }).click();
  const qr = settings.getByRole('img', { name: 'QR-код для добавления аккаунта в приложение' });
  await expect(qr).toBeVisible();
  await expect(qr).toHaveAttribute('src', /^data:image\/gif;base64,/);
  const secret = await settings.getByLabel('Ключ для ручного добавления (по времени)').inputValue();
  const setupCode = authenticatorCode(secret);
  await settings.getByLabel('Код из нового приложения').fill(setupCode);
  await settings.getByRole('button', { name: 'Подтвердить настройку' }).click();

  const recovery = page.getByRole('dialog', { name: 'Сохраните резервные коды' });
  await expect(recovery).toBeVisible();
  const codes = (await recovery.getByLabel('Резервные коды').inputValue()).split('\n');
  expect(codes).toHaveLength(10);
  await recovery.getByRole('button', { name: 'Готово' }).click();
  await expect(page.locator('#mfaRecoveryList')).toHaveValue('');
  await expect(page.locator('#mfaSettingsSecret')).toHaveValue('');
  await expect(qr).toBeHidden();

  await passwordLogin(page, browserName);
  await expect(page.getByRole('heading', { name: 'Подтвердите вход' })).toBeVisible();
  await expect(page.locator('#appView')).toBeHidden();
  await page.getByLabel('Код из приложения', { exact: true }).fill(setupCode);
  await page.locator('#mfaLoginSubmit').click();
  await expect(page.locator('#mfaLoginError')).toContainText('Проверьте код');
  await page.locator('#mfaLoginMethod').selectOption('recovery_code');
  await page.getByLabel('Резервный код', { exact: true }).fill(codes[0]);
  await page.locator('#mfaLoginSubmit').click();
  await expect(page.locator('#appView')).toBeVisible();

  await openSection(page, 'settings');
  await expect(page.locator('#mfaSettingsRecoveryCount')).toHaveText('Резервных кодов осталось: 9.');
  await page.getByRole('button', { name: 'Отключить защиту' }).click();
  const disable = page.getByRole('dialog', { name: 'Отключить двухфакторную защиту' });
  await disable.getByLabel('Пароль аккаунта Hub').fill(`fixture-${browserName}-mfa-passphrase`);
  await disable.getByLabel('Способ проверки').selectOption('recovery_code');
  await disable.getByLabel('Текущий код').fill(codes[1]);
  await disable.getByRole('button', { name: 'Подтвердить изменение' }).click();
  await expect(page.locator('#loginView')).toBeVisible();
});
