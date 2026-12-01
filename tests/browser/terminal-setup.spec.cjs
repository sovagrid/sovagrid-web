/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');

async function loginToFixture(page, expectedServers = 1) {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('owner');
  await page.locator('#password').fill('fixture-owner-passphrase');
  const serversResponse = page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/v1/servers' && response.ok());
  await page.locator('#loginButton').click();
  const { servers } = await (await serversResponse).json();
  expect(servers).toHaveLength(expectedServers);
  return servers[0];
}

test('the console starts with an ordinary SSH form instead of Agent permissions', async ({ page }, testInfo) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await loginToFixture(page);
  await openSection(page, 'commands');
  const console = page.locator('#commandsView');
  await expect(console.locator('#shellConnectForm')).toBeVisible();
  await expect(console.locator('#shellHost')).toBeEnabled();
  await expect(console.locator('#shellUsername')).toBeEnabled();
  await expect(console.locator('#shellPassword')).toBeVisible();
  await expect(console.locator('#shellAuthMethod')).toHaveValue('password');
  await expect(console.locator('#shellPort')).toBeHidden();
  await expect(page.locator('#workspaceServerSelect')).toBeHidden();
  await expect(console.locator('#shellTerminalPanel')).toBeHidden();
  await expect(console.locator('#terminalInput, #terminalSetup, #terminalTabBar, #commandForm, .terminal-session-options')).toHaveCount(0);
  await expect(page.locator('#addServerDialog')).toBeHidden();
  await page.screenshot({ path: testInfo.outputPath('console-connect-light.png'), fullPage: true });
});

test('an empty Hub still allows connecting directly to an SSH server', async ({ page }) => {
  await page.route('**/api/v1/servers', (route) => route.fulfill({ json: { servers: [] } }));
  await loginToFixture(page, 0);
  await openSection(page, 'commands');
  await expect(page.locator('#shellConnectForm')).toBeVisible();
  await expect(page.locator('#shellHost')).toBeEnabled();
  await expect(page.locator('#shellUsername')).toBeEnabled();
  await expect(page.locator('#shellConnectButton')).toBeEnabled();
  await expect(page.locator('#emptyState')).toBeHidden();
  await expect(page.locator('#commandsView')).toBeVisible();
});

test('a generated console key is selected immediately and connects without importing a file', async ({ page }, testInfo) => {
  await loginToFixture(page);
  await openSection(page, 'commands');
  await page.locator('#shellHost').fill('fixture.example');
  await page.locator('#shellUsername').fill('fixture-admin');
  await page.locator('#shellAuthMethod').selectOption('private_key');
  await page.locator('#shellGenerateKey').click();
  const publicKey = page.locator('#shellGeneratedPublicKey');
  await expect(publicKey).toHaveValue(/^ssh-ed25519 /);
  await expect(page.locator('#shellUseGeneratedKey')).toBeChecked();
  await expect(page.locator('#shellPrivateKey')).toHaveValue('');
  await expect(page.locator('#shellPassphrase')).toBeDisabled();
  await expect(page.locator('#shellGeneratedKeyMessage')).toContainText('нажмите «Подключиться»');
  await expect(page.locator('#shellGeneratedKeyStorage')).toContainText('резервную копию');
  await expect(page.locator('#shellImportedKeyFields')).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath('console-generated-key.png'), fullPage: true });

  const fingerprint = `SHA256:${'A'.repeat(43)}`;
  let opened = 0;
  await page.route('**/api/v1/browser-ssh/target-host-key', (route) => route.fulfill({ json: {
    protocol: 1, scope: 'entered_target', reverify_required: true, host: 'fixture.example', port: 22,
    key_type: 'ssh-ed25519', fingerprint,
  } }));
  await page.route('**/api/v1/browser-ssh/direct-terminal/*', (route) => {
    const action = new URL(route.request().url()).pathname.split('/').at(-1);
    const body = route.request().postDataJSON();
    if (action === 'open') {
      opened++;
      expect(body).toMatchObject({ host: 'fixture.example', port: 22, username: 'fixture-admin',
        method: 'private_key', fingerprint, password: '', passphrase: '' });
      expect(body.private_key).toMatch(/^-----BEGIN OPENSSH PRIVATE KEY-----\n/);
      return route.fulfill({ json: { session_id: 'session_generated_key', next_cursor: 0,
        host_key_fingerprint: fingerprint } });
    }
    return route.fulfill({ json: action === 'events' ? { events: [], next_cursor: 0, closed: true } :
      action === 'close' ? { closed: true } : { accepted: true } });
  });
  await page.locator('#shellConnectButton').click();
  await expect(page.locator('#shellKeyReview')).toBeVisible();
  expect(opened).toBe(0);
  await page.locator('#shellTrustButton').click();
  await expect(page.locator('#shellTerminalPanel')).toBeVisible();
  expect(opened).toBe(1);
  await page.locator('#shellDisconnectButton').click();
  await expect(page.locator('#shellUseGeneratedKey')).toBeChecked();
  await expect(publicKey).toHaveValue(/^ssh-ed25519 /);
  const stored = await page.evaluate(() => Object.values(localStorage).join('\n'));
  expect(stored).not.toContain('PRIVATE KEY');
  await page.locator('#logoutButton').click();
  await expect(page.locator('#loginView')).toBeVisible();
  await expect(publicKey).toHaveValue('');
});

for (const method of ['password', 'file', 'generated']) {
  test(`console ${method} credentials move to the existing SSH wizard without re-entry`, async ({ page }) => {
    await loginToFixture(page);
    await openSection(page, 'commands');
    await page.locator('#shellHost').fill('fixture.example');
    await page.locator('#shellUsername').fill('fixture-admin');
    if (method === 'password') await page.locator('#shellPassword').fill('target-password');
    else {
      await page.locator('#shellAuthMethod').selectOption('private_key');
      if (method === 'generated') {
        await page.locator('#shellGenerateKey').click();
        await expect(page.locator('#shellUseGeneratedKey')).toBeChecked();
      } else {
        await page.locator('#shellPrivateKey').setInputFiles({ name: 'selected-private-key',
          mimeType: 'text/plain', buffer: Buffer.from('fixture-private-key') });
        await page.locator('#shellPassphrase').fill('fixture-passphrase');
      }
    }
    await page.locator('.shell-options > summary').click();
    await page.locator('#shellAdvancedButton').click();
    await expect(page.locator('#addServerDialog')).toBeVisible();
    await expect(page.locator('#serverSetupHost')).toHaveValue('fixture.example');
    await expect(page.locator('#serverSetupUsername')).toHaveValue('fixture-admin');
    if (method === 'password') await expect(page.locator('#serverSetupPassword')).toHaveValue('target-password');
    if (method === 'file') {
      expect(await page.locator('#serverSetupPrivateKey').evaluate((input) => input.files[0]?.name)).toBe('selected-private-key');
      await expect(page.locator('#serverSetupPassphrase')).toHaveValue('fixture-passphrase');
    }
    if (method === 'generated') {
      await expect(page.locator('#serverSetupUseGeneratedKey')).toBeChecked();
      await expect(page.locator('#serverSetupGeneratedPublicKey')).toHaveValue(await page.locator('#shellGeneratedPublicKey').inputValue());
    }
    const fingerprint = `SHA256:${'A'.repeat(43)}`;
    let payload;
    await page.route('**/api/v1/browser-ssh/target-host-key', (route) => route.fulfill({ json: {
      protocol: 1, scope: 'entered_target', reverify_required: true, host: 'fixture.example', port: 22,
      key_type: 'ssh-ed25519', fingerprint,
    } }));
    await page.route('**/api/v1/browser-ssh/direct-terminal/*', (route) => {
      const action = new URL(route.request().url()).pathname.split('/').at(-1);
      if (action === 'open') {
        payload = route.request().postDataJSON();
        return route.fulfill({ json: { session_id: 'session_handoff_123', next_cursor: 0,
          host_key_fingerprint: fingerprint } });
      }
      return route.fulfill({ json: action === 'events' ? { events: [], next_cursor: 0, closed: true } :
        action === 'close' ? { closed: true } : { accepted: true } });
    });
    await page.locator('#serverSetupInspect').click();
    await expect(page.locator('#serverSetupReview')).toBeVisible();
    await page.locator('#serverSetupTrust').check();
    await page.locator('#serverSetupDirectTerminalButton').click();
    await expect(page.locator('#directSshPanel')).toBeVisible();
    expect(payload).toMatchObject({ host: 'fixture.example', username: 'fixture-admin',
      method: method === 'password' ? 'password' : 'private_key', fingerprint });
    if (method === 'password') expect(payload.password).toBe('target-password');
    if (method === 'file') expect(payload).toMatchObject({ private_key: 'fixture-private-key', passphrase: 'fixture-passphrase' });
    if (method === 'generated') expect(payload.private_key).toMatch(/^-----BEGIN OPENSSH PRIVATE KEY-----/);
    await page.locator('#cancelAddButton').click();
    await expect(page.locator('#addServerDialog')).toBeHidden();
  });
}

test('a trusted SSH connection opens one ordinary PTY and disconnect erases its screen and secrets', async ({ page }, testInfo) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.route('**/api/v1/servers', (route) => route.fulfill({ json: { servers: [] } }));
  await loginToFixture(page, 0);
  const fingerprint = `SHA256:${'A'.repeat(43)}`;
  const sessionId = 'session_1234567890';
  const input = [], forbidden = [], actions = [];
  const output = [{ cursor: 1, data: Buffer.from('fixture$ ').toString('base64') }];
  let starts = 0, closed = 0;
  page.on('request', (request) => {
    if (request.method() !== 'POST') return;
    const path = new URL(request.url()).pathname;
    if (/\/servers\/[^/]+\/(?:jobs|commands|terminal)(?:\/|$)/.test(path) ||
        /\/browser-ssh\/agent(?:-|\/)/.test(path)) forbidden.push(path);
  });
  // Only SSH transport is synthetic. The account and its Hub session are real.
  await page.route('**/api/v1/browser-ssh/target-host-key', (route) => {
    expect(route.request().method()).toBe('POST');
    expect(route.request().postDataJSON()).toEqual({ host: 'fixture.example', port: 22 });
    expect(route.request().headers().authorization).toMatch(/^Bearer .+/);
    return route.fulfill({ json: { protocol: 1, scope: 'entered_target', reverify_required: true,
      host: 'fixture.example', port: 22, key_type: 'ssh-ed25519', fingerprint } });
  });
  await page.route('**/api/v1/browser-ssh/direct-terminal/*', async (route) => {
    const action = new URL(route.request().url()).pathname.split('/').at(-1);
    const body = route.request().postDataJSON();
    actions.push(action);
    expect(route.request().method()).toBe('POST');
    expect(route.request().headers().authorization).toMatch(/^Bearer .+/);
    if (action === 'open') {
      starts++;
      expect(body).toMatchObject({ host: 'fixture.example', port: 22, username: 'fixture-admin',
        method: 'password', fingerprint, password: 'fixture-ssh-password' });
      expect(await page.locator('#shellPassword').inputValue()).toBe('');
      return route.fulfill({ json: { session_id: sessionId, next_cursor: 0, host_key_fingerprint: fingerprint } });
    }
    expect(body.session_id).toBe(sessionId);
    if (action === 'events') {
      let events = output.filter((event) => event.cursor > body.cursor);
      if (!events.length) {
        await new Promise((resolve) => setTimeout(resolve, 200));
        events = output.filter((event) => event.cursor > body.cursor);
      }
      return route.fulfill({ json: { events, next_cursor: output.length, closed: false } });
    }
    if (action === 'input') {
      const bytes = Buffer.from(body.data, 'base64').toString();
      input.push(bytes);
      output.push({ cursor: output.length + 1, data: Buffer.from(bytes.replace(/\r/g, '\r\n')).toString('base64') });
      return route.fulfill({ json: { accepted: true } });
    }
    if (action === 'resize') {
      expect(body.cols).toBeGreaterThanOrEqual(20);
      expect(body.rows).toBeGreaterThanOrEqual(5);
      return route.fulfill({ json: { accepted: true } });
    }
    expect(action).toBe('close');
    closed++;
    return route.fulfill({ json: { closed: true } });
  });

  await openSection(page, 'commands');
  await page.locator('#shellHost').fill('fixture.example');
  await page.locator('#shellUsername').fill('fixture-admin');
  await page.locator('#shellPassword').fill('fixture-ssh-password');
  await page.locator('#shellConnectButton').click();
  await expect(page.locator('#shellKeyReview')).toBeVisible();
  await expect(page.locator('#shellKeyFingerprint')).toHaveText(fingerprint);
  await expect(page.locator('#shellPassword')).toHaveValue('');
  expect(starts).toBe(0);
  await page.locator('#shellTrustButton').click();
  const terminal = page.locator('#shellTerminalPanel');
  await expect(terminal).toBeVisible();
  await expect(page.locator('#shellStatus')).toHaveText('Подключено');
  await expect(page.locator('#shellTarget')).toContainText('fixture-admin@fixture.example');
  await expect(terminal.locator('form, input')).toHaveCount(0);
  await expect(terminal.locator('textarea:not(.xterm-helper-textarea)')).toHaveCount(0);
  await expect(page.locator('#shellConnectPanel')).toBeHidden();
  await expect(terminal.locator('.xterm-rows')).toHaveCSS('font-family', /monospace/);

  for (const command of ['cd /tmp', 'pwd']) {
    await terminal.locator('.xterm-helper-textarea').focus();
    await page.keyboard.type(command);
    await page.keyboard.press('Enter');
  }
  await expect.poll(() => input.join('')).toBe('cd /tmp\rpwd\r');
  await expect(terminal.locator('.xterm-rows')).toContainText('pwd');
  expect(starts).toBe(1);
  await openSection(page, 'overview');
  await openSection(page, 'commands');
  await expect(page.locator('#shellStatus')).toHaveText('Подключено');
  expect(starts).toBe(1);
  expect(forbidden).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const phone = testInfo.project.name === 'webkit-phone';
  const geometry = await page.evaluate(() => {
    const rect = (selector) => {
      const { x, y, width, height, bottom } = document.querySelector(selector).getBoundingClientRect();
      return { x, y, width, height, bottom };
    };
    return { viewport: { width: window.innerWidth, height: window.visualViewport?.height || window.innerHeight },
      screen: rect('#shellScreen'), terminal: rect('#shellScreen .xterm-screen'),
      navigation: rect('#workspaceNavigation'), accessory: rect('#shellAccessoryKeys') };
  });
  expect(geometry.screen.width).toBeGreaterThanOrEqual(geometry.viewport.width - 32);
  expect(geometry.screen.height).toBeGreaterThan(geometry.viewport.height * (phone ? 0.48 : 0.65));
  expect(geometry.terminal.height).toBeGreaterThan(geometry.screen.height - 50);
  const expectedBottom = phone ? geometry.navigation.y - geometry.accessory.height : geometry.viewport.height;
  expect(Math.abs(geometry.screen.bottom - expectedBottom)).toBeLessThanOrEqual(16);
  await page.screenshot({ path: testInfo.outputPath('console-light.png') });

  const lightBackground = await page.locator('#shellScreen').evaluate((screen) => getComputedStyle(screen).backgroundColor);
  await openSection(page, 'settings');
  await page.locator('#settingsThemeSelect').selectOption('dark');
  await openSection(page, 'commands');
  await expect(page.locator('#shellScreen')).not.toHaveCSS('background-color', lightBackground);
  await expect(terminal.locator('.xterm-rows')).toContainText('pwd');
  expect(starts).toBe(1);
  await page.screenshot({ path: testInfo.outputPath('console-dark.png') });
  if (phone) {
    const original = page.viewportSize();
    await page.setViewportSize({ width: original.width, height: 340 });
    const short = await page.locator('#shellScreen').boundingBox();
    const keyboard = await page.locator('#shellKeyboardButton').boundingBox();
    expect(short.height).toBeGreaterThan(100);
    expect(keyboard.y + keyboard.height).toBeLessThan(340);
    await page.setViewportSize(original);
  }

  await page.locator('#shellDisconnectButton').click();
  await expect(page.locator('#shellConnectForm')).toBeVisible();
  await expect(terminal).toBeHidden();
  await expect(page.locator('#shellScreen .xterm')).toHaveCount(0);
  for (const id of ['shellPassword', 'shellPrivateKey', 'shellPassphrase']) {
    await expect(page.locator(`#${id}`)).toHaveValue('');
  }
  await expect.poll(() => closed).toBe(1);
  expect(actions).toContain('input');
  expect(forbidden).toEqual([]);

  await openSection(page, 'servers');
  const saved = page.locator('#sshServerList').getByRole('button', { name: 'fixture-admin@fixture.example' });
  await expect(saved).toBeVisible();
  await saved.click();
  await expect(page.locator('#commandsView')).toBeVisible();
  await expect(page.locator('#shellConnectForm')).toBeVisible();
  await expect(page.locator('#shellHost')).toHaveValue('fixture.example');
  await expect(page.locator('#shellUsername')).toHaveValue('fixture-admin');
  await expect(page.locator('#shellPort')).toHaveValue('22');
  await expect(page.locator('#shellAuthMethod')).toHaveValue('password');
  for (const id of ['shellPassword', 'shellPrivateKey', 'shellPassphrase']) {
    await expect(page.locator(`#${id}`)).toHaveValue('');
  }
  await expect(page.locator('#shellPassword')).toBeFocused();
  expect(starts).toBe(1);
  expect(forbidden).toEqual([]);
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

  await openSection(page, 'extras');
  await page.locator('#agentTerminalTools > summary').click();
  await page.locator('#agentTerminalTools').getByRole('button', { name: 'Настроить на сервере' }).click();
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
