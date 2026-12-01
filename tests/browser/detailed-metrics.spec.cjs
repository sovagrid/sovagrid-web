/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const { test, expect } = require('@playwright/test');
const { openSection } = require('./helpers/navigation.cjs');
const { readFile } = require('node:fs/promises');
const path = require('node:path');

async function dashboardForViewer(page) {
  await page.goto('/');
  await page.locator('#hubLoginMode').click();
  await page.locator('#username').fill('reader');
  await page.locator('#password').fill('fixture-reader-passphrase');
  const serverResponse = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/v1/servers' && response.ok());
  await page.locator('#loginButton').click();
  const server = (await (await serverResponse).json()).servers[0];
  await openSection(page, 'overview');
  return server;
}

test('a viewer inspects a point and exports the current history period', async ({ page, isMobile }) => {
  const observed = [];
  let releaseRange;
  const waitForRange = new Promise((resolve) => { releaseRange = resolve; });
  await page.route('**/api/v1/servers/*/metrics/detailed?*', async (route) => {
    const url = new URL(route.request().url());
    const id = url.pathname.split('/')[4];
    const period = url.searchParams.get('period');
    const step = period === '1h' ? 15 : 60;
    const seconds = period === '1h' ? 3600 : 21600;
    const end = Math.floor(Date.now() / 1000);
    const middle = end - seconds / 2;
    const call = observed.push({ id, period, end, middle });
    if (call === 2) await waitForRange;
    if (call === 3) return route.fulfill({ status: 403, json: { error: 'Access denied' } });
    if (call === 4) return route.fulfill({ status: 503, json: { error: 'Monitoring source unavailable' } });
    const series = call === 5 ? { cpu_percent: [], memory_percent: [], disk_percent: [] } : {
      cpu_percent: [[middle - step, 0], [middle, 0], [middle + step, 0], [end - step, 28], [end, 38]],
      memory_percent: [[end - step, 42], [end, 52]],
      disk_percent: call === 2 ? [] : [[end - step, 39], [end, 39]],
    };
    return route.fulfill({ json: { server_id: id, period, start: end - seconds, end, step_seconds: step,
      series,
    } });
  });
  const server = await dashboardForViewer(page);
  expect(observed).toEqual([]);
  await page.getByRole('button', { name: 'Подробные графики' }).click();
  const dialog = page.getByRole('dialog', { name: 'Подробные графики' });
  await expect(dialog.locator('#detailedMetricsServer')).toHaveText(server.name);
  await expect(dialog.locator('.uplot canvas')).toBeVisible();
  await expect(dialog.getByRole('group', { name: 'Навигация по истории' })).toBeHidden();
  const utc = (timestamp) => new Date(timestamp * 1000).toISOString();
  const time = dialog.locator('#detailedMetricsPointTime');
  const values = dialog.locator('#detailedMetricsLatest dd');
  const summary = dialog.locator('#detailedMetricsSummary');
  const downloadButton = dialog.locator('#detailedMetricsExport');
  await expect(time).toHaveAttribute('datetime', utc(observed[0].end));
  await expect(values).toHaveText(['38%', '52%', '39%']);
  await expect(summary).toHaveAccessibleName('Сводка за период');
  await expect(summary.getByRole('row', { name: /^CPU/ }).getByRole('cell')).toHaveText(['0%', '13,2%', '38%']);
  await expect(summary.getByRole('row', { name: /^Память/ }).getByRole('cell')).toHaveText(['42%', '47%', '52%']);
  await expect(summary.getByRole('row', { name: /^Диск/ }).getByRole('cell')).toHaveText(['39%', '39%', '39%']);
  if (process.env.SOVAGRID_CHART_SCREENSHOTS) {
    await summary.screenshot({
      path: path.join(process.env.SOVAGRID_CHART_SCREENSHOTS, `sovagrid-period-summary-${isMobile ? 'mobile' : 'desktop'}.png`),
    });
  }

  const overlay = dialog.locator('.u-over');
  await overlay.scrollIntoViewIfNeeded();
  const bounds = await overlay.boundingBox();
  const x = bounds.x + bounds.width / 2, y = bounds.y + 16;
  if (isMobile) await page.touchscreen.tap(x, y);
  else await page.mouse.move(x, y);
  await expect(time).not.toHaveAttribute('datetime', utc(observed[0].end));
  await expect(values).toHaveText(['0%', 'Нет данных', 'Нет данных']);
  await expect(summary.getByRole('row', { name: /^CPU/ }).getByRole('cell')).toHaveText(['0%', '13,2%', '38%']);

  const point = dialog.getByRole('slider', { name: 'Точка графика' });
  await point.press('End');
  await expect(time).toHaveAttribute('datetime', utc(observed[0].end));
  await point.press('ArrowLeft');
  await expect(time).toHaveAttribute('datetime', utc(observed[0].end - 15));
  await expect(values).toHaveText(['28%', '42%', '39%']);
  await expect(dialog.locator('.u-legend')).toContainText('28%');
  await page.evaluate(() => window.dispatchEvent(new Event('sovagridthemechange')));
  await expect(time).toHaveAttribute('datetime', utc(observed[0].end - 15));
  await expect(point).toBeFocused();

  await dialog.getByRole('combobox', { name: 'Период', exact: true }).selectOption('6h');
  try {
    await expect(time).toBeHidden();
    await expect(summary).toBeHidden();
    await expect(summary.locator('tbody tr')).toHaveCount(0);
    await expect(downloadButton).toBeDisabled();
  } finally {
    releaseRange();
  }
  await expect(dialog.locator('.uplot canvas')).toBeVisible();
  await expect.poll(() => observed.map(({ period }) => period)).toEqual(['1h', '6h']);
  expect(observed.every(({ id }) => id === server.id)).toBe(true);
  await expect(time).toHaveAttribute('datetime', utc(observed[1].end));
  await expect(summary).toBeVisible();
  await expect(summary.getByRole('row', { name: /^Диск/ }).getByRole('cell')).toHaveText('Нет данных');
  await expect(downloadButton).toBeEnabled();

  const downloadEvent = page.waitForEvent('download');
  await downloadButton.click();
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toBe(`sovagrid-metrics-${server.id}-6h.csv`);
  const rows = (await readFile(await download.path(), 'utf8')).split('\r\n');
  expect(rows[0]).toBe('timestamp_utc,cpu_percent,memory_percent,disk_percent');
  expect(rows).toContain(`${utc(observed[1].middle)},0,,`);
  expect(rows.at(-2)).toBe(`${utc(observed[1].end)},38,52,`);
  await expect.poll(() => dialog.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  await dialog.getByRole('button', { name: 'Обновить графики' }).click();
  await expect(dialog.locator('#detailedMetricsStatus')).toHaveText('Доступ к серверу изменился.');
  await expect(summary).toBeHidden();
  await expect(summary.locator('tbody tr')).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Обновить графики' }).click();
  await expect(dialog.locator('#detailedMetricsStatus')).toHaveText('Источник подробных метрик ещё не подключён.');
  await expect(dialog.locator('.uplot')).toHaveCount(0);
  await expect(time).toBeHidden();
  await expect(summary).toBeHidden();
  await expect(downloadButton).toBeDisabled();
  await dialog.getByRole('button', { name: 'Обновить графики' }).click();
  await expect(dialog.locator('#detailedMetricsStatus')).toHaveText('За этот период пока нет измерений.');
  await expect(summary).toBeHidden();
  await expect(downloadButton).toBeDisabled();
  await dialog.getByRole('button', { name: 'Закрыть' }).click();
  await expect(dialog).toBeHidden();
});

test('a viewer pages through history at the same resolution and can return to the present', async ({ page }) => {
  const seconds = 3600, step = 15;
  const currentEnd = Math.floor(Date.now() / 1000 / step) * step;
  const earliest = currentEnd - 2 * seconds;
  let liveEnd = currentEnd;
  const observed = [];
  let delayed;
  let release;
  const waitForPrevious = new Promise((resolve) => { release = resolve; });
  await page.route('**/api/v1/servers/*/metrics/detailed?*', async (route) => {
    const url = new URL(route.request().url());
    const serverId = url.pathname.split('/')[4];
    const endParam = url.searchParams.get('end');
    const end = endParam === null ? liveEnd : Number(endParam);
    const call = observed.push({ endParam, period: url.searchParams.get('period') });
    if (call === 2) {
      delayed = true;
      await waitForPrevious;
    }
    if (call === 7) return route.fulfill({ status: 400, json: { error: 'End is out of bounds' } });
    if (call === 9) return route.fulfill({ status: 404, json: { error: 'Server not found' } });
    return route.fulfill({ json: {
      server_id: serverId, period: '1h', start: end - seconds, end, step_seconds: step, earliest_end: earliest,
      series: { cpu_percent: end === earliest ? [] : [[end, call]], memory_percent: [], disk_percent: [] },
    } });
  });
  const server = await dashboardForViewer(page);
  await page.getByRole('button', { name: 'Подробные графики' }).click();
  const dialog = page.getByRole('dialog', { name: 'Подробные графики' });
  const previous = dialog.getByRole('button', { name: 'Предыдущий период' });
  const next = dialog.getByRole('button', { name: 'Следующий период' });
  const current = dialog.getByRole('button', { name: 'К текущему периоду' });
  const download = dialog.getByRole('button', { name: 'Скачать CSV' });
  const status = dialog.locator('#detailedMetricsStatus');
  const start = dialog.locator('#detailedMetricsStart'), end = dialog.locator('#detailedMetricsEnd');
  const utc = (timestamp) => new Date(timestamp * 1000).toISOString();
  await expect(start).toHaveAttribute('datetime', utc(currentEnd - seconds));
  await expect(end).toHaveAttribute('datetime', utc(currentEnd));
  await expect(next).toBeDisabled();
  await expect(current).toBeDisabled();
  await previous.click();
  try {
    await expect.poll(() => delayed).toBe(true);
    await expect(start).toBeHidden();
    await expect(download).toBeDisabled();
    await expect(previous).toBeDisabled();
  } finally {
    release();
  }
  await expect(start).toHaveAttribute('datetime', utc(earliest));
  await expect(end).toHaveAttribute('datetime', utc(currentEnd - seconds));
  const downloadEvent = page.waitForEvent('download');
  await download.click();
  const file = await downloadEvent;
  expect(file.suggestedFilename()).toBe(`sovagrid-metrics-${server.id}-1h-${currentEnd - seconds}.csv`);
  expect((await readFile(await file.path(), 'utf8')).split('\r\n').at(-2)).toBe(`${utc(currentEnd - seconds)},2,,`);
  await previous.click();
  await expect(end).toHaveAttribute('datetime', utc(earliest));
  await expect(status).toHaveText('За этот период пока нет измерений.');
  await expect(previous).toBeDisabled();
  await expect(download).toBeDisabled();
  liveEnd += 4 * step;
  await next.click();
  await expect(end).toHaveAttribute('datetime', utc(currentEnd - seconds));
  await next.click();
  await expect(end).toHaveAttribute('datetime', utc(currentEnd));
  await expect(next).toBeDisabled();
  await current.click();
  await expect(end).toHaveAttribute('datetime', utc(liveEnd));
  await previous.click();
  await expect(status).toHaveText('Этот период недоступен. Вернитесь к текущему периоду.');
  await expect(download).toBeDisabled();
  await current.click();
  await expect(end).toHaveAttribute('datetime', utc(liveEnd));
  await dialog.getByRole('button', { name: 'Обновить графики' }).click();
  await expect(status).toHaveText('Сервер больше недоступен. Обновите список серверов.');
  await expect(start).toBeHidden();
  await expect(dialog.locator('#detailedMetricsSetup')).toBeHidden();
  expect(observed).toEqual([
    null, String(currentEnd - seconds), String(earliest), String(currentEnd - seconds),
    String(currentEnd), null, String(liveEnd - seconds), null, null,
  ].map((endParam) => ({ period: '1h', endParam })));
  await expect.poll(() => dialog.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
});

test('the main dashboard chart draws actual time and percentage ticks', async ({ page, isMobile }, testInfo) => {
  await page.addInitScript(() => {
    window.drawnAxisText = [];
    const fillText = CanvasRenderingContext2D.prototype.fillText;
    CanvasRenderingContext2D.prototype.fillText = function (text, ...args) {
      if (this.canvas.closest('#overviewMetricChart')) window.drawnAxisText.push(String(text));
      fillText.call(this, text, ...args);
    };
  });
  await dashboardForViewer(page);
  await page.locator('#topThemeSelect').selectOption('dark', { force: true });
  await page.getByRole('button', { name: 'Диск', exact: true }).click();
  const chart = page.locator('#overviewMetricChart');
  await expect(chart.locator('canvas')).toBeVisible();
  for (const id of ['historyLatest', 'historyMin', 'historyMax']) {
    await expect(page.locator('#' + id)).toHaveText('38%');
  }
  await expect.poll(() => page.evaluate(() => window.drawnAxisText)).toEqual(expect.arrayContaining([
    '0%', '25%', '50%', '75%', '100%', expect.stringMatching(/\d{2}:\d{2}/),
  ]));
  await expect.poll(() => page.evaluate(() =>
    new Set(window.drawnAxisText.filter((label) => /^\d{2}:\d{2}$/.test(label))).size)).toBeGreaterThan(1);
  const overlay = chart.locator('.u-over');
  await overlay.scrollIntoViewIfNeeded();
  const bounds = await overlay.boundingBox();
  const readout = page.locator('#historyReadout');
  const latest = await readout.textContent();
  const x = bounds.x + Math.min(12, bounds.width / 4), y = bounds.y + 16;
  if (isMobile) await page.touchscreen.tap(x, y);
  else await page.mouse.move(x, y);
  await expect(readout).not.toHaveText(latest);
  await expect(readout).toContainText('38%');

  if (process.env.SOVAGRID_CHART_SCREENSHOTS) {
    await page.locator('.history-panel').screenshot({
      path: path.join(process.env.SOVAGRID_CHART_SCREENSHOTS, `sovagrid-chart-${testInfo.project.name}.png`),
    });
  }
});
