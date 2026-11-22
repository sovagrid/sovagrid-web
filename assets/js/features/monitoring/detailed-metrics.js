/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const DETAILED_PERIODS = {
  "1h": [3600, 15], "6h": [21600, 60], "24h": [86400, 300], "7d": [604800, 1800],
};
const DETAILED_SERIES = [
  ["cpu_percent", "CPU", "--sg-plot-cpu"],
  ["memory_percent", "Память", "--sg-plot-memory"],
  ["disk_percent", "Диск", "--sg-plot-disk"],
];
const DETAILED_TARGET = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
let detailedMetrics = null;

function alignDetailedMetrics(payload, serverId, period) {
  const [seconds, step] = DETAILED_PERIODS[period];
  const start = payload?.start, end = payload?.end;
  if (!payload || payload.server_id !== serverId || payload.period !== period || payload.step_seconds !== step ||
      !Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(end) ||
      end > 8_640_000_000_000 || end - start !== seconds || !payload.series ||
      Object.keys(payload.series).length !== DETAILED_SERIES.length) {
    throw new Error("INVALID_RESPONSE");
  }
  const count = seconds / step + 1;
  const grid = Array.from({ length: count }, (_, index) => start + index * step);
  const latest = [];
  const series = DETAILED_SERIES.map(([key]) => {
    const points = payload.series[key];
    if (!Array.isArray(points) || points.length > count) throw new Error("INVALID_RESPONSE");
    const values = Array(count).fill(null);
    let previous = -1;
    for (const point of points) {
      if (!Array.isArray(point) || point.length !== 2) throw new Error("INVALID_RESPONSE");
      const [timestamp, value] = point;
      const index = (timestamp - start) / step;
      if (!Number.isSafeInteger(timestamp) || !Number.isInteger(index) || index <= previous || index >= count ||
          !Number.isFinite(value) || value < 0 || value > 100) throw new Error("INVALID_RESPONSE");
      values[index] = value;
      previous = index;
    }
    latest.push(points.at(-1) ?? null);
    return values;
  });
  return { data: [grid, ...series], latest };
}

function detailedMetricsClearChart(context) {
  context.chart?.destroy();
  context.chart = null;
  $("detailedMetricsChart").replaceChildren();
  $("detailedMetricsLatest").replaceChildren();
  $("detailedMetricsChart").hidden = true;
  $("detailedMetricsLatest").hidden = true;
}

function detailedMetricsReset() {
  if (!detailedMetrics) return;
  const old = detailedMetrics;
  detailedMetrics = null;
  old.controller?.abort();
  detailedMetricsClearChart(old);
  if ($("detailedMetricsDialog").open) $("detailedMetricsDialog").close();
}

function detailedMetricsSelectionChanged() {
  const server = selectedServer();
  const trigger = $("detailedMetricsOpen");
  if (trigger) trigger.disabled = !state.token || !server || !DETAILED_TARGET.test(server.id);
  if (detailedMetrics && (!state.token || state.view !== "overview" || server?.id !== detailedMetrics.id)) {
    detailedMetricsReset();
  }
}

function detailedMetricsChart(context) {
  detailedMetricsClearChart(context);
  if (!context.result || !context.result.latest.some(Boolean)) return;
  const container = $("detailedMetricsChart");
  const latest = $("detailedMetricsLatest");
  for (const [index, [, label]] of DETAILED_SERIES.entries()) {
    const point = context.result.latest[index];
    const item = document.createElement("div"), term = document.createElement("dt"), detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = point ? `${metricPercent(point[1])} · ${metricPointTime(point[0])}` : "Нет данных";
    item.append(term, detail);
    latest.append(item);
  }
  latest.hidden = false;
  container.hidden = false;
  context.chart = mountMetricPlot(container, context.result.data,
    DETAILED_SERIES.map(([, label, stroke]) => ({ label, stroke })));
  if (!context.chart) {
    container.hidden = true;
    $("detailedMetricsStatus").textContent = "График не загрузился. Последние значения показаны ниже.";
  }
}

async function loadDetailedMetrics() {
  const context = detailedMetrics;
  if (!context) return;
  const period = $("detailedMetricsPeriod").value;
  if (!Object.hasOwn(DETAILED_PERIODS, period)) return;
  context.controller?.abort();
  const controller = new AbortController();
  context.controller = controller;
  context.result = null;
  detailedMetricsClearChart(context);
  $("detailedMetricsSetup").hidden = true;
  $("detailedMetricsStatus").textContent = "Загружаем историю…";
  const token = state.token, base = state.base;
  const current = () => detailedMetrics === context && context.controller === controller &&
    state.selectedId === context.id && token === state.token && base === state.base;
  try {
    const payload = await request(`/api/v1/servers/${encodeURIComponent(context.id)}/metrics/detailed?period=${period}`,
      { signal: controller.signal, redirect: "error" });
    if (!current()) return;
    const result = alignDetailedMetrics(payload, context.id, period);
    context.result = result;
    $("detailedMetricsStatus").textContent = result.latest.some(Boolean) ? "" : "За этот период пока нет измерений.";
    detailedMetricsChart(context);
  } catch (error) {
    if (!current()) return;
    $("detailedMetricsSetup").hidden = !([404, 503].includes(error.status) && hubCanGlobalAdmin());
    $("detailedMetricsStatus").textContent = [404, 503].includes(error.status) ?
      "Источник подробных метрик ещё не подключён." : error.status === 403 ? "Доступ к серверу изменился." :
        error.status === 429 ? "Источник занят. Повторите запрос через несколько секунд." :
          "Не удалось получить подробные метрики. Попробуйте обновить графики.";
  } finally {
    if (current()) context.controller = null;
  }
}

function openDetailedMetrics() {
  const server = selectedServer();
  if (!state.token || !server || !DETAILED_TARGET.test(server.id) || detailedMetrics) return;
  detailedMetrics = { id: server.id, controller: null, chart: null, result: null };
  $("detailedMetricsServer").textContent = server.name || server.id;
  $("detailedMetricsPeriod").value = "1h";
  $("detailedMetricsDialog").showModal();
  void loadDetailedMetrics();
}

$("detailedMetricsOpen")?.addEventListener("click", openDetailedMetrics);
$("detailedMetricsClose")?.addEventListener("click", detailedMetricsReset);
$("detailedMetricsPeriod")?.addEventListener("change", () => { void loadDetailedMetrics(); });
$("detailedMetricsReload")?.addEventListener("click", () => { void loadDetailedMetrics(); });
$("detailedMetricsDialog")?.addEventListener("close", () => {
  if (!$("detailedMetricsDialog").open) detailedMetricsReset();
});
globalThis.addEventListener?.("sovagridthemechange", () => {
  if (detailedMetrics?.result) detailedMetricsChart(detailedMetrics);
});
