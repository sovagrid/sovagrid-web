/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const DETAILED_TARGET = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const detailedWindowTime = new Intl.DateTimeFormat("ru", {
  day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  timeZoneName: "short",
});
let detailedMetrics = null;

function detailedMetricsClearChart(context) {
  context.chart?.destroy();
  context.chart = null;
  $("detailedMetricsChart").replaceChildren();
  $("detailedMetricsLatest").replaceChildren();
  $("detailedMetricsChart").hidden = true;
  $("detailedMetricsLatest").hidden = true;
  $("detailedMetricsSummaryRows").replaceChildren();
  $("detailedMetricsSummary").hidden = true;
  $("detailedMetricsPointControls").hidden = true;
  $("detailedMetricsPoint").oninput = null;
  const time = $("detailedMetricsPointTime");
  time.textContent = "";
  time.removeAttribute("datetime");
  $("detailedMetricsExport").disabled = true;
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
  if (detailedMetrics && (state.view !== "overview" || server?.id !== detailedMetrics.id ||
      !detailedMetricsCurrent(detailedMetrics))) {
    detailedMetricsReset();
  }
}

function detailedMetricsCurrent(context) {
  return detailedMetrics === context && state.selectedId === context.id &&
    state.token === context.token && state.base === context.base;
}

function renderDetailedMetricsWindow(context) {
  const { result, historyAvailable, requestedEnd, currentEnd, controller } = context;
  $("detailedMetricsWindow").hidden = !result;
  if (result) {
    for (const [id, timestamp] of [["detailedMetricsStart", result.start], ["detailedMetricsEnd", result.end]]) {
      const time = $(id);
      const date = new Date(timestamp * 1000);
      time.dateTime = date.toISOString();
      time.textContent = detailedWindowTime.format(date);
    }
  }
  $("detailedMetricsNavigation").hidden = !historyAvailable;
  $("detailedMetricsOlder").disabled = !!controller || !result || result.start < result.earliestEnd;
  $("detailedMetricsNewer").disabled = !!controller || !result || requestedEnd === null || result.end >= currentEnd;
  $("detailedMetricsCurrent").disabled = !!controller || requestedEnd === null;
}

function moveDetailedMetricsWindow(direction) {
  const context = detailedMetrics;
  if (!context || !detailedMetricsCurrent(context) || context.controller || !context.historyAvailable) return;
  const result = context.result;
  if (direction === "older") {
    if (!result || result.start < result.earliestEnd) return;
    context.requestedEnd = result.start;
  } else {
    if (context.requestedEnd === null) return;
    if (direction === "current") {
      context.requestedEnd = null;
    } else {
      if (!result || result.end >= context.currentEnd) return;
      context.requestedEnd = result.end + (result.end - result.start);
    }
  }
  void loadDetailedMetrics();
}

function renderDetailedMetricsSummary(values) {
  const rows = $("detailedMetricsSummaryRows");
  for (const [index, [, label]] of DETAILED_SERIES.entries()) {
    const row = rows.insertRow();
    const name = document.createElement("th");
    name.scope = "row";
    name.textContent = label;
    row.append(name);

    const stats = summarizeDetailedValues(values[index]);
    if (stats) {
      for (const value of [stats.min, stats.average, stats.max]) {
        row.insertCell().textContent = metricPercent(value);
      }
    } else {
      const empty = row.insertCell();
      empty.colSpan = 3;
      empty.textContent = "Нет данных";
    }
  }
  $("detailedMetricsSummary").hidden = false;
}

function detailedMetricsChart(context) {
  const restorePickerFocus = document.activeElement === $("detailedMetricsPoint");
  detailedMetricsClearChart(context);
  const result = context.result;
  if (!detailedMetricsCurrent(context) || !result || result.latestIndex < 0) return;
  const [timestamps, ...values] = result.data;
  const container = $("detailedMetricsChart");
  const latest = $("detailedMetricsLatest");
  const time = $("detailedMetricsPointTime");
  const picker = $("detailedMetricsPoint");
  picker.max = String(timestamps.length - 1);

  const details = DETAILED_SERIES.map(([, label]) => {
    const item = document.createElement("div"), term = document.createElement("dt"), detail = document.createElement("dd");
    term.textContent = label;
    item.append(term, detail);
    latest.append(item);
    return detail;
  });
  const showPoint = (index) => {
    if (!detailedMetricsCurrent(context) || context.result !== result) return;
    const point = index ?? result.latestIndex;
    context.pointIndex = point;
    picker.valueAsNumber = point;
    const timestamp = timestamps[point];
    time.dateTime = new Date(timestamp * 1000).toISOString();
    time.textContent = metricPointTime(timestamp);
    const metricDescriptions = details.map((detail, series) => {
      const value = values[series][point];
      detail.textContent = value === null ? "Нет данных" : metricPercent(value);
      return `${DETAILED_SERIES[series][1]}: ${detail.textContent}`;
    });
    picker.setAttribute("aria-valuetext", [time.textContent, ...metricDescriptions].join(", "));
  };
  picker.oninput = () => {
    const point = picker.valueAsNumber;
    showPoint(point);
    context.chart?.selectPoint(point);
  };
  showPoint(context.pointIndex);
  $("detailedMetricsPointControls").hidden = false;
  latest.hidden = false;
  renderDetailedMetricsSummary(values);
  container.hidden = false;
  context.chart = mountMetricPlot(container, result.data,
    DETAILED_SERIES.map(([, label, stroke]) => ({ label, stroke })), {
      initialPoint: context.pointIndex,
      onPoint(index) { if (index != null) showPoint(index); },
    });
  if (restorePickerFocus) picker.focus({ preventScroll: true });
  $("detailedMetricsExport").disabled = false;
  if (!context.chart) {
    container.hidden = true;
    $("detailedMetricsStatus").textContent = "График не загрузился. Значения можно посмотреть ниже.";
  }
}

function exportDetailedMetrics() {
  const context = detailedMetrics;
  if (!context || !detailedMetricsCurrent(context) || context.controller ||
      !context.result || context.result.latestIndex < 0 ||
      context.result.period !== $("detailedMetricsPeriod").value || !$("detailedMetricsDialog").open) return;
  const file = new Blob([detailedMetricsCsv(context.result.data)], { type: "text/csv;charset=utf-8" });
  const anchor = document.createElement("a");
  const url = URL.createObjectURL(file);
  anchor.href = url;
  const suffix = context.requestedEnd === null ? "" : `-${context.result.end}`;
  anchor.download = `sovagrid-metrics-${context.id}-${context.result.period}${suffix}.csv`;
  anchor.hidden = true;
  document.body.append(anchor);
  try {
    anchor.click();
  } finally {
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
}

async function loadDetailedMetrics() {
  const context = detailedMetrics;
  if (!context) return;
  const period = $("detailedMetricsPeriod").value;
  if (!Object.hasOwn(DETAILED_PERIODS, period)) return;
  const requestedEnd = context.requestedEnd;
  const query = new URLSearchParams({ period });
  if (requestedEnd !== null) query.set("end", String(requestedEnd));
  context.controller?.abort();
  const controller = new AbortController();
  context.controller = controller;
  context.result = null;
  context.pointIndex = null;
  detailedMetricsClearChart(context);
  renderDetailedMetricsWindow(context);
  $("detailedMetricsSetup").hidden = true;
  $("detailedMetricsStatus").textContent = "Загружаем историю…";
  const current = () => detailedMetricsCurrent(context) && context.controller === controller;
  try {
    const payload = await request(`/api/v1/servers/${encodeURIComponent(context.id)}/metrics/detailed?${query}`,
      { signal: controller.signal, redirect: "error" });
    if (!current()) return;
    const result = alignDetailedMetrics(payload, context.id, period, requestedEnd);
    context.result = result;
    context.historyAvailable = result.earliestEnd !== null;
    if (requestedEnd === null) context.currentEnd = result.end;
    $("detailedMetricsStatus").textContent = result.latestIndex < 0 ? "За этот период пока нет измерений." : "";
    detailedMetricsChart(context);
  } catch (error) {
    if (!current()) return;
    context.result = null;
    detailedMetricsClearChart(context);
    $("detailedMetricsSetup").hidden = !(error.status === 503 && hubCanGlobalAdmin());
    const messages = {
      403: "Доступ к серверу изменился.",
      404: "Сервер больше недоступен. Обновите список серверов.",
      429: "Источник занят. Повторите запрос через несколько секунд.",
      503: "Источник подробных метрик ещё не подключён.",
    };
    $("detailedMetricsStatus").textContent = error.status === 400 && requestedEnd !== null ?
      "Этот период недоступен. Вернитесь к текущему периоду." :
      messages[error.status] ?? "Не удалось получить подробные метрики. Попробуйте обновить графики.";
  } finally {
    if (current()) {
      context.controller = null;
      renderDetailedMetricsWindow(context);
    }
  }
}

function openDetailedMetrics() {
  const server = selectedServer();
  if (!state.token || !server || !DETAILED_TARGET.test(server.id) || detailedMetrics) return;
  detailedMetrics = {
    id: server.id, token: state.token, base: state.base, controller: null, chart: null, result: null, pointIndex: null,
    historyAvailable: false, requestedEnd: null, currentEnd: null,
  };
  $("detailedMetricsServer").textContent = server.name || server.id;
  $("detailedMetricsPeriod").value = "1h";
  $("detailedMetricsDialog").showModal();
  void loadDetailedMetrics();
}

$("detailedMetricsOpen")?.addEventListener("click", openDetailedMetrics);
$("detailedMetricsClose")?.addEventListener("click", detailedMetricsReset);
$("detailedMetricsPeriod")?.addEventListener("change", () => {
  if (!detailedMetrics) return;
  detailedMetrics.requestedEnd = null;
  void loadDetailedMetrics();
});
$("detailedMetricsOlder")?.addEventListener("click", () => moveDetailedMetricsWindow("older"));
$("detailedMetricsNewer")?.addEventListener("click", () => moveDetailedMetricsWindow("newer"));
$("detailedMetricsCurrent")?.addEventListener("click", () => moveDetailedMetricsWindow("current"));
$("detailedMetricsReload")?.addEventListener("click", () => { void loadDetailedMetrics(); });
$("detailedMetricsExport")?.addEventListener("click", exportDetailedMetrics);
$("detailedMetricsDialog")?.addEventListener("close", () => {
  if (!$("detailedMetricsDialog").open) detailedMetricsReset();
});
globalThis.addEventListener?.("sovagridthemechange", () => {
  if (detailedMetrics?.result) detailedMetricsChart(detailedMetrics);
});
