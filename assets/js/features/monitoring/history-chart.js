/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

let overviewPlot = null;
const HISTORY_LABELS = {
  cpu_percent: "Нагрузка CPU", memory_percent: "Использование памяти", disk_percent: "Заполненность диска",
};

function overviewMetricsReset() {
  overviewPlot?.destroy();
  overviewPlot = null;
}

function renderHistory(samples) {
  state.history = samples;
  overviewMetricsReset();
  const field = state.chartField, label = HISTORY_LABELS[field];
  const plot = $("overviewMetricChart");
  if (!plot) return;
  $("historyHeading").textContent = label;
  plot.setAttribute("aria-label", `${label}, проценты по времени`);
  document.querySelectorAll("[data-chart]").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.chart === field)));

  const points = new Map();
  for (const sample of samples) {
    const time = number(sample?.collected_at), value = number(sample?.[field]);
    if (!Number.isSafeInteger(time) || time <= 0 || time > 8_640_000_000_000) continue;
    const valid = value !== null && value >= 0 && value <= 100 &&
      (field !== "disk_percent" || number(sample.disk_total_bytes) !== 0);
    points.set(time, valid ? value : null);
  }
  const sorted = [...points.entries()].sort(([left], [right]) => left - right);
  const times = sorted.map(([time]) => time);
  const values = sorted.map(([, value]) => value);
  const observed = sorted.filter(([, value]) => value !== null);
  const measured = observed.map(([, value]) => value);
  const last = observed.at(-1);
  const range = $("historyRange"), readout = $("historyReadout"), empty = $("overviewMetricEmpty");
  $("historyStats").hidden = !last;
  $("historyLatest").textContent = metricPercent(last?.[1]);
  $("historyMin").textContent = metricPercent(last ? Math.min(...measured) : null);
  $("historyMax").textContent = metricPercent(last ? Math.max(...measured) : null);
  range.hidden = !last;
  range.textContent = last ? (observed.length === 1 ? metricPointTime(last[0]) :
    `${metricPointTime(observed[0][0])} — ${metricPointTime(last[0])}`) : "";
  plot.hidden = observed.length < 2;
  empty.hidden = !plot.hidden;
  empty.textContent = last ? "Для линии нужно ещё одно измерение" : "За этот период измерений пока нет";
  readout.hidden = plot.hidden;
  if (plot.hidden) return;
  const showPoint = (index) => {
    const point = index == null ? last : sorted[index];
    readout.textContent = point ? `${metricPointTime(point[0])} · ${point[1] === null ? "Нет измерения" :
      metricPercent(point[1])}` : "";
  };
  overviewPlot = mountMetricPlot(plot, [times, values], [{ label, stroke: "--sg-accent" }], {
    legend: false, onPoint: showPoint,
  });
  if (!overviewPlot) {
    plot.hidden = true;
    readout.hidden = true;
    empty.hidden = false;
    empty.textContent = "График не загрузился";
    return;
  }
  showPoint(null);
}

globalThis.addEventListener?.("sovagridthemechange", () => {
  if (state.token && state.view === "overview") renderHistory(state.history);
});
