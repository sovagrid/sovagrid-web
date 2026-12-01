/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const metricNumberFormat = new Intl.NumberFormat("ru", { maximumFractionDigits: 1 });
const metricDateFormat = new Intl.DateTimeFormat("ru", {
  day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit",
});

function metricPercent(value) {
  return Number.isFinite(value) ? `${metricNumberFormat.format(value)}%` : "—";
}

function metricPointTime(seconds) {
  return metricDateFormat.format(new Date(seconds * 1000));
}

function mountMetricPlot(container, data, series, { legend = true, onPoint = null, initialPoint = null } = {}) {
  if (typeof uPlot !== "function") return null;
  const first = data[0][0], last = data[0].at(-1);
  const duration = last - first;
  const showSeconds = duration < 180;
  const tickTime = new Intl.DateTimeFormat("ru", duration >= 86400 ?
    { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" } :
    { hour: "2-digit", minute: "2-digit", ...(showSeconds ? { second: "2-digit" } : {}) });
  const style = getComputedStyle(container);
  const paint = (name) => style.getPropertyValue(name).trim();
  const axis = () => ({
    stroke: paint("--sg-muted"), grid: { stroke: paint("--sg-border"), width: 1 },
    ticks: { stroke: paint("--sg-border-strong"), width: 1, size: 4 },
    font: "12px system-ui",
  });
  const width = () => Math.max(160, Math.floor(container.clientWidth));
  const height = (pixels) => pixels < 480 ? 224 : 288;
  let pixels = width();
  const moveCursor = (plot, index) => {
    plot.setCursor({ left: plot.valToPos(data[0][index], "x"), top: 0 }, false);
  };
  const chart = new uPlot({
    width: pixels, height: height(pixels),
    legend: { show: legend },
    cursor: { drag: { x: false, y: false } },
    hooks: initialPoint === null ? {} : { ready: [(plot) => moveCursor(plot, initialPoint)] },
    scales: { y: { range: [0, 100] } },
    axes: [
      { ...axis(), space: duration >= 86400 ? 112 : showSeconds ? 64 : 48,
        splits: () => [...new Set(pixels < 480 ? [first, last] : [first, first + duration / 2, last])],
        values: (_chart, values) => values.map((value) => tickTime.format(new Date(value * 1000))) },
      { ...axis(), size: 46, splits: () => [0, 25, 50, 75, 100],
        values: (_chart, values) => values.map(metricPercent) },
    ],
    series: [{ label: "Время" }, ...series.map(({ label, stroke }) => ({
      label, stroke: paint(stroke), width: 2, spanGaps: false,
      value: (_chart, value) => metricPercent(value),
    }))],
  }, data, container);
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(() => {
    const next = width();
    if (pixels === next) return;
    pixels = next;
    chart.setSize({ width: pixels, height: height(pixels) });
  }) : null;
  observer?.observe(container);
  const pickPoint = (event) => {
    const area = chart.over.getBoundingClientRect();
    const left = event.clientX - area.left;
    if (event.type === "click") chart.setCursor({ left, top: event.clientY - area.top }, false);
    onPoint(chart.posToIdx(left));
  };
  const leavePlot = () => onPoint(null);
  if (onPoint) {
    chart.over.addEventListener("mousemove", pickPoint);
    chart.over.addEventListener("mouseleave", leavePlot);
    chart.over.addEventListener("click", pickPoint);
  }
  return {
    selectPoint(index) {
      moveCursor(chart, index);
    },
    destroy() {
      observer?.disconnect();
      chart.over.removeEventListener("mousemove", pickPoint);
      chart.over.removeEventListener("mouseleave", leavePlot);
      chart.over.removeEventListener("click", pickPoint);
      chart.destroy();
    },
  };
}
