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

function alignDetailedMetrics(payload, serverId, period, requestedEnd = null) {
  const [seconds, step] = DETAILED_PERIODS[period];
  const start = payload?.start, end = payload?.end;
  const earliestEnd = payload?.earliest_end ?? null;
  if (!payload || payload.server_id !== serverId || payload.period !== period || payload.step_seconds !== step ||
      !Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(end) ||
      end > 8_640_000_000_000 || end - start !== seconds || !payload.series ||
      (earliestEnd !== null && (!Number.isSafeInteger(earliestEnd) || earliestEnd < 0 || earliestEnd >= end + step)) ||
      (requestedEnd !== null && (earliestEnd === null || Math.floor(requestedEnd / step) * step !== end)) ||
      Object.keys(payload.series).length !== DETAILED_SERIES.length) {
    throw new Error("INVALID_RESPONSE");
  }
  const count = seconds / step + 1;
  const grid = Array.from({ length: count }, (_, index) => start + index * step);
  let latestIndex = -1;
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
    latestIndex = Math.max(latestIndex, previous);
    return values;
  });
  return { data: [grid, ...series], latestIndex, period, start, end, earliestEnd };
}

function summarizeDetailedValues(values) {
  const measurements = values.filter((value) => value !== null);
  if (!measurements.length) return null;

  return {
    min: Math.min(...measurements),
    average: measurements.reduce((total, value) => total + value, 0) / measurements.length,
    max: Math.max(...measurements),
  };
}

function detailedMetricsCsv(data) {
  const [timestamps, ...series] = data;
  const rows = [["timestamp_utc", ...DETAILED_SERIES.map(([key]) => key)].join(",")];
  for (const [index, timestamp] of timestamps.entries()) {
    const utc = new Date(timestamp * 1000).toISOString();
    rows.push([utc, ...series.map((values) => values[index] ?? "")].join(","));
  }
  return rows.join("\r\n") + "\r\n";
}
