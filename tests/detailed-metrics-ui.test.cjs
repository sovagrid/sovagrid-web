/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const test = require('node:test');
const { readWebSource } = require('./helpers/web-source.cjs');

const context = vm.createContext({});
vm.runInContext(readWebSource('assets/js/features/monitoring/detailed-metrics-data.js', 'utf8'), context);

test('sparse range values leave gaps and malformed points cannot be plotted', () => {
  const target = '11111111-1111-4111-8111-111111111111';
  const data = { server_id: target, period: '1h', start: 5000, end: 8600, step_seconds: 15,
    series: { cpu_percent: [[5000, 11], [5030, 13]], memory_percent: [], disk_percent: [[8600, 89]] } };
  const result = context.alignDetailedMetrics(data, target, '1h');
  assert.equal(result.data[0].length, 241);
  assert.deepEqual(Array.from(result.data[1].slice(0, 4)), [11, null, 13, null]);
  assert.equal(result.data[2].every((value) => value === null), true);
  assert.equal(result.data[3].at(-1), 89);
  assert.equal(result.latestIndex, 240);
  for (const points of [[[5001, 12]], [[5000, 101]], [[5015, 10], [5015, 20]], [[4985, 20]]]) {
    assert.throws(() => context.alignDetailedMetrics({ ...data, series: { ...data.series, cpu_percent: points } },
      target, '1h'), /INVALID_RESPONSE/);
  }
  assert.throws(() => context.alignDetailedMetrics(data, 'another-server', '1h'), /INVALID_RESPONSE/);
});

test('period summary uses zero measurements and leaves missing measurements out', () => {
  const summary = context.summarizeDetailedValues([null, 0, 15, null, 30]);
  assert.deepEqual({ ...summary }, { min: 0, average: 15, max: 30 });
  assert.deepEqual({ ...context.summarizeDetailedValues([null, 0, null]) }, { min: 0, average: 0, max: 0 });
  assert.equal(context.summarizeDetailedValues([null, null]), null);
});

test('historical payload must match the requested end snapped to the period grid', () => {
  const target = '11111111-1111-4111-8111-111111111111';
  const payload = {
    server_id: target, period: '1h', start: 3600, end: 7200, step_seconds: 15, earliest_end: 7207,
    series: { cpu_percent: [], memory_percent: [], disk_percent: [] },
  };
  const result = context.alignDetailedMetrics(payload, target, '1h', 7211);
  assert.equal(result.start, 3600);
  assert.equal(result.end, 7200);
  assert.equal(result.earliestEnd, 7207);
  assert.throws(() => context.alignDetailedMetrics(payload, target, '1h', 7230), /INVALID_RESPONSE/);
  assert.throws(() => context.alignDetailedMetrics({ ...payload, earliest_end: undefined }, target, '1h', 7211),
    /INVALID_RESPONSE/);
  assert.throws(() => context.alignDetailedMetrics({ ...payload, earliest_end: '7207' }, target, '1h'),
    /INVALID_RESPONSE/);
});

test('CSV preserves the query window, UTC timestamps, zeros and gaps', () => {
  const target = '11111111-1111-4111-8111-111111111111';
  const metric = { server_id: target, period: '1h', start: 0, end: 3600, step_seconds: 15,
    series: { cpu_percent: [[0, 0]], memory_percent: [[30, 9.25]], disk_percent: [] } };
  const result = context.alignDetailedMetrics(metric, target, '1h');
  const rows = context.detailedMetricsCsv(result.data).split('\r\n');
  assert.deepEqual(rows.slice(0, 4), [
    'timestamp_utc,cpu_percent,memory_percent,disk_percent',
    '1970-01-01T00:00:00.000Z,0,,',
    '1970-01-01T00:00:15.000Z,,,',
    '1970-01-01T00:00:30.000Z,,9.25,',
  ]);
  assert.equal(rows.at(-2), '1970-01-01T01:00:00.000Z,,,');
  assert.equal(rows.length, 243);
});
