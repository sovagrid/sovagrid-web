/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const test = require('node:test');
const { readWebSource } = require('./helpers/web-source.cjs');

const context = vm.createContext({ $: () => null });
vm.runInContext(readWebSource('assets/js/features/monitoring/detailed-metrics.js', 'utf8'), context);

test('sparse range values leave gaps and malformed points cannot be plotted', () => {
  const target = '11111111-1111-4111-8111-111111111111';
  const data = { server_id: target, period: '1h', start: 5000, end: 8600, step_seconds: 15,
    series: { cpu_percent: [[5000, 11], [5030, 13]], memory_percent: [], disk_percent: [[8600, 89]] } };
  const result = context.alignDetailedMetrics(data, target, '1h');
  assert.equal(result.data[0].length, 241);
  assert.deepEqual(Array.from(result.data[1].slice(0, 4)), [11, null, 13, null]);
  assert.equal(result.data[2].every((value) => value === null), true);
  assert.equal(result.data[3].at(-1), 89);
  for (const points of [[[5001, 12]], [[5000, 101]], [[5015, 10], [5015, 20]], [[4985, 20]]]) {
    assert.throws(() => context.alignDetailedMetrics({ ...data, series: { ...data.series, cpu_percent: points } },
      target, '1h'), /INVALID_RESPONSE/);
  }
  assert.throws(() => context.alignDetailedMetrics(data, 'another-server', '1h'), /INVALID_RESPONSE/);
});
