/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const test = require('node:test');
const { readWebSource } = require('./helpers/web-source.cjs');

function harness() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      textContent: '', style: {}, attributes: {},
      setAttribute(name, value) { this.attributes[name] = value; },
    });
    return elements.get(id);
  }
  const context = vm.createContext({ document: { getElementById: element } });
  vm.runInContext('const $ = (id) => document.getElementById(id)', context);
  for (const file of ['assets/js/core/http.js', 'assets/js/features/monitoring/overview.js'])
    vm.runInContext(readWebSource(file, 'utf8'), context, { filename: file });
  return { element, render: (server) => context.renderServerSummary(server) };
}

test('server summary uses actual telemetry and keeps an unavailable filesystem unknown', () => {
  const h = harness();
  h.render({ online: true, latest: { cpu_percent: 23, memory_percent: 54,
    disk_percent: 0, disk_total_bytes: 0 } });
  assert.equal(h.element('cpuValue').textContent, '23%');
  assert.equal(h.element('memoryValue').textContent, '54%');
  assert.equal(h.element('diskValue').textContent, '—');
  assert.equal(h.element('diskBar').style.width, '0%');
  assert.equal(h.element('heroTelemetry').attributes['data-freshness'], 'live');
});

test('disconnected server summary identifies its values as the previous report', () => {
  const h = harness();
  h.render({ online: false, last_seen: 1800000000,
    latest: { cpu_percent: 96, memory_percent: 42, disk_percent: 38 } });
  assert.equal(h.element('heroTelemetry').attributes['data-freshness'], 'stale');
  assert.match(h.element('heroTelemetryNote').textContent, /По последнему отчёту.*нет связи/);
  assert.equal(h.element('cpuValue').textContent, '96%');
  assert.equal(h.element('cpuBar').className, 'danger');
});

test('selecting a server without reports clears the former server summary', () => {
  const h = harness();
  h.render({ online: true, latest: { cpu_percent: 23, memory_percent: 54, disk_percent: 38 } });
  h.render({ online: false, last_seen: null });
  for (const name of ['cpu', 'memory', 'disk']) {
    assert.equal(h.element(name + 'Value').textContent, '—');
    assert.equal(h.element(name + 'Bar').style.width, '0%');
  }
  assert.equal(h.element('heroTelemetry').attributes['data-freshness'], 'waiting');
  assert.match(h.element('heroTelemetryNote').textContent, /Ожидание первого отчёта/);
});
