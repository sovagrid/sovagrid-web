/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');

const { readWebSource } = require('./helpers/web-source.cjs');

const fleet = readWebSource('assets/js/features/servers/fleet-list.js', 'utf8');

function harness() {
  function element() {
    const listeners = new Map();
    return {
      value: '', textContent: '', hidden: false, children: [], attributes: {},
      addEventListener(event, listener) { listeners.set(event, listener); },
      dispatch(event) { listeners.get(event)(); },
      append(...children) { this.children.push(...children); },
      replaceChildren(...children) { this.children = children; },
      setAttribute(name, value) { this.attributes[name] = value; },
      focus() { this.focused = true; },
    };
  }

  const ids = ['serverList', 'serverCount', 'serverFilters', 'serverSearch',
    'serverStatusFilter', 'serverFilterStatus', 'serverFiltersClear', 'workspaceServerSelect'];
  const elements = Object.fromEntries(ids.map((id) => [id, element()]));
  elements.serverStatusFilter.value = 'all';
  const state = { servers: [], selectedId: null, firstLoad: true };
  const context = vm.createContext({
    state, $: (id) => elements[id], document: { createElement: element },
    request() { assert.fail('fleet filtering should not send a request'); },
  });
  vm.runInContext(fleet, context);
  context.bindServerFilters();
  context.bindServerPicker();
  const visibleNames = () => elements.serverList.children.map((button) => button.children[1].textContent);
  return { ...elements, state, context, visibleNames };
}

test('fleet search matches a Russian name or an ID and combines with reachability', () => {
  const ui = harness();
  const servers = [
    { id: 'EU-ALPHA', name: 'Йота', online: true, last_seen: 40 },
    { id: 'EU-BETA', name: 'Резерв', online: false, last_seen: 23 },
    { id: 'US-GAMMA', name: '', online: false, last_seen: null },
  ];
  Object.assign(ui.state, { servers, selectedId: 'EU-BETA', firstLoad: false });
  ui.context.renderSidebar();
  assert.deepEqual(ui.visibleNames(), ['Йота', 'Резерв', 'Сервер US-GAMMA']);
  assert.equal(ui.serverFilterStatus.textContent, '');
  assert.equal(ui.serverList.children[1].attributes['aria-current'], 'page');
  assert.equal(ui.serverList.children[1].attributes['aria-description'], 'Нет связи');
  assert.equal(ui.serverList.children[2].attributes['aria-description'], 'Ожидание агента');

  ui.serverSearch.value = '  и\u0306ОТА ';
  ui.serverSearch.dispatch('input');
  assert.deepEqual(ui.visibleNames(), ['Йота']);
  assert.equal(ui.serverFilterStatus.textContent, 'Показано 1 из 3');
  assert.equal(ui.state.selectedId, 'EU-BETA');
  assert.equal(ui.state.servers, servers);

  ui.serverSearch.value = 'eu-';
  ui.serverSearch.dispatch('input');
  ui.serverStatusFilter.value = 'offline';
  ui.serverStatusFilter.dispatch('change');
  assert.deepEqual(ui.visibleNames(), ['Резерв']);
  assert.equal(ui.serverList.children[0].attributes['aria-current'], 'page');

  ui.serverStatusFilter.value = 'pending';
  ui.serverStatusFilter.dispatch('change');
  assert.deepEqual(ui.visibleNames(), []);
  assert.match(ui.serverFilterStatus.textContent, /Серверы не найдены · 0 из 3/);

  ui.serverSearch.value = 'сервер';
  ui.serverSearch.dispatch('input');
  assert.deepEqual(ui.visibleNames(), ['Сервер US-GAMMA']);
  ui.serverFiltersClear.dispatch('click');
  assert.deepEqual(ui.visibleNames(), ['Йота', 'Резерв', 'Сервер US-GAMMA']);
  assert.equal(ui.serverSearch.focused, true);
  assert.equal(ui.serverStatusFilter.value, 'all');
  assert.equal(ui.serverFiltersClear.hidden, true);
  assert.equal(ui.serverCount.textContent, '3');
  assert.equal(ui.state.selectedId, 'EU-BETA');
});

test('session reset clears filters and empty fleets are distinct from empty results', () => {
  const ui = harness();
  ui.context.renderSidebar();
  assert.equal(ui.serverFilters.hidden, true);

  ui.state.firstLoad = false;
  ui.context.renderSidebar();
  assert.equal(ui.serverFilters.hidden, false);
  assert.equal(ui.serverFilterStatus.textContent, 'Нет доступных серверов.');
  assert.equal(ui.serverSearch.hidden, true);
  assert.equal(ui.serverStatusFilter.hidden, true);

  ui.serverSearch.value = 'имя из прежнего сеанса';
  ui.serverStatusFilter.value = 'online';
  ui.state.firstLoad = true;
  ui.context.resetServerFilters();
  assert.equal(ui.serverSearch.value, '');
  assert.equal(ui.serverStatusFilter.value, 'all');
  assert.equal(ui.serverFilterStatus.textContent, '');
  assert.equal(ui.serverFilters.hidden, true);
});

test('the header picker keeps the selected server while filters hide it and follows refreshed names', () => {
  const ui = harness();
  const servers = [
    { id: 'a', name: 'Основной', online: true },
    { id: 'b', name: 'Резерв', online: false },
  ];
  Object.assign(ui.state, { servers, selectedId: 'b', firstLoad: false });
  ui.context.renderSidebar();
  const picker = ui.workspaceServerSelect;
  assert.equal(picker.value, 'b');
  assert.equal(picker.disabled, false);
  assert.deepEqual(picker.children.map((option) => option.textContent), ['Основной', 'Резерв']);
  const options = picker.children;

  ui.serverSearch.value = 'Основной';
  ui.serverSearch.dispatch('input');
  assert.deepEqual(ui.visibleNames(), ['Основной']);
  assert.equal(picker.value, 'b');
  assert.equal(picker.children, options, 'filtering must not rebuild the open server picker');

  servers[1].name = 'Новый резерв';
  ui.context.renderSidebar();
  assert.equal(picker.children[1].textContent, 'Новый резерв');
  assert.equal(picker.value, 'b');

  const selections = [];
  ui.context.selectSidebarServer = (server) => selections.push(server);
  picker.value = 'a';
  picker.dispatch('change');
  assert.deepEqual(selections, [servers[0]]);
  assert.equal(picker.value, 'b', 'a rejected switch must keep the actual command target visible');
  picker.value = 'removed';
  picker.dispatch('change');
  assert.deepEqual(selections, [servers[0]], 'an unavailable option must not select a different server');
  assert.equal(picker.value, 'b');

  ui.state.servers = [];
  ui.state.selectedId = null;
  ui.context.renderSidebar();
  assert.equal(picker.children.length, 0);
  assert.equal(picker.value, '');
  assert.equal(picker.disabled, true);
});
