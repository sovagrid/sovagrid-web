/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function reusableTerminal(terminal) {
  return terminal.status === "closed" || !terminalServer(terminal) ||
    (!terminal.sessionId && !terminal.pendingStart && !terminal.startInFlight);
}

function terminalHasRoom(server) {
  return terminalTabs.items.some((item) => String(terminalServer(item)?.id) === String(server.id) ||
    reusableTerminal(item)) || terminalTabs.items.length < TERMINAL_TAB_LIMIT;
}

function openSelectedTerminal() {
  const server = selectedServer();
  if (!server || !state.token || (state.view !== "commands" &&
      !(state.view === "extras" && $("agentTerminalTools").open))) return;
  let terminal = terminalTabs.items.find((item) => String(terminalServer(item)?.id) === String(server.id));
  if (!terminal) {
    terminal = terminalTabs.items.find(reusableTerminal);
    if (terminal) resetTerminal(true, terminal, false);
    else {
      if (!terminalHasRoom(server)) return;
      terminal = newTerminalClient(terminalTabs.nextId++, server.id);
      terminalTabs.items.push(terminal);
    }
    terminal.targetServerId = server.id;
  }
  activateTerminalTab(terminal);
  // Only an explicit visit starts a shell. Refreshing metrics must not reopen
  // a session the user deliberately closed or retry an uncertain start.
  if (terminal.status === "idle" && !terminalStartBlocker(server)) void startTerminal();
  else terminal.term?.focus();
}

function renderTerminalTabs() {
  const list = $("terminalTabs");
  $("terminalTabBar").hidden = terminalTabs.items.length < 2;
  $("terminalCapacityNote").hidden = terminalTabs.items.length < TERMINAL_TAB_LIMIT;
  for (const terminal of terminalTabs.items) {
    if (!terminal.tabNode) {
      const item = document.createElement("div");
      item.setAttribute("role", "presentation");
      const select = document.createElement("button");
      select.type = "button";
      select.id = `terminal-tab-${terminal.id}`;
      select.className = "terminal-tab-select";
      select.setAttribute("role", "tab");
      select.setAttribute("aria-controls", "terminalScreen");
      const dot = document.createElement("span");
      dot.setAttribute("aria-hidden", "true");
      const title = document.createElement("span");
      title.className = "terminal-tab-title";
      select.append(dot, title);
      select.addEventListener("click", () => activateTerminalTab(terminal));
      select.addEventListener("keydown", (event) => {
        let index = terminalTabs.items.indexOf(terminal);
        if (event.key === "ArrowRight") index = (index + 1) % terminalTabs.items.length;
        else if (event.key === "ArrowLeft") index = (index - 1 + terminalTabs.items.length) % terminalTabs.items.length;
        else if (event.key === "Home") index = 0;
        else if (event.key === "End") index = terminalTabs.items.length - 1;
        else return;
        event.preventDefault();
        activateTerminalTab(terminalTabs.items[index], true);
      });
      const close = document.createElement("button");
      close.type = "button";
      close.className = "terminal-tab-close";
      close.textContent = "×";
      close.addEventListener("click", () => { void closeTerminalTab(terminal); });
      item.append(select, close);
      Object.assign(terminal, { tabNode: item, tabSelect: select, tabClose: close, tabDot: dot, tabTitle: title });
    }
    const item = terminal.tabNode, select = terminal.tabSelect, close = terminal.tabClose;
    item.className = `terminal-tab ${terminal === terminalClient ? "active" : ""}`;
    select.setAttribute("aria-selected", String(terminal === terminalClient));
    select.tabIndex = terminal === terminalClient ? 0 : -1;
    const name = terminalServer(terminal);
    const label = name ? String(name.name || name.id) : `Терминал ${terminal.id}`;
    select.setAttribute("aria-label", `${label}, ${terminalStatusName(terminal.status)}`);
    terminal.tabDot.className = `terminal-tab-dot ${terminal.status}`;
    terminal.tabTitle.textContent = label;
    close.setAttribute("aria-label", `Закрыть вкладку ${label}`);
    close.disabled = terminal.status === "closing";
  }
  if (list.children.length !== terminalTabs.items.length ||
      terminalTabs.items.some((terminal, index) => list.children[index] !== terminal.tabNode)) {
    list.replaceChildren(...terminalTabs.items.map((terminal) => terminal.tabNode));
  }
  const add = $("terminalAddTabButton");
  add.disabled = terminalTabs.items.length >= TERMINAL_TAB_LIMIT;
  add.title = add.disabled ? `Доступно не больше ${TERMINAL_TAB_LIMIT} вкладок` : "Открыть вкладку для выбранного сервера";
}

function terminalStatusName(status) {
  return { idle: "отключён", pending: "в очереди", starting: "запускается", active: "подключён",
    reconnecting: "восстанавливается", disconnected: "нет связи", closing: "закрывается", closed: "завершён" }[status] || "отключён";
}

function activateTerminalTab(terminal, focus = false) {
  if (!terminalTabs.items.includes(terminal)) return;
  $("terminalInput").value = "";
  $("terminalInput").type = "text";
  $("terminalInputVisibility").textContent = "Скрыть";
  $("terminalInputVisibility").setAttribute("aria-label", "Скрыть ввод");
  $("terminalInputVisibility").setAttribute("aria-pressed", "false");
  clearError($("terminalInputError"));
  terminalClient = terminal;
  const server = terminalServer(terminal);
  if (server && String(state.selectedId) !== String(server.id)) {
    state.selectedId = server.id;
    syncSelectedServerPanels();
    renderSidebar();
    renderServer(server);
    renderJobs();
  }
  for (const item of terminalTabs.items) if (item.screen) item.screen.hidden = item !== terminal;
  $("terminalScreen").setAttribute("aria-labelledby", `terminal-tab-${terminal.id}`);
  renderTerminalControls();
  if (state.view === "commands") setTimeout(fitTerminal, 0);
  if (focus) $("terminalTabs").querySelector?.('[role="tab"][aria-selected="true"]')?.focus();
}

function addTerminalTab() {
  if (terminalTabs.items.length >= TERMINAL_TAB_LIMIT) return;
  const terminal = newTerminalClient(terminalTabs.nextId++, state.selectedId);
  terminalTabs.items.push(terminal);
  activateTerminalTab(terminal, true);
}

async function closeTerminalTab(terminal) {
  if (!terminalTabs.items.includes(terminal) || terminal.status === "closing") return;
  if (!(await closeTerminalClient(terminal))) return;
  if (!terminalTabs.items.includes(terminal)) return;
  if (terminalTabs.items.length === 1) return;
  const index = terminalTabs.items.indexOf(terminal);
  terminalTabs.items.splice(index, 1);
  if (terminalClient === terminal) activateTerminalTab(terminalTabs.items[Math.max(0, index - 1)], true);
  else renderTerminalTabs();
}

function renderTerminalControls() {
  const terminal = terminalClient, server = terminalServer();
  $("commandServerName").textContent = server ? String(server.name || server.id) : "Выберите сервер";
  const blocker = terminalStartBlocker(server);
  const names = { idle: "Отключён", pending: "В очереди", starting: "Запускается", active: "Подключён",
    reconnecting: "Восстанавливаем", disconnected: "Нет связи", closing: "Закрывается", closed: "Завершён" };
  const badge = $("terminalStatusBadge");
  badge.textContent = names[terminal.status] || "Отключён";
  badge.className = `status-badge ${["disconnected", "closed"].includes(terminal.status) ? "offline" : terminal.status === "active" ? "" : "waiting"}`;
  const slowStart = ["pending", "starting"].includes(terminal.status) && terminal.pendingSince &&
    Date.now() - terminal.pendingSince > 30000;
  const note = terminal.reason || (["pending", "starting"].includes(terminal.status) ? "Подключаемся…" : "");
  $("terminalTarget").textContent = server
    ? note
    : "Сервер для терминала не выбран.";
  $("terminalTarget").hidden = !$("terminalTarget").textContent;
  const start = $("terminalStartButton");
  start.hidden = Boolean(blocker) || terminal.startInFlight ||
    Boolean(terminal.sessionId && terminal.status !== "closed");
  start.textContent = terminal.pendingStart ? "Повторить подключение" : terminal.status === "closed" ? "Подключиться снова" : "Подключиться";
  start.disabled = terminal.startInFlight || terminal.status === "closing" ||
    (!terminal.pendingStart && Boolean(blocker));
  renderTerminalSetup(terminal, blocker, slowStart);
  $("terminalReconnectButton").hidden = terminal.status !== "disconnected" || !terminal.sessionId;
  $("terminalCloseButton").hidden = !terminal.sessionId && !terminal.pendingStart;
  $("terminalCloseButton").disabled = terminal.status === "closing";
  for (const button of document.querySelectorAll("[data-terminal-key]")) {
    button.disabled = terminal.status !== "active";
  }
  const lineEnabled = terminal.status === "active" && Boolean(terminal.sessionId);
  $("terminalScreen").hidden = !terminal.term;
  $("terminalInputForm").hidden = !lineEnabled;
  $("terminalKeys").hidden = !lineEnabled;
  $("terminalHelp").hidden = !lineEnabled;
  $("terminalInput").disabled = !lineEnabled;
  $("terminalInputVisibility").disabled = !lineEnabled;
  $("terminalInputSend").disabled = !lineEnabled;
  if (terminal.status === "closed") $("terminalInput").value = "";
  if (terminal.error) showError($("terminalError"), terminal.error);
  else clearError($("terminalError"));
  renderTerminalTabs();
}

function terminalPalette() {
  return document.documentElement?.dataset?.theme === "light"
    ? { background: "#ffffff", foreground: "#24292e", cursor: "#29333c", selectionBackground: "#d7dce1" }
    : { background: "#202226", foreground: "#eceef0", cursor: "#eceef0", selectionBackground: "#41464e" };
}

function createTerminalScreen(terminalClientForTab = terminalClient) {
  if (terminalClientForTab.term) return;
  if (!globalThis.Terminal || !globalThis.FitAddon?.FitAddon) {
    throw new Error("Компонент терминала не загрузился. Обновите страницу.");
  }
  const client = terminalClientForTab;
  const screen = document.createElement("div");
  screen.className = "terminal-instance-screen";
  screen.hidden = client !== terminalClient;
  $("terminalScreen").append(screen);
  const terminal = new Terminal({ cursorBlink: true, scrollback: 3000, convertEol: false,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", fontSize: 13,
    theme: terminalPalette() });
  const fit = new FitAddon.FitAddon();
  terminal.loadAddon(fit);
  terminal.open(screen);
  terminal.onData((data) => queueTerminalInputFor(client, data));
  client.term = terminal;
  client.fit = fit;
  client.screen = screen;
  if (globalThis.ResizeObserver) {
    client.resizeObserver = new ResizeObserver(() => {
      if (client.resizeTimer) clearTimeout(client.resizeTimer);
      client.resizeTimer = setTimeout(() => fitTerminalFor(client), 80);
    });
    client.resizeObserver.observe(screen);
  }
  fitTerminalFor(client);
  // xterm measures its cell size after the first paint. Fit again once those
  // measurements exist, especially when opening a terminal on a narrow phone.
  globalThis.requestAnimationFrame?.(() => fitTerminalFor(client));
}

function fitTerminal() {
  fitTerminalFor(terminalClient);
}

function fitTerminalFor(terminal) {
  if (terminal !== terminalClient || !terminal.term || !["commands", "extras"].includes(state.view)) return;
  const screen = terminal.screen;
  if (screen.hidden || screen.getBoundingClientRect?.().width === 0) return;
  try { terminal.fit.fit(); }
  catch { return; }
  const cols = Math.max(20, Math.min(300, terminal.term.cols || 80));
  const rows = Math.max(10, Math.min(120, terminal.term.rows || 24));
  if (terminal.sessionId && (cols !== terminal.cols || rows !== terminal.rows)) {
    terminal.cols = cols; terminal.rows = rows;
    const last = terminal.operations.at(-1);
    if (last?.kind === "resize" && !last.seq) last.body = { cols, rows };
    else terminal.operations.push({ kind: "resize", body: { cols, rows }, seq: null });
    void drainTerminalOperationsFor(terminal);
  } else { terminal.cols = cols; terminal.rows = rows; }
}
