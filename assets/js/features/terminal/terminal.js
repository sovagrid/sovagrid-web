/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function terminalApiPath(serverId, sessionId = null) {
  const base = `/api/v1/servers/${encodeURIComponent(serverId)}/terminal/sessions`;
  return sessionId ? `${base}/${encodeURIComponent(sessionId)}` : base;
}

function terminalServer(terminal = terminalClient) {
  const id = terminal.serverId ?? terminal.pendingStart?.serverId ?? terminal.targetServerId ?? state.selectedId;
  return state.servers.find((server) => String(server.id) === String(id));
}

function terminalSessionCurrent(terminal, sessionId, generation) {
  return terminal.sessionId === sessionId && terminal.pollGeneration === generation &&
    terminal.token === state.token && terminal.base === state.base && Boolean(state.token);
}

function renderTerminalTabs() {
  const list = $("terminalTabs");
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
  const names = { idle: "Отключён", pending: "В очереди", starting: "Запускается", active: "Подключён",
    reconnecting: "Восстанавливаем", disconnected: "Нет связи", closing: "Закрывается", closed: "Завершён" };
  const badge = $("terminalStatusBadge");
  badge.textContent = names[terminal.status] || "Отключён";
  badge.className = `status-badge ${["disconnected", "closed"].includes(terminal.status) ? "offline" : terminal.status === "active" ? "" : "waiting"}`;
  const slowStart = ["pending", "starting"].includes(terminal.status) && terminal.pendingSince &&
    Date.now() - terminal.pendingSince > 30000;
  const note = slowStart ? "Agent не запустил PTY. Проверьте allow_remote_commands=true и allow_interactive_terminal=true на выбранном сервере." :
    terminal.reason || "Ввод и вывод доступны только в этой вкладке.";
  $("terminalTarget").textContent = server
    ? `${terminal.sessionId || terminal.pendingStart ? "Сессия сервера" : "Выбран сервер"}: ${String(server.name || server.id)}. ${note}`
    : "Выберите сервер с работающим Agent и разрешёнными командами.";
  const start = $("terminalStartButton");
  start.hidden = Boolean(terminal.sessionId && terminal.status !== "closed");
  start.textContent = terminal.pendingStart ? "Повторить открытие" : terminal.status === "closed" ? "Новая сессия" : "Открыть терминал";
  start.disabled = terminal.startInFlight || terminal.status === "closing" ||
    (!terminal.pendingStart && !Boolean(server?.online && server?.remote_commands_enabled));
  $("terminalReconnectButton").hidden = terminal.status !== "disconnected" || !terminal.sessionId;
  $("terminalCloseButton").hidden = !terminal.sessionId && !terminal.pendingStart;
  $("terminalCloseButton").disabled = terminal.status === "closing";
  for (const button of document.querySelectorAll("[data-terminal-key]")) {
    button.disabled = terminal.status !== "active";
  }
  const lineEnabled = terminal.status === "active" && Boolean(terminal.sessionId);
  $("terminalInput").disabled = !lineEnabled;
  $("terminalInputVisibility").disabled = !lineEnabled;
  $("terminalInputSend").disabled = !lineEnabled;
  if (terminal.status === "closed") $("terminalInput").value = "";
  if (terminal.error) showError($("terminalError"), terminal.error);
  else clearError($("terminalError"));
  renderTerminalTabs();
}

function bestEffortDeleteTerminalSession(base, token, serverId, sessionId) {
  if (!base || !token || !serverId || !sessionId) return;
  try {
    fetch(`${base}${terminalApiPath(serverId, sessionId)}`, { method: "DELETE",
      headers: { Authorization: `Bearer ${token}` }, cache: "no-store", keepalive: true }).catch(() => {});
  } catch { /* Hub also expires idle sessions. */ }
}

function resetTerminal(closeRemote = false, terminal = terminalClient, render = true) {
  const old = { base: terminal.base, token: terminal.token, serverId: terminal.serverId, sessionId: terminal.sessionId };
  terminal.pollGeneration++;
  terminal.pollAbort?.abort();
  terminal.pollAbort = null;
  if (terminal.inputTimer) clearTimeout(terminal.inputTimer);
  if (terminal.resizeTimer) clearTimeout(terminal.resizeTimer);
  terminal.resizeObserver?.disconnect();
  terminal.term?.dispose();
  if (terminal.screen?.remove) terminal.screen.remove();
  else if (terminalTabs.items.length === 1) $("terminalScreen").replaceChildren();
  if (terminal === terminalClient) {
    $("terminalInput").value = "";
    $("terminalInput").type = "text";
    $("terminalInputVisibility").textContent = "Скрыть";
    $("terminalInputVisibility").setAttribute("aria-label", "Скрыть ввод");
    $("terminalInputVisibility").setAttribute("aria-pressed", "false");
    clearError($("terminalInputError"));
  }
  Object.assign(terminal, { token: "", base: "", serverId: null, sessionId: null, status: "idle", reason: "", error: "",
    pendingStart: null, pendingSince: null, startInFlight: false, after: 0, nextSeq: 1, operations: [], sending: null,
    inputBuffer: "", inputTimer: null, pollAbort: null, term: null, fit: null, screen: null, resizeObserver: null, resizeTimer: null,
    cols: 80, rows: 24 });
  if (render) {
    if (terminal === terminalClient) renderTerminalControls();
    else renderTerminalTabs();
  }
  if (closeRemote) bestEffortDeleteTerminalSession(old.base, old.token, old.serverId, old.sessionId);
}

function resetAllTerminals(closeRemote = false) {
  const first = terminalTabs.items[0];
  for (const terminal of terminalTabs.items) resetTerminal(closeRemote, terminal, false);
  terminalTabs.items = [first];
  terminalClient = first;
  first.targetServerId = null;
  $("terminalScreen").replaceChildren();
}

function terminalPalette() {
  return document.documentElement?.dataset?.theme === "light"
    ? { background: "#f2f4f6", foreground: "#20252b", cursor: "#216f5f", selectionBackground: "#d7e6e0" }
    : { background: "#15181a", foreground: "#edf0f2", cursor: "#83d5bf", selectionBackground: "#374b46" };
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
  if (terminal !== terminalClient || !terminal.term || state.view !== "commands") return;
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

async function startTerminal() {
  const terminal = terminalClient;
  if (terminal.startInFlight || (terminal.sessionId && terminal.status !== "closed")) return;
  if (terminal.status === "closed") resetTerminal(false, terminal);
  const selected = terminalServer(terminal);
  if (!terminal.pendingStart && !Boolean(selected?.online && selected?.remote_commands_enabled)) {
    terminal.error = "Выберите подключённый сервер с разрешёнными командами.";
    renderTerminalState(terminal);
    return;
  }
  if (!terminal.pendingStart && terminalTabs.items.some((other) => other !== terminal &&
      String(other.serverId ?? other.pendingStart?.serverId) === String(selected.id) &&
      (other.sessionId || other.pendingStart) && other.status !== "closed")) {
    terminal.error = "На этом сервере уже открыта другая вкладка терминала. Переключитесь на неё или закройте её.";
    renderTerminalState(terminal);
    return;
  }
  terminal.error = "";
  try { createTerminalScreen(terminal); }
  catch (error) { terminal.error = error.message; renderTerminalState(terminal); return; }
  const pending = terminal.pendingStart || {
    serverId: selected.id, token: state.token, base: state.base, key: crypto.randomUUID(),
    cols: terminal.cols || 80, rows: terminal.rows || 24,
  };
  terminal.pendingStart = pending;
  terminal.startInFlight = true;
  terminal.status = "starting";
  terminal.reason = "";
  renderTerminalState(terminal);
  try {
    const payload = await request(terminalApiPath(pending.serverId), { method: "POST",
      headers: { "Idempotency-Key": pending.key }, body: JSON.stringify({ cols: pending.cols, rows: pending.rows }) });
    const session = payload.session;
    if (terminal.pendingStart !== pending || state.token !== pending.token || state.base !== pending.base) {
      if (session?.id && String(session.server_id) === String(pending.serverId))
        bestEffortDeleteTerminalSession(pending.base, pending.token, pending.serverId, session.id);
      return;
    }
    if (!session?.id || String(session.server_id) !== String(pending.serverId)) throw new Error("Hub вернул неверную сессию терминала.");
    terminal.serverId = pending.serverId;
    terminal.sessionId = session.id;
    terminal.token = pending.token;
    terminal.base = pending.base;
    terminal.pendingStart = null;
    terminal.targetServerId = pending.serverId;
    terminal.status = ["pending", "starting", "active"].includes(session.state) ? session.state : "pending";
    terminal.pendingSince = Date.now();
    terminal.after = 0;
    terminal.nextSeq = 1;
    terminal.operations = [];
    renderTerminalState(terminal);
    if (terminal.cols !== pending.cols || terminal.rows !== pending.rows) {
      terminal.cols = pending.cols;
      terminal.rows = pending.rows;
      fitTerminalFor(terminal);
    }
    void pollTerminalFor(terminal);
  } catch (error) {
    if (terminal.pendingStart === pending && state.token === pending.token && state.base === pending.base) {
      terminal.status = "disconnected";
      terminal.reason = "Ответ о создании сессии не получен. Повтор использует тот же ключ.";
      terminal.error = error.message || "Не удалось открыть терминал.";
      renderTerminalState(terminal);
    }
  } finally {
    if (terminal.pendingStart === pending || terminal.sessionId) {
      terminal.startInFlight = false;
      renderTerminalState(terminal);
    }
  }
}

async function pollTerminal() {
  return pollTerminalFor(terminalClient);
}

function renderTerminalState(terminal) {
  if (terminal === terminalClient) renderTerminalControls();
  else renderTerminalTabs();
}

async function pollTerminalFor(terminal) {
  if (!terminal.sessionId || terminal.pollAbort) return;
  const sessionId = terminal.sessionId, generation = ++terminal.pollGeneration;
  const controller = new AbortController();
  terminal.pollAbort = controller;
  while (terminalSessionCurrent(terminal, sessionId, generation)) {
    try {
      const payload = await request(`${terminalApiPath(terminal.serverId, sessionId)}/events?after=${terminal.after}`,
        { signal: controller.signal, timeoutMs: 23000 });
      if (!terminalSessionCurrent(terminal, sessionId, generation)) break;
      if (!Array.isArray(payload.events) || !Number.isSafeInteger(payload.next_after) || payload.next_after < terminal.after ||
          !["pending", "starting", "active", "closed"].includes(payload.state)) throw new Error("Hub вернул неверное событие терминала.");
      for (const event of payload.events) {
        if (!terminalSessionCurrent(terminal, sessionId, generation)) break;
        if (event.type !== "output" || !Number.isSafeInteger(event.seq) || event.seq <= terminal.after ||
            event.seq > payload.next_after) throw new Error("Hub вернул неверный порядок вывода терминала.");
        const bytes = base64UrlDecode(event.data, null, 65536);
        terminal.term?.write(bytes);
        terminal.after = event.seq;
      }
      if (!terminalSessionCurrent(terminal, sessionId, generation)) break;
      terminal.after = payload.next_after;
      terminal.status = payload.state;
      if (payload.state === "active") terminal.pendingSince = null;
      terminal.reason = payload.state === "closed" ? terminalCloseReason(payload.reason, payload.exit_code) : "";
      terminal.error = "";
      renderTerminalState(terminal);
      if (payload.state === "closed") break;
      void drainTerminalOperationsFor(terminal);
    } catch (error) {
      if (!terminalSessionCurrent(terminal, sessionId, generation)) break;
      if ([403, 404, 409].includes(error.status)) {
        terminal.status = "closed";
        terminal.reason = error.status === 403 ? "Разрешение на терминал отозвано." :
          error.status === 409 ? "Вывод устарел; откройте новую сессию." : "Сессия больше не существует; откройте новую.";
      } else {
        terminal.status = "disconnected";
        terminal.reason = "Связь прервалась. Восстановление продолжит вывод с прежнего места.";
      }
      terminal.error = error.message || "Не удалось получить вывод терминала.";
      renderTerminalState(terminal);
      break;
    }
  }
  if (terminal.pollAbort === controller) terminal.pollAbort = null;
}

function terminalCloseReason(reason, exitCode) {
  const reasons = { process_exit: "Процесс завершился.", closed: "Сессия закрыта.",
    browser_idle: "Сессия закрыта после 90 секунд без связи с браузером.",
    time_limit: "Истекло время сессии (30 минут).", output_overflow: "Буфер вывода переполнен.",
    input_overflow: "Буфер ввода переполнен.", agent_start_timeout: "Агент не запустил терминал вовремя.",
    permission_revoked: "Разрешение на команды отозвано.", session_revoked: "Вход в Hub завершён.",
    output_cursor_lost: "Вывод устарел; откройте новую сессию.", control_cursor_lost: "Порядок ввода нарушен." };
  return `${reasons[reason] || "Сессия завершена."}${Number.isInteger(exitCode) ? ` Код выхода: ${exitCode}.` : ""}`;
}

function reconnectTerminal() {
  if (!terminalClient.sessionId || terminalClient.status !== "disconnected") return;
  terminalClient.status = "reconnecting";
  terminalClient.reason = "Проверяем состояние сессии и непрочитанный вывод.";
  terminalClient.error = "";
  renderTerminalControls();
  void pollTerminalFor(terminalClient);
}

function queueTerminalInput(data) {
  queueTerminalInputFor(terminalClient, data);
}

function queueTerminalInputFor(terminal, data) {
  if (terminal !== terminalClient || terminal.status !== "active" || !terminal.sessionId || typeof data !== "string" || !data) return;
  terminal.inputBuffer += data;
  if (terminal.inputTimer) clearTimeout(terminal.inputTimer);
  terminal.inputTimer = setTimeout(() => flushTerminalInputFor(terminal), 18);
  if (terminal.inputBuffer.length >= 3000) flushTerminalInputFor(terminal);
}

function flushTerminalInput() {
  flushTerminalInputFor(terminalClient);
}

function flushTerminalInputFor(terminal) {
  if (terminal.inputTimer) clearTimeout(terminal.inputTimer);
  terminal.inputTimer = null;
  if (!terminal.inputBuffer || !terminal.sessionId) return;
  const bytes = new TextEncoder().encode(terminal.inputBuffer);
  terminal.inputBuffer = "";
  for (let offset = 0; offset < bytes.length; offset += 4096) {
    terminal.operations.push({ kind: "input", body: { data: base64UrlEncode(bytes.subarray(offset, offset + 4096)) }, seq: null });
  }
  void drainTerminalOperationsFor(terminal);
}

async function drainTerminalOperations() {
  return drainTerminalOperationsFor(terminalClient);
}

async function drainTerminalOperationsFor(terminal) {
  if (terminal.sending || !terminal.sessionId || !["pending", "starting", "active"].includes(terminal.status)) return;
  const run = Symbol("terminal-send");
  terminal.sending = run;
  const sessionId = terminal.sessionId, token = terminal.token, base = terminal.base;
  try {
    while (terminal.operations.length && terminal.sessionId === sessionId && terminal.token === state.token &&
           terminal.base === state.base && ["pending", "starting", "active"].includes(terminal.status)) {
      const operation = terminal.operations[0];
      if (!operation.seq) operation.seq = terminal.nextSeq;
      const payload = await request(`${terminalApiPath(terminal.serverId, sessionId)}/${operation.kind}`, {
        method: "POST", body: JSON.stringify({ seq: operation.seq, ...operation.body }), timeoutMs: 16000,
      });
      if (terminal.sessionId !== sessionId || token !== state.token || base !== state.base ||
          !["pending", "starting", "active"].includes(terminal.status)) break;
      if (payload.accepted !== true || payload.next_seq !== operation.seq) throw new Error("Hub не подтвердил ввод терминала.");
      if (terminal.operations[0] !== operation) break;
      terminal.operations.shift();
      terminal.nextSeq++;
    }
  } catch (error) {
    if (terminal.sessionId === sessionId && token === state.token && base === state.base &&
        ["pending", "starting", "active"].includes(terminal.status)) {
      terminal.status = [403, 404, 409].includes(error.status) ? "closed" : "disconnected";
      terminal.reason = error.status === 403 ? "Разрешение на терминал отозвано." :
        error.status === 404 ? "Сессия больше не существует." :
          error.status === 409 ? "Нарушен порядок ввода; откройте новую сессию." :
            "Не удалось отправить ввод. При восстановлении повторится тот же пакет.";
      terminal.pollGeneration++;
      terminal.pollAbort?.abort();
      terminal.pollAbort = null;
      terminal.error = error.message || "Не удалось отправить ввод терминала.";
      renderTerminalState(terminal);
    }
  } finally { if (terminal.sending === run) terminal.sending = null; }
}

async function closeTerminal() {
  return closeTerminalClient(terminalClient);
}

async function closeTerminalClient(terminal) {
  if (terminal.status === "closing") return false;
  if (!terminal.sessionId) { resetTerminal(false, terminal); return true; }
  const sessionId = terminal.sessionId, token = terminal.token, base = terminal.base, serverId = terminal.serverId;
  terminal.status = "closing";
  terminal.error = "";
  terminal.inputBuffer = "";
  terminal.operations = [];
  if (terminal === terminalClient) {
    $("terminalInput").value = "";
    $("terminalInput").type = "text";
    $("terminalInputVisibility").textContent = "Скрыть";
    $("terminalInputVisibility").setAttribute("aria-label", "Скрыть ввод");
    $("terminalInputVisibility").setAttribute("aria-pressed", "false");
  }
  if (terminal.inputTimer) clearTimeout(terminal.inputTimer);
  terminal.inputTimer = null;
  terminal.pollGeneration++;
  terminal.pollAbort?.abort();
  terminal.pollAbort = null;
  renderTerminalState(terminal);
  try {
    await request(terminalApiPath(serverId, sessionId), { method: "DELETE", timeoutMs: 12000 });
    if (terminal.sessionId === sessionId && token === state.token && base === state.base) resetTerminal(false, terminal);
    return true;
  } catch (error) {
    if (error.status === 404) {
      if (terminal.sessionId === sessionId && token === state.token && base === state.base) resetTerminal(false, terminal);
      return true;
    }
    if (state.token === token && state.base === base && terminal.sessionId === sessionId) {
      terminal.status = "disconnected";
      terminal.reason = "Закрытие не подтверждено. Повторите закрытие сессии.";
      terminal.error = error.message || "Не удалось закрыть терминал.";
      renderTerminalState(terminal);
    }
    return false;
  }
}

function sendTerminalKey(key) {
  if (key === "focus") { terminalClient.term?.focus(); return; }
  const bytes = { esc: "\x1b", tab: "\t", "ctrl-c": "\x03", "ctrl-d": "\x04", "ctrl-l": "\x0c", "ctrl-z": "\x1a",
    up: "\x1b[A", down: "\x1b[B", left: "\x1b[D", right: "\x1b[C", home: "\x1b[H", end: "\x1b[F",
    pageup: "\x1b[5~", pagedown: "\x1b[6~", enter: "\r" };
  if (Object.hasOwn(bytes, key)) queueTerminalInput(bytes[key]);
  terminalClient.term?.focus();
}

function sendTerminalLine(event) {
  event.preventDefault();
  clearError($("terminalInputError"));
  const field = $("terminalInput");
  if (terminalClient.status !== "active" || !terminalClient.sessionId) {
    showError($("terminalInputError"), "Сначала откройте терминал и дождитесь подключения.");
    return;
  }
  const line = field.value;
  if (!line || /[\r\n\0]/.test(line)) {
    showError($("terminalInputError"), "Введите одну строку без переносов. Пустой Enter доступен в ряду клавиш ниже.");
    return;
  }
  field.value = "";
  queueTerminalInput(`${line}\r`);
  field.focus?.();
}

function toggleTerminalLineVisibility() {
  const field = $("terminalInput"), button = $("terminalInputVisibility");
  field.type = field.type === "password" ? "text" : "password";
  const hidden = field.type === "password";
  button.textContent = hidden ? "Показать" : "Скрыть";
  button.setAttribute("aria-label", hidden ? "Показать ввод" : "Скрыть ввод");
  button.setAttribute("aria-pressed", String(hidden));
  field.focus?.();
}

function rejectMultilineTerminalPaste(event) {
  if (/[\r\n\0]/.test(event.clipboardData?.getData("text") || "")) {
    event.preventDefault();
    showError($("terminalInputError"), "Вставьте одну строку. Несколько команд можно отправить по одной.");
  } else clearError($("terminalInputError"));
}
