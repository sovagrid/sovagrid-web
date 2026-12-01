/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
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
    closeReason: null,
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

async function startTerminal() {
  const terminal = terminalClient;
  if (terminal.startInFlight || (terminal.sessionId && terminal.status !== "closed")) return;
  if (terminal.status === "closed") resetTerminal(false, terminal);
  const selected = terminalServer(terminal);
  const blocker = terminalStartBlocker(selected);
  if (!terminal.pendingStart && blocker) {
    terminal.error = TERMINAL_SETUP_MESSAGES[blocker];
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
  terminal.closeReason = null;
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
      const becameActive = terminal.status !== "active" && payload.state === "active";
      terminal.status = payload.state;
      if (payload.state === "active") terminal.pendingSince = null;
      terminal.closeReason = payload.state === "closed" ? payload.reason : null;
      terminal.reason = payload.state === "closed" ? terminalCloseReason(terminal.closeReason, payload.exit_code) : "";
      terminal.error = "";
      renderTerminalState(terminal);
      if (becameActive && terminal === terminalClient && state.view === "extras" && $("agentTerminalTools").open) terminal.term?.focus();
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
    permission_revoked: "Доступ к терминалу отозван.", session_revoked: "Вход в Hub завершён.",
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
