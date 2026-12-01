/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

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
  if (/[\r\n\0]/.test(line)) {
    showError($("terminalInputError"), "Введите одну строку без переносов.");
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
