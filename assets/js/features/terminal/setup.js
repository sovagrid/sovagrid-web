/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function terminalStartBlocker(server) {
  if (!server) return "server";
  if (!hubCanAdmin(server)) return "role";
  if (!server.online) return "offline";
  const policy = server.terminal_access;
  if (policy === undefined) return server.remote_commands_enabled === true ? null : "permission";
  if (!agentTerminalPolicy(policy)) {
    return "policy";
  }
  if (policy.enabled) return null;
  return policy.mode === "explicit" ? "terminal_permission" : "permission";
}

const TERMINAL_SETUP_MESSAGES = {
  server: "Выберите сервер, чтобы проверить доступ к терминалу.",
  role: "Для терминала нужна роль администратора на выбранном сервере.",
  offline: "Agent не на связи. Проверьте, что сервер включён и Agent отправляет метрики, затем обновите состояние.",
  permission: "Доступ к серверу ещё не разрешён. Разрешите его один раз, чтобы открыть консоль.",
  terminal_permission: "Доступ к интерактивному терминалу выключен в Hub.",
  policy: "Не удалось прочитать разрешение на терминал. Обновите панель и проверьте совместимость её версии с Hub.",
  agent: "Agent не запустил терминал. Проверьте его настройку или подключитесь через SSH.",
};

function renderTerminalSetup(terminal, blocker, slowStart) {
  const setup = $("terminalSetup");
  const button = $("terminalAgentFeaturesButton");
  const reason = blocker || (slowStart || terminal.closeReason === "agent_start_timeout" ? "agent" : null);
  const sessionInProgress = terminal.startInFlight || Boolean(terminal.pendingStart ||
    (terminal.sessionId && terminal.status !== "closed"));
  const canConfigure = Boolean(["terminal_permission", "agent"].includes(reason) &&
    !sessionInProgress && typeof agentFeaturesOpen === "function" && serverSetupAllowed());
  const enable = $("terminalEnableButton");
  enable.hidden = reason !== "permission" || sessionInProgress || !hubCanAdmin(terminalServer(terminal));
  $("terminalSshButton").hidden = !serverSetupAllowed();
  setup.hidden = !reason;
  button.hidden = !canConfigure;
  const message = $("terminalSetupStatus");
  const copy = reason ? TERMINAL_SETUP_MESSAGES[reason] : "";
  if (message.textContent !== copy) message.textContent = copy;
}

async function enableTerminalAccess() {
  const server = terminalServer();
  const button = $("terminalEnableButton");
  if (!server || !hubCanAdmin(server) || terminalStartBlocker(server) !== "permission" || button.disabled) return;
  if (!window.confirm(`Разрешить доступ к «${server.name || server.id}»? В этой версии разрешение включает терминал и отдельные команды Agent. Они выполняются без прав root.`)) return;
  const token = state.token, base = state.base;
  button.disabled = true;
  try {
    await request(`/api/v1/servers/${encodeURIComponent(server.id)}/commands`, {
      method: "POST", body: JSON.stringify({ enabled: true }),
    });
    if (state.token !== token || state.base !== base) return;
    await refresh();
    if (state.token === token && state.base === base && String(state.selectedId) === String(server.id)) openSelectedTerminal();
  } catch (error) {
    if (state.token === token && state.base === base) showError($("terminalError"), error.message || "Не удалось разрешить доступ.");
  } finally { button.disabled = false; }
}

async function openTerminalSetup() {
  const server = terminalServer();
  if (!server?.online || !hubCanAdmin(server) || !serverSetupAllowed() ||
      typeof agentFeaturesOpen !== "function" || $("terminalAgentFeaturesButton").hidden) return;
  const token = state.token, base = state.base;
  try {
    const reply = await request("/api/v1/agent-management");
    if (state.token !== token || state.base !== base || terminalServer()?.id !== server.id) return;
    if (!reply.servers.some((item) => item.id === server.id)) {
      showError($("terminalError"), "Этот сервер установлен вместе с Hub. Для обычной консоли вашего пользователя выберите «Войти по SSH»; мастер отдельных Agent здесь не требуется.");
      return;
    }
    void agentFeaturesOpen(server.id, null, { intent: "terminal" });
  } catch (error) {
    if (state.token === token && state.base === base) showError($("terminalError"), error.message || "Не удалось проверить настройку терминала.");
  }
}
