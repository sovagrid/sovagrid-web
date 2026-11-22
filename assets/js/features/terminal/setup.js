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
  if (!policy || typeof policy.enabled !== "boolean" || !["legacy", "explicit"].includes(policy.mode)) {
    return "policy";
  }
  if (policy.enabled) return null;
  return policy.mode === "explicit" ? "terminal_permission" : "permission";
}

const TERMINAL_SETUP_MESSAGES = {
  server: "Выберите сервер, чтобы проверить доступ к терминалу.",
  role: "Для терминала нужна роль администратора на выбранном сервере.",
  offline: "Agent не на связи. Проверьте, что сервер включён и Agent отправляет метрики, затем обновите состояние.",
  permission: "Hub пока не разрешает операции на этом сервере. Мастер покажет текущие разрешения Hub и Agent. Изменения вступят в силу после подтверждения.",
  terminal_permission: "Доступ к интерактивному терминалу выключен в Hub.",
  policy: "Не удалось прочитать разрешение на терминал. Обновите панель и проверьте совместимость её версии с Hub.",
  agent: "Agent не запустил терминал. Проверьте, включён ли интерактивный терминал на сервере.",
};

function renderTerminalSetup(terminal, blocker, slowStart) {
  const setup = $("terminalSetup");
  const button = $("terminalAgentFeaturesButton");
  const policy = terminalServer()?.terminal_access;
  const legacySetup = policy === undefined || policy?.mode === "legacy";
  const reason = blocker || (slowStart || terminal.closeReason === "agent_start_timeout" ? "agent" : null);
  const sessionInProgress = terminal.startInFlight || Boolean(terminal.pendingStart ||
    (terminal.sessionId && terminal.status !== "closed"));
  const canConfigure = Boolean(legacySetup && (!reason || reason === "permission" || reason === "agent") &&
    !sessionInProgress && typeof agentFeaturesOpen === "function" && serverSetupAllowed());

  setup.hidden = !reason && !canConfigure;
  button.hidden = !canConfigure;
  const message = $("terminalSetupStatus");
  const copy = reason ? TERMINAL_SETUP_MESSAGES[reason] : "Здесь можно проверить, разрешён ли терминал на Agent.";
  if (message.textContent !== copy) message.textContent = copy;
}

function openTerminalSetup() {
  const server = terminalServer();
  if (!server?.online || !hubCanAdmin(server) || !serverSetupAllowed() ||
      typeof agentFeaturesOpen !== "function" || $("terminalAgentFeaturesButton").hidden) return;
  void agentFeaturesOpen(server.id, null, { intent: "terminal" });
}
