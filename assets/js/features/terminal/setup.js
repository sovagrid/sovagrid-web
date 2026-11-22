/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function terminalStartBlocker(server) {
  if (!server) return "server";
  if (!hubCanAdmin(server)) return "role";
  if (!server.online) return "offline";
  if (!server.remote_commands_enabled) return "permission";
  return null;
}

const TERMINAL_SETUP_MESSAGES = {
  server: "Выберите сервер, чтобы проверить доступ к терминалу.",
  role: "Для терминала нужна роль администратора на выбранном сервере.",
  offline: "Agent не на связи. Проверьте, что сервер включён и Agent отправляет метрики, затем обновите состояние.",
  permission: "Hub пока не разрешает операции на этом сервере. Мастер покажет текущие разрешения Hub и Agent. Изменения вступят в силу после подтверждения.",
  agent: "Agent не запустил терминал. Проверьте в мастере, включён ли интерактивный терминал на сервере.",
};

function renderTerminalSetup(terminal, blocker, slowStart) {
  const setup = $("terminalSetup");
  const button = $("terminalAgentFeaturesButton");
  const reason = blocker || (slowStart || terminal.closeReason === "agent_start_timeout" ? "agent" : null);
  const sessionInProgress = terminal.startInFlight || Boolean(terminal.pendingStart ||
    (terminal.sessionId && terminal.status !== "closed"));
  const canConfigure = Boolean((!reason || reason === "permission" || reason === "agent") &&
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
