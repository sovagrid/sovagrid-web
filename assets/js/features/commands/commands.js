/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

async function acknowledgeIncident(id, button) {
  if (!hubCanAcknowledge()) return;
  button.disabled = true;
  try { await request(`/api/v1/incidents/${encodeURIComponent(id)}/ack`, { method: "POST", body: "{}" }); await refresh(); }
  catch (error) { showError($("globalError"), error.message || "Не удалось подтвердить событие."); button.disabled = false; }
}

async function toggleCommands() {
  const server = selectedServer();
  if (!server) return;
  const enabled = !Boolean(server.remote_commands_enabled);
  if (enabled && !window.confirm(`Разрешить постановку команд для «${server.name}»? Агент также требует отдельного локального разрешения.`)) return;
  const button = $("commandPermissionButton"); button.disabled = true;
  try {
    await request(`/api/v1/servers/${encodeURIComponent(server.id)}/commands`, { method: "POST", body: JSON.stringify({ enabled }) });
    await refresh();
  } catch (error) { showError($("globalError"), error.message || "Не удалось изменить доступ к командам."); }
  finally { button.disabled = false; }
}

function prepareCommand(event) {
  event.preventDefault();
  clearError($("commandError"));
  const server = selectedServer();
  const command = $("commandInput").value.trim();
  if (!server || !server.online || !server.remote_commands_enabled) { showError($("commandError"), "Сервер должен быть на связи, а команды — разрешены в Hub."); return; }
  if (!command || new TextEncoder().encode(command).length > 2048) { showError($("commandError"), "Введите команду длиной до 2048 байт."); return; }
  let commandKey;
  try { commandKey = crypto.randomUUID(); }
  catch { showError($("commandError"), "Не удалось создать ключ операции. Откройте панель через HTTPS или localhost."); return; }
  state.pendingCommand = command;
  state.pendingServerId = server.id;
  state.pendingCommandKey = commandKey;
  $("confirmCommandServer").textContent = `Сервер: ${String(server.name || server.id)}`;
  $("confirmCommandText").textContent = command;
  clearError($("confirmCommandError"));
  $("confirmCommandDialog").showModal();
}

async function runCommand() {
  if (state.commandSubmitting) return;
  const server = selectedServer();
  const command = state.pendingCommand;
  if (!server || !command || !state.pendingCommandKey || String(server.id) !== String(state.pendingServerId)) {
    showError($("confirmCommandError"), "Выбранный сервер изменился. Закройте окно и проверьте команду заново.");
    return;
  }
  if (!server.remote_commands_enabled || !server.online) {
    showError($("confirmCommandError"), "Сервер недоступен или выполнение команд отключено. Проверьте состояние сервера.");
    return;
  }
  state.commandSubmitting = true;
  const commandKey = state.pendingCommandKey, sessionToken = state.token, sessionBase = state.base;
  state.submittingCommandKey = commandKey;
  const currentSubmission = () => state.submittingCommandKey === commandKey && state.token === sessionToken && state.base === sessionBase;
  $("runCommandButton").disabled = true;
  $("cancelCommandButton").disabled = true;
  let queued = false;
  try {
    await request(`/api/v1/servers/${encodeURIComponent(server.id)}/jobs`, {
      method: "POST",
      headers: { "Idempotency-Key": commandKey },
      body: JSON.stringify({ command }),
    });
    if (!currentSubmission()) return;
    queued = true;
    state.pendingCommand = "";
    state.pendingServerId = null;
    state.pendingCommandKey = null;
    $("commandInput").value = "";
    $("confirmCommandText").textContent = "";
    $("confirmCommandDialog").close();
  } catch (error) {
    if (!currentSubmission()) return;
    const uncertain = error.status === undefined && Boolean(state.token);
    const message = uncertain
      ? "Ответ на отправку не получен. Команда могла попасть в очередь. Проверьте задания; повторное нажатие «Выполнить» использует тот же ключ и не создаст вторую команду."
      : error.message || "Не удалось отправить команду.";
    if ($("confirmCommandDialog").open) showError($("confirmCommandError"), message);
    else if (state.token) showError($("globalError"), message);
    if (uncertain) void refresh();
  } finally {
    if (state.submittingCommandKey === commandKey) {
      state.commandSubmitting = false;
      state.submittingCommandKey = null;
      $("runCommandButton").disabled = false;
      $("cancelCommandButton").disabled = false;
    }
  }
  if (queued) await refresh();
}
