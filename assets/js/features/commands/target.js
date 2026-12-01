/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function renderCommandServer(server) {
  if (!server) return;
  $("commandServerName").textContent = String(server.name || server.id);
  $("commandToolsTarget").textContent = `Сервер: ${String(server.name || server.id)}`;
  const status = $("commandServerStatus");
  status.textContent = server.online ? "На связи" : "Нет связи";
  status.className = `status-badge ${server.online ? "" : "offline"}`;
  const enabled = Boolean(server.remote_commands_enabled);
  $("commandPermissionTitle").textContent = enabled ? "Разрешено в Hub" : "Команды отключены в Hub";
  $("commandPermissionDescription").textContent = enabled
    ? "Допуск Hub включён. Если Agent ещё не разрешает команды, настройте его ниже по SSH."
    : "Для работы нужны допуск Hub и локальное разрешение Agent. Их можно проверить и согласованно настроить по SSH.";
  $("commandPermissionButton").textContent = enabled ? "Отключить в Hub" : "Разрешить в Hub";
  $("prepareCommandButton").disabled = !enabled || !server.online;
}

function jobState(job) {
  const labels = { queued: "В очереди", delivered: "Выполняется", succeeded: "Успешно", failed: "Ошибка", timed_out: "Превышено время", output_limited: "Вывод ограничен", cancelled: "Отменено" };
  return labels[job.state] || String(job.state || "Неизвестно");
}
