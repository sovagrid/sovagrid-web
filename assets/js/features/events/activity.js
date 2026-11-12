/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function renderEvents() {
  const items = state.incidents.filter((item) => String(item.server_id) === String(state.selectedId))
    .sort((a, b) => Number(b.updated_at || 0) - Number(a.updated_at || 0));
  $("eventsCount").textContent = String(items.filter((item) => item.state === "firing").length);
  $("navIncidentCount").textContent = $("eventsCount").textContent;
  const list = $("eventsList"); list.replaceChildren();
  if (!items.length) { const empty = document.createElement("p"); empty.className = "no-incidents"; empty.textContent = "Событий пока нет"; list.append(empty); return; }
  for (const incident of items) {
    const card = document.createElement("article"); card.className = `incident ${incident.state === "resolved" ? "resolved" : ""} ${incident.kind === "high_root_inodes" && incident.state === "resolved" ? "inode-closed" : ""}`;
    const dot = document.createElement("span"); dot.className = "incident-dot"; dot.setAttribute("aria-hidden", "true");
    const body = document.createElement("div");
    const title = document.createElement("h3"); title.textContent = incidentLabel(incident);
    const detail = document.createElement("p"); detail.textContent = [incidentTimeline(incident), incidentTlsDetail(incident), incidentInodeDetail(incident),
      incident.acknowledged_at ? `подтверждено ${timestamp(incident.acknowledged_at)}` : ""].filter(Boolean).join(" · ");
    body.append(title, detail); card.append(dot, body);
    if (incident.state === "firing" && !incident.acknowledged_at && hubCanAcknowledge()) {
      const button = document.createElement("button"); button.type = "button"; button.className = "secondary-button incident-action"; button.textContent = "Подтвердить";
      button.addEventListener("click", () => acknowledgeIncident(incident.id, button)); card.append(button);
    }
    list.append(card);
  }
}

function renderAudit() {
  const list = $("auditList"); list.replaceChildren();
  const events = state.audit.slice(0, 50);
  $("auditCount").textContent = String(events.length);
  if (!events.length) { const empty = document.createElement("p"); empty.className = "no-incidents"; empty.textContent = "Действий пока нет"; list.append(empty); return; }
  const labels = {
    session_login: "Вход в Hub", server_created: "Добавлен сервер", agent_token_rotated: "Токен агента изменён",
    incident_acknowledged: "Подтверждено событие", remote_commands_enabled: "Команды разрешены в Hub",
    remote_commands_disabled: "Команды отключены в Hub", command_requested: "Запрошена команда",
    command_queued: "Команда поставлена в очередь", command_delivered: "Команда передана агенту",
    journal_requested: "Запрошен журнал службы",
    command_completed: "Команда завершена", queued_web_jobs_cancelled: "Ожидающие команды отменены",
    bot_binding_upsert: "Изменена роль Telegram", bot_binding_removed: "Удалена роль Telegram",
    bot_commands_cancelled: "Команды Telegram отменены", password_changed: "Пароль администратора изменён",
  };
  for (const event of events) {
    const card = document.createElement("div"); card.className = "audit-row";
    const main = document.createElement("strong"); main.textContent = labels[event.action] || String(event.action || "Действие");
    const meta = document.createElement("span"); meta.textContent = `${timestamp(event.at)} · ${String(event.actor || "система")}${event.server_id ? ` · ${String(event.server_id).slice(0, 8)}` : ""}`;
    card.append(main, meta); list.append(card);
  }
}
