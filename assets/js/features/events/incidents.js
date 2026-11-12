/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function incidentTimeline(incident) {
  if (incident.state === "resolved") {
    const ended = Number(incident.resolved_at || incident.updated_at || 0);
    const started = Number(incident.opened_at || incident.updated_at || 0);
    const seconds = Math.max(0, ended - started);
    const duration = seconds < 60 ? `${seconds} сек` :
      seconds < 3600 ? `${Math.floor(seconds / 60)} мин` :
        `${Math.floor(seconds / 3600)} ч ${Math.floor((seconds % 3600) / 60)} мин`;
    const outcome = incident.kind === "high_root_inodes" ||
      typeof incident.kind === "string" && incident.kind.startsWith("container:") ? "Закрыто" : "Восстановлено";
    return `${outcome}: ${timestamp(ended)} · начало: ${timestamp(started)} · длилось ${duration}`;
  }
  return `Тревога с ${timestamp(incident.opened_at || incident.updated_at)} · обновлено: ${timestamp(incident.updated_at || incident.opened_at)}`;
}

function incidentLabel(incident) {
  if (typeof incident.kind === "string" && incident.kind.startsWith("check:")) {
    return typeof incident.subject === "string" && incident.subject ?
      `Недоступность проверки «${incident.subject}»` : "Недоступность проверки";
  }
  if (typeof incident.kind === "string" && incident.kind.startsWith("tls:")) {
    return typeof incident.subject === "string" && incident.subject ?
      `Истекает HTTPS-сертификат проверки «${incident.subject}»` : "Истекает HTTPS-сертификат проверки";
  }
  if (typeof incident.kind === "string" && /^container:[0-9a-f]{64}$/.test(incident.kind)) {
    return typeof incident.subject === "string" && incident.subject ?
      `Проблема с Docker-контейнером «${incident.subject}»` :
      `Проблема с Docker-контейнером #${incident.kind.slice(10, 18)}`;
  }
  if (typeof incident.kind === "string" && /^filesystem:(space|inodes):[0-9a-f]{64}$/.test(incident.kind)) {
    const metric = incident.kind.startsWith("filesystem:space:") ? "места" : "inode";
    return typeof incident.subject === "string" && incident.subject ?
      `Заканчивается ${metric} на «${incident.subject}»` :
      `Заканчивается ${metric} на диске #${incident.kind.slice(-64, -56)}`;
  }
  const labels = { high_cpu: "Высокая нагрузка CPU", high_memory: "Мало свободной памяти", high_disk: "Заканчивается место на диске", high_root_inodes: "Заканчиваются inode корневой системы", failed_services: "Сбой системных служб", offline: "Нет связи с сервером" };
  return labels[incident.kind] || String(incident.kind || "Событие");
}

function incidentTlsDetail(incident) {
  if (incident.state !== "firing" || typeof incident.kind !== "string" || !incident.kind.startsWith("tls:") ||
      typeof incident.current_value !== "number" || !Number.isFinite(incident.current_value)) return "";
  const days = Math.abs(incident.current_value).toFixed(1);
  const remaining = incident.current_value < 0 ? `Сертификат просрочен на ${days} дн.` : `До истечения ${days} дн.`;
  return `${remaining}${typeof incident.threshold === "number" && Number.isFinite(incident.threshold) ? ` · порог ${incident.threshold} дн.` : ""}`;
}

function incidentInodeDetail(incident) {
  if (incident.kind !== "high_root_inodes" || incident.state !== "firing" ||
      typeof incident.current_value !== "number" || !Number.isFinite(incident.current_value)) return "";
  const value = `Последнее подтверждённое измерение: ${incident.current_value.toFixed(1)}% inode занято`;
  return typeof incident.threshold === "number" && Number.isFinite(incident.threshold)
    ? `${value} · порог ${incident.threshold}%` : value;
}

function renderIncidents(serverId) {
  const incidents = state.incidents.filter((item) => String(item.server_id) === String(serverId)).sort((a, b) => Number(b.updated_at || 0) - Number(a.updated_at || 0)).slice(0, 8);
  $("incidentCount").textContent = String(incidents.filter((item) => item.state === "firing").length);
  const list = $("incidentsList"); list.replaceChildren();
  if (!incidents.length) { const empty = document.createElement("p"); empty.className = "no-incidents"; empty.textContent = "Событий пока нет"; list.append(empty); return; }
  for (const incident of incidents) {
    const card = document.createElement("article"); card.className = `incident ${incident.state === "resolved" ? "resolved" : ""} ${incident.kind === "high_root_inodes" && incident.state === "resolved" ? "inode-closed" : ""}`;
    const dot = document.createElement("span"); dot.className = "incident-dot"; dot.setAttribute("aria-hidden", "true");
    const body = document.createElement("div");
    const title = document.createElement("h3"); title.textContent = incidentLabel(incident);
    const detail = document.createElement("p"); detail.textContent = [incidentTimeline(incident), incidentTlsDetail(incident), incidentInodeDetail(incident)].filter(Boolean).join(" · ");
    body.append(title, detail); card.append(dot, body); list.append(card);
  }
}
