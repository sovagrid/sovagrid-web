/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function serverDisplayName(server) {
  return String(server.name || `Сервер ${server.id}`);
}

const SERVER_LIST_STATUS_LABELS = {
  online: "В сети",
  offline: "Нет связи",
  pending: "Ожидание агента",
};

function serverListStatus(server) {
  if (server.online) return "online";
  return server.last_seen ? "offline" : "pending";
}

function normalizeServerSearch(value) {
  return String(value).normalize("NFC").toLocaleLowerCase("ru");
}

function renderServerFilterStatus(total, visible, filtered) {
  const filters = $("serverFilters");
  if (!filters) return;

  filters.hidden = state.firstLoad && total === 0;
  $("serverSearch").hidden = total === 0;
  $("serverStatusFilter").hidden = total === 0;
  $("serverFiltersClear").hidden = total === 0 || !filtered;

  const summary = $("serverFilterStatus");
  let message = "";
  if (!state.firstLoad && total === 0) message = "Нет доступных серверов.";
  else if (filtered && visible === 0) message = `Серверы не найдены · 0 из ${total}`;
  else if (filtered) message = `Показано ${visible} из ${total}`;
  if (summary.textContent !== message) summary.textContent = message;
}

function resetServerFilters() {
  const search = $("serverSearch");
  const status = $("serverStatusFilter");
  if (search) search.value = "";
  if (status) status.value = "all";
  renderSidebar();
}

function bindServerFilters() {
  $("serverSearch")?.addEventListener("input", renderSidebar);
  $("serverStatusFilter")?.addEventListener("change", renderSidebar);
  $("serverFiltersClear")?.addEventListener("click", () => {
    resetServerFilters();
    $("serverSearch")?.focus();
  });
}

function bindServerPicker() {
  $("workspaceServerSelect").addEventListener("change", () => {
    const server = state.servers.find((item) => String(item.id) === $("workspaceServerSelect").value);
    if (server) selectSidebarServer(server);
    $("workspaceServerSelect").value = state.selectedId === null ? "" : String(state.selectedId);
  });
}

function renderServerPicker() {
  const picker = $("workspaceServerSelect");
  const options = Array.from(picker.children);
  const changed = options.length !== state.servers.length || state.servers.some((server, index) =>
    options[index]?.value !== String(server.id) || options[index]?.textContent !== serverDisplayName(server));

  if (changed) {
    picker.replaceChildren(...state.servers.map((server) => {
      const option = document.createElement("option");
      option.value = String(server.id);
      option.textContent = serverDisplayName(server);
      return option;
    }));
  }
  picker.value = state.selectedId === null ? "" : String(state.selectedId);
  picker.disabled = state.servers.length === 0;
}

function renderSidebar() {
  renderServerPicker();
  const search = normalizeServerSearch(($("serverSearch")?.value || "").trim());
  const statusFilter = $("serverStatusFilter")?.value || "all";
  const filtered = search !== "" || statusFilter !== "all";
  const visibleServers = filtered ? state.servers.filter((server) => {
    if (statusFilter !== "all" && serverListStatus(server) !== statusFilter) return false;
    return !search || normalizeServerSearch(serverDisplayName(server)).includes(search) ||
      normalizeServerSearch(server.id).includes(search);
  }) : state.servers;

  const list = $("serverList");
  list.replaceChildren();
  $("serverCount").textContent = String(state.servers.length);
  renderServerFilterStatus(state.servers.length, visibleServers.length, filtered);
  for (const server of visibleServers) {
    const button = document.createElement("button");
    const status = serverListStatus(server);
    const nameText = serverDisplayName(server);
    button.type = "button";
    button.className = `server-item ${status} ${String(server.id) === String(state.selectedId) ? "active" : ""}`;
    button.setAttribute("aria-current", String(server.id) === String(state.selectedId) ? "page" : "false");
    button.setAttribute("aria-description", SERVER_LIST_STATUS_LABELS[status]);
    button.title = `${nameText} · ${SERVER_LIST_STATUS_LABELS[status]}`;
    const dot = document.createElement("span"); dot.className = "server-dot"; dot.setAttribute("aria-hidden", "true");
    const name = document.createElement("span"); name.textContent = nameText;
    button.append(dot, name);
    button.addEventListener("click", () => selectSidebarServer(server));
    list.append(button);
  }
  globalThis.sovagridShellConsole?.renderProfiles();
}
