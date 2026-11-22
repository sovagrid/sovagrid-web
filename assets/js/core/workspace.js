/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

async function refresh() {
  if (!state.token || globalThis.publicWebApplying?.() || globalThis.localWebApplying?.() ||
      globalThis.mfaSettingsRevoking?.()) return;
  const seq = ++state.refreshSeq, token = state.token, base = state.base;
  const current = () => seq === state.refreshSeq && token === state.token && base === state.base;
  $("refreshButton").disabled = true;
  try {
    if (state.user && !state.user.legacy) {
      const [session, access] = await Promise.all([
        request("/api/v1/session"), hubLoadSessionAccess(state.user),
      ]);
      const identity = hubSessionUser(session);
      if (!current()) return;
      if (identity.legacy || identity.id !== state.user.id) throw new Error("Не удалось подтвердить владельца сеанса.");
      state.user = identity;
      state.access = access;
    } else if (state.user?.legacy) {
      state.access = { mode: "all", revision: 0, unrestricted_admin: true };
    }
    applyHubPermissions();
    const [serversPayload, incidentsPayload] = await Promise.all([request("/api/v1/servers"), request("/api/v1/incidents")]);
    if (!current()) return;
    state.servers = Array.isArray(serversPayload.servers) ? serversPayload.servers : [];
    state.incidents = Array.isArray(incidentsPayload.incidents) ? incidentsPayload.incidents : [];
    const oldSelection = state.selectedId;
    if (state.firstLoad) {
      if (!state.servers.length && state.view === "overview" && hubCanGlobalAdmin()) state.view = "start";
      state.firstLoad = false;
    }
    if (!state.servers.some((server) => String(server.id) === String(state.selectedId))) {
      state.selectedId = state.servers[0]?.id ?? null;
    }
    if (browserSSHLanding) {
      const landing = browserSSHLanding;
      browserSSHLanding = null;
      const wanted = landing.server.toLowerCase();
      const idMatches = state.servers.filter((server) => String(server.id).toLowerCase() === wanted);
      const nameMatches = idMatches.length ? [] : state.servers.filter((server) =>
        String(server.name || "").trim().toLowerCase() === wanted);
      const matches = idMatches.length ? idMatches : nameMatches;
      const selected = wanted && matches.length === 1 ? matches[0] : null;
      if (selected) state.selectedId = selected.id;
      if (landing.commands && (!wanted || selected)) state.view = "commands";
      const notice = $("sshLandingNotice");
      if (wanted && !selected && notice) {
        notice.textContent = "Выбранный сервер не найден среди доступных вам серверов. Открыт сервер по умолчанию; выберите нужный в списке.";
        notice.hidden = false;
      }
    }
    if (oldSelection !== state.selectedId) renderHistory([]);
    globalThis.processInventorySelectedServer?.(state.selectedId);
    globalThis.containerLogsSelectedServer?.(state.selectedId);
    globalThis.containerActionSelectedServer?.(state.selectedId);
    globalThis.containerAlertsSelectedServer?.(state.selectedId);
    globalThis.filesystemAlertsSelectedServer?.(state.selectedId);
    globalThis.serviceControlSelectedServer?.(state.selectedId);
    applyHubPermissions();
    globalThis.maintenanceSelectedServer?.(state.selectedId);
    globalThis.checksSelectedServer?.(state.selectedId);
    renderSidebar();
    renderWorkspace();
    const details = [];
    if (state.selectedId !== null) {
      const server = state.servers.find((item) => String(item.id) === String(state.selectedId));
      renderServer(server);
    }
    if (state.selectedId !== null && state.view === "overview") {
      details.push(request(`/api/v1/servers/${encodeURIComponent(state.selectedId)}/metrics?limit=60`).then((history) => {
        if (current()) renderHistory(Array.isArray(history.metrics) ? history.metrics : []);
      }));
      if (globalThis.maintenanceRefresh) details.push(globalThis.maintenanceRefresh());
      if (globalThis.checksRefresh) details.push(globalThis.checksRefresh());
      if (globalThis.containerAlertsRefresh) details.push(globalThis.containerAlertsRefresh());
      if (globalThis.filesystemAlertsRefresh) details.push(globalThis.filesystemAlertsRefresh());
    }
    if (state.view === "commands") {
      details.push(request("/api/v1/jobs").then((jobs) => {
        if (!current()) return;
        state.jobs = Array.isArray(jobs.jobs)
          ? jobs.jobs.map(sanitizeJobForHistory).filter(Boolean) : [];
        renderJobs();
      }));
    }
    if (state.view === "journal" && globalThis.journalRefresh) {
      details.push(globalThis.journalRefresh());
    }
    if (state.view === "audit") {
      details.push(request("/api/v1/audit").then((audit) => {
        if (!current()) return;
        state.audit = Array.isArray(audit.events) ? audit.events : [];
        renderAudit();
      }));
    }
    if (state.view === "telegram" && globalThis.telegramRefresh) {
      details.push(globalThis.telegramRefresh());
    }
    if (state.view === "start") {
      state.startTelegramLoading = true;
      renderStart();
      details.push(request("/api/v1/telegram").then((payload) => {
        if (!current()) return;
        const telegram = payload.telegram;
        state.startTelegram = telegram && typeof telegram.configured === "boolean" &&
          typeof telegram.connected === "boolean" && typeof telegram.polling === "boolean"
          ? { configured: telegram.configured, connected: telegram.connected, polling: telegram.polling }
          : null;
      }).catch(() => { if (current()) state.startTelegram = null; }).finally(() => {
        if (current()) { state.startTelegramLoading = false; renderStart(); }
      }));
    }
    if (state.view === "settings" && globalThis.monitoringRefresh) {
      details.push(globalThis.monitoringRefresh());
    }
    if (state.view === "settings" && globalThis.inodeRefresh) {
      details.push(globalThis.inodeRefresh());
    }
    if (state.view === "settings" && globalThis.mfaSettingsRefresh) {
      details.push(globalThis.mfaSettingsRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.publicWebRefresh) {
      details.push(globalThis.publicWebRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.localWebRefresh) {
      details.push(globalThis.localWebRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.usersRefresh) {
      details.push(globalThis.usersRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.backupsRefresh) {
      details.push(globalThis.backupsRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.hostBackupsRefresh) {
      details.push(globalThis.hostBackupsRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.releaseFeedRefresh) {
      details.push(globalThis.releaseFeedRefresh());
    }
    if (state.view === "settings" && hubCanGlobalAdmin() && globalThis.externalAgentUpdateRefresh) {
      details.push(globalThis.externalAgentUpdateRefresh());
    }
    if (state.view === "vpn") {
      renderVpnControls();
      details.push(refreshVpnInventory(current));
      if (state.vpnActionJobId) {
        details.push(request(`/api/v1/jobs/${encodeURIComponent(state.vpnActionJobId)}`).then((payload) => {
          if (!current()) return;
          state.vpnActionJob = payload.job || null;
          renderVpnActionJob();
        }));
      }
    }
    const results = await Promise.allSettled(details);
    if (!current()) return;
    const failure = results.find((result) => result.status === "rejected");
    if (failure) throw failure.reason;
    $("refreshTime").textContent = `Обновлено ${new Intl.DateTimeFormat("ru", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date())}`;
    clearError($("globalError"));
  } catch (error) {
    if (current()) {
      showError($("globalError"), error.message || "Не удалось обновить данные.");
      if (state.view === "overview") $("topProcessesStatus").textContent = "Не удалось обновить список процессов. Показаны последние полученные данные.";
    }
  } finally { if (current()) $("refreshButton").disabled = false; }
}

function renderSidebar() {
  const list = $("serverList");
  list.replaceChildren();
  $("serverCount").textContent = String(state.servers.length);
  for (const server of state.servers) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `server-item ${server.online ? "online" : server.last_seen ? "offline" : ""} ${String(server.id) === String(state.selectedId) ? "active" : ""}`;
    button.setAttribute("aria-current", String(server.id) === String(state.selectedId) ? "page" : "false");
    const dot = document.createElement("span"); dot.className = "server-dot"; dot.setAttribute("aria-hidden", "true");
    const name = document.createElement("span"); name.textContent = String(server.name || `Сервер ${server.id}`);
    button.append(dot, name);
    button.addEventListener("click", () => {
      const notice = $("sshLandingNotice");
      if (notice) { notice.hidden = true; notice.textContent = ""; }
      if (String(state.selectedId) !== String(server.id)) {
        if (globalThis.filesHasUnsavedChanges?.()) {
          setView("files");
          globalThis.filesWarnUnsavedChanges?.();
          return;
        }
        globalThis.filesReset?.();
        globalThis.journalReset?.();
        globalThis.containerLogsReset?.();
        globalThis.containerActionReset?.();
        globalThis.containerAlertsReset?.();
        globalThis.filesystemAlertsReset?.();
      }
      state.selectedId = server.id;
      if (state.view === "vpn") state.vpnTargetId = server.id;
      globalThis.processInventorySelectedServer?.(state.selectedId);
      globalThis.containerLogsSelectedServer?.(state.selectedId);
      globalThis.containerActionSelectedServer?.(state.selectedId);
      globalThis.containerAlertsSelectedServer?.(state.selectedId);
      globalThis.filesystemAlertsSelectedServer?.(state.selectedId);
      globalThis.serviceControlSelectedServer?.(state.selectedId);
      globalThis.maintenanceSelectedServer?.(state.selectedId);
      globalThis.checksSelectedServer?.(state.selectedId);
      renderSidebar(); renderServer(server); renderHistory([]); renderJobs(); renderEvents(); refresh();
    });
    list.append(button);
  }
}

const viewLabels = {
  start: ["Настройка системы", "Начало работы"],
  overview: ["Выбранный сервер", "Обзор"],
  commands: ["Операции с сервером", "Команды"],
  journal: ["Диагностика служб", "Журналы systemd"],
  files: ["Файлы сервера", "Файлы"],
  incidents: ["Контроль состояния", "События"],
  audit: ["Безопасность", "Журнал действий"],
  vpn: ["Сетевые сервисы", "VPN и Amnezia"],
  telegram: ["Уведомления и роли", "Telegram-бот"],
  settings: ["Учётная запись", "Настройки"],
};

function setNavigationExpanded(expanded) {
  $("navToggle")?.setAttribute?.("aria-expanded", String(Boolean(expanded)));
  $("appSidebar")?.setAttribute?.("data-nav-open", String(Boolean(expanded)));
}

function renderWorkspace() {
  globalThis.detailedMetricsSelectionChanged?.();
  globalThis.monitoringWizardSync?.();
  applyHubPermissions();
  const hasServer = state.servers.length > 0;
  const globalView = ["start", "audit", "vpn", "telegram", "settings"].includes(state.view);
  const [eyebrow, title] = viewLabels[state.view] || viewLabels.overview;
  $("viewEyebrow").textContent = eyebrow;
  $("viewTitle").textContent = title;
  $("emptyState").hidden = hasServer || globalView;
  document.querySelectorAll("[data-view-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.viewPanel !== state.view || (!hasServer && !globalView);
  });
  document.querySelectorAll("[data-view]").forEach((button) => {
    const active = button.dataset.view === state.view;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  });
  if (state.view === "commands" && terminalClient.term) setTimeout(fitTerminal, 0);
  if (state.view === "files") globalThis.filesViewActivated?.();
  if (state.view === "journal") globalThis.journalRender?.();
  if (state.view === "start") renderStart();
  globalThis.agentFeaturesRender?.();
}

function startBadge(id, label, ready = false) {
  const badge = $(id);
  badge.textContent = label;
  badge.className = `status-badge${ready ? "" : " waiting"}`;
}

function renderStart() {
  const servers = state.servers;
  const online = servers.filter((server) => server.online).length;
  const reported = servers.some((server) => server.last_seen);
  const commandAccess = servers.some((server) => server.online && server.remote_commands_enabled);
  const telegram = state.startTelegram;
  const telegramReady = Boolean(telegram?.connected);
  startBadge("startServersBadge", !servers.length ? "Нет серверов" : online ? `${online} на связи` : reported ? "Нет связи" : "Ожидают Agent", online > 0);
  $("startServersText").textContent = !servers.length
    ? "Создайте запись Linux-сервера, установите Agent и дождитесь первого отчёта."
    : `В списке: ${servers.length}. ${online ? `Сейчас на связи: ${online}.` : reported ? "Сейчас все не на связи." : "Agent ещё не прислал данные."}`;
  const serverAction = $("startServersAction");
  serverAction.dataset.startAction = servers.length ? "overview" : "add";
  serverAction.textContent = servers.length ? "Открыть обзор" : "Добавить сервер";
  startBadge("startMonitoringBadge", online ? "Метрики идут" : reported ? "Нет связи" : "Ожидает Agent", online > 0);
  $("startMonitoringText").textContent = online
    ? "Сервер передаёт состояние в Hub. Проверьте пороги CPU, памяти, диска и времени без связи."
    : "Метрики и тревоги появятся после первого отчёта Agent. Пороги можно менять в настройках.";
  startBadge("startCommandsBadge", commandAccess ? "Разрешено в Hub" : servers.length ? "Выключено в Hub" : "Нужен сервер", commandAccess);
  $("startCommandsText").textContent = commandAccess
    ? "Hub разрешает команды. Agent должен разрешать их локально; для интерактивного терминала нужно отдельное разрешение."
    : "Для команд включите доступ в Hub и на Agent. Интерактивный терминал разрешается отдельно.";
  startBadge("startFilesBadge", servers.length ? "Проверьте Agent" : "Нужен сервер");
  startBadge("startVpnBadge", "Опционально");
  startBadge("startTelegramBadge", state.startTelegramLoading ? "Проверяем" : !telegram ? "Нет данных" :
    !telegram.configured ? "Не настроен" : telegramReady ? "На связи" : telegram.polling ? "Подключается" : "Нет связи", telegramReady);
  $("startTelegramText").textContent = !telegram
    ? "Откройте раздел Telegram, чтобы проверить бота и роли пользователей."
    : !telegram.configured ? "Вставьте токен BotFather прямо в панели. Затем одобрите запросы и назначьте роли."
    : telegramReady ? "Бот подключён. Запросы доступа и роли пользователей управляются в панели."
      : "Токен сохранён, но бот ещё не на связи. Откройте раздел для проверки состояния.";
  const nextButton = $("startPrimaryButton");
  if (!servers.length) {
    $("startNextHeading").textContent = "Подключите первый сервер";
    $("startNextText").textContent = "Создайте запись Linux-сервера и установите Agent на эту машину.";
    nextButton.dataset.startAction = "add";
    nextButton.textContent = "Добавить сервер";
  } else if (!online) {
    $("startNextHeading").textContent = "Дождитесь связи с Agent";
    $("startNextText").textContent = "Проверьте выбранный сервер: после первого отчёта появятся метрики и состояние.";
    nextButton.dataset.startAction = "overview";
    nextButton.textContent = "Открыть сервер";
  } else if (telegram && !telegram.configured) {
    $("startNextHeading").textContent = "Настройте уведомления";
    $("startNextText").textContent = "Добавьте токен BotFather через форму в панели и назначьте роли пользователям.";
    nextButton.dataset.startAction = "telegram";
    nextButton.textContent = "Открыть Telegram";
  } else {
    $("startNextHeading").textContent = "Проверьте правила оповещений";
    $("startNextText").textContent = "Настройте пороги и время без связи для подключённых серверов.";
    nextButton.dataset.startAction = "settings";
    nextButton.textContent = "Открыть настройки";
  }
}

function setView(view) {
  if (!viewLabels[view] || state.view === view ||
      (!hubCanAdmin() && SERVER_ADMIN_VIEWS.has(view)) ||
      (!hubCanGlobalAdmin() && GLOBAL_ADMIN_VIEWS.has(view)) ||
      (!hubCanAudit() && ADMIN_AUDIT_VIEWS.has(view))) return;
  if (state.view === "commands") $("terminalInput").value = "";
  globalThis.sovagridDirectSSH?.reset?.();
  if (state.view === "journal") globalThis.journalReset?.();
  if (state.view === "vpn") globalThis.vpnJumpReset?.();
  if (state.view === "overview") {
    globalThis.overviewMetricsReset?.();
    globalThis.containerLogsReset?.();
    globalThis.containerActionReset?.();
    globalThis.containerAlertsReset?.();
    globalThis.filesystemAlertsReset?.();
  }
  state.view = view;
  renderWorkspace();
  if (view === "vpn") {
    renderVpnControls();
    renderVpn({ source_status: "loading" }, vpnInventoryContext(state.vpnTargetId));
  }
  if (state.token) refresh();
}
