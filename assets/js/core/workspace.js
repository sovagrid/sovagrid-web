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
      if (!state.servers.length && state.view === "overview") state.view = "servers";
      state.firstLoad = false;
    }
    if (!state.servers.some((server) => String(server.id) === String(state.selectedId))) {
      state.selectedId = state.servers[0]?.id ?? null;
    }
    let activateSshConsole = false;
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
      if (landing.commands && (!wanted || selected)) {
        state.view = "commands";
        activateSshConsole = true;
      }
      const notice = $("sshLandingNotice");
      if (wanted && !selected && notice) {
        notice.textContent = "Выбранный сервер не найден среди доступных вам серверов. Открыт сервер по умолчанию; выберите нужный в списке.";
        notice.hidden = false;
      }
    }
    if (oldSelection !== state.selectedId) renderHistory([]);
    syncSelectedServerPanels({ refreshPermissions: true });
    renderSidebar();
    renderWorkspace();
    if (activateSshConsole && state.view === "commands") globalThis.sovagridShellConsole?.activate();
    const details = [];
    if (state.selectedId !== null) {
      const server = state.servers.find((item) => String(item.id) === String(state.selectedId));
      renderServer(server);
    }
    if (state.selectedId !== null && ["overview", "details"].includes(state.view)) {
      details.push(request(`/api/v1/servers/${encodeURIComponent(state.selectedId)}/metrics?limit=60`).then((history) => {
        if (current()) renderHistory(Array.isArray(history.metrics) ? history.metrics : []);
      }));
      if (globalThis.maintenanceRefresh) details.push(globalThis.maintenanceRefresh());
      if (globalThis.checksRefresh) details.push(globalThis.checksRefresh());
      if (globalThis.containerAlertsRefresh) details.push(globalThis.containerAlertsRefresh());
      if (globalThis.filesystemAlertsRefresh) details.push(globalThis.filesystemAlertsRefresh());
    }
    if (state.view === "extras" && hubCanAdmin() && $("commandTools").open) {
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

const viewLabels = {
  servers: ["", "Серверы"],
  extras: ["", "Дополнительно"],
  details: ["", "Диагностика сервера"],
  start: ["Настройка системы", "Начало работы"],
  overview: ["", "Метрики"],
  commands: ["", "Консоль"],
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
  const globalView = ["servers", "commands", "extras", "start", "audit", "vpn", "telegram", "settings"].includes(state.view);
  $("workspaceServerPicker").hidden = !["overview", "details", "journal", "files"].includes(state.view) || !hasServer;
  const [eyebrow, title] = viewLabels[state.view] || viewLabels.overview;
  $("viewEyebrow").textContent = eyebrow;
  $("viewTitle").textContent = title;
  $("emptyState").hidden = hasServer || globalView;
  document.querySelectorAll("[data-view-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.viewPanel !== state.view || (!hasServer && !globalView);
  });
  document.querySelectorAll("[data-view]").forEach((button) => {
    const active = button.dataset.view === state.view || (button.dataset.view === "extras" &&
      !["servers", "overview", "commands"].includes(state.view));
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  });
  if (state.view === "extras" && $("agentTerminalTools").open && terminalClient.term) setTimeout(fitTerminal, 0);
  if (state.view === "files") globalThis.filesViewActivated?.();
  if (state.view === "journal") globalThis.journalRender?.();
  if (state.view === "start") renderStart();
  globalThis.agentFeaturesRender?.();
  globalThis.sovagridShellConsole?.viewChanged?.();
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
  const commandAccess = hubCanGlobalAdmin();
  const telegram = state.startTelegram;
  const telegramReady = Boolean(telegram?.connected);
  startBadge("startServersBadge", !servers.length ? "Нет серверов" : online ? `${online} на связи` : reported ? "Нет связи" : "Ожидают Agent", online > 0);
  $("startServersText").textContent = !servers.length
    ? "Подключитесь к серверу по SSH. Мониторинг можно добавить отдельно."
    : `В списке: ${servers.length}. ${online ? `Сейчас на связи: ${online}.` : reported ? "Сейчас все не на связи." : "Agent ещё не прислал данные."}`;
  const serverAction = $("startServersAction");
  serverAction.dataset.startAction = servers.length ? "overview" : "add";
  serverAction.textContent = servers.length ? "Открыть обзор" : "Добавить сервер";
  startBadge("startMonitoringBadge", online ? "Метрики идут" : reported ? "Нет связи" : "Ожидает Agent", online > 0);
  $("startMonitoringText").textContent = online
    ? "Сервер передаёт состояние в Hub. Проверьте пороги CPU, памяти, диска и времени без связи."
    : "Метрики и тревоги появятся после первого отчёта Agent. Пороги можно менять в настройках.";
  startBadge("startCommandsBadge", commandAccess ? "Доступен SSH" : "Нужен доступ", commandAccess);
  $("startCommandsText").textContent = commandAccess
    ? "Откройте консоль, укажите SSH-доступ и вводите команды прямо в терминал. Agent для этого не нужен."
    : "Прямая SSH-консоль доступна администратору панели.";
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
    $("startNextText").textContent = "Укажите адрес сервера и SSH-доступ. Сразу после подключения можно работать в консоли.";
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
  if (view === "extras" && $("agentTerminalTools").open && selectedServer() && !terminalHasRoom(selectedServer())) {
    state.selectedId = terminalServer().id;
    syncSelectedServerPanels();
    renderSidebar();
  }
  if (state.view === "commands") $("terminalInput").value = "";
  globalThis.sovagridDirectSSH?.reset?.();
  if (state.view === "journal") globalThis.journalReset?.();
  if (state.view === "vpn") globalThis.vpnJumpReset?.();
  if (["overview", "details"].includes(state.view)) {
    globalThis.overviewMetricsReset?.();
    globalThis.containerLogsReset?.();
    globalThis.containerActionReset?.();
    globalThis.containerAlertsReset?.();
    globalThis.filesystemAlertsReset?.();
  }
  state.view = view;
  renderWorkspace();
  if (view === "commands") globalThis.sovagridShellConsole?.activate();
  if (view === "extras" && $("agentTerminalTools").open) openSelectedTerminal();
  if (view === "vpn") {
    renderVpnControls();
    renderVpn({ source_status: "loading" }, vpnInventoryContext(state.vpnTargetId));
  }
  if (state.token) refresh();
}
