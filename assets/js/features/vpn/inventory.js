/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function vpnTarget() {
  return state.servers.find((server) => String(server.id) === String(state.vpnTargetId));
}

function vpnInventoryContext(targetId, extra = {}) {
  if (targetId === VPN_HUB_HOST) return { kind: "hub", ...extra };
  const server = state.servers.find((item) => String(item.id) === String(targetId));
  return server ? { kind: "server", name: String(server.name || server.id), ...extra } : { kind: "none", ...extra };
}

async function refreshVpnInventory(current) {
  const targetId = state.vpnTargetId;
  const active = () => current() && String(state.vpnTargetId) === String(targetId) && state.view === "vpn";
  if (state.vpnInventoryTargetId !== targetId) {
    state.vpnInventoryTargetId = targetId;
    state.vpn = { source_status: "loading" };
    renderVpn(state.vpn, vpnInventoryContext(targetId));
  }
  if (!targetId) {
    state.vpn = { source_status: "unavailable" };
    renderVpn(state.vpn, vpnInventoryContext(targetId));
    return;
  }
  try {
    const hubHost = targetId === VPN_HUB_HOST;
    const path = hubHost ? "/api/v1/vpn" : `/api/v1/servers/${encodeURIComponent(targetId)}/vpn`;
    const payload = await request(path);
    if (!active()) return;
    let context = vpnInventoryContext(targetId);
    if (!hubHost) {
      if (String(payload?.server_id) !== String(targetId) ||
          !["ok", "stale", "unavailable"].includes(payload?.freshness) ||
          (payload.received_at !== null && (!Number.isSafeInteger(payload.received_at) || payload.received_at < 0)) ||
          !payload.vpn || typeof payload.vpn !== "object" || Array.isArray(payload.vpn)) {
        throw new Error("Центр мониторинга вернул неверную VPN-сводку сервера.");
      }
      context = vpnInventoryContext(targetId, { freshness: payload.freshness, receivedAt: payload.received_at });
    }
    state.vpn = payload.vpn || { source_status: "unavailable" };
    renderVpn(state.vpn, context);
  } catch (error) {
    if (!active()) return;
    const availability = error.status === 403 ? "denied" : error.status === 404 ? "unsupported" : "error";
    state.vpn = { source_status: availability === "error" ? "error" : "unavailable" };
    renderVpn(state.vpn, vpnInventoryContext(targetId, { availability }));
    if (availability === "error") throw error;
  }
}

function vpnTargetReady() {
  const server = vpnTarget();
  return hubCanAdmin(server ?? null) && Boolean(server?.online && server?.remote_commands_enabled);
}

function renderVpnControls(source) {
  const targetSelect = $("vpnTargetServer");
  const previousTarget = state.vpnTargetId;
  if (!(previousTarget === VPN_HUB_HOST && hubCanGlobalAdmin()) &&
      !state.servers.some((server) => String(server.id) === String(previousTarget))) {
    state.vpnTargetId = state.servers.find((server) => String(server.id) === String(state.selectedId))?.id ??
      state.servers[0]?.id ?? (hubCanGlobalAdmin() ? VPN_HUB_HOST : null);
  }
  targetSelect.replaceChildren();
  if (hubCanGlobalAdmin()) {
    const option = document.createElement("option"); option.value = VPN_HUB_HOST;
    option.textContent = "Хост панели (Hub)";
    targetSelect.append(option);
  }
  for (const server of state.servers) {
    const option = document.createElement("option"); option.value = server.id;
    option.textContent = String(server.name || server.id);
    targetSelect.append(option);
  }
  targetSelect.disabled = !hubCanGlobalAdmin() && !state.servers.length;
  targetSelect.value = state.vpnTargetId === null ? "" : String(state.vpnTargetId);
  const server = vpnTarget();
  $("vpnTargetStatus").textContent = state.vpnTargetId === VPN_HUB_HOST ?
    "Показан хост панели. Для операций выберите сервер с Agent." :
    !server ? "Добавьте сервер с Agent, чтобы получать VPN-сводку." :
    !hubCanAdmin(server) ? "Сводка доступна для просмотра. Для операций нужен доступ администратора." :
    !server.online ? "Выбранный Agent сейчас не на связи." :
    !server.remote_commands_enabled ? "Разрешите команды для этого сервера в разделе «Команды»." :
    "Операции доступны. Состояние в сводке обновляется таймером раз в 30 секунд.";
  $("vpnCreateButton").disabled = !vpnTargetReady();
  $("vpnInstanceButton").disabled = !vpnTargetReady();
  $("vpnClientButton").disabled = !vpnTargetReady();
  $("vpnExportButton").disabled = !vpnTargetReady();
  applyHubPermissions();
  globalThis.amneziaTargetChanged?.();
}

function renderVpnActionJob() {
  const panel = $("vpnActionJobPanel"), job = state.vpnActionJob;
  panel.hidden = !state.vpnActionJobId;
  if (!state.vpnActionJobId) return;
  $("vpnActionJobState").textContent = job ? jobState(job) : "В очереди";
  const exportRequest = activeSealedExport?.jobId === state.vpnActionJobId && sealedSessionCurrent(activeSealedExport)
    ? activeSealedExport : null;
  const sealed = Boolean(exportRequest) || isSealedOutput(job?.output);
  $("vpnActionJobText").textContent = `Задание ${state.vpnActionJobId}. После завершения обновите сводку; таймер собирает её каждые 30 секунд.`;
  const output = $("vpnActionJobOutput");
  output.textContent = sealed ? "" : job?.output ? String(job.output) : "";
  output.hidden = !output.textContent;
  const profileStatus = $("vpnProfileStatus");
  profileStatus.textContent = "";
  $("vpnProfileDownload").hidden = true;
  $("vpnProfileShare").hidden = true;
  if (!sealed) return;
  if (!exportRequest) {
    profileStatus.textContent = "Ключ этой выдачи отсутствует в текущей вкладке. Запросите профиль ещё раз.";
    return;
  }
  if (job?.state === "succeeded" && exportRequest.status === "pending") {
    void prepareSealedDownload(exportRequest, job);
    return;
  }
  if (exportRequest.status === "ready") {
    profileStatus.textContent = "Профиль расшифрован только в этой вкладке. Сохраните его на своё устройство.";
    $("vpnProfileDownload").hidden = false;
    try { $("vpnProfileShare").hidden = !navigator.canShare?.({ files: [exportRequest.file] }); }
    catch { $("vpnProfileShare").hidden = true; }
  } else if (exportRequest.status === "decrypting") {
    profileStatus.textContent = "Расшифровываем профиль на этом устройстве…";
  } else if (exportRequest.status === "failed") {
    profileStatus.textContent = "Не удалось подготовить файл. Запросите профиль ещё раз.";
  } else if (job && !["queued", "delivered", "succeeded"].includes(job.state)) {
    profileStatus.textContent = "Выдача профиля завершилась с ошибкой. Запросите его ещё раз.";
  } else {
    profileStatus.textContent = "Ожидаем зашифрованный профиль от сервера. Не закрывайте эту вкладку.";
  }
}

function renderManagedVpn(source, availability = null) {
  renderVpnControls(source);
  const status = ["loading", "ok", "stale", "error", "unavailable"].includes(source?.source_status) ? source.source_status : "unavailable";
  const labels = { loading: "Обновляем...", ok: "Данные актуальны", stale: "Данные устарели", error: "Ошибка сбора", unavailable: "Нет данных" };
  const descriptions = {
    loading: "Запрашиваем состояние управляемого WireGuard.",
    ok: "Состояние собственных WireGuard-инстансов SovaGrid. Клиентские ключи и адреса здесь не показываются.",
    stale: "Последний снимок WireGuard устарел. Состояние могло измениться.",
    error: "Состояние управляемого WireGuard недоступно. Сервисы Amnezia показаны отдельно.",
    unavailable: "Адаптер управляемого WireGuard ещё не прислал снимок.",
  };
  const badge = $("managedSourceBadge");
  badge.textContent = labels[status];
  badge.className = `status-badge vpn-status-${status}`;
  $("managedSourceText").textContent = availability === "denied" ?
    "Нет доступа к сводке этого сервера." : availability === "unsupported" ?
      "Обновите Hub, чтобы получать сводку управляемого WireGuard." : descriptions[status];
  const available = status === "ok" || status === "stale";
  const instances = available && Array.isArray(source?.instances) ? source.instances : [];
  $("managedCount").textContent = available ? String(instances.length) : "—";
  $("managedActive").textContent = available ? String(instances.filter((item) => item.state === "active").length) : "—";
  $("managedError").textContent = available ? String(instances.filter((item) => item.state === "error").length) : "—";
  const list = $("managedInstancesList"); list.replaceChildren();
  if (!instances.length) {
    const empty = document.createElement("p"); empty.className = "no-incidents";
    empty.textContent = available ? "Управляемых WireGuard-инстансов пока нет" : "Список инстансов пока недоступен";
    list.append(empty);
    return;
  }
  const states = { active: "Активен", stopped: "Остановлен", error: "Требует проверки" };
  for (const instance of instances) {
    const card = document.createElement("article"); card.className = "vpn-service-card";
    const heading = document.createElement("div"); heading.className = "vpn-service-heading";
    const name = document.createElement("h3"); name.textContent = String(instance.name || "Инстанс");
    const stateLabel = document.createElement("span"); stateLabel.textContent = states[instance.state] || "Неизвестно";
    stateLabel.className = `vpn-service-state ${instance.state === "active" ? "running" : instance.state === "error" ? "problem" : "waiting"}`;
    heading.append(name, stateLabel);
    const iface = document.createElement("p"); iface.textContent = String(instance.interface || "");
    const grid = document.createElement("div"); grid.className = "vpn-service-meta";
    for (const [label, value] of [
      ["UDP-порт", instance.port],
      ["Подсеть", instance.subnet],
      ["Клиентов", instance.client_count],
    ]) {
      const item = document.createElement("div");
      const title = document.createElement("span"); title.textContent = label;
      const detail = document.createElement("strong"); detail.textContent = value === null || value === undefined ? "—" : String(value);
      item.append(title, detail); grid.append(item);
    }
    card.append(heading, iface, grid); list.append(card);
  }
}

function renderAmneziaDetails(source, availability = null) {
  const status = ["ok", "stale", "error", "unavailable"].includes(source?.source_status)
    ? source.source_status : "unavailable";
  const labels = { ok: "Данные актуальны", stale: "Данные устарели", error: "Ошибка сбора", unavailable: "Нет данных" };
  $("amneziaDetailBadge").textContent = labels[status];
  $("amneziaDetailBadge").className = `status-badge vpn-status-${status}`;
  const descriptions = {
    ok: "Состояние интерфейсов, процессов, клиентских записей и активности. Настройки и ключи не публикуются.",
    stale: "Последний подробный снимок устарел; состояние протоколов могло измениться.",
    error: "Подробная проверка Amnezia недоступна. Сводка Docker показана отдельно.",
    unavailable: "Подробная проверка Amnezia ещё не настроена на сервере.",
  };
  $("amneziaDetailText").textContent = availability === "denied" ?
    "Нет доступа к подробной сводке этого сервера." : availability === "unsupported" ?
      "Обновите Hub, чтобы получать подробную сводку Amnezia." : descriptions[status];
  const list = $("amneziaDetailList"); list.replaceChildren();
  const services = ["ok", "stale"].includes(status) && Array.isArray(source?.services) ? source.services : [];
  if (!services.length) {
    const empty = document.createElement("p"); empty.className = "no-incidents";
    empty.textContent = status === "ok" || status === "stale"
      ? "Детальных проверок пока нет" : "Детали протоколов недоступны";
    list.append(empty);
    return;
  }
  const names = { "amnezia-awg2": "AmneziaWG", "amnezia-wireguard": "WireGuard", "amnezia-xray": "Xray VLESS" };
  const states = {
    ready: "Работает", container_down: "Контейнер остановлен",
    identity_mismatch: "Контейнер изменён", interface_down: "Интерфейс отключён",
    registry_drift: "Расхождение клиентов", runtime_drift: "Расхождение интерфейса",
    process_down: "Процесс остановлен", error: "Проверка не удалась",
  };
  for (const service of services) {
    const card = document.createElement("article"); card.className = "vpn-service-card";
    const heading = document.createElement("div"); heading.className = "vpn-service-heading";
    const title = document.createElement("h3"); title.textContent = names[service.name] || "Amnezia";
    const state = document.createElement("span"); state.textContent = states[service.status] || "Неизвестно";
    state.className = `vpn-service-state ${service.status === "ready" ? "running" : "problem"}`;
    heading.append(title, state);
    const grid = document.createElement("div"); grid.className = "vpn-service-meta";
    const fields = [
      ["Клиентских записей", service.configured_clients],
      ["В интерфейсе", service.runtime_clients],
    ];
    if (service.name === "amnezia-xray") {
      fields.push(["API управления", service.api_enabled === true ? "Включён" : "Выключен"]);
      fields.push(["Статистика Xray", service.stats_enabled === true ? "Включена" : "Выключена"]);
    } else {
      fields.push(["Активны за 3 минуты", service.active_last_3m]);
      fields.push(["Последний handshake", service.latest_handshake_at ? timestamp(service.latest_handshake_at) : "—"]);
      fields.push(["Получено", service.received_bytes === undefined ? null : bytes(service.received_bytes)]);
      fields.push(["Отправлено", service.sent_bytes === undefined ? null : bytes(service.sent_bytes)]);
    }
    for (const [label, value] of fields) {
      const item = document.createElement("div");
      const caption = document.createElement("span"); caption.textContent = label;
      const detail = document.createElement("strong"); detail.textContent = value === null || value === undefined ? "—" : String(value);
      item.append(caption, detail); grid.append(item);
    }
    card.append(heading, grid); list.append(card);
  }
}

function renderVpn(snapshot, source = { kind: "hub" }) {
  // Hub receipt time decides freshness for remote Agents. Agent clocks can be
  // skewed, and a stale source must never be displayed as current.
  let shown = snapshot;
  if (source.kind === "server" && source.freshness === "unavailable") {
    shown = { source_status: "unavailable" };
  } else if (source.kind === "server" && source.freshness === "stale") {
    const staleIfOk = (item) => item?.source_status === "ok" ? { ...item, source_status: "stale" } : item;
    shown = { ...snapshot, source_status: snapshot?.source_status === "ok" ? "stale" : snapshot?.source_status,
      managed: staleIfOk(snapshot?.managed), amnezia_details: staleIfOk(snapshot?.amnezia_details) };
  }
  renderManagedVpn(shown?.managed || (shown?.source_status === "loading" ? { source_status: "loading" } : null), source.availability);
  renderAmneziaDetails(shown?.amnezia_details, source.availability);
  const status = ["loading", "ok", "stale", "error", "unavailable"].includes(shown?.source_status) ? shown.source_status : "unavailable";
  const services = Array.isArray(shown?.services) ? shown.services : [];
  const labels = { loading: "Обновляем...", ok: "Данные актуальны", stale: "Данные устарели", error: "Ошибка сбора", unavailable: "Нет данных" };
  const remote = source.kind === "server";
  const descriptions = remote ? {
    loading: "Запрашиваем VPN-сводку выбранного сервера.",
    ok: "Состояние обнаруженных сервисов Amnezia на выбранном сервере.",
    stale: "Последняя VPN-сводка этого сервера устарела. Состояние сервисов могло измениться.",
    error: "Agent не смог получить состояние Docker на выбранном сервере.",
    unavailable: "Agent ещё не прислал VPN-сводку для выбранного сервера.",
  } : {
    loading: "Запрашиваем снимок состояния сервисов Amnezia на хосте панели.",
    ok: "Состояние обнаруженных сервисов Amnezia на хосте центра мониторинга.",
    stale: "Последний снимок устарел. Состояние сервисов могло измениться.",
    error: "Адаптер не смог получить состояние Docker. Дождитесь следующего снимка и обновите страницу.",
    unavailable: "Адаптер VPN ещё не настроен или не прислал первый снимок.",
  };
  const badge = $("vpnSourceBadge");
  badge.textContent = source.availability === "denied" ? "Нет доступа" :
    source.availability === "unsupported" ? "Нужен новый Hub" : labels[status];
  badge.className = `status-badge vpn-status-${status}`;
  $("vpnSourceLocation").textContent = remote ? `Источник: ${source.name}` :
    source.kind === "hub" ? "Источник: хост панели (Hub)" : "Источник: сервер не выбран";
  $("vpnSourceText").textContent = source.availability === "denied" ?
    "Нет доступа к VPN-сводке выбранного сервера. Выберите доступный сервер." :
    source.availability === "unsupported" ?
      "Эта версия Hub ещё не поддерживает VPN-сводку выбранного источника. Обновите Hub." :
      source.availability === "error" ?
        "Не удалось получить VPN-сводку от Hub. Попробуйте обновить страницу." :
        source.kind === "none" ? "Добавьте сервер с Agent или выберите хост панели." : descriptions[status];
  $("vpnSnapshotTime").textContent = remote ?
    (source.receivedAt !== null && source.receivedAt !== undefined
      ? `Получено центром: ${timestamp(source.receivedAt)}${source.freshness === "stale" ? " · Данные устарели" : ""}`
      : "Снимок с сервера ещё не получен") :
    shown?.collected_at ? `Снимок: ${timestamp(shown.collected_at)}` : "Снимок ещё не получен";
  const available = status === "ok" || status === "stale";
  const detected = services.filter((item) => item.state !== "absent");
  $("vpnTotal").textContent = available ? String(detected.length) : "—";
  $("vpnRunning").textContent = available ? String(detected.filter((item) => item.state === "running").length) : "—";
  $("vpnUnhealthy").textContent = available ? String(detected.filter((item) => item.health === "unhealthy").length) : "—";
  $("vpnServicesCount").textContent = available ? String(detected.length) : "—";
  const list = $("vpnServicesList"); list.replaceChildren();
  if (!available || !detected.length) {
    const empty = document.createElement("p"); empty.className = "no-incidents";
    empty.textContent = available ? "Сервисы Amnezia не обнаружены" : "Список сервисов пока недоступен";
    list.append(empty);
    return;
  }
  const states = { created: "Создан", restarting: "Перезапускается", running: "Работает", removing: "Удаляется", paused: "Приостановлен", exited: "Остановлен", dead: "Не работает", absent: "Отсутствует", unknown: "Неизвестно", identity_mismatch: "Несоответствие контейнера" };
  const health = { healthy: "Исправен", unhealthy: "Ошибка проверки", starting: "Запускается", not_reported: "Проверка не настроена", unknown: "Неизвестно" };
  for (const service of detected) {
    const card = document.createElement("article"); card.className = "vpn-service-card";
    const heading = document.createElement("div"); heading.className = "vpn-service-heading";
    const name = document.createElement("h3"); name.textContent = String(service.service || service.name || "Сервис");
    const stateLabel = document.createElement("span"); stateLabel.textContent = states[service.state] || "Неизвестно";
    stateLabel.className = `vpn-service-state ${service.state === "running" ? "running" : service.state === "exited" || service.state === "dead" || service.state === "identity_mismatch" ? "problem" : "waiting"}`;
    heading.append(name, stateLabel);
    const meta = document.createElement("p"); meta.textContent = String(service.name || "");
    const grid = document.createElement("div"); grid.className = "vpn-service-meta";
    const healthItem = document.createElement("div");
    const healthTitle = document.createElement("span"); healthTitle.textContent = "Проверка";
    const healthValue = document.createElement("strong"); healthValue.textContent = health[service.health] || "Неизвестно";
    healthItem.append(healthTitle, healthValue);
    const portsItem = document.createElement("div");
    const portsTitle = document.createElement("span"); portsTitle.textContent = "Опубликованные порты";
    const portsValue = document.createElement("strong");
    const ports = Array.isArray(service.published_ports) ? service.published_ports : [];
    portsValue.textContent = ports.length ? ports.map((port) => `${port.port}/${port.protocol}`).join(", ") : "Нет";
    portsItem.append(portsTitle, portsValue);
    grid.append(healthItem, portsItem);
    card.append(heading, meta, grid); list.append(card);
  }
}
