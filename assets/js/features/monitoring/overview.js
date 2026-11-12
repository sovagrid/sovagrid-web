/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function percent(value) { const n = number(value); return n === null ? "—" : `${Math.round(clamp(n))}%`; }
function bytes(value) {
  const n = number(value);
  if (n === null || n < 0) return "—";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let scale = 0, amount = n;
  while (amount >= 1024 && scale < units.length - 1) { amount /= 1024; scale++; }
  return `${amount < 10 && scale > 0 ? amount.toFixed(1) : Math.round(amount)} ${units[scale]}`;
}
function duration(seconds) {
  const n = number(seconds);
  if (n === null || n < 0) return "—";
  const days = Math.floor(n / 86400), hours = Math.floor((n % 86400) / 3600), minutes = Math.floor((n % 3600) / 60);
  return days ? `${days} д ${hours} ч` : hours ? `${hours} ч ${minutes} мин` : `${minutes} мин`;
}
function timestamp(value) {
  if (value === null || value === undefined || value === "") return "—";
  const numeric = number(value);
  const date = numeric !== null ? new Date(numeric * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : new Intl.DateTimeFormat("ru", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(date);
}
function setMeter(name, value) {
  const bar = $(`${name}Bar`);
  const n = number(value);
  bar.style.width = n === null ? "0%" : `${clamp(n)}%`;
  bar.className = n >= 90 ? "danger" : n >= 75 ? "warn" : "";
  $(`${name}Value`).textContent = percent(value);
}

function renderServerSummary(server) {
  const latest = server.latest || {};
  const summary = $("heroTelemetry");
  if (!summary) return;
  summary.setAttribute("data-freshness", server.online ? "live" : server.last_seen ? "stale" : "waiting");
  $("heroTelemetryNote").textContent = server.online ? "Последний отчёт Agent"
    : server.last_seen ? "По последнему отчёту · нет связи" : "Ожидание первого отчёта";
  setMeter("cpu", latest.cpu_percent);
  setMeter("memory", latest.memory_percent);
  setMeter("disk", number(latest.disk_total_bytes) === 0 ? null : latest.disk_percent);
}

function renderServer(server) {
  if (!server) return;
  $("serverName").textContent = String(server.name || `Сервер ${server.id}`);
  const status = $("serverStatus");
  status.textContent = server.online ? "Работает" : server.last_seen ? "Нет связи" : "Ожидание агента";
  status.className = `status-badge ${server.online ? "" : server.last_seen ? "offline" : "waiting"}`;
  $("lastSeen").textContent = server.last_seen ? `Последний сигнал: ${timestamp(server.last_seen)}` : "Агент ещё не прислал данные";
  $("serverIdDetail").textContent = String(server.id ?? "—");
  const latest = server.latest || {};
  renderServerSummary(server);
  $("uptimeValue").textContent = duration(latest.uptime_seconds);
  $("memoryDetail").textContent = latest.memory_total_bytes ? `Всего ${bytes(latest.memory_total_bytes)}` : "Использование RAM";
  $("diskDetail").textContent = number(latest.disk_total_bytes) === 0 ? "Метрика корневого раздела недоступна" : latest.disk_total_bytes ? `Всего ${bytes(latest.disk_total_bytes)}` : "Заполненность корневого раздела";
  $("loadValue").textContent = number(latest.load1) === null ? "—" : Number(latest.load1).toFixed(2);
  $("networkRx").textContent = bytes(latest.network_rx_bytes);
  $("networkTx").textContent = bytes(latest.network_tx_bytes);
  $("sampleTime").textContent = timestamp(latest.collected_at);
  renderAdvanced(latest.details || {}, Boolean(server.online));
  renderClock(latest.details?.clock, Boolean(server.online));
  renderTopProcesses(latest.details?.top_processes, server);
  renderContainers(latest.details?.containers, server);
  globalThis.containerLogsRender?.(latest.details?.containers, server);
  globalThis.containerActionRenderInventory?.(latest.details?.containers, server);
  globalThis.containerAlertsRenderInventory?.();
  globalThis.filesystemAlertsRenderInventory?.();
  renderIncidents(server.id);
  globalThis.maintenanceRender?.(server);
  renderCommandServer(server);
  renderTerminalControls();
  renderEvents();
}

function renderClock(clock, online) {
  const data = clock && typeof clock === "object" && !Array.isArray(clock) ? clock : {};
  const epoch = data.system_utc_epoch;
  const validEpoch = Number.isSafeInteger(epoch) && epoch >= 1 && epoch <= 253402300799;
  $("clockUtcValue").textContent = validEpoch
    ? `${new Date(epoch * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC` : "—";
  $("clockSyncValue").textContent = data.ntp_synchronized === true ? "Синхронизировано"
    : data.ntp_synchronized === false ? "Нет синхронизации" : "Неизвестно";
  $("clockZoneValue").textContent = typeof data.timezone === "string" &&
    /^[A-Za-z0-9_.+-]+(?:\/[A-Za-z0-9_.+-]+){0,4}$/.test(data.timezone) ? data.timezone : "—";
  const offset = Number.isSafeInteger(data.rtc_offset_seconds) &&
    Math.abs(data.rtc_offset_seconds) <= 2**31 - 1 ? data.rtc_offset_seconds : null;
  $("clockRtcOffsetValue").textContent = offset === null ? "Недоступно" :
    offset === 0 ? "Совпадает" :
      `${offset > 0 ? "+" : "−"}${Math.abs(offset)} с · RTC ${offset > 0 ? "впереди" : "позади"}`;
  const unsynchronized = data.ntp_synchronized === false;
  const rtcDrift = offset !== null && Math.abs(offset) >= 30;
  const warning = $("clockWarning");
  warning.hidden = !unsynchronized && !rtcDrift;
  warning.textContent = warning.hidden ? "" :
    `${online ? "Проверьте часы сервера" : "По последнему отчёту часы сервера требовали проверки"}: ` +
    [unsynchronized ? "NTP не подтверждает синхронизацию" : null,
      rtcDrift ? `RTC расходится с системным временем на ${Math.abs(offset)} с` : null]
      .filter(Boolean).join("; ") + ".";
}

function renderTopProcesses(items, server) {
  const rows = $("topProcessesRows"), table = $("topProcessesTable"), status = $("topProcessesStatus");
  rows.replaceChildren();
  table.hidden = true;
  if (!server.online) {
    status.textContent = server.last_seen ? "Сервер не отвечает. Актуальный список процессов недоступен." : "Список появится после первого отчёта агента.";
    return;
  }
  if (!Array.isArray(items)) {
    status.textContent = "Агент пока не передал список процессов.";
    return;
  }
  if (!items.length) {
    status.textContent = "Нет процессов с доступными данными RSS.";
    return;
  }
  if (items.length > 10 || items.some((item) => !Number.isInteger(item?.pid) || item.pid < 1 ||
      typeof item.name !== "string" || !/^[A-Za-z0-9_.:+@-]{1,16}$/.test(item.name) ||
      number(item.rss_bytes) === null || number(item.rss_bytes) <= 0)) {
    status.textContent = "Не удалось отобразить список процессов: некорректные данные.";
    return;
  }
  for (const item of items) {
    const row = document.createElement("tr");
    const pid = document.createElement("td"), name = document.createElement("td"), rss = document.createElement("td");
    pid.textContent = String(item.pid);
    name.textContent = item.name;
    rss.textContent = bytes(item.rss_bytes);
    row.append(pid, name, rss); rows.append(row);
  }
  table.hidden = false;
  status.textContent = `${items.length} ${items.length === 1 ? "процесс" : items.length < 5 ? "процесса" : "процессов"} · снимок из последнего отчёта`;
}

function renderContainers(snapshot, server) {
  const list = $("containersList"), freshness = $("containersFreshness"), count = $("containersCount");
  list.replaceChildren();
  count.textContent = "—";
  if (!snapshot || snapshot.version !== 1 || !Array.isArray(snapshot.engines) || snapshot.engines.length !== 2 ||
      !Number.isSafeInteger(snapshot.collected_at) || snapshot.collected_at < 1 || snapshot.collected_at > 253402300799) {
    freshness.className = "container-freshness";
    freshness.textContent = "Мониторинг контейнеров пока не включён или Agent ещё не передал снимок.";
    return;
  }
  const age = Math.max(0, Math.floor(Date.now() / 1000 - snapshot.collected_at));
  const stale = !server.online || age > 90;
  const ageText = age < 60 ? `${age} с` : age < 3600 ? `${Math.floor(age / 60)} мин` :
    age < 86400 ? `${Math.floor(age / 3600)} ч` : `${Math.floor(age / 86400)} д`;
  freshness.textContent = `${stale ? "Устаревший снимок" : "Актуальный снимок"} · ${ageText} назад · ` +
    `${new Date(snapshot.collected_at * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC`;
  freshness.className = `container-freshness${stale ? " stale" : ""}`;
  const reasonLabels = { no_socket: "Локальный сокет недоступен", no_access: "Нет прав на локальный сокет", error: "Ошибка чтения источника" };
  const stateLabels = { created: "Создан", running: "Работает", paused: "Приостановлен", restarting: "Перезапускается",
    removing: "Удаляется", exited: "Остановлен", dead: "Ошибка", unknown: "Неизвестно" };
  const healthLabels = { starting: "Проверка запускается", healthy: "Здоров", unhealthy: "Проверка не пройдена" };
  let total = 0;
  for (const [position, expected] of ["docker", "podman"].entries()) {
    const engine = snapshot.engines[position];
    if (!engine || engine.engine !== expected || !["ok", "unavailable"].includes(engine.source_status) ||
        !Array.isArray(engine.containers) || engine.containers.length > 12) {
      freshness.className = "container-freshness stale";
      freshness.textContent = "Некорректные данные мониторинга контейнеров.";
      list.replaceChildren();
      return;
    }
    const section = document.createElement("section"); section.className = "container-engine";
    const heading = document.createElement("div"); heading.className = "container-engine-heading";
    const title = document.createElement("h3"); title.textContent = expected === "docker" ? "Docker" : "Podman";
    const badge = document.createElement("span"); badge.className = `container-engine-badge${engine.source_status === "ok" ? "" : " unavailable"}`;
    badge.textContent = engine.source_status === "ok" ? `${engine.containers.length}${engine.truncated ? "+" : ""}` : "Недоступен";
    heading.append(title, badge); section.append(heading);
    if (engine.source_status !== "ok") {
      const message = document.createElement("p"); message.className = "container-empty";
      message.textContent = reasonLabels[engine.reason] || "Нет доступа к источнику";
      section.append(message);
    } else if (!engine.containers.length) {
      const message = document.createElement("p"); message.className = "container-empty";
      message.textContent = "Контейнеров нет."; section.append(message);
    } else {
      const grid = document.createElement("div"); grid.className = "container-grid";
      for (const item of engine.containers) {
        if (typeof item?.id !== "string" || !/^[0-9a-f]{64}$/.test(item.id) ||
            typeof item.name !== "string" || typeof item.image !== "string" ||
            !Object.hasOwn(stateLabels, item.state)) continue;
        const card = document.createElement("article"); card.className = "container-card";
        const top = document.createElement("div"); top.className = "container-card-top";
        const name = document.createElement("strong"); name.textContent = item.name;
        const state = document.createElement("span"); state.textContent = stateLabels[item.state];
        state.className = `container-state${item.state === "running" && item.health !== "unhealthy" ? " running" : ""}`;
        top.append(name, state); card.append(top);
        const image = document.createElement("p"); image.className = "container-image"; image.textContent = item.image;
        const metadata = document.createElement("p"); metadata.className = "container-meta";
        metadata.textContent = `${item.id.slice(0, 12)} · ${healthLabels[item.health] || "Проверка здоровья недоступна"} · ` +
          `перезапусков: ${Number.isSafeInteger(item.restarts) && item.restarts >= 0 ? item.restarts : "—"}`;
        const usage = document.createElement("p"); usage.className = "container-usage";
        usage.textContent = `CPU ${number(item.cpu_percent) === null ? "—" : `${Number(item.cpu_percent).toFixed(1)}%`} · RAM ${bytes(item.memory_bytes)}`;
        card.append(image, metadata, usage); grid.append(card); total++;
      }
      section.append(grid);
      if (engine.truncated) {
        const note = document.createElement("p"); note.className = "container-empty";
        note.textContent = "Показаны только первые 12 контейнеров этого источника."; section.append(note);
      }
    }
    list.append(section);
  }
  count.textContent = String(total);
}

function rootInodePercent(details) {
  const root = Array.isArray(details.filesystems) ? details.filesystems.find((item) => item?.mountpoint === "/") : null;
  if (!root || !Number.isSafeInteger(root.inodes_total) || !Number.isSafeInteger(root.inodes_available) ||
      root.inodes_total <= 0 || root.inodes_available < 0 || root.inodes_available > root.inodes_total ||
      typeof root.inodes_used_percent !== "number" || !Number.isFinite(root.inodes_used_percent)) return null;
  const calculated = Math.round(10000 * (1 - root.inodes_available / root.inodes_total)) / 100;
  return Math.abs(calculated - root.inodes_used_percent) <= 0.05 ? calculated : null;
}

function renderAdvanced(details, online = false) {
  const swap = details.swap || {};
  $("swapValue").textContent = number(swap.total_bytes) === 0 ? "Нет" : number(swap.used_percent) === null ? "—" : percent(swap.used_percent);
  $("load5Value").textContent = number(details.load5) === null ? "—" : Number(details.load5).toFixed(2);
  $("load15Value").textContent = number(details.load15) === null ? "—" : Number(details.load15).toFixed(2);
  const running = number(details.processes?.running), blocked = number(details.processes?.blocked);
  $("processValue").textContent = running === null ? "—" : `${running} активных${blocked === null ? "" : ` · ${blocked} ожидают`}`;
  const failedServices = number(details.services?.failed_count);
  $("failedServicesValue").textContent = failedServices === null ? "—" : String(failedServices);

  const filesystems = Array.isArray(details.filesystems) ? details.filesystems : [];
  const inodeUsed = rootInodePercent(details);
  $("rootInodeStatus").textContent = inodeUsed === null
    ? "Состояние inode корня неизвестно: Agent не передал согласованные счётчики."
    : online ? `Последнее подтверждённое измерение: использовано ${percent(inodeUsed)} inode корня.`
      : `Последнее измерение: использовано ${percent(inodeUsed)} inode корня. Текущее состояние неизвестно: Agent не на связи.`;
  renderAdvancedRows("filesystemsList", filesystems.map((item) => ({
    label: String(item.mountpoint || "Раздел"),
    value: percent(item.used_percent),
    note: `${String(item.fstype || "")} · свободно ${bytes(item.available_bytes)}${item.mountpoint === "/" ? ` · inode ${inodeUsed === null ? "неизвестно" : percent(inodeUsed)}` : number(item.inodes_used_percent) === null || Number(item.inodes_total) <= 0 ? "" : ` · inode ${percent(item.inodes_used_percent)}`}`,
  })));
  const interfaces = Array.isArray(details.interfaces) ? details.interfaces : [];
  renderAdvancedRows("interfacesList", interfaces.map((item) => ({
    label: String(item.name || "Интерфейс"),
    value: `↓ ${bytes(item.rx_bytes)} · ↑ ${bytes(item.tx_bytes)}`,
    note: `Ошибки RX/TX: ${number(item.rx_errors) ?? 0}/${number(item.tx_errors) ?? 0}`,
  })));
  const disks = Array.isArray(details.disk_io) ? details.disk_io : [];
  renderAdvancedRows("diskIoList", disks.map((item) => ({
    label: String(item.device || "Диск"),
    value: `↓ ${bytes(item.read_bytes)} · ↑ ${bytes(item.write_bytes)}`,
    note: "Накоплено с запуска системы",
  })));
  const serviceLabels = { active: "Работает", inactive: "Остановлена", failed: "Ошибка", activating: "Запускается", deactivating: "Останавливается" };
  const units = Array.isArray(details.services?.units) ? details.services.units : [];
  renderAdvancedRows("servicesList", units.map((item) => ({
    label: String(item.name || "Служба"),
    value: serviceLabels[item.active] || "Неизвестно",
    note: String(item.sub || "—"),
  })));
}

function renderAdvancedRows(id, rows) {
  const list = $(id); list.replaceChildren();
  if (!rows.length) { const empty = document.createElement("p"); empty.className = "advanced-empty"; empty.textContent = "Данные пока недоступны"; list.append(empty); return; }
  for (const row of rows) {
    const item = document.createElement("div"); item.className = "advanced-row";
    const top = document.createElement("div"); top.className = "advanced-row-top";
    const label = document.createElement("span"); label.textContent = row.label;
    const value = document.createElement("strong"); value.textContent = row.value;
    const note = document.createElement("p"); note.textContent = row.note;
    top.append(label, value); item.append(top, note); list.append(item);
  }
}

function renderHistory(samples) {
  state.history = samples;
  const labels = { cpu_percent: "Нагрузка CPU", memory_percent: "Использование памяти", disk_percent: "Заполненность диска" };
  $("historyHeading").textContent = labels[state.chartField];
  $("cpuChart").setAttribute("aria-label", `График: ${labels[state.chartField].toLowerCase()}`);
  document.querySelectorAll("[data-chart]").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.chart === state.chartField)));
  const valid = samples.filter((sample) => number(sample[state.chartField]) !== null &&
    (state.chartField !== "disk_percent" || number(sample.disk_total_bytes) !== 0)).sort((a, b) => Number(a.collected_at) - Number(b.collected_at));
  const area = $("chartArea"), line = $("chartLine");
  if (valid.length < 2) { area.setAttribute("d", ""); line.setAttribute("d", ""); $("chartEmpty").hidden = false; $("chartStart").textContent = "—"; $("chartEnd").textContent = "—"; return; }
  const firstTime = Number(valid[0].collected_at), lastTime = Number(valid.at(-1).collected_at);
  const points = valid.map((sample, index) => [
    lastTime > firstTime ? (Number(sample.collected_at) - firstTime) * 600 / (lastTime - firstTime) : index * 600 / (valid.length - 1),
    150 - clamp(sample[state.chartField]) * 1.2,
  ]);
  const path = points.map(([x, y], index) => `${index ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  line.setAttribute("d", path);
  area.setAttribute("d", `${path} L600 150 L0 150 Z`);
  $("chartEmpty").hidden = true;
  $("chartStart").textContent = timestamp(valid[0].collected_at);
  $("chartEnd").textContent = timestamp(valid.at(-1).collected_at);
}
