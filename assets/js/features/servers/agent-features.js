/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

// Reuse the reviewed Add Server SSH route, including its separate jump pins.
// SSH secrets live only in its visible inputs and per-request objects.
const agentFeatures = { active: false, generation: 0, session: 0, token: null, current: null,
  plan: null, selectionKey: "", selected: "", identity: null, servers: null, intent: null, terminalOnly: false };
const AGENT_FEATURE_LABELS = { commands: "Команды Agent", terminal: "Терминал", files: "Файлы" };
const afElement = (id) => document.getElementById(id);

function agentFeaturesDesired() {
  if (agentFeatures.terminalOnly) return afElement("agentFeaturesTerminal").checked;
  return Object.fromEntries(AGENT_FEATURE_FLAGS.map((key) => [key,
    afElement("agentFeatures" + key[0].toUpperCase() + key.slice(1)).checked]));
}
function agentFeaturesAllowed() { return serverSetupAllowed(); }
function agentFeaturesServer() {
  return agentFeatures.servers?.find((row) => row.id === afElement("agentFeaturesServer").value) || null;
}
function agentFeaturesError(message = "") {
  if (message) showError(afElement("agentFeaturesError"), message);
  else clearError(afElement("agentFeaturesError"));
}
function agentFeaturesClearPlan() {
  agentFeatures.plan = null;
  afElement("agentFeaturesConfirm").checked = false;
  afElement("agentFeaturesReview").hidden = true;
}
function agentFeaturesInvalidate() {
  agentFeatures.generation++;
  agentFeatures.current = null;
  agentFeatures.identity = null;
  agentFeaturesClearPlan();
  afElement("agentFeaturesReturnTerminal").hidden = true;
  afElement("agentFeaturesNotice").textContent = "";
  agentFeaturesError();
}
function agentFeaturesReset() {
  agentFeatures.session++;
  agentFeaturesInvalidate();
  agentFeatures.active = false;
  agentFeatures.intent = null;
  agentFeatures.terminalOnly = false;
  agentFeatures.token = null;
  agentFeatures.selectionKey = "";
  agentFeatures.selected = "";
  agentFeatures.servers = null;
  afElement("agentFeaturesPanel").hidden = true;
  afElement("addServerHeading").textContent = "Добавить Ubuntu-сервер";
  afElement("addServerEyebrow").textContent = "Новый сервер";
  afElement("serverSetupTabs").hidden = false;
  afElement("serverSetupIntro").hidden = false;
  afElement("serverSetupDirectTerminalButton").hidden = false;
  afElement("serverSetupStatusButton").hidden = false;
}
function agentFeaturesAccessChanged() {
  if (agentFeatures.active && (!agentFeaturesAllowed() || state.token !== agentFeatures.token)) {
    agentFeaturesReset();
    serverSetupInvalidate();
    serverSetupClearSecrets();
    globalThis.sovagridDirectSSH?.clearCredentials?.();
    if (afElement("addServerDialog").open) afElement("addServerDialog").close();
  }
  agentFeaturesRender();
}
function agentFeaturesRoute() {
  const reviewed = serverSetup.reviewed;
  if (!reviewed || reviewed.hops || serverSetup.changedPin || !afElement("serverSetupTrust").checked) return null;
  let target;
  try { target = serverSetupTarget(); } catch { return null; }
  if (target.host !== reviewed.host || target.port !== reviewed.port) return null;
  const viaJump = Boolean(globalThis.sovagridDirectSSH?.jumpEnabled?.());
  const jump = viaJump ? globalThis.sovagridDirectSSH?.reviewedJump?.() : null;
  if (viaJump && (!jump || !reviewed.viaJump || reviewed.jumpHost !== jump.host ||
      reviewed.jumpPort !== jump.port || reviewed.jumpFingerprint !== jump.fingerprint ||
      !serverSetupHostKeyBlobValid(reviewed.host_key_blob))) return null;
  if (!viaJump && reviewed.viaJump) return null;
  return { reviewed: { ...reviewed }, jump, server_id: afElement("agentFeaturesServer").value,
    username: afElement("serverSetupUsername").value.trim(),
    method: afElement("serverSetupAuthKey").checked ? "private_key" : "password" };
}
function agentFeaturesSameRoute(left, right = agentFeaturesRoute()) {
  if (!left || !right) return false;
  return left.server_id === right.server_id && left.username === right.username && left.method === right.method &&
    left.reviewed.host === right.reviewed.host && left.reviewed.port === right.reviewed.port &&
    left.reviewed.fingerprint === right.reviewed.fingerprint &&
    left.jump?.host === right.jump?.host && left.jump?.port === right.jump?.port &&
    left.jump?.fingerprint === right.jump?.fingerprint;
}
function agentFeaturesRender() {
  const allowed = agentFeaturesAllowed();
  for (const element of document.querySelectorAll("[data-agent-features-entry]")) {
    element.hidden = !allowed;
    element.disabled = !selectedServer();
  }
  afElement("serverSetupAgentFeaturesButton").hidden = !allowed || serverSetup.job?.phase !== "active" ||
    Boolean(serverSetup.job.hop_count);
  afElement("agentFeaturesPanel").hidden = !agentFeatures.active;
  afElement("agentFeaturesTerminalHelp").hidden = true;
  if (!agentFeatures.active) return;
  const fromTerminal = agentFeatures.intent === "terminal";
  const terminalOnly = agentFeatures.terminalOnly;
  afElement("addServerHeading").textContent = fromTerminal ? "Настроить терминал" : "Настроить разрешения Agent";
  afElement("agentFeaturesTerminalHelp").hidden = !fromTerminal;
  afElement("agentFeaturesTerminalHelp").textContent = terminalOnly ?
    "Укажите SSH-адрес выбранного сервера и сверьте его ключ. Затем проверьте права и подтвердите доступ к терминалу." :
    "Сверьте SSH-ключ и проверьте текущие разрешения. Мастер покажет план и попросит подтверждение.";
  afElement("addServerEyebrow").textContent = "Доступ к серверу";
  afElement("serverSetupTabs").hidden = true;
  afElement("serverSetupIntro").hidden = true;
  afElement("serverSetupRecovery").hidden = true;
  afElement("serverSetupResult").hidden = true;
  afElement("serverSetupInstallPanel").hidden = true;
  afElement("serverSetupJobReview").hidden = true;
  afElement("serverSetupDirectTerminalButton").hidden = true;
  afElement("serverSetupStatusButton").hidden = true;
  const select = afElement("agentFeaturesServer");
  const rows = agentFeatures.servers || [];
  const selectionKey = JSON.stringify(rows.map((row) => [row.id, row.name]));
  if (selectionKey !== agentFeatures.selectionKey) {
    const selected = agentFeatures.selected || select.value;
    const prompt = document.createElement("option"); prompt.value = ""; prompt.textContent = "Выберите сервер";
    select.replaceChildren(prompt, ...rows.map((row) => {
      const option = document.createElement("option"); option.value = row.id; option.textContent = row.name || row.id; return option;
    }));
    select.value = rows.some((row) => row.id === selected) ? selected : "";
    agentFeatures.selectionKey = selectionKey;
  }
  const route = agentFeaturesRoute();
  const ready = allowed && state.token === agentFeatures.token && route && agentFeaturesServer() && AGENT_FEATURE_UUID.test(route.server_id);
  const busy = serverSetup.busy;
  const desired = agentFeaturesDesired();
  select.disabled = busy || fromTerminal;
  afElement("agentFeaturesRead").disabled = busy || !ready;
  afElement("agentFeaturesRead").textContent = serverSetup.phase === "features_read" ? "Проверяем Agent…" : "2. Проверить Agent и текущие разрешения";
  afElement("agentFeaturesOptions").hidden = !agentFeatures.current;
  afElement("agentFeaturesOptionsHeading").textContent = terminalOnly ? "Доступ к терминалу" : "Что разрешить на Agent";
  afElement("agentFeaturesChoicesLegend").textContent = terminalOnly ? "Терминал" : "Новые локальные разрешения";
  afElement("agentFeaturesCommandsRow").hidden = terminalOnly;
  afElement("agentFeaturesFilesRow").hidden = terminalOnly;
  afElement("agentFeaturesGeneralHelp").hidden = terminalOnly;
  for (const key of AGENT_FEATURE_FLAGS) afElement("agentFeatures" + key[0].toUpperCase() + key.slice(1)).disabled = busy;
  const selectionValid = agentFeaturesValidSelection(desired, terminalOnly);
  afElement("agentFeaturesDependency").hidden = terminalOnly || selectionValid;
  afElement("agentFeaturesPreview").disabled = busy || !ready || !agentFeatures.current || !selectionValid;
  if (agentFeatures.plan && !agentFeaturesSameRoute(agentFeatures.plan.route)) agentFeaturesClearPlan();
  const plan = agentFeatures.plan;
  const validPlan = plan && agentFeaturesSameRoute(plan.route) &&
    agentFeaturesMatchesSelection(plan.reply.desired, desired, terminalOnly);
  afElement("agentFeaturesReview").hidden = !validPlan;
  afElement("agentFeaturesConfirm").disabled = busy || !validPlan;
  afElement("agentFeaturesApply").disabled = busy || !validPlan || !plan.reply.can_apply ||
    !plan.reply.change_required || !afElement("agentFeaturesConfirm").checked;
  afElement("agentFeaturesApply").textContent = serverSetup.phase === "features_apply" ? "Применяем и проверяем Agent…" : "4. Применить разрешения";
}
function agentFeaturesOpen(serverId = state.selectedId, target = null, { intent = null } = {}) {
  if (!agentFeaturesAllowed()) return;
  if (!afElement("addServerDialog").open) afElement("addServerDialog").showModal();
  serverSetupReset();
  agentFeatures.active = true;
  agentFeatures.intent = intent;
  agentFeatures.terminalOnly = intent === "terminal" &&
    agentTerminalPolicy(state.servers.find((server) => server.id === serverId)?.terminal_access);
  agentFeatures.token = state.token;
  agentFeatures.selected = AGENT_FEATURE_UUID.test(serverId || "") ? serverId : "";
  if (target) {
    afElement("serverSetupHost").value = target.host;
    afElement("serverSetupPort").value = String(target.port);
    afElement("serverSetupUsername").value = target.username;
  }
  serverSetupRender();
  afElement("serverSetupHost").focus?.();
  return agentFeaturesLoadServers();
}
async function agentFeaturesLoadServers() {
  const session = agentFeatures.session;
  const token = agentFeatures.token;
  afElement("agentFeaturesNotice").textContent = "Проверяем список отдельных Agent…";
  try {
    const reply = await request("/api/v1/agent-management");
    if (!agentFeatures.active || session !== agentFeatures.session || state.token !== token || !agentFeaturesAllowed()) return;
    if (!reply || typeof reply !== "object" || Array.isArray(reply) ||
        JSON.stringify(Object.keys(reply).sort()) !== JSON.stringify(["servers", "truncated"]) ||
        typeof reply.truncated !== "boolean" || !Array.isArray(reply.servers) || reply.servers.length > 256) throw new Error("INVALID_RESPONSE");
    if (reply.truncated) throw new Error("SERVER_LIST_LIMIT");
    const seen = new Set();
    for (const row of reply.servers) {
      if (!row || typeof row !== "object" || Array.isArray(row) ||
          JSON.stringify(Object.keys(row).sort()) !== JSON.stringify(["id", "name"]) ||
          !AGENT_FEATURE_UUID.test(row.id || "") || seen.has(row.id) || typeof row.name !== "string" ||
          [...row.name].length < 1 || [...row.name].length > 80 || row.name.trim() !== row.name ||
          /[\x00-\x1f\x7f-\x9f]/.test(row.name)) throw new Error("INVALID_RESPONSE");
      seen.add(row.id);
    }
    agentFeatures.servers = reply.servers.map((row) => ({ id: row.id, name: row.name }));
    const selectedIsMissing = Boolean(agentFeatures.selected &&
      !reply.servers.some((server) => server.id === agentFeatures.selected));
    afElement("agentFeaturesNotice").textContent = agentFeatures.intent === "terminal" && selectedIsMissing
      ? "Для выбранного сервера этот мастер недоступен. Он настраивает отдельные Agent, подключённые по SSH. Обратитесь к администратору установки."
      : reply.servers.length ?
      "В списке только отдельные Agent, подключённые через SSH. Выберите Agent и проверьте его адрес." :
      "Отдельных Agent пока нет. Подключите дополнительный Ubuntu-сервер через «Добавить сервер → SSH», затем откройте этот мастер снова.";
  } catch (error) {
    if (agentFeatures.active && session === agentFeatures.session && state.token === token) {
      agentFeatures.servers = [];
      agentFeaturesError(error.message === "SERVER_LIST_LIMIT" ? "Мастер поддерживает до 256 отдельных Agent. Список не был усечён для изменения разрешений." : agentFeaturesExplain(error));
    }
  } finally { if (agentFeatures.active && session === agentFeatures.session) agentFeaturesRender(); }
}
async function agentFeaturesAfterEnrollment() {
  if (serverSetup.job?.phase !== "active" || serverSetup.job.hop_count || !agentFeaturesAllowed()) return;
  const token = state.token;
  const serverId = serverSetup.job.server_id;
  let target = null;
  try { target = { ...serverSetupTarget(), username: afElement("serverSetupUsername").value.trim() }; } catch { /* User chooses a route afresh. */ }
  await refresh();
  if (state.token === token && agentFeaturesAllowed()) agentFeaturesOpen(serverId || "", target);
}
function agentFeaturesExplain(error, apply = false) {
  const messages = { AGENT_NOT_ENROLLED: "Этот мастер работает с отдельным Agent, установленным через SSH из панели или Connect. Полная установка Hub здесь не изменяется.",
    ROOT_REQUIRED: "Нужен root или пользователь с уже разрешённым sudo без пароля. Пароль sudo не используется.",
    IDENTITY_MISMATCH: "SSH-сервер не подтвердил принадлежность выбранному Agent. Проверьте сервер в списке и адрес SSH.",
    SERVER_MISMATCH: "На SSH-сервере найден другой Agent. Проверьте выбор сервера и адрес.",
    REVIEW_CHANGED: "Состояние изменилось. Проверьте Agent и получите новый план перед подтверждением.",
    STALE_PREVIEW: "Состояние Agent или допуск Hub изменились. Проверьте Agent и получите новый план перед подтверждением.",
    STALE_REVISION: "Допуск Hub изменился. Проверьте Agent и получите новый план.",
    RECOVERY_REQUIRED: "На сервере есть незавершённое изменение. Проверьте Agent снова и подтвердите план восстановления.",
    INVALID_RESPONSE: "Hub вернул несовместимый ответ. Обновите серверную часть перед изменением разрешений.",
    INVALID_USERNAME: "Введите корректное имя SSH-пользователя.", INVALID_KEY: "Выберите SSH-ключ до 64 КиБ.",
    KEY_NOT_SAVED: "Сначала сохраните созданный приватный ключ.", FILE_READ_FAILED: "Не удалось прочитать выбранный SSH-ключ.",
    PASSWORD_INVALID: "Введите пароль SSH длиной до 1024 символов.",
    AGENT_UPDATE_REQUIRED: "Для отдельного доступа к терминалу нужно обновить Agent на выбранном сервере.",
    TERMINAL_PERMISSION_UNAVAILABLE: "Отдельный доступ к терминалу пока недоступен на этом Hub. Проверьте версию серверного пакета и статус обновления." };
  if (agentFeatures.terminalOnly && error?.status === 400 && error?.message === "INVALID_INPUT") {
    return messages.TERMINAL_PERMISSION_UNAVAILABLE;
  }
  if (error?.status === 404) return "Этот Hub ещё не поддерживает настройку разрешений Agent через Web. Обновите серверную часть.";
  if (error?.message === "SSH_TIMEOUT" || error?.message === "APPLY_UNCERTAIN") return apply ?
    "Ответ потерян. Разрешения могли измениться: сначала проверьте Agent снова. Новый запуск требует нового плана." :
    "Проверка не завершилась. Введите SSH-данные и проверьте Agent снова.";
  return messages[error?.message] || serverSetupExplain(error);
}
function agentFeaturesShowCurrent(reply) {
  if (agentFeatures.terminalOnly) {
    afElement("agentFeaturesCurrent").textContent = `В Hub: ${reply.terminal_access.enabled ? "разрешён" : "выключен"} · На Agent: ${reply.current.terminal ? "включён" : "выключен"}.`;
    return;
  }
  afElement("agentFeaturesCurrent").textContent = AGENT_FEATURE_FLAGS.map((key) =>
    `${AGENT_FEATURE_LABELS[key]}: ${reply.current[key] ? "включены" : "выключены"}`).join(" · ") +
    ` · Допуск Hub: ${reply.hub_enabled ? "включён" : "выключен"}.`;
}
function agentFeaturesShowPlan(reply, route) {
  agentFeatures.plan = { reply, route };
  const server = agentFeaturesServer();
  afElement("agentFeaturesScope").textContent = `${server?.name || route.server_id} · SSH ${route.reviewed.host}:${route.reviewed.port}`;
  const terminalOnly = agentFeatures.terminalOnly;
  const keys = terminalOnly ? ["terminal"] : AGENT_FEATURE_FLAGS;
  const lines = keys.map((key) => `${AGENT_FEATURE_LABELS[key]}: ${reply.current[key] ? "включено" : "выключено"} → ${reply.desired[key] ? "включено" : "выключено"}`);
  const hubAccess = terminalOnly ? reply.terminal_access.enabled : reply.hub_enabled;
  const hubDesired = terminalOnly ? reply.desired.terminal : reply.desired.commands;
  lines.push(`Допуск ${terminalOnly ? "терминала" : "команд"} в Hub: ${hubAccess ? "включён" : "выключен"} → ${hubDesired ? "включён" : "выключен"}`);
  afElement("agentFeaturesChanges").replaceChildren(...lines.map((text) => {
    const item = document.createElement("li"); item.textContent = text; return item;
  }));
  afElement("agentFeaturesConfirmText").textContent = terminalOnly ?
    `Подтверждаю ${hubDesired ? "включение" : "отключение"} терминала на этом сервере` : reply.desired.commands ?
    "Я проверил этот сервер и разрешаю произвольные команды на Agent и их допуск в Hub по этому плану" :
    "Я проверил этот сервер и подтверждаю отключение команд и указанный план разрешений";
  afElement("agentFeaturesConfirm").checked = false;
  afElement("agentFeaturesNotice").textContent = !reply.change_required ? "Выбранные разрешения уже установлены." :
    reply.recovery_required ? "План также завершит незавершённую смену разрешений. Сверьте параметры перед подтверждением." :
      "План готов. До подтверждения разрешения не изменены.";
}
async function agentFeaturesRequest(action, desired) {
  if (!agentFeatures.active || serverSetup.busy || !agentFeaturesAllowed() || state.token !== agentFeatures.token) return;
  const route = agentFeaturesRoute();
  if (!route || !agentFeaturesServer() || !AGENT_FEATURE_UUID.test(route.server_id)) { agentFeaturesError("Выберите отдельный Agent в Hub и сверьте SSH-ключ выбранного адреса."); return; }
  const plan = agentFeatures.plan;
  const terminalOnly = agentFeatures.terminalOnly;
  if (action === "apply" && (!plan || !afElement("agentFeaturesConfirm").checked || !plan.reply.can_apply ||
      !plan.reply.change_required || !agentFeaturesSameRoute(plan.route) ||
      !agentFeaturesMatchesSelection(plan.reply.desired, desired, terminalOnly))) return;
  if (desired !== null && !agentFeaturesValidSelection(desired, terminalOnly)) {
    agentFeaturesError("Для терминала и файлов требуется явно разрешить команды."); return;
  }
  const generation = ++agentFeatures.generation;
  const seq = ++serverSetup.seq;
  const token = state.token;
  serverSetup.busy = true;
  serverSetup.phase = action === "apply" ? "features_apply" : desired === null ? "features_read" : "features_preview";
  afElement("agentFeaturesReturnTerminal").hidden = true;
  agentFeaturesError();
  serverSetupRender();
  let credentials;
  const current = () => agentFeatures.active && agentFeatures.generation === generation && seq === serverSetup.seq &&
    state.token === token && agentFeaturesAllowed() && afElement("addServerDialog").open && agentFeaturesSameRoute(route);
  try {
    credentials = await serverSetupReadCredentials(seq, route.reviewed, { rootOnly: false, clear: false });
    if (route.jump) {
      credentials.jump = await globalThis.sovagridDirectSSH.installJumpCredentials(seq, route.jump, { clear: false });
      credentials.host_key_blob = route.reviewed.host_key_blob;
    }
    if (!current()) throw new Error("STALE_REQUEST");
    const payload = agentFeaturesPayload(credentials, route.server_id, desired, terminalOnly);
    if (action === "apply") Object.assign(payload, { expected_review_sha256: plan.reply.review_sha256, confirm: true });
    const reply = await serverSetupApi(`/api/v1/browser-ssh/agent-features/${action}`, payload, 510000, seq);
    if (!current()) return;
    if (!agentFeaturesReply(reply, route, action === "apply" ? "applied" : "preview", desired, terminalOnly) ||
        (terminalOnly && action === "apply" &&
          !agentFeaturesPreserveOtherAccess(reply, plan.reply.current, plan.reply.hub_enabled))) {
      throw new Error("INVALID_RESPONSE");
    }
    serverSetupSavePin(route.reviewed.host, route.reviewed.port, route.reviewed.fingerprint);
    agentFeatures.current = reply;
    agentFeatures.identity = route;
    agentFeaturesShowCurrent(reply);
    if (action === "apply") {
      agentFeaturesClearPlan();
      serverSetupClearSecrets();
      globalThis.sovagridDirectSSH?.clearCredentials?.();
      afElement("agentFeaturesNotice").textContent = terminalOnly ?
        `Терминал ${desired ? "включён" : "выключен"}. Agent подтвердил состояние и отправил свежую метрику.` :
        "Разрешения применены. Agent перезапущен, подтвердил новые метрики и параметры из плана.";
      afElement("agentFeaturesReturnTerminal").hidden = !terminalOnly;
      void refresh();
    } else if (desired === null) {
      agentFeaturesClearPlan();
      for (const key of AGENT_FEATURE_FLAGS) afElement("agentFeatures" + key[0].toUpperCase() + key.slice(1)).checked = reply.desired[key];
      afElement("agentFeaturesNotice").textContent = reply.recovery_required ?
        "Найдена незавершённая смена разрешений. Предложены её параметры: проверьте их и запросите новый план." :
        terminalOnly ? "Agent проверен. Выберите состояние терминала и посмотрите план." :
          "Agent проверен. Выберите разрешения и посмотрите план перед применением.";
    } else agentFeaturesShowPlan(reply, route);
  } catch (error) {
    if (current()) {
      agentFeaturesClearPlan();
      serverSetupClearSecrets();
      globalThis.sovagridDirectSSH?.clearCredentials?.();
      if (error.message === "HOST_KEY_CHANGED") serverSetupInvalidate();
      agentFeaturesError(agentFeaturesExplain(error, action === "apply"));
    }
  } finally {
    if (credentials) {
      for (const key of ["password", "private_key", "passphrase"]) credentials[key] = "";
      if (credentials.jump) for (const key of ["password", "private_key", "passphrase"]) credentials.jump[key] = "";
    }
    if (seq === serverSetup.seq) { serverSetup.busy = false; serverSetup.phase = null; serverSetupRender(); }
  }
}

for (const element of document.querySelectorAll("[data-agent-features-entry]")) element.addEventListener("click", () => agentFeaturesOpen());
afElement("serverSetupAgentFeaturesButton").addEventListener("click", () => { void agentFeaturesAfterEnrollment(); });
afElement("agentFeaturesServer").addEventListener("change", () => {
  agentFeatures.selected = afElement("agentFeaturesServer").value;
  agentFeaturesInvalidate(); agentFeaturesRender();
});
for (const key of AGENT_FEATURE_FLAGS) afElement("agentFeatures" + key[0].toUpperCase() + key.slice(1)).addEventListener("change", () => {
  agentFeatures.generation++;
  agentFeaturesClearPlan(); agentFeaturesRender();
});
afElement("agentFeaturesRead").addEventListener("click", () => { void agentFeaturesRequest("preview", null); });
afElement("agentFeaturesPreview").addEventListener("click", () => { void agentFeaturesRequest("preview", agentFeaturesDesired()); });
afElement("agentFeaturesConfirm").addEventListener("change", agentFeaturesRender);
afElement("agentFeaturesApply").addEventListener("click", () => { void agentFeaturesRequest("apply", agentFeaturesDesired()); });
afElement("agentFeaturesReturnTerminal").addEventListener("click", () => afElement("addServerDialog").close());
globalThis.agentFeaturesActive = () => agentFeatures.active;
globalThis.agentFeaturesRead = () => agentFeaturesRequest("preview", null);
globalThis.agentFeaturesRender = agentFeaturesRender;
globalThis.agentFeaturesInvalidate = agentFeaturesInvalidate;
globalThis.agentFeaturesReset = agentFeaturesReset;
globalThis.agentFeaturesAccessChanged = agentFeaturesAccessChanged;
agentFeaturesRender();
