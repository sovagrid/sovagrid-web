/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

async function addServer(event) {
  event.preventDefault();
  clearError($("addServerError"));
  $("confirmAddButton").disabled = true;
  try {
    const payload = await request("/api/v1/servers", { method: "POST", body: JSON.stringify({ name: $("newServerName").value.trim() }) });
    if (!payload.id || !payload.agent_token) throw new Error("Сервер создан, но ID или токен агента не получен.");
    $("addServerDialog").close();
    $("newServerName").value = "";
    $("serverId").textContent = payload.id;
    $("agentToken").textContent = payload.agent_token;
    $("tokenDialog").showModal();
    state.selectedId = payload.server?.id ?? payload.id ?? state.selectedId;
    await refresh();
  } catch (error) { showError($("addServerError"), error.message || "Не удалось добавить сервер."); }
  finally { $("confirmAddButton").disabled = false; }
}

const serverSetup = { seq: 0, busy: false, phase: null, controllers: new Set(), mode: "ssh",
  reviewed: null, changedPin: false, kind: null, jobs: [], recovery: null, job: null, pollTimer: null };
const serverSetupFingerprintPattern = /^SHA256:[A-Za-z0-9+/]{43}$/;
const serverSetupHostKeyBlobPattern = /^[A-Za-z0-9+/]+={0,2}$/;
function serverSetupHostKeyBlobValid(value) {
  return typeof value === "string" && value.length >= 12 && value.length <= 10924 &&
    serverSetupHostKeyBlobPattern.test(value);
}
const serverSetupUsernamePattern = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const serverSetupKinds = {
  missing: ["SovaGrid не обнаружен", "Linux-сервер доступен. Проверка ничего не установила и не добавила в панель. Ниже можно подготовить Agent."],
  managed: ["Найдена управляемая установка", "На Linux-сервере обнаружена установка SovaGrid. Проверьте её принадлежность и подключение отдельно; этот запрос не добавил сервер в панель."],
  agent_only: ["Найден отдельный Agent", "На Linux-сервере обнаружен Agent без полной установки Hub. Для подключения к этой панели потребуется отдельная регистрация."],
  conflict: ["Обнаружена конфликтующая установка", "На сервере есть неполные или несовместимые признаки SovaGrid. Ничего не изменено; проверьте его вручную."],
  unsupported: ["Система не поддерживается", "Нужны Linux, Python 3.10+ и работающий systemd 247+. Установка здесь не предлагается."],
  unknown: ["Состояние не удалось определить", "Данных недостаточно для надёжного вывода. Возможно, у SSH-пользователя нет root или sudo без запроса пароля. Ничего не изменено."],
};
function serverSetupAllowed() {
  return Boolean(state.token && state.user?.role === "admin" && state.access?.unrestricted_admin === true &&
    state.base === location.origin && (location.protocol === "https:" ||
      (location.protocol === "http:" && isLoopback(location))));
}
function serverSetupReason() {
  if (!state.token || state.user?.role !== "admin" || state.access?.unrestricted_admin !== true)
    return "Для SSH-проверки войдите администратором с доступом ко всем серверам.";
  if (state.base !== location.origin)
    return "Откройте панель напрямую на HTTPS-адресе этого Hub: SSH-данные нельзя передать через другой адрес Hub.";
  if (!serverSetupAllowed())
    return "Откройте панель по HTTPS или через локальный SSH-туннель. На обычном HTTP SSH-пароль и ключ передавать нельзя.";
  return "";
}
function serverSetupPinName(host, port, hops) {
  if (hops) return `sovagrid.route-ssh-host-key:${location.origin}:${JSON.stringify([hops, host, port])}`;
  return `sovagrid.target-ssh-host-key:${location.origin}:${host}:${port}`;
}
function serverSetupPin(host, port, hops) {
  try { return localStorage.getItem(serverSetupPinName(host, port, hops)); } catch { return null; }
}
function serverSetupSavePin(host, port, fingerprint, hops) {
  try { localStorage.setItem(serverSetupPinName(host, port, hops), fingerprint); } catch { /* Private browsing may disable storage. */ }
}
function serverSetupClearSecrets() {
  $("serverSetupPassword").value = "";
  $("serverSetupPrivateKey").value = "";
  $("serverSetupPassphrase").value = "";
}
function serverSetupClearError() { $("serverSetupError").textContent = ""; $("serverSetupError").hidden = true; }
function serverSetupError(message) { $("serverSetupError").textContent = message; $("serverSetupError").hidden = false; }
function serverSetupPhaseName(phase) {
  return ({ prepared: "Пакет подготовлен", transport_ready: "Настроен защищённый канал",
    registered: "Сервер зарегистрирован", active: "Agent запущен" })[phase] || "Проверяем состояние";
}
function serverSetupRenderJobs() {
  const pending = serverSetup.jobs.filter((row) => row?.recoverable === true);
  const select = $("serverSetupRecoverySelect");
  const previous = serverSetup.recovery?.request_id || "";
  if (!pending.length) {
    select.replaceChildren?.();
    select.value = "";
    serverSetup.recovery = null;
    $("serverSetupRecovery").hidden = true;
    $("serverSetupRecoveryChoice").textContent = "";
    return;
  }
  const prompt = document.createElement("option");
  prompt.value = "";
  prompt.textContent = "Выберите установку";
  const options = pending.map((row) => {
    const option = document.createElement("option");
    option.value = row.request_id;
    option.textContent = `${row.name} · ${serverSetupPhaseName(row.phase)} · ${row.request_id.slice(0, 8)}`;
    return option;
  });
  select.replaceChildren(prompt, ...options);
  if (pending.some((row) => row.request_id === previous)) select.value = previous;
  else { select.value = ""; serverSetup.recovery = null; }
  $("serverSetupRecovery").hidden = pending.length === 0;
  $("serverSetupRecoveryChoice").textContent = serverSetup.recovery ?
    `Выбрана «${serverSetup.recovery.name}». Введите тот же адрес и SSH-пользователя, затем сверьте ключ.` : "";
}
function serverSetupRenderJob() {
  const job = serverSetup.job;
  $("serverSetupJobReview").hidden = !job;
  if (!job) return;
  $("serverSetupJobName").textContent = job.name || "—";
  $("serverSetupJobUbuntu").textContent = validServerPlatform(job.platform) ?
    `${job.platform.distribution ? job.platform.distribution[0].toUpperCase() + job.platform.distribution.slice(1) : "Ubuntu"} ${job.platform.version || job.platform.ubuntu_version}` : "—";
  $("serverSetupJobHubFingerprint").textContent = job.hub_fingerprint || "—";
  $("serverSetupJobSource").textContent = job.source_commits?.["sovagrid-agent"]?.slice(0, 12) || "—";
  $("serverSetupJobId").textContent = job.request_id;
  $("serverSetupJobStatus").textContent = job.phase === "active" ?
    "Agent установлен и подключён. Сервер появится в списке после обновления панели." :
    job.cleanup_required ? "Установка требует проверки и очистки перед повторной попыткой." :
    `${serverSetupPhaseName(job.phase)}. Временный пакет на сервере уже записан; подтвердите запуск Agent или очистите подготовку.`;
  if ($("serverSetupAgentFeaturesButton")) $("serverSetupAgentFeaturesButton").hidden = job.phase !== "active";
  $("serverSetupApplyConfirm").disabled = serverSetup.busy || job.phase === "active" || job.cleanup_required;
  $("serverSetupApplyButton").disabled = serverSetup.busy || job.phase === "active" ||
    job.cleanup_required || !$("serverSetupApplyConfirm").checked;
  $("serverSetupApplyButton").textContent = serverSetup.phase === "apply" ? "Устанавливаем Agent…" : "4. Установить и подключить Agent";
  $("serverSetupCleanupButton").disabled = serverSetup.busy || job.phase === "active";
}
function serverSetupRender() {
  const ssh = serverSetup.mode === "ssh";
  globalThis.sovagridSSHKeygen?.setBusy?.("setup", serverSetup.busy);
  $("serverSetupSshPanel").hidden = !ssh;
  $("serverSetupAgentPanel").hidden = ssh;
  $("serverSetupSshTab").setAttribute("aria-selected", String(ssh));
  $("serverSetupAgentTab").setAttribute("aria-selected", String(!ssh));
  const reason = serverSetupReason();
  $("serverSetupNotice").textContent = reason;
  $("serverSetupNotice").hidden = !reason;
  $("serverSetupReview").hidden = !serverSetup.reviewed;
  $("serverSetupStatusForm").hidden = !ssh || !serverSetup.reviewed || Boolean(serverSetup.job);
  $("serverSetupChangedKey").hidden = !serverSetup.changedPin;
  $("serverSetupReplaceKey").hidden = !serverSetup.changedPin;
  $("serverSetupKeyFields").hidden = !$("serverSetupAuthKey").checked;
  $("serverSetupPasswordFields").hidden = $("serverSetupAuthKey").checked;
  $("serverSetupInspect").disabled = serverSetup.busy || Boolean(serverSetup.job) || !serverSetupAllowed();
  $("serverSetupInspect").textContent = serverSetup.phase === "inspect" ? "Проверяем SSH-ключ…" : "1. Проверить SSH-ключ";
  $("serverSetupStatusButton").disabled = serverSetup.busy || Boolean(serverSetup.job) || !serverSetupAllowed() ||
    !serverSetup.reviewed || serverSetup.changedPin || !$("serverSetupTrust").checked;
  $("serverSetupStatusButton").textContent = serverSetup.phase === "status" ?
    "Проверяем состояние…" : "2. Проверить состояние без изменений";
  $("serverSetupInstallPanel").hidden = !ssh || !serverSetup.reviewed || serverSetup.changedPin ||
    !$("serverSetupTrust").checked || (!serverSetup.recovery && serverSetup.kind !== "missing") || Boolean(serverSetup.job);
  $("serverSetupInstallFields").hidden = Boolean(serverSetup.recovery);
  $("serverSetupInstallHeading").textContent = serverSetup.recovery ? "Возобновить установку" : "Установить Agent на этот сервер";
  $("serverSetupInstallIntro").textContent = serverSetup.recovery ?
    "Введите SSH-данные заново. Будет проверена прежняя запись, ключ сервера и временный пакет. Agent не запустится до отдельного подтверждения." :
    "Для установки снова введите SSH-пароль или выберите ключ выше. Сначала проверим связь без изменений, затем запишем временный пакет для отдельного подтверждения.";
  $("serverSetupPrepareButton").disabled = serverSetup.busy || !serverSetupAllowed() || !serverSetup.reviewed ||
    serverSetup.changedPin || !$("serverSetupTrust").checked;
  $("serverSetupPrepareButton").textContent = serverSetup.phase === "prepare" || serverSetup.phase === "resume" ?
    "Подготавливаем установку…" : serverSetup.recovery ? "Проверить и восстановить" : "3. Проверить связь и подготовить установку";
  $("serverSetupReloadJobs").disabled = serverSetup.busy;
  $("serverSetupRecoverySelect").disabled = serverSetup.busy || Boolean(serverSetup.job);
  $("serverSetupInterruptButton").hidden = !["prepare", "resume", "apply", "cleanup"].includes(serverSetup.phase);
  serverSetupRenderJob();
  for (const id of ["serverSetupHost", "serverSetupPort", "serverSetupUsername", "serverSetupAuthPassword",
    "serverSetupAuthKey", "serverSetupPassword", "serverSetupPrivateKey", "serverSetupPassphrase"]) {
    $(id).disabled = serverSetup.busy || Boolean(serverSetup.job);
  }
  for (const id of ["serverSetupInstallName", "serverSetupHubHost", "serverSetupHubPort", "serverSetupLocalPort"])
    $(id).disabled = serverSetup.busy;
  globalThis.sovagridDirectSSH?.render?.();
  globalThis.agentFeaturesRender?.();
}
function serverSetupInvalidate() {
  globalThis.agentFeaturesInvalidate?.();
  globalThis.sovagridDirectSSH?.reset?.({ render: false });
  serverSetup.seq++;
  for (const controller of serverSetup.controllers) controller.abort();
  serverSetup.controllers.clear();
  if (serverSetup.pollTimer) clearInterval(serverSetup.pollTimer);
  serverSetup.pollTimer = null;
  serverSetup.busy = false;
  serverSetup.phase = null;
  serverSetup.reviewed = null;
  serverSetup.changedPin = false;
  serverSetup.kind = null;
  serverSetup.job = null;
  $("serverSetupApplyConfirm").checked = false;
  $("serverSetupTrust").checked = false;
  $("serverSetupResult").hidden = true;
  serverSetupClearSecrets();
  serverSetupClearError();
  serverSetupRender();
}
function serverSetupReset() {
  globalThis.agentFeaturesReset?.();
  serverSetupInvalidate();
  globalThis.sovagridDirectSSH?.clearJump?.();
  globalThis.sovagridSshRoute?.reset();
  globalThis.sovagridSSHKeygen?.clear?.("setup");
  serverSetup.mode = "ssh";
  serverSetup.jobs = [];
  serverSetup.recovery = null;
  serverSetupRenderJobs();
  $("serverSetupHost").value = "";
  $("serverSetupPort").value = "22";
  $("serverSetupUsername").value = "";
  $("serverSetupAuthPassword").checked = true;
  $("serverSetupAuthKey").checked = false;
  $("serverSetupInstallName").value = "";
  $("serverSetupHubHost").value = /^(?:[0-9.]+|[0-9a-f:]+)$/i.test(location.hostname) && !isLoopback(location) ? location.hostname : "";
  $("serverSetupHubPort").value = "22";
  $("serverSetupLocalPort").value = "18767";
  serverSetupRender();
}
function serverSetupMode(mode) {
  if (serverSetup.busy) return;
  serverSetupInvalidate();
  if (mode !== "ssh") {
    globalThis.sovagridDirectSSH?.clearJump?.();
    globalThis.sovagridSshRoute?.reset();
  }
  serverSetup.mode = mode;
  serverSetupRender();
  (mode === "ssh" ? $("serverSetupHost") : $("newServerName")).focus?.();
}
function serverSetupTarget() {
  return serverSetupSshAddress($("serverSetupHost").value.trim(), $("serverSetupPort").value);
}
function serverSetupSshAddress(host, rawPort) {
  if (!host || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host) || host.includes("..") ||
      !/^[0-9]{1,5}$/.test(rawPort)) throw new Error("Укажите корректный адрес и порт SSH (1–65535). Для IPv6 не добавляйте скобки.");
  const port = Number(rawPort);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("Порт SSH должен быть от 1 до 65535.");
  let canonical = host.toLowerCase();
  if (host.includes(":")) {
    try { canonical = new URL(`http://[${host}]/`).hostname.slice(1, -1); }
    catch { throw new Error("Для IPv6 укажите адрес без скобок."); }
  }
  return { host: canonical, port };
}
function serverSetupExplain(error) {
  const code = error?.message;
  if (code === "AUTH_FAILED") return "SSH не принял пароль или ключ. Проверьте данные и попробуйте снова.";
  if (code === "AUTH_REQUIRED") return "Сеанс панели истёк. Войдите заново и повторите проверку.";
  if (code === "ADMIN_FORBIDDEN") return "Нужен администратор панели с доступом ко всем серверам.";
  if (code === "HOST_KEY_CHANGED") return "Ключ SSH изменился после сверки. Не повторяйте вход, пока не проверите новый отпечаток независимо.";
  if (code === "UNSUPPORTED_AUTH_METHOD") return "Этот способ SSH-входа, включая двухфакторный запрос, пока не поддерживается.";
  if (code === "INVALID_INPUT") return "Проверьте адрес, порт, пользователя и способ SSH-входа.";
  if (code === "RATE_LIMIT") return "Слишком много попыток. Подождите минуту.";
  if (code === "BUSY") return "SSH-шлюз занят. Попробуйте позже.";
  if (code === "STATUS_UNAVAILABLE") return "SSH-вход выполнен, но прочитать состояние Linux-сервера не удалось.";
  if (code === "SSH_UNAVAILABLE") return "SSH-сервер не ответил. Проверьте адрес, порт и доступность из сети Hub.";
  if (code === "UNSUPPORTED_DEPENDENCIES") return "На сервере не хватает OpenSSH-клиента, системного Python или доверенных CA-сертификатов, а безопасная автоматическая установка зависимостей недоступна. Установите их и повторите проверку.";
  if (code === "INSTALLER_UNAVAILABLE") return "Установщик Agent на этом Hub пока недоступен. Обновите серверную часть и повторите запрос.";
  if (code === "ROUTE_UNAVAILABLE") return "Не удалось проверить путь от нового сервера до SSH-порта Hub.";
  if (code === "RECOVERY_REQUIRED") return "Есть незавершённая установка. Выберите её в списке выше, восстановите или очистите.";
  if (code === "RESUME_REQUIRED") return "Нужен повторный SSH-вход для этой установки. Выберите запись выше и введите данные заново.";
  if (code === "HOST_KEY_MISMATCH" || code === "TARGET_CHANGED") return "Сервер или его SSH-ключ не совпал с исходной установкой. Проверьте выбранную запись и адрес.";
  if (code === "STALE_REVISION") return "Состояние установки изменилось. Обновите запись перед следующим действием.";
  if (code === "PREPARE_UNCERTAIN" || code === "APPLY_UNCERTAIN" ||
      code === "RESUME_UNCERTAIN" || code === "CLEANUP_UNCERTAIN")
    return "Связь прервалась, состояние установки неясно. Обновите список и восстановите запись по ID; не начинайте новую установку.";
  if (code === "SOURCE_UNTRUSTED") return "Проверенный пакет на Hub недоступен или изменился. Обновите серверную часть.";
  if (code === "ARCHIVE_UNSAFE") return "Закрытая история установок на Hub повреждена или имеет неверные права. Проверьте её через Connect до следующей установки.";
  if (code === "ARCHIVE_FULL") return "История установок на Hub заполнена. Сохраните резервную копию и обратитесь к администратору хоста.";
  if (error?.status === 404 || error?.status === 502) return "Проверка второго сервера ещё не включена на этом Hub. Обновите серверную часть.";
  if (code === "SSH_TIMEOUT") return "SSH-сервер не ответил вовремя.";
  return "Не удалось выполнить запрос. Обновите состояние установки перед повтором.";
}
async function serverSetupApi(path, value, timeoutMs, seq) {
  if (!serverSetupAllowed() || !$("addServerDialog").open || seq !== serverSetup.seq) throw new Error("STALE_REQUEST");
  const controller = new AbortController();
  serverSetup.controllers.add(controller);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const body = JSON.stringify(value);
  for (const key of ["password", "private_key", "passphrase"]) if (Object.hasOwn(value, key)) value[key] = "";
  if (value.jump && typeof value.jump === "object")
    for (const key of ["password", "private_key", "passphrase"]) if (Object.hasOwn(value.jump, key)) value.jump[key] = "";
  globalThis.sovagridSshRoute?.wipePayload(value.hops);
  try {
    if (value.hops) {
      const bytes = new TextEncoder().encode(body);
      const withinLimit = bytes.byteLength <= globalThis.sovagridSshRoute?.maximumBytes();
      bytes.fill(0);
      if (!withinLimit) throw new Error("ROUTE_TOO_LARGE");
    }
    const response = await fetch(path, { method: "POST", credentials: "omit", cache: "no-store",
      redirect: "error", referrerPolicy: "no-referrer",
      headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: `Bearer ${state.token}` },
      body, signal: controller.signal });
    let payload;
    try { payload = await response.json(); } catch { throw new Error("INVALID_RESPONSE"); }
    if (!response.ok) {
      const failure = new Error(typeof payload?.error === "string" ? payload.error : "SSH_UNAVAILABLE");
      failure.status = response.status;
      if (typeof payload?.request_id === "string") failure.requestId = payload.request_id;
      if (Number.isInteger(payload?.hop)) failure.hop = payload.hop;
      throw failure;
    }
    return payload;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("SSH_TIMEOUT");
    throw error;
  } finally { clearTimeout(timer); serverSetup.controllers.delete(controller); }
}
async function serverSetupInspect() {
  if (globalThis.sovagridDirectSSH?.jumpEnabled?.()) return globalThis.sovagridDirectSSH.inspectTargetViaJump();
  if (serverSetup.busy) return;
  if (!serverSetupAllowed()) { serverSetupError(serverSetupReason()); return; }
  const route = globalThis.sovagridSshRoute;
  const prefix = route?.enabled() ? route.confirmed() : undefined;
  if (prefix === null) return;
  let target;
  try { target = serverSetupTarget(); } catch (error) { serverSetupError(error.message); return; }
  serverSetupInvalidate();
  const seq = serverSetup.seq;
  const token = state.token;
  serverSetup.busy = true;
  serverSetup.phase = "inspect";
  serverSetupRender();
  let hops;
  try {
    if (prefix) hops = await route.readCredentials(prefix, seq);
    if (state.token !== token) throw new Error("STALE_REQUEST");
    const reply = await serverSetupApi("/api/v1/browser-ssh/target-host-key",
      prefix ? { ...target, hops } : target, prefix ? 35000 : 12000, seq);
    if (seq !== serverSetup.seq || !$("addServerDialog").open || !serverSetupAllowed() || state.token !== token) return;
    if (reply?.protocol !== 1 || reply.scope !== "entered_target" || reply.reverify_required !== true ||
        reply.host !== target.host || reply.port !== target.port ||
        typeof reply.key_type !== "string" || !/^[A-Za-z0-9@._-]{4,96}$/.test(reply.key_type) ||
        typeof reply.fingerprint !== "string" || !serverSetupFingerprintPattern.test(reply.fingerprint) ||
        (Object.hasOwn(reply, "host_key_blob") && !serverSetupHostKeyBlobValid(reply.host_key_blob)) ||
        (prefix && !route.matches(reply.hops, prefix))) {
      throw new Error("INVALID_RESPONSE");
    }
    serverSetup.reviewed = { ...target, fingerprint: reply.fingerprint,
      host_key_blob: reply.host_key_blob, ...(prefix ? { hops: prefix } : {}) };
    if (prefix) route.collapse();
    $("serverSetupReviewedHost").textContent = target.host.includes(":") ?
      `[${target.host}]:${target.port}` : `${target.host}:${target.port}`;
    $("serverSetupFingerprint").textContent = reply.fingerprint;
    $("serverSetupKeyType").textContent = `Алгоритм: ${reply.key_type}`;
    const savedPin = serverSetupPin(target.host, target.port, prefix);
    serverSetup.changedPin = Boolean(savedPin && savedPin !== reply.fingerprint);
    if (serverSetup.changedPin) serverSetupError("Закреплённый SSH-ключ изменился. Сверьте новый отпечаток независимо.");
  } catch (error) {
    if (seq === serverSetup.seq) {
      if (prefix) route.handleError(error, { target: true });
      else serverSetupError(serverSetupExplain(error));
    }
  } finally {
    route?.wipePayload(hops);
    if (seq === serverSetup.seq) { serverSetup.busy = false; serverSetup.phase = null; serverSetupRender(); }
  }
}
function serverSetupCredentialsChanged(clearOther = false) {
  if (serverSetup.kind !== "missing" && !serverSetup.recovery) $("serverSetupResult").hidden = true;
  if (serverSetup.busy) { serverSetupInvalidate(); return; }
  if (clearOther) serverSetupClearSecrets();
  serverSetupRender();
}
async function serverSetupStatus(event) {
  event.preventDefault();
  const useJump = Boolean(globalThis.sovagridDirectSSH?.jumpEnabled?.());
  if (serverSetup.busy || !serverSetupAllowed() || !serverSetup.reviewed || serverSetup.changedPin ||
      !$("serverSetupTrust").checked || !$("addServerDialog").open) return;
  const reviewed = { ...serverSetup.reviewed };
  const route = globalThis.sovagridSshRoute;
  const prefix = reviewed.hops;
  if (route?.enabled() && !route.matches(route.confirmed(), prefix)) return;
  const jump = useJump ? globalThis.sovagridDirectSSH?.reviewedJump?.() : null;
  if ((useJump && (!jump || !reviewed.viaJump || reviewed.jumpHost !== jump.host ||
      reviewed.jumpPort !== jump.port || reviewed.jumpFingerprint !== jump.fingerprint)) ||
      (!useJump && reviewed.viaJump)) {
    serverSetupError("Маршрут SSH изменился. Сверьте ключи обоих серверов заново."); return;
  }
  let target;
  try { target = serverSetupTarget(); } catch (error) { serverSetupError(error.message); return; }
  if (target.host !== reviewed.host || target.port !== reviewed.port) {
    serverSetupInvalidate(); serverSetupError("Адрес или порт изменились. Сверьте SSH-ключ заново."); return;
  }
  const username = $("serverSetupUsername").value.trim();
  const method = $("serverSetupAuthKey").checked ? "private_key" : "password";
  if (!serverSetupUsernamePattern.test(username)) {
    serverSetupError("Введите имя пользователя SSH без пробелов и специальных символов."); return;
  }
  const generated = method === "private_key" ? globalThis.sovagridSSHKeygen?.get("setup") : null;
  if (generated && !generated.downloadRequested) {
    serverSetupError("Сначала нажмите «Скачать приватный» и сохраните файл ключа, затем проверьте сервер."); return;
  }
  const file = method === "private_key" && !generated ? $("serverSetupPrivateKey").files?.[0] : null;
  if (method === "private_key" && !generated && (!file || file.size < 1 || file.size > 65536)) {
    serverSetupError("Создайте ключ здесь или выберите файл приватного ключа размером до 64 КиБ."); return;
  }
  const priorPin = serverSetupPin(reviewed.host, reviewed.port, prefix);
  const seq = ++serverSetup.seq;
  const token = state.token;
  serverSetup.busy = true;
  serverSetup.phase = "status";
  serverSetupClearError();
  $("serverSetupResult").hidden = true;
  serverSetupRender();
  let password = "", private_key = "", passphrase = "", jumpCredentials, hopCredentials;
  try {
    if (method === "private_key") {
      if (generated) private_key = generated.privateKey;
      else {
        try { private_key = await file.text(); } catch { throw new Error("FILE_READ_FAILED"); }
        passphrase = $("serverSetupPassphrase").value;
      }
    } else password = $("serverSetupPassword").value;
    if (seq !== serverSetup.seq || !serverSetupAllowed() || !$("addServerDialog").open ||
        state.token !== token || serverSetupPin(reviewed.host, reviewed.port, prefix) !== priorPin ||
        !$("serverSetupTrust").checked || serverSetup.changedPin ||
        $("serverSetupUsername").value.trim() !== username ||
        (($("serverSetupAuthKey").checked ? "private_key" : "password") !== method) ||
        (generated && globalThis.sovagridSSHKeygen?.get("setup")?.revision !== generated.revision) ||
        (!generated && method === "private_key" && $("serverSetupPrivateKey").files?.[0] !== file)) {
      throw new Error("STALE_REQUEST");
    }
    if (method === "password" && (!password || password.length > 1024)) {
      throw new Error("PASSWORD_INVALID");
    }
    if (passphrase.length > 1024) throw new Error("PASSPHRASE_INVALID");
    serverSetupClearSecrets();
    const payload = { host: reviewed.host, port: reviewed.port, username, method,
      fingerprint: reviewed.fingerprint, password, private_key, passphrase };
    if (jump) {
      jumpCredentials = await globalThis.sovagridDirectSSH.installJumpCredentials(seq, jump);
      if (seq !== serverSetup.seq || state.token !== token ||
          globalThis.sovagridDirectSSH.reviewedJump()?.fingerprint !== jump.fingerprint)
        throw new Error("STALE_REQUEST");
      const { host_key_blob: _blob, ...statusJump } = jumpCredentials;
      payload.jump = statusJump;
    }
    if (prefix) {
      hopCredentials = await route.readCredentials(prefix, seq);
      if (state.token !== token || serverSetupPin(reviewed.host, reviewed.port, prefix) !== priorPin)
        throw new Error("STALE_REQUEST");
      payload.hops = hopCredentials;
    }
    password = private_key = passphrase = "";
    const reply = await serverSetupApi("/api/v1/browser-ssh/target-status", payload, prefix ? 45000 : 30000, seq);
    if (seq !== serverSetup.seq || !$("addServerDialog").open || !serverSetupAllowed() ||
        state.token !== token || serverSetupPin(reviewed.host, reviewed.port, prefix) !== priorPin) return;
    if (reply?.protocol !== 1 || reply.scope !== "entered_target" || reply.host !== reviewed.host ||
        reply.port !== reviewed.port || reply.host_key_fingerprint !== reviewed.fingerprint ||
        !Object.hasOwn(serverSetupKinds, reply.kind) ||
        (jump && (reply.jump_host !== jump.host || reply.jump_port !== jump.port ||
          reply.jump_host_key_fingerprint !== jump.fingerprint)) ||
        (prefix && !route.matches(reply.hops, prefix))) throw new Error("INVALID_RESPONSE");
    serverSetupSavePin(reviewed.host, reviewed.port, reviewed.fingerprint, prefix);
    serverSetup.kind = reply.kind;
    if (reply.kind === "missing" && !$("serverSetupInstallName").value)
      $("serverSetupInstallName").value = reviewed.host.slice(0, 80);
    $("serverSetupResultTitle").textContent = serverSetupKinds[reply.kind][0];
    $("serverSetupResultText").textContent = prefix && reply.kind === "missing" ?
      "Linux-сервер отвечает через этот маршрут. Проверка завершена, можно открыть SSH-терминал." :
      serverSetupKinds[reply.kind][1];
    $("serverSetupResult").hidden = false;
  } catch (error) {
    if (seq === serverSetup.seq) {
      if (prefix && (error.hop || ["HOST_KEY_CHANGED", "ROUTE_TOO_LARGE"].includes(error.message))) {
        route.handleError(error, { target: true });
        return;
      }
      if (error.message === "HOST_KEY_CHANGED") serverSetupInvalidate();
      serverSetupError(
        error.message === "FILE_READ_FAILED" ? "Не удалось прочитать файл приватного ключа." :
        error.message === "PASSWORD_INVALID" ? "Введите пароль SSH длиной до 1024 символов." :
        error.message === "PASSPHRASE_INVALID" ? "Парольная фраза ключа слишком длинная." :
        error.message === "STALE_REQUEST" ? "Параметры проверки изменились. Сверьте SSH-ключ и попробуйте снова." :
        serverSetupExplain(error));
    }
  } finally {
    route?.wipePayload(hopCredentials);
    password = private_key = passphrase = "";
    if (jumpCredentials) for (const key of ["password", "private_key", "passphrase"]) jumpCredentials[key] = "";
    if (seq === serverSetup.seq) {
      if (prefix) route.clearSecrets();
      serverSetupClearSecrets(); serverSetup.busy = false; serverSetup.phase = null; serverSetupRender();
    }
  }
}
async function serverSetupLoadJobs() {
  if (!serverSetupAllowed() || !$("addServerDialog").open) return;
  const seq = serverSetup.seq;
  try {
    const rows = await serverSetupApi("/api/v1/browser-ssh/agent/list", {}, 12000, seq);
    if (seq !== serverSetup.seq || !Array.isArray(rows)) return;
    serverSetup.jobs = rows.filter((row) => row && typeof row.request_id === "string" &&
      typeof row.name === "string" && typeof row.phase === "string");
    serverSetupRenderJobs();
    serverSetupRender();
  } catch { /* The SSH status check remains usable before a worker is installed. */ }
}
function serverSetupSelectRecovery() {
  const selected = $("serverSetupRecoverySelect").value;
  serverSetup.recovery = serverSetup.jobs.find((row) => row.request_id === selected && row.recoverable) || null;
  serverSetup.job = null;
  serverSetup.kind = null;
  $("serverSetupResult").hidden = true;
  $("serverSetupApplyConfirm").checked = false;
  serverSetupRenderJobs();
  serverSetupRender();
}
function validServerPlatform(platform) {
  if (!platform || typeof platform !== "object" || Array.isArray(platform)) return false;
  const legacy = Object.hasOwn(platform, "ubuntu_version");
  const keys = legacy ? ["ubuntu_version", "python_version", "systemd_version"] :
    ["distribution", "version", "python_version", "systemd_version"];
  if (Object.keys(platform).length !== keys.length || keys.some((key) =>
      !Object.hasOwn(platform, key) || typeof platform[key] !== "string" || platform[key].length > 64)) return false;
  const distribution = legacy ? "ubuntu" : platform.distribution;
  const version = legacy ? platform.ubuntu_version : platform.version;
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(distribution) ||
      !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version)) return false;
  const [minimumMajor, minimumMinor] = SOVAGRID_MIN_PYTHON.split(".").map(Number);
  const python = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$/.exec(platform.python_version);
  if (!python || python.slice(1).filter((part) => part !== undefined).some((part) => !Number.isSafeInteger(Number(part))) ||
      Number(python[1]) < minimumMajor || Number(python[1]) === minimumMajor && Number(python[2]) < minimumMinor) return false;
  return /^(0|[1-9][0-9]*)$/.test(platform.systemd_version) &&
    Number.isSafeInteger(Number(platform.systemd_version)) && Number(platform.systemd_version) >= Number(SOVAGRID_MIN_SYSTEMD);
}

function serverSetupJobPreviewValid(reply) {
  return reply?.protocol === 1 && /^[0-9a-f-]{36}$/.test(reply.request_id || "") &&
    Number.isSafeInteger(reply.revision) && reply.revision >= 1 &&
    ["prepared", "transport_ready", "registered", "active"].includes(reply.phase) &&
    reply.writes === true && reply.activation_writes === false &&
    typeof reply.hub_fingerprint === "string" && serverSetupFingerprintPattern.test(reply.hub_fingerprint) &&
    validServerPlatform(reply.platform) &&
    /^[0-9a-f]{40}$/.test(reply.source_commits?.["sovagrid-agent"] || "");
}
async function serverSetupReadCredentials(seq, reviewed, { rootOnly = true, clear = true } = {}) {
  const target = serverSetupTarget();
  if (target.host !== reviewed.host || target.port !== reviewed.port ||
      !$("serverSetupTrust").checked || serverSetup.changedPin)
    throw new Error("STALE_REQUEST");
  const username = $("serverSetupUsername").value.trim();
  const method = $("serverSetupAuthKey").checked ? "private_key" : "password";
  if (!serverSetupUsernamePattern.test(username)) throw new Error("INVALID_USERNAME");
  if (rootOnly && username !== "root") throw new Error("ROOT_REQUIRED");
  let password = "", private_key = "", passphrase = "";
  const generated = method === "private_key" ? globalThis.sovagridSSHKeygen?.get("setup") : null;
  if (generated && !generated.downloadRequested) throw new Error("KEY_NOT_SAVED");
  const file = method === "private_key" && !generated ? $("serverSetupPrivateKey").files?.[0] : null;
  try {
    if (method === "private_key") {
      if (generated) private_key = generated.privateKey;
      else {
        if (!file || file.size < 1 || file.size > 65536) throw new Error("INVALID_KEY");
        try { private_key = await file.text(); } catch { throw new Error("FILE_READ_FAILED"); }
        passphrase = $("serverSetupPassphrase").value;
      }
      if (!private_key || new TextEncoder().encode(private_key).length > 65536 || passphrase.length > 1024)
        throw new Error("INVALID_KEY");
    } else {
      password = $("serverSetupPassword").value;
      if (!password || password.length > 1024) throw new Error("PASSWORD_INVALID");
    }
    const currentMethod = $("serverSetupAuthKey").checked ? "private_key" : "password";
    if (seq !== serverSetup.seq || !$("addServerDialog").open || !serverSetupAllowed() ||
        !$("serverSetupTrust").checked || serverSetup.changedPin ||
        $("serverSetupUsername").value.trim() !== username ||
        currentMethod !== method ||
        (generated && globalThis.sovagridSSHKeygen?.get("setup")?.revision !== generated.revision) ||
        (!generated && method === "private_key" && $("serverSetupPrivateKey").files?.[0] !== file))
      throw new Error("STALE_REQUEST");
    return { host: reviewed.host, port: reviewed.port, username, method,
      fingerprint: reviewed.fingerprint, password, private_key, passphrase };
  } finally {
    if (clear) serverSetupClearSecrets();
    password = private_key = passphrase = "";
  }
}
function serverSetupInstallFields() {
  const name = $("serverSetupInstallName").value.trim();
  const hub_host = $("serverSetupHubHost").value.trim();
  const hub_port = Number($("serverSetupHubPort").value);
  const local_port = Number($("serverSetupLocalPort").value);
  if (!name || name.length > 80 || /[\r\n\x00-\x1f]/.test(name)) throw new Error("INVALID_NAME");
  if (!hub_host || hub_host.length > 45 || !/^[0-9a-fA-F:.]+$/.test(hub_host) ||
      !Number.isSafeInteger(hub_port) || hub_port < 1 || hub_port > 65535 ||
      !Number.isSafeInteger(local_port) || local_port < 1024 || local_port > 65535)
    throw new Error("INVALID_ENDPOINT");
  return { name, hub_host, hub_port, local_port };
}
async function serverSetupPrepare() {
  if (serverSetup.reviewed?.hops || globalThis.sovagridSshRoute?.enabled()) return;
  const useJump = Boolean(globalThis.sovagridDirectSSH?.jumpEnabled?.());
  if (serverSetup.busy || !serverSetupAllowed() || !serverSetup.reviewed ||
      !$("serverSetupTrust").checked || serverSetup.changedPin || serverSetup.job) return;
  const recovery = serverSetup.recovery;
  if (!recovery && serverSetup.kind !== "missing") return;
  let fields;
  try { fields = recovery ? null : serverSetupInstallFields(); }
  catch (error) {
    serverSetupError(error.message === "INVALID_NAME" ? "Введите короткое название сервера." :
      "Укажите IP и SSH-порт Hub, доступные новому серверу, и локальный порт Agent.");
    return;
  }
  const reviewed = { ...serverSetup.reviewed };
  const jump = useJump ? globalThis.sovagridDirectSSH?.reviewedJump?.() : null;
  if ((useJump && (!jump || !reviewed.viaJump || reviewed.jumpHost !== jump.host ||
      reviewed.jumpPort !== jump.port || reviewed.jumpFingerprint !== jump.fingerprint ||
      !serverSetupHostKeyBlobValid(reviewed.host_key_blob))) ||
      (!useJump && reviewed.viaJump)) {
    serverSetupError("Маршрут SSH изменился. Сверьте ключи обоих серверов заново."); return;
  }
  const seq = ++serverSetup.seq;
  const token = state.token;
  serverSetup.busy = true;
  serverSetup.phase = recovery ? "resume" : "prepare";
  serverSetupClearError();
  serverSetupRender();
  let ssh, jumpCredentials;
  try {
    ssh = await serverSetupReadCredentials(seq, reviewed);
    if (seq !== serverSetup.seq || state.token !== token) throw new Error("STALE_REQUEST");
    if (jump) {
      jumpCredentials = await globalThis.sovagridDirectSSH.installJumpCredentials(seq, jump);
      if (seq !== serverSetup.seq || state.token !== token ||
          globalThis.sovagridDirectSSH.reviewedJump()?.fingerprint !== jump.fingerprint ||
          (serverSetupPin(reviewed.host, reviewed.port) &&
            serverSetupPin(reviewed.host, reviewed.port) !== reviewed.fingerprint))
        throw new Error("STALE_REQUEST");
    }
    if (recovery) {
      const payload = { request_id: recovery.request_id, ...ssh,
        ...(jump ? { host_key_blob: reviewed.host_key_blob, jump: { ...jumpCredentials } } : {}) };
      const reply = await serverSetupApi("/api/v1/browser-ssh/agent/resume",
        payload, 720000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (!serverSetupJobPreviewValid(reply) || reply.request_id !== recovery.request_id)
        throw new Error("INVALID_RESPONSE");
      serverSetup.job = reply;
    } else {
      const { host_key_blob: _blob, ...previewJump } = jumpCredentials || {};
      const previewPayload = { ...ssh, ...fields,
        ...(jump ? { jump: previewJump } : {}) };
      const preview = await serverSetupApi("/api/v1/browser-ssh/target-install-preview",
        previewPayload, 45000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (preview?.protocol !== 1 || preview.action !== "install_preview" ||
          preview.host !== reviewed.host || preview.port !== reviewed.port ||
          preview.host_key_fingerprint !== reviewed.fingerprint || preview.writes !== false ||
          (jump && (preview.jump_host !== jump.host || preview.jump_port !== jump.port ||
            preview.jump_host_key_fingerprint !== jump.fingerprint)))
        throw new Error("INVALID_RESPONSE");
      if (preview.target_kind !== "missing" || preview.hub_route !== "reachable" ||
          preview.preflight_passed !== true)
        throw new Error(preview.hub_route === "unreachable" ? "HUB_ROUTE_BLOCKED" : "TARGET_NOT_EMPTY");
      const payload = { ...ssh, ...fields,
        ...(jump ? { host_key_blob: reviewed.host_key_blob, jump: { ...jumpCredentials } } : {}) };
      const reply = await serverSetupApi("/api/v1/browser-ssh/agent/prepare", payload, 720000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (!serverSetupJobPreviewValid(reply)) throw new Error("INVALID_RESPONSE");
      serverSetup.job = reply;
    }
    $("serverSetupApplyConfirm").checked = false;
    $("serverSetupResult").hidden = true;
    await serverSetupLoadJobs();
  } catch (error) {
    if (seq === serverSetup.seq) {
      if (error.message === "HOST_KEY_CHANGED") serverSetupInvalidate();
      const guidance = error.message === "INVALID_USERNAME" ? "Введите пользователя SSH без пробелов." :
        error.message === "ROOT_REQUIRED" ? "Для автоматической установки нужен SSH-вход пользователя root." :
        error.message === "KEY_NOT_SAVED" ? "Сначала нажмите «Скачать приватный» и сохраните файл ключа." :
        error.message === "INVALID_KEY" || error.message === "FILE_READ_FAILED" ? "Выберите читаемый приватный ключ до 64 КиБ и проверьте парольную фразу." :
        error.message === "PASSWORD_INVALID" ? "Введите пароль SSH длиной до 1024 символов." :
        error.message === "HUB_ROUTE_BLOCKED" ? "Новый сервер не может подключиться к SSH-порту Hub. Проверьте IP, порт и сеть." :
        error.message === "TARGET_NOT_EMPTY" ? "На сервере найдена существующая или конфликтующая установка. Выберите её в списке восстановления либо проверьте вручную." :
        serverSetupExplain(error);
      serverSetupError(error.requestId ? `${guidance} ID: ${error.requestId}` : guidance);
      void serverSetupLoadJobs();
    }
  } finally {
    if (ssh) for (const key of ["password", "private_key", "passphrase"]) ssh[key] = "";
    if (jumpCredentials) for (const key of ["password", "private_key", "passphrase"]) jumpCredentials[key] = "";
    if (seq === serverSetup.seq) {
      serverSetupClearSecrets(); serverSetup.busy = false; serverSetup.phase = null; serverSetupRender();
    }
  }
}
async function serverSetupPollStatus(seq, requestId) {
  if (seq !== serverSetup.seq || !serverSetup.busy || !serverSetup.job) return;
  try {
    const row = await serverSetupApi("/api/v1/browser-ssh/agent/status",
      { request_id: requestId }, 12000, seq);
    if (seq !== serverSetup.seq || row?.request_id !== requestId) return;
    serverSetup.job = { ...serverSetup.job, ...row };
    serverSetupRenderJob();
  } catch { /* The original operation still owns the result; recovery remains available. */ }
}
async function serverSetupApply() {
  const job = serverSetup.job;
  if (serverSetup.busy || !job || job.phase === "active" || job.cleanup_required ||
      !$("serverSetupApplyConfirm").checked || !serverSetupAllowed()) return;
  const seq = ++serverSetup.seq;
  serverSetup.busy = true;
  serverSetup.phase = "apply";
  serverSetupClearError();
  serverSetupRender();
  serverSetup.pollTimer = setInterval(() => { void serverSetupPollStatus(seq, job.request_id); }, 5000);
  try {
    const reply = await serverSetupApi("/api/v1/browser-ssh/agent/apply",
      { request_id: job.request_id, expected_revision: job.revision }, 720000, seq);
    if (seq !== serverSetup.seq || reply?.request_id !== job.request_id) return;
    serverSetup.job = { ...serverSetup.job, ...reply };
    if (reply.phase === "active") void refresh();
  } catch (error) {
    if (seq === serverSetup.seq) {
      serverSetupError(serverSetupExplain(error));
      void serverSetupPollStatus(seq, job.request_id);
    }
  } finally {
    if (serverSetup.pollTimer) clearInterval(serverSetup.pollTimer);
    serverSetup.pollTimer = null;
    if (seq === serverSetup.seq) { serverSetup.busy = false; serverSetup.phase = null; serverSetupRender(); }
  }
}
async function serverSetupCleanup() {
  const job = serverSetup.job;
  if (serverSetup.busy || !job || job.phase === "active" || !serverSetupAllowed() ||
      !globalThis.confirm?.("Очистить временный пакет и незавершённую регистрацию этого Agent?")) return;
  const seq = ++serverSetup.seq;
  serverSetup.busy = true;
  serverSetup.phase = "cleanup";
  serverSetupClearError();
  serverSetupRender();
  try {
    const reply = await serverSetupApi("/api/v1/browser-ssh/agent/cleanup",
      { request_id: job.request_id, expected_revision: job.revision }, 720000, seq);
    if (seq !== serverSetup.seq || reply?.request_id !== job.request_id) return;
    if (reply.removed === true) {
      serverSetup.job = null;
      serverSetup.recovery = null;
      serverSetup.kind = null;
      $("serverSetupResultTitle").textContent = "Подготовка очищена";
      $("serverSetupResultText").textContent = "Временный пакет и запись незавершённой установки удалены. Другие серверы не изменены.";
      $("serverSetupResult").hidden = false;
      void serverSetupLoadJobs();
    } else serverSetup.job = { ...serverSetup.job, ...reply };
  } catch (error) {
    if (seq === serverSetup.seq) serverSetupError(serverSetupExplain(error));
  } finally {
    if (seq === serverSetup.seq) { serverSetup.busy = false; serverSetup.phase = null; serverSetupRender(); }
  }
}
async function serverSetupInterrupt() {
  if (!serverSetup.busy || !serverSetupAllowed()) return;
  const seq = serverSetup.seq;
  try {
    const reply = await serverSetupApi("/api/v1/browser-ssh/agent/interrupt",
      serverSetup.job ? { request_id: serverSetup.job.request_id } : {}, 12000, seq);
    if (seq === serverSetup.seq && reply?.cancel_requested === true)
      serverSetupError("Остановка запрошена. Проверьте состояние установки и при необходимости очистите её.");
  } catch (error) {
    if (seq === serverSetup.seq) serverSetupError(serverSetupExplain(error));
  }
}
function openAddServer() {
  clearError($("addServerError"));
  $("addServerDialog").showModal();
  serverSetupReset();
  void serverSetupLoadJobs();
  $("serverSetupHost").focus?.();
}

$("loginForm").addEventListener("submit", login);
$("changePasswordForm").addEventListener("submit", changeAdminPassword);
