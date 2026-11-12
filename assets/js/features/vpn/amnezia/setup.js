/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function amneziaSetupAllowed() {
  if (!state.token || !state.user || state.view !== "vpn" || !hubCanGlobalAdmin()) return false;
  try {
    const page = new URL(location.href);
    const hub = new URL(state.base, page);
    const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(page.hostname);
    return hub.origin === page.origin && (page.protocol === "https:" || (page.protocol === "http:" && loopback));
  } catch { return false; }
}

function amneziaSetupRemote() { return $("amneziaSetupScopeRemote").checked; }
function amneziaCanonicalHost(host) {
  if (!host.includes(":")) return host;
  try {
    const canonical = new URL(`http://[${host}]/`).hostname;
    if (!canonical.startsWith("[") || !canonical.endsWith("]")) throw new Error();
    return canonical.slice(1, -1);
  } catch { throw new Error("INVALID_TARGET"); }
}
function amneziaSetupEndpoint() {
  if (!amneziaSetupRemote()) return null;
  const host = $("amneziaSetupRemoteHost").value.trim().toLowerCase();
  const rawPort = $("amneziaSetupRemotePort").value;
  if (!host || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host) || host.includes("..") ||
      !/^[0-9]{1,5}$/.test(rawPort)) throw new Error("INVALID_TARGET");
  const port = Number(rawPort);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("INVALID_TARGET");
  return { host: amneziaCanonicalHost(host), port };
}
function amneziaSetupSameEndpoint() {
  if (!amneziaSetupRemote()) return amneziaSetup.endpoint === null;
  try {
    const target = amneziaSetupEndpoint();
    return amneziaSetup.endpoint?.host === target.host && amneziaSetup.endpoint?.port === target.port;
  } catch { return false; }
}
function amneziaSetupPinName() {
  if (!amneziaSetupRemote() || !amneziaSetup.endpoint) return `sovagrid.ssh-host-key:${location.origin}`;
  const { host, port } = amneziaSetup.endpoint;
  // Share the same public host-key pin as the Add Server wizard.
  return `sovagrid.target-ssh-host-key:${location.origin}:${host}:${port}`;
}
function amneziaSetupPin() {
  try { return localStorage.getItem(amneziaSetupPinName()); } catch { return null; }
}
function amneziaSetupSavePin(fingerprint) {
  try { localStorage.setItem(amneziaSetupPinName(), fingerprint); }
  catch { /* Private browsing may disable storage. */ }
}
function amneziaSetupClearSecrets() {
  for (const id of ["amneziaSetupPassword", "amneziaSetupPrivateKey", "amneziaSetupPassphrase"]) $(id).value = "";
}
function amneziaSetupViaJump() {
  return amneziaSetupRemote() && $("amneziaSetupViaJump").checked;
}
function amneziaVpnRoutePins() {
  return amneziaSetupViaJump() ?
    globalThis.vpnJumpRoutePins?.(amneziaSetup.endpoint, amneziaSetup.fingerprint) ?? null : null;
}
function amneziaVpnRouteValid(value) {
  const fields = ["jump_host", "jump_port", "jump_host_key_fingerprint"];
  if (!amneziaSetupViaJump()) return fields.every((key) => !Object.hasOwn(value ?? {}, key));
  const pins = amneziaVpnRoutePins();
  return !!pins && value?.jump_host === pins.jump.host && value.jump_port === pins.jump.port &&
    value.jump_host_key_fingerprint === pins.jump.fingerprint;
}
function amneziaVpnStatusValid(value, endpoint, fingerprint) {
  return value?.protocol === 1 && value.scope === "entered_target" &&
    value.host === endpoint?.host && value.port === endpoint?.port &&
    value.host_key_fingerprint === fingerprint && amneziaVpnRouteValid(value) &&
    ["managed", "agent_only"].includes(value.kind);
}
async function amneziaVpnCredentials({ requireReview = false } = {}) {
  const credentials = await amneziaSetupCredentials({ requireReview });
  try {
    const { target: _target, ...login } = credentials;
    if (!amneziaSetupViaJump()) return login;
    const route = await globalThis.vpnJumpRouteCredentials?.(amneziaSetup.endpoint,
      amneziaSetup.fingerprint);
    if (!route) throw new Error("HOST_KEY_CHANGED");
    return { ...login, ...route };
  } finally { amneziaVpnClearCredentials(credentials); }
}
function amneziaVpnStatusPayload(login) {
  if (!login.jump) return { ...login };
  const { host_key_blob: _targetBlob, jump, ...target } = login;
  const { host_key_blob: _jumpBlob, ...relay } = jump;
  return { ...target, jump: relay };
}
function amneziaVpnOperationPayload(login, extra = {}) {
  return { ...login, ...(login.jump ? { jump: { ...login.jump } } : {}), ...extra };
}
function amneziaVpnClearCredentials(login) {
  if (!login) return;
  for (const key of ["password", "private_key", "passphrase"])
    if (Object.hasOwn(login, key)) login[key] = "";
  if (login.jump) for (const key of ["password", "private_key", "passphrase"])
    if (Object.hasOwn(login.jump, key)) login.jump[key] = "";
}
function amneziaVpnHostKeyChanged(failure, element) {
  if (failure?.message !== "HOST_KEY_CHANGED" || !amneziaSetupViaJump()) return false;
  globalThis.vpnJumpInvalidateRoute?.();
  showError(element, amneziaSetupExplain(failure));
  return true;
}
function amneziaSetupRouteChanged(force = false) {
  if (!force && !amneziaSetupViaJump()) return;
  amneziaSetup.generation++;
  amneziaSetup.controller?.abort();
  amneziaSetup.controller = null;
  amneziaSetup.busy = false;
  amneziaSetup.fingerprint = null;
  amneziaSetup.endpoint = null;
  amneziaSetup.changedPin = false;
  amneziaSetup.pendingAction = null;
  if ($("amneziaSetupDialog").open) $("amneziaSetupDialog").close();
  $("amneziaSetupTrust").checked = false;
  $("amneziaSetupHostKeyReview").hidden = true;
  $("amneziaSetupReplaceKey").hidden = true;
  amneziaSetupDiscardSource();
  amneziaSetupDiscardReview();
  amneziaSetupClearSecrets();
  amneziaSetupRender();
}
globalThis.amneziaVpnJumpChanged = () => amneziaSetupRouteChanged();
function amneziaSetupPendingKey() {
  if (!amneziaSetupRemote()) return `sovagrid.amnezia-setup-pending:${location.origin}`;
  let endpoint = amneziaSetup.endpoint;
  if (!endpoint) {
    try { endpoint = amneziaSetupEndpoint(); } catch { /* No target chosen yet. */ }
  }
  return `sovagrid.amnezia-setup-pending:${location.origin}:${endpoint
    ? `${endpoint.host}:${endpoint.port}` : "unselected_target"}`;
}
function amneziaSetupPending() {
  try { return sessionStorage.getItem(amneziaSetupPendingKey()) === "1"; } catch { return false; }
}
function amneziaSetupMarkPending(pending) {
  try {
    if (pending) sessionStorage.setItem(amneziaSetupPendingKey(), "1");
    else sessionStorage.removeItem(amneziaSetupPendingKey());
  } catch { /* Private browsing may disable storage. */ }
}
function amneziaSetupIdentity() {
  const endpoint = amneziaSetupRemote() ? amneziaSetupEndpoint() : null;
  const route = amneziaSetupViaJump() ? amneziaVpnRoutePins() : null;
  return { target: $("amneziaSetupTarget").value, username: $("amneziaSetupUsername").value.trim(),
    method: $("amneziaSetupAuthKey").checked ? "private_key" : "password",
    fingerprint: amneziaSetup.fingerprint, scope: endpoint ? "entered_target" : "hub_host",
    host: endpoint?.host ?? null, port: endpoint?.port ?? null,
    via_jump: amneziaSetupViaJump(), jump_route: route ? JSON.stringify({
      generation: route.generation, host: route.jump.host, port: route.jump.port,
      username: route.jump.username, method: route.jump.method,
      fingerprint: route.jump.fingerprint, host_key_blob: route.jump.host_key_blob,
      target_host_key_blob: route.target.host_key_blob }) : null };
}
function amneziaSetupSameIdentity() {
  try {
    const current = amneziaSetupIdentity(), reviewed = amneziaSetup.identity;
    return reviewed && Object.keys(current).every((key) => current[key] === reviewed[key]);
  } catch { return false; }
}
function amneziaSourceSameIdentity() {
  try {
    const current = amneziaSetupIdentity(), reviewed = amneziaSetup.sourceIdentity;
    return reviewed && Object.keys(current).every((key) => current[key] === reviewed[key]);
  } catch { return false; }
}
function amneziaSetupDiscardSource() {
  amneziaSetup.source = null;
  amneziaSetup.sourceIdentity = null;
  $("amneziaSourceReview").hidden = true;
  $("amneziaSourceSummary").textContent = "";
  $("amneziaSourceDigest").textContent = "";
  $("amneziaSourceNotice").textContent = "";
  wgControlReset();
  amneziaProvisionReset();
}
function amneziaSetupDiscardReview() {
  amneziaSetup.setup = null;
  amneziaSetup.enrollment = null;
  amneziaSetup.identity = null;
  $("amneziaSetupResult").hidden = true;
  $("amneziaSetupEnrollment").hidden = true;
}
function amneziaSetupShowStatus(result) {
  if (!amneziaSetupValidResult(result, $("amneziaSetupTarget").value)) throw new Error("INVALID_RESPONSE");
  amneziaSetup.setup = result;
  amneziaSetup.enrollment = null;
  amneziaSetup.identity = amneziaSetupIdentity();
  $("amneziaSetupEnrollment").hidden = true;
  $("amneziaSetupSummary").textContent = result.marker === "unsafe" || result.other_marker === "unsafe"
    ? "Найдены конфликтующие или небезопасные данные подключения. Изменений не выполнено."
    : result.enrolled
      ? `Брокер ${result.target === "awg2" ? "AmneziaWG" : "WireGuard"} подключён. Клиентов: ${result.configured_clients}, из них добавлены SovaGrid: ${result.owned_clients}.`
      : "Брокер ещё не подключён. Можно проверить существующий VPN-контейнер на этом хосте. Изменений не выполнено.";
  $("amneziaSetupDetails").textContent = `Служба: ${result.service_active ? "работает" : "не запущена"}. Сокет: ${result.socket_active ? "работает" : "не запущен"}. Установщик: ${result.installer_ready ? "готов" : "недоступен"}.`;
  $("amneziaSetupNext").textContent = "Для каждого следующего шага снова введите пароль или выберите ключ SSH. Данные входа не сохраняются.";
  $("amneziaSetupResult").hidden = false;
  amneziaSetupRender();
}
function amneziaSetupRender() {
  $("amneziaSetupHost").textContent = location.hostname || "этот хост";
  const remote = amneziaSetupRemote();
  $("amneziaSetupRemoteFields").hidden = !remote;
  const viaJump = amneziaSetupViaJump(), routeReady = !viaJump || !!amneziaVpnRoutePins();
  const allowed = amneziaSetupAllowed();
  $("amneziaSetupAvailability").textContent = !state.user ? "Войдите как администратор этого Hub." :
    !hubCanGlobalAdmin() ? "Для проверки нужен администратор со свободным доступом ко всем серверам Hub." :
      !allowed ? "Откройте этот Hub по HTTPS или через локальный SSH-туннель и войдите в него напрямую." :
        amneziaSetupPending() ? "Предыдущее действие могло продолжиться после потери связи. Проверьте состояние заново перед следующим шагом." :
          viaJump ? "Сначала проверьте оба SSH-ключа в разделе «Маршрут через хост», затем подтвердите целевой ключ здесь. Перед каждым шагом введите SSH-данные обоих серверов." :
          remote ? "Сначала проверьте SSH-ключ удалённого сервера, затем войдите в него. Пароль и файл ключа не сохраняются." :
            "Сначала проверьте SSH-ключ хоста панели, затем выберите способ входа. Пароль и файл ключа не сохраняются.";
  $("amneziaSetupInspect").disabled = !allowed || amneziaSetup.busy;
  $("amneziaSetupSubmit").disabled = !routeReady || !allowed || amneziaSetup.busy || !amneziaSetup.fingerprint ||
    amneziaSetup.changedPin || !$("amneziaSetupTrust").checked || !amneziaSetupSameEndpoint();
  const sourceSafe = remote && allowed && !amneziaSetup.busy && !!amneziaSetup.fingerprint &&
    !amneziaSetup.changedPin && $("amneziaSetupTrust").checked && amneziaSetupSameEndpoint() && routeReady;
  $("amneziaSourcePreview").disabled = !sourceSafe;
  $("amneziaSourceReview").hidden = !sourceSafe || !amneziaSourceSameIdentity() || !amneziaSetup.source;
  $("amneziaSourceApply").hidden = !amneziaSetup.source || !sourceSafe ||
    !amneziaSourceSameIdentity() || amneziaSetup.source.cleanup_required ||
    amneziaSetup.source.change === "current";
  $("amneziaSourceRecover").hidden = !amneziaSetup.source || !sourceSafe ||
    !amneziaSourceSameIdentity() || !amneziaSetup.source.cleanup_required;
  for (const id of ["amneziaSetupTarget", "amneziaSetupScopeLocal", "amneziaSetupScopeRemote",
    "amneziaSetupRemoteHost", "amneziaSetupRemotePort", "amneziaSetupViaJump", "amneziaSetupUsername", "amneziaSetupAuthPassword",
    "amneziaSetupAuthKey", "amneziaSetupPassword", "amneziaSetupPrivateKey", "amneziaSetupPassphrase",
    "amneziaSetupTrust"]) $(id).disabled = amneziaSetup.busy;
  const setup = amneziaSetup.setup, exact = amneziaSetupSameIdentity();
  const safe = allowed && exact && !amneziaSetup.busy && !amneziaSetup.changedPin &&
    $("amneziaSetupTrust").checked && amneziaSetupSameEndpoint() &&
    setup?.marker !== "unsafe" && setup?.other_marker !== "unsafe";
  $("amneziaSetupEnrollPreview").hidden = !routeReady || !safe || setup?.enrolled !== false;
  $("amneziaSetupInstall").hidden = !routeReady || !safe || setup?.enrolled !== true || !setup?.installer_ready ||
    setup?.installed_current || setup?.marker !== "absent" || setup?.other_marker !== "absent" ||
    setup?.socket_active || setup?.service_active;
  $("amneziaSetupArm").hidden = !routeReady || !safe || setup?.enrolled !== true || !setup?.installed_current ||
    !setup?.can_arm || setup?.marker !== "absent";
  $("amneziaSetupEnroll").disabled = !routeReady || !safe || !amneziaSetup.enrollment || amneziaSetup.busy;
  wgControlRender();
  amneziaProvisionRender();
}
function amneziaSetupReset() {
  amneziaSetup.generation++;
  amneziaSetup.controller?.abort();
  amneziaSetup.controller = null;
  amneziaSetup.busy = false;
  amneziaSetup.fingerprint = null;
  amneziaSetup.changedPin = false;
  amneziaSetup.endpoint = null;
  amneziaSetup.pendingAction = null;
  if ($("amneziaSetupDialog").open) $("amneziaSetupDialog").close();
  $("amneziaSetupMaintenance").checked = false;
  $("amneziaSetupTrust").checked = false;
  $("amneziaSetupHostKeyReview").hidden = true;
  $("amneziaSetupReplaceKey").hidden = true;
  amneziaSetupDiscardReview();
  amneziaSetupDiscardSource();
  $("amneziaSetupSummary").textContent = "";
  $("amneziaSetupDetails").textContent = "";
  $("amneziaSetupUsername").value = "";
  amneziaSetupClearSecrets();
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
}
function amneziaSetupMethodChanged() {
  const key = $("amneziaSetupAuthKey").checked;
  $("amneziaSetupKeyFields").hidden = !key;
  $("amneziaSetupPasswordFields").hidden = key;
  amneziaSetupClearSecrets();
  amneziaSetupDiscardReview();
  amneziaSetupDiscardSource();
  amneziaSetupRender();
}
function amneziaSetupCurrent(generation, token, base, origin) {
  return amneziaSetup.generation === generation && state.token === token && state.base === base &&
    location.origin === origin && amneziaSetupAllowed();
}
async function amneziaSetupApi(path, value, token, timeoutMs) {
  const controller = new AbortController();
  amneziaSetup.controller = controller;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let serialized;
    try { serialized = JSON.stringify(value); }
    finally { amneziaVpnClearCredentials(value); }
    const response = await fetch(path, { method: "POST", credentials: "omit", cache: "no-store",
      redirect: "error", referrerPolicy: "no-referrer",
      headers: { "Content-Type": "application/json", Accept: "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: serialized, signal: controller.signal });
    let payload;
    try { payload = await response.json(); } catch { throw new Error("INVALID_RESPONSE"); }
    if (!response.ok) {
      const failure = new Error(typeof payload?.error === "string" ? payload.error : "SSH_UNAVAILABLE");
      failure.status = response.status;
      throw failure;
    }
    return payload;
  } catch (failure) {
    if (failure.name === "AbortError") throw new Error("SSH_TIMEOUT");
    throw failure;
  } finally {
    clearTimeout(timer);
    if (amneziaSetup.controller === controller) amneziaSetup.controller = null;
  }
}
function amneziaSetupExplain(failure) {
  if (failure.status === 404 || failure.status === 502) return "SSH-проверка на этом Hub ещё не включена. Обновите серверный пакет.";
  if (failure.message === "HOST_KEY_CHANGED") return "Ключ SSH-хоста изменился. Сверьте новый отпечаток вне SovaGrid и начните проверку заново.";
  if (failure.message === "AUTH_FAILED") return "SSH не принял имя пользователя, пароль или ключ.";
  if (failure.message === "AUTH_REQUIRED") return "Сеанс Hub завершился. Войдите в панель заново.";
  if (failure.message === "ADMIN_FORBIDDEN") return "Для проверки нужен администратор Hub с полным доступом.";
  if (failure.message === "SETUP_UNAVAILABLE") return "Предпросмотр на этом хосте недоступен. Проверьте серверный пакет и права SSH-пользователя.";
  if (failure.message === "SETUP_CHANGED") return "Состояние контейнера изменилось. Проверьте его заново и повторите действие.";
  if (failure.message === "SETUP_UNCERTAIN") return "Связь прервалась или ответ не подтверждён. Действие могло выполниться: проверьте состояние перед повтором.";
  if (["APPLY_UNCERTAIN", "RECOVERY_UNCERTAIN"].includes(failure.message))
    return "Ответ о подготовке VPN-кода не подтверждён. Состояние могло измениться: сначала проверьте пакет снова и при необходимости завершите очистку, не повторяя действие вслепую.";
  if (failure.message === "RESTORE_RECOVERY") return "На сервере не завершено восстановление полной резервной копии. Сначала завершите или откатите его, затем повторите проверку VPN.";
  if (failure.message === "INSUFFICIENT_SPACE") return "На сервере не хватает свободного места для пакета и отката. Освободите место и проверьте VPN-код снова.";
  if (failure.message === "RATE_LIMIT") return "Слишком много попыток. Подождите минуту.";
  if (failure.message === "BUSY") return "SSH-шлюз занят. Повторите позже.";
  if (failure.message === "SSH_TIMEOUT") return "SSH-хост не ответил вовремя.";
  if (failure.message === "INVALID_INPUT") return "Проверьте поля SSH и попробуйте снова.";
  if (failure.message === "INVALID_TARGET") return "Укажите корректный адрес и порт SSH удалённого сервера (1–65535).";
  if (failure.message === "TARGET_NOT_READY") return "Удалённый сервер должен быть Ubuntu с установленным SovaGrid Agent или Hub. При необходимости сначала установите Agent через мастер серверов.";
  if (failure.message === "SOURCE_UNTRUSTED" || failure.message === "SOURCE_CHANGED")
    return "Проверенный пакет VPN на Hub изменился или недоступен. Обновите серверную часть и проверьте пакет снова.";
  if (failure.message === "STALE_PREVIEW" || failure.message === "STATE_CONFLICT")
    return "Файлы VPN на сервере изменились после проверки. Проверьте пакет снова перед применением.";
  if (failure.message === "OWNERSHIP_CONFLICT" || failure.message === "CONTROL_ACTIVE")
    return "На сервере есть чужие файлы или работающий брокер управления. SovaGrid не будет их заменять; проверьте сервер и окно обслуживания.";
  if (failure.message === "RECOVERY_REQUIRED" || failure.message === "STAGE_CLEANUP_REQUIRED")
    return "Осталась незавершённая подготовка VPN-кода. Проверьте пакет и завершите очистку перед новым действием.";
  if (failure.message === "ROOT_REQUIRED") return "Для подготовки VPN-кода нужен SSH-вход root или sudo без запроса пароля.";
  if (["JOURNAL_UNAVAILABLE", "UNSAFE_LOCK", "OPERATION_FAILED", "INTERNAL_ERROR",
       "RESPONSE_TOO_LARGE", "RUNTIME_UNAVAILABLE"].includes(failure.message))
    return "Подготовка VPN-кода не завершилась. Проверьте состояние сервера и повторите предпросмотр.";
  return "Не удалось проверить подключение Amnezia на этом хосте.";
}
async function amneziaSetupInspect() {
  if (!amneziaSetupAllowed() || amneziaSetup.busy) return;
  let endpoint;
  try { endpoint = amneziaSetupEndpoint(); }
  catch (failure) { showError($("amneziaSetupError"), amneziaSetupExplain(failure)); return; }
  const generation = ++amneziaSetup.generation, token = state.token, base = state.base, origin = location.origin;
  amneziaSetup.busy = true;
  amneziaSetup.fingerprint = null;
  amneziaSetup.changedPin = false;
  amneziaSetup.endpoint = null;
  $("amneziaSetupTrust").checked = false;
  $("amneziaSetupHostKeyReview").hidden = true;
  $("amneziaSetupReplaceKey").hidden = true;
  amneziaSetupDiscardReview();
  amneziaSetupDiscardSource();
  amneziaSetupClearSecrets();
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
  try {
    const route = amneziaSetupViaJump() ? globalThis.vpnJumpRoutePins?.(endpoint) : null;
    if (amneziaSetupViaJump() && !route) throw new Error("HOST_KEY_CHANGED");
    const result = route ? { protocol: 1, scope: "entered_target", reverify_required: true,
      host: route.target.host, port: route.target.port, fingerprint: route.target.fingerprint,
      key_type: route.target.key_type } :
      await amneziaSetupApi(endpoint ? "/api/v1/browser-ssh/target-host-key" :
        "/api/v1/browser-ssh/host-key", endpoint ?? {}, endpoint ? token : "", 12000);
    if (!amneziaSetupCurrent(generation, token, base, origin)) return;
    if (result?.protocol !== 1 || !Number.isSafeInteger(result.port) || result.port < 1 || result.port > 65535 ||
        typeof result.key_type !== "string" || !/^[A-Za-z0-9@._-]{4,96}$/.test(result.key_type) ||
        typeof result.fingerprint !== "string" || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(result.fingerprint) ||
        (endpoint && (result.scope !== "entered_target" || result.reverify_required !== true ||
          result.host !== endpoint.host || result.port !== endpoint.port))) {
      throw new Error("INVALID_RESPONSE");
    }
    amneziaSetup.endpoint = endpoint;
    if (!amneziaSetupSameEndpoint()) throw new Error("INVALID_RESPONSE");
    amneziaSetup.fingerprint = result.fingerprint;
    $("amneziaSetupKeyHost").textContent = endpoint?.host ?? location.hostname;
    $("amneziaSetupKeyPort").textContent = `:${result.port}`;
    $("amneziaSetupKeyType").textContent = result.key_type;
    $("amneziaSetupFingerprint").textContent = result.fingerprint;
    $("amneziaSetupHostKeyReview").hidden = false;
    const saved = amneziaSetupPin();
    if (saved && saved !== result.fingerprint) {
      amneziaSetup.changedPin = true;
      $("amneziaSetupReplaceKey").hidden = false;
      showError($("amneziaSetupError"), "Закреплённый SSH-ключ изменился. Сверьте новый отпечаток независимо и подтвердите замену.");
    } else if (saved === result.fingerprint) $("amneziaSetupTrust").checked = true;
  } catch (failure) {
    if (amneziaSetupCurrent(generation, token, base, origin)) {
      amneziaSetup.endpoint = null;
      amneziaSetup.fingerprint = null;
      showError($("amneziaSetupError"), amneziaSetupExplain(failure));
    }
  } finally {
    if (amneziaSetup.generation === generation) amneziaSetup.busy = false;
    amneziaSetupRender();
  }
}
function amneziaSetupValidResult(result, target) {
  if (result?.protocol !== 1 || result.target !== target || typeof result.enrolled !== "boolean" ||
      !["absent", "valid", "unsafe"].includes(result.marker) ||
      !["absent", "valid", "unsafe"].includes(result.other_marker) ||
      ["socket_active", "service_active", "installer_ready", "installed_current", "can_arm"]
        .some((key) => typeof result[key] !== "boolean")) return false;
  if (amneziaSetup.endpoint) {
    if (result.scope !== "entered_target" || result.host !== amneziaSetup.endpoint.host ||
        result.port !== amneziaSetup.endpoint.port ||
        result.host_key_fingerprint !== amneziaSetup.fingerprint || !amneziaVpnRouteValid(result)) return false;
  } else if (["scope", "host", "port", "host_key_fingerprint"]
    .some((key) => Object.hasOwn(result, key))) return false;
  return result.enrolled ? /^[0-9a-f]{64}$/.test(result.container_id) &&
    Number.isSafeInteger(result.configured_clients) && result.configured_clients >= 0 &&
    Number.isSafeInteger(result.owned_clients) && result.owned_clients >= 0 &&
    result.owned_clients <= result.configured_clients : ["NOT_ENROLLED", "UNAVAILABLE"].includes(result.reason);
}
async function amneziaSetupPreview(event) {
  event.preventDefault();
  if (!amneziaSetupAllowed() || amneziaSetup.busy || !amneziaSetup.fingerprint ||
      amneziaSetup.changedPin || !$("amneziaSetupTrust").checked ||
      !amneziaSetupSameEndpoint()) return;
  const fingerprint = amneziaSetup.fingerprint, previousPin = amneziaSetupPin();
  const endpoint = amneziaSetup.endpoint;
  const generation = amneziaSetup.generation, token = state.token, base = state.base, origin = location.origin;
  const target = $("amneziaSetupTarget").value;
  amneziaSetup.busy = true;
  clearError($("amneziaSetupError"));
  amneziaSetupDiscardReview();
  amneziaSetupRender();
  let login;
  try {
    login = await amneziaVpnCredentials();
    if (!amneziaSetupCurrent(generation, token, base, origin) || amneziaSetup.fingerprint !== fingerprint ||
        amneziaSetupPin() !== previousPin || amneziaSetup.changedPin || !$("amneziaSetupTrust").checked ||
        target !== $("amneziaSetupTarget").value) return;
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    if (endpoint) {
      const status = await amneziaSetupApi("/api/v1/browser-ssh/target-status",
        amneziaVpnStatusPayload(login), token, 45000);
      if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSetupSameEndpoint()) return;
      if (!amneziaVpnStatusValid(status, endpoint, fingerprint)) throw new Error("TARGET_NOT_READY");
    }
    const result = await amneziaSetupApi("/api/v1/browser-ssh/vpn-setup/preview",
      amneziaVpnOperationPayload(login, { target }), token, 90000);
    if (!amneziaSetupCurrent(generation, token, base, origin)) return;
    if (!amneziaSetupValidResult(result, target)) throw new Error("INVALID_RESPONSE");
    amneziaSetupSavePin(fingerprint);
    amneziaSetupMarkPending(false);
    amneziaSetupShowStatus(result);
  } catch (failure) {
    if (amneziaSetupCurrent(generation, token, base, origin) &&
        !amneziaVpnHostKeyChanged(failure, $("amneziaSetupError")))
      showError($("amneziaSetupError"), failure.message === "KEY_READ_FAILED"
        ? "Не удалось прочитать выбранный файл ключа." : amneziaSetupExplain(failure));
  } finally {
    amneziaVpnClearCredentials(login);
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    if (amneziaSetup.generation === generation) amneziaSetup.busy = false;
    amneziaSetupRender();
  }
}

function amneziaSetupValidEnrollment(result, target, fingerprint) {
  const fields = [...AMNEZIA_ENROLL_FIELDS, ...(amneziaSetup.endpoint ? AMNEZIA_REMOTE_FIELDS : []),
    ...(amneziaSetupViaJump() ? ["jump_host", "jump_port", "jump_host_key_fingerprint"] : [])].sort();
  if (!result || typeof result !== "object" || Array.isArray(result) ||
      JSON.stringify(Object.keys(result).sort()) !== JSON.stringify(fields) ||
      result.protocol !== 1 || result.action !== "enroll_preview" || result.writes !== false ||
      result.reverify_required !== true || result.target !== target ||
      result.host_key_fingerprint !== fingerprint || !amneziaVpnRouteValid(result) ||
      (amneziaSetup.endpoint && (result.scope !== "entered_target" ||
        result.host !== amneziaSetup.endpoint.host || result.port !== amneziaSetup.endpoint.port)) ||
      result.vpn_protocol !== (target === "awg2" ? "amneziawg" : "wireguard") ||
      result.interface !== (target === "awg2" ? "awg0" : "wg0") ||
      !Number.isSafeInteger(result.configured_clients) || result.configured_clients < 0 ||
      !Number.isSafeInteger(result.listen_port) || result.listen_port < 1 || result.listen_port > 65535 ||
      !/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(result.server_subnet)) return false;
  return ["container_id", "config_sha256", "table_sha256"].every((key) =>
    typeof result[key] === "string" && /^[0-9a-f]{64}$/.test(result[key])) &&
    typeof result.image_id === "string" && /^sha256:[0-9a-f]{64}$/.test(result.image_id);
}

function amneziaSetupValidActionIdentity(result) {
  if (amneziaSetup.endpoint) return result?.scope === "entered_target" &&
    result.host === amneziaSetup.endpoint.host && result.port === amneziaSetup.endpoint.port &&
    result.host_key_fingerprint === amneziaSetup.fingerprint && amneziaVpnRouteValid(result);
  return !["scope", "host", "port", "host_key_fingerprint"]
    .some((key) => Object.hasOwn(result ?? {}, key));
}

async function amneziaSetupCredentials({ requireReview = true } = {}) {
  const identity = amneziaSetupIdentity();
  const file = identity.method === "private_key" ? $("amneziaSetupPrivateKey").files?.[0] : null;
  const passphrase = identity.method === "private_key" ? $("amneziaSetupPassphrase").value : "";
  if (!["awg2", "wireguard"].includes(identity.target) ||
      !/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/.test(identity.username) ||
      !/^SHA256:[A-Za-z0-9+/]{43}$/.test(identity.fingerprint || "") ||
      (identity.method === "private_key" && (!file || file.size < 1 || file.size > 65536))) {
    throw new Error("INVALID_INPUT");
  }
  let password = "", private_key = "";
  if (identity.method === "private_key") {
    try { private_key = await file.text(); } catch { throw new Error("KEY_READ_FAILED"); }
  } else password = $("amneziaSetupPassword").value;
  if ((requireReview && !amneziaSetupSameIdentity()) ||
      Object.keys(identity).some((key) => amneziaSetupIdentity()[key] !== identity[key]) ||
      !amneziaSetupSameEndpoint() ||
      (identity.method === "private_key" && (file !== $("amneziaSetupPrivateKey").files?.[0] ||
        passphrase !== $("amneziaSetupPassphrase").value)) ||
      (identity.method === "password" && password !== $("amneziaSetupPassword").value) ||
      (identity.method === "password" && (!password || password.length > 1024)) ||
      (identity.method === "private_key" && (!private_key || new TextEncoder().encode(private_key).length > 65536)) ||
      passphrase.length > 1024) throw new Error("INVALID_INPUT");
  return { username: identity.username, method: identity.method, fingerprint: identity.fingerprint,
    password, private_key, passphrase, target: identity.target,
    ...(amneziaSetup.endpoint ?? {}) };
}
