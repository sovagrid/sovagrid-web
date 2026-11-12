/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

const vpnActionTitles = {
  create: "Подготовить инстанс", activate: "Запустить WireGuard",
  "add-client": "Добавить клиента", "revoke-client": "Отозвать клиента",
  "sealed-export": "Получить защищённый профиль", remove: "Удалить инстанс",
};

function prepareVpnAction(payload, sealedContext = null) {
  sealedPrepareSeq++;
  clearError($("vpnCreateError")); clearError($("vpnClientError")); clearError($("vpnActionError"));
  const server = vpnTarget();
  if (!server || !vpnTargetReady()) {
    showError($("globalError"), "Для VPN-операции нужен подключённый сервер с разрешёнными командами.");
    return;
  }
  if (!vpnActionTitles[payload?.action] || !/^[a-z][a-z0-9-]{1,31}$/.test(payload.name || "")) {
    showError($("globalError"), "Проверьте имя и тип VPN-операции.");
    return;
  }
  if (payload.action === "sealed-export" && (!sealedContext?.privateKey ||
      sealedContext.name !== payload.name || sealedContext.client !== payload.client ||
      sealedContext.route !== (payload.route || "split") ||
      sealedContext.publicKey !== payload.public_key ||
      String(sealedContext.serverId) !== String(server.id) ||
      sealedContext.token !== state.token || sealedContext.base !== state.base)) {
    showError($("globalError"), "Ключ защищённой выдачи устарел. Запросите профиль заново.");
    return;
  }
  let key;
  try { key = crypto.randomUUID(); }
  catch { showError($("globalError"), "Не удалось создать ключ операции. Откройте панель через HTTPS или localhost."); return; }
  pendingSealedExport = sealedContext ? { ...sealedContext, requestKey: key } : null;
  state.vpnPending = { payload, serverId: server.id, key };
  $("vpnActionTitle").textContent = vpnActionTitles[payload.action];
  $("vpnActionSummary").textContent = payload.action === "create"
    ? `${payload.name} · UDP ${payload.port} · ${payload.subnet} · ${payload.endpoint}`
    : payload.client ? `${payload.name} · клиент ${payload.client}${payload.action === "sealed-export" ?
      payload.route === "full" ? " · весь трафик через VPN" : " · только подсеть VPN" : ""}` : payload.name;
  $("vpnActionServer").textContent = `Сервер: ${String(server.name || server.id)}`;
  $("vpnRemoveConfirmation").hidden = payload.action !== "remove";
  $("vpnRemoveName").value = "";
  $("vpnActionConfirm").disabled = payload.action === "remove";
  $("vpnActionDialog").showModal();
}

async function prepareVpnExport(event) {
  event.preventDefault();
  clearError($("vpnExportError"));
  const name = $("vpnExportInstance").value.trim(), client = $("vpnExportClient").value.trim();
  const route = $("vpnExportRoute").value || "split";
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(name) || !/^[a-z][a-z0-9_-]{0,31}$/.test(client)) {
    showError($("vpnExportError"), "Проверьте инстанс и имя клиента.");
    return;
  }
  if (!["split", "full"].includes(route)) {
    showError($("vpnExportError"), "Выберите маршрут для профиля."); return;
  }
  if (!vpnTargetReady()) {
    showError($("vpnExportError"), "Выбранный Agent недоступен или операции запрещены.");
    return;
  }
  if (globalThis.isSecureContext !== true || !globalThis.crypto?.subtle) {
    showError($("vpnExportError"), "Защищённая выдача доступна через HTTPS или localhost в современном браузере.");
    return;
  }
  const generation = ++sealedPrepareSeq;
  const serverId = vpnTarget().id, token = state.token, base = state.base;
  $("vpnExportButton").disabled = true;
  try {
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const rawPublic = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    if (generation !== sealedPrepareSeq || token !== state.token || base !== state.base ||
        String(serverId) !== String(state.vpnTargetId)) return;
    if (rawPublic.length !== 65 || rawPublic[0] !== 4) throw new Error("Неверный публичный ключ.");
    const publicKey = base64UrlEncode(rawPublic);
    prepareVpnAction({ action: "sealed-export", name, client, public_key: publicKey,
      ...(route === "full" ? { route } : {}) },
    { privateKey: pair.privateKey, publicKey, name, client, route, serverId, token, base });
  } catch {
    if (generation === sealedPrepareSeq) showError($("vpnExportError"), "Не удалось создать ключ выдачи. Попробуйте обновить страницу.");
  } finally {
    if (token === state.token && base === state.base) $("vpnExportButton").disabled = !vpnTargetReady();
  }
}

function prepareVpnCreate(event) {
  event.preventDefault();
  const name = $("vpnCreateName").value.trim(), port = Number($("vpnCreatePort").value);
  const subnet = $("vpnCreateSubnet").value.trim(), endpoint = $("vpnCreateEndpoint").value.trim();
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(name) || !Number.isInteger(port) || port < 1024 || port > 65535 || !subnet || !endpoint) {
    showError($("vpnCreateError"), "Проверьте имя, UDP-порт, подсеть и адрес сервера.");
    return;
  }
  prepareVpnAction({ action: "create", name, port, subnet, endpoint });
}

function prepareVpnClient(event) {
  event.preventDefault();
  const action = $("vpnClientAction").value, name = $("vpnClientInstance").value,
    client = $("vpnClientName").value.trim();
  if (!["add-client", "revoke-client"].includes(action) || !/^[a-z][a-z0-9-]{1,31}$/.test(name) || !/^[a-z][a-z0-9_-]{0,31}$/.test(client)) {
    showError($("vpnClientError"), "Проверьте инстанс и имя клиента.");
    return;
  }
  prepareVpnAction({ action, name, client });
}

function prepareVpnInstance(event) {
  event.preventDefault();
  clearError($("vpnInstanceError"));
  const action = $("vpnInstanceAction").value, name = $("vpnInstanceName").value.trim();
  if (!["activate", "remove"].includes(action) || !/^[a-z][a-z0-9-]{1,31}$/.test(name)) {
    showError($("vpnInstanceError"), "Проверьте операцию и имя инстанса.");
    return;
  }
  prepareVpnAction(action === "remove" ? { action, name, confirm_name: name } : { action, name });
}

async function submitVpnAction() {
  const pending = state.vpnPending;
  if (!pending || state.vpnSubmittingKey) return;
  const server = vpnTarget();
  if (!server || String(server.id) !== String(pending.serverId) || !vpnTargetReady()) {
    showError($("vpnActionError"), "Сервер изменился или недоступен. Закройте окно и проверьте операцию заново.");
    return;
  }
  if (pending.payload.action === "remove" && $("vpnRemoveName").value !== pending.payload.name) {
    showError($("vpnActionError"), "Введите точное имя инстанса для удаления.");
    return;
  }
  if (pending.payload.action === "sealed-export" &&
      (!pendingSealedExport || pendingSealedExport.requestKey !== pending.key)) {
    showError($("vpnActionError"), "Ключ этой выдачи потерян. Закройте окно и запросите профиль снова.");
    return;
  }
  const token = state.token, base = state.base, key = pending.key;
  state.vpnSubmittingKey = key;
  $("vpnActionConfirm").disabled = true;
  $("vpnActionCancel").disabled = true;
  const current = () => state.vpnSubmittingKey === key && state.token === token && state.base === base;
  let queued = false;
  try {
    const result = await request(`/api/v1/servers/${encodeURIComponent(server.id)}/vpn/actions`, {
      method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify(pending.payload),
    });
    if (!current()) return;
    if (!result.job?.id) throw new Error("Задание поставлено в очередь, но его ID не получен. Проверьте журнал заданий.");
    queued = true;
    state.vpnActionJobId = result.job.id;
    state.vpnActionJob = result.job;
    if (pending.payload.action === "sealed-export") {
      activeSealedExport = { ...pendingSealedExport, jobId: result.job.id, status: "pending", file: null };
      pendingSealedExport = null;
    } else activeSealedExport = null;
    renderVpnActionJob();
    state.vpnPending = null;
    $("vpnActionDialog").close();
    if (pending.payload.action === "create") $("vpnCreateName").value = "";
    if (["add-client", "revoke-client"].includes(pending.payload.action)) $("vpnClientName").value = "";
    if (pending.payload.action === "sealed-export") {
      $("vpnExportInstance").value = "";
      $("vpnExportClient").value = "";
      $("vpnExportRoute").value = "split";
    }
  } catch (error) {
    if (!current()) return;
    const uncertain = error.status === undefined && Boolean(state.token);
    showError($("vpnActionError"), uncertain
      ? "Ответ не получен. Операция могла попасть в очередь; повторное нажатие использует тот же ключ и не создаст вторую. Проверьте задания и снимок VPN."
      : error.message || "Не удалось поставить VPN-операцию в очередь.");
    if (uncertain) void refresh();
  } finally {
    if (state.vpnSubmittingKey === key) {
      state.vpnSubmittingKey = null;
      $("vpnActionCancel").disabled = false;
      $("vpnActionConfirm").disabled = pending.payload.action === "remove" && $("vpnRemoveName").value !== pending.payload.name;
    }
  }
  if (queued) await refresh();
}

function nativeProfileBridge() {
  try {
    const origin = new URL(globalThis.location?.origin);
    if (!["http:", "https:"].includes(origin.protocol) || !isLoopback(origin)) return null;
  } catch { return null; }
  const android = globalThis.sovagridNativeProfile;
  if (typeof android?.postMessage === "function") return android;
  const apple = globalThis.webkit?.messageHandlers?.sovagridNativeProfile;
  return typeof apple?.postMessage === "function" ? apple : null;
}

async function downloadVpnProfile() {
  const exportRequest = activeSealedExport;
  if (!exportRequest || !sealedSessionCurrent(exportRequest) || exportRequest.status !== "ready" || !exportRequest.file) return;
  const bridge = nativeProfileBridge();
  if (bridge) {
    if (exportRequest.nativeSaving) return;
    exportRequest.nativeSaving = true;
    let bytes;
    try {
      const { name, client, file } = exportRequest;
      const filename = `${name}-${client}.conf`;
      if (!/^[a-z][a-z0-9-]{1,31}$/.test(name) || !/^[a-z][a-z0-9_-]{0,31}$/.test(client) ||
          file.name !== filename || !Number.isSafeInteger(file.size) || file.size < 1 || file.size > 16384) {
        throw new Error("Получен неверный VPN-профиль.");
      }
      bytes = new Uint8Array(await file.arrayBuffer());
      if (!sealedSessionCurrent(exportRequest)) return;
      if (bytes.length !== file.size) throw new Error("Получен неверный VPN-профиль.");
      // The native host receives plaintext only after this explicit click and
      // validates this canonical, unpadded encoding again before saving.
      bridge.postMessage(JSON.stringify({ version: 1, filename, data: base64UrlEncode(bytes) }));
      if (sealedSessionCurrent(exportRequest)) {
        $("vpnProfileStatus").textContent = "Запрос на сохранение передан приложению. Выберите место для файла .conf.";
      }
    } catch {
      if (sealedSessionCurrent(exportRequest)) {
        $("vpnProfileStatus").textContent = "Не удалось открыть сохранение профиля в приложении. Попробуйте ещё раз.";
      }
    } finally {
      bytes?.fill(0);
      exportRequest.nativeSaving = false;
    }
    return;
  }
  const url = URL.createObjectURL(exportRequest.file);
  sealedDownloadUrls.add(url);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = exportRequest.file.name;
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => {
    if (sealedDownloadUrls.delete(url)) URL.revokeObjectURL(url);
  }, 60000);
}

async function shareVpnProfile() {
  const exportRequest = activeSealedExport;
  if (!exportRequest || !sealedSessionCurrent(exportRequest) || exportRequest.status !== "ready" || !exportRequest.file) return;
  try {
    if (!navigator.canShare?.({ files: [exportRequest.file] })) return;
    await navigator.share({ files: [exportRequest.file], title: "Профиль WireGuard" });
  } catch (error) {
    if (error?.name !== "AbortError" && sealedSessionCurrent(exportRequest)) {
      $("vpnProfileStatus").textContent = "Не удалось поделиться файлом. Используйте кнопку «Скачать .conf».";
    }
  }
}
