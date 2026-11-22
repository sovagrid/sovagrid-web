/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

async function serverSetupLoadChainInstaller() {
  const requests = serverSetup.chainInstallerRequests;
  if (serverSetup.chainInstaller || requests.size || !serverSetupAllowed() || !$("addServerDialog").open) return;
  const token = state.token;
  try {
    // Broker capabilities belong to the dialog and session, so SSH field edits
    // must not cancel this request or discard its result.
    const result = await serverSetupApi("/api/v1/browser-ssh/agent/capabilities", {}, 12000, serverSetup.seq, requests);
    if (requests !== serverSetup.chainInstallerRequests || state.token !== token ||
        !serverSetupAllowed() || !$("addServerDialog").open ||
        !result || Object.keys(result).length !== 3 || result.protocol !== 1 ||
        !Number.isInteger(result.max_hops) || result.max_hops < 2 || result.max_hops > 16 ||
        !Number.isInteger(result.max_body_bytes) || result.max_body_bytes < 1 || result.max_body_bytes > 1228800) return;
    serverSetup.chainInstaller = result;
    serverSetupRender();
  } catch { /* Compatibility with a gateway or host broker without chain enrollment. */ }
}

function serverSetupChainInstallSupported(count) {
  return Boolean(serverSetup.chainInstaller && count >= 2 && count <= serverSetup.chainInstaller.max_hops);
}

function serverSetupInstallRouteReady() {
  const route = globalThis.sovagridSshRoute;
  const count = serverSetup.reviewed?.hops?.length || 0;
  if (serverSetup.recovery && (serverSetup.recovery.hop_count || 0) !== count) return false;
  return route?.enabled() ? serverSetupChainInstallSupported(count) &&
    route.matches(serverSetup.reviewed?.hops, route.confirmed()) :
    count === 0;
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
  if (!serverSetupInstallRouteReady()) return;
  const route = globalThis.sovagridSshRoute;
  const prefix = serverSetup.reviewed?.hops;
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
  if (prefix && !serverSetupHostKeyBlobValid(reviewed.host_key_blob)) {
    serverSetupError("Сверьте ключ конечного сервера снова.");
    return;
  }
  const seq = ++serverSetup.seq;
  const token = state.token;
  serverSetup.busy = true;
  serverSetup.phase = recovery ? "resume" : "prepare";
  serverSetupClearError();
  serverSetupRender();
  let ssh, jumpCredentials, hopCredentials;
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
    if (prefix) hopCredentials = await route.readCredentials(prefix, seq, { includeHostKeys: true });
    if (seq !== serverSetup.seq || state.token !== token) throw new Error("STALE_REQUEST");
    const planRoute = hopCredentials ? { host_key_blob: reviewed.host_key_blob, hops: hopCredentials } :
      jump ? { host_key_blob: reviewed.host_key_blob, jump: { ...jumpCredentials } } : {};
    const expectedHops = prefix?.length || 0;
    if (recovery) {
      const payload = { request_id: recovery.request_id, ...ssh, ...planRoute };
      const reply = await serverSetupApi("/api/v1/browser-ssh/agent/resume",
        payload, 720000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (!serverSetupJobPreviewValid(reply) || (reply.hop_count ?? 0) !== expectedHops ||
          reply.request_id !== recovery.request_id)
        throw new Error("INVALID_RESPONSE");
      serverSetup.job = reply;
    } else {
      const { host_key_blob: _blob, ...previewJump } = jumpCredentials || {};
      const previewPayload = { ...ssh, ...fields,
        ...(hopCredentials ? { hops: hopCredentials.map(({ host_key_blob, ...credentials }) => credentials) } :
          jump ? { jump: previewJump } : {}) };
      const preview = await serverSetupApi("/api/v1/browser-ssh/target-install-preview",
        previewPayload, hopCredentials ? 90000 : 45000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (preview?.protocol !== 1 || preview.action !== "install_preview" ||
          preview.host !== reviewed.host || preview.port !== reviewed.port ||
          preview.host_key_fingerprint !== reviewed.fingerprint || preview.writes !== false ||
          (prefix && !route.matches(preview.hops, prefix)) ||
          (jump && (preview.jump_host !== jump.host || preview.jump_port !== jump.port ||
            preview.jump_host_key_fingerprint !== jump.fingerprint)))
        throw new Error("INVALID_RESPONSE");
      if (preview.target_kind !== "missing" || preview.hub_route !== "reachable" ||
          preview.preflight_passed !== true)
        throw new Error(preview.hub_route === "unreachable" ? "HUB_ROUTE_BLOCKED" : "TARGET_NOT_EMPTY");
      const payload = { ...ssh, ...fields, ...planRoute };
      const reply = await serverSetupApi("/api/v1/browser-ssh/agent/prepare", payload, 720000, seq);
      if (seq !== serverSetup.seq || state.token !== token) return;
      if (!serverSetupJobPreviewValid(reply) || (reply.hop_count ?? 0) !== expectedHops) throw new Error("INVALID_RESPONSE");
      serverSetup.job = reply;
    }
    $("serverSetupApplyConfirm").checked = false;
    $("serverSetupResult").hidden = true;
    await serverSetupLoadJobs();
  } catch (error) {
    if (seq === serverSetup.seq) {
      if (prefix && (error.hop || error.message === "HOST_KEY_CHANGED")) {
        route.handleError(error, { target: true, allOnUnknown: true });
        return;
      }
      if (error.message === "HOST_KEY_CHANGED") serverSetupInvalidate();
      const guidance = error.message === "INVALID_USERNAME" ? "Введите пользователя SSH без пробелов." :
        error.message === "ROOT_REQUIRED" ? "Для автоматической установки нужен SSH-вход пользователя root." :
        error.message === "KEY_NOT_SAVED" ? "Сначала нажмите «Скачать приватный» и сохраните файл ключа." :
        error.message === "INVALID_KEY" || error.message === "FILE_READ_FAILED" ? "Выберите читаемый приватный ключ до 64 КиБ и проверьте парольную фразу." :
        error.message === "PASSWORD_INVALID" ? "Введите пароль SSH длиной до 1024 символов." :
        error.message === "HUB_ROUTE_BLOCKED" ? "Новый сервер не может подключиться к SSH-порту Hub. Проверьте IP, порт и сеть." :
        error.message === "TARGET_CHANGED" || error.message === "HOST_KEY_MISMATCH" ?
          "Маршрут отличается от сохранённого. Используйте те же адреса, SSH-пользователей и отпечатки в исходном порядке." :
        error.message === "TARGET_NOT_EMPTY" ? "На сервере найдена существующая или конфликтующая установка. Выберите её в списке восстановления либо проверьте вручную." :
        serverSetupExplain(error);
      serverSetupError(error.requestId ? `${guidance} ID: ${error.requestId}` : guidance);
      void serverSetupLoadJobs();
    }
  } finally {
    if (ssh) for (const key of ["password", "private_key", "passphrase"]) ssh[key] = "";
    if (jumpCredentials) for (const key of ["password", "private_key", "passphrase"]) jumpCredentials[key] = "";
    route?.wipePayload(hopCredentials);
    if (seq === serverSetup.seq) {
      if (prefix) route.clearSecrets();
      serverSetupClearSecrets(); serverSetup.busy = false; serverSetup.phase = null; serverSetupRender();
    }
  }
}
