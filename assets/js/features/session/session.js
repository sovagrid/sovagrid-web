/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

async function enterSession(payload, fallbackUsername) {
  if (typeof payload.token !== "string" || !payload.token) throw new Error("Центр мониторинга не выдал сеанс.");
  state.user = hubSessionUser(payload, fallbackUsername);
  state.token = payload.token;
  state.access = null;
  applyHubPermissions();
  $("password").value = "";
  $("loginNotice").hidden = true;
  if (isLoopback(new URL(state.base)) && new URL(state.base).origin === location.origin) {
    localStorage.removeItem("sovagrid.hub");
  } else {
    localStorage.setItem("sovagrid.hub", state.base);
  }
  $("loginView").hidden = true;
  $("appView").hidden = false;
  state.view = "servers";
  await refresh();
  state.timer = setInterval(() => { if (!document.hidden) refresh(); }, 15000);
}

let sshBootstrapActive = false;
async function login(event) {
  event.preventDefault();
  if (sshBootstrapActive || state.token || mfaLogin) return;
  const attempt = beginHubLogin();
  clearError($("loginError"));
  $("loginButton").disabled = true;
  try {
    const base = apiBase($("hubUrl").value.trim());
    state.base = base;
    const username = $("username").value.trim();
    const payload = await request("/api/v1/session", { method: "POST",
      body: JSON.stringify({ username, password: $("password").value }), redirect: "error", referrerPolicy: "no-referrer" });
    await completeHubLogin(payload, attempt, base, username);
  } catch (error) {
    if (currentHubLogin(attempt)) showError($("loginError"), error.message || "Не удалось войти.");
  } finally { $("loginButton").disabled = false; }
}

async function trySSHBootstrap(port) {
  if (port === null) return;
  const attempt = beginHubLogin();
  sshBootstrapActive = true;
  $("hubUrl").value = location.origin;
  const button = $("loginButton");
  button.disabled = true;
  $("loginNotice").textContent = "Входим через SSH…";
  $("loginNotice").hidden = false;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(`http://127.0.0.1:${port}/grant`, {
      method: "GET", mode: "cors", credentials: "omit", cache: "no-store",
      redirect: "error", referrerPolicy: "no-referrer", signal: controller.signal,
    });
    if (!response.ok) throw new Error("local broker refused the handoff");
    const handoff = await response.json();
    if (!handoff || Object.keys(handoff).length !== 1 ||
        typeof handoff.grant !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(handoff.grant)) {
      throw new Error("invalid local handoff");
    }
    await redeemSSHGrant(handoff.grant, attempt);
  } catch {
    // The grant may have expired, the broker may be gone, or an older Hub may
    // lack this endpoint. A local password login remains available.
    if (currentHubLogin(attempt)) {
      $("loginNotice").textContent = "Вход через SSH не завершился. Войдите в этот сервер по локальному паролю панели.";
      $("loginNotice").hidden = false;
    }
  } finally {
    clearTimeout(timer);
    sshBootstrapActive = false;
    button.disabled = false;
  }
}

async function redeemSSHGrant(grant, attempt) {
  if (location.protocol !== "http:" || location.hostname !== "127.0.0.1" ||
      typeof grant !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(grant)) {
    throw new Error("Invalid SSH grant or panel origin");
  }
  return redeemHubGrant(grant, attempt);
}

async function redeemHubGrant(grant, attempt, landing = null) {
  if (!currentHubLogin(attempt)) return false;
  const base = location.origin;
  state.base = base;
  const payload = await request("/api/v1/session/ssh-grant", {
    method: "POST", body: JSON.stringify({ grant }), redirect: "error", referrerPolicy: "no-referrer" });
  return completeHubLogin(payload, attempt, base, "admin", landing);
}

// Native WebViews inject the grant directly into the page's JS context after
// their own SSH authentication. It never appears in navigation URLs or storage.
globalThis.sovagridRedeemNativeSSHGrant = async (grant) => {
  if (sshBootstrapActive || state.token || mfaLogin || location.protocol !== "http:" ||
      location.hostname !== "127.0.0.1" || typeof grant !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(grant)) return false;
  const attempt = beginHubLogin();
  sshBootstrapActive = true;
  $("hubUrl").value = location.origin;
  $("loginButton").disabled = true;
  $("loginNotice").textContent = "Входим через SSH…";
  $("loginNotice").hidden = false;
  try {
    return await redeemSSHGrant(grant, attempt);
  } catch {
    if (currentHubLogin(attempt)) {
      $("loginNotice").textContent = "Вход через SSH не завершился. Войдите в этот сервер по локальному паролю панели.";
      $("loginNotice").hidden = false;
    }
    return false;
  } finally {
    sshBootstrapActive = false;
    $("loginButton").disabled = false;
  }
};

// The same-origin browser gateway proves SSH access to this Linux host and
// returns the existing one-use Hub grant. Never put it in a URL or storage.
globalThis.sovagridRedeemBrowserSSHGrant = async (grant, landing = null, attempt = undefined) => {
  const allowedOrigin = location.protocol === "https:" ||
    (location.protocol === "http:" && isLoopback(location));
  if (!allowedOrigin || state.token || mfaLogin || typeof grant !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(grant)) {
    throw new Error("SSH-вход доступен только на защищённом адресе этого сервера.");
  }
  if (landing !== null && (typeof landing !== "object" || Array.isArray(landing) ||
      Object.keys(landing).sort().join(",") !== "commands,server" ||
      typeof landing.server !== "string" || [...landing.server].length > 80 ||
      /[\x00-\x1f\x7f]/.test(landing.server) || typeof landing.commands !== "boolean")) {
    throw new Error("Неверный выбранный сервер.");
  }
  return redeemHubGrant(grant, attempt ?? beginHubLogin(),
    landing && { server: landing.server.trim(), commands: landing.commands });
};

function resetPasswordSettings() {
  state.passwordChangeSeq++;
  state.passwordChanging = false;
  for (const id of ["currentAdminPassword", "newAdminPassword", "confirmAdminPassword"]) $(id).value = "";
  clearError($("settingsPasswordError"));
  $("changePasswordButton").disabled = false;
}

async function changeAdminPassword(event) {
  event.preventDefault();
  if (state.passwordChanging || !state.token) return;
  clearError($("settingsPasswordError"));
  const current = $("currentAdminPassword").value;
  const next = $("newAdminPassword").value;
  const confirmation = $("confirmAdminPassword").value;
  if (!current || current.length > 1024) {
    showError($("settingsPasswordError"), "Введите текущий пароль."); return;
  }
  if (next.length < 12 || next.length > 1024 || !next.trim()) {
    showError($("settingsPasswordError"), "Новый пароль должен содержать от 12 до 1024 символов."); return;
  }
  if (next === current) {
    showError($("settingsPasswordError"), "Новый пароль должен отличаться от текущего."); return;
  }
  if (next !== confirmation) {
    showError($("settingsPasswordError"), "Новые пароли не совпадают."); return;
  }
  if (globalThis.filesHasUnsavedChanges?.()) {
    showError($("settingsPasswordError"), "Сохраните или отмените правки файла перед сменой пароля."); return;
  }
  const token = state.token, base = state.base, seq = state.passwordChangeSeq;
  const body = JSON.stringify({ current_password: current, new_password: next });
  for (const id of ["currentAdminPassword", "newAdminPassword", "confirmAdminPassword"]) $(id).value = "";
  state.passwordChanging = true;
  $("changePasswordButton").disabled = true;
  try {
    const result = await request(state.user && !state.user.legacy ? "/api/v1/session/password" : "/api/v1/admin/password", { method: "POST", body });
    if (seq !== state.passwordChangeSeq || token !== state.token || base !== state.base) return;
    if (result.changed !== true || result.sessions_revoked !== true) throw new Error("Центр мониторинга вернул неполный ответ.");
    logout(false);
    $("loginNotice").textContent = "Пароль изменён. Войдите с новым паролем.";
    $("loginNotice").hidden = false;
    $("password").focus?.();
  } catch (error) {
    if (seq !== state.passwordChangeSeq || token !== state.token || base !== state.base) return;
    const message = error.status === 403 ? "Текущий пароль неверен." :
      error.status === 429 ? "Слишком много попыток. Повторите через 30 секунд." :
      error.message || "Не удалось сменить пароль.";
    showError($("settingsPasswordError"), message);
  } finally {
    if (seq === state.passwordChangeSeq) {
      state.passwordChanging = false;
      $("changePasswordButton").disabled = false;
    }
  }
}

function logout(revoke = true) {
  const oldToken = state.token;
  const oldBase = state.base;
  beginHubLogin();
  globalThis.sovagridShellConsole?.reset();
  serverSetupReset();
  resetAllTerminals(true);
  globalThis.filesReset?.();
  globalThis.amneziaReset?.();
  globalThis.vpnJumpReset?.();
  globalThis.telegramReset?.();
  globalThis.monitoringReset?.();
  globalThis.inodeReset?.();
  globalThis.publicWebReset?.();
  globalThis.localWebReset?.();
  globalThis.journalReset?.();
  globalThis.usersReset?.();
  globalThis.backupsReset?.();
  globalThis.hostBackupsReset?.();
  globalThis.hostRestoreReset?.();
  globalThis.releaseFeedReset?.();
  globalThis.externalAgentUpdateReset?.();
  globalThis.agentFeaturesReset?.();
  globalThis.accessReset?.();
  globalThis.processInventoryReset?.();
  globalThis.containerLogsReset?.();
  globalThis.containerActionReset?.();
  globalThis.containerAlertsReset?.();
  globalThis.filesystemAlertsReset?.();
  globalThis.serviceControlReset?.();
  globalThis.checksReset?.();
  globalThis.mfaSettingsReset?.();
  globalThis.detailedMetricsReset?.();
  globalThis.overviewMetricsReset?.();
  globalThis.monitoringWizardReset?.();
  resetPasswordSettings();
  if (state.timer) clearInterval(state.timer);
  state.timer = null;
  state.token = "";
  browserSSHLanding = null;
  const sshLandingNotice = $("sshLandingNotice");
  if (sshLandingNotice) { sshLandingNotice.hidden = true; sshLandingNotice.textContent = ""; }
  state.user = null;
  state.access = { mode: "all", revision: 0, unrestricted_admin: true };
  state.refreshSeq++;
  state.servers = [];
  state.incidents = [];
  state.jobs = [];
  state.audit = [];
  state.vpn = null;
  state.vpnInventoryTargetId = null;
  state.selectedId = null;
  globalThis.maintenanceReset?.();
  state.view = "overview";
  state.firstLoad = true;
  resetServerFilters();
  state.startTelegram = null;
  state.startTelegramLoading = false;
  state.pendingCommand = "";
  state.pendingServerId = null;
  state.pendingCommandKey = null;
  state.submittingCommandKey = null;
  state.commandSubmitting = false;
  state.vpnTargetId = null;
  state.vpnPending = null;
  state.vpnSubmittingKey = null;
  state.vpnActionJobId = null;
  state.vpnActionJob = null;
  sealedPrepareSeq++;
  pendingSealedExport = null;
  activeSealedExport = null;
  for (const url of sealedDownloadUrls) URL.revokeObjectURL(url);
  sealedDownloadUrls.clear();
  state.history = [];
  $("commandInput").value = "";
  $("confirmCommandText").textContent = "";
  $("agentToken").textContent = "";
  $("serverId").textContent = "";
  $("newServerName").value = "";
  $("copyTokenButton").textContent = "Копировать токен";
  $("jobsList").replaceChildren();
  $("auditList").replaceChildren();
  if ($("confirmCommandDialog").open) $("confirmCommandDialog").close();
  if ($("tokenDialog").open) $("tokenDialog").close();
  if ($("addServerDialog").open) $("addServerDialog").close();
  if ($("vpnActionDialog").open) $("vpnActionDialog").close();
  $("vpnActionJobPanel").hidden = true;
  $("vpnActionJobOutput").textContent = "";
  $("vpnProfileDownload").hidden = true;
  $("vpnProfileShare").hidden = true;
  $("vpnProfileStatus").textContent = "";
  $("vpnExportInstance").value = "";
  $("vpnExportClient").value = "";
  $("vpnExportRoute").value = "split";
  $("vpnExportButton").disabled = false;
  $("vpnRemoveName").value = "";
  $("runCommandButton").disabled = false;
  $("cancelCommandButton").disabled = false;
  $("refreshButton").disabled = false;
  $("appView").hidden = true;
  $("loginView").hidden = false;
  if (revoke && oldToken) {
    fetch(`${oldBase}/api/v1/session`, { method: "DELETE", headers: { Authorization: `Bearer ${oldToken}` }, cache: "no-store", keepalive: true }).catch(() => {});
  }
}
