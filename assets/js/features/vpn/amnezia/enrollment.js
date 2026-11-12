/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

async function amneziaSetupAction(action) {
  if (!amneziaSetupAllowed() || amneziaSetup.busy || !amneziaSetupSameIdentity() ||
      !amneziaSetup.fingerprint || amneziaSetup.changedPin || !$("amneziaSetupTrust").checked ||
      !["enroll-preview", "enroll", "install", "arm"].includes(action)) return;
  const generation = amneziaSetup.generation, token = state.token, base = state.base, origin = location.origin;
  const reviewed = action === "enroll" ? amneziaSetup.enrollment : amneziaSetup.setup;
  if ((action === "enroll" && !reviewed) || (action !== "enroll-preview" && !reviewed)) return;
  if (action === "enroll-preview") {
    amneziaSetup.enrollment = null;
    $("amneziaSetupEnrollment").hidden = true;
    $("amneziaSetupEnrollmentSummary").textContent = "";
    $("amneziaSetupEnrollmentPins").textContent = "";
  }
  amneziaSetup.busy = true;
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
  let payload;
  try {
    payload = { ...await amneziaVpnCredentials({ requireReview: true }),
      target: $("amneziaSetupTarget").value };
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSetupSameIdentity() ||
        amneziaSetup.changedPin || !$("amneziaSetupTrust").checked) return;
    if (action !== "enroll-preview") {
      payload.reviewed = reviewed;
      payload.confirm = action === "arm" ? AMNEZIA_SETUP_CONFIRM[payload.target] : AMNEZIA_SETUP_CONFIRM[action];
    }
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    if (action !== "enroll-preview") amneziaSetupMarkPending(true);
    const result = await amneziaSetupApi(`/api/v1/browser-ssh/vpn-setup/${action}`,
      payload, token, action === "enroll-preview" ? 75000 : 170000);
    if (!amneziaSetupCurrent(generation, token, base, origin)) return;
    if (action === "enroll-preview") {
      if (!amneziaSetupValidEnrollment(result, payload.target, payload.fingerprint)) throw new Error("INVALID_RESPONSE");
      amneziaSetup.enrollment = result;
      $("amneziaSetupEnrollmentSummary").textContent =
        `${result.vpn_protocol === "amneziawg" ? "AmneziaWG" : "WireGuard"} · ${result.server_subnet} · UDP ${result.listen_port} · клиентов: ${result.configured_clients}.`;
      $("amneziaSetupEnrollmentPins").textContent =
        `Контейнер ${result.container_id}\nОбраз ${result.image_id}\nКонфигурация ${result.config_sha256}\nТаблица клиентов ${result.table_sha256}`;
      $("amneziaSetupEnrollment").hidden = false;
    } else {
      if (result?.protocol !== 1 || result.target !== payload.target ||
          result.action !== ({ enroll: "enrolled", install: "installed", arm: "armed" })[action] ||
          !amneziaSetupValidActionIdentity(result)) {
        throw new Error("SETUP_UNCERTAIN");
      }
      amneziaSetupShowStatus(result.setup);
      amneziaSetupMarkPending(false);
    }
  } catch (failure) {
    if (amneziaSetupCurrent(generation, token, base, origin)) {
      if (action !== "enroll-preview") amneziaSetupDiscardReview();
      if (failure.message === "SETUP_CHANGED" || failure.message === "INVALID_INPUT" ||
          failure.message === "AUTH_FAILED" || failure.message === "HOST_KEY_CHANGED") amneziaSetupMarkPending(false);
      showError($("amneziaSetupError"), failure.message === "KEY_READ_FAILED"
        ? "Не удалось прочитать выбранный файл ключа." : amneziaSetupExplain(failure));
    }
  } finally {
    amneziaVpnClearCredentials(payload);
    globalThis.vpnJumpClearSecrets?.();
    payload = null;
    amneziaSetupClearSecrets();
    if (amneziaSetup.generation === generation) amneziaSetup.busy = false;
    amneziaSetupRender();
  }
}

function amneziaSetupConfirm(action) {
  if (amneziaSetup.busy || !amneziaSetupSameIdentity() || !amneziaSetupAllowed() ||
      !amneziaSetup.fingerprint || amneziaSetup.changedPin || !$("amneziaSetupTrust").checked) return;
  const setup = amneziaSetup.setup;
  if (action === "enroll" && !amneziaSetup.enrollment ||
      action === "install" && (!setup?.enrolled || !setup.installer_ready || setup.installed_current) ||
      action === "arm" && (!setup?.can_arm || !setup.installed_current)) return;
  const labels = { enroll: "Подключить существующий контейнер", install: "Установить брокер управления",
    arm: "Включить управление VPN" };
  const host = amneziaSetup.endpoint ? `${amneziaSetup.endpoint.host}:${amneziaSetup.endpoint.port}` :
    location.hostname;
  $("amneziaSetupDialogTitle").textContent = labels[action];
  $("amneziaSetupDialogSummary").textContent = action === "enroll"
    ? `SovaGrid подключит существующий контейнер ${amneziaSetup.enrollment.vpn_protocol} на ${host}. Клиентов: ${amneziaSetup.enrollment.configured_clients}.`
    : action === "install" ? `Установить локальный брокер на ${host}. VPN-контейнер не будет перезапущен.`
      : `Включить брокер для ${setup.target === "awg2" ? "AmneziaWG" : "WireGuard"} на ${host}. Клиентские подключения могут прерваться.`;
  $("amneziaSetupMaintenanceLabel").hidden = action !== "arm";
  $("amneziaSetupMaintenance").checked = false;
  amneziaSetup.pendingAction = action;
  $("amneziaSetupDialog").showModal();
}

function amneziaSourceConfirm(action) {
  const source = amneziaSetup.source;
  if (!amneziaSetupAllowed() || amneziaSetup.busy || !amneziaSourceSameIdentity() ||
      !amneziaSetupSameEndpoint() || amneziaSetup.changedPin || !$("amneziaSetupTrust").checked ||
      !((action === "apply" && source?.change !== "current" && !source?.cleanup_required) ||
        (action === "recover" && source?.cleanup_required))) return;
  const host = `${amneziaSetup.endpoint.host}:${amneziaSetup.endpoint.port}`;
  $("amneziaSetupDialogTitle").textContent = action === "apply"
    ? "Подготовить VPN-код" : "Завершить очистку VPN-кода";
  $("amneziaSetupDialogSummary").textContent = action === "apply"
    ? source.maintenance_required
      ? `Обновить VPN-код на ${host}? Управление VPN и сбор его статуса временно остановятся и затем восстановятся. Сам VPN и его клиенты не перезапускаются. При ошибке SovaGrid вернёт предыдущую версию. Пакет: ${source.candidate_sha256}.`
      : `SovaGrid установит проверенный VPN-код на ${host}. VPN-контейнер и работающие службы не меняются. Пакет: ${source.candidate_sha256}.`
    : `SovaGrid завершит очистку собственных временных файлов или откат незавершённого обновления на ${host}. Управление VPN будет восстановлено в сохранённое состояние.`;
  $("amneziaSetupMaintenanceLabel").hidden = !(action === "apply" && source.maintenance_required);
  $("amneziaSetupMaintenance").checked = false;
  amneziaSetup.pendingAction = `source-${action}`;
  $("amneziaSetupDialog").showModal();
}
