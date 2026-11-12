/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function amneziaSourceValid(result) {
  const endpoint = amneziaSetup.endpoint;
  const hashes = ["source_manifest_sha256", "candidate_sha256", "installed_sha256", "state_sha256"];
  return !!endpoint && result?.protocol === 1 && result.scope === "entered_target" &&
    result.host === endpoint.host && result.port === endpoint.port &&
    result.host_key_fingerprint === amneziaSetup.fingerprint && amneziaVpnRouteValid(result) &&
    hashes.every((key) => typeof result[key] === "string" && /^[0-9a-f]{64}$/.test(result[key]) &&
      result.expected?.[key] === result[key]) &&
    Object.keys(result.expected ?? {}).length === hashes.length &&
    ["install", "update", "current"].includes(result.change) &&
    result.temporary_writes === true && result.activation_writes === false &&
    typeof result.cleanup_required === "boolean" &&
    (!Object.hasOwn(result, "maintenance_required") ||
      result.maintenance_required === true && result.change === "update");
}

async function amneziaSourcePreview() {
  if (!amneziaSetupAllowed() || amneziaSetup.busy || !amneziaSetupRemote() ||
      !amneziaSetup.fingerprint || amneziaSetup.changedPin ||
      !$("amneziaSetupTrust").checked || !amneziaSetupSameEndpoint()) return;
  const identity = amneziaSetupIdentity();
  const endpoint = amneziaSetup.endpoint;
  const generation = amneziaSetup.generation, token = state.token, base = state.base, origin = location.origin;
  amneziaSetup.busy = true;
  amneziaSetupDiscardSource();
  amneziaSetupDiscardReview();
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
  let login;
  try {
    login = await amneziaVpnCredentials();
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSetupSameEndpoint() ||
        Object.keys(identity).some((key) => amneziaSetupIdentity()[key] !== identity[key]) ||
        amneziaSetup.changedPin || !$("amneziaSetupTrust").checked) return;
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    const status = await amneziaSetupApi("/api/v1/browser-ssh/target-status",
      amneziaVpnStatusPayload(login), token, 30000);
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSetupSameEndpoint()) return;
    if (!amneziaVpnStatusValid(status, endpoint, identity.fingerprint)) throw new Error("TARGET_NOT_READY");
    const result = await amneziaSetupApi("/api/v1/browser-ssh/vpn-source/preview", login, token, 720000);
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSetupSameEndpoint() ||
        Object.keys(identity).some((key) => amneziaSetupIdentity()[key] !== identity[key])) return;
    if (!amneziaSourceValid(result)) throw new Error("INVALID_RESPONSE");
    amneziaSetupSavePin(identity.fingerprint);
    amneziaSetupMarkPending(false);
    amneziaSetup.source = result;
    amneziaSetup.sourceIdentity = identity;
    $("amneziaSourceSummary").textContent = result.cleanup_required
      ? "После предыдущей операции остались собственные временные файлы SovaGrid. Завершите очистку и проверьте пакет снова."
      : result.change === "current" ? "Совместимый VPN-код уже готов на сервере."
        : result.change === "install" ? "VPN-код отсутствует. Можно подготовить его на этом сервере."
          : result.maintenance_required
            ? "Найден более старый VPN-код. Для обновления SovaGrid временно остановит управление VPN и сбор его статуса, затем восстановит их. VPN-интерфейс и контейнер продолжат работать; клиентские данные сохранятся."
            : "Найден более старый VPN-код. Можно установить проверенное обновление.";
    $("amneziaSourceDigest").textContent = result.candidate_sha256;
    $("amneziaSourceNotice").textContent = "";
  } catch (failure) {
    if (amneziaVpnHostKeyChanged(failure, $("amneziaSetupError"))) return;
    if (amneziaSetupCurrent(generation, token, base, origin)) {
      if (["STAGE_CLEANUP_REQUIRED", "RECOVERY_REQUIRED"].includes(failure.message) &&
          amneziaSetupSameEndpoint() && !amneziaSetup.changedPin && $("amneziaSetupTrust").checked) {
        amneziaSetup.source = { change: "current", cleanup_required: true, recovery_only: true };
        amneziaSetup.sourceIdentity = identity;
        $("amneziaSourceSummary").textContent =
          "Осталась собственная временная подготовка SovaGrid. Завершите очистку и проверьте пакет заново.";
        $("amneziaSourceDigest").textContent = "Отпечаток доступен после очистки.";
      }
      showError($("amneziaSetupError"), failure.message === "KEY_READ_FAILED"
        ? "Не удалось прочитать выбранный файл ключа." : amneziaSetupExplain(failure));
    }
  } finally {
    amneziaVpnClearCredentials(login);
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    if (amneziaSetup.generation === generation) amneziaSetup.busy = false;
    amneziaSetupRender();
  }
}

async function amneziaSourceAction(action, { maintenanceConfirmed = false } = {}) {
  const source = amneziaSetup.source;
  if (!amneziaSetupAllowed() || amneziaSetup.busy || !amneziaSetupRemote() || !source ||
      !amneziaSourceSameIdentity() || !amneziaSetupSameEndpoint() ||
      amneziaSetup.changedPin || !$("amneziaSetupTrust").checked ||
      !((action === "apply" && source.change !== "current" && !source.cleanup_required) ||
        (action === "recover" && source.cleanup_required))) return;
  if (action === "apply" && source.maintenance_required && !maintenanceConfirmed) return;
  const generation = amneziaSetup.generation, token = state.token, base = state.base, origin = location.origin;
  amneziaSetup.busy = true;
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
  let login;
  try {
    login = await amneziaVpnCredentials();
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSourceSameIdentity() ||
        amneziaSetup.changedPin || !$("amneziaSetupTrust").checked) return;
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    amneziaSetupMarkPending(true);
    const operation = amneziaVpnOperationPayload(login,
      action === "apply" ? { expected: source.expected,
        ...(source.maintenance_required && maintenanceConfirmed ? { maintenance: true } : {}) } : {});
    amneziaVpnClearCredentials(login);
    const result = await amneziaSetupApi(`/api/v1/browser-ssh/vpn-source/${action}`,
      operation, token, 720000);
    if (!amneziaSetupCurrent(generation, token, base, origin) || !amneziaSourceSameIdentity()) return;
    if (result?.protocol !== 1 || result.scope !== "entered_target" ||
        result.host !== amneziaSetup.endpoint.host || result.port !== amneziaSetup.endpoint.port ||
        result.host_key_fingerprint !== amneziaSetup.fingerprint || !amneziaVpnRouteValid(result) ||
        (action === "apply" && (result.installed !== true || typeof result.changed !== "boolean" ||
          typeof result.cleanup_required !== "boolean" || result.cleanup_required ||
          result.source_manifest_sha256 !== source.source_manifest_sha256 ||
          result.candidate_sha256 !== source.candidate_sha256)) ||
        (action === "recover" && typeof result.recovered !== "boolean")) {
      throw new Error("SETUP_UNCERTAIN");
    }
    amneziaSetupMarkPending(false);
    amneziaSetupDiscardSource();
    amneziaSetupDiscardReview();
    $("amneziaSourceNotice").textContent = action === "apply"
      ? "VPN-код подготовлен. Теперь покажите состояние Amnezia и продолжите настройку брокера."
      : "Очистка завершена. Проверьте VPN-код снова перед следующим действием.";
  } catch (failure) {
    if (amneziaVpnHostKeyChanged(failure, $("amneziaSetupError"))) return;
    if (amneziaSetupCurrent(generation, token, base, origin)) {
      amneziaSetupDiscardSource();
      if (["INVALID_INPUT", "AUTH_FAILED", "HOST_KEY_CHANGED", "STALE_REVISION",
           "STALE_PREVIEW", "SOURCE_CHANGED", "STATE_CONFLICT", "OWNERSHIP_CONFLICT",
           "CONTROL_ACTIVE", "ROOT_REQUIRED"].includes(failure.message))
        amneziaSetupMarkPending(false);
      showError($("amneziaSetupError"), failure.message === "KEY_READ_FAILED"
        ? "Не удалось прочитать выбранный файл ключа." : amneziaSetupExplain(failure));
    }
  } finally {
    amneziaVpnClearCredentials(login);
    amneziaSetupClearSecrets();
    globalThis.vpnJumpClearSecrets?.();
    if (amneziaSetup.generation === generation) amneziaSetup.busy = false;
    amneziaSetupRender();
  }
}
