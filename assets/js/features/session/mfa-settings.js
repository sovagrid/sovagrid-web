/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const mfaSettings = { status: null, operation: null, loading: false, revision: 0 };
const MFA_SETTINGS_ROUTE = "/api/v1/session/mfa";
const MFA_SETTINGS_ACTIONS = {
  setup: "Подключить приложение-аутентификатор",
  "recovery-codes": "Выпустить новые резервные коды",
  disable: "Отключить двухфакторную защиту",
};

function mfaSettingsRevoking() {
  return mfaSettings.operation?.revoking === true;
}

function mfaSettingsCurrent(operation) {
  return mfaSettings.operation === operation && operation.token === state.token && operation.base === state.base;
}

function mfaSettingsClearOperation() {
  mfaSettings.operation = null;
  for (const id of ["mfaSettingsPassword", "mfaSettingsProofCode", "mfaSettingsNewCode", "mfaSettingsSecret"]) {
    $(id).value = "";
  }
  $("mfaSettingsQr").removeAttribute?.("src");
  $("mfaSettingsQr").hidden = true;
  clearError($("mfaSettingsError"));
}

function mfaSettingsReset() {
  mfaSettings.revision++;
  mfaSettings.status = null;
  mfaSettings.loading = false;
  mfaSettingsClearOperation();
  $("mfaSettingsPanel").hidden = true;
  for (const id of ["mfaSettingsDialog", "mfaRecoveryDialog"]) {
    if ($(id).open) $(id).close();
  }
  $("mfaRecoveryList").value = "";
}

async function mfaSettingsRefresh() {
  if (!state.token || state.user?.legacy || mfaSettings.loading || mfaSettingsRevoking()) return;
  const token = state.token, base = state.base, revision = mfaSettings.revision;
  const current = () => token === state.token && base === state.base && revision === mfaSettings.revision;
  mfaSettings.loading = true;
  try {
    const status = await request(MFA_SETTINGS_ROUTE, { redirect: "error", referrerPolicy: "no-referrer" });
    if (!current()) return;
    if (typeof status.enabled !== "boolean" || typeof status.setup_available !== "boolean" ||
        !Number.isSafeInteger(status.recovery_codes_remaining) || status.recovery_codes_remaining < 0 ||
        status.recovery_codes_remaining > 10) throw new Error("INVALID_RESPONSE");
    mfaSettings.status = status;
    $("mfaSettingsPanel").hidden = false;
    $("mfaSettingsStatus").textContent = status.enabled ? "Включена" : "Выключена";
    $("mfaSettingsRecoveryCount").hidden = !status.enabled;
    $("mfaSettingsRecoveryCount").textContent = `Резервных кодов осталось: ${status.recovery_codes_remaining}.`;
    $("mfaSettingsUnavailable").hidden = status.setup_available;
    $("mfaSettingsStart").disabled = !status.setup_available;
    $("mfaSettingsStart").textContent = status.enabled ? "Заменить приложение" : "Подключить приложение";
    for (const id of ["mfaSettingsRegenerate", "mfaSettingsDisable"]) {
      $(id).hidden = !status.enabled;
      $(id).disabled = !status.setup_available;
    }
  } catch (error) {
    if (!current()) return;
    mfaSettings.status = null;
    $("mfaSettingsPanel").hidden = error.status === 404;
    $("mfaSettingsStatus").textContent = "Статус недоступен";
    $("mfaSettingsUnavailable").hidden = true;
    $("mfaSettingsStart").disabled = true;
    $("mfaSettingsRegenerate").hidden = true;
    $("mfaSettingsDisable").hidden = true;
    $("mfaSettingsRecoveryCount").hidden = true;
  } finally {
    if (current()) mfaSettings.loading = false;
  }
}

function mfaSettingsProofMethod() {
  const recovery = $("mfaSettingsProofMethod").value === "recovery_code";
  const input = $("mfaSettingsProofCode");
  input.value = "";
  input.inputMode = recovery ? "text" : "numeric";
  input.maxLength = recovery ? 35 : 6;
  input.autocomplete = recovery ? "off" : "one-time-code";
}

function mfaSettingsOpen(action) {
  if (!state.token || !mfaSettings.status?.setup_available || mfaSettings.operation ||
      (!mfaSettings.status.enabled && action !== "setup")) return;
  if (globalThis.filesHasUnsavedChanges?.()) {
    setView("files");
    globalThis.filesWarnUnsavedChanges?.();
    return;
  }
  const existing = mfaSettings.status.enabled;
  mfaSettings.operation = { action, existing, token: state.token, base: state.base, busy: false, revoking: false };
  $("mfaSettingsTitle").textContent = existing && action === "setup" ? "Заменить приложение-аутентификатор" :
    MFA_SETTINGS_ACTIONS[action];
  $("mfaSettingsProof").hidden = false;
  $("mfaSettingsConfirm").hidden = true;
  $("mfaSettingsOldFactor").hidden = !existing;
  $("mfaSettingsProofCode").required = existing;
  $("mfaSettingsProofMethod").value = "totp";
  mfaSettingsProofMethod();
  $("mfaSettingsProofButton").textContent = action === "setup" ? "Продолжить" : "Подтвердить изменение";
  mfaSettingsSetBusy(false);
  $("mfaSettingsDialog").showModal();
  $("mfaSettingsPassword").focus?.();
}

function mfaSettingsSetBusy(busy) {
  if (mfaSettings.operation) mfaSettings.operation.busy = busy;
  for (const id of ["mfaSettingsProofButton", "mfaSettingsConfirmButton", "mfaSettingsCancel",
    "mfaSettingsPassword", "mfaSettingsProofMethod", "mfaSettingsProofCode", "mfaSettingsNewCode"]) $(id).disabled = busy;
}

function mfaSettingsShowSetup(setup) {
  if (!setup || typeof setup.id !== "string" || !MFA_ID_PATTERN.test(setup.id) ||
      !Number.isSafeInteger(setup.expires_at) || setup.expires_at <= 0 ||
      typeof setup.secret !== "string" || !/^[A-Z2-7]{32,64}$/.test(setup.secret) ||
      typeof setup.provisioning_uri !== "string" || setup.provisioning_uri.length > 1024) throw new Error("INVALID_RESPONSE");
  const uri = new URL(setup.provisioning_uri);
  if (uri.protocol !== "otpauth:" || uri.hostname !== "totp" || !uri.pathname ||
      uri.username || uri.password || uri.port || uri.hash ||
      uri.searchParams.getAll("secret").length !== 1 || uri.searchParams.get("secret") !== setup.secret) {
    throw new Error("INVALID_RESPONSE");
  }
  mfaSettings.operation.setupId = setup.id;
  $("mfaSettingsProof").hidden = true;
  $("mfaSettingsConfirm").hidden = false;
  $("mfaSettingsSecret").value = setup.secret;
  if (typeof qrcode === "function") {
    try {
      const qr = qrcode(0, "M");
      qr.addData(uri.href);
      qr.make();
      $("mfaSettingsQr").src = qr.createDataURL(4, 16);
      $("mfaSettingsQr").hidden = false;
    } catch { $("mfaSettingsQr").hidden = true; }
  }
  $("mfaSettingsNewCode").focus?.();
}

function mfaSettingsFinish(action, result) {
  const codes = result?.recovery_codes;
  if (result?.sessions_revoked !== true || (action === "disable" ? result.enabled !== false :
      !Array.isArray(codes) || codes.length !== 10 || new Set(codes).size !== codes.length ||
      codes.some((code) => typeof code !== "string" || !mfaCodeValid("recovery_code", code)))) {
    throw new Error("INVALID_RESPONSE");
  }
  logout(false);
  $("loginNotice").textContent = "Настройки двухфакторной защиты изменились. Войдите в Hub заново.";
  $("loginNotice").hidden = false;
  if (action !== "disable") {
    $("mfaRecoveryList").value = codes.join("\n");
    $("mfaRecoveryCopy").textContent = "Скопировать коды";
    $("mfaRecoveryDialog").showModal();
  }
}

async function mfaSettingsSubmit(path, body, revoking) {
  const operation = mfaSettings.operation;
  if (!operation || operation.busy || !mfaSettingsCurrent(operation)) return;
  clearError($("mfaSettingsError"));
  mfaSettingsSetBusy(true);
  operation.revoking = revoking;
  try {
    const result = await request(`${MFA_SETTINGS_ROUTE}/${path}`, {
      method: "POST", body: JSON.stringify(body), redirect: "error", referrerPolicy: "no-referrer",
    });
    if (!mfaSettingsCurrent(operation)) return;
    if (revoking) mfaSettingsFinish(operation.action, result);
    else mfaSettingsShowSetup(result.setup);
  } catch (error) {
    if (!mfaSettingsCurrent(operation)) return;
    const message = error.status === 403 ? "Проверьте пароль или код. Если настройка истекла, начните заново." :
      error.status === 429 ? "Слишком много попыток. Подождите и попробуйте снова." :
      error.status === 503 ? "Этот Hub пока не может изменить настройки двухфакторной защиты." :
        "Ответ Hub не подтверждён. Обновите настройки перед повтором.";
    showError($("mfaSettingsError"), message);
  } finally {
    if (mfaSettingsCurrent(operation)) {
      operation.revoking = false;
      mfaSettingsSetBusy(false);
    }
  }
}

function mfaSettingsSubmitProof(event) {
  event.preventDefault();
  const operation = mfaSettings.operation;
  if (!operation || operation.busy) return;
  const password = $("mfaSettingsPassword").value;
  const method = $("mfaSettingsProofMethod").value;
  const code = $("mfaSettingsProofCode").value.trim();
  if (!password || (operation.existing && !mfaCodeValid(method, code))) {
    showError($("mfaSettingsError"), "Введите пароль и запрошенный код.");
    return;
  }
  $("mfaSettingsPassword").value = "";
  $("mfaSettingsProofCode").value = "";
  void mfaSettingsSubmit(operation.action, { password, ...(operation.existing ? { method, code } : {}) },
    operation.action !== "setup");
}

function mfaSettingsConfirmSetup(event) {
  event.preventDefault();
  const operation = mfaSettings.operation;
  if (!operation?.setupId || operation.busy) return;
  const code = $("mfaSettingsNewCode").value.trim();
  if (!mfaCodeValid("totp", code)) {
    showError($("mfaSettingsError"), "Введите 6 цифр из подключаемого приложения.");
    return;
  }
  $("mfaSettingsNewCode").value = "";
  void mfaSettingsSubmit("confirm", { id: operation.setupId, code }, true);
}

$("mfaSettingsStart")?.addEventListener("click", () => mfaSettingsOpen("setup"));
$("mfaSettingsRegenerate")?.addEventListener("click", () => mfaSettingsOpen("recovery-codes"));
$("mfaSettingsDisable")?.addEventListener("click", () => mfaSettingsOpen("disable"));
$("mfaSettingsProof")?.addEventListener("submit", mfaSettingsSubmitProof);
$("mfaSettingsConfirm")?.addEventListener("submit", mfaSettingsConfirmSetup);
$("mfaSettingsProofMethod")?.addEventListener("change", mfaSettingsProofMethod);
$("mfaSettingsCancel")?.addEventListener("click", () => $("mfaSettingsDialog").close());
$("mfaSettingsDialog")?.addEventListener("cancel", (event) => {
  if (mfaSettings.operation?.busy) event.preventDefault();
});
$("mfaSettingsDialog")?.addEventListener("close", () => {
  if (!$("mfaSettingsDialog").open) mfaSettingsClearOperation();
});
$("mfaRecoveryClose")?.addEventListener("click", () => $("mfaRecoveryDialog").close());
$("mfaRecoveryDialog")?.addEventListener("close", () => { $("mfaRecoveryList").value = ""; });
$("mfaRecoveryCopy")?.addEventListener("click", async () => {
  const dialog = $("mfaRecoveryDialog"), list = $("mfaRecoveryList"), copy = $("mfaRecoveryCopy");
  try {
    await navigator.clipboard.writeText(list.value);
    if (dialog.open) copy.textContent = "Коды скопированы";
  } catch {
    if (dialog.open) list.select();
  }
});
globalThis.addEventListener?.("pagehide", mfaSettingsReset);
