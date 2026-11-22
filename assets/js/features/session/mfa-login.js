/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const MFA_CODE_METHODS = ["totp", "recovery_code"];
const MFA_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
let loginAttempt = 0;
let mfaLogin = null;

function resetMfaLogin() {
  if (!mfaLogin) return;
  mfaLogin.controller?.abort();
  mfaLogin = null;
  $("mfaLoginCode").value = "";
  $("mfaLoginSubmit").disabled = false;
  $("mfaLoginMethod").disabled = false;
  clearError($("mfaLoginError"));
  $("mfaLoginView").hidden = true;
  $("primaryLogin").hidden = false;
}

function beginHubLogin() {
  ++loginAttempt;
  resetMfaLogin();
  return loginAttempt;
}

function currentHubLogin(attempt, base = state.base) {
  return attempt === loginAttempt && base === state.base && !state.token;
}

function mfaCodeValid(method, code) {
  if (method === "totp") return /^[0-9]{6}$/.test(code);
  return method === "recovery_code" && /^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{8}){3})$/i.test(code);
}

function renderMfaLoginMethod() {
  const recovery = $("mfaLoginMethod").value === "recovery_code";
  const code = $("mfaLoginCode");
  code.value = "";
  code.autocomplete = recovery ? "off" : "one-time-code";
  code.inputMode = recovery ? "text" : "numeric";
  code.maxLength = recovery ? 35 : 6;
  $("mfaLoginCodeLabel").textContent = recovery ? "Резервный код" : "Код из приложения";
  clearError($("mfaLoginError"));
}

function openMfaLogin(payload, attempt, base, username, landing) {
  const challenge = payload.challenge;
  if (Object.keys(payload).length !== 1 || !challenge || typeof challenge !== "object" ||
      Object.keys(challenge).sort().join(",") !== "expires_at,id,methods" ||
      typeof challenge.id !== "string" || !MFA_ID_PATTERN.test(challenge.id) ||
      !Number.isSafeInteger(challenge.expires_at) || challenge.expires_at <= 0 ||
      !Array.isArray(challenge.methods) || challenge.methods.length !== MFA_CODE_METHODS.length ||
      !MFA_CODE_METHODS.every((method) => challenge.methods.includes(method))) {
    throw new Error("Панель получила неверный запрос двухфакторной проверки.");
  }
  mfaLogin = { attempt, base, username, landing, id: challenge.id, controller: null };
  $("password").value = "";
  $("loginNotice").hidden = true;
  $("primaryLogin").hidden = true;
  $("mfaLoginView").hidden = false;
  $("mfaLoginHub").textContent = new URL(base).host;
  $("mfaLoginMethod").value = "totp";
  renderMfaLoginMethod();
  $("mfaLoginCode").focus?.();
}

async function completeHubLogin(payload, attempt, base, username, landing = null) {
  if (!currentHubLogin(attempt, base)) return false;
  if (Object.hasOwn(payload ?? {}, "challenge")) {
    openMfaLogin(payload, attempt, base, username, landing);
    return true;
  }
  browserSSHLanding = landing;
  try { await enterSession(payload, username); }
  catch (error) { browserSSHLanding = null; throw error; }
  return true;
}

async function submitMfaLogin(event) {
  event.preventDefault();
  const login = mfaLogin;
  if (!login || login.controller || !currentHubLogin(login.attempt, login.base)) return;
  const method = $("mfaLoginMethod").value;
  const code = $("mfaLoginCode").value.trim();
  if (!mfaCodeValid(method, code)) {
    showError($("mfaLoginError"), method === "totp" ? "Введите 6 цифр из приложения." : "Введите один резервный код.");
    return;
  }
  clearError($("mfaLoginError"));
  $("mfaLoginCode").value = "";
  $("mfaLoginSubmit").disabled = true;
  $("mfaLoginMethod").disabled = true;
  login.controller = new AbortController();
  try {
    const session = await request("/api/v1/session/challenge", { method: "POST",
      body: JSON.stringify({ id: login.id, method, code }), signal: login.controller.signal,
      redirect: "error", referrerPolicy: "no-referrer" });
    if (mfaLogin !== login || !currentHubLogin(login.attempt, login.base)) return;
    if (!session || typeof session.token !== "string" || !session.token || Object.hasOwn(session, "challenge")) {
      throw new Error("Центр мониторинга не выдал сеанс.");
    }
    resetMfaLogin();
    await completeHubLogin(session, login.attempt, login.base, login.username, login.landing);
  } catch (failure) {
    if (mfaLogin !== login || !currentHubLogin(login.attempt, login.base)) return;
    const message = failure.status === 429 ? "Слишком много попыток. Подождите и попробуйте снова." :
      failure.status === 401 ? "Проверьте код. Если время входа истекло, вернитесь и начните заново." :
        "Не удалось проверить код. Попробуйте ещё раз.";
    showError($("mfaLoginError"), message);
    $("mfaLoginCode").focus?.();
  } finally {
    if (mfaLogin === login) {
      login.controller = null;
      $("mfaLoginSubmit").disabled = false;
      $("mfaLoginMethod").disabled = false;
    }
  }
}

function cancelMfaLogin() {
  const fromSSH = Boolean(mfaLogin?.landing || $("sshLoginMode").getAttribute?.("aria-selected") === "true");
  beginHubLogin();
  $(fromSSH ? "sshUsername" : "password").focus?.();
}

$("mfaLoginForm")?.addEventListener("submit", (event) => { void submitMfaLogin(event); });
$("mfaLoginMethod")?.addEventListener("change", renderMfaLoginMethod);
$("mfaLoginCancel")?.addEventListener("click", cancelMfaLogin);
$("hubUrl")?.addEventListener("input", beginHubLogin);
globalThis.addEventListener?.("pagehide", beginHubLogin);
