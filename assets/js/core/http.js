/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const number = (value) => value === null || value === undefined || value === "" ? null : Number.isFinite(Number(value)) ? Number(value) : null;
const clamp = (value) => Math.min(100, Math.max(0, number(value) ?? 0));

function apiBase(raw) {
  const url = new URL(raw);
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(loopback && url.protocol === "http:")) {
    throw new Error("Для удалённого центра мониторинга нужен HTTPS.");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("Укажите адрес без логина, пароля и параметров.");
  }
  return url.origin + url.pathname.replace(/\/$/, "");
}

function isLoopback(url) {
  return ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
}

function preferredHub(saved, current) {
  if (!["http:", "https:"].includes(current.protocol)) return saved || "";
  if (!saved) return current.origin;
  try {
    if (isLoopback(current) && isLoopback(new URL(saved))) return current.origin;
  } catch { return current.origin; }
  return saved;
}

async function request(path, options = {}) {
  const base = state.base, token = state.token;
  const { timeoutMs = 12000, signal: externalSignal, ...fetchOptions } = options;
  const headers = { Accept: "application/json", ...options.headers };
  if (options.body) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (externalSignal?.aborted) controller.abort();
  else externalSignal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${base}${path}`, { ...fetchOptions, headers, signal: controller.signal, cache: "no-store" });
    let payload = {};
    const raw = await response.text();
    if (raw) {
      try { payload = JSON.parse(raw); } catch { throw new Error("Центр мониторинга вернул неверный ответ."); }
    }
    if (!response.ok) {
      // A refresh can see the old session revoked while the password-change
      // response is still in flight. Let that response show the re-login note.
      if (response.status === 401 && token && state.token === token && state.base === base &&
          (!state.passwordChanging || ["/api/v1/admin/password", "/api/v1/session/password"].includes(path)) &&
          (!globalThis.mfaSettingsRevoking?.() || path.startsWith("/api/v1/session/mfa/"))) logout(false);
      const failure = new Error(payload.error || payload.message || `Ошибка HTTP ${response.status}`);
      failure.status = response.status;
      throw failure;
    }
    return payload;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("Центр мониторинга не ответил вовремя.");
    throw error;
  } finally { clearTimeout(timer); externalSignal?.removeEventListener("abort", abort); }
}

function showError(element, message) { element.textContent = message; element.hidden = false; }
function clearError(element) { element.textContent = ""; element.hidden = true; }
