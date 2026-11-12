/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

// Connect puts only its local one-use broker port in the fragment. Remove it
// before any asynchronous work; the actual SSH grant never enters a URL.
function takeSSHBootstrapPort() {
  const prefix = "#sg-bootstrap=";
  if (!location.hash?.startsWith(prefix)) return null;
  const raw = location.hash.slice(prefix.length);
  globalThis.history?.replaceState?.(globalThis.history.state, "", location.pathname + location.search);
  if (location.protocol !== "http:" || location.hostname !== "127.0.0.1" ||
      !/^[1-9][0-9]{0,4}$/.test(raw)) return null;
  const port = Number(raw);
  return port <= 65535 ? port : null;
}
const sshBootstrapPort = takeSSHBootstrapPort();
let browserSSHLanding = null;

const $ = (id) => document.getElementById(id);
const VPN_HUB_HOST = "@hub-host";
const SOVAGRID_MIN_PYTHON = "3.10";
const SOVAGRID_MIN_SYSTEMD = "247";
const state = { base: "", token: "", servers: [], incidents: [], jobs: [], audit: [], vpn: null, vpnInventoryTargetId: null, selectedId: null, view: "overview", firstLoad: true, startTelegram: null, startTelegramLoading: false, pendingCommand: "", pendingServerId: null, pendingCommandKey: null, submittingCommandKey: null, commandSubmitting: false, vpnTargetId: null, vpnPending: null, vpnSubmittingKey: null, vpnActionJobId: null, vpnActionJob: null, timer: null, refreshSeq: 0, passwordChangeSeq: 0, passwordChanging: false, history: [], chartField: "cpu_percent" };
state.user = null;
// No logged-in user is the trusted local test/CLI case. A real new session
// starts with unknown access and stays read-only until /session/access loads.
state.access = { mode: "all", revision: 0, unrestricted_admin: true };
const GLOBAL_ADMIN_VIEWS = new Set(["start", "telegram"]);
const SERVER_ADMIN_VIEWS = new Set(["commands", "journal", "files"]);
const ADMIN_AUDIT_VIEWS = new Set(["audit"]);
const ROLE_RANK = { viewer: 1, operator: 2, admin: 3 };
function hubSessionAccess(payload) {
  const access = payload?.access;
  if (!access || !["all", "selected"].includes(access.mode) ||
      !Number.isSafeInteger(access.revision) || access.revision < 0 ||
      typeof access.unrestricted_admin !== "boolean" ||
      (access.mode === "selected" && access.unrestricted_admin)) {
    throw new Error("Центр мониторинга вернул неверные права доступа к серверам.");
  }
  return { mode: access.mode, revision: access.revision,
    unrestricted_admin: access.unrestricted_admin };
}
async function hubLoadSessionAccess(user) {
  if (user.legacy) return { mode: "all", revision: 0, unrestricted_admin: true };
  try { return hubSessionAccess(await request("/api/v1/session/access")); }
  catch (error) {
    // Earlier Hub versions route unknown GETs through the admin gate. They
    // return 403 to viewers/operators and 404 to administrators.
    const oldRoleGate = error.status === 403 && error.message === "Insufficient role" &&
      ["viewer", "operator"].includes(user.role);
    if (error.status === 404 || oldRoleGate) return { mode: "all", revision: 0,
      unrestricted_admin: user.role === "admin" };
    throw error;
  }
}
function hubCanGlobalAdmin() {
  return !state.user || (state.user.role === "admin" && state.access?.unrestricted_admin === true);
}
function hubCanAudit() { return !state.user || (state.user.role === "admin" && Boolean(state.access)); }
function hubServerRole(server = selectedServer()) {
  if (!state.user) return "admin";
  if (!state.access) return null;
  if (!server) return null;
  const reported = server.access_role;
  if (Object.hasOwn(ROLE_RANK, reported)) {
    return ROLE_RANK[reported] <= ROLE_RANK[state.user.role] ? reported : state.user.role;
  }
  // Old Hub summaries have no access_role and always use the global role.
  return state.access?.mode === "all" ? state.user.role : null;
}
function hubCanAdmin(server = selectedServer()) { return hubServerRole(server) === "admin"; }
function hubCanAcknowledge(server = selectedServer()) { return ROLE_RANK[hubServerRole(server)] >= ROLE_RANK.operator; }
globalThis.hubCanAdmin = hubCanAdmin;
globalThis.hubCanAcknowledge = hubCanAcknowledge;
globalThis.hubCanGlobalAdmin = hubCanGlobalAdmin;

function hubSessionUser(payload, legacyUsername = "admin") {
  // Earlier Hub versions have one administrator and omit identity entirely.
  if (!Object.hasOwn(payload, "user")) return { id: null, username: legacyUsername, role: "admin", legacy: true };
  const user = payload.user;
  if (!user || typeof user.id !== "string" || !user.id || user.id.length > 64 ||
      typeof user.username !== "string" || !user.username || [...user.username].length > 80 ||
      !["viewer", "operator", "admin"].includes(user.role) || user.enabled !== true) {
    throw new Error("Центр мониторинга вернул неверные права доступа.");
  }
  return { id: user.id, username: user.username, role: user.role, legacy: false };
}

function applyHubPermissions() {
  const admin = hubCanAdmin(), globalAdmin = hubCanGlobalAdmin();
  if (!globalAdmin) globalThis.vpnJumpReset?.();
  for (const element of document.querySelectorAll("[data-admin-only], [data-command]")) element.hidden = !admin;
  for (const element of document.querySelectorAll("[data-vpn-admin-only]")) element.hidden = !vpnTarget() || !hubCanAdmin(vpnTarget());
  for (const element of document.querySelectorAll("[data-global-admin-only]")) element.hidden = !globalAdmin;
  for (const button of document.querySelectorAll("[data-view]")) {
    if (SERVER_ADMIN_VIEWS.has(button.dataset.view)) button.hidden = !admin;
    if (GLOBAL_ADMIN_VIEWS.has(button.dataset.view)) button.hidden = !globalAdmin;
    if (ADMIN_AUDIT_VIEWS.has(button.dataset.view)) button.hidden = !hubCanAudit();
  }
  if ((!admin && SERVER_ADMIN_VIEWS.has(state.view)) ||
      (!globalAdmin && GLOBAL_ADMIN_VIEWS.has(state.view)) ||
      (!hubCanAudit() && ADMIN_AUDIT_VIEWS.has(state.view))) state.view = "overview";
  const label = $("sessionIdentity");
  if (label) {
    const roles = { viewer: "Наблюдатель", operator: "Оператор", admin: "Администратор" };
    label.textContent = state.user ? `${state.user.username} · ${roles[state.user.role]}` : "";
  }
  const notice = $("accessNotice");
  if (notice) {
    notice.hidden = globalAdmin;
    notice.textContent = state.access?.mode === "selected"
      ? `Доступ ограничен выбранными серверами. Для этого сервера: ${hubServerRole() === "admin" ? "управление" : hubServerRole() === "operator" ? "мониторинг и подтверждение событий" : "просмотр"}.`
      : state.user?.role === "operator"
        ? "Режим оператора: мониторинг и подтверждение событий. Управление сервером доступно администратору."
        : "Режим наблюдателя: мониторинг и события. Изменения доступны оператору или администратору.";
  }
  globalThis.containerLogsAccessChanged?.();
  globalThis.containerActionAccessChanged?.();
  globalThis.publicWebAccessChanged?.();
  globalThis.localWebAccessChanged?.();
  globalThis.releaseFeedAccessChanged?.();
  globalThis.externalAgentUpdateAccessChanged?.();
  globalThis.sovagridDirectSSH?.accessChanged?.();
  globalThis.agentFeaturesAccessChanged?.();
}
