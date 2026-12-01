/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

// Only connection addresses are remembered. Authentication material and PTY
// content never enter this store.
globalThis.SovaGridShellProfiles = (() => {
  const limit = 20;

  function owner() {
    const identity = state.user?.id || state.user?.username;
    return state.token && identity ? `${location.origin}:${encodeURIComponent(identity)}` : null;
  }

  function key(route) {
    const identity = owner();
    // Older clients ignore unknown fields. Keep routes out of their direct
    // profile namespace so a rollback cannot silently skip the SSH hops.
    return identity ? `sovagrid.ssh.${route ? "routes" : "profiles"}:${identity}` : null;
  }

  function endpoint(value) {
    if (!value || typeof value !== "object" || typeof value.username !== "string" || !serverSetupUsernamePattern.test(value.username) ||
        !["password", "private_key"].includes(value.method)) return null;
    try {
      const target = serverSetupSshAddress(value.host, String(value.port));
      return { ...target, username: value.username, method: value.method };
    } catch { return null; }
  }

  function profile(value) {
    const target = endpoint(value);
    if (!target || value.hops !== undefined && (!Array.isArray(value.hops) || value.hops.length > 16)) return null;
    const hops = (value.hops || []).map(endpoint);
    if (hops.some((hop) => !hop)) return null;
    const identity = [target.host, target.port, target.username];
    if (hops.length) identity.push(hops.map(({ host, port, username }) => [host, port, username]));
    return { id: JSON.stringify(identity), ...target, ...(hops.length ? { hops } : {}),
      serverId: typeof value.serverId === "string" && value.serverId.length <= 64 ? value.serverId : null };
  }

  function readNamespace(route) {
    const name = key(route);
    if (!name) return [];
    try {
      const values = JSON.parse(localStorage.getItem(name) || "[]");
      if (!Array.isArray(values)) return [];
      const seen = new Set();
      return values.slice(0, limit).map(profile).filter((value) => {
        if (!value || Boolean(value.hops?.length) !== route || seen.has(value.id)) return false;
        seen.add(value.id);
        return true;
      });
    } catch { return []; }
  }

  function read() { return [...readNamespace(false), ...readNamespace(true)]; }

  function save(connection) {
    const value = profile(connection);
    const route = Boolean(value?.hops?.length), name = key(route);
    if (!name || !value) return;
    const values = [value, ...readNamespace(route).filter((item) => item.id !== value.id)].slice(0, limit);
    try { localStorage.setItem(name, JSON.stringify(values)); }
    catch { /* The current SSH connection also works without browser storage. */ }
  }

  return Object.freeze({ owner, read, save, validate: profile,
    forServer: (id) => read().find((item) => item.serverId === String(id)) || null });
})();
