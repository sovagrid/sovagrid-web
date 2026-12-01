/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

// A draft handed to the existing SSH wizard lives only in this page. It never
// carries trust: every hop and the target still need their own host-key review.
globalThis.sovagridConsoleRoute = (() => {
  let context = null;
  const node = (id) => document.getElementById(id);
  const owner = () => globalThis.SovaGridShellProfiles?.owner();
  const current = (value) => context === value && value?.owner === owner() &&
    value.token === state.token && value.base === state.base && serverSetupAllowed() &&
    node("addServerDialog").open && serverSetup.mode === "ssh";

  function consumeCredentials() {
    if (!context?.credentials) return;
    context.credentials.password = context.credentials.passphrase = "";
    context.credentials.file = null;
    context.credentials = null;
  }

  function reset() { consumeCredentials(); context = null; }

  function targetMatches(value) {
    return node("serverSetupHost").value === value.host && node("serverSetupPort").value === value.port &&
      node("serverSetupUsername").value === value.username &&
      (node("serverSetupAuthKey").checked ? "private_key" : "password") === value.method;
  }

  function restoreCredentials() {
    if (!context) return;
    if (!current(context) || !targetMatches(context.target)) { reset(); return; }
    const credentials = context.credentials;
    if (!credentials) return;
    node("serverSetupPassword").value = credentials.password;
    node("serverSetupPassphrase").value = credentials.passphrase;
    if (credentials.file) {
      const transfer = new DataTransfer(); transfer.items.add(credentials.file);
      node("serverSetupPrivateKey").files = transfer.files;
    }
  }

  async function open(snapshot) {
    if (!serverSetupAllowed()) return false;
    const identity = owner(), token = state.token, base = state.base;
    openAddServer();
    if (!identity || identity !== owner() || token !== state.token || base !== state.base) return false;
    const target = { host: snapshot.host, port: String(snapshot.port), username: snapshot.username, method: snapshot.method };
    const draft = { owner: identity, token, base, target, original: snapshot.profile || null,
      credentials: { password: snapshot.password || "", passphrase: snapshot.passphrase || "", file: snapshot.file || null } };
    context = draft;
    node("serverSetupHost").value = target.host; node("serverSetupPort").value = target.port;
    node("serverSetupUsername").value = target.username;
    node("serverSetupAuthKey").checked = target.method === "private_key";
    node("serverSetupAuthPassword").checked = target.method !== "private_key";
    const hops = snapshot.profile?.hops || [];
    if (hops.length === 1) {
      const hop = hops[0];
      node("directSshUseJump").checked = true;
      node("directSshJumpHost").value = hop.host; node("directSshJumpPort").value = String(hop.port);
      node("directSshJumpUsername").value = hop.username;
      node("directSshJumpAuthKey").checked = hop.method === "private_key";
      node("directSshJumpAuthPassword").checked = hop.method !== "private_key";
    } else if (hops.length > 1 && !await globalThis.sovagridSshRoute.restore(hops)) {
      if (current(draft)) serverSetupError("Маршрут не восстановлен. Проверьте поддержку SSH-переходов на Hub.");
      if (context === draft) consumeCredentials();
      return false;
    }
    if (!current(draft)) { if (context === draft) reset(); return false; }
    if (snapshot.generatedRevision !== undefined &&
        !globalThis.sovagridSSHKeygen.copySelection("console", "setup", snapshot.generatedRevision)) {
      reset(); serverSetupError("Ключ в консоли изменился. Выберите его заново."); return false;
    }
    restoreCredentials();
    serverSetupRender();
    return true;
  }

  function serverIdFor(connection) {
    const original = current(context) && globalThis.SovaGridShellProfiles.validate(context.original);
    return original?.id === connection?.id ? original.serverId : null;
  }

  for (const id of ["serverSetupHost", "serverSetupPort", "serverSetupUsername", "serverSetupPassword",
    "serverSetupPassphrase", "serverSetupAuthKey", "serverSetupAuthPassword", "serverSetupPrivateKey"])
    node(id).addEventListener(id === "serverSetupPrivateKey" || id.includes("Auth") ? "change" : "input", consumeCredentials);
  document.addEventListener("visibilitychange", () => { if (document.hidden) reset(); });
  globalThis.addEventListener?.("pagehide", reset);
  return Object.freeze({ open, reset, restoreCredentials, consumeCredentials, serverIdFor });
})();
