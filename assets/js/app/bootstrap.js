/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

$("logoutButton").addEventListener("click", () => {
  if (globalThis.filesHasUnsavedChanges?.()) {
    setView("files");
    globalThis.filesWarnUnsavedChanges?.();
    return;
  }
  logout();
});
$("navToggle")?.addEventListener("click", () => {
  setNavigationExpanded($("navToggle").getAttribute("aria-expanded") !== "true");
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || $("navToggle")?.getAttribute?.("aria-expanded") !== "true") return;
  setNavigationExpanded(false);
  $("navToggle")?.focus?.();
});
bindServerFilters();
bindServerPicker();
$("refreshButton").addEventListener("click", refresh);
function openSshConnection() {
  setView("commands");
  globalThis.sovagridShellConsole?.newConnection();
}
$("addServerButton").addEventListener("click", openSshConnection);
$("emptyAddButton").addEventListener("click", openAddServer);
$("monitoringAddServerButton").addEventListener("click", openAddServer);
document.querySelectorAll("[data-start-action]").forEach((button) => button.addEventListener("click", () => {
  if (button.dataset.startAction === "add") openSshConnection();
  else setView(button.dataset.startAction);
}));
$("cancelAddButton").addEventListener("click", () => $("addServerDialog").close());
$("addServerDialog").addEventListener("close", serverSetupReset);
$("serverSetupSshTab").addEventListener("click", () => serverSetupMode("ssh"));
$("serverSetupAgentTab").addEventListener("click", () => serverSetupMode("agent"));
$("serverSetupHost").addEventListener("input", serverSetupInvalidate);
$("serverSetupPort").addEventListener("input", serverSetupInvalidate);
$("serverSetupInspect").addEventListener("click", () => { void serverSetupInspect(); });
$("serverSetupTrust").addEventListener("change", serverSetupRender);
$("serverSetupReplaceKey").addEventListener("click", () => {
  if (!serverSetup.reviewed || !serverSetup.changedPin || !globalThis.confirm?.(
    "Вы независимо сверили новый SSH-отпечаток этого сервера? Старый закреплённый ключ будет заменён только после успешной проверки.")) return;
  serverSetup.changedPin = false;
  $("serverSetupTrust").checked = false;
  serverSetupClearError();
  serverSetupRender();
});
$("serverSetupUsername").addEventListener("input", () => serverSetupCredentialsChanged());
$("serverSetupAuthPassword").addEventListener("change", () => serverSetupCredentialsChanged(true));
$("serverSetupAuthKey").addEventListener("change", () => serverSetupCredentialsChanged(true));
$("serverSetupPassword").addEventListener("input", () => serverSetupCredentialsChanged());
$("serverSetupPrivateKey").addEventListener("change", () => serverSetupCredentialsChanged());
$("serverSetupPassphrase").addEventListener("input", () => serverSetupCredentialsChanged());
$("serverSetupStatusForm").addEventListener("submit", (event) => {
  if (globalThis.agentFeaturesActive?.()) { event.preventDefault(); void globalThis.agentFeaturesRead?.(); }
  else void serverSetupStatus(event);
});
$("serverSetupRecoverySelect").addEventListener("change", serverSetupSelectRecovery);
$("serverSetupReloadJobs").addEventListener("click", () => { void serverSetupLoadJobs(); });
$("serverSetupPrepareButton").addEventListener("click", () => { void serverSetupPrepare(); });
$("serverSetupApplyConfirm").addEventListener("change", serverSetupRender);
$("serverSetupApplyButton").addEventListener("click", () => { void serverSetupApply(); });
$("serverSetupCleanupButton").addEventListener("click", () => { void serverSetupCleanup(); });
$("serverSetupInterruptButton").addEventListener("click", () => { void serverSetupInterrupt(); });
$("addServerForm").addEventListener("submit", addServer);
document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => { setNavigationExpanded(false); setView(button.dataset.view); }));
document.querySelectorAll("[data-command]").forEach((button) => button.addEventListener("click", () => { setView("extras"); $("commandTools").open = true; $("commandInput").value = button.dataset.command; $("commandInput").focus(); }));
$("commandPermissionButton").addEventListener("click", toggleCommands);
$("commandForm").addEventListener("submit", prepareCommand);
$("commandTools").addEventListener("toggle", () => { if ($("commandTools").open && state.view === "extras" && state.token) void refresh(); });
$("runCommandButton").addEventListener("click", runCommand);
$("terminalStartButton").addEventListener("click", startTerminal);
$("agentTerminalTools").addEventListener("toggle", () => {
  if ($("agentTerminalTools").open && state.view === "extras") openSelectedTerminal();
});
$("terminalAgentFeaturesButton").addEventListener("click", openTerminalSetup);
$("terminalEnableButton").addEventListener("click", enableTerminalAccess);
$("terminalSshButton").addEventListener("click", openAddServer);
$("terminalAddTabButton").addEventListener("click", addTerminalTab);
$("terminalReconnectButton").addEventListener("click", reconnectTerminal);
$("terminalCloseButton").addEventListener("click", closeTerminal);
document.querySelectorAll("[data-terminal-key]").forEach((button) =>
  button.addEventListener("click", () => sendTerminalKey(button.dataset.terminalKey)));
$("terminalInputForm").addEventListener("submit", sendTerminalLine);
$("terminalInputVisibility").addEventListener("click", toggleTerminalLineVisibility);
$("terminalInput").addEventListener("paste", rejectMultilineTerminalPaste);
globalThis.addEventListener?.("resize", fitTerminal);
globalThis.addEventListener?.("pagehide", () => {
  globalThis.sovagridShellConsole?.reset();
  serverSetupReset();
  for (const terminal of terminalTabs.items) {
    if (terminal.sessionId) bestEffortDeleteTerminalSession(terminal.base, terminal.token, terminal.serverId, terminal.sessionId);
  }
  resetAllTerminals(false);
});
globalThis.addEventListener?.("pageshow", () => { if (state.token) renderTerminalControls(); });
globalThis.addEventListener?.("sovagridthemechange", () => {
  const palette = terminalPalette();
  for (const terminal of terminalTabs.items) if (terminal.term?.options) terminal.term.options.theme = palette;
});
$("cancelCommandButton").addEventListener("click", () => { if (!state.commandSubmitting) $("confirmCommandDialog").close(); });
$("confirmCommandDialog").addEventListener("cancel", (event) => { if (state.commandSubmitting) event.preventDefault(); });
$("confirmCommandDialog").addEventListener("close", () => { state.pendingCommand = ""; state.pendingServerId = null; state.pendingCommandKey = null; $("confirmCommandText").textContent = ""; });
$("vpnTargetServer").addEventListener("change", (event) => {
  const targetId = event.target.value;
  if (targetId === VPN_HUB_HOST ? !hubCanGlobalAdmin() :
      !state.servers.some((server) => String(server.id) === String(targetId))) return;
  state.vpnTargetId = targetId;
  state.vpnInventoryTargetId = null;
  state.vpn = { source_status: "loading" };
  renderVpn(state.vpn, vpnInventoryContext(targetId));
  if (state.token) void refresh();
});
$("vpnCreateForm").addEventListener("submit", prepareVpnCreate);
$("vpnInstanceForm").addEventListener("submit", prepareVpnInstance);
$("vpnClientForm").addEventListener("submit", prepareVpnClient);
$("vpnExportForm").addEventListener("submit", prepareVpnExport);
$("vpnProfileDownload").addEventListener("click", downloadVpnProfile);
$("vpnProfileShare").addEventListener("click", shareVpnProfile);
$("vpnRemoveName").addEventListener("input", () => { $("vpnActionConfirm").disabled = state.vpnPending?.payload.action === "remove" && $("vpnRemoveName").value !== state.vpnPending.payload.name; });
$("vpnActionConfirm").addEventListener("click", submitVpnAction);
$("vpnActionCancel").addEventListener("click", () => { if (!state.vpnSubmittingKey) $("vpnActionDialog").close(); });
$("vpnActionDialog").addEventListener("cancel", (event) => { if (state.vpnSubmittingKey) event.preventDefault(); });
$("vpnActionDialog").addEventListener("close", () => { if (!state.vpnSubmittingKey) { state.vpnPending = null; pendingSealedExport = null; } $("vpnRemoveName").value = ""; });
document.querySelectorAll("[data-chart]").forEach((button) => button.addEventListener("click", () => { state.chartField = button.dataset.chart; renderHistory(state.history); }));
$("copyTokenButton").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("agentToken").textContent); $("copyTokenButton").textContent = "Скопировано"; }
  catch { $("copyTokenButton").textContent = "Выделите токен вручную"; }
});
$("closeTokenButton").addEventListener("click", () => { $("tokenDialog").close(); $("agentToken").textContent = ""; $("copyTokenButton").textContent = "Копировать токен"; });
$("tokenDialog").addEventListener("close", () => { $("agentToken").textContent = ""; $("copyTokenButton").textContent = "Копировать токен"; });
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    if (serverSetup.busy) serverSetupInvalidate();
    else serverSetupClearSecrets();
  } else if (state.token) refresh();
});
const savedHub = localStorage.getItem("sovagrid.hub");
$("hubUrl").value = preferredHub(savedHub, location);
const sshBootstrapPending = trySSHBootstrap(sshBootstrapPort);
if ("serviceWorker" in navigator && ["http:", "https:"].includes(location.protocol)) {
  // The installer always launches this stable alias, including when the
  // visible panel path is changed by the administrator.
  const base = new URL("/sovagrid/monitoring/", location.origin);
  const scriptURL = new URL("sw.js", base).href;
  navigator.serviceWorker.register(scriptURL, { scope: base.pathname }).then(async (current) => {
    // A former release registered at '/'. Retire that broad worker only after
    // the worker at the stable panel alias has activated.
    if (base.pathname === "/" || typeof navigator.serviceWorker.getRegistrations !== "function") return;
    const active = () => current.active?.scriptURL === scriptURL && current.active.state === "activated";
    if (!active()) {
      const candidate = current.installing || current.waiting;
      if (!candidate || candidate.scriptURL !== scriptURL) return;
      const activated = await new Promise((resolve) => {
        let timer;
        const finish = (result) => {
          clearTimeout(timer);
          candidate.removeEventListener("statechange", changed);
          resolve(result);
        };
        const changed = () => {
          if (active() || candidate.state === "activated") finish(true);
          else if (candidate.state === "redundant") finish(false);
        };
        candidate.addEventListener("statechange", changed);
        timer = setTimeout(() => finish(false), 15000);
        changed();
      });
      if (!activated) return;
    }
    const legacyScript = new URL("/sw.js", location.origin).href;
    for (const registration of await navigator.serviceWorker.getRegistrations()) {
      if (registration.scope !== location.origin + "/" ||
          ![registration.active, registration.waiting, registration.installing]
            .some((worker) => worker?.scriptURL === legacyScript)) continue;
      await registration.unregister();
    }
  }).catch(() => {});
}
