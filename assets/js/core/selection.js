/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function selectedServer() {
  return state.servers.find((server) => String(server.id) === String(state.selectedId));
}

function syncSelectedServerPanels({ refreshPermissions = false } = {}) {
  globalThis.processInventorySelectedServer?.(state.selectedId);
  globalThis.containerLogsSelectedServer?.(state.selectedId);
  globalThis.containerActionSelectedServer?.(state.selectedId);
  globalThis.containerAlertsSelectedServer?.(state.selectedId);
  globalThis.filesystemAlertsSelectedServer?.(state.selectedId);
  globalThis.serviceControlSelectedServer?.(state.selectedId);
  if (refreshPermissions) applyHubPermissions();
  globalThis.maintenanceSelectedServer?.(state.selectedId);
  globalThis.checksSelectedServer?.(state.selectedId);
}

function selectSidebarServer(server) {
  if (state.view === "extras" && $("agentTerminalTools").open && !terminalHasRoom(server)) {
    showError($("globalError"), "Открыто четыре терминала. Закройте одну сессию перед подключением к другому серверу.");
    return;
  }
  const notice = $("sshLandingNotice");
  if (notice) {
    notice.hidden = true;
    notice.textContent = "";
  }

  if (String(state.selectedId) !== String(server.id)) {
    if (globalThis.filesHasUnsavedChanges?.()) {
      setView("files");
      globalThis.filesWarnUnsavedChanges?.();
      return;
    }
    globalThis.filesReset?.();
    globalThis.journalReset?.();
    globalThis.containerLogsReset?.();
    globalThis.containerActionReset?.();
    globalThis.containerAlertsReset?.();
    globalThis.filesystemAlertsReset?.();
  }
  state.selectedId = server.id;
  globalThis.sovagridShellConsole?.selectionChanged(server);
  if (state.view === "vpn") state.vpnTargetId = server.id;
  syncSelectedServerPanels();
  renderSidebar();
  renderServer(server);
  renderHistory([]);
  renderJobs();
  renderEvents();
  if (state.view === "servers") {
    setView(hubCanGlobalAdmin() ? "commands" : "overview");
    return;
  }
  if (state.view === "extras" && $("agentTerminalTools").open) openSelectedTerminal();
  refresh();
}
