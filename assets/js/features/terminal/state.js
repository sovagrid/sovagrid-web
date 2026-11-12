/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

// Hub permits four active terminal sessions globally and one per server.
const TERMINAL_TAB_LIMIT = 4;
function newTerminalClient(id, targetServerId = null) {
  return { id, targetServerId, token: "", base: "", serverId: null, sessionId: null, status: "idle", reason: "", error: "",
    pendingStart: null, pendingSince: null, startInFlight: false, after: 0, nextSeq: 1, operations: [], sending: null,
    inputBuffer: "", inputTimer: null, pollAbort: null, pollGeneration: 0,
    term: null, fit: null, screen: null, resizeObserver: null, resizeTimer: null, cols: 80, rows: 24 };
}
const terminalTabs = { items: [], nextId: 1 };
let terminalClient = newTerminalClient(terminalTabs.nextId++);
terminalTabs.items.push(terminalClient);
