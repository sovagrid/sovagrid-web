/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function selectedServer() {
  return state.servers.find((server) => String(server.id) === String(state.selectedId));
}
