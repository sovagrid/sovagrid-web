/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

function selectedServer() {
  return state.servers.find((server) => String(server.id) === String(state.selectedId));
}
