/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../ATTRIBUTION.md. */
"use strict";

import http from "node:http";
import { fileURLToPath } from "node:url";
import { createHandler } from "./src/http/handler.js";

// Preserve the public gateway API for embedders and existing tests.
export { hostKey, validateLogin, validateTargetHostKey, validateTargetStatus, validateTargetInstallPreview } from "./src/protocol/connection.js";
export { validateAmneziaPreview, safeAmneziaEnrollmentPreview, validateAmneziaEnrollment, safeAmneziaPreview, validateAmneziaSetupAction } from "./src/protocol/amnezia.js";
export { validateAgentPayload, safeAgentResult } from "./src/protocol/agent.js";
export { validateRestorePayload, safeRestoreResult } from "./src/protocol/restore.js";
export { inspectHostKey, inspectTargetHostKey, probeTargetStatus, previewTargetInstall } from "./src/ssh/inspection.js";
export { DirectTerminalSessions } from "./src/ssh/direct-terminal.js";
export { issueGrant } from "./src/ssh/grants.js";
export { previewAmneziaSetup, previewAmneziaEnrollment, enrollAmneziaSetup, mutateAmneziaSetup } from "./src/ssh/amnezia.js";
export { agentTimeoutMs, proxyAgent, proxyRestore } from "./src/http/agent-proxy.js";
export { requireUnrestrictedAdmin } from "./src/http/authorization.js";
export { createHandler } from "./src/http/handler.js";

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const server = http.createServer(createHandler());
  server.headersTimeout = 10000;
  server.requestTimeout = 300000;
  server.maxConnections = 32;
  server.listen(8768, "0.0.0.0");
}
