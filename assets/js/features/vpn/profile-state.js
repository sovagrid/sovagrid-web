/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

const SEALED_PROFILE_INFO = "SovaGrid sealed WireGuard profile v1";
let sealedPrepareSeq = 0;
let pendingSealedExport = null;
let activeSealedExport = null;
const sealedDownloadUrls = new Set();
