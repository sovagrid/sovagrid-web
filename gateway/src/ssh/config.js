/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";

import ssh2 from "ssh2";

export const { Client } = ssh2;

export const TARGET = "172.30.253.1"; // Fixed Docker bridge gateway: this Linux host only.

export const PORT = Number(process.env.SOVAGRID_HOST_SSH_PORT || "22");

export const GRANT_COMMAND = "/usr/bin/docker compose --env-file /etc/sovagrid/deploy.env -f /opt/sovagrid-src/sovagrid-blueprint/deploy/compose.yaml run --rm --no-deps -T --entrypoint python3 hub -m sovagrid_hub --db /data/hub.sqlite ssh-grant";

export const AMNEZIA_PREVIEW_COMMAND = "/usr/bin/python3 -I /opt/sovagrid-src/sovagrid-vpn/deploy/install-amnezia-control.py preview --target ";

export const AMNEZIA_CONTROL_COMMAND = "/usr/bin/python3 -I /opt/sovagrid-src/sovagrid-vpn/deploy/install-amnezia-control.py ";

export const AMNEZIA_ADMIN_COMMAND = "/usr/bin/python3 -B -E -S -m sovagrid_vpn.amnezia_admin ";

if (!Number.isSafeInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("Invalid fixed host SSH port");
}
