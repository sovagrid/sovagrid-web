/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";



export const AMNEZIA_CONFIRM = Object.freeze({ awg2: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_AWG2",
  wireguard: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_WIREGUARD" });

export const HUB_ACCESS_URL = "http://hub:8765/api/v1/session/access";

export const AGENT_SOCKET = "/run/sovagrid-web-agent/control.sock";

export const MAX_BODY = 70 * 1024;

export const MAX_JUMP_BODY = 160 * 1024;

export const MAX_ROUTE_BODY = 1200 * 1024;

export const MAX_AGENT_ROUTE_FRAME = 1280 * 1024;

export const MAX_SSH_HOPS = 16;

export const MIN_AGENT_ROUTE_HOPS = 2;

export const MAX_AGENT_REPLY = 32 * 1024;

export const RESTORE_CHUNK = 4 * 1024 * 1024;

export const RESTORE_ID = /^[0-9a-f]{32}$/;

export const RESTORE_ACTIONS = new Set(["import-init", "import-status", "import-chunk", "import-delete",
  "prepare", "status", "list", "inspect", "preview", "start", "recover", "retry"]);

export const RESTORE_LIMITS = Object.freeze({ host_manifest: 65536, host: 8 * 1024 ** 3,
  images_manifest: 4096, images: 8 * 1024 ** 3, receipt: 8192 });

export const RESTORE_ERRORS = new Set(["INVALID_INPUT", "INVALID_OPERATION", "INVALID_OFFSET", "UNSAFE_STATE",
  "INSUFFICIENT_SPACE", "ARCHIVE_FULL", "BUSY", "SOURCE_CHANGED", "SOURCE_UNAVAILABLE", "SOURCE_INCOMPLETE",
  "SOURCE_UNSUPPORTED", "SOURCE_UNTRUSTED", "TARGET_CHANGED", "TARGET_UNAVAILABLE", "STALE_REVISION",
  "RESUME_REQUIRED", "RESPONSE_TOO_LARGE", "RESTORE_PREPARE_FAILED", "RESTORE_RESPONSE_UNCERTAIN",
  "AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE", "RUNTIME_UNAVAILABLE"]);

export const MAX_OUTPUT = 4096;

export const MAX_STATUS_OUTPUT = 512;

// The installer can list 128 owned clients with 32-character names.
export const MAX_AMNEZIA_PREVIEW_OUTPUT = 16 * 1024;

export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;

export const HEX_SHA = /^[0-9a-f]{64}$/;

export const IMAGE_SHA = /^sha256:[0-9a-f]{64}$/;

export const USERNAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;

export const GRANT = /^[A-Za-z0-9_-]{43}$/;

export const BEARER = /^Bearer ([A-Za-z0-9_-]{43})$/;

export const DIRECT_SESSION_ID = /^[A-Za-z0-9_-]{43}$/;

export const DIRECT_OPEN_FIELDS = ["host", "port", "username", "method", "fingerprint", "password",
  "private_key", "passphrase"];

export const DIRECT_MAX_INPUT = 4096;

export const DIRECT_MAX_OUTPUT = 256 * 1024;

export const DIRECT_RESPONSE_OUTPUT = 64 * 1024;

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export const AGENT_ACTIONS = new Set(["prepare", "apply", "resume", "cleanup", "interrupt", "status", "list", "capabilities",
  "agent-features-preview", "agent-features-apply",
  "managed-monitoring-preview", "managed-monitoring-apply",
  "vpn-source-preview", "vpn-source-apply", "vpn-source-recover",
  "wg-control-preview", "wg-control-apply", "wg-control-recover",
  "amnezia-provision-preview", "amnezia-provision-apply", "amnezia-provision-recover"]);

export const AGENT_ERRORS = new Set(["AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE", "BUSY", "INVALID_INPUT", "INVALID_REQUEST_ID",
  "INVALID_REVISION", "INVALID_FINGERPRINT", "INVALID_TARGET", "HOST_KEY_MISMATCH",
  "HOST_KEY_CHANGED", "NOT_FOUND",
  "STALE_REVISION", "RESUME_REQUIRED", "RECOVERY_REQUIRED", "ALREADY_ACTIVE", "TARGET_CHANGED",
  "PREPARE_UNCERTAIN", "APPLY_UNCERTAIN", "RESUME_UNCERTAIN", "CLEANUP_UNCERTAIN",
  "ARCHIVE_UNSAFE", "ARCHIVE_FULL",
  "SSH_UNAVAILABLE", "SOURCE_UNTRUSTED", "RUNTIME_UNAVAILABLE", "INVALID_JOURNAL",
  "INSTALLER_UNAVAILABLE", "ROOT_REQUIRED", "JOURNAL_UNAVAILABLE", "UNSAFE_LOCK",
  "INVALID_REQUEST", "SOURCE_CHANGED", "STATE_CONFLICT", "OWNERSHIP_CONFLICT",
  "STALE_PREVIEW", "CONTROL_ACTIVE", "OPERATION_FAILED", "INTERNAL_ERROR", "INSUFFICIENT_SPACE", "RESTORE_RECOVERY",
  "STAGE_CLEANUP_REQUIRED", "RESPONSE_TOO_LARGE", "SOURCE_NOT_PREPARED",
  "AGENT_UNAVAILABLE", "DEPENDENCIES_UNAVAILABLE", "RECOVERY_UNCERTAIN",
  "UNSUPPORTED_PLATFORM", "UNSUPPORTED_DEPENDENCIES", "ALREADY_INSTALLED", "CONTAINER_EXISTS", "TUN_UNAVAILABLE",
  "UNSAFE_STATE", "DOCKER_UNAVAILABLE", "DOCKER_OPERATION_FAILED", "DOCKER_RESPONSE_TOO_LARGE",
  "IMAGE_IDENTITY_INVALID", "CONTAINER_IDENTITY_INVALID", "INVALID_PORT", "INVALID_SUBNET",
  "INVALID_ROUTE", "PREVIEW_STALE", "AWG_RUNTIME_UNVERIFIED", "MANUAL_RECOVERY_REQUIRED",
  "CONFIRMATION_REQUIRED", "AMNEZIA_PROVISION_FAILED", "UDP_PORT_BUSY", "SOURCE_BUSY",
  "INSTALLATION_DRIFT", "AGENT_NOT_ENROLLED", "AGENT_UPDATE_REQUIRED", "FEATURES_UNAVAILABLE",
  "SERVICE_FAILED", "METRIC_UNCONFIRMED", "TERMINAL_PERMISSION_UNAVAILABLE", "MONITORING_UNAVAILABLE", "MONITORING_UNCERTAIN"]);

export const WG_DEPENDENCIES = new Set(["wg", "wg-quick", "ip", "python3-cryptography", "apparmor_parser"]);

export const WG_REASONS = new Set(["SOURCE_NOT_PREPARED", "SOURCE_CHANGED", "AGENT_UNAVAILABLE",
  "DEPENDENCIES_UNAVAILABLE", "RECOVERY_REQUIRED", "CONTROL_ACTIVE", "BUSY",
  "OPERATION_FAILED", "ROOT_REQUIRED", "SSH_UNAVAILABLE", "STALE_PREVIEW"]);

export const PROVISION_FULL_REASONS = new Set(["UNSUPPORTED_PLATFORM", "RECOVERY_REQUIRED",
  "ALREADY_INSTALLED", "CONTAINER_EXISTS", "TUN_UNAVAILABLE", "UDP_PORT_BUSY",
  "INSTALLATION_DRIFT"]);

export const PROVISION_REASONS = new Set([...PROVISION_FULL_REASONS, "ROOT_REQUIRED", "UNSAFE_STATE",
  "DOCKER_UNAVAILABLE", "DOCKER_OPERATION_FAILED", "IMAGE_IDENTITY_INVALID",
  "CONTAINER_IDENTITY_INVALID", "DOCKER_RESPONSE_TOO_LARGE", "INVALID_PORT", "INVALID_SUBNET",
  "INVALID_ROUTE", "SOURCE_NOT_PREPARED", "SOURCE_UNTRUSTED", "SOURCE_BUSY"]);

export const ENROLL_PREVIEW_FIELDS = ["protocol", "action", "writes", "target", "container_id",
  "image_id", "config_sha256", "table_sha256", "configured_clients", "vpn_protocol",
  "interface", "listen_port", "server_subnet", "host_key_fingerprint", "reverify_required"];

export const REMOTE_REVIEW_FIELDS = ["scope", "host", "port"];

export const JUMP_REVIEW_FIELDS = ["jump_host", "jump_port", "jump_host_key_fingerprint"];

export const VPN_CREDENTIAL_FIELDS = ["host", "port", "username", "method", "fingerprint",
  "password", "private_key", "passphrase"];

export const VPN_JUMP_RESULT_FIELDS = ["jump_host", "jump_port", "jump_host_key_fingerprint"];

export const SETUP_REVIEW_FIELDS = ["protocol", "target", "enrolled", "marker", "other_marker",
  "socket_active", "service_active", "installer_ready", "installed_current", "can_arm",
  "container_id", "configured_clients", "owned_clients"];
