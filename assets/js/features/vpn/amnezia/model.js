/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

// Amnezia management is opt-in on each Agent. This tab holds the only copy of
// the profile recipient key and plaintext File; neither is persisted.
const amneziaClient = {
  generation: 0, controlSeq: 0, serverId: null, target: "awg2", control: null, jobId: null, job: null,
  jobAction: null, settingsPreview: null, settingsPreviewError: null,
  settingsPlan: null, settingsPlanError: null, planPending: null, planRequest: null,
  intentPending: null, intentRequest: null, intentExpiryTimer: null,
  applyRequest: null, applyExpectation: null, settingsApplyOutcome: null,
  pending: null, submittingKey: null, polling: null, preparing: false,
  profile: null, downloadUrls: new Set(),
};
const amneziaSetup = { generation: 0, busy: false, fingerprint: null, changedPin: false,
  controller: null, endpoint: null, setup: null, enrollment: null, identity: null,
  source: null, sourceIdentity: null, pendingAction: null };
const wgControl = { preview: null, identity: null, pendingAction: null };
const amneziaProvision = { preview: null, identity: null, config: null, pendingAction: null };
const AMNEZIA_ENROLL_FIELDS = ["protocol", "action", "writes", "target", "container_id", "image_id",
  "config_sha256", "table_sha256", "configured_clients", "vpn_protocol", "interface", "listen_port",
  "server_subnet", "host_key_fingerprint", "reverify_required"].sort();
const AMNEZIA_REMOTE_FIELDS = ["scope", "host", "port"];
const AMNEZIA_SETUP_CONFIRM = { enroll: "ENROLL_EXISTING_CONTAINER", install: "INSTALL_AMNEZIA_BROKER",
  awg2: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_AWG2",
  wireguard: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_WIREGUARD" };
const AMNEZIA_CLIENT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;
const AMNEZIA_TERMINAL_STATES = new Set(["succeeded", "failed", "timed_out", "output_limited", "cancelled"]);
const AMNEZIA_TARGETS = { awg2: { label: "AmneziaWG", format: "awg3-conf" },
  wireguard: { label: "WireGuard", format: "wg-conf" } };
const AMNEZIA_PREVIEW_FIELDS = ["target", "container_id", "image_id", "config_sha256", "table_sha256",
  "generation", "protocol", "interface", "listen_port", "server_address", "server_subnet",
  "configured_clients", "managed_clients", "external_clients", "awg_parameters",
  "awg_parameters_runtime_verified", "header_protection_key_present",
  "awg3_required_parameters_present", "apply_supported", "apply_blockers"].sort();
const AMNEZIA_AWG_NUMBERS = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"];
const AMNEZIA_AWG_RANGES = ["H1", "H2", "H3", "H4"];
const AMNEZIA_AWG_FIELDS = [...AMNEZIA_AWG_NUMBERS, ...AMNEZIA_AWG_RANGES];
const AMNEZIA_PREVIEW_BLOCKERS = ["CLIENT_PROFILES_REQUIRE_REISSUE",
  "PORT_REQUIRES_CONTAINER_NETWORK_MIGRATION"];
const AMNEZIA_PLAN_FIELDS = ["target", "container_id", "image_id", "generation", "config_sha256",
  "table_sha256", "proposed_config_sha256", "current_awg_parameters", "proposed_awg_parameters",
  "changed_fields", "configured_clients", "apply_supported", "apply_blockers"].sort();

function amneziaParseSettingsPreview(raw, target) {
  if (typeof raw !== "string" || new TextEncoder().encode(raw).length > 4096) return null;
  let value;
  try { value = JSON.parse(raw); } catch { return null; }
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      JSON.stringify(Object.keys(value).sort()) !== JSON.stringify(AMNEZIA_PREVIEW_FIELDS) ||
      value.target !== target) return null;
  for (const field of ["container_id", "config_sha256", "table_sha256"]) {
    if (typeof value[field] !== "string" || !/^[0-9a-f]{64}$/.test(value[field])) return null;
  }
  if (typeof value.image_id !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.image_id) ||
      value.protocol !== (target === "awg2" ? "amneziawg" : "wireguard") ||
      value.interface !== (target === "awg2" ? "awg0" : "wg0")) return null;
  const ipv4 = (address) => typeof address === "string" && address.split(".").length === 4 &&
    address.split(".").every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
  const [network, prefix] = typeof value.server_subnet === "string" ? value.server_subnet.split("/") : [];
  if (!ipv4(value.server_address) || !ipv4(network) || !/^(0|[1-9]|[12][0-9]|3[0-2])$/.test(prefix || "")) return null;
  const addressBits = (address) => address.split(".").reduce((bits, octet) =>
    ((bits << 8) | Number(octet)) >>> 0, 0);
  const mask = Number(prefix) === 0 ? 0 : (0xffffffff << (32 - Number(prefix))) >>> 0;
  if (((addressBits(network) & mask) >>> 0) !== addressBits(network) ||
      ((addressBits(value.server_address) & mask) >>> 0) !== addressBits(network)) return null;
  for (const [field, maximum] of [["generation", 1e9], ["listen_port", 65535],
    ["configured_clients", 2048], ["managed_clients", 2048], ["external_clients", 2048]]) {
    if (!Number.isSafeInteger(value[field]) || value[field] < 0 || value[field] > maximum) return null;
  }
  if (value.listen_port === 0 || value.managed_clients + value.external_clients !== value.configured_clients ||
      value.awg_parameters_runtime_verified !== false || value.apply_supported !== false ||
      typeof value.header_protection_key_present !== "boolean" ||
      typeof value.awg3_required_parameters_present !== "boolean" ||
      JSON.stringify(value.apply_blockers) !== JSON.stringify(AMNEZIA_PREVIEW_BLOCKERS)) return null;
  const params = value.awg_parameters;
  if (!params || typeof params !== "object" || Array.isArray(params) ||
      Object.keys(params).some((name) => ![...AMNEZIA_AWG_NUMBERS, ...AMNEZIA_AWG_RANGES].includes(name))) return null;
  for (const [name, number] of Object.entries(params)) {
    if (typeof number !== "string" || !/^[0-9]{1,10}(?:-[0-9]{1,10})?$/.test(number)) return null;
    const parts = number.split("-").map(Number);
    if (Math.max(...parts) > (AMNEZIA_AWG_NUMBERS.includes(name) ? 65535 : 4294967295) ||
        (parts.length === 2 && (AMNEZIA_AWG_NUMBERS.includes(name) || parts[0] > parts[1]))) return null;
  }
  if (params.Jmin !== undefined && params.Jmax !== undefined && Number(params.Jmin) > Number(params.Jmax)) return null;
  const required = [...AMNEZIA_AWG_NUMBERS, ...AMNEZIA_AWG_RANGES].every((name) => Object.hasOwn(params, name)) &&
    value.header_protection_key_present;
  if (target === "wireguard" ? Object.keys(params).length || value.header_protection_key_present ||
      value.awg3_required_parameters_present : value.awg3_required_parameters_present !== required) return null;
  return value;
}

function amneziaValidAwgParameter(name, value, canonical = false) {
  if (!AMNEZIA_AWG_FIELDS.includes(name) || typeof value !== "string" ||
      !/^[0-9]{1,10}(?:-[0-9]{1,10})?$/.test(value)) return false;
  const parts = value.split("-").map(Number);
  return Math.max(...parts) <= (AMNEZIA_AWG_NUMBERS.includes(name) ? 65535 : 4294967295) &&
    (parts.length === 1 || (!AMNEZIA_AWG_NUMBERS.includes(name) && parts[0] <= parts[1])) &&
    (!canonical || value === parts.join("-"));
}

function amneziaParseSettingsPlan(raw, preview, patch) {
  if (!preview || preview.target !== "awg2" || typeof raw !== "string" ||
      new TextEncoder().encode(raw).length > 4096) return null;
  let value;
  try { value = JSON.parse(raw); } catch { return null; }
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      JSON.stringify(Object.keys(value).sort()) !== JSON.stringify(AMNEZIA_PLAN_FIELDS) ||
      value.target !== "awg2" || typeof value.apply_supported !== "boolean") return null;
  for (const field of ["container_id", "config_sha256", "table_sha256", "proposed_config_sha256"]) {
    if (typeof value[field] !== "string" || !/^[0-9a-f]{64}$/.test(value[field])) return null;
  }
  if (value.container_id !== preview.container_id || value.config_sha256 !== preview.config_sha256 ||
      value.table_sha256 !== preview.table_sha256 || value.proposed_config_sha256 === preview.config_sha256 ||
      value.image_id !== preview.image_id || value.generation !== preview.generation ||
      value.configured_clients !== preview.configured_clients) return null;
  const current = value.current_awg_parameters, proposed = value.proposed_awg_parameters;
  if (!current || !proposed || typeof current !== "object" || typeof proposed !== "object" ||
      Array.isArray(current) || Array.isArray(proposed) ||
      JSON.stringify(Object.keys(current).sort()) !== JSON.stringify([...AMNEZIA_AWG_FIELDS].sort()) ||
      JSON.stringify(Object.keys(proposed).sort()) !== JSON.stringify([...AMNEZIA_AWG_FIELDS].sort())) return null;
  for (const name of AMNEZIA_AWG_FIELDS) {
    if (!amneziaValidAwgParameter(name, current[name]) || !amneziaValidAwgParameter(name, proposed[name]) ||
        current[name] !== preview.awg_parameters[name] ||
        proposed[name] !== (Object.hasOwn(patch, name) ? patch[name] : current[name])) return null;
  }
  const changed = AMNEZIA_AWG_FIELDS.filter((name) => current[name] !== proposed[name]).sort();
  if (!changed.length || JSON.stringify(value.changed_fields) !== JSON.stringify(changed) ||
      JSON.stringify(changed) !== JSON.stringify(Object.keys(patch).sort()) ||
      Number(proposed.Jmin) > Number(proposed.Jmax) ||
      ["S1", "S2", "S3", "S4"].some((name) => Number(proposed[name]) < 12)) return null;
  const blockers = preview.configured_clients > 0 ? ["CLIENT_PROFILES_REQUIRE_REISSUE"] : [];
  if (value.apply_supported !== (preview.configured_clients === 0) ||
      JSON.stringify(value.apply_blockers) !== JSON.stringify(blockers)) return null;
  return value;
}

function amneziaParseSettingsIntent(raw, plan) {
  if (!plan?.apply_supported || plan.configured_clients !== 0 ||
      typeof raw !== "string" || new TextEncoder().encode(raw).length > 4096) return null;
  let value;
  try { value = JSON.parse(raw); } catch { return null; }
  const fields = ["target", "action", "confirmation_id", "expires_at", "generation",
    "config_sha256", "proposed_config_sha256", "changed_fields", "configured_clients"].sort();
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      JSON.stringify(Object.keys(value).sort()) !== JSON.stringify(fields) ||
      value.target !== "awg2" || value.action !== "settings_intent" ||
      typeof value.confirmation_id !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.confirmation_id) ||
      !Number.isSafeInteger(value.expires_at) || value.expires_at < 1 ||
      value.generation !== plan.generation || value.config_sha256 !== plan.config_sha256 ||
      value.proposed_config_sha256 !== plan.proposed_config_sha256 ||
      value.configured_clients !== 0 ||
      JSON.stringify(value.changed_fields) !== JSON.stringify(plan.changed_fields)) return null;
  try { base64UrlDecode(value.confirmation_id, 32); } catch { return null; }
  return value;
}

function amneziaParseSettingsApplied(raw, request) {
  if (!request || typeof raw !== "string" || new TextEncoder().encode(raw).length > 4096) return null;
  let value;
  try { value = JSON.parse(raw); } catch { return null; }
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      JSON.stringify(Object.keys(value).sort()) !== JSON.stringify(
        ["target", "action", "generation", "config_sha256", "cleanup_required"].sort()) ||
      value.target !== "awg2" || value.action !== "settings_updated" ||
      value.generation !== request.plan.generation + 1 ||
      value.config_sha256 !== request.plan.proposed_config_sha256 ||
      typeof value.cleanup_required !== "boolean") return null;
  return value;
}
