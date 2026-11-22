/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const AGENT_FEATURE_FLAGS = ["commands", "terminal", "files"];
const AGENT_FEATURE_UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const AGENT_FEATURE_SHA = /^[0-9a-f]{64}$/;

function agentFeatureFields(value, fields) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((field) => Object.hasOwn(value, field));
}

function agentFeaturesFlags(value) {
  return agentFeatureFields(value, AGENT_FEATURE_FLAGS) &&
    AGENT_FEATURE_FLAGS.every((key) => typeof value[key] === "boolean");
}

function agentFeaturesDependencies(value, terminalOnly = false) {
  return value.commands || (!value.files && (terminalOnly || !value.terminal));
}

function agentFeaturesSameFlags(left, right) {
  return agentFeaturesFlags(left) && agentFeaturesFlags(right) &&
    AGENT_FEATURE_FLAGS.every((key) => left[key] === right[key]);
}

function agentFeaturesValidSelection(value, terminalOnly) {
  if (terminalOnly) return typeof value === "boolean";
  return agentFeaturesFlags(value) && agentFeaturesDependencies(value);
}

function agentFeaturesMatchesSelection(flags, selection, terminalOnly) {
  return terminalOnly ? flags.terminal === selection : agentFeaturesSameFlags(flags, selection);
}

function agentFeaturesPayload(routeCredentials, serverId, selection, terminalOnly) {
  return { ...routeCredentials, server_id: serverId, ...(terminalOnly ?
    { permission: "terminal", terminal_enabled: selection } : { features: selection }) };
}

function agentTerminalPolicy(value) {
  return agentFeatureFields(value, ["enabled", "mode"]) &&
    typeof value.enabled === "boolean" && ["legacy", "explicit"].includes(value.mode);
}

function agentFeaturesReply(value, route, action, selection, terminalOnly = false) {
  const common = ["protocol", "action", "scope", "host", "port", "host_key_fingerprint", "server_id", "kind",
    "current", "desired", "hub_enabled", "hub_revision", "source_manifest_sha256"];
  const fields = action === "preview" ? [...common, "can_apply", "change_required", "recovery_required",
    "review_sha256", "temporary_writes", "activation_writes", "pending_features"] :
    [...common, "applied", "changed", "fresh_metric_verified", "cleanup_required"];
  if (route.jump) fields.push("jump_host", "jump_port", "jump_host_key_fingerprint");
  if (terminalOnly) fields.push("permission", "terminal_access");
  const validFlags = (flags) => agentFeaturesFlags(flags) && agentFeaturesDependencies(flags, terminalOnly);
  if (!agentFeatureFields(value, fields) || value.protocol !== 1 || value.action !== action ||
      value.scope !== "entered_target" || value.kind !== "agent_only" || value.server_id !== route.server_id ||
      value.host !== route.reviewed.host || value.port !== route.reviewed.port ||
      value.host_key_fingerprint !== route.reviewed.fingerprint ||
      !validFlags(value.current) || !validFlags(value.desired) || typeof value.hub_enabled !== "boolean" ||
      !Number.isSafeInteger(value.hub_revision) || value.hub_revision < 0 ||
      typeof value.source_manifest_sha256 !== "string" || !AGENT_FEATURE_SHA.test(value.source_manifest_sha256)) return false;
  if (route.jump && (value.jump_host !== route.jump.host || value.jump_port !== route.jump.port ||
      value.jump_host_key_fingerprint !== route.jump.fingerprint)) return false;

  const policy = value.terminal_access;
  if (terminalOnly && (value.permission !== "terminal" || !agentTerminalPolicy(policy) ||
      (policy.mode === "legacy" && policy.enabled !== value.hub_enabled) ||
      !agentFeaturesPreserveOtherAccess(value, value.current, value.hub_enabled))) return false;
  if (action === "preview") {
    return ["can_apply", "change_required", "recovery_required"].every((key) => typeof value[key] === "boolean") &&
      (value.pending_features === null || validFlags(value.pending_features)) &&
      value.temporary_writes === true && value.activation_writes === false &&
      (selection === null ? value.review_sha256 === null && value.can_apply === false &&
        agentFeaturesSameFlags(value.desired, value.pending_features || value.current) :
        typeof value.review_sha256 === "string" && AGENT_FEATURE_SHA.test(value.review_sha256) &&
        agentFeaturesMatchesSelection(value.desired, selection, terminalOnly));
  }
  return value.applied === true && typeof value.changed === "boolean" && value.fresh_metric_verified === true &&
    value.cleanup_required === false && (terminalOnly ? policy.mode === "explicit" && policy.enabled === selection :
      value.hub_enabled === value.desired.commands) &&
    agentFeaturesSameFlags(value.current, value.desired) &&
    agentFeaturesMatchesSelection(value.desired, selection, terminalOnly);
}

function agentFeaturesPreserveOtherAccess(reply, local, hubCommands) {
  return reply.hub_enabled === hubCommands &&
    ["commands", "files"].every((key) => reply.desired[key] === local[key]);
}
