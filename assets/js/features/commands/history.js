/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function privateAwgSettingsHistory(job) {
  const marker = /confirmation_id|settings[_-](?:intent|apply)/i;
  if ([job.action, job.command].some((value) =>
    typeof value === "string" && marker.test(value))) return true;
  const output = job.output;
  if (typeof output === "string") {
    if (marker.test(output)) return true;
    // Recognize valid JSON even if a field name was escaped in transport.
    if (output.length <= 4096 && output.trimStart().startsWith("{")) {
      try {
        const value = JSON.parse(output);
        if (value && typeof value === "object" &&
            (value.action === "settings_intent" || Object.hasOwn(value, "confirmation_id"))) return true;
      } catch { /* A malformed output with an action marker is handled above. */ }
    }
  } else if (output && typeof output === "object" &&
             (output.action === "settings_intent" || Object.hasOwn(output, "confirmation_id"))) return true;
  return Object.hasOwn(job, "confirmation_id");
}

function sanitizeJobForHistory(job) {
  if (!job || typeof job !== "object" || Array.isArray(job)) return null;
  if (!privateAwgSettingsHistory(job)) return job;
  // Only public status fields survive. A future Hub may add command fields;
  // neither the raw output nor a confirmation handle may enter page state.
  return { id: job.id, server_id: job.server_id, state: job.state,
    created_at: job.created_at, exit_code: job.exit_code,
    output: null, awg_settings_redacted: true };
}

function renderJobs() {
  const list = $("jobsList"); list.replaceChildren();
  const jobs = state.jobs.map(sanitizeJobForHistory).filter((job) =>
    job && String(job.server_id) === String(state.selectedId))
    .sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0)).slice(0, 20);
  $("jobsCount").textContent = String(jobs.length);
  if (!jobs.length) { const empty = document.createElement("p"); empty.className = "no-incidents"; empty.textContent = "Команды ещё не запускались"; list.append(empty); return; }
  for (const job of jobs) {
    const card = document.createElement("article"); card.className = "job-card";
    const heading = document.createElement("div"); heading.className = "job-heading";
    const title = document.createElement("strong"); title.textContent = jobState(job);
    const time = document.createElement("span"); time.textContent = timestamp(job.created_at);
    heading.append(title, time);
    const meta = document.createElement("p"); meta.textContent = `Задание ${String(job.id || "—")}${job.exit_code === null || job.exit_code === undefined ? "" : ` · код выхода ${job.exit_code}`}`;
    card.append(heading, meta);
    if (!job.transient_output && job.output !== null && job.output !== undefined && job.output !== "") {
      const output = document.createElement(isSealedOutput(job.output) ? "p" : "pre");
      output.className = isSealedOutput(job.output) ? "field-help" : "job-output";
      output.textContent = isSealedOutput(job.output) ? "Зашифрованный VPN-профиль. Для получения файла откройте раздел VPN в той же вкладке." : String(job.output);
      card.append(output);
    }
    list.append(card);
  }
}
