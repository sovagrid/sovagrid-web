/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const MONITORING_SOURCE_ID = /^[a-z][a-z0-9-]{0,39}$/;
const MONITORING_TARGET = /^[A-Za-z0-9._:-]{1,128}$/;
let monitoringWizard = null;

function monitoringWizardCurrent(wizard) {
  return monitoringWizard === wizard && state.token === wizard.token && state.base === wizard.base &&
    (selectedServer()?.id ?? null) === wizard.id && hubCanGlobalAdmin();
}

function monitoringWizardReset() {
  if (!monitoringWizard) return;
  monitoringWizard.controller?.abort();
  monitoringWizard = null;
  $("monitoringWizardTarget").value = "";
  $("monitoringWizardPreview").textContent = "";
  $("monitoringDeployStatus").textContent = "";
  $("monitoringDeployConfirm").checked = false;
  clearError($("monitoringWizardError"));
  if ($("monitoringWizardDialog").open) $("monitoringWizardDialog").close();
}

function monitoringWizardSync() {
  const button = $("monitoringWizardOpen");
  if (button) button.disabled = !state.token || !hubCanGlobalAdmin() || (!selectedServer() && !serverSetupAllowed());
  const startButton = $("startMonitoringWizard");
  if (startButton) startButton.hidden = !serverSetupAllowed();
  if (monitoringWizard && !monitoringWizardCurrent(monitoringWizard)) monitoringWizardReset();
}

function monitoringSourceList(payload) {
  const { sources } = payload ?? {};
  if (!Array.isArray(sources) || sources.length > 9) throw new Error("INVALID_RESPONSE");
  const seen = new Set();
  for (const source of sources) {
    if (!source || typeof source.id !== "string" || !MONITORING_SOURCE_ID.test(source.id) ||
        seen.has(source.id) || !["managed", "existing"].includes(source.mode) ||
        typeof source.name !== "string" || !source.name.trim() || source.name.length > 80) {
      throw new Error("INVALID_RESPONSE");
    }
    seen.add(source.id);
  }
  return sources;
}

function monitoringSourceBinding(payload, id) {
  if (!payload || payload.server_id !== id || !Number.isSafeInteger(payload.revision) || payload.revision < 0 ||
      !["unbound", "bound", "unavailable"].includes(payload.state)) throw new Error("INVALID_RESPONSE");
  if (payload.state === "unbound" ? payload.source_id !== null || payload.target !== null :
      typeof payload.source_id !== "string" || !MONITORING_SOURCE_ID.test(payload.source_id) ||
      typeof payload.target !== "string" || !MONITORING_TARGET.test(payload.target)) {
    throw new Error("INVALID_RESPONSE");
  }
  return payload;
}

function monitoringSourceChoice(wizard) {
  const source = wizard.sources.find(({ id }) => id === $("monitoringWizardSource").value);
  if (!source) return null;
  if (source.mode === "managed") return { source, target: null };
  const target = $("monitoringWizardTarget").value.trim();
  return MONITORING_TARGET.test(target) ? { source, target } : null;
}

function monitoringWizardRender(wizard) {
  const source = wizard.sources.find(({ id }) => id === $("monitoringWizardSource").value);
  const choice = monitoringSourceChoice(wizard);
  const ready = Boolean(wizard.binding) && !wizard.busy;
  $("monitoringWizardSource").disabled = !ready || !wizard.sources.length;
  $("monitoringWizardTargetRow").hidden = source?.mode !== "existing";
  $("monitoringWizardTarget").disabled = !ready || source?.mode !== "existing";
  $("monitoringWizardCheck").disabled = !ready || !choice;
  $("monitoringWizardSave").disabled = !ready || !choice || !wizard.preview ||
    wizard.preview.source_id !== choice.source.id || wizard.preview.target !== (choice.target ?? wizard.id);
  $("monitoringWizardRemove").hidden = !wizard.binding?.source_id;
  $("monitoringWizardRemove").disabled = !ready;
  monitoringDeployRender(wizard);
}

function monitoringWizardMessage(error) {
  return ({
    400: "Проверьте метку цели в Prometheus.",
    403: "Для настройки нужен администратор Hub с доступом ко всем серверам.",
    404: "Эта версия Hub ещё не поддерживает настройку источников.",
    409: "Привязка изменилась или метка уже используется. Проверьте текущие настройки.",
    422: "Для этой цели Prometheus пока не передал свежих метрик.",
    429: "Источник занят. Подождите и нажмите «Проверить» снова.",
    502: "Hub не получил данные Prometheus. Проверьте источник и повторите проверку.",
    503: "Источник подробных метрик пока недоступен.",
  })[error.status] || "Ответ Hub не удалось проверить. Попробуйте открыть мастер снова.";
}

function monitoringWizardApplyState(wizard, binding) {
  wizard.binding = binding;
  wizard.preview = null;
  $("monitoringWizardPreview").textContent = "";
  if (binding.state === "bound") {
    const source = wizard.sources.find(({ id }) => id === binding.source_id);
    $("monitoringWizardStatus").textContent = `Подключён источник ${source?.name || binding.source_id}`;
  } else if (binding.state === "unavailable") {
    $("monitoringWizardStatus").textContent = "Прежний источник недоступен. Проверьте экземпляр и привязку.";
  } else {
    $("monitoringWizardStatus").textContent = wizard.sources.length ? "Выберите источник для этого сервера." :
      "Этому Hub ещё не доступен ни один источник Prometheus.";
  }
}

async function monitoringWizardLoad(wizard) {
  clearError($("monitoringWizardError"));
  wizard.busy = true;
  monitoringWizardRender(wizard);
  $("monitoringWizardStatus").textContent = "Читаем настройки источников…";
  try {
    const options = { signal: wizard.controller.signal };
    const [list, binding] = await Promise.all([
      request("/api/v1/monitoring/detailed/sources", options),
      wizard.path ? request(wizard.path, options) : null,
    ]);
    if (!monitoringWizardCurrent(wizard)) return;
    wizard.sources = monitoringSourceList(list);
    if (!wizard.id) return;
    const selected = monitoringSourceBinding(binding, wizard.id);
    const dropdown = $("monitoringWizardSource");
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Выберите источник Prometheus";
    dropdown.replaceChildren(placeholder, ...wizard.sources.map((source) => {
      const option = document.createElement("option");
      option.value = source.id;
      option.textContent = source.mode === "managed" ? `${source.name} · локальный` : source.name;
      return option;
    }));
    dropdown.value = wizard.sources.some(({ id }) => id === selected.source_id) ? selected.source_id :
      wizard.sources.find(({ mode }) => mode === "managed")?.id || "";
    const source = wizard.sources.find(({ id }) => id === dropdown.value);
    $("monitoringWizardTarget").value = source?.mode === "existing" && selected.source_id === source.id ?
      selected.target || "" : "";
    monitoringWizardApplyState(wizard, selected);
  } catch (error) {
    if (monitoringWizardCurrent(wizard)) {
      $("monitoringWizardStatus").textContent = "";
      showError($("monitoringWizardError"), monitoringWizardMessage(error));
    }
  } finally {
    if (monitoringWizardCurrent(wizard)) {
      wizard.busy = false;
      monitoringWizardRender(wizard);
    }
  }
}

function openMonitoringWizard() {
  const server = selectedServer();
  if (!hubCanGlobalAdmin() || !state.token || monitoringWizard ||
      (server ? !DETAILED_TARGET.test(server.id) : !serverSetupAllowed())) return;
  detailedMetricsReset();
  const wizard = { id: server?.id ?? null, token: state.token, base: state.base, controller: new AbortController(),
    path: server ? `/api/v1/servers/${encodeURIComponent(server.id)}/metrics/detailed/source` : null,
    sources: [], binding: null, preview: null, busy: false, deployReview: null, deployApplying: false };
  monitoringWizard = wizard;
  $("monitoringWizardServer").textContent = server ? server.name || server.id :
    "Установите Prometheus на Hub. После добавления сервера здесь появится настройка его графиков.";
  $("monitoringSourceOptions").hidden = !server;
  $("monitoringWizardSource").replaceChildren();
  $("monitoringWizardDialog").showModal();
  void monitoringWizardLoad(wizard);
}

async function monitoringWizardChange(operation) {
  const wizard = monitoringWizard;
  if (!wizard || !monitoringWizardCurrent(wizard) || !wizard.binding || wizard.busy) return;
  const choice = monitoringSourceChoice(wizard);
  if (operation !== "remove" && !choice) return;
  if (operation === "save" && (!wizard.preview || $("monitoringWizardSave").disabled)) return;
  if (operation === "remove" && (!wizard.binding.source_id || !globalThis.confirm?.("Отвязать источник подробных метрик от этого сервера?"))) return;
  const selection = operation === "remove" ? { source_id: null, target: null } :
    { source_id: choice.source.id, target: choice.target };
  wizard.busy = true;
  clearError($("monitoringWizardError"));
  monitoringWizardRender(wizard);
  try {
    const validating = operation === "validate";
    const result = await request(wizard.path + (validating ? "/validate" : ""), {
      method: validating ? "POST" : "PUT", signal: wizard.controller.signal, redirect: "error",
      body: JSON.stringify(validating ? selection : { ...selection, revision: wizard.binding.revision }),
    });
    if (!monitoringWizardCurrent(wizard)) return;
    if (validating) {
      const expectedTarget = selection.target ?? wizard.id;
      const metrics = result?.available_metrics;
      if (result?.source_id !== selection.source_id || result.target !== expectedTarget || !Array.isArray(metrics) ||
          !metrics.length || metrics.length > 3 || new Set(metrics).size !== metrics.length ||
          metrics.some((key) => !DETAILED_SERIES.some(([allowed]) => key === allowed))) throw new Error("INVALID_RESPONSE");
      wizard.preview = result;
      $("monitoringWizardPreview").textContent = `Найдены метрики: ${metrics.map((key) =>
        DETAILED_SERIES.find(([metric]) => metric === key)[1]).join(", ")}`;
    } else {
      const binding = monitoringSourceBinding(result, wizard.id);
      if (binding.source_id !== selection.source_id || binding.revision <= wizard.binding.revision ||
          (binding.source_id !== null && (binding.target !== (selection.target ?? wizard.id) || binding.state !== "bound"))) {
        throw new Error("INVALID_RESPONSE");
      }
      monitoringWizardApplyState(wizard, binding);
    }
  } catch (error) {
    if (monitoringWizardCurrent(wizard)) {
      wizard.preview = null;
      $("monitoringWizardPreview").textContent = "";
      if (error.status === 409) await monitoringWizardLoad(wizard);
      if (monitoringWizardCurrent(wizard)) showError($("monitoringWizardError"), monitoringWizardMessage(error));
    }
  } finally {
    if (monitoringWizardCurrent(wizard)) {
      wizard.busy = false;
      monitoringWizardRender(wizard);
    }
  }
}

function monitoringWizardOnEdit() {
  if (!monitoringWizard) return;
  monitoringWizard.preview = null;
  $("monitoringWizardPreview").textContent = "";
  clearError($("monitoringWizardError"));
  monitoringWizardRender(monitoringWizard);
}

$("monitoringWizardOpen")?.addEventListener("click", openMonitoringWizard);
$("startMonitoringWizard")?.addEventListener("click", openMonitoringWizard);
$("detailedMetricsSetup")?.addEventListener("click", openMonitoringWizard);
$("monitoringWizardClose")?.addEventListener("click", monitoringWizardReset);
$("monitoringWizardDialog")?.addEventListener("close", () => {
  if (!$("monitoringWizardDialog").open) monitoringWizardReset();
});
$("monitoringWizardDialog")?.addEventListener("cancel", (event) => {
  if (monitoringWizard?.deployApplying) event.preventDefault();
});
$("monitoringWizardSource")?.addEventListener("change", monitoringWizardOnEdit);
$("monitoringWizardTarget")?.addEventListener("input", monitoringWizardOnEdit);
$("monitoringWizardCheck")?.addEventListener("click", () => { void monitoringWizardChange("validate"); });
$("monitoringWizardSave")?.addEventListener("click", () => { void monitoringWizardChange("save"); });
$("monitoringWizardRemove")?.addEventListener("click", () => { void monitoringWizardChange("remove"); });
