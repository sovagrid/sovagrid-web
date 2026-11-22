/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const MANAGED_MONITORING_ROUTE = "/api/v1/browser-ssh/managed-monitoring";
const MANAGED_PROMETHEUS_VERSION = "3.16.0";

function monitoringDeployResult(payload, apply) {
  const keys = ["action", "image_version", "protocol", "state", ...(apply ? [] : ["review_sha256"])];
  if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
      Object.keys(payload).length !== keys.length || keys.some((key) => !Object.hasOwn(payload, key)) ||
      payload.protocol !== 1 || payload.image_version !== MANAGED_PROMETHEUS_VERSION) return false;
  if (apply) return payload.action === "applied" && payload.state === "ready";
  return payload.action === "preview" && ["absent", "ready", "needs_reconcile"].includes(payload.state) &&
    typeof payload.review_sha256 === "string" && /^[0-9a-f]{64}$/.test(payload.review_sha256);
}

function monitoringDeployRender(wizard) {
  const supported = serverSetupAllowed();
  const review = wizard.deployReview;
  $("monitoringDeployPanel").hidden = !supported;
  $("monitoringDeployReview").hidden = !review;
  $("monitoringDeployPreview").disabled = wizard.busy || !supported;
  $("monitoringDeployPreview").textContent = wizard.sources.some(({ mode }) => mode === "managed") ?
    "Проверить установку Prometheus" : "Развернуть Prometheus";
  $("monitoringDeployConfirm").disabled = wizard.busy;
  $("monitoringDeployApply").disabled = wizard.busy || !supported || !review || !$("monitoringDeployConfirm").checked;
  $("monitoringWizardClose").disabled = wizard.deployApplying;
}

function monitoringDeployClear(wizard) {
  wizard.deployReview = null;
  $("monitoringDeployConfirm").checked = false;
}

function monitoringDeployFailure(error) {
  if ([400, 404].includes(error.status) || error.message === "INVALID_INPUT") {
    return "Установка Prometheus из панели доступна после обновления Hub.";
  }
  if (error.message === "MONITORING_UNCERTAIN") {
    return "Установка могла завершиться. Сначала заново проверьте состояние Prometheus.";
  }
  if (error.message === "STALE_PREVIEW") return "Состояние установки изменилось. Получите новый план.";
  if (error.message === "MONITORING_UNAVAILABLE") return "Hub не дождался готовности Prometheus. Проверьте состояние установки.";
  return monitoringWizardMessage(error);
}

async function monitoringDeploy(apply) {
  const wizard = monitoringWizard;
  if (!wizard || !monitoringWizardCurrent(wizard) || wizard.busy || !serverSetupAllowed() ||
      (apply && (!wizard.deployReview || !$("monitoringDeployConfirm").checked))) return;
  const review = wizard.deployReview;
  monitoringDeployClear(wizard);
  wizard.busy = true;
  wizard.deployApplying = apply;
  clearError($("monitoringWizardError"));
  $("monitoringDeployStatus").textContent = apply ? "Запускаем Prometheus и проверяем сбор метрик…" :
    "Проверяем состояние на хосте Hub…";
  monitoringWizardRender(wizard);
  try {
    const result = await request(`${MANAGED_MONITORING_ROUTE}/${apply ? "apply" : "preview"}`, {
      method: "POST", redirect: "error", signal: wizard.controller.signal, timeoutMs: apply ? 315000 : 42000,
      body: JSON.stringify(apply ? { confirm: true, expected_review_sha256: review.review_sha256 } : {}),
    });
    if (!monitoringWizardCurrent(wizard)) return;
    if (!monitoringDeployResult(result, apply)) throw new Error("INVALID_RESPONSE");
    if (result.state === "ready") {
      const next = wizard.id ? "Выберите его для этого сервера." : "Графики можно настроить после добавления сервера.";
      $("monitoringDeployStatus").textContent = `Prometheus ${result.image_version} работает. ${next}`;
      await monitoringWizardLoad(wizard);
    } else {
      $("monitoringDeployStatus").textContent = "";
      $("monitoringDeployPlan").textContent = result.state === "absent" ?
        `Запустить Prometheus ${result.image_version} рядом с Hub` :
        `Восстановить запуск Prometheus ${result.image_version} рядом с Hub`;
      wizard.deployReview = result;
    }
  } catch (error) {
    if (monitoringWizardCurrent(wizard)) {
      $("monitoringDeployStatus").textContent = "";
      showError($("monitoringWizardError"), monitoringDeployFailure(error));
    }
  } finally {
    if (monitoringWizardCurrent(wizard)) {
      wizard.busy = false;
      wizard.deployApplying = false;
      monitoringWizardRender(wizard);
    }
  }
}

$("monitoringDeployPreview")?.addEventListener("click", () => { void monitoringDeploy(false); });
$("monitoringDeployConfirm")?.addEventListener("change", () => monitoringWizard && monitoringDeployRender(monitoringWizard));
$("monitoringDeployApply")?.addEventListener("click", () => { void monitoringDeploy(true); });
