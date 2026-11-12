/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

$("amneziaSetupInspect").addEventListener("click", () => { void amneziaSetupInspect(); });
$("amneziaSetupForm").addEventListener("submit", (event) => { void amneziaSetupPreview(event); });
$("amneziaSourcePreview").addEventListener("click", () => { void amneziaSourcePreview(); });
$("amneziaSourceApply").addEventListener("click", () => amneziaSourceConfirm("apply"));
$("amneziaSourceRecover").addEventListener("click", () => amneziaSourceConfirm("recover"));
$("amneziaProvisionPreview").addEventListener("click", () => { void amneziaProvisionPreview(); });
$("amneziaProvisionApply").addEventListener("click", () => amneziaProvisionConfirm("apply"));
$("amneziaProvisionRecover").addEventListener("click", () => amneziaProvisionConfirm("recover"));
$("amneziaProvisionDialogCancel").addEventListener("click", () => $("amneziaProvisionDialog").close());
$("amneziaProvisionDialog").addEventListener("close", () => { amneziaProvision.pendingAction = null; });
$("amneziaProvisionDialogConfirm").addEventListener("click", () => {
  const action = amneziaProvision.pendingAction;
  if (!action) return;
  $("amneziaProvisionDialog").close();
  void amneziaProvisionAction(action);
});
for (const id of ["amneziaProvisionPort", "amneziaProvisionSubnet", "amneziaProvisionRoute"])
  $(id).addEventListener(id === "amneziaProvisionRoute" ? "change" : "input", amneziaProvisionReset);
$("wgControlPreview").addEventListener("click", () => { void wgControlPreview(); });
$("wgControlApply").addEventListener("click", () => wgControlConfirm("apply"));
$("wgControlRecover").addEventListener("click", () => wgControlConfirm("recover"));
$("wgControlDialogCancel").addEventListener("click", () => $("wgControlDialog").close());
$("wgControlDialog").addEventListener("close", () => { wgControl.pendingAction = null; });
$("wgControlDialogConfirm").addEventListener("click", () => {
  const action = wgControl.pendingAction;
  if (!action) return;
  $("wgControlDialog").close();
  void wgControlAction(action);
});
$("amneziaSetupEnrollPreview").addEventListener("click", () => { void amneziaSetupAction("enroll-preview"); });
$("amneziaSetupEnroll").addEventListener("click", () => amneziaSetupConfirm("enroll"));
$("amneziaSetupInstall").addEventListener("click", () => amneziaSetupConfirm("install"));
$("amneziaSetupArm").addEventListener("click", () => amneziaSetupConfirm("arm"));
$("amneziaSetupDialogCancel").addEventListener("click", () => $("amneziaSetupDialog").close());
$("amneziaSetupDialog").addEventListener("close", () => { amneziaSetup.pendingAction = null; });
$("amneziaSetupDialogConfirm").addEventListener("click", () => {
  const action = amneziaSetup.pendingAction;
  const maintenanceRequired = action === "arm" ||
    action === "source-apply" && amneziaSetup.source?.maintenance_required === true;
  const maintenanceConfirmed = $("amneziaSetupMaintenance").checked;
  if (!action || maintenanceRequired && !maintenanceConfirmed) return;
  $("amneziaSetupDialog").close();
  if (action === "source-apply" || action === "source-recover")
    void amneziaSourceAction(action.slice("source-".length), { maintenanceConfirmed });
  else void amneziaSetupAction(action);
});
for (const id of ["amneziaSetupScopeLocal", "amneziaSetupScopeRemote"])
  $(id).addEventListener("change", amneziaSetupReset);
$("amneziaSetupViaJump").addEventListener("change", () => amneziaSetupRouteChanged(true));
for (const id of ["amneziaSetupRemoteHost", "amneziaSetupRemotePort"])
  $(id).addEventListener("input", () => {
    amneziaSetup.generation++;
    amneziaSetup.controller?.abort();
    amneziaSetup.controller = null;
    amneziaSetup.busy = false;
    amneziaSetup.fingerprint = null;
    amneziaSetup.endpoint = null;
    amneziaSetup.changedPin = false;
    amneziaSetup.pendingAction = null;
    if ($("amneziaSetupDialog").open) $("amneziaSetupDialog").close();
    $("amneziaSetupTrust").checked = false;
    $("amneziaSetupHostKeyReview").hidden = true;
    $("amneziaSetupReplaceKey").hidden = true;
    amneziaSetupDiscardReview();
    amneziaSetupDiscardSource();
    amneziaSetupClearSecrets();
    clearError($("amneziaSetupError"));
    amneziaSetupRender();
  });
$("amneziaSetupTarget").addEventListener("change", amneziaSetupReset);
$("amneziaSetupAuthPassword").addEventListener("change", amneziaSetupMethodChanged);
$("amneziaSetupAuthKey").addEventListener("change", amneziaSetupMethodChanged);
$("amneziaSetupUsername").addEventListener("input", () => {
  amneziaSetupDiscardReview();
  amneziaSetupDiscardSource();
  amneziaSetupRender();
});
$("amneziaSetupTrust").addEventListener("change", () => {
  if (!$("amneziaSetupTrust").checked) {
    amneziaSetupDiscardReview();
    amneziaSetupDiscardSource();
  }
  amneziaSetupRender();
});
$("amneziaSetupReplaceKey").addEventListener("click", () => {
  if (!globalThis.confirm?.("Заменить закреплённый SSH-ключ после независимой сверки нового отпечатка?")) return;
  amneziaSetup.changedPin = false;
  $("amneziaSetupReplaceKey").hidden = true;
  $("amneziaSetupTrust").checked = false;
  amneziaSetupDiscardSource();
  clearError($("amneziaSetupError"));
  amneziaSetupRender();
});
for (const button of document.querySelectorAll("[data-view]")) {
  if (button.dataset.view !== "vpn") button.addEventListener("click", () => amneziaSetupReset());
}
document.addEventListener("visibilitychange", () => { if (document.hidden) amneziaSetupClearSecrets(); });
globalThis.addEventListener?.("pagehide", amneziaSetupClearSecrets);
amneziaSetupRender();

$("amneziaCheck").addEventListener("click", amneziaCheck);
$("amneziaSettingsPreview").addEventListener("click", amneziaSettingsPreview);
$("amneziaPlanForm").addEventListener("submit", amneziaPlanSubmit);
$("amneziaPlanReset").addEventListener("click", amneziaPlanReset);
$("amneziaPlanPrepareApply").addEventListener("click", () => { void amneziaPrepareSettingsApply(); });
for (const name of AMNEZIA_AWG_FIELDS) $("amneziaPlan" + name).addEventListener("input", amneziaPlanInputChanged);
$("amneziaTarget").addEventListener("change", amneziaTargetChanged);
$("amneziaAddAddressMode").addEventListener("change", amneziaAddAddressModeChange);
amneziaAddAddressModeChange();
$("amneziaAddForm").addEventListener("submit", amneziaAdd);
$("amneziaExportForm").addEventListener("submit", amneziaExport);
$("amneziaRevokeForm").addEventListener("submit", amneziaRevoke);
$("amneziaDialogConfirm").addEventListener("click", amneziaConfirm);
$("amneziaDialogCancel").addEventListener("click", () => { if (!amneziaClient.submittingKey) $("amneziaDialog").close(); });
$("amneziaDialog").addEventListener("cancel", (event) => { if (amneziaClient.submittingKey) event.preventDefault(); });
$("amneziaDialog").addEventListener("close", () => {
  if (!amneziaClient.submittingKey) {
    if (amneziaClient.intentExpiryTimer !== null) clearTimeout(amneziaClient.intentExpiryTimer);
    amneziaClient.intentExpiryTimer = null;
    amneziaClient.pending = null;
    amneziaClient.intentRequest = null;
  }
  $("amneziaRevokeName").value = "";
  $("amneziaDialogConfirm").textContent = "Выполнить";
  renderAmneziaControl();
});
$("amneziaRevokeName").addEventListener("input", () => {
  $("amneziaDialogConfirm").disabled = amneziaClient.pending?.payload.action === "revoke" &&
    $("amneziaRevokeName").value !== amneziaClient.pending.payload.client;
});
$("amneziaDownload").addEventListener("click", amneziaDownload);
$("amneziaShare").addEventListener("click", amneziaShare);
setInterval(() => {
  if (state.token && state.view === "vpn" && !document.hidden) {
    void amneziaLoadControl();
    if (amneziaClient.jobId && !AMNEZIA_TERMINAL_STATES.has(amneziaClient.job?.state)) void amneziaPollJob();
  }
}, 15000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.token && state.view === "vpn") {
    void amneziaLoadControl();
    if (amneziaClient.jobId && !AMNEZIA_TERMINAL_STATES.has(amneziaClient.job?.state)) void amneziaPollJob();
  }
});

// Advertise the feature only after every Amnezia script and binding is ready.
// Core logout/refresh can run while another deferred script is still loading.
globalThis.amneziaReset = amneziaReset;
globalThis.amneziaTargetChanged = amneziaTargetChanged;
globalThis.amneziaVpnJumpChanged = () => amneziaSetupRouteChanged();
