/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const BASE = new URL(".", self.location.href).pathname;
const CACHE_PREFIX = `sovagrid-shell:${encodeURIComponent(BASE)}:`;
const CACHE = `${CACHE_PREFIX}v120`;
const SHELL = [
  "/assets/js/features/terminal/ssh-session-client.js?v=2",
  "/assets/js/features/terminal/shell-profiles.js?v=3",
  "/assets/js/features/terminal/console-route.js?v=1",
  "/assets/js/features/terminal/shell-console.js?v=3",
  "/assets/css/features/shell-console.css?v=3",
  "/",
  "/index.html",
  "/legal.html",
  "/assets/js/core/theme.js?v=4",
  "/manifest.webmanifest",
  "/icons/sovagrid.svg",
  "/icons/apple-touch-icon.png",
  "/assets/css/features/install.css?v=3",
  "/assets/js/features/install/install.js?v=3",
  "/vendor/xterm.css?v=1",
  "/vendor/uplot.css?v=1.6.32",
  "/assets/css/features/detailed-metrics.css?v=5",
  "/assets/css/core/styles.css?v=4",
  "/assets/css/features/workspace.css?v=4",
  "/assets/css/features/vpn.css?v=3",
  "/assets/css/features/settings.css?v=4",
  "/assets/css/features/terminal.css?v=5",
  "/assets/css/features/telemetry.css?v=3",
  "/assets/css/features/provisioning.css?v=3",
  "/assets/css/core/theme.css?v=9",
  "/assets/css/native/theme.css?v=1",
  "/assets/css/native/forms.css?v=1",
  "/assets/css/native/workspace.css?v=1",
  "/assets/css/native/mobile.css?v=1",
  "/assets/css/features/users.css?v=4",
  "/assets/css/features/backups.css?v=4",
  "/assets/css/features/host-backups.css?v=5",
  "/assets/css/features/updates.css?v=3",
  "/assets/css/features/external-agent-update.css?v=3",
  "/assets/css/features/public-web.css?v=4",
  "/assets/css/features/vpn-jump.css?v=3",
  "/assets/css/features/direct-ssh.css?v=5",
  "/assets/css/features/agent-features.css?v=4",
  "/vendor/xterm.js?v=1",
  "/vendor/addon-fit.js?v=2",
  "/vendor/qrcode.js?v=2.0.4",
  "/vendor/uplot.js?v=1.6.32",
  "/assets/js/features/keys/ssh-keygen.js?v=3",
  "/assets/js/core/context.js?v=2",
  "/assets/js/features/vpn/profile-state.js?v=1",
  "/assets/js/features/terminal/state.js?v=2",
  "/assets/js/core/http.js?v=2",
  "/assets/js/features/session/mfa-login.js?v=1",
  "/assets/js/features/session/session.js?v=6",
  "/assets/js/features/session/mfa-settings.js?v=1",
  "/assets/js/core/workspace.js?v=9",
  "/assets/js/features/servers/fleet-list.js?v=3",
  "/assets/js/features/monitoring/metric-chart.js?v=3",
  "/assets/js/features/monitoring/overview.js?v=3",
  "/assets/js/features/monitoring/history-chart.js?v=1",
  "/assets/js/features/monitoring/detailed-metrics-data.js?v=3",
  "/assets/js/features/monitoring/detailed-metrics.js?v=6",
  "/assets/js/features/monitoring/source-wizard.js?v=2",
  "/assets/js/features/monitoring/managed-deploy.js?v=2",
  "/assets/js/features/events/incidents.js?v=1",
  "/assets/js/core/selection.js?v=4",
  "/assets/js/features/commands/target.js?v=2",
  "/assets/js/features/vpn/sealed-profile.js?v=1",
  "/assets/js/features/commands/history.js?v=1",
  "/assets/js/features/terminal/setup.js?v=4",
  "/assets/js/features/terminal/view.js?v=2",
  "/assets/js/features/terminal/input.js?v=1",
  "/assets/js/features/terminal/terminal.js?v=7",
  "/assets/js/features/events/activity.js?v=1",
  "/assets/js/features/vpn/inventory.js?v=1",
  "/assets/js/features/commands/commands.js?v=1",
  "/assets/js/features/vpn/actions.js?v=1",
  "/assets/js/features/servers/agent-features-contract.js?v=1",
  "/assets/js/features/servers/setup.js?v=8",
  "/assets/js/features/servers/agent-enrollment.js?v=2",
  "/assets/js/app/bootstrap.js?v=6",
  "/assets/js/features/terminal/direct-ssh.js?v=8",
  "/assets/js/features/terminal/ssh-route-editor.js?v=6",
  "/assets/js/features/session/browser-ssh.js?v=5",
  "/assets/js/features/servers/agent-features.js?v=4",
  "/assets/js/features/access/users.js?v=2",
  "/assets/js/features/backups/backups.js?v=2",
  "/assets/js/features/backups/backups-restore.js?v=1",
  "/assets/js/features/backups/host-backups.js?v=4",
  "/assets/js/features/backups/host-restore.js?v=1",
  "/assets/css/features/host-restore.css?v=3",
  "/assets/js/features/updates/updates.js?v=3",
  "/assets/js/features/updates/external-agent-update.js?v=1",
  "/assets/js/features/access/access.js?v=1",
  "/assets/js/features/monitoring/checks.js?v=5",
  "/assets/css/features/checks.css?v=5",
  "/assets/js/features/files/files.js?v=4",
  "/assets/js/features/vpn/amnezia/model.js?v=1",
  "/assets/js/features/vpn/amnezia/clients.js?v=2",
  "/assets/js/features/vpn/amnezia/setup.js?v=1",
  "/assets/js/features/vpn/amnezia/source.js?v=1",
  "/assets/js/features/vpn/amnezia/wireguard.js?v=1",
  "/assets/js/features/vpn/amnezia/provision.js?v=1",
  "/assets/js/features/vpn/amnezia/enrollment.js?v=1",
  "/assets/js/features/vpn/amnezia/bindings.js?v=2",
  "/assets/js/features/vpn/vpn-jump.js?v=2",
  "/assets/js/features/processes/process-inventory.js?v=1",
  "/assets/js/features/containers/container-logs.js?v=2",
  "/assets/js/features/containers/container-control.js?v=2",
  "/assets/js/features/containers/container-alerts.js?v=1",
  "/assets/js/features/monitoring/filesystem-alerts.js?v=1",
  "/assets/css/features/filesystem-alerts.css?v=3",
  "/assets/js/features/services/service-control.js?v=2",
  "/assets/js/features/telegram/telegram.js?v=4",
  "/assets/js/features/monitoring/monitoring.js?v=3",
  "/assets/js/features/monitoring/inode.js?v=1",
  "/assets/js/features/settings/public-web.js?v=2",
  "/assets/js/features/settings/local-web.js?v=1",
  "/assets/js/features/logs/journal.js?v=2",
  "/assets/js/features/monitoring/maintenance.js?v=2",
  "/assets/css/core/legal.css?v=1",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/maskable-192.png",
  "/icons/maskable-512.png"
].map((path) => BASE + path.slice(1));

function shellAssetValid(request, response) {
  if (response.status !== 200 || response.redirected) return false;
  const pathname = new URL(request.url).pathname;
  const type = (response.headers.get("Content-Type") || "").toLowerCase();
  if (pathname.endsWith(".js")) return /^(text|application)\/(javascript|x-javascript)(;|$)/.test(type);
  if (pathname.endsWith(".css")) return /^text\/css(;|$)/.test(type);
  return true;
}
self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const requests = SHELL.map((path) => new Request(new URL(path, self.location.origin),
      { credentials: "omit", cache: "reload" }));
    try {
      const responses = await Promise.all(requests.map((request) => fetch(request)));
      if (responses.some((response, index) => !shellAssetValid(requests[index], response)))
        throw new Error("Incomplete SovaGrid app shell");
      const cache = await caches.open(CACHE);
      for (let index = 0; index < requests.length; index++)
        await cache.put(requests[index], responses[index]);
    } catch (error) {
      await caches.delete(CACHE);
      throw error;
    }
  })());
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(Promise.all([
    caches.keys().then((keys) => Promise.all(keys.filter((key) =>
      (key.startsWith(CACHE_PREFIX) && key !== CACHE) ||
      (BASE === "/" && /^sovagrid-shell-v[0-9]+$/.test(key))
    ).map((key) => caches.delete(key)))),
    self.clients.claim(),
  ]));
});

// Only the explicit public app shell is eligible. API, authentication, profile
// downloads, URL parameters and every non-GET request bypass this worker.
self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin ||
      request.headers.has("Authorization") || !SHELL.includes(url.pathname + url.search)) return;
  let update;
  const response = fetch(request).then((response) => {
    const policy = response.headers.get("Cache-Control") || "";
    if (shellAssetValid(request, response) && !/(?:no-store|private)/i.test(policy)) {
      const copy = response.clone();
      update = caches.open(CACHE).then((cache) => cache.put(request, copy));
    }
    return response;
  }).catch(() => caches.open(CACHE).then((cache) => cache.match(request)));
  event.respondWith(response);
  event.waitUntil(response.then(() => update).catch(() => {}));
});
