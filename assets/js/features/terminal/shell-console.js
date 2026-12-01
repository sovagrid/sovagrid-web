/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

(() => {
  const profiles = globalThis.SovaGridShellProfiles;
  const shell = { generation: 0, owner: null, observedServer: undefined, serverId: null, profile: null,
    phase: "idle", attempt: null, client: null, term: null, fit: null, observer: null,
    resizeTimer: null, inputUncertain: false };
  const uncertainInputCopy = "Команда могла выполниться. Проверьте вывод перед повтором.";
  const node = (id) => document.getElementById(id);
  const ownerCurrent = (attempt) => shell.attempt === attempt && shell.generation === attempt.generation &&
    state.token === attempt.token && state.base === attempt.base && profiles.owner() === attempt.owner &&
    serverSetupAllowed();

  function clearSecrets() {
    for (const id of ["shellPassword", "shellPrivateKey", "shellPassphrase"]) node(id).value = "";
  }

  function wipeAttempt(attempt = shell.attempt) {
    if (!attempt) return;
    if (attempt.credentials) {
      attempt.credentials.password = attempt.credentials.private_key = attempt.credentials.passphrase = "";
      attempt.credentials = null;
    }
    attempt.controller?.abort();
    attempt.controller = null;
  }

  function showFailure(error) {
    const message = error?.message;
    const sharedSshError = ["AUTH_FAILED", "AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HOST_KEY_CHANGED",
      "UNSUPPORTED_AUTH_METHOD", "INVALID_INPUT", "RATE_LIMIT", "BUSY"].includes(message);
    const copy = message === "FILE_READ_FAILED" ? "Не удалось прочитать SSH-ключ." :
      message === "INVALID_RESPONSE" ? "Не удалось проверить ответ SSH-сервера. Попробуйте подключиться заново." :
      message === "SSH_TIMEOUT" ? "Сервер не ответил вовремя. Проверьте адрес и порт." :
      message === "STALE_REQUEST" ? "Параметры подключения изменились. Подключитесь заново." :
      message === "SSH_UNAVAILABLE" ? "SSH-сервер не ответил. Проверьте адрес, порт и подключение." :
      message === "DIRECT_SESSION_NOT_FOUND" || message === "DIRECT_SESSION_CLOSED" || message === "DIRECT_CURSOR_EXPIRED" ?
        "Сеанс SSH закрыт. Подключитесь снова." :
      message === "INPUT_TOO_LARGE" ? "Слишком много текста для одной отправки. Отправьте его меньшими частями." :
      message?.startsWith("Компонент терминала") ? message :
      sharedSshError ? serverSetupExplain(error) : "Не удалось связаться с SSH-шлюзом. Проверьте подключение и повторите попытку.";
    showError(node(shell.term ? "shellTerminalError" : "shellConnectError"),
      shell.term && shell.inputUncertain ? `${copy} ${uncertainInputCopy}` : copy);
  }

  function render() {
    const terminalVisible = ["opening", "active", "disconnected", "closed"].includes(shell.phase) && Boolean(shell.term);
    node("shellConnectPanel").hidden = terminalVisible;
    node("shellTerminalPanel").hidden = !terminalVisible;
    node("shellTerminalPanel").dataset.phase = shell.phase;
    const busy = ["preparing", "checking", "review", "opening"].includes(shell.phase);
    for (const id of ["shellHost", "shellUsername", "shellPassword", "shellAuthMethod", "shellPrivateKey", "shellPassphrase", "shellPort"])
      node(id).disabled = busy;
    globalThis.sovagridSSHKeygen?.setBusy("console", busy || shell.phase === "active");
    node("shellConnectButton").disabled = busy || !serverSetupAllowed();
    node("shellConnectButton").textContent = ["preparing", "checking", "opening"].includes(shell.phase) ? "Подключаемся…" : "Подключиться";
    node("shellPasswordFields").hidden = node("shellAuthMethod").value === "private_key";
    node("shellKeyFields").hidden = node("shellAuthMethod").value !== "private_key";
    node("shellKeyReview").hidden = shell.phase !== "review";
    node("shellResumeButton").hidden = shell.phase !== "disconnected";
    node("shellDisconnectButton").textContent = shell.phase === "closed" ? "Назад" : "Отключиться";
    node("shellStatus").textContent = { opening: "Подключаемся…", active: "Подключено",
      disconnected: "Соединение прервалось", closed: "Соединение закрыто" }[shell.phase] || "";
    if (shell.term) shell.term.options.disableStdin = shell.phase !== "active";
    updateViewport();
    if (!serverSetupAllowed() && !terminalVisible) showError(node("shellConnectError"), serverSetupReason());
  }

  function disposeScreen() {
    if (shell.resizeTimer) clearTimeout(shell.resizeTimer);
    shell.resizeTimer = null;
    shell.observer?.disconnect();
    shell.observer = null;
    shell.term?.dispose();
    shell.term = shell.fit = null;
    node("shellScreen").replaceChildren();
  }

  function disconnect() {
    shell.generation++;
    wipeAttempt();
    shell.attempt = null;
    shell.client?.close();
    shell.client = null;
    shell.phase = "idle";
    shell.inputUncertain = false;
    disposeScreen();
    clearSecrets();
    node("shellKeyFingerprint").textContent = "";
    clearError(node("shellConnectError"));
    clearError(node("shellTerminalError"));
    render();
  }

  function loadProfile(profile = null, serverId = null) {
    if (shell.owner !== profiles.owner()) globalThis.sovagridSSHKeygen?.clear("console");
    disconnect();
    shell.owner = profiles.owner();
    shell.observedServer = state.selectedId;
    shell.serverId = profile ? serverId : null;
    shell.profile = profile;
    node("shellHost").value = profile?.host || "";
    node("shellPort").value = String(profile?.port || 22);
    node("shellUsername").value = profile?.username || "";
    node("shellAuthMethod").value = profile?.method || "password";
    render();
  }

  function reset() {
    globalThis.sovagridSSHKeygen?.clear("console");
    loadProfile();
    shell.owner = null;
    shell.observedServer = undefined;
    renderProfiles();
  }

  function focus() {
    if (state.view === "commands" && shell.phase === "active") shell.term?.focus();
  }

  function fit() {
    if (!shell.term || state.view !== "commands" || node("shellTerminalPanel").hidden ||
        node("shellScreen").getBoundingClientRect().width === 0) return;
    // FitAddon can run before xterm has measured its first rendered cell.
    try { shell.fit.fit(); } catch { return; }
    if (shell.client?.phase === "active") {
      void shell.client.resize(Math.max(20, Math.min(300, shell.term.cols)), Math.max(5, Math.min(120, shell.term.rows)));
    }
  }

  function updateViewport() {
    const app = node("appView");
    const shown = state.view === "commands" && Boolean(shell.term);
    if (shown && globalThis.visualViewport) app.style.setProperty("--shell-viewport-height", `${visualViewport.height}px`);
    else app.style.removeProperty("--shell-viewport-height");
  }

  function openScreen() {
    if (typeof Terminal !== "function" || !globalThis.FitAddon?.FitAddon)
      throw new Error("Компонент терминала не загрузился. Обновите страницу.");
    shell.phase = "opening";
    shell.term = new Terminal({ cursorBlink: true, scrollback: 3000, convertEol: false, disableStdin: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", fontSize: 14, theme: terminalPalette() });
    shell.fit = new FitAddon.FitAddon();
    shell.term.loadAddon(shell.fit);
    render();
    shell.term.open(node("shellScreen"));
    shell.term.onData((data) => { if (shell.phase === "active") void shell.client?.send(data); });
    if (globalThis.ResizeObserver) {
      shell.observer = new ResizeObserver(() => {
        if (shell.resizeTimer) clearTimeout(shell.resizeTimer);
        shell.resizeTimer = setTimeout(fit, 80);
      });
      shell.observer.observe(node("shellScreen"));
    }
    fit();
    globalThis.requestAnimationFrame?.(fit);
  }

  async function inspect(attempt) {
    const controller = new AbortController();
    attempt.controller = controller;
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch("/api/v1/browser-ssh/target-host-key", {
        method: "POST", credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: `Bearer ${attempt.token}` },
        body: JSON.stringify({ host: attempt.host, port: attempt.port }), signal: controller.signal,
      });
      const reply = await response.json();
      if (!response.ok) throw Object.assign(new Error(typeof reply?.error === "string" ? reply.error : "SSH_UNAVAILABLE"), { status: response.status });
      if (!directSshHostKeyReplyValid(reply, attempt)) throw new Error("INVALID_RESPONSE");
      return reply;
    } catch (error) {
      if (error.name === "AbortError") throw new Error("SSH_TIMEOUT");
      throw error;
    } finally { clearTimeout(timer); if (attempt.controller === controller) attempt.controller = null; }
  }

  async function open(attempt) {
    if (!ownerCurrent(attempt) || !attempt.credentials) return;
    const currentPin = serverSetupPin(attempt.host, attempt.port);
    if (currentPin !== attempt.pin && currentPin !== attempt.fingerprint) throw new Error("HOST_KEY_CHANGED");
    openScreen();
    node("shellTarget").textContent = `${attempt.username}@${attempt.host.includes(":") ? `[${attempt.host}]` : attempt.host}:${attempt.port}`;
    const client = createSshTerminalClient({ token: attempt.token, isCurrent: () => ownerCurrent(attempt),
      onOutput: (bytes) => { if (ownerCurrent(attempt)) shell.term?.write(bytes); },
      onState: (update) => {
        if (!ownerCurrent(attempt)) return;
        shell.phase = update.phase;
        shell.inputUncertain ||= Boolean(update.inputUncertain);
        if (update.error) showFailure(update.error);
        else if (shell.inputUncertain) showError(node("shellTerminalError"), uncertainInputCopy);
        else if (update.phase === "active") clearError(node("shellTerminalError"));
        render();
        if (update.phase === "active") { fit(); focus(); }
      },
    });
    shell.client = client;
    try {
      await client.open({ host: attempt.host, port: attempt.port, username: attempt.username,
        method: attempt.method, fingerprint: attempt.fingerprint, ...attempt.credentials,
        cols: Math.max(20, Math.min(300, shell.term.cols)), rows: Math.max(5, Math.min(120, shell.term.rows)) });
      if (!ownerCurrent(attempt) || shell.client !== client) { client.close(); return; }
      const savedPin = serverSetupPin(attempt.host, attempt.port);
      if (savedPin !== attempt.pin && savedPin !== attempt.fingerprint) throw new Error("HOST_KEY_CHANGED");
      serverSetupSavePin(attempt.host, attempt.port, attempt.fingerprint);
      profiles.save({ host: attempt.host, port: attempt.port, username: attempt.username,
        method: attempt.method, serverId: attempt.serverId });
      renderProfiles();
    } finally { wipeAttempt(attempt); }
  }

  function failAttempt(attempt, error) {
    if (!ownerCurrent(attempt)) { wipeAttempt(attempt); return; }
    disconnect();
    showFailure(error);
  }

  async function connect(event) {
    event.preventDefault();
    if (!serverSetupAllowed() || ["preparing", "checking", "review", "opening", "active"].includes(shell.phase)) return;
    if (shell.profile?.hops?.length) { await openAdvanced(); return; }
    clearError(node("shellConnectError"));
    let target;
    try { target = serverSetupSshAddress(node("shellHost").value.trim(), node("shellPort").value); }
    catch (error) { showError(node("shellConnectError"), error.message); return; }
    let attempt;
    try {
      const username = node("shellUsername").value.trim(), method = node("shellAuthMethod").value;
      if (!serverSetupUsernamePattern.test(username)) throw new Error("INVALID_INPUT");
      if (!["password", "private_key"].includes(method)) throw new Error("INVALID_INPUT");
      const generated = method === "private_key" ? globalThis.sovagridSSHKeygen?.get("console") : null;
      const file = method === "private_key" && !generated ? node("shellPrivateKey").files?.[0] : null;
      if (method === "private_key" && !generated && (!file || file.size < 1 || file.size > 65536)) {
        showError(node("shellConnectError"), "Создайте SSH-ключ здесь или выберите приватный файл размером до 64 КиБ."); return;
      }
      const password = method === "password" ? node("shellPassword").value : "";
      const passphrase = method === "private_key" && !generated ? node("shellPassphrase").value : "";
      if ((method === "password" && (!password || password.length > 1024)) || passphrase.length > 1024) {
        showError(node("shellConnectError"), "Введите пароль длиной до 1024 символов."); return;
      }
      attempt = { ...target, username, method, token: state.token, base: state.base, owner: profiles.owner(),
        serverId: shell.serverId, generation: ++shell.generation, pin: serverSetupPin(target.host, target.port),
        credentials: { password, private_key: generated?.privateKey || "", passphrase }, controller: null, fingerprint: null };
      shell.attempt = attempt;
      shell.phase = "preparing";
      render();
      if (file) {
        let privateKey;
        try { privateKey = await file.text(); }
        catch { throw new Error("FILE_READ_FAILED"); }
        if (!ownerCurrent(attempt)) { wipeAttempt(attempt); return; }
        attempt.credentials.private_key = privateKey;
      }
      if (!ownerCurrent(attempt)) { wipeAttempt(attempt); return; }
      clearSecrets();
      shell.phase = "checking";
      render();
      const reply = await inspect(attempt);
      if (!ownerCurrent(attempt)) { wipeAttempt(attempt); return; }
      attempt.fingerprint = reply.fingerprint;
      if (attempt.pin === reply.fingerprint) { await open(attempt); return; }
      shell.phase = "review";
      node("shellKeyFingerprint").textContent = reply.fingerprint;
      node("shellKeyChanged").hidden = !attempt.pin;
      node("shellKeyChanged").textContent = "Ключ этого сервера изменился. Проверьте новый отпечаток перед подключением.";
      render();
    } catch (error) {
      if (attempt) failAttempt(attempt, error);
      else showFailure(error);
    }
  }

  async function trust() {
    const attempt = shell.attempt;
    if (shell.phase !== "review" || !attempt || !ownerCurrent(attempt)) return;
    try { await open(attempt); }
    catch (error) { failAttempt(attempt, error); }
  }

  function activate() {
    if (shell.owner !== profiles.owner()) {
      const id = state.selectedId;
      loadProfile(id === null ? profiles.read()[0] : profiles.forServer(id), id);
    }
    render();
    if (shell.term) { fit(); focus(); }
    else node(!node("shellHost").value ? "shellHost" :
      node("shellAuthMethod").value === "private_key" ? "shellPrivateKey" : "shellPassword").focus();
  }

  function selectionChanged(server) {
    const id = server?.id ?? null;
    if (shell.owner !== profiles.owner() || shell.observedServer !== id || shell.serverId !== id)
      loadProfile(id === null ? null : profiles.forServer(id), id);
  }

  function viewChanged() {
    if (state.view !== "commands") {
      if (shell.attempt && !["active", "disconnected", "closed"].includes(shell.phase)) disconnect();
      clearSecrets();
    }
    updateViewport();
    if (state.view === "commands") fit();
  }

  function renderProfiles() {
    const wrapper = node("sshServers"), list = node("sshServerList");
    if (!wrapper || !list) return;
    list.replaceChildren();
    const managed = new Set(state.servers.map((server) => String(server.id)));
    const saved = serverSetupAllowed() ? profiles.read().filter((item) => !item.serverId || !managed.has(item.serverId)) : [];
    const search = normalizeServerSearch((node("serverSearch")?.value || "").trim());
    const status = node("serverStatusFilter")?.value || "all";
    const shown = saved.filter((item) => status === "all" && (!search ||
      normalizeServerSearch(`${item.username}@${item.host}`).includes(search)));
    wrapper.hidden = shown.length === 0;
    for (const profile of shown) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "server-item ssh-profile";
      const target = `${profile.username}@${profile.host}:${profile.port}`;
      button.textContent = profile.hops?.length ? `${target} через ${profile.hops.map((hop) => `${hop.host}:${hop.port}`).join(" → ")}` :
        `${profile.username}@${profile.host}`;
      button.setAttribute("aria-description", "Подключение по SSH");
      button.addEventListener("click", () => {
        setView("commands");
        loadProfile(profile, profile.serverId);
        if (profile.hops?.length) { void openAdvanced(); return; }
        node(profile.method === "private_key" ? "shellPrivateKey" : "shellPassword").focus();
      });
      list.append(button);
    }
    const total = state.servers.length + saved.length;
    node("serverCount").textContent = String(total);
    renderServerFilterStatus(total, node("serverList").children.length + shown.length, search !== "" || status !== "all");
  }

  async function openAdvanced() {
    if (!serverSetupAllowed() || shell.attempt && ["preparing", "checking", "review", "opening", "active"].includes(shell.phase)) return;
    const owner = profiles.owner(), token = state.token, generation = shell.generation;
    const generated = node("shellAuthMethod").value === "private_key" ? globalThis.sovagridSSHKeygen?.get("console") : null;
    const snapshot = { host: node("shellHost").value.trim(), port: node("shellPort").value,
      username: node("shellUsername").value.trim(), method: node("shellAuthMethod").value,
      password: node("shellPassword").value, passphrase: node("shellPassphrase").value,
      file: generated ? null : node("shellPrivateKey").files?.[0],
      ...(generated ? { generatedRevision: generated.revision } : {}),
      profile: shell.profile ? { ...shell.profile, serverId: shell.serverId } : null };
    try { await globalThis.sovagridConsoleRoute.open(snapshot); }
    finally {
      snapshot.password = snapshot.passphrase = ""; snapshot.file = null;
      if (profiles.owner() === owner && state.token === token && shell.generation === generation) clearSecrets();
    }
  }

  node("shellConnectForm").addEventListener("submit", connect);
  node("shellTrustButton").addEventListener("click", () => { void trust(); });
  node("shellCancelTrustButton").addEventListener("click", disconnect);
  node("shellDisconnectButton").addEventListener("click", disconnect);
  node("shellResumeButton").addEventListener("click", () => { void shell.client?.resume(); });
  node("shellKeyboardButton").addEventListener("click", focus);
  node("shellAdvancedButton").addEventListener("click", () => { void openAdvanced(); });
  for (const id of ["shellHost", "shellPort", "shellUsername", "shellAuthMethod"]) {
    node(id).addEventListener("input", () => {
      if (["shellHost", "shellPort", "shellUsername"].includes(id)) {
        shell.serverId = null;
        shell.profile = shell.profile?.hops?.length ? { ...shell.profile, serverId: null } : null;
      }
      if (shell.attempt && !["active", "disconnected", "closed"].includes(shell.phase)) disconnect();
      render();
    });
  }
  node("shellAuthMethod").addEventListener("change", () => { clearSecrets(); render(); });
  document.querySelectorAll("[data-shell-key]").forEach((button) => button.addEventListener("click", () => {
    const bytes = { tab: "\t", "ctrl-c": "\x03", esc: "\x1b" }[button.dataset.shellKey];
    if (bytes && shell.phase === "active") void shell.client?.send(bytes);
    focus();
  }));
  globalThis.addEventListener?.("resize", fit);
  globalThis.visualViewport?.addEventListener?.("resize", () => { updateViewport(); fit(); });
  globalThis.addEventListener?.("sovagridthemechange", () => {
    if (shell.term) shell.term.options.theme = terminalPalette();
  });
  globalThis.addEventListener?.("pagehide", reset);
  globalThis.sovagridShellConsole = { activate, reset, selectionChanged, renderProfiles,
    viewChanged,
    newConnection: () => { loadProfile(); node("shellHost").focus(); },
    accessChanged: () => { if (shell.owner && (!serverSetupAllowed() || shell.owner !== profiles.owner())) reset(); },
    get active() { return ["opening", "active", "disconnected"].includes(shell.phase); } };
})();
