/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const sshRouteEditor = (() => {
  const maxHops = 16;
  const operations = ["target-host-key", "target-status", "direct-terminal"];
  const steps = [];
  let limits = null, probing = false, revision = 0, secretsRevision = 0, notice = "";

  function clearStep(step) {
    for (const name of ["password", "file", "passphrase"]) step.fields[name].value = "";
  }

  function clearSecrets() { secretsRevision++; steps.forEach(clearStep); }
  function enabled() { return limits !== null; }

  function reset() {
    clearSecrets();
    revision++;
    probing = false;
    notice = "";
    limits = null;
    steps.length = 0;
    $("sshRouteHops").replaceChildren();
    $("sshRouteReverseHelp").hidden = true;
    errorText("");
    render();
  }

  function errorText(message) {
    $("sshRouteError").textContent = message;
    $("sshRouteError").hidden = !message;
  }

  function endpoint(step) {
    return serverSetupSshAddress(step.fields.host.value.trim(), step.fields.port.value);
  }

  function confirmed(count = steps.length) {
    const prefix = [];
    for (const step of steps.slice(0, count)) {
      if (!step.review || !step.fields.trust.checked) return null;
      const { host, port, fingerprint } = step.review;
      const saved = serverSetupPin(host, port, prefix);
      if (saved && saved !== fingerprint) return null;
      prefix.push({ host, port, fingerprint });
    }
    return prefix;
  }

  function matches(actual, expected) {
    return Array.isArray(actual) && Array.isArray(expected) && actual.length === expected.length &&
      expected.every(({ host, port, fingerprint }, index) => {
        const hop = actual[index];
        return hop && Object.keys(hop).length === 3 && hop.host === host && hop.port === port &&
          hop.fingerprint === fingerprint;
      });
  }

  function eligible() {
    return serverSetupAllowed() && $("addServerDialog").open && serverSetup.mode === "ssh" &&
      !globalThis.agentFeaturesActive?.() &&
      !serverSetup.recovery && !serverSetup.job;
  }

  function render() {
    const allowed = eligible();
    const visible = allowed && !directSshActive();
    if (!allowed) clearSecrets();
    $("sshRouteChoice").hidden = !visible || enabled();
    $("sshRouteEnable").disabled = probing || serverSetup.busy;
    $("sshRouteEnable").textContent = probing ? "Проверяем шлюз…" : "Настроить цепочку SSH";
    $("sshRouteNotice").textContent = notice;
    $("sshRouteNotice").hidden = !notice;
    $("sshRoutePanel").hidden = !visible || !enabled();
    if (!enabled()) return;
    $("directSshJumpToggle").hidden = true;
    $("directSshJumpPanel").hidden = true;
    $("serverSetupRecovery").hidden = true;
    $("serverSetupInstallPanel").hidden = true;
    $("serverSetupPrepareButton").disabled = true;
    $("sshRouteAdd").disabled = serverSetup.busy || steps.length >= limits.max_hops;
    $("sshRouteReverse").disabled = serverSetup.busy;
    $("sshRouteDisable").disabled = serverSetup.busy;
    const reviewReady = steps.length > 0 && Boolean(confirmed());
    $("serverSetupInspect").disabled ||= !reviewReady;
    if (serverSetup.phase !== "inspect") $("serverSetupInspect").textContent = "Проверить ключ цели через цепочку";
    const ready = reviewReady && matches(serverSetup.reviewed?.hops, confirmed());
    $("serverSetupStatusButton").disabled ||= !ready;
    $("serverSetupDirectTerminalButton").disabled ||= !ready;
    if (serverSetup.phase !== "status") $("serverSetupStatusButton").textContent = "Проверить состояние";
    steps.forEach(({ element, fields, review }, index) => {
      fields.fields.disabled = serverSetup.busy;
      const title = `Переход ${index + 1}`;
      const endpoint = review && (review.host.includes(":") ? `[${review.host}]` : review.host);
      fields.title.textContent = review ? `${title} · ${endpoint}:${review.port}` : title;
      const verified = Boolean(review && fields.trust.checked);
      element.dataset.verified = String(verified);
      fields.title.setAttribute("aria-label", verified ?
        `${fields.title.textContent}, отпечаток сверен` : fields.title.textContent);
      fields.fields.setAttribute("aria-label", title);
      fields.inspect.disabled = !confirmed(index);
      fields.up.disabled = index === 0;
      fields.down.disabled = index === steps.length - 1;
      fields.remove.disabled = steps.length === 1;
      fields.review.hidden = !review;
      fields.login.hidden = !review || !fields.trust.checked;
      fields.keyFields.hidden = fields.method.value !== "private_key";
      fields.passwordLabel.hidden = !fields.keyFields.hidden;
    });
  }

  function invalidateFrom(index) {
    for (const step of steps.slice(index)) {
      step.review = null;
      step.fields.trust.checked = false;
      clearStep(step);
    }
    errorText("");
    serverSetupInvalidate();
  }

  function arrange() {
    $("sshRouteHops").replaceChildren(...steps.map((step) => step.element));
  }

  function move(step, direction) {
    if (serverSetup.busy) return;
    const index = steps.indexOf(step), next = index + direction;
    if (next < 0 || next >= steps.length) return;
    [steps[next], steps[index]] = [steps[index], steps[next]];
    arrange();
    invalidateFrom(Math.min(next, index));
    step.fields.host.focus();
  }

  function add(focus = true) {
    if (serverSetup.busy || !limits || steps.length >= limits.max_hops) return;
    const element = $("sshRouteHopTemplate").content.firstElementChild.cloneNode(true);
    const fields = Object.fromEntries([...element.querySelectorAll("[data-hop]")]
      .map((node) => [node.dataset.hop, node]));
    const step = { element, fields, review: null };
    fields.details.open = focus || steps.length === 0;
    steps.push(step);
    $("sshRouteHops").append(element);
    const invalidate = () => invalidateFrom(steps.indexOf(step));
    fields.host.addEventListener("input", invalidate);
    fields.port.addEventListener("input", invalidate);
    fields.inspect.addEventListener("click", () => { void inspectHop(step); });
    fields.up.addEventListener("click", () => move(step, -1));
    fields.down.addEventListener("click", () => move(step, 1));
    fields.remove.addEventListener("click", () => {
      if (serverSetup.busy || steps.length === 1) return;
      const index = steps.indexOf(step);
      clearStep(step);
      steps.splice(index, 1);
      element.remove();
      invalidateFrom(index);
      steps[Math.min(index, steps.length - 1)].fields.host.focus();
    });
    fields.trust.addEventListener("change", () => {
      const prefix = confirmed(steps.indexOf(step));
      if (fields.trust.checked && step.review && prefix) {
        const { host, port, fingerprint } = step.review;
        serverSetupSavePin(host, port, fingerprint, prefix);
      }
      invalidateFrom(steps.indexOf(step) + 1);
    });
    fields.method.addEventListener("change", () => { clearStep(step); render(); });
    serverSetupInvalidate();
    if (focus) fields.host.focus();
  }

  function problem(code, index) {
    const error = new Error(code);
    error.hop = index + 1;
    return error;
  }

  function wipePayload(hops) {
    hops?.forEach((hop) => { hop.password = hop.private_key = hop.passphrase = ""; });
  }

  async function readCredentials(prefix, seq) {
    const hops = [];
    const snapshot = secretsRevision;
    try {
      for (const [index, pin] of prefix.entries()) {
        const { fields } = steps[index];
        const username = fields.username.value.trim();
        const method = fields.method.value;
        if (!serverSetupUsernamePattern.test(username)) throw problem("ROUTE_USERNAME", index);
        const credentials = { ...pin, username, method, password: "", private_key: "", passphrase: "" };
        hops.push(credentials);
        if (method === "password") {
          credentials.password = fields.password.value;
          if (!credentials.password || credentials.password.length > 1024) throw problem("ROUTE_PASSWORD", index);
        } else if (method === "private_key") {
          const file = fields.file.files?.[0];
          if (!file || file.size < 1 || file.size > 65536) throw problem("ROUTE_KEY", index);
          try { credentials.private_key = await file.text(); } catch { throw problem("ROUTE_KEY", index); }
          if (fields.file.files?.[0] !== file) throw new Error("STALE_REQUEST");
          credentials.passphrase = fields.passphrase.value;
          if (credentials.passphrase.length > 1024) throw problem("ROUTE_PASSPHRASE", index);
        } else throw problem("UNSUPPORTED_AUTH_METHOD", index);
        if (seq !== serverSetup.seq || snapshot !== secretsRevision ||
            !eligible() || !matches(prefix, confirmed(prefix.length)))
          throw new Error("STALE_REQUEST");
      }
      return hops;
    } catch (error) { wipePayload(hops); throw error; }
  }

  function explain(error) {
    const descriptions = {
      ROUTE_USERNAME: "Введите имя пользователя SSH.",
      ROUTE_PASSWORD: "Введите пароль SSH длиной до 1024 символов.",
      ROUTE_KEY: "Выберите читаемый приватный ключ размером до 64 КиБ.",
      ROUTE_PASSPHRASE: "Парольная фраза ключа слишком длинная.",
      ROUTE_TOO_LARGE: "Данные всей цепочки превышают лимит SSH-шлюза.",
    };
    const message = Object.hasOwn(descriptions, error.message) ? descriptions[error.message] : serverSetupExplain(error);
    return Number.isInteger(error.hop) && error.hop >= 1 && error.hop <= steps.length ?
      `Переход ${error.hop}. ${message}` : message;
  }

  function handleError(error, { target = false } = {}) {
    const message = explain(error);
    if (error.message === "HOST_KEY_CHANGED") {
      if (Number.isInteger(error.hop) && error.hop >= 1 && error.hop <= steps.length) {
        invalidateFrom(error.hop - 1);
        steps[error.hop - 1].fields.details.open = true;
      } else if (target) serverSetupInvalidate();
    }
    clearSecrets();
    if (target) serverSetupError(message); else errorText(message);
  }

  async function inspectHop(step) {
    if (!enabled() || !eligible() || serverSetup.busy) return;
    const index = steps.indexOf(step), prefix = confirmed(index);
    if (!prefix || index < 0) return;
    let target;
    try { target = endpoint(step); } catch (error) { errorText(error.message); return; }
    invalidateFrom(index);
    const seq = serverSetup.seq;
    const token = state.token;
    serverSetup.busy = true;
    serverSetupRender();
    let hops;
    try {
      hops = await readCredentials(prefix, seq);
      if (state.token !== token) throw new Error("STALE_REQUEST");
      const reply = await serverSetupApi("/api/v1/browser-ssh/target-host-key", { ...target, hops }, 35000, seq);
      if (!enabled() || state.token !== token || seq !== serverSetup.seq || !eligible()) return;
      if (!directSshHostKeyReplyValid(reply, target) || !matches(reply.hops, prefix))
        throw new Error("INVALID_RESPONSE");
      step.review = { ...target, fingerprint: reply.fingerprint };
      const saved = serverSetupPin(target.host, target.port, prefix);
      step.fields.fingerprint.textContent = reply.fingerprint;
      step.fields.reviewHint.textContent = saved && saved !== reply.fingerprint ?
        "Сохранённый ключ изменился. Сверьте новый отпечаток, прежде чем подтверждать." :
        "Сравните этот отпечаток с ключом в консоли узла или у администратора.";
    } catch (error) {
      if (seq === serverSetup.seq) handleError(error);
    } finally {
      wipePayload(hops);
      if (seq === serverSetup.seq) { serverSetup.busy = false; serverSetupRender(); }
    }
  }

  async function enable() {
    if (!eligible() || probing || serverSetup.busy || enabled()) return;
    probing = true;
    notice = "";
    const seq = serverSetup.seq, token = state.token, attempt = ++revision;
    render();
    try {
      const reply = await serverSetupApi("/api/v1/browser-ssh/route-capabilities", {}, 6000, seq);
      if (attempt !== revision || seq !== serverSetup.seq || state.token !== token || !eligible()) return;
      if (reply?.protocol !== 1 || !Array.isArray(reply.operations) ||
          !operations.every((name) => reply.operations.includes(name)) ||
          !Number.isSafeInteger(reply.max_hops) || reply.max_hops < 2 || reply.max_hops > maxHops ||
          !Number.isSafeInteger(reply.max_body_bytes) || reply.max_body_bytes < 1 || reply.max_body_bytes > 1228800)
        throw new Error("INVALID_RESPONSE");
      directSshJumpClear();
      limits = { max_hops: reply.max_hops, max_body_bytes: reply.max_body_bytes };
      add(false);
      add(false);
      steps[0].fields.host.focus();
    } catch (error) {
      if (attempt === revision && seq === serverSetup.seq) notice =
        [404, 502].includes(error.status) || error.message === "INVALID_RESPONSE" ?
          "Этот SSH-шлюз поддерживает прямое подключение и один переход. Цепочка требует обновления." :
          serverSetupExplain(error);
    } finally {
      if (attempt === revision) { probing = false; render(); }
    }
  }

  $("sshRouteEnable").addEventListener("click", () => { void enable(); });
  $("sshRouteDisable").addEventListener("click", () => {
    reset();
    serverSetupRenderJobs();
    serverSetupInvalidate();
    $("sshRouteEnable").focus();
  });
  $("sshRouteAdd").addEventListener("click", () => add());
  $("sshRouteReverse").addEventListener("click", () => {
    $("serverSetupHost").value = "127.0.0.1";
    $("serverSetupPort").value = "";
    $("sshRouteReverseHelp").hidden = false;
    serverSetupInvalidate();
    $("serverSetupPort").focus();
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) clearSecrets(); });
  globalThis.addEventListener?.("pagehide", clearSecrets);

  return { enabled, reset, render, confirmed, matches, readCredentials, wipePayload, clearSecrets,
    handleError, collapse: () => steps.forEach((step) => { step.fields.details.open = false; }),
    maximumBytes: () => limits?.max_body_bytes };
})();

globalThis.sovagridSshRoute = sshRouteEditor;
