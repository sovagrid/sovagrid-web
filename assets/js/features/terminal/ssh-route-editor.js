/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

const sshRouteEditor = (() => {
  const maxHops = 16;
  const operations = ["target-host-key", "target-status", "direct-terminal"];
  const steps = [];
  let limits = null, probing = false, revision = 0, secretsRevision = 0, notice = "", reversePreset = false;

  function clearStep(step) {
    for (const name of ["password", "file", "passphrase"]) step.fields[name].value = "";
  }

  function clearSecrets() { secretsRevision++; steps.forEach(clearStep); }
  function enabled() { return limits !== null; }

  function reset() {
    clearReverseTarget();
    clearSecrets();
    revision++;
    probing = false;
    notice = "";
    limits = null;
    steps.length = 0;
    $("sshRouteHops").replaceChildren();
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

  function confirmedPrefix(count = steps.length) {
    const prefix = [];
    for (const step of steps.slice(0, count)) {
      if (!step.review || !step.fields.trust.checked) break;
      const { host, port, fingerprint } = step.review;
      const saved = serverSetupPin(host, port, prefix);
      if (saved && saved !== fingerprint) break;
      prefix.push({ host, port, fingerprint });
    }
    return prefix;
  }

  function confirmed(count = steps.length) {
    const prefix = confirmedPrefix(count);
    return prefix.length === count ? prefix : null;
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
      !globalThis.agentFeaturesActive?.() && !serverSetup.job &&
      (!serverSetup.recovery || serverSetupChainInstallSupported(serverSetup.recovery.hop_count));
  }

  function shownEndpoint(host, port, fallback) {
    try {
      const address = serverSetupSshAddress(host.trim(), port);
      const name = address.host.includes(":") ? `[${address.host}]` : address.host;
      return `${name}:${address.port}`;
    } catch { return fallback; }
  }

  function nextHopLoginHint(reviewedHops) {
    for (const [index, { fields }] of steps.slice(0, reviewedHops).entries()) {
      const hop = `Переход ${index + 1}.`;
      if (!serverSetupUsernamePattern.test(fields.username.value.trim()))
        return `${hop} Введите имя пользователя SSH.`;
      if (fields.method.value === "private_key") {
        if (!fields.file.files?.length) return `${hop} Выберите приватный SSH-ключ.`;
      } else if (!fields.password.value) return `${hop} Введите пароль SSH.`;
    }
    return "";
  }

  function renderGuide(visible, routeReviewed, reviewedHops) {
    const jump = directSshJumpEnabled();
    const hops = enabled() ? steps.map(({ fields }, index) =>
      shownEndpoint(fields.host.value, fields.port.value, `Переход ${index + 1}`)) :
      jump ? [shownEndpoint($("directSshJumpHost").value, $("directSshJumpPort").value, "Промежуточный хост")] : [];
    const host = $("serverSetupHost");
    const port = $("serverSetupPort");
    const loopback = hops.length && ["127.0.0.1", "::1", "localhost"].includes(host.value.trim().toLowerCase());
    const reverseHelp = $("sshRouteReverseHelp");
    reverseHelp.hidden = !loopback;
    reverseHelp.textContent = loopback ?
      `Этот адрес относится к хосту «${hops.at(-1)}». В поле «Порт SSH цели» укажите порт, на котором там уже слушает обратный туннель, например 2202. Обычный SSH-порт этого хоста вводится в настройках перехода.` : "";
    $("sshRouteTargetHelp").hidden = Boolean(loopback);
    $("sshRouteTargetHelp").textContent = hops.length ?
      "Укажите адрес цели, доступный с последнего хоста маршрута. Например, 10.0.0.20 в его локальной сети. Порт цели — её SSH-порт." :
      "Укажите IP или домен машины, к которой Hub может подключиться напрямую. Введите SSH-порт этой машины. Обычно это 22.";
    host.placeholder = hops.length ? "Например, 10.0.0.20" : "server.example.org или IP";
    $("sshRouteGuide").hidden = !visible;
    if (!visible) return;

    const target = shownEndpoint(host.value, port.value, "");
    $("sshRoutePreview").textContent = ["Шлюз панели", ...hops, target || "Целевой сервер"].join(" → ");
    const installer = enabled() && serverSetupChainInstallSupported(steps.length);
    if (enabled()) {
      const installHelp = $("sshRouteInstallHelp");
      const message = installer ?
        "Через эту цепочку можно проверить сервер, открыть терминал и установить Agent." :
        "Через эту цепочку можно проверить сервер и открыть терминал.";
      if (installHelp.textContent !== message) installHelp.textContent = message;
    }

    const loginHint = enabled() && !serverSetup.reviewed ? nextHopLoginHint(reviewedHops) : "";
    let next;
    if (loginHint) next = loginHint;
    else if (!routeReviewed) {
      const hop = enabled() ? `Переход ${reviewedHops + 1}` : "Промежуточный хост";
      next = `${hop}. Укажите адрес, проверьте SSH-ключ и сверьте отпечаток. Затем введите данные SSH.`;
    } else if (!target) next = "Укажите адрес и SSH-порт цели.";
    else if (!serverSetup.reviewed) next = hops.length ?
      "Проверьте ключ конечного сервера через указанный маршрут." : "Проверьте ключ конечного сервера.";
    else if (serverSetup.changedPin || !$("serverSetupTrust").checked)
      next = "Сверьте отпечаток конечного сервера по доверенному источнику.";
    else if (serverSetup.recovery?.hop_count && installer)
      next = "Введите реквизиты цели и переходов заново, затем восстановите установку ниже.";
    else if (serverSetup.kind === "missing" && (!enabled() || installer))
      next = "Для мониторинга подготовьте Agent ниже. Чтобы открыть терминал, введите SSH-доступ снова.";
    else if (serverSetup.kind) next = hops.length ?
      "Для терминала снова введите SSH-доступ к цели и переходам." :
      "Для терминала снова введите SSH-доступ к цели.";
    else if (installer) next = "Введите SSH-доступ к цели и проверьте состояние, чтобы подготовить Agent. Здесь же можно открыть терминал.";
    else if (enabled()) next = "Введите SSH-доступ к цели. По этой цепочке можно открыть терминал или проверить состояние. Для установки Agent выберите прямой маршрут или режим одного перехода.";
    else if (jump) next = "Введите SSH-доступ к цели и повторно к промежуточному хосту. Затем откройте терминал или проверьте состояние для Agent.";
    else next = "Введите SSH-доступ к цели и откройте терминал. Для установки Agent сначала проверьте состояние.";
    const nextHint = $("sshRouteNext");
    if (nextHint.textContent !== next) nextHint.textContent = next;
  }

  function setReverseTarget() {
    const host = $("serverSetupHost");
    if (reversePreset && host.value === "127.0.0.1") return false;
    reversePreset = true;
    host.value = "127.0.0.1";
    $("serverSetupPort").value = "";
    return true;
  }

  function clearReverseTarget() {
    if (!reversePreset) return;
    reversePreset = false;
    if ($("serverSetupHost").value !== "127.0.0.1") return;
    $("serverSetupHost").value = "";
    $("serverSetupPort").value = "22";
  }

  function render() {
    const allowed = eligible();
    const visible = allowed && !directSshActive();
    if (!allowed) clearSecrets();
    $("sshRouteChoice").hidden = !visible || enabled();
    $("sshRouteEnable").disabled = probing || serverSetup.busy;
    $("sshRouteSingleReverse").disabled = probing || serverSetup.busy;
    $("sshRouteEnable").textContent = probing ? "Проверяем шлюз…" : "Два перехода или больше";
    $("sshRouteNotice").textContent = notice;
    $("sshRouteNotice").hidden = !notice;
    $("sshRoutePanel").hidden = !visible || !enabled();
    const prefix = enabled() ? confirmedPrefix() : [];
    const reviewReady = enabled() ? prefix.length > 0 && prefix.length === steps.length :
      !directSshJumpEnabled() || $("directSshJumpTrust").checked;
    renderGuide(visible, reviewReady, prefix.length);
    if (!enabled()) return;
    $("directSshJumpToggle").hidden = true;
    $("directSshJumpPanel").hidden = true;
    $("sshRouteAdd").disabled = serverSetup.busy || steps.length >= limits.max_hops;
    $("sshRouteReverse").disabled = serverSetup.busy;
    $("sshRouteDisable").disabled = serverSetup.busy;
    $("serverSetupInspect").disabled ||= !reviewReady;
    if (serverSetup.phase !== "inspect") $("serverSetupInspect").textContent = "Проверить ключ цели через цепочку";
    const ready = reviewReady && matches(serverSetup.reviewed?.hops, prefix);
    $("serverSetupStatusButton").disabled ||= !ready;
    $("serverSetupDirectTerminalButton").disabled ||= !ready;
    if (serverSetup.phase !== "status") $("serverSetupStatusButton").textContent = "Проверить состояние";
    steps.forEach(({ element, fields, review }, index) => {
      fields.fields.disabled = serverSetup.busy;
      const title = `Переход ${index + 1}`;
      fields.host.placeholder = index === 0 ? "jump.example.org или IP" : "Имя узла или IP";
      fields.addressHint.textContent = index === 0 ?
        "Адрес и SSH-порт хоста, доступного из сети Hub." :
        `Адрес и SSH-порт хоста, доступного из сети перехода ${index}.`;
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
    fields.username.addEventListener("input", render);
    fields.password.addEventListener("input", render);
    fields.file.addEventListener("change", render);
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

  async function readCredentials(prefix, seq, { includeHostKeys = false } = {}) {
    const hops = [];
    const snapshot = secretsRevision;
    try {
      for (const [index, pin] of prefix.entries()) {
        const { fields, review } = steps[index];
        const username = fields.username.value.trim();
        const method = fields.method.value;
        if (!serverSetupUsernamePattern.test(username)) throw problem("ROUTE_USERNAME", index);
        const credentials = { ...pin, username, method, password: "", private_key: "", passphrase: "" };
        if (includeHostKeys) {
          if (!serverSetupHostKeyBlobValid(review?.host_key_blob)) throw problem("ROUTE_HOST_KEY", index);
          credentials.host_key_blob = review.host_key_blob;
        }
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
      ROUTE_HOST_KEY: "Снова проверьте ключ перехода перед установкой.",
      ROUTE_TOO_LARGE: "Данные всей цепочки превышают лимит SSH-шлюза.",
    };
    const message = Object.hasOwn(descriptions, error.message) ? descriptions[error.message] : serverSetupExplain(error);
    return Number.isInteger(error.hop) && error.hop >= 1 && error.hop <= steps.length ?
      `Переход ${error.hop}. ${message}` : message;
  }

  function handleError(error, { target = false, allOnUnknown = false } = {}) {
    const message = explain(error);
    if (error.message === "HOST_KEY_CHANGED") {
      if (Number.isInteger(error.hop) && error.hop >= 1 && error.hop <= steps.length) {
        invalidateFrom(error.hop - 1);
        steps[error.hop - 1].fields.details.open = true;
      } else if (allOnUnknown) invalidateFrom(0);
      else if (target) serverSetupInvalidate();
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
      step.review = { ...target, fingerprint: reply.fingerprint, host_key_blob: reply.host_key_blob };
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
      clearReverseTarget();
      directSshJumpClear();
      limits = { max_hops: reply.max_hops, max_body_bytes: reply.max_body_bytes };
      add(false);
      add(false);
      void serverSetupLoadChainInstaller();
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
  $("sshRouteSingleReverse").addEventListener("click", () => {
    if (!eligible() || serverSetup.busy || enabled()) return;
    if (!setReverseTarget()) return;
    const useJump = $("directSshUseJump");
    if (useJump.checked) serverSetupInvalidate();
    else {
      useJump.checked = true;
      useJump.dispatchEvent(new Event("change"));
    }
    $("directSshJumpHost").focus();
  });
  $("directSshUseJump").addEventListener("change", () => {
    if (!$("directSshUseJump").checked) {
      clearReverseTarget();
      render();
    }
  });
  $("sshRouteReverse").addEventListener("click", () => {
    if (!eligible() || serverSetup.busy || !enabled()) return;
    if (!setReverseTarget()) return;
    serverSetupInvalidate();
    $("serverSetupPort").focus();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) clearSecrets();
    else if (enabled()) render();
  });
  globalThis.addEventListener?.("pagehide", clearSecrets);

  async function restore(hops) {
    if (!Array.isArray(hops) || hops.length < 2 || hops.length > maxHops) return false;
    await enable();
    if (!enabled() || !eligible() || serverSetup.busy || hops.length > limits.max_hops) return false;
    while (steps.length < hops.length) add(false);
    for (const [index, hop] of hops.entries()) {
      const { fields } = steps[index];
      fields.host.value = hop.host; fields.port.value = String(hop.port);
      fields.username.value = hop.username; fields.method.value = hop.method;
    }
    render();
    return true;
  }

  return { enabled, reset, render, confirmed, matches, readCredentials, wipePayload, clearSecrets, restore,
    metadata: () => steps.map(({ fields }) => ({ ...endpoint({ fields }),
      username: fields.username.value.trim(), method: fields.method.value })),
    handleError, collapse: () => steps.forEach((step) => { step.fields.details.open = false; }),
    summary: () => $("sshRoutePreview").textContent,
    maximumBytes: () => limits?.max_body_bytes };
})();

globalThis.sovagridSshRoute = sshRouteEditor;
