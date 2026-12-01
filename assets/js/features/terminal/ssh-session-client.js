/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

(() => {
  const sessionIdPattern = /^[A-Za-z0-9_-]{12,128}$/;
  const gone = (error) => ["DIRECT_SESSION_NOT_FOUND", "DIRECT_SESSION_CLOSED", "DIRECT_CURSOR_EXPIRED"].includes(error?.message);

  function decodeOutput(data) {
    if (typeof data !== "string" || data.length > 90000 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data)) throw new Error("INVALID_RESPONSE");
    const raw = atob(data);
    if (raw.length > 65536) throw new Error("INVALID_RESPONSE");
    return Uint8Array.from(raw, (char) => char.charCodeAt(0));
  }

  function encodeInput(bytes) {
    let raw = "";
    for (const byte of bytes) raw += String.fromCharCode(byte);
    return btoa(raw);
  }

  function sameRoute(actual, expected) {
    return Array.isArray(actual) && actual.length === expected.length && actual.every((hop, index) =>
      hop && Object.keys(hop).length === 3 && hop.host === expected[index].host &&
      hop.port === expected[index].port && hop.fingerprint === expected[index].fingerprint);
  }

  function wipeCredentials(payload) {
    for (const target of [payload, payload.jump, ...(payload.hops || [])]) {
      if (!target) continue;
      for (const key of ["password", "private_key", "passphrase"])
        if (Object.hasOwn(target, key)) target[key] = "";
    }
  }

  globalThis.createSshTerminalClient = function ({ token, isCurrent, onOutput, onState }) {
    let phase = "idle", sessionId = null, generation = 0, cursor = 0;
    let dimensions = null, queue = [], queuedBytes = 0, draining = null;
    let inputTimer = null, pollTimer = null, pollWake = null, pollRun = 0;
    let pollIdle = false;
    const controllers = new Set();
    const current = (stamp) => stamp === generation && isCurrent();
    const active = (stamp) => current(stamp) && phase === "active" && sessionId !== null;

    function notify(next, { error = null, reason = null, inputUncertain = false } = {}) {
      phase = next;
      onState({ phase, error, reason, inputUncertain });
    }

    function clearInput() {
      for (const bytes of queue) bytes.fill(0);
      queue = [];
      queuedBytes = 0;
      draining = null;
      if (inputTimer) clearTimeout(inputTimer);
      inputTimer = null;
    }

    function stopRequests() {
      pollRun++;
      for (const controller of controllers) controller.abort();
      controllers.clear();
      if (pollTimer) clearTimeout(pollTimer);
      pollWake?.();
      pollTimer = pollWake = null;
    }

    function waitForRead(milliseconds, idle = false) {
      return new Promise((resolve) => {
        const wake = () => {
          clearTimeout(pollTimer);
          pollWake = pollTimer = null;
          pollIdle = false;
          resolve();
        };
        pollIdle = idle;
        pollWake = wake;
        pollTimer = setTimeout(wake, milliseconds);
      });
    }

    function closeRemote(id) {
      if (!id) return;
      void fetch("/api/v1/browser-ssh/direct-terminal/close", {
        method: "POST", credentials: "omit", cache: "no-store", keepalive: true,
        redirect: "error", referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ session_id: id }),
      }).catch(() => {});
    }

    async function post(action, value, stamp, timeoutMs = 16000) {
      if (!current(stamp)) throw new Error("STALE_REQUEST");
      const controller = new AbortController();
      controllers.add(controller);
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const body = JSON.stringify(value);
        if (action === "open") wipeCredentials(value);
        const pending = fetch(`/api/v1/browser-ssh/direct-terminal/${action}`, {
          method: "POST", credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
          headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: `Bearer ${token}` },
          body, signal: controller.signal,
        });
        value = null;
        const response = await pending;
        let reply;
        try { reply = await response.json(); } catch { throw new Error("INVALID_RESPONSE"); }
        if (!response.ok) {
          const error = new Error(typeof reply?.error === "string" ? reply.error : "SSH_UNAVAILABLE");
          error.status = response.status;
          if (typeof reply?.request_id === "string") error.requestId = reply.request_id;
          if (Number.isInteger(reply?.hop)) error.hop = reply.hop;
          throw error;
        }
        return reply;
      } catch (error) {
        if (error.name === "AbortError") throw new Error("SSH_TIMEOUT");
        throw error;
      } finally {
        clearTimeout(timer);
        controllers.delete(controller);
      }
    }

    function pause(error, inputUncertain = false) {
      inputUncertain ||= Boolean(draining);
      clearInput();
      stopRequests();
      if (gone(error)) {
        const id = sessionId;
        sessionId = null;
        closeRemote(id);
        notify("closed", { error, inputUncertain });
      } else notify("disconnected", { error, inputUncertain });
    }

    async function poll(stamp) {
      const run = ++pollRun;
      let previousRead = 0;
      while (active(stamp) && run === pollRun) {
        try {
          // Stay below the gateway's 360 reads/minute limit even when output
          // is continuous. A waiting read still returns as soon as SSH writes.
          const spacing = 200 - (Date.now() - previousRead);
          if (spacing > 0) await waitForRead(spacing);
          if (!active(stamp) || run !== pollRun) return;
          previousRead = Date.now();
          const reply = await post("events", { session_id: sessionId, cursor }, stamp, 26000);
          if (!active(stamp) || run !== pollRun) return;
          if (!Array.isArray(reply?.events) || !Number.isSafeInteger(reply.next_cursor) ||
              reply.next_cursor < cursor || typeof reply.closed !== "boolean") throw new Error("INVALID_RESPONSE");
          let previous = cursor;
          const output = [];
          for (const event of reply.events) {
            if (!Number.isSafeInteger(event?.cursor) || event.cursor <= previous ||
                event.cursor > reply.next_cursor) throw new Error("INVALID_RESPONSE");
            output.push(decodeOutput(event.data));
            previous = event.cursor;
          }
          for (const bytes of output) {
            if (!active(stamp) || run !== pollRun) return;
            onOutput(bytes);
          }
          if (!active(stamp) || run !== pollRun) return;
          cursor = reply.next_cursor;
          if (reply.closed) {
            const id = sessionId;
            const inputUncertain = Boolean(draining);
            sessionId = null;
            clearInput();
            stopRequests();
            closeRemote(id);
            notify("closed", { reason: reply.reason || "REMOTE_CLOSED", inputUncertain });
            return;
          }
          // Older gateways respond immediately instead of waiting for data.
          // Keep their idle backoff, but allow accepted input to wake it.
          if (!reply.events.length && Date.now() - previousRead < 1000) await waitForRead(900, true);
        } catch (error) {
          if (active(stamp) && run === pollRun) pause(error);
          return;
        }
      }
    }

    async function drain(stamp) {
      if (draining || !active(stamp)) return;
      if (inputTimer) clearTimeout(inputTimer);
      inputTimer = null;
      const run = Symbol("ssh-input");
      draining = run;
      try {
        while (queue.length && active(stamp) && draining === run) {
          const chunks = [];
          let length = 0;
          for (const bytes of queue) {
            if (length + bytes.length > 4096) break;
            chunks.push(bytes);
            length += bytes.length;
          }
          const combined = new Uint8Array(length);
          let offset = 0;
          for (const bytes of chunks) { combined.set(bytes, offset); offset += bytes.length; }
          let reply;
          try { reply = await post("input", { session_id: sessionId, data: encodeInput(combined) }, stamp); }
          finally { combined.fill(0); }
          if (!active(stamp) || draining !== run) return;
          if (reply?.accepted !== true) throw new Error("INVALID_RESPONSE");
          if (pollIdle) pollWake?.();
          queue.splice(0, chunks.length);
          queuedBytes -= length;
          for (const bytes of chunks) bytes.fill(0);
        }
      } catch (error) {
        if (active(stamp) && draining === run) pause(error, true);
      } finally { if (draining === run) draining = null; }
    }

    async function resize(cols, rows) {
      const stamp = generation;
      if (!active(stamp) || (dimensions.cols === cols && dimensions.rows === rows)) return false;
      dimensions = { cols, rows };
      try {
        const reply = await post("resize", { session_id: sessionId, cols, rows }, stamp);
        if (!active(stamp)) return false;
        if (reply?.accepted !== true) throw new Error("INVALID_RESPONSE");
        return true;
      } catch (error) {
        if (active(stamp)) notify(phase, { error });
        return false;
      }
    }

    return {
      get phase() { return phase; },
      get sessionId() { return sessionId; },
      async open(payload) {
        if (!["idle", "closed"].includes(phase)) throw new Error("DIRECT_SESSION_ALREADY_OPEN");
        const stamp = ++generation;
        const expected = { fingerprint: payload.fingerprint, jump: payload.jump?.fingerprint,
          hops: payload.hops?.map(({ host, port, fingerprint }) => ({ host, port, fingerprint })) };
        dimensions = { cols: payload.cols, rows: payload.rows };
        cursor = 0;
        notify("opening");
        try {
          const pending = post("open", payload, stamp, 30000);
          payload = null;
          const reply = await pending;
          const validId = sessionIdPattern.test(reply?.session_id || "");
          if (!current(stamp)) {
            if (validId) closeRemote(reply.session_id);
            throw new Error("STALE_REQUEST");
          }
          if (!validId || reply.next_cursor !== 0 || reply.host_key_fingerprint !== expected.fingerprint ||
              (expected.jump && reply.jump_host_key_fingerprint !== expected.jump) ||
              (expected.hops && !sameRoute(reply.hops, expected.hops)) ||
              (reply.expires_at !== undefined && typeof reply.expires_at !== "string" && !Number.isSafeInteger(reply.expires_at))) {
            if (validId) closeRemote(reply.session_id);
            throw new Error("INVALID_RESPONSE");
          }
          sessionId = reply.session_id;
          notify("active");
          // Both consumers can commit the verified connection before output
          // reaches their screen. Credentials never become client state.
          pollTimer = setTimeout(() => { pollTimer = null; if (active(stamp)) void poll(stamp); }, 0);
          return reply;
        } catch (error) {
          if (current(stamp)) notify("closed", { error });
          throw error;
        }
      },
      async send(data) {
        const stamp = generation;
        if (!active(stamp)) return false;
        const bytes = new TextEncoder().encode(data);
        if (!bytes.length) return true;
        if (bytes.length > 4096 || queuedBytes + bytes.length > 16384) {
          bytes.fill(0);
          notify(phase, { error: new Error("INPUT_TOO_LARGE") });
          return false;
        }
        queue.push(bytes);
        queuedBytes += bytes.length;
        if (/[\x00-\x1f\x7f]/.test(data)) void drain(stamp);
        else if (!draining && !inputTimer) inputTimer = setTimeout(() => { inputTimer = null; void drain(stamp); }, 16);
        return true;
      },
      resize,
      resume() {
        const stamp = generation;
        if (phase !== "disconnected" || !sessionId || !current(stamp)) return;
        notify("active");
        void poll(stamp);
      },
      close() {
        const id = sessionId;
        generation++;
        sessionId = null;
        clearInput();
        stopRequests();
        closeRemote(id);
        notify("closed", { reason: "CLIENT_CLOSED" });
      },
    };
  };
})();
