/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";

import { spawn } from "node:child_process";
import { accessSync, closeSync, constants, fstatSync, openSync } from "node:fs";
import { isAbsolute } from "node:path";

const READY = Buffer.from("SOVAGRID_RUNTIME_ADMISSION_V1\n");
const FLOCK = "/usr/bin/flock";
const CAT = "/bin/cat";

export class RuntimeAdmissionError extends Error {
  constructor() { super("BUSY"); }
}

/** Each child holds a separate shared flock until its request/session owners release it. */
export class RuntimeAdmission {
  constructor({ path = process.env.SOVAGRID_RUNTIME_ADMISSION_LOCK,
    onLost = () => { console.error("SovaGrid runtime admission lost; stopping SSH gateway"); process.exit(70); } } = {}) {
    this.path = path;
    this.onLost = onLost;
    this.requests = 0;
    this.sessions = 0;
  }

  openLock() {
    let fd;
    try {
      if (process.platform !== "linux" || typeof this.path !== "string" || !isAbsolute(this.path)) throw new Error();
      accessSync(FLOCK, constants.X_OK);
      accessSync(CAT, constants.X_OK);
      fd = openSync(this.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.uid !== 0 || stat.gid !== 0 || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o444) throw new Error();
      return fd;
    } catch {
      if (fd !== undefined) closeSync(fd);
      throw new RuntimeAdmissionError();
    }
  }

  health() {
    if (this.path === undefined) return { ok: true };
    closeSync(this.openLock());
    return { ok: true, runtime_admission: "flock-v1" };
  }

  async acquire() {
    if (this.path === undefined) return undefined;
    if (this.requests >= 8) throw new RuntimeAdmissionError();
    const fd = this.openLock();
    this.requests++;
    let holder;
    try {
      holder = new FlockHolder(fd, this.onLost);
      await holder.ready;
      if (!holder.active) throw new RuntimeAdmissionError();
    } catch {
      this.requests--;
      await holder?.stop();
      throw new RuntimeAdmissionError();
    } finally { closeSync(fd); }
    let released = false;
    return {
      retainSession: () => {
        if (released || !holder.active || this.sessions >= 4) throw new RuntimeAdmissionError();
        this.sessions++;
        holder.references++;
        let sessionReleased = false;
        return { release: () => {
          if (sessionReleased) return;
          sessionReleased = true;
          this.sessions--;
          return holder.release();
        } };
      },
      release: () => {
        if (released) return;
        released = true;
        this.requests--;
        return holder.release();
      },
    };
  }
}

class FlockHolder {
  constructor(fd, onLost) {
    this.active = false;
    this.stopping = false;
    this.references = 1;
    // --no-fork leaves one controllable process; cat never reads the lock file.
    this.child = spawn(FLOCK, ["--no-fork", "--shared", "--nonblock", "--conflict-exit-code", "75",
      "/proc/self/fd/3", CAT], { stdio: ["pipe", "pipe", "ignore", fd], shell: false });
    this.closed = new Promise((resolve) => this.child.once("close", resolve));
    this.ready = new Promise((resolve, reject) => {
      let seen = Buffer.alloc(0);
      const fail = () => reject(new RuntimeAdmissionError());
      const timer = setTimeout(() => { fail(); this.stop(); }, 2000);
      timer.unref();
      this.child.once("error", fail);
      this.child.stdin.on("error", () => { if (!this.active) fail(); });
      this.child.stdout.on("data", (chunk) => {
        if (this.active) return;
        seen = Buffer.concat([seen, chunk]);
        if (seen.length > READY.length || !READY.subarray(0, seen.length).equals(seen)) {
          fail(); this.stop(); return;
        }
        if (seen.equals(READY)) {
          clearTimeout(timer);
          this.active = true;
          resolve();
        }
      });
      this.child.once("close", () => {
        clearTimeout(timer);
        const lost = this.active && !this.stopping;
        this.active = false;
        fail();
        if (lost) onLost();
      });
      // Keep stdin open after the readiness echo until the last owner releases.
      this.child.stdin.write(READY);
    });
  }

  release() {
    if (--this.references === 0) return this.stop();
  }

  stop() {
    if (this.stopping) return this.closed;
    this.stopping = true;
    this.child.stdin.end();
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 500);
    timer.unref();
    return this.closed.finally(() => clearTimeout(timer));
  }
}
