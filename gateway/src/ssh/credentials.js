/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../../../ATTRIBUTION.md. */
"use strict";



export function clearCredentials(value) {
  if (!value || typeof value !== "object") return;
  for (const key of ["password", "private_key", "passphrase", "data"]) {
    if (Object.hasOwn(value, key)) value[key] = "";
  }
  if (Object.hasOwn(value, "jump")) clearCredentials(value.jump);
}

export function passwordChallenge(prompt) {
  if (typeof prompt !== "string" || prompt.length > 200 || /[\u0000-\u001f\u007f]/.test(prompt)) return false;
  if (/(?:otp|one[- ]time|verification|security\s+code|2fa|two[- ]factor|authenticator|token|\bpin\b|passphrase|код|однораз|токен|пин)/iu.test(prompt)) {
    return false;
  }
  return /\bpassword\b|пароль/iu.test(prompt);
}
