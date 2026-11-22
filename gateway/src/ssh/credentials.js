/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jigokuraku01
 */
"use strict";



export function clearCredentials(value) {
  if (!value || typeof value !== "object") return;
  const pending = [value], visited = new Set();
  while (pending.length) {
    const item = pending.pop();
    if (!item || typeof item !== "object" || visited.has(item)) continue;
    visited.add(item);
    clearFields(item);
    if (Object.hasOwn(item, "jump")) pending.push(item.jump);
    if (Object.hasOwn(item, "hops") && Array.isArray(item.hops)) {
      for (const hop of item.hops) pending.push(hop);
    }
  }
}

function clearFields(value) {
  for (const key of ["password", "private_key", "passphrase", "data"]) {
    if (Object.hasOwn(value, key)) value[key] = "";
  }
}

export function passwordChallenge(prompt) {
  if (typeof prompt !== "string" || prompt.length > 200 || /[\u0000-\u001f\u007f]/.test(prompt)) return false;
  if (/(?:otp|one[- ]time|verification|security\s+code|2fa|two[- ]factor|authenticator|token|\bpin\b|passphrase|код|однораз|токен|пин)/iu.test(prompt)) {
    return false;
  }
  return /\bpassword\b|пароль/iu.test(prompt);
}
