/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ATTRIBUTION.md. */
"use strict";

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(value, expectedLength, maximumLength = expectedLength) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > Math.ceil(maximumLength * 4 / 3) + 2) {
    throw new Error("Неверный формат зашифрованного профиля.");
  }
  let bytes;
  try {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
    bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch { throw new Error("Неверный формат зашифрованного профиля."); }
  if ((expectedLength !== null && bytes.length !== expectedLength) || bytes.length > maximumLength || base64UrlEncode(bytes) !== value) {
    throw new Error("Неверный формат зашифрованного профиля.");
  }
  return bytes;
}

function isSealedOutput(output) {
  if (typeof output !== "string") return false;
  // The Hub also returns completed jobs in the generic command history. Hide
  // ciphertext there even after a refresh has discarded the browser key.
  return /"(?:ephemeral_public_key|ciphertext)"\s*:/.test(output);
}

function sealedEnvelope(output) {
  if (!isSealedOutput(output) || output.length > 32768) throw new Error("Зашифрованный профиль отсутствует или повреждён.");
  let envelope;
  try { envelope = JSON.parse(output); }
  catch { throw new Error("Зашифрованный профиль повреждён."); }
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) || envelope.version !== 1 ||
      Object.keys(envelope).sort().join(",") !== "ciphertext,ephemeral_public_key,nonce,salt,version") {
    throw new Error("Неподдерживаемый формат зашифрованного профиля.");
  }
  const publicKey = base64UrlDecode(envelope.ephemeral_public_key, 65);
  if (publicKey[0] !== 4) throw new Error("Неверный ключ зашифрованного профиля.");
  return {
    publicKey, salt: base64UrlDecode(envelope.salt, 16),
    nonce: base64UrlDecode(envelope.nonce, 12),
    ciphertext: base64UrlDecode(envelope.ciphertext, null, 16384),
  };
}

async function decryptSealedProfile(privateKey, output, name, client) {
  const envelope = sealedEnvelope(output);
  if (envelope.ciphertext.length < 17) throw new Error("Зашифрованный профиль пуст.");
  const ephemeralKey = await crypto.subtle.importKey("raw", envelope.publicKey, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sharedSecret = await crypto.subtle.deriveBits({ name: "ECDH", public: ephemeralKey }, privateKey, 256);
  const material = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: envelope.salt, info: new TextEncoder().encode(SEALED_PROFILE_INFO) },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const aad = new TextEncoder().encode(`SovaGrid profile\0${name}\0${client}`);
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: envelope.nonce, additionalData: aad, tagLength: 128 }, aesKey, envelope.ciphertext);
  } catch { throw new Error("Профиль не удалось расшифровать. Запросите его заново."); }
  const bytes = new Uint8Array(plaintext);
  if (!bytes.length || bytes.length > 16384) throw new Error("Получен неверный VPN-профиль.");
  return bytes;
}

function sealedSessionCurrent(exportRequest) {
  return activeSealedExport === exportRequest && state.token === exportRequest.token &&
    state.base === exportRequest.base && String(state.vpnActionJobId) === String(exportRequest.jobId) &&
    String(state.vpnActionJob?.server_id ?? exportRequest.serverId) === String(exportRequest.serverId);
}

async function prepareSealedDownload(exportRequest, job) {
  exportRequest.status = "decrypting";
  renderVpnActionJob();
  let bytes;
  try {
    bytes = await decryptSealedProfile(exportRequest.privateKey, job.output, exportRequest.name, exportRequest.client);
    if (!sealedSessionCurrent(exportRequest)) return;
    exportRequest.file = new File([bytes], `${exportRequest.name}-${exportRequest.client}.conf`, { type: "text/plain" });
    exportRequest.privateKey = null;
    exportRequest.status = "ready";
  } catch {
    if (!sealedSessionCurrent(exportRequest)) return;
    exportRequest.privateKey = null;
    exportRequest.status = "failed";
  } finally {
    if (bytes) bytes.fill(0);
    if (sealedSessionCurrent(exportRequest)) renderVpnActionJob();
  }
}
