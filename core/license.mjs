// Serverless WebCrypto ECDSA P-256 offline license verification for SILENTP1... PRO v1.x keys.
// Format: SILENTP1.<base64url(payloadJson)>.<base64url(rawR||S64ByteSignature)>

export const DEFAULT_PUBLIC_JWK = Object.freeze({
  kty: "EC",
  crv: "P-256",
  x: "JcgoMKPqqfKEQDc6GR3uxvI9qKfNlNZjhDNWD1kGYJY",
  y: "ADKziTFUC06t4q0wVnXZsUC7Y1ZJ171w4_SlJ6TO5qM",
  ext: true
});

export const LICENSE_PREFIX = "SILENTP1";
export const PRODUCT_ID = "auto-har-redact";

export function base64UrlToBytes(b64url) {
  const normalized = String(b64url).replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(pad);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(padded, "base64"));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  let b64;
  if (typeof Buffer !== "undefined") {
    b64 = Buffer.from(bytes).toString("base64");
  } else {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    b64 = btoa(bin);
  }
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function verifyLicenseKey(licenseKey, options = {}) {
  if (!licenseKey || typeof licenseKey !== "string") {
    return { valid: false, reason: "EMPTY_KEY" };
  }
  const trimmed = licenseKey.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, reason: "INVALID_FORMAT" };
  }

  let payload;
  try {
    const payloadBytes = base64UrlToBytes(parts[1]);
    const payloadJson = new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes);
    payload = JSON.parse(payloadJson);
  } catch {
    return { valid: false, reason: "CORRUPT_PAYLOAD" };
  }

  if (!payload || typeof payload !== "object") {
    return { valid: false, reason: "INVALID_PAYLOAD" };
  }
  if (payload.product !== PRODUCT_ID) {
    return { valid: false, reason: "WRONG_PRODUCT" };
  }
  if (payload.tier !== "PRO" || !String(payload.version || "").startsWith("1.")) {
    return { valid: false, reason: "UNSUPPORTED_TIER_OR_VERSION" };
  }

  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  if (payload.exp !== undefined && payload.exp !== null) {
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
      return { valid: false, reason: "INVALID_EXP_CLAIM" };
    }
    if (payload.exp < nowSec) {
      return { valid: false, reason: "EXPIRED" };
    }
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToBytes(parts[2]);
  } catch {
    return { valid: false, reason: "CORRUPT_SIGNATURE" };
  }
  if (sigBytes.length !== 64) {
    return { valid: false, reason: "INVALID_SIGNATURE_LENGTH" };
  }

  try {
    const publicJwk = options.publicJwk || DEFAULT_PUBLIC_JWK;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const verified = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      cryptoKey,
      sigBytes,
      signedData
    );
    if (!verified) {
      return { valid: false, reason: "BAD_SIGNATURE" };
    }
    return {
      valid: true,
      tier: "PRO",
      licenseId: String(payload.lid || "pro"),
      version: String(payload.version),
      issuedAt: payload.iat || null,
      expiresAt: payload.exp || null
    };
  } catch {
    return { valid: false, reason: "CRYPTO_VERIFY_ERROR" };
  }
}

export async function signLicensePayload(payload, privateJwk) {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const encodedPayload = bytesToBase64Url(payloadBytes);
  const signingInput = `${LICENSE_PREFIX}.${encodedPayload}`;
  const sigBuffer = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    cryptoKey,
    new TextEncoder().encode(signingInput)
  );
  const encodedSig = bytesToBase64Url(new Uint8Array(sigBuffer));
  return `${signingInput}.${encodedSig}`;
}
