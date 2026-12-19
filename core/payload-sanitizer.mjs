// Recursive structural payload sanitizer for nested JSON, URL-encoded forms, multipart bodies, JWTs, and Base64 strings.
// Enforces strict Fail-Closed depth and node-count budgets.

import {
  decodeBase64Utf8,
  encodeBase64Utf8,
  isLikelyJwt,
  isSensitiveKeyName,
  sanitizeInlineText,
  shannonEntropy
} from "./detectors.mjs";

export const DEFAULT_LIMITS = Object.freeze({
  maxInputBytes: 50 * 1024 * 1024,
  maxDepth: 32,
  maxNodes: 250000
});

const COOKIE_ATTRIBUTE_NAMES = new Set([
  "path",
  "domain",
  "expires",
  "max-age",
  "secure",
  "httponly",
  "samesite",
  "priority",
  "partitioned"
]);

export function createTraversalBudget(options = {}) {
  return {
    maxDepth: options.maxDepth ?? DEFAULT_LIMITS.maxDepth,
    maxNodes: options.maxNodes ?? DEFAULT_LIMITS.maxNodes,
    visitedNodes: 0
  };
}

export function tickNode(budget, depth, location) {
  if (depth > budget.maxDepth) {
    throw new Error(`FAIL_CLOSED_MAX_DEPTH_EXCEEDED at ${location} (limit ${budget.maxDepth})`);
  }
  budget.visitedNodes += 1;
  if (budget.visitedNodes > budget.maxNodes) {
    throw new Error(`FAIL_CLOSED_MAX_NODES_EXCEEDED at ${location} (limit ${budget.maxNodes})`);
  }
}

export function sanitizeCookieHeaderValue(headerName, rawValue, pseudonymizer, location) {
  const str = String(rawValue ?? "");
  if (!str.trim()) {
    return str;
  }
  const lowerName = String(headerName || "").toLowerCase();
  const segments = str.split(";");

  if (lowerName === "set-cookie" || lowerName === "set-cookie2") {
    return segments.map((seg, idx) => {
      const trimmed = seg.trim();
      if (!trimmed) {
        return "";
      }
      const eqIdx = trimmed.indexOf("=");
      if (idx === 0) {
        if (eqIdx < 0) {
          return pseudonymizer.pseudonymize("COOKIE", trimmed, `${location}[0]`);
        }
        const cName = trimmed.slice(0, eqIdx).trim();
        const cVal = trimmed.slice(eqIdx + 1).trim();
        const masked = cVal ? pseudonymizer.pseudonymize("COOKIE", cVal, `${location}.${cName}`) : "";
        return `${cName}=${masked}`;
      }
      if (eqIdx < 0) {
        return trimmed;
      }
      const attrName = trimmed.slice(0, eqIdx).trim();
      const attrVal = trimmed.slice(eqIdx + 1).trim();
      if (COOKIE_ATTRIBUTE_NAMES.has(attrName.toLowerCase())) {
        return `${attrName}=${attrVal}`;
      }
      return `${attrName}=${pseudonymizer.pseudonymize("COOKIE", attrVal, `${location}.${attrName}`)}`;
    }).filter(Boolean).join("; ");
  }

  // Request Cookie header: every name=value pair is a cookie
  return segments.map((seg) => {
    const trimmed = seg.trim();
    if (!trimmed) {
      return "";
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx < 0) {
      return pseudonymizer.pseudonymize("COOKIE", trimmed, location);
    }
    const cName = trimmed.slice(0, eqIdx).trim();
    const cVal = trimmed.slice(eqIdx + 1).trim();
    const masked = cVal ? pseudonymizer.pseudonymize("COOKIE", cVal, `${location}.${cName}`) : "";
    return `${cName}=${masked}`;
  }).filter(Boolean).join("; ");
}

export function sanitizeAuthHeaderValue(rawValue, pseudonymizer, location) {
  const trimmed = String(rawValue ?? "").trim();
  if (!trimmed) {
    return trimmed;
  }
  const spaceIdx = trimmed.indexOf(" ");
  if (spaceIdx > 0) {
    const scheme = trimmed.slice(0, spaceIdx);
    const credential = trimmed.slice(spaceIdx + 1).trim();
    if (/^(Bearer|Basic|Digest|Token|ApiKey|Negotiate|HOBA|Mutual|AWS4-HMAC-SHA256)$/i.test(scheme)) {
      if (scheme.toLowerCase() === "basic") {
        const decoded = decodeBase64Utf8(credential);
        if (decoded && decoded.includes(":")) {
          const colon = decoded.indexOf(":");
          pseudonymizer.pseudonymize("USER", decoded.slice(0, colon), `${location}.basicUser`);
          pseudonymizer.pseudonymize("SECRET", decoded.slice(colon + 1), `${location}.basicPass`);
        }
        return `${scheme} ${pseudonymizer.pseudonymize("AUTH", credential, location)}`;
      }
      const cat = isLikelyJwt(credential) ? "JWT" : "AUTH";
      if (cat === "JWT") {
        const parts = credential.split(".");
        const payload = decodeBase64Utf8(parts[1]);
        if (payload) {
          sanitizeInlineText(payload, pseudonymizer, `${location}.jwtPayload`);
        }
      }
      return `${scheme} ${pseudonymizer.pseudonymize(cat, credential, location)}`;
    }
  }
  const cat = isLikelyJwt(trimmed) ? "JWT" : "AUTH";
  return pseudonymizer.pseudonymize(cat, trimmed, location);
}

export function redactSensitiveFieldValue(keyName, rawValue, pseudonymizer, location) {
  if (rawValue === null || rawValue === undefined) {
    return rawValue;
  }
  const str = String(rawValue).trim();
  if (!str) {
    return rawValue;
  }
  const lowerKey = String(keyName || "").toLowerCase();
  if (lowerKey === "cookie" || lowerKey === "set-cookie" || lowerKey === "set-cookie2") {
    return sanitizeCookieHeaderValue(lowerKey, str, pseudonymizer, location);
  }
  if (lowerKey === "authorization" || lowerKey === "proxy-authorization") {
    return sanitizeAuthHeaderValue(str, pseudonymizer, location);
  }
  if (isLikelyJwt(str)) {
    const parts = str.split(".");
    const payload = decodeBase64Utf8(parts[1]);
    if (payload) {
      sanitizeInlineText(payload, pseudonymizer, `${location}.jwtPayload`);
    }
    return pseudonymizer.pseudonymize("JWT", str, location);
  }
  if (lowerKey.includes("cookie") || lowerKey.includes("sid") || lowerKey.includes("session")) {
    return pseudonymizer.pseudonymize("COOKIE", str, location);
  }
  if (lowerKey.includes("api_key") || lowerKey.includes("apikey") || lowerKey.includes("x-api-key")) {
    return pseudonymizer.pseudonymize("APIKEY", str, location);
  }
  if (lowerKey.includes("token") || lowerKey.includes("bearer") || lowerKey.includes("csrf") || lowerKey.includes("xsrf")) {
    return pseudonymizer.pseudonymize("TOKEN", str, location);
  }
  return pseudonymizer.pseudonymize("SECRET", str, location);
}

function looksLikeJsonContainer(str) {
  if (str.length < 2) {
    return false;
  }
  const t = str.trim();
  return (t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"));
}

function looksLikeFormUrlEncoded(str, hintMime = "") {
  if (hintMime.toLowerCase().includes("application/x-www-form-urlencoded")) {
    return str.includes("=");
  }
  if (str.includes("\n") || str.includes(" ") || !str.includes("=")) {
    return false;
  }
  if (/^https?:\/\//i.test(str)) {
    return false;
  }
  const pairs = str.split("&");
  if (pairs.length < 2) {
    return false;
  }
  return pairs.every((p) => /^[A-Za-z0-9_.\[\]%+-]{1,80}=[^\s]*$/.test(p));
}

function trySanitizeBase64String(str, pseudonymizer, location, options, budget, depth) {
  // Handle data:...;base64,... URIs
  const dataUriMatch = /^data:([^;,]+)(?:;charset=[^;,]+)?;base64,([A-Za-z0-9+/=_-]{16,})$/i.exec(str.trim());
  if (dataUriMatch) {
    const mime = dataUriMatch[1].toLowerCase();
    const b64Part = dataUriMatch[2];
    if (mime.includes("json") || mime.startsWith("text/") || mime.includes("xml") || mime.includes("javascript") || mime.includes("form-urlencoded")) {
      const decoded = decodeBase64Utf8(b64Part);
      if (decoded !== null) {
        const cleaned = sanitizeStringPayload(decoded, pseudonymizer, `${location}.dataUri`, options, budget, depth + 1, mime);
        if (cleaned !== decoded) {
          return `data:${dataUriMatch[1]};base64,${encodeBase64Utf8(cleaned)}`;
        }
      }
    }
    return null;
  }

  // Standalone Base64 or Base64URL string (minimum 24 chars, valid alphabet)
  const trimmed = str.trim();
  if (trimmed.length < 24 || trimmed.length > 262144 || trimmed.length % 4 === 1) {
    return null;
  }
  const isUrlSafe = trimmed.includes("-") || trimmed.includes("_") || trimmed.length % 4 !== 0;
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) {
    return null;
  }
  const decoded = decodeBase64Utf8(trimmed);
  if (!decoded || decoded.length < 12) {
    return null;
  }
  // Ensure printable UTF-8 text before treating as structured Base64 text
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(decoded)) {
    return null;
  }
  const cleaned = sanitizeStringPayload(decoded, pseudonymizer, `${location}.b64`, options, budget, depth + 1);
  if (cleaned !== decoded) {
    const reencoded = encodeBase64Utf8(cleaned);
    return isUrlSafe ? reencoded.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "") : reencoded;
  }
  return null;
}

export function sanitizeUrlString(rawUrl, pseudonymizer, location, options, budget, depth) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return rawUrl;
  }
  try {
    const hasProto = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl);
    const base = "https://placeholder.invalid";
    const parsed = hasProto ? new URL(rawUrl) : new URL(rawUrl, base);
    let mutated = false;

    if (parsed.username) {
      parsed.username = pseudonymizer.pseudonymize("USER", decodeURIComponent(parsed.username), `${location}.username`);
      mutated = true;
    }
    if (parsed.password) {
      parsed.password = pseudonymizer.pseudonymize("URLCRED", decodeURIComponent(parsed.password), `${location}.password`);
      mutated = true;
    }
    if (parsed.hostname && options.redactIps !== false) {
      const cleanHost = sanitizeInlineText(parsed.hostname, pseudonymizer, `${location}.host`, options);
      if (cleanHost !== parsed.hostname) {
        parsed.hostname = cleanHost.toLowerCase();
        mutated = true;
      }
    }

    const updatedParams = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      if (isSensitiveKeyName(k, options.customDenySet)) {
        updatedParams.push([k, redactSensitiveFieldValue(k, v, pseudonymizer, `${location}.query.${k}`)]);
        mutated = true;
      } else {
        const cleanVal = sanitizeStringPayload(v, pseudonymizer, `${location}.query.${k}`, options, budget, depth + 1);
        if (cleanVal !== v) {
          mutated = true;
        }
        updatedParams.push([k, cleanVal]);
      }
    }

    if (updatedParams.length > 0 && mutated) {
      parsed.search = "";
      for (const [k, v] of updatedParams) {
        parsed.searchParams.append(k, v);
      }
    }

    if (parsed.hash && parsed.hash.length > 1) {
      const hashBody = parsed.hash.slice(1);
      const cleanHash = sanitizeStringPayload(hashBody, pseudonymizer, `${location}.hash`, options, budget, depth + 1);
      if (cleanHash !== hashBody) {
        parsed.hash = `#${cleanHash}`;
        mutated = true;
      }
    }

    if (!mutated) {
      return sanitizeInlineText(rawUrl, pseudonymizer, location, options);
    }
    if (!hasProto) {
      return `${parsed.pathname}${parsed.search}${parsed.hash}`;
    }
    return parsed.toString();
  } catch {
    return sanitizeInlineText(rawUrl, pseudonymizer, location, options);
  }
}

export function sanitizeFormUrlEncoded(bodyText, pseudonymizer, location, options, budget, depth) {
  tickNode(budget, depth, location);
  const params = new URLSearchParams(bodyText);
  const outParams = new URLSearchParams();
  for (const [k, v] of params.entries()) {
    if (isSensitiveKeyName(k, options.customDenySet)) {
      outParams.append(k, redactSensitiveFieldValue(k, v, pseudonymizer, `${location}.${k}`));
    } else {
      outParams.append(k, sanitizeStringPayload(v, pseudonymizer, `${location}.${k}`, options, budget, depth + 1));
    }
  }
  return outParams.toString();
}

export function sanitizeMultipartText(bodyText, mimeType, pseudonymizer, location, options, budget, depth) {
  tickNode(budget, depth, location);
  const boundaryMatch = /boundary=(?:"([^"]+)"|([^;\s"]+))/i.exec(mimeType || "");
  const rawBoundary = boundaryMatch ? (boundaryMatch[1] || boundaryMatch[2]) : "";
  if (!rawBoundary) {
    return sanitizeInlineText(bodyText, pseudonymizer, location, options);
  }
  const boundary = `--${rawBoundary}`;
  const parts = bodyText.split(boundary);
  const cleanedParts = parts.map((part, idx) => {
    if (!part || part === "--" || part === "--\r\n" || part === "--\n") {
      return part;
    }
    const sep = part.includes("\r\n\r\n") ? "\r\n\r\n" : (part.includes("\n\n") ? "\n\n" : null);
    if (!sep) {
      return sanitizeInlineText(part, pseudonymizer, `${location}.part[${idx}]`, options);
    }
    const sepIdx = part.indexOf(sep);
    const rawHeaders = part.slice(0, sepIdx);
    const rawBody = part.slice(sepIdx + sep.length);
    const trailingCrlf = rawBody.endsWith("\r\n") ? "\r\n" : (rawBody.endsWith("\n") ? "\n" : "");
    const trimmedBody = trailingCrlf ? rawBody.slice(0, -trailingCrlf.length) : rawBody;

    const fieldMatch = /name="([^"]+)"/i.exec(rawHeaders);
    const fieldName = fieldMatch ? fieldMatch[1] : `part_${idx}`;
    const cleanHeaders = sanitizeInlineText(rawHeaders, pseudonymizer, `${location}.${fieldName}.headers`, options);

    let cleanBody;
    if (isSensitiveKeyName(fieldName, options.customDenySet)) {
      cleanBody = redactSensitiveFieldValue(fieldName, trimmedBody, pseudonymizer, `${location}.${fieldName}`);
    } else {
      cleanBody = sanitizeStringPayload(trimmedBody, pseudonymizer, `${location}.${fieldName}`, options, budget, depth + 1);
    }
    return `${cleanHeaders}${sep}${cleanBody}${trailingCrlf}`;
  });
  return cleanedParts.join(boundary);
}

export function sanitizeStringPayload(str, pseudonymizer, location, options = {}, budget = createTraversalBudget(options), depth = 0, hintMime = "") {
  if (typeof str !== "string" || str.length === 0) {
    return str;
  }
  tickNode(budget, depth, location);

  const lowerMime = String(hintMime || "").toLowerCase();

  if (lowerMime.includes("multipart/form-data")) {
    return sanitizeMultipartText(str, hintMime, pseudonymizer, location, options, budget, depth);
  }

  // 1. Nested JSON string inside string
  if (looksLikeJsonContainer(str)) {
    try {
      const parsed = JSON.parse(str);
      const sanitizedObj = sanitizeValueNode(parsed, pseudonymizer, `${location}$json`, options, budget, depth + 1);
      return JSON.stringify(sanitizedObj);
    } catch {
      // Fall through if string is not valid JSON
    }
  }

  // 2. URL-encoded form string
  if (looksLikeFormUrlEncoded(str, lowerMime)) {
    return sanitizeFormUrlEncoded(str, pseudonymizer, location, options, budget, depth + 1);
  }

  // 3. Whole-string JWT
  if (isLikelyJwt(str.trim())) {
    const parts = str.trim().split(".");
    const payload = decodeBase64Utf8(parts[1]);
    if (payload) {
      sanitizeInlineText(payload, pseudonymizer, `${location}.jwtPayload`, options);
    }
    return pseudonymizer.pseudonymize("JWT", str.trim(), location);
  }

  // 4. Base64-encoded structured payload
  const b64Cleaned = trySanitizeBase64String(str, pseudonymizer, location, options, budget, depth);
  if (b64Cleaned !== null) {
    return b64Cleaned;
  }

  // 5. URL string with query parameters or credentials
  if (/^https?:\/\//i.test(str.trim()) && (str.includes("?") || str.includes("@") || str.includes("#"))) {
    return sanitizeUrlString(str, pseudonymizer, location, options, budget, depth);
  }

  // 6. Inline text tokens / PII / secrets
  return sanitizeInlineText(str, pseudonymizer, location, options);
}

export function sanitizeValueNode(node, pseudonymizer, location = "root", options = {}, budget = createTraversalBudget(options), depth = 0) {
  tickNode(budget, depth, location);

  if (node === null || node === undefined) {
    return node;
  }
  if (typeof node === "string") {
    return sanitizeStringPayload(node, pseudonymizer, location, options, budget, depth);
  }
  if (typeof node === "number" || typeof node === "boolean") {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item, idx) => sanitizeValueNode(item, pseudonymizer, `${location}[${idx}]`, options, budget, depth + 1));
  }
  if (typeof node === "object") {
    const out = {};
    const descriptorKey =
      typeof node.key === "string" && node.key.trim()
        ? node.key.trim()
        : (typeof node.name === "string" && node.name.trim() ? node.name.trim() : "");
    const isExplicitSecretDescriptor =
      Boolean(descriptorKey) &&
      (isSensitiveKeyName(descriptorKey, options.customDenySet) ||
        String(node.type || "").trim().toLowerCase() === "secret");

    for (const [key, val] of Object.entries(node)) {
      const childLoc = `${location}.${key}`;
      if (key === "value" && isExplicitSecretDescriptor && typeof val === "string") {
        out[key] = redactSensitiveFieldValue(descriptorKey, val, pseudonymizer, `${location}.value(${descriptorKey})`);
        continue;
      }
      if (isSensitiveKeyName(key, options.customDenySet)) {
        if (val !== null && typeof val === "object") {
          // Redact every leaf string inside a sensitive object such as { headers: ... } or { credentials: ... }
          out[key] = redactAllLeaves(val, key, pseudonymizer, childLoc, budget, depth + 1);
        } else if (typeof val === "boolean" || typeof val === "number") {
          out[key] = val;
        } else {
          out[key] = redactSensitiveFieldValue(key, val, pseudonymizer, childLoc);
        }
      } else if (
        typeof val === "string" &&
        val.length >= 24 &&
        val.length <= 256 &&
        !/\s/.test(val) &&
        !/^https?:\/\//i.test(val) &&
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val) &&
        /(key|sig|hash|nonce|digest|cred|cert|priv)/i.test(key) &&
        shannonEntropy(val) >= 4.25
      ) {
        out[key] = pseudonymizer.pseudonymize("SECRET", val, childLoc);
      } else {
        out[key] = sanitizeValueNode(val, pseudonymizer, childLoc, options, budget, depth + 1);
      }
    }
    return out;
  }
  return node;
}

function redactAllLeaves(node, parentKey, pseudonymizer, location, budget, depth) {
  tickNode(budget, depth, location);
  if (node === null || node === undefined || typeof node === "boolean" || typeof node === "number") {
    return node;
  }
  if (typeof node === "string") {
    return redactSensitiveFieldValue(parentKey, node, pseudonymizer, location);
  }
  if (Array.isArray(node)) {
    return node.map((item, idx) => redactAllLeaves(item, parentKey, pseudonymizer, `${location}[${idx}]`, budget, depth + 1));
  }
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    out[k] = redactAllLeaves(v, k, pseudonymizer, `${location}.${k}`, budget, depth + 1);
  }
  return out;
}
