// Deterministic structural, pattern, checksum, and Shannon-entropy detectors.
// Pure ES2024 with zero external dependencies.

export const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "set-cookie2",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-amz-security-token",
  "x-csrf-token",
  "x-xsrf-token",
  "csrf-token",
  "xsrf-token",
  "api-key",
  "apikey",
  "private-token",
  "cf-access-jwt-assertion",
  "cf-access-client-secret",
  "x-supabase-auth",
  "x-functions-key",
  "x-hub-signature",
  "x-hub-signature-256",
  "stripe-signature"
]);

const SENSITIVE_KEY_PATTERNS = [
  /(?:^|[_.-])(pass(word|wd|phrase)?|pwd)(?:$|[_.-])/i,
  /(?:^|[_.-])(secret|client_secret|app_secret|webhook_secret|signing_secret)(?:$|[_.-])/i,
  /(?:^|[_.-])(api_?key|access_?key|secret_?key|private_?key|service_role_key)(?:$|[_.-])/i,
  /(?:^|[_.-])(token|access_token|refresh_token|id_token|auth_token|csrf_token|xsrf_token|session_token|bearer)(?:$|[_.-])/i,
  /(?:^|[_.-])(session_?id|jsessionid|phpsessid|sid|connect\.sid|aspsessionid)(?:$|[_.-])/i,
  /(?:^|[_.-])(authorization|cookie|set_cookie)(?:$|[_.-])/i,
  /(?:^|[_.-])(ssn|tax_id|national_id|passport|card_number|cvv|cvc|pin)(?:$|[_.-])/i
];

const SAFE_PUBLIC_KEYS = new Set([
  "public_key",
  "publickey",
  "token_type",
  "expires_in",
  "password_policy",
  "csrf_header_name",
  "cookie_domain",
  "cookie_path",
  "same_site",
  "samesite",
  "httponly",
  "secure",
  "version",
  "mimeType",
  "status",
  "statusText",
  "httpVersion",
  "method"
]);

export function isSensitiveKeyName(key, customDenySet = null) {
  if (!key || typeof key !== "string") {
    return false;
  }
  const trimmed = key.trim();
  const lower = trimmed.toLowerCase();
  if (customDenySet && customDenySet.has(lower)) {
    return true;
  }
  if (SAFE_PUBLIC_KEYS.has(lower)) {
    return false;
  }
  if (SENSITIVE_HEADER_NAMES.has(lower)) {
    return true;
  }
  const snake = trimmed.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  return SENSITIVE_KEY_PATTERNS.some((re) => re.test(snake));
}

export function shannonEntropy(str) {
  if (!str || typeof str !== "string" || str.length === 0) {
    return 0;
  }
  const freq = new Map();
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isValidIban(candidate) {
  const compact = String(candidate || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
    return false;
  }
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    const digits = code >= 65 && code <= 90 ? String(code - 55) : rearranged[i];
    for (let j = 0; j < digits.length; j += 1) {
      remainder = (remainder * 10 + (digits.charCodeAt(j) - 48)) % 97;
    }
  }
  return remainder === 1;
}

export function isValidLuhn(digitsOnly) {
  if (!/^\d{13,19}$/.test(digitsOnly)) {
    return false;
  }
  if (/^(\d)\1+$/.test(digitsOnly)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let d = digitsOnly.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function decodeBase64Utf8(b64) {
  try {
    const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    if (typeof Buffer !== "undefined") {
      const buf = Buffer.from(padded, "base64");
      const text = buf.toString("utf8");
      if (text.includes("\ufffd")) {
        return null;
      }
      return text;
    }
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return decoder.decode(bytes);
  } catch {
    return null;
  }
}

export function encodeBase64Utf8(text) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(String(text), "utf8").toString("base64");
  }
  const bytes = new TextEncoder().encode(String(text));
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function isLikelyJwt(token) {
  if (typeof token !== "string") {
    return false;
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return false;
  }
  if (!parts[0].startsWith("eyJ") || parts[0].length < 8 || parts[1].length < 8 || parts[2].length < 6) {
    return false;
  }
  if (!/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]+$/.test(parts[1]) || !/^[A-Za-z0-9_-]+$/.test(parts[2])) {
    return false;
  }
  const hdr = decodeBase64Utf8(parts[0]);
  if (!hdr) {
    return false;
  }
  try {
    const parsed = JSON.parse(hdr);
    return Boolean(parsed && typeof parsed === "object" && (parsed.alg || parsed.typ || parsed.kid));
  } catch {
    return false;
  }
}

export function sanitizeSpreadsheetCell(value) {
  const str = String(value ?? "");
  if (str.length === 0) {
    return "";
  }
  const first = str[0];
  const trimmedFirst = str.trimStart()[0];
  if (
    first === "=" ||
    first === "+" ||
    first === "-" ||
    first === "@" ||
    first === "\t" ||
    first === "\r" ||
    first === "\n" ||
    trimmedFirst === "=" ||
    trimmedFirst === "+" ||
    trimmedFirst === "-" ||
    trimmedFirst === "@"
  ) {
    return `'${str}`;
  }
  return str;
}

export const KNOWN_SECRET_PATTERNS = [
  { category: "SECRET", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { category: "APIKEY", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { category: "TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b/g },
  { category: "TOKEN", regex: /\bgithub_pat_[A-Za-z0-9_]{30,255}\b/g },
  { category: "APIKEY", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/g },
  { category: "SECRET", regex: /\bwhsec_[A-Za-z0-9]{16,128}\b/g },
  { category: "TOKEN", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,255}\b/g },
  { category: "APIKEY", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: "TOKEN", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,255}\b/g }
];

const JWT_INLINE_REGEX = /\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{6,}\b/g;
const AUTH_SCHEME_REGEX = /\b(Bearer|Basic|Digest|Token|ApiKey)\s+([A-Za-z0-9._~+/=-]{8,})/gi;
const URL_CRED_REGEX = /\b([a-z][a-z0-9+.-]*:\/\/)([^\s:@/"']{1,128}):([^\s@/"']{1,256})@/gi;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g;
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_REGEX = /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b/g;
const IBAN_CANDIDATE_REGEX = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g;
const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]?){13,19}\b/g;

export function sanitizeInlineText(text, pseudonymizer, location = "text", options = {}) {
  if (typeof text !== "string" || text.length === 0) {
    return text;
  }
  const redactEmails = options.redactEmails !== false;
  const redactIps = options.redactIps !== false;
  const redactIbans = options.redactIbans !== false;
  const redactCards = options.redactCards !== false;
  const customRegexList = Array.isArray(options.customRegexList) ? options.customRegexList : [];

  let out = text;

  // 1. PEM blocks and explicit API secret prefixes
  for (const { category, regex } of KNOWN_SECRET_PATTERNS) {
    out = out.replace(regex, (match) => pseudonymizer.pseudonymize(category, match, location));
  }

  // 2. Inline JWT tokens (inspect payload for nested emails/secrets before replacing)
  out = out.replace(JWT_INLINE_REGEX, (match) => {
    if (!isLikelyJwt(match)) {
      return match;
    }
    const parts = match.split(".");
    const payloadStr = decodeBase64Utf8(parts[1]);
    if (payloadStr) {
      sanitizeInlineText(payloadStr, pseudonymizer, `${location}.jwtPayload`, options);
    }
    return pseudonymizer.pseudonymize("JWT", match, location);
  });

  // 3. URL credentials (protocol://user:pass@host)
  out = out.replace(URL_CRED_REGEX, (full, proto, user, pass) => {
    const uTok = pseudonymizer.pseudonymize("USER", user, `${location}.urlUser`);
    const pTok = pseudonymizer.pseudonymize("URLCRED", pass, `${location}.urlPass`);
    return `${proto}${uTok}:${pTok}@`;
  });

  // 4. Auth schemes (Bearer / Basic / Digest / Token / ApiKey)
  out = out.replace(AUTH_SCHEME_REGEX, (full, scheme, credential) => {
    if (/^(AUTH|COOKIE|TOKEN|JWT|SECRET|APIKEY)_\d{2,}$/.test(credential)) {
      return full;
    }
    if (scheme.toLowerCase() === "basic") {
      const decoded = decodeBase64Utf8(credential);
      if (decoded && decoded.includes(":")) {
        const idx = decoded.indexOf(":");
        pseudonymizer.pseudonymize("USER", decoded.slice(0, idx), `${location}.basicUser`);
        pseudonymizer.pseudonymize("SECRET", decoded.slice(idx + 1), `${location}.basicPass`);
      }
      return `${scheme} ${pseudonymizer.pseudonymize("AUTH", credential, location)}`;
    }
    const cat = isLikelyJwt(credential) ? "JWT" : "AUTH";
    return `${scheme} ${pseudonymizer.pseudonymize(cat, credential, location)}`;
  });

  // 5. IBAN (mod-97 verified)
  if (redactIbans) {
    out = out.replace(IBAN_CANDIDATE_REGEX, (match) => {
      if (isValidIban(match)) {
        return pseudonymizer.pseudonymize("IBAN", match.replace(/\s+/g, ""), location);
      }
      return match;
    });
  }

  // 6. Payment card numbers (Luhn verified, minimum 13 digits)
  if (redactCards) {
    out = out.replace(CARD_CANDIDATE_REGEX, (match) => {
      const digits = match.replace(/[ -]/g, "");
      if (digits.length >= 13 && digits.length <= 19 && isValidLuhn(digits)) {
        return pseudonymizer.pseudonymize("CARD", digits, location);
      }
      return match;
    });
  }

  // 7. Emails
  if (redactEmails) {
    out = out.replace(EMAIL_REGEX, (match) => pseudonymizer.pseudonymize("EMAIL", match.toLowerCase(), location));
  }

  // 8. IPv4 and IPv6 addresses
  if (redactIps) {
    out = out.replace(IPV4_REGEX, (match) => {
      if (match === "0.0.0.0" || match === "127.0.0.1") {
        return match;
      }
      return pseudonymizer.pseudonymize("IPV4", match, location);
    });
    out = out.replace(IPV6_REGEX, (match) => {
      if (match === "::1") {
        return match;
      }
      return pseudonymizer.pseudonymize("IPV6", match.toLowerCase(), location);
    });
  }

  // 9. Custom PRO regex rules
  for (const rule of customRegexList) {
    if (rule && rule instanceof RegExp) {
      out = out.replace(rule, (match) => pseudonymizer.pseudonymize("CUSTOM", match, location));
    }
  }

  return out;
}
