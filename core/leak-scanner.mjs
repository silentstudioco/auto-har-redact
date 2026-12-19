// Independent Second-Pass Leak Scanner & Fail-Closed Gate.
// Re-verifies structural integrity and scans serialized output for any surviving tokens, cookies, credentials, or high-entropy secrets.

import { decodeBase64Utf8, isLikelyJwt, isSensitiveKeyName, shannonEntropy } from "./detectors.mjs";

const PLACEHOLDER_TOKEN_RE = /^(?:AUTH|COOKIE|TOKEN|JWT|SECRET|APIKEY|EMAIL|IPV4|IPV6|IBAN|CARD|USER|URLCRED|CUSTOM)_\d{2,}$/;
const SAFE_AUTH_HEADER_RE = /^(?:(?:Bearer|Basic|Digest|Token|ApiKey|Negotiate|HOBA|Mutual|AWS4-HMAC-SHA256)\s+)?(?:AUTH|JWT|TOKEN|SECRET|APIKEY|COOKIE|CUSTOM)_\d{2,}$/i;

const SECOND_PASS_PATTERNS = [
  { code: "LEAK_PEM_PRIVATE_KEY", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { code: "LEAK_AWS_ACCESS_KEY", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { code: "LEAK_GITHUB_TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b/ },
  { code: "LEAK_GITHUB_PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{30,255}\b/ },
  { code: "LEAK_STRIPE_KEY", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/ },
  { code: "LEAK_STRIPE_WEBHOOK", regex: /\bwhsec_[A-Za-z0-9]{16,128}\b/ },
  { code: "LEAK_SLACK_TOKEN", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,255}\b/ },
  { code: "LEAK_GOOGLE_API_KEY", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { code: "LEAK_OPENAI_STYLE_KEY", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,255}\b/ }
];

const JWT_SCAN_RE = /\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{6,}\b/g;
const URL_CRED_SCAN_RE = /\b[a-z][a-z0-9+.-]*:\/\/([^\s:@/"']{1,128}):([^\s@/"']{1,256})@/gi;

function checkCookiePairsClean(headerValue, lowerHeaderName) {
  const segments = String(headerValue || "").split(";");
  for (let i = 0; i < segments.length; i += 1) {
    const trimmed = segments[i].trim();
    if (!trimmed) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (i > 0 && (lowerHeaderName === "set-cookie" || lowerHeaderName === "set-cookie2")) {
      if (eq < 0) {
        continue;
      }
      const attr = trimmed.slice(0, eq).trim().toLowerCase();
      if (["path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "priority", "partitioned"].includes(attr)) {
        continue;
      }
    }
    const val = eq >= 0 ? trimmed.slice(eq + 1).trim() : trimmed;
    if (val && !PLACEHOLDER_TOKEN_RE.test(val)) {
      return false;
    }
  }
  return true;
}

function scanHarStructure(harObj, findings, options) {
  if (!harObj || !harObj.log || !Array.isArray(harObj.log.entries)) {
    findings.push({ code: "CORRUPT_OUTPUT_HAR", location: "log.entries", detail: "Sanitized HAR lost log.entries array" });
    return;
  }
  harObj.log.entries.forEach((entry, idx) => {
    const sides = [
      { obj: entry?.request, label: `log.entries[${idx}].request` },
      { obj: entry?.response, label: `log.entries[${idx}].response` }
    ];
    for (const side of sides) {
      if (!side.obj) {
        continue;
      }
      if (Array.isArray(side.obj.headers)) {
        side.obj.headers.forEach((h, hIdx) => {
          const name = String(h?.name || "");
          const lower = name.toLowerCase();
          const val = String(h?.value || "").trim();
          if (!val) {
            return;
          }
          if ((lower === "authorization" || lower === "proxy-authorization") && !SAFE_AUTH_HEADER_RE.test(val)) {
            findings.push({
              code: "UNREDACTED_AUTH_HEADER",
              location: `${side.label}.headers[${hIdx}](${name})`,
              detail: "Authorization header still contains non-placeholder value"
            });
          }
          if ((lower === "cookie" || lower === "set-cookie" || lower === "set-cookie2") && !checkCookiePairsClean(val, lower)) {
            findings.push({
              code: "UNREDACTED_COOKIE_HEADER",
              location: `${side.label}.headers[${hIdx}](${name})`,
              detail: "Cookie header still contains raw cookie value"
            });
          }
        });
      }
      if (Array.isArray(side.obj.cookies)) {
        side.obj.cookies.forEach((c, cIdx) => {
          const val = String(c?.value || "").trim();
          if (val && !PLACEHOLDER_TOKEN_RE.test(val)) {
            findings.push({
              code: "UNREDACTED_COOKIE_OBJECT",
              location: `${side.label}.cookies[${cIdx}]`,
              detail: "Structured cookie object still contains raw value"
            });
          }
        });
      }
    }
    const resContent = entry?.response?.content;
    if (resContent && String(resContent.encoding || "").toLowerCase() === "base64" && typeof resContent.text === "string") {
      const decoded = decodeBase64Utf8(resContent.text.trim());
      if (decoded && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(decoded)) {
        scanRawTextPatterns(decoded, `${idx}.response.content(base64)`, findings);
      }
    }
  });
}

function scanRawTextPatterns(text, baseLocation, findings) {
  for (const { code, regex } of SECOND_PASS_PATTERNS) {
    if (regex.test(text)) {
      findings.push({ code, location: baseLocation, detail: `Detected surviving secret pattern (${code})` });
    }
  }

  const jwtMatches = text.match(JWT_SCAN_RE) || [];
  for (const candidate of jwtMatches) {
    if (isLikelyJwt(candidate)) {
      findings.push({
        code: "LEAK_RAW_JWT",
        location: baseLocation,
        detail: "Detected unredacted three-part JWT token in output"
      });
      break;
    }
  }

  URL_CRED_SCAN_RE.lastIndex = 0;
  let credMatch;
  while ((credMatch = URL_CRED_SCAN_RE.exec(text)) !== null) {
    const pass = credMatch[2];
    if (!PLACEHOLDER_TOKEN_RE.test(pass)) {
      findings.push({
        code: "LEAK_URL_PASSWORD",
        location: baseLocation,
        detail: "Detected unredacted password in URL authority"
      });
      break;
    }
  }
}

export function verifySanitizedOutput(outputText, format, options = {}) {
  const findings = [];
  if (typeof outputText !== "string" || outputText.length === 0) {
    return {
      passed: false,
      blocked: true,
      findings: [{ code: "EMPTY_OUTPUT", location: "root", detail: "Sanitized output is empty" }]
    };
  }

  // 1. Structural validity check
  if (format === "har") {
    try {
      const parsedHar = JSON.parse(outputText);
      scanHarStructure(parsedHar, findings, options);
    } catch (err) {
      findings.push({ code: "CORRUPT_OUTPUT_JSON", location: "root", detail: err.message });
    }
  } else if (format === "json") {
    const scanJsonKvDescriptors = (node, loc, depth = 0) => {
      if (!node || typeof node !== "object" || depth > 40) {
        return;
      }
      if (Array.isArray(node)) {
        node.forEach((item, idx) => scanJsonKvDescriptors(item, `${loc}[${idx}]`, depth + 1));
        return;
      }
      const descName = typeof node.key === "string" ? node.key.trim() : (typeof node.name === "string" ? node.name.trim() : "");
      const isSecretType = String(node.type || "").trim().toLowerCase() === "secret";
      if (descName && typeof node.value === "string" && node.value.trim()) {
        const lower = descName.toLowerCase();
        const val = node.value.trim();
        if ((lower === "authorization" || lower === "proxy-authorization") && !SAFE_AUTH_HEADER_RE.test(val)) {
          findings.push({ code: "UNREDACTED_AUTH_HEADER", location: `${loc}.value(${descName})`, detail: "JSON descriptor retains raw auth header" });
        } else if ((lower === "cookie" || lower === "set-cookie" || lower === "set-cookie2") && !checkCookiePairsClean(val, lower)) {
          findings.push({ code: "UNREDACTED_COOKIE_HEADER", location: `${loc}.value(${descName})`, detail: "JSON descriptor retains raw cookie value" });
        } else if (
          isSecretType &&
          lower !== "cookie" &&
          lower !== "set-cookie" &&
          lower !== "set-cookie2" &&
          !SAFE_AUTH_HEADER_RE.test(val) &&
          !PLACEHOLDER_TOKEN_RE.test(val)
        ) {
          findings.push({ code: "UNREDACTED_SECRET_DESCRIPTOR", location: `${loc}.value(${descName})`, detail: "Secret-typed JSON descriptor retains raw value" });
        }
      }
      for (const [k, v] of Object.entries(node)) {
        scanJsonKvDescriptors(v, `${loc}.${k}`, depth + 1);
      }
    };
    try {
      const parsedJson = JSON.parse(outputText);
      scanJsonKvDescriptors(parsedJson, "root");
    } catch {
      const lines = outputText.split(/\r?\n/).filter((l) => l.trim().length > 0);
      for (let i = 0; i < lines.length; i += 1) {
        try {
          JSON.parse(lines[i]);
        } catch (err) {
          findings.push({ code: "CORRUPT_OUTPUT_NDJSON", location: `line:${i + 1}`, detail: err.message });
          break;
        }
      }
    }
  } else if (format === "env") {
    const lines = outputText.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line);
      if (!m) {
        return;
      }
      const key = m[1];
      let val = m[2].trim();
      if ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1).trim();
      }
      if (!val) {
        return;
      }
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(val)) {
        try {
          const parsedUrl = new URL(val);
          if (parsedUrl.password && !PLACEHOLDER_TOKEN_RE.test(decodeURIComponent(parsedUrl.password))) {
            findings.push({
              code: "LEAK_URL_PASSWORD",
              location: `env:L${idx + 1}(${key})`,
              detail: "Sensitive URL password in .env retains raw value"
            });
          }
          for (const [qk, qv] of parsedUrl.searchParams.entries()) {
            if (qv && isSensitiveKeyName(qk, options.customDenySet) && !PLACEHOLDER_TOKEN_RE.test(qv)) {
              findings.push({
                code: "UNREDACTED_ENV_URL_QUERY_SECRET",
                location: `env:L${idx + 1}(${key}.${qk})`,
                detail: `Sensitive URL query parameter ${qk} in .env retains raw value`
              });
            }
          }
          if (parsedUrl.hash && parsedUrl.hash.length > 1) {
            const hashParams = new URLSearchParams(parsedUrl.hash.slice(1));
            for (const [hk, hv] of hashParams.entries()) {
              if (hv && isSensitiveKeyName(hk, options.customDenySet) && !PLACEHOLDER_TOKEN_RE.test(hv)) {
                findings.push({
                  code: "UNREDACTED_ENV_URL_FRAGMENT_SECRET",
                  location: `env:L${idx + 1}(${key}#${hk})`,
                  detail: `Sensitive URL fragment parameter ${hk} in .env retains raw value`
                });
              }
            }
          }
          return;
        } catch {
          // Malformed URL intentionally falls through to sensitive-key and entropy checks below
        }
      }
      if (isSensitiveKeyName(key, options.customDenySet) && !PLACEHOLDER_TOKEN_RE.test(val) && !SAFE_AUTH_HEADER_RE.test(val)) {
        findings.push({
          code: "UNREDACTED_ENV_SECRET",
          location: `env:L${idx + 1}(${key})`,
          detail: `Sensitive .env key ${key} does not hold a pseudonymized placeholder`
        });
      } else if (val.length >= 28 && !/[\s/]/.test(val) && !PLACEHOLDER_TOKEN_RE.test(val) && shannonEntropy(val) >= 4.4) {
        findings.push({
          code: "HIGH_ENTROPY_RESIDUAL",
          location: `env:L${idx + 1}(${key})`,
          detail: `Residual high-entropy value detected in ${key}`
        });
      }
    });
  }

  // 2. Pattern scan across entire serialized output
  scanRawTextPatterns(outputText, "output", findings);

  return {
    passed: findings.length === 0,
    blocked: findings.length > 0,
    findings
  };
}
