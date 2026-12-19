const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-amz-security-token',
  'x-amz-credential',
  'x-amz-signature',
  'x-goog-api-key',
  'api-key',
  'apikey'
]);

const SENSITIVE_KEY_RE = /(^|[_\-.])(authorization|cookie|set-cookie|password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|refresh[_-]?token|id[_-]?token|session|csrf|xsrf|bearer|signature|sig|auth)([_\-.]|$)/i;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._\-~=+/]{8,}\b/gi;
const BASIC_RE = /\bBasic\s+[A-Za-z0-9._\-~=+/]{8,}\b/gi;
const PRIVATE_KEY_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g;
const GENERIC_SECRET_RE = /\b(?:sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z\-_]{20,})\b/g;
const URL_ENCODED_PAIR_RE = /(^|&)([^=&\s]+)=([^&\s]*)/g;
const FORMULA_PREFIX_RE = /^[\t\r\n]*[=+\-@]/;

const MAX_DEPTH = 64;
const MAX_NODES = 200000;
const MAX_STRING_LENGTH = 2_000_000;

function isPlainObject(value) {
  return Object.prototype.toString.call(value) === '[object Object]';
}

function makeRedactionId(kind, map, value) {
  const key = `${kind}:${value}`;
  if (!map.has(key)) {
    const n = String(map.size + 1).padStart(2, '0');
    map.set(key, `${kind}_${n}`);
  }
  return map.get(key);
}

function maskEmail(email, maps) {
  return makeRedactionId('EMAIL', maps.email, email.toLowerCase());
}

function maskIp(ip, maps) {
  return makeRedactionId('IP', maps.ip, ip);
}

function maskToken(token, maps, kind = 'TOKEN') {
  return makeRedactionId(kind, maps.token, token);
}

function looksLikeSecretValue(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (trimmed.length > MAX_STRING_LENGTH) return true;
  if (JWT_RE.test(trimmed)) return true;
  JWT_RE.lastIndex = 0;
  if (BEARER_RE.test(trimmed) || BASIC_RE.test(trimmed)) return true;
  BEARER_RE.lastIndex = 0;
  BASIC_RE.lastIndex = 0;
  if (AWS_KEY_RE.test(trimmed) || GENERIC_SECRET_RE.test(trimmed) || PRIVATE_KEY_RE.test(trimmed)) return true;
  AWS_KEY_RE.lastIndex = 0;
  GENERIC_SECRET_RE.lastIndex = 0;
  PRIVATE_KEY_RE.lastIndex = 0;
  // high-entropy-ish long token heuristic
  if (/^[A-Za-z0-9._\-~=+/]{24,}$/.test(trimmed) && /[A-Za-z]/.test(trimmed) && /[0-9]/.test(trimmed)) {
    return true;
  }
  return false;
}

function redactStringByPatterns(input, maps, stats, contextLabel) {
  let out = String(input);
  let changed = false;

  const replace = (re, replacer, statKey) => {
    re.lastIndex = 0;
    out = out.replace(re, (...args) => {
      changed = true;
      stats[statKey] = (stats[statKey] || 0) + 1;
      return typeof replacer === 'function' ? replacer(...args) : replacer;
    });
    re.lastIndex = 0;
  };

  replace(PRIVATE_KEY_RE, () => '[REDACTED_PRIVATE_KEY]', 'privateKeys');
  replace(JWT_RE, (m) => maskToken(m, maps, 'JWT'), 'jwts');
  replace(BEARER_RE, (m) => `Bearer ${maskToken(m.slice(7).trim(), maps, 'TOKEN')}`, 'bearerTokens');
  replace(BASIC_RE, () => 'Basic [REDACTED]', 'basicAuth');
  replace(AWS_KEY_RE, (m) => maskToken(m, maps, 'CLOUDKEY'), 'cloudKeys');
  replace(GENERIC_SECRET_RE, (m) => maskToken(m, maps, 'SECRET'), 'apiSecrets');
  replace(EMAIL_RE, (m) => maskEmail(m, maps), 'emails');
  replace(IPV4_RE, (m) => maskIp(m, maps), 'ips');

  if (changed) {
    stats.redactedStringFields = (stats.redactedStringFields || 0) + 1;
    stats.contexts[contextLabel] = (stats.contexts[contextLabel] || 0) + 1;
  }
  return out;
}

function decodeBase64ToUtf8(str) {
  const compact = str.replace(/\s+/g, '');
  if (compact.length < 16 || compact.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null;
  try {
    const binary = atob(compact);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    // require mostly printable utf-8-ish content to avoid mangling binaries
    let printable = 0;
    for (const b of bytes) {
      if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) printable++;
    }
    if (printable / bytes.length < 0.85) return null;
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    if (!decoded || decoded.includes('\u0000')) return null;
    return { decoded, bytesLength: bytes.length };
  } catch {
    return null;
  }
}

function encodeUtf8ToBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function maybeRedactBase64String(value, maps, stats, contextLabel) {
  const decoded = decodeBase64ToUtf8(value);
  if (!decoded) return { value, changed: false };
  const sanitizedDecoded = redactEmbeddedText(decoded.decoded, maps, stats, `${contextLabel}:base64`);
  if (sanitizedDecoded !== decoded.decoded) {
    stats.base64Redactions = (stats.base64Redactions || 0) + 1;
    return { value: encodeUtf8ToBase64(sanitizedDecoded), changed: true };
  }
  return { value, changed: false };
}

function redactUrlEncoded(text, maps, stats, contextLabel) {
  if (typeof text !== 'string' || !text.includes('=') || !/[&=]/.test(text)) return { value: text, changed: false };
  // avoid touching full URLs/base64-like strings that happen to contain '='
  if (/^[A-Za-z0-9+/=\s]+$/.test(text) && !text.includes('&')) return { value: text, changed: false };
  let changed = false;
  const out = text.replace(URL_ENCODED_PAIR_RE, (full, prefix, rawKey, rawValue) => {
    let key = rawKey;
    let value = rawValue;
    try { key = decodeURIComponent(rawKey.replace(/\+/g, '%20')); } catch {}
    try { value = decodeURIComponent(rawValue.replace(/\+/g, '%20')); } catch {}
    const keySensitive = SENSITIVE_KEY_RE.test(key);
    let nextValue = value;
    if (keySensitive) {
      nextValue = maskToken(value || `${contextLabel}:${key}`, maps, 'FIELD');
      stats.redactedFields = (stats.redactedFields || 0) + 1;
      changed = true;
    } else {
      const redacted = redactEmbeddedText(value, maps, stats, `${contextLabel}:${key}`);
      if (redacted !== value) {
        nextValue = redacted;
        changed = true;
      }
    }
    const encodedKey = encodeURIComponent(key);
    const encodedValue = encodeURIComponent(nextValue);
    return `${prefix}${encodedKey}=${encodedValue}`;
  });
  if (changed) stats.urlEncodedRedactions = (stats.urlEncodedRedactions || 0) + 1;
  return { value: out, changed };
}

function redactEmbeddedText(text, maps, stats, contextLabel) {
  if (typeof text !== 'string' || text === '') return text;
  let out = text;
  const trimmed = out.trim();

  // nested JSON string
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(out);
      const redacted = redactAny(parsed, maps, stats, `${contextLabel}:json`, 0);
      const serialized = JSON.stringify(redacted.value);
      if (serialized !== JSON.stringify(parsed)) {
        stats.nestedJsonRedactions = (stats.nestedJsonRedactions || 0) + 1;
        return serialized;
      }
    } catch {}
  }

  // URL-encoded bodies
  const urlEncoded = redactUrlEncoded(out, maps, stats, contextLabel);
  out = urlEncoded.value;

  // JWT/base64/patterns
  out = redactStringByPatterns(out, maps, stats, contextLabel);
  if (looksLikeSecretValue(out) && SENSITIVE_KEY_RE.test(contextLabel)) {
    return maskToken(out, maps, 'FIELD');
  }

  // base64 encoded nested payload
  const b64 = maybeRedactBase64String(out, maps, stats, contextLabel);
  out = b64.value;

  return out;
}

function redactAny(value, maps, stats, contextLabel, depth) {
  stats.nodes = (stats.nodes || 0) + 1;
  if (stats.nodes > MAX_NODES) {
    throw new Error('Input is too large or too complex to sanitize safely (node limit exceeded).');
  }
  if (depth > MAX_DEPTH) {
    throw new Error('Input nesting is too deep to sanitize safely (depth limit exceeded).');
  }

  if (typeof value === 'string') {
    return { value: redactEmbeddedText(value, maps, stats, contextLabel), changed: false };
  }
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) {
    return { value, changed: false };
  }
  if (Array.isArray(value)) {
    return {
      value: value.map((item, index) => redactAny(item, maps, stats, `${contextLabel}[${index}]`, depth + 1).value),
      changed: false
    };
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [key, inner] of Object.entries(value)) {
      const lowerKey = key.toLowerCase();
      const nextContext = contextLabel ? `${contextLabel}.${key}` : key;
      if (SENSITIVE_HEADER_NAMES.has(lowerKey) || SENSITIVE_KEY_RE.test(key)) {
        if (typeof inner === 'string' || typeof inner === 'number' || typeof inner === 'boolean' || inner === null) {
          out[key] = maskToken(String(inner ?? ''), maps, SENSITIVE_HEADER_NAMES.has(lowerKey) ? 'HEADER' : 'FIELD');
          stats.redactedFields = (stats.redactedFields || 0) + 1;
          stats.contexts[nextContext] = (stats.contexts[nextContext] || 0) + 1;
          continue;
        }
        // redact object/array under sensitive key but also keep shape
        out[key] = redactAny(inner, maps, stats, nextContext, depth + 1).value;
        if (Array.isArray(inner) || isPlainObject(inner)) {
          // ensure it's not left raw; mark field
          stats.redactedFields = (stats.redactedFields || 0) + 1;
        }
        continue;
      }

      // Special handling for HAR headers/cookies/params arrays
      if ((lowerKey === 'headers' || lowerKey === 'cookies' || lowerKey === 'querystring' || lowerKey === 'params') && Array.isArray(inner)) {
        out[key] = inner.map((entry, index) => {
          if (isPlainObject(entry) && typeof entry.name === 'string') {
            const name = entry.name;
            const entryContext = `${nextContext}[${index}](${name})`;
            if (SENSITIVE_HEADER_NAMES.has(name.toLowerCase()) || SENSITIVE_KEY_RE.test(name)) {
              stats.redactedFields = (stats.redactedFields || 0) + 1;
              stats.contexts[entryContext] = (stats.contexts[entryContext] || 0) + 1;
              const redactedEntry = { ...entry };
              if ('value' in redactedEntry) redactedEntry.value = maskToken(String(redactedEntry.value ?? ''), maps, 'FIELD');
              if ('cookie' in redactedEntry) redactedEntry.cookie = maskToken(String(redactedEntry.cookie ?? ''), maps, 'FIELD');
              for (const k of Object.keys(redactedEntry)) {
                if (k === 'name' || k === 'value' || k === 'cookie') continue;
                redactedEntry[k] = redactAny(redactedEntry[k], maps, stats, `${entryContext}.${k}`, depth + 1).value;
              }
              return redactedEntry;
            }
          }
          return redactAny(entry, maps, stats, `${nextContext}[${index}]`, depth + 1).value;
        });
        continue;
      }

      out[key] = redactAny(inner, maps, stats, nextContext, depth + 1).value;
    }
    return { value: out, changed: false };
  }

  // unsupported type
  return { value: null, changed: false };
}

function collectResidualFindings(text) {
  const findings = [];
  const checks = [
    ['private_key', PRIVATE_KEY_RE],
    ['jwt', JWT_RE],
    ['bearer', BEARER_RE],
    ['aws_key', AWS_KEY_RE],
    ['secret_token', GENERIC_SECRET_RE],
    ['email', EMAIL_RE]
  ];
  for (const [name, re] of checks) {
    re.lastIndex = 0;
    const m = text.match(re);
    re.lastIndex = 0;
    if (m && m.length > 0) {
      findings.push({ type: name, count: m.length });
    }
  }
  return findings;
}

function csvEscape(value) {
  const s = String(value ?? '');
  const dangerous = FORMULA_PREFIX_RE.test(s) || /^[^,\n]*:[=+\-@\t]/.test(s);
  if (dangerous || /[",\n]/.test(s)) {
    const escaped = s.replace(/"/g, '""');
    const prefixed = dangerous ? "'" + escaped : escaped;
    return '"' + prefixed + '"';
  }
  return s;
}

function summarizeContexts(contexts) {
  return Object.entries(contexts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([context, count]) => ({ context, count }));
}

export function redactEnvText(input, options = {}) {
  const maps = { email: new Map(), ip: new Map(), token: new Map() };
  const stats = { redactedFields: 0, contexts: {} };
  const lines = String(input).replace(/\r\n/g, '\n').split('\n');
  const out = [];

  for (const line of lines) {
    if (!line || /^\s*#/.test(line)) {
      out.push(line);
      continue;
    }
    const m = line.match(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*)(.*)$/);
    if (!m) {
      out.push(redactEmbeddedText(line, maps, stats, 'env:line'));
      continue;
    }
    const prefix = m[1];
    let rawValue = m[2];
    let quote = '';
    if ((rawValue.startsWith('"') && rawValue.endsWith('"')) || (rawValue.startsWith("'") && rawValue.endsWith("'"))) {
      quote = rawValue[0];
      rawValue = rawValue.slice(1, -1);
    }
    const keyName = prefix.replace(/^\s*export\s+/, '').split('=')[0].trim();
    let sanitized;
    if (SENSITIVE_KEY_RE.test(keyName) || looksLikeSecretValue(rawValue)) {
      sanitized = maskToken(rawValue || keyName, maps, 'ENV');
      stats.redactedFields = (stats.redactedFields || 0) + 1;
      stats.contexts[`env:${keyName}`] = (stats.contexts[`env:${keyName}`] || 0) + 1;
    } else {
      sanitized = redactEmbeddedText(rawValue, maps, stats, `env:${keyName}`);
    }
    out.push(`${prefix}${quote}${sanitized}${quote}`);
  }

  const redactedText = out.join('\n');
  const verification = collectResidualFindings(redactedText);
  const blocked = verification.length > 0;
  return {
    ok: !blocked,
    blocked,
    kind: 'env',
    redactedText: blocked ? '' : redactedText,
    stats: {
      ...stats,
      contexts: summarizeContexts(stats.contexts)
    },
    verification: {
      passed: !blocked,
      findings: verification
    }
  };
}

export function redactJsonText(input, options = {}) {
  let parsed;
  try {
    parsed = JSON.parse(String(input));
  } catch (err) {
    return {
      ok: false,
      blocked: true,
      kind: 'json',
      redactedText: '',
      error: `Invalid JSON: ${err.message || String(err)}`,
      stats: { redactedFields: 0, contexts: [] },
      verification: { passed: false, findings: [{ type: 'parse_error', count: 1 }] }
    };
  }

  const maps = { email: new Map(), ip: new Map(), token: new Map() };
  const stats = { redactedFields: 0, contexts: {}, nodes: 0 };
  let redacted;
  try {
    redacted = redactAny(parsed, maps, stats, 'root', 0).value;
  } catch (err) {
    return {
      ok: false,
      blocked: true,
      kind: 'json',
      redactedText: '',
      error: err.message || String(err),
      stats: { redactedFields: stats.redactedFields || 0, contexts: summarizeContexts(stats.contexts || {}) },
      verification: { passed: false, findings: [{ type: 'limit_exceeded', count: 1 }] }
    };
  }

  const redactedText = JSON.stringify(redacted, null, 2) + '\n';
  const verification = collectResidualFindings(redactedText);
  const blocked = verification.length > 0;

  // basic structural sanity check
  try {
    JSON.parse(redactedText);
  } catch (err) {
    return {
      ok: false,
      blocked: true,
      kind: 'json',
      redactedText: '',
      error: `Sanitized output became invalid JSON: ${err.message || String(err)}`,
      stats: { ...stats, contexts: summarizeContexts(stats.contexts) },
      verification: { passed: false, findings: [{ type: 'output_parse_error', count: 1 }] }
    };
  }

  return {
    ok: !blocked,
    blocked,
    kind: options.kind || 'json',
    redactedText: blocked ? '' : redactedText,
    stats: {
      redactedFields: stats.redactedFields || 0,
      redactedStringFields: stats.redactedStringFields || 0,
      emails: stats.emails || 0,
      ips: stats.ips || 0,
      jwts: stats.jwts || 0,
      bearerTokens: stats.bearerTokens || 0,
      apiSecrets: stats.apiSecrets || 0,
      urlEncodedRedactions: stats.urlEncodedRedactions || 0,
      base64Redactions: stats.base64Redactions || 0,
      nestedJsonRedactions: stats.nestedJsonRedactions || 0,
      nodes: stats.nodes || 0,
      contexts: summarizeContexts(stats.contexts || {})
    },
    verification: {
      passed: !blocked,
      findings: verification
    }
  };
}

export function detectInputKind(filename = '', content = '') {
  const lower = String(filename).toLowerCase();
  if (lower.endsWith('.har')) return 'har';
  if (lower.endsWith('.env') || lower.includes('.env.')) return 'env';
  if (lower.endsWith('.json')) return 'json';
  const trimmed = String(content).trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && (parsed.log?.entries || parsed.log?.version)) return 'har';
      return 'json';
    } catch {
      return 'json';
    }
  }
  if (/^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=/.m.test(content)) return 'env';
  return 'unknown';
}

export function sanitizeText(input, { filename = '', kind = '' } = {}) {
  const detected = kind || detectInputKind(filename, input);
  if (detected === 'env') return redactEnvText(input, { kind: 'env' });
  if (detected === 'har' || detected === 'json') return redactJsonText(input, { kind: detected });
  return {
    ok: false,
    blocked: true,
    kind: 'unknown',
    redactedText: '',
    error: 'Unsupported file type. Use .har, .json, or .env files.',
    stats: { redactedFields: 0, contexts: [] },
    verification: { passed: false, findings: [{ type: 'unsupported_type', count: 1 }] }
  };
}

export function buildCsvReport(report) {
  const rows = [
    ['field', 'value'],
    ['ok', report.ok],
    ['blocked', report.blocked],
    ['kind', report.kind],
    ['redactedFields', report.stats?.redactedFields ?? 0],
    ['emails', report.stats?.emails ?? 0],
    ['jwts', report.stats?.jwts ?? 0],
    ['bearerTokens', report.stats?.bearerTokens ?? 0],
    ['apiSecrets', report.stats?.apiSecrets ?? 0],
    ['urlEncodedRedactions', report.stats?.urlEncodedRedactions ?? 0],
    ['base64Redactions', report.stats?.base64Redactions ?? 0],
    ['nestedJsonRedactions', report.stats?.nestedJsonRedactions ?? 0],
    ['verificationPassed', report.verification?.passed ?? false]
  ];
  for (const finding of report.verification?.findings || []) {
    rows.push([`finding:${finding.type}`, finding.count]);
  }
  for (const ctx of report.stats?.contexts || []) {
    rows.push([`context:${ctx.context}`, ctx.count]);
  }
  return rows.map((r) => r.map(csvEscape).join(',')).join('\n') + '\n';
}

export const __internal = {
  redactEmbeddedText,
  collectResidualFindings,
  looksLikeSecretValue,
  decodeBase64ToUtf8,
  encodeUtf8ToBase64
};
