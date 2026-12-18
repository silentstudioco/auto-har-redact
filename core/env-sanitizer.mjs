// Structural .env configuration sanitizer.
// Preserves comments, variable names, quote style, and safe operational settings while redacting secrets and credentials.

import { isSensitiveKeyName, sanitizeInlineText, shannonEntropy } from "./detectors.mjs";
import {
  DEFAULT_LIMITS,
  createTraversalBudget,
  redactSensitiveFieldValue,
  sanitizeStringPayload,
  sanitizeUrlString
} from "./payload-sanitizer.mjs";

const SAFE_OPERATIONAL_VALUES = new Set([
  "true",
  "false",
  "development",
  "staging",
  "production",
  "test",
  "local",
  "debug",
  "info",
  "warn",
  "warning",
  "error",
  "fatal",
  "utf8",
  "utf-8",
  "json",
  "pretty"
]);

function splitUnquotedComment(rawVal) {
  for (let i = 0; i < rawVal.length; i += 1) {
    if (rawVal[i] === "#" && (i === 0 || /\s/.test(rawVal[i - 1]))) {
      return {
        valuePart: rawVal.slice(0, i).trimEnd(),
        commentPart: rawVal.slice(i - (i > 0 ? 1 : 0))
      };
    }
  }
  return { valuePart: rawVal, commentPart: "" };
}

export function sanitizeEnvText(rawText, pseudonymizer, options = {}) {
  if (typeof rawText !== "string") {
    throw new Error("FAIL_CLOSED_INVALID_INPUT: .env content must be a UTF-8 string");
  }
  const maxBytes = options.maxInputBytes ?? DEFAULT_LIMITS.maxInputBytes;
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    throw new Error(`FAIL_CLOSED_SIZE_EXCEEDED: .env size ${byteLen} exceeds ${maxBytes} bytes`);
  }

  const budget = createTraversalBudget(options);
  const lineEnding = rawText.includes("\r\n") ? "\r\n" : "\n";
  const lines = rawText.split(/\r?\n/);
  const outLines = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const loc = `env:L${i + 1}`;
    const trimmed = line.trim();

    if (!trimmed) {
      outLines.push(line);
      continue;
    }
    if (trimmed.startsWith("#")) {
      outLines.push(sanitizeInlineText(line, pseudonymizer, `${loc}.comment`, options));
      continue;
    }

    const match = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)(.*)$/.exec(line);
    if (!match) {
      // Multiline PEM block or non-standard line -> sanitize inline secrets
      if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(line)) {
        let pemBlock = line;
        while (i + 1 < lines.length && !/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(lines[i])) {
          i += 1;
          pemBlock += `${lineEnding}${lines[i]}`;
        }
        outLines.push(pseudonymizer.pseudonymize("SECRET", pemBlock, `${loc}.pem`));
        continue;
      }
      outLines.push(sanitizeInlineText(line, pseudonymizer, loc, options));
      continue;
    }

    const prefix = match[1];
    const key = match[2];
    const eqSep = match[3];
    let rest = match[4];

    let quoteChar = "";
    let innerVal = "";
    let trailingComment = "";

    if ((rest.startsWith("\"") || rest.startsWith("'") || rest.startsWith("`"))) {
      quoteChar = rest[0];
      let closeIdx = rest.indexOf(quoteChar, 1);
      while (closeIdx > 0 && rest[closeIdx - 1] === "\\") {
        closeIdx = rest.indexOf(quoteChar, closeIdx + 1);
      }
      if (closeIdx < 0) {
        // Multiline quoted value
        let combined = rest.slice(1);
        while (i + 1 < lines.length) {
          i += 1;
          const nextLine = lines[i];
          const endPos = nextLine.indexOf(quoteChar);
          if (endIdxValid(nextLine, endPos)) {
            combined += `${lineEnding}${nextLine.slice(0, endPos)}`;
            trailingComment = nextLine.slice(endPos + 1);
            break;
          }
          combined += `${lineEnding}${nextLine}`;
        }
        innerVal = combined;
      } else {
        innerVal = rest.slice(1, closeIdx);
        trailingComment = rest.slice(closeIdx + 1);
      }
    } else {
      const split = splitUnquotedComment(rest);
      innerVal = split.valuePart.trim();
      trailingComment = split.commentPart;
    }

    const cleanComment = trailingComment
      ? sanitizeInlineText(trailingComment, pseudonymizer, `${loc}(${key}).comment`, options)
      : "";

    let sanitizedVal = innerVal;
    const lowerVal = innerVal.toLowerCase();

    if (innerVal.length === 0 || SAFE_OPERATIONAL_VALUES.has(lowerVal) || /^\d{1,6}$/.test(innerVal)) {
      sanitizedVal = innerVal;
    } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(innerVal)) {
      // Connection string / URL: preserve protocol, host, port, db path while redacting user:pass and IPs
      sanitizedVal = sanitizeUrlString(innerVal, pseudonymizer, `${loc}(${key})`, options, budget, 1);
      if (isSensitiveKeyName(key, options.customDenySet) && sanitizedVal === innerVal) {
        sanitizedVal = redactSensitiveFieldValue(key, innerVal, pseudonymizer, `${loc}(${key})`);
      }
    } else if (isSensitiveKeyName(key, options.customDenySet)) {
      sanitizedVal = redactSensitiveFieldValue(key, innerVal, pseudonymizer, `${loc}(${key})`);
    } else {
      sanitizedVal = sanitizeStringPayload(innerVal, pseudonymizer, `${loc}(${key})`, options, budget, 1);
      // Catch unlabeled high-entropy secrets in .env values
      if (
        sanitizedVal === innerVal &&
        innerVal.length >= 24 &&
        !/[\s/]/.test(innerVal) &&
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(innerVal) &&
        shannonEntropy(innerVal) >= 4.2
      ) {
        sanitizedVal = pseudonymizer.pseudonymize("SECRET", innerVal, `${loc}(${key})`);
      }
    }

    const wrapped = quoteChar ? `${quoteChar}${sanitizedVal}${quoteChar}` : sanitizedVal;
    outLines.push(`${prefix}${key}${eqSep}${wrapped}${cleanComment}`);
  }

  return outLines.join(lineEnding);
}

function endIdxValid(str, idx) {
  if (idx < 0) {
    return false;
  }
  return idx === 0 || str[idx - 1] !== "\\";
}
