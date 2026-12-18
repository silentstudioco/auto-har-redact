// Structural JSON and NDJSON (.jsonl) log sanitizer.
// Supports recursive JSON-in-string, URL-encoded strings, Base64 payloads, and strict Fail-Closed validation.

import { DEFAULT_LIMITS, createTraversalBudget, sanitizeValueNode } from "./payload-sanitizer.mjs";

export function sanitizeJsonText(rawText, pseudonymizer, options = {}) {
  if (typeof rawText !== "string") {
    throw new Error("FAIL_CLOSED_INVALID_INPUT: JSON content must be a UTF-8 string");
  }
  const maxBytes = options.maxInputBytes ?? DEFAULT_LIMITS.maxInputBytes;
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    throw new Error(`FAIL_CLOSED_SIZE_EXCEEDED: JSON size ${byteLen} exceeds ${maxBytes} bytes`);
  }

  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error("FAIL_CLOSED_EMPTY_JSON: input is empty");
  }

  const budget = createTraversalBudget(options);

  // Try standard single JSON document first
  try {
    const parsed = JSON.parse(trimmed);
    const cleaned = sanitizeValueNode(parsed, pseudonymizer, "root", options, budget, 0);
    return JSON.stringify(cleaned, null, 2);
  } catch (firstErr) {
    // Check if input is valid newline-delimited JSON (NDJSON / JSONL)
    const lines = rawText.split(/\r?\n/);
    const nonEmptyLines = lines.filter((l) => l.trim().length > 0);
    if (nonEmptyLines.length < 2) {
      throw new Error(`FAIL_CLOSED_MALFORMED_JSON: ${firstErr.message}`);
    }

    const lineEnding = rawText.includes("\r\n") ? "\r\n" : "\n";
    const outLines = lines.map((line, idx) => {
      const t = line.trim();
      if (!t) {
        return "";
      }
      let lineObj;
      try {
        lineObj = JSON.parse(t);
      } catch (lineErr) {
        throw new Error(`FAIL_CLOSED_MALFORMED_NDJSON at line ${idx + 1}: ${lineErr.message}`);
      }
      const cleanedLine = sanitizeValueNode(lineObj, pseudonymizer, `ndjson[${idx}]`, options, budget, 0);
      return JSON.stringify(cleanedLine);
    });
    return outLines.join(lineEnding);
  }
}
