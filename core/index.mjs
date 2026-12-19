// Unified public API for auto-har-redact (Browser, Web Worker, MV3 Extension, and Node.js CLI/Tests).

import { sanitizeSpreadsheetCell } from "./detectors.mjs";
import { sanitizeEnvText } from "./env-sanitizer.mjs";
import { sanitizeHarText } from "./har-sanitizer.mjs";
import { sanitizeJsonText } from "./json-sanitizer.mjs";
import { verifySanitizedOutput } from "./leak-scanner.mjs";
import { verifyLicenseKey } from "./license.mjs";
import { SessionPseudonymizer } from "./pseudonymizer.mjs";
import { buildSafeXlsxWorkbook, createZipArchive, extractZipBundle } from "./zip-bundle.mjs";

export const TOOL_VERSION = "1.0.0";

export function detectArtifactFormat(filename = "", content = "") {
  const lower = String(filename || "").toLowerCase().trim();
  if (lower.endsWith(".har")) {
    return "har";
  }
  if (lower === ".env" || lower.endsWith("/.env") || lower.includes(".env.") || lower.endsWith(".env")) {
    return "env";
  }
  if (lower.endsWith(".json") || lower.endsWith(".jsonl") || lower.endsWith(".ndjson")) {
    return "json";
  }
  const trimmed = String(content || "").trimStart();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(content);
      if (parsed && typeof parsed === "object" && parsed.log && Array.isArray(parsed.log.entries)) {
        return "har";
      }
      return "json";
    } catch {
      // Check NDJSON
      const firstLine = trimmed.split(/\r?\n/)[0];
      try {
        JSON.parse(firstLine);
        return "json";
      } catch {
        // Fall through
      }
    }
  }
  if (trimmed.startsWith("[")) {
    return "json";
  }
  return "env";
}

export function normalizeSanitizeOptions(rawOptions = {}) {
  const customDenyFields = Array.isArray(rawOptions.customDenyFields) ? rawOptions.customDenyFields : [];
  const customDenySet = new Set(
    customDenyFields
      .map((f) => String(f || "").trim().toLowerCase())
      .filter(Boolean)
  );
  const customRegexList = [];
  if (Array.isArray(rawOptions.customRegexRules)) {
    for (const rule of rawOptions.customRegexRules) {
      if (rule instanceof RegExp) {
        customRegexList.push(rule);
      } else if (typeof rule === "string" && rule.trim().length > 0 && rule.length <= 256) {
        customRegexList.push(new RegExp(rule, "g"));
      } else if (rule && typeof rule.pattern === "string" && rule.pattern.length <= 256) {
        const flags = typeof rule.flags === "string" && /^[gimsuy]*$/.test(rule.flags) ? rule.flags : "g";
        customRegexList.push(new RegExp(rule.pattern, flags.includes("g") ? flags : `${flags}g`));
      }
    }
  }
  return {
    redactEmails: rawOptions.redactEmails !== false,
    redactIps: rawOptions.redactIps !== false,
    redactIbans: rawOptions.redactIbans !== false,
    redactCards: rawOptions.redactCards !== false,
    maxInputBytes: rawOptions.maxInputBytes,
    maxDepth: rawOptions.maxDepth,
    maxNodes: rawOptions.maxNodes,
    customDenySet,
    customRegexList
  };
}

export function sanitizeArtifact(input) {
  const filename = String(input?.filename || "artifact.har");
  const content = input?.content;
  const pseudonymizer = input?.pseudonymizer instanceof SessionPseudonymizer
    ? input.pseudonymizer
    : new SessionPseudonymizer({ sessionSalt: input?.sessionSalt });
  const options = normalizeSanitizeOptions(input?.options || {});
  const format = input?.format || detectArtifactFormat(filename, content);

  try {
    let sanitizedText;
    if (format === "har") {
      sanitizedText = sanitizeHarText(content, pseudonymizer, options);
    } else if (format === "json") {
      sanitizedText = sanitizeJsonText(content, pseudonymizer, options);
    } else if (format === "env") {
      sanitizedText = sanitizeEnvText(content, pseudonymizer, options);
    } else {
      throw new Error(`FAIL_CLOSED_UNSUPPORTED_FORMAT: ${format}`);
    }

    const verification = verifySanitizedOutput(sanitizedText, format, options);
    const summary = pseudonymizer.getSummary();

    if (!verification.passed) {
      return {
        status: "BLOCKED_FAIL_CLOSED",
        blocked: true,
        filename,
        format,
        output: null,
        summary,
        verification,
        error: `Second-pass verification blocked export (${verification.findings[0].code})`
      };
    }

    return {
      status: "CLEAN_VERIFIED",
      blocked: false,
      filename,
      format,
      output: sanitizedText,
      summary,
      verification
    };
  } catch (err) {
    return {
      status: "BLOCKED_FAIL_CLOSED",
      blocked: true,
      filename,
      format,
      output: null,
      summary: pseudonymizer.getSummary(),
      verification: {
        passed: false,
        blocked: true,
        findings: [{ code: "STRUCTURAL_FAILURE", location: filename, detail: err.message }]
      },
      error: err.message
    };
  }
}

export async function sanitizeBatch(files, batchOptions = {}) {
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error("EMPTY_BATCH: at least one file is required");
  }

  let isPro = false;
  if (batchOptions.licenseKey) {
    const verified = await verifyLicenseKey(batchOptions.licenseKey, batchOptions.licenseVerifyOptions);
    isPro = verified.valid === true;
  }

  if (!isPro && files.length > 1) {
    throw new Error("PRO_LICENSE_REQUIRED: Free tier processes 1 file at a time; activate a PRO v1.x key for batch up to 100 files.");
  }
  if (files.length > 100) {
    throw new Error("BATCH_LIMIT_EXCEEDED: maximum 100 files per batch.");
  }

  const sharedPseudonymizer = new SessionPseudonymizer({ sessionSalt: batchOptions.sessionSalt || "batch-session" });
  const results = [];
  let anyBlocked = false;

  for (const file of files) {
    const res = sanitizeArtifact({
      filename: file.filename,
      content: file.content,
      format: file.format,
      options: batchOptions.options,
      pseudonymizer: sharedPseudonymizer
    });
    if (res.blocked) {
      anyBlocked = true;
    }
    results.push(res);
  }

  return {
    status: anyBlocked ? "BLOCKED_FAIL_CLOSED" : "CLEAN_VERIFIED",
    blocked: anyBlocked,
    tier: isPro ? "PRO" : "FREE",
    results,
    sessionSummary: sharedPseudonymizer.getSummary()
  };
}

export async function sanitizeSupportZipBundle(zipBytes, batchOptions = {}) {
  const verified = await verifyLicenseKey(batchOptions.licenseKey || "", batchOptions.licenseVerifyOptions);
  if (!verified.valid) {
    throw new Error(`PRO_LICENSE_REQUIRED: valid SILENTP1 PRO license key required for .zip Support Bundles (${verified.reason})`);
  }

  const extracted = await extractZipBundle(zipBytes, batchOptions.zipLimits);
  if (extracted.length === 0) {
    throw new Error("EMPTY_ZIP_BUNDLE: archive contains no files");
  }

  const batchInput = extracted.map((entry) => ({
    filename: entry.name,
    content: entry.text
  }));

  const batchResult = await sanitizeBatch(batchInput, { ...batchOptions });
  if (batchResult.blocked) {
    return {
      ...batchResult,
      outputZipBytes: null
    };
  }

  const archiveEntries = batchResult.results.map((r) => ({
    name: r.filename,
    content: r.output
  }));
  const auditJson = buildAuditReportJson(batchResult.results, batchResult.sessionSummary);
  archiveEntries.push({
    name: "REDACTION_AUDIT_SUMMARY.json",
    content: auditJson
  });

  return {
    ...batchResult,
    outputZipBytes: createZipArchive(archiveEntries)
  };
}

export async function previewBatch(files, previewOptions = {}) {
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error("EMPTY_BATCH: at least one file is required");
  }
  if (files.length > 100) {
    throw new Error("BATCH_LIMIT_EXCEEDED: maximum 100 files per batch.");
  }

  const sharedPseudonymizer = new SessionPseudonymizer({ sessionSalt: previewOptions.sessionSalt || "preview-session" });
  const fileSummaries = [];
  const previewEvents = [];
  let anyBlocked = false;
  let prevEventsCount = 0;

  for (const file of files) {
    const res = sanitizeArtifact({
      filename: file.filename,
      content: file.content,
      format: file.format,
      options: previewOptions.options,
      pseudonymizer: sharedPseudonymizer
    });
    const snap = sharedPseudonymizer.getSummary();
    const newSlice = snap.events.slice(prevEventsCount);
    for (const ev of newSlice) {
      previewEvents.push({
        ...ev,
        location: `${res.filename} :: ${ev.location}`
      });
    }
    prevEventsCount = snap.events.length;
    if (res.blocked) {
      anyBlocked = true;
    }
    fileSummaries.push({
      filename: res.filename,
      format: res.format,
      status: res.status,
      blocked: res.blocked,
      redactions: newSlice.length,
      error: res.error || null
    });
  }

  const finalSnap = sharedPseudonymizer.getSummary();
  return {
    previewOnly: true,
    status: anyBlocked ? "BLOCKED_FAIL_CLOSED" : "PREVIEW_READY",
    blocked: anyBlocked,
    tier: "FREE_PREVIEW",
    fileCount: fileSummaries.length,
    files: fileSummaries,
    sessionSummary: {
      ...finalSnap,
      events: previewEvents
    },
    results: null,
    output: null,
    outputZipBytes: null
  };
}

export async function previewSupportZipBundle(zipBytes, previewOptions = {}) {
  const extracted = await extractZipBundle(zipBytes, previewOptions.zipLimits);
  if (extracted.length === 0) {
    throw new Error("EMPTY_ZIP_BUNDLE: archive contains no files");
  }
  const batchInput = extracted.map((entry) => ({
    filename: entry.name,
    content: entry.text
  }));
  return previewBatch(batchInput, previewOptions);
}

export function buildAuditReportJson(fileResults, sessionSummary) {
  const list = Array.isArray(fileResults) ? fileResults : [fileResults];
  const report = {
    tool: "Silent Software Local HAR & Config Sanitizer",
    version: TOOL_VERSION,
    generatedAt: new Date().toISOString(),
    notice: "Deterministic structural redaction and consistent session pseudonymization. Review before external distribution.",
    filesProcessed: list.length,
    allVerifiedClean: list.every((r) => !r.blocked && r.verification?.passed),
    totalsByCategory: sessionSummary?.byCategory || {},
    totalRedactions: sessionSummary?.totalRedactions || 0,
    uniquePlaceholders: sessionSummary?.uniquePlaceholders || 0,
    files: list.map((r) => ({
      filename: sanitizeSpreadsheetCell(r.filename),
      format: r.format,
      status: r.status,
      verificationPassed: Boolean(r.verification?.passed),
      findingCount: r.verification?.findings?.length || 0
    })),
    redactionLocations: (sessionSummary?.events || []).slice(0, 5000).map((ev) => ({
      category: ev.category,
      placeholder: ev.placeholder,
      location: sanitizeSpreadsheetCell(ev.location),
      originalLength: ev.originalLength,
      sessionFingerprint: ev.fingerprint
    }))
  };
  return JSON.stringify(report, null, 2);
}

export function buildAuditReportCsv(sessionSummary) {
  const headers = ["Category", "Placeholder", "Location", "OriginalLength", "SessionFingerprint"];
  const lines = [headers.join(",")];
  for (const ev of sessionSummary?.events || []) {
    const row = [
      ev.category,
      ev.placeholder,
      ev.location,
      String(ev.originalLength),
      ev.fingerprint
    ].map((cell) => {
      const safe = sanitizeSpreadsheetCell(cell).replace(/"/g, "\"\"");
      return `"${safe}"`;
    });
    lines.push(row.join(","));
  }
  return lines.join("\n");
}

export function buildAuditReportXlsx(sessionSummary) {
  const headers = ["Category", "Placeholder", "Location", "OriginalLength", "SessionFingerprint"];
  const rows = (sessionSummary?.events || []).map((ev) => [
    ev.category,
    ev.placeholder,
    ev.location,
    String(ev.originalLength),
    ev.fingerprint
  ]);
  return buildSafeXlsxWorkbook("RedactionAudit", headers, rows);
}

export {
  SessionPseudonymizer,
  sanitizeSpreadsheetCell,
  verifyLicenseKey,
  verifySanitizedOutput,
  extractZipBundle,
  createZipArchive,
  buildSafeXlsxWorkbook
};
