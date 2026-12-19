// Browser UI controller for Silent Software Local HAR, .env & JSON Sanitizer.
// Executes inside CSP connect-src 'none'; delegates heavy parsing to Web Worker with automatic local fallback.

import {
  buildAuditReportCsv,
  buildAuditReportJson,
  buildAuditReportXlsx,
  createZipArchive,
  previewBatch,
  previewSupportZipBundle,
  sanitizeArtifact,
  sanitizeBatch,
  sanitizeSupportZipBundle,
  verifyLicenseKey
} from "../core/index.mjs";
import {
  PRO_PRICE_EUR,
  getPrimaryProCheckoutHref,
  getPrimaryProCtaLabel
} from "./commerce-config.mjs";

const DEMO_SAMPLES = {
  har: JSON.stringify({
    log: {
      version: "1.2",
      creator: { name: "DevTools", version: "131.0" },
      entries: [
        {
          startedDateTime: "2026-12-17T09:00:00.000Z",
          time: 42,
          serverIPAddress: "198.51.100.24",
          request: {
            method: "POST",
            url: "https://api.example.test/v1/orders?api_key=demo_query_secret_991&email=alice.qa@example.test",
            httpVersion: "HTTP/2.0",
            headers: [
              { name: "Authorization", value: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZS5xYUBleGFtcGxlLnRlc3QiLCJyb2xlIjoiYWRtaW4ifQ.demo_sig_value" },
              { name: "Cookie", value: "sid=live_session_secret_abc123; prefs=compact" },
              { name: "X-CSRF-Token", value: "csrf_secret_token_778899" }
            ],
            cookies: [
              { name: "sid", value: "live_session_secret_abc123", httpOnly: true, secure: true }
            ],
            queryString: [
              { name: "api_key", value: "demo_query_secret_991" },
              { name: "email", value: "alice.qa@example.test" }
            ],
            postData: {
              mimeType: "application/x-www-form-urlencoded",
              text: "username=alice.qa%40example.test&password=SuperSecretDemoPass!42&iban=DE89370400440532013000"
            }
          },
          response: {
            status: 200,
            statusText: "OK",
            headers: [
              { name: "Set-Cookie", value: "sid=live_session_secret_abc123; Path=/; HttpOnly; Secure; SameSite=Lax" }
            ],
            cookies: [
              { name: "sid", value: "live_session_secret_abc123", path: "/", httpOnly: true, secure: true }
            ],
            content: {
              mimeType: "application/json",
              text: JSON.stringify({
                ok: true,
                contact: "alice.qa@example.test",
                refresh_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZS5xYUBleGFtcGxlLnRlc3QiLCJ0eXAiOiJyZWZyZXNoIn0.refresh_demo_sig"
              })
            }
          }
        }
      ]
    }
  }, null, 2),
  env: [
    "# Staging diagnostic configuration",
    "NODE_ENV=staging",
    "PORT=8080",
    "SUPPORT_EMAIL=alice.qa@example.test",
    "DATABASE_URL=postgres://db_admin:StagingDbPass_9941@198.51.100.24:5432/orders",
    `PAYMENT_API_KEY=${"sk_" + "test_" + "demo99481122334455667788"}`,
    "JWT_SIGNING_SECRET=ultra_secret_hmac_signing_key_demo_2026"
  ].join("\n"),
  json: [
    JSON.stringify({ ts: "2026-12-17T09:10:01Z", level: "error", actor: "alice.qa@example.test", ip: "198.51.100.24", nested: JSON.stringify({ authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.sig1", iban: "DE89370400440532013000" }) }),
    JSON.stringify({ ts: "2026-12-17T09:10:02Z", level: "warn", actor: "alice.qa@example.test", cookie: "sid=live_session_secret_abc123" })
  ].join("\n")
};

const STORAGE_LICENSE_KEY = "silent_har_redact_pro_key";
const STORAGE_PRESET_KEY = "silent_har_redact_preset_v1";

let workerInstance = null;
let reqCounter = 0;
const pendingWorkerCalls = new Map();

function getWorker() {
  if (workerInstance) {
    return workerInstance;
  }
  if (typeof Worker === "undefined") {
    return null;
  }
  try {
    const workerUrl = new URL("../worker/sanitizer-worker.mjs", import.meta.url);
    const w = new Worker(workerUrl, { type: "module" });
    w.addEventListener("message", (ev) => {
      const { id, ok, result, error } = ev.data || {};
      const entry = pendingWorkerCalls.get(id);
      if (!entry) {
        return;
      }
      pendingWorkerCalls.delete(id);
      if (ok) {
        entry.resolve(result);
      } else {
        entry.reject(new Error(error || "Worker error"));
      }
    });
    w.addEventListener("error", () => {
      workerInstance = null;
    });
    workerInstance = w;
    return w;
  } catch {
    return null;
  }
}

async function callEngine(action, payload) {
  const w = getWorker();
  if (w) {
    reqCounter += 1;
    const id = `req_${reqCounter}`;
    return new Promise((resolve, reject) => {
      pendingWorkerCalls.set(id, { resolve, reject });
      w.postMessage({ id, action, payload });
    });
  }
  // Direct in-thread fallback (still 100% local)
  if (action === "VERIFY_LICENSE") {
    return verifyLicenseKey(payload?.licenseKey || "");
  }
  if (action === "SANITIZE_SINGLE") {
    const res = sanitizeArtifact(payload);
    let isPro = false;
    if (payload?.licenseKey) {
      const ver = await verifyLicenseKey(payload.licenseKey);
      isPro = ver.valid === true;
    }
    return {
      ...res,
      auditJson: buildAuditReportJson([res], res.summary),
      auditCsv: buildAuditReportCsv(res.summary),
      auditXlsxBytes: isPro ? buildAuditReportXlsx(res.summary) : null
    };
  }
  if (action === "PREVIEW_BATCH") {
    const res = await previewBatch(payload.files || [], payload);
    return { ...res, auditJson: null, auditCsv: null, auditXlsxBytes: null };
  }
  if (action === "PREVIEW_ZIP") {
    const res = await previewSupportZipBundle(payload.zipBytes, payload);
    return { ...res, auditJson: null, auditCsv: null, auditXlsxBytes: null };
  }
  if (action === "SANITIZE_BATCH") {
    const res = await sanitizeBatch(payload.files, payload);
    return {
      ...res,
      auditJson: buildAuditReportJson(res.results, res.sessionSummary),
      auditCsv: buildAuditReportCsv(res.sessionSummary),
      auditXlsxBytes: buildAuditReportXlsx(res.sessionSummary)
    };
  }
  if (action === "SANITIZE_ZIP") {
    const res = await sanitizeSupportZipBundle(payload.zipBytes, payload);
    return {
      ...res,
      auditJson: buildAuditReportJson(res.results, res.sessionSummary),
      auditCsv: buildAuditReportCsv(res.sessionSummary),
      auditXlsxBytes: buildAuditReportXlsx(res.sessionSummary)
    };
  }
  throw new Error(`Unsupported action ${action}`);
}

function triggerDownload(filename, content, mimeType) {
  const blob = content instanceof Uint8Array
    ? new Blob([content], { type: mimeType })
    : new Blob([String(content)], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function initApp() {
  const root = document.getElementById("sanitizer-app");
  if (!root) {
    return;
  }

  const defaultFormat = root.dataset.defaultFormat || "har";
  const formatSelect = document.getElementById("format-select");
  const inputArea = document.getElementById("raw-input");
  const outputArea = document.getElementById("sanitized-output");
  const fileInput = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  const statusBanner = document.getElementById("status-banner");
  const summaryBody = document.getElementById("summary-tbody");
  const reviewConfirm = document.getElementById("review-confirm");
  const downloadCleanBtn = document.getElementById("btn-download-clean");
  const downloadAuditJsonBtn = document.getElementById("btn-audit-json");
  const downloadAuditCsvBtn = document.getElementById("btn-audit-csv");
  const downloadAuditXlsxBtn = document.getElementById("btn-audit-xlsx");
  const copyCleanBtn = document.getElementById("btn-copy-clean");
  const runBtn = document.getElementById("btn-sanitize");
  const sampleBtn = document.getElementById("btn-load-sample");
  const sampleZipBtn = document.getElementById("btn-load-sample-zip");
  const clearBtn = document.getElementById("btn-clear");

  const optEmails = document.getElementById("opt-emails");
  const optIps = document.getElementById("opt-ips");
  const optIbans = document.getElementById("opt-ibans");
  const customDenyInput = document.getElementById("custom-deny-fields");
  const customRegexInput = document.getElementById("custom-regex-rules");
  const licenseInput = document.getElementById("license-key-input");
  const activateLicenseBtn = document.getElementById("btn-verify-license");
  const licenseBadge = document.getElementById("license-status");
  const buyProBtn = document.getElementById("btn-buy-pro");
  const demoPresetBtn = document.getElementById("btn-load-demo-preset");
  const exportPresetBtn = document.getElementById("btn-export-preset");
  const importPresetInput = document.getElementById("import-preset-input");

  if (buyProBtn) {
    buyProBtn.href = getPrimaryProCheckoutHref();
    buyProBtn.textContent = getPrimaryProCtaLabel();
  }

  let currentArtifactName = `capture.${defaultFormat === "env" ? "env" : (defaultFormat === "json" ? "json" : "har")}`;
  let lastResult = null;
  let pendingFiles = null;
  let activeLicenseKey = "";
  let proActive = false;

  if (formatSelect && defaultFormat) {
    formatSelect.value = defaultFormat;
  }

  // Restore saved license & preset from localStorage
  try {
    const savedKey = localStorage.getItem(STORAGE_LICENSE_KEY);
    if (savedKey && licenseInput) {
      licenseInput.value = savedKey;
      callEngine("VERIFY_LICENSE", { licenseKey: savedKey }).then((ver) => {
        if (ver.valid) {
          proActive = true;
          activeLicenseKey = savedKey;
          if (licenseBadge) {
            licenseBadge.textContent = `PRO v${ver.version} Active (${ver.licenseId})`;
            licenseBadge.className = "badge badge-secure";
          }
          updateExportButtons();
        }
      }).catch(() => {});
    }
    const savedPreset = localStorage.getItem(STORAGE_PRESET_KEY);
    if (savedPreset) {
      const parsed = JSON.parse(savedPreset);
      if (customDenyInput && Array.isArray(parsed.customDenyFields)) {
        customDenyInput.value = parsed.customDenyFields.join(", ");
      }
      if (customRegexInput && Array.isArray(parsed.customRegexRules)) {
        customRegexInput.value = parsed.customRegexRules.join("\n");
      }
    }
  } catch {
    // Ignore storage unavailability in strict private browsing
  }

  function readCurrentOptions() {
    const customDenyFields = (customDenyInput?.value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const customRegexRules = (customRegexInput?.value || "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      redactEmails: optEmails ? optEmails.checked : true,
      redactIps: optIps ? optIps.checked : true,
      redactIbans: optIbans ? optIbans.checked : true,
      customDenyFields: proActive ? customDenyFields : customDenyFields.slice(0, 3),
      customRegexRules: proActive ? customRegexRules : []
    };
  }

  function updateExportButtons() {
    const ready = Boolean(lastResult && !lastResult.blocked && reviewConfirm?.checked);
    if (downloadCleanBtn) {
      downloadCleanBtn.disabled = !ready;
    }
    if (copyCleanBtn) {
      copyCleanBtn.disabled = !ready || Boolean(lastResult?.outputZipBytes);
    }
    const hasAudit = Boolean(lastResult && lastResult.auditJson);
    if (downloadAuditJsonBtn) {
      downloadAuditJsonBtn.disabled = !hasAudit;
    }
    if (downloadAuditCsvBtn) {
      downloadAuditCsvBtn.disabled = !hasAudit;
    }
    if (downloadAuditXlsxBtn) {
      downloadAuditXlsxBtn.disabled = !hasAudit || !proActive;
    }
  }

  function renderSummary(summary, statusText, isBlocked, isPreview = false) {
    if (statusBanner) {
      statusBanner.textContent = statusText;
      statusBanner.className = isPreview
        ? "status-banner status-preview"
        : (isBlocked ? "status-banner status-blocked" : "status-banner status-ok");
    }
    if (!summaryBody) {
      return;
    }
    summaryBody.replaceChildren();
    const events = summary?.events || [];
    if (events.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "No sensitive fields matched in this artifact.";
      tr.appendChild(td);
      summaryBody.appendChild(tr);
      return;
    }
    events.slice(0, 150).forEach((ev) => {
      const tr = document.createElement("tr");
      for (const val of [ev.category, ev.placeholder, ev.location, `${ev.originalLength} chars`]) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      summaryBody.appendChild(tr);
    });
  }

  async function runTextSanitization() {
    const content = inputArea?.value || "";
    if (!content.trim()) {
      renderSummary(null, "Paste or drop a .har, .env, or .json artifact first.", true);
      return;
    }
    const chosenFormat = formatSelect?.value === "auto" ? undefined : formatSelect?.value;
    pendingFiles = null;
    const res = await callEngine("SANITIZE_SINGLE", {
      filename: currentArtifactName,
      content,
      format: chosenFormat,
      licenseKey: activeLicenseKey,
      options: readCurrentOptions(),
      sessionSalt: "browser-session"
    });
    lastResult = res;
    if (res.blocked) {
      if (outputArea) {
        outputArea.value = "";
      }
      renderSummary(res.summary, `FAIL-CLOSED BLOCKED: ${res.error || "Structural or second-pass check failed."}`, true);
    } else {
      if (outputArea) {
        outputArea.value = res.output;
      }
      renderSummary(
        res.summary,
        `Verified Clean (${res.format.toUpperCase()}): ${res.summary.totalRedactions} redactions (${res.summary.uniquePlaceholders} unique pseudonyms). Confirm review below to export.`,
        false
      );
    }
    updateExportButtons();
  }

  async function handleFilesSelected(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) {
      return;
    }
    if (files.length === 1 && files[0].name.toLowerCase().endsWith(".zip")) {
      pendingFiles = files;
      const buf = new Uint8Array(await files[0].arrayBuffer());
      if (!proActive) {
        try {
          const prev = await callEngine("PREVIEW_ZIP", {
            zipBytes: buf,
            options: readCurrentOptions(),
            sessionSalt: "zip-preview-session"
          });
          lastResult = null;
          if (outputArea) {
            const lines = [
              `// === LOCAL PRO PREVIEW: ${files[0].name} (${prev.fileCount} files scanned in-browser, 0 bytes uploaded) ===`,
              `// Total sensitive values detected: ${prev.sessionSummary.totalRedactions} (${prev.sessionSummary.uniquePlaceholders} correlated session pseudonyms)`,
              "",
              ...prev.files.map((f) => `- ${f.filename} [${f.format.toUpperCase()}] -> ${f.blocked ? `BLOCKED (${f.error || "check failed"})` : `${f.redactions} redactions ready`}`),
              "",
              `Unlock PRO v1.x (${PRO_PRICE_EUR} EUR one-time) below and paste your offline SILENTP1... key to export the sanitized .zip Support Bundle and formula-safe .xlsx Audit Summary immediately.`
            ];
            outputArea.value = lines.join("\n");
          }
          renderSummary(
            prev.sessionSummary,
            `Local Support Bundle Preview: ${prev.sessionSummary.totalRedactions} secrets/PII items detected across ${prev.fileCount} files in ${files[0].name}. Activate PRO v1.x (${PRO_PRICE_EUR} EUR one-time) below to export clean .zip & .xlsx.`,
            prev.blocked,
            !prev.blocked
          );
        } catch (err) {
          lastResult = null;
          renderSummary(null, err.message, true);
        }
        licenseInput?.focus();
        updateExportButtons();
        return;
      }
      try {
        const res = await callEngine("SANITIZE_ZIP", {
          zipBytes: buf,
          licenseKey: activeLicenseKey,
          options: readCurrentOptions(),
          sessionSalt: "zip-session"
        });
        lastResult = { ...res, isZip: true, zipFilename: `sanitized-${files[0].name}` };
        if (outputArea) {
          outputArea.value = res.auditJson;
        }
        renderSummary(
          res.sessionSummary,
          res.blocked
            ? "FAIL-CLOSED BLOCKED: One or more files inside the Support Bundle failed verification."
            : `Support Bundle Verified (${res.results.length} files, ${res.sessionSummary.totalRedactions} redactions). Confirm review to download sanitized .zip.`,
          res.blocked
        );
      } catch (err) {
        lastResult = null;
        renderSummary(null, err.message, true);
      }
      updateExportButtons();
      return;
    }

    if (files.length > 1) {
      pendingFiles = files;
      try {
        const loaded = await Promise.all(files.map(async (f) => ({
          filename: f.name,
          content: await f.text()
        })));
        if (!proActive) {
          const prev = await callEngine("PREVIEW_BATCH", {
            files: loaded,
            options: readCurrentOptions(),
            sessionSalt: "batch-preview-session"
          });
          lastResult = null;
          if (outputArea) {
            const lines = [
              `// === LOCAL PRO BATCH PREVIEW (${prev.fileCount} files scanned in-browser, 0 bytes uploaded) ===`,
              `// Total sensitive values detected: ${prev.sessionSummary.totalRedactions} (${prev.sessionSummary.uniquePlaceholders} correlated session pseudonyms)`,
              "",
              ...prev.files.map((f) => `- ${f.filename} [${f.format.toUpperCase()}] -> ${f.blocked ? `BLOCKED (${f.error || "check failed"})` : `${f.redactions} redactions ready`}`),
              "",
              `Unlock PRO v1.x (${PRO_PRICE_EUR} EUR one-time) below and paste your offline SILENTP1... key to download all ${prev.fileCount} sanitized files and the .xlsx Audit Summary immediately.`
            ];
            outputArea.value = lines.join("\n");
          }
          renderSummary(
            prev.sessionSummary,
            `Local Batch Preview: ${prev.sessionSummary.totalRedactions} secrets/PII items detected across ${prev.fileCount} files. Activate PRO v1.x (${PRO_PRICE_EUR} EUR one-time) below to export.`,
            prev.blocked,
            !prev.blocked
          );
          licenseInput?.focus();
          updateExportButtons();
          return;
        }
        const res = await callEngine("SANITIZE_BATCH", {
          files: loaded,
          licenseKey: activeLicenseKey,
          options: readCurrentOptions(),
          sessionSalt: "batch-session"
        });
        lastResult = { ...res, isBatch: true };
        if (outputArea) {
          outputArea.value = res.results.map((r) => `// === ${r.filename} (${r.status}) ===\n${r.output || r.error}`).join("\n\n");
        }
        renderSummary(
          res.sessionSummary,
          res.blocked
            ? "FAIL-CLOSED BLOCKED: Batch contained a malformed or unverified artifact."
            : `Batch Verified (${res.results.length} files, ${res.sessionSummary.totalRedactions} redactions). Confirm review to export.`,
          res.blocked
        );
      } catch (err) {
        lastResult = null;
        renderSummary(null, err.message, true);
      }
      updateExportButtons();
      return;
    }

    pendingFiles = null;
    const single = files[0];
    currentArtifactName = single.name;
    const text = await single.text();
    if (inputArea) {
      inputArea.value = text;
    }
    if (formatSelect) {
      if (single.name.toLowerCase().endsWith(".har")) {
        formatSelect.value = "har";
      } else if (single.name.toLowerCase().includes(".env")) {
        formatSelect.value = "env";
      } else if (single.name.toLowerCase().endsWith(".json") || single.name.toLowerCase().endsWith(".jsonl") || single.name.toLowerCase().endsWith(".ndjson")) {
        formatSelect.value = "json";
      }
    }
    await runTextSanitization();
  }

  runBtn?.addEventListener("click", () => { runTextSanitization(); });
  sampleBtn?.addEventListener("click", () => {
    const fmt = formatSelect?.value === "env" ? "env" : (formatSelect?.value === "json" ? "json" : "har");
    currentArtifactName = fmt === "env" ? ".env.staging" : (fmt === "json" ? "gateway.jsonl" : "devtools-capture.har");
    if (inputArea) {
      inputArea.value = DEMO_SAMPLES[fmt];
    }
    runTextSanitization();
  });
  sampleZipBtn?.addEventListener("click", () => {
    const zipBytes = createZipArchive([
      { name: "checkout-trace.har", content: DEMO_SAMPLES.har },
      { name: ".env.staging", content: DEMO_SAMPLES.env },
      { name: "gateway-error.ndjson", content: DEMO_SAMPLES.json }
    ]);
    const demoZipFile = new File([zipBytes], "support-bundle-demo.zip", { type: "application/zip" });
    handleFilesSelected([demoZipFile]);
  });
  clearBtn?.addEventListener("click", () => {
    if (inputArea) {
      inputArea.value = "";
    }
    if (outputArea) {
      outputArea.value = "";
    }
    lastResult = null;
    renderSummary(null, "Workspace cleared in memory.", false);
    updateExportButtons();
  });
  reviewConfirm?.addEventListener("change", updateExportButtons);

  dropzone?.addEventListener("click", () => fileInput?.click());
  dropzone?.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone?.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer?.files) {
      handleFilesSelected(e.dataTransfer.files);
    }
  });
  fileInput?.addEventListener("change", () => {
    if (fileInput.files) {
      handleFilesSelected(fileInput.files);
    }
  });

  downloadCleanBtn?.addEventListener("click", () => {
    if (!lastResult || lastResult.blocked || !reviewConfirm?.checked) {
      return;
    }
    if (lastResult.outputZipBytes) {
      triggerDownload(lastResult.zipFilename || "sanitized-bundle.zip", lastResult.outputZipBytes, "application/zip");
      return;
    }
    if (lastResult.isBatch && Array.isArray(lastResult.results)) {
      lastResult.results.forEach((r) => {
        if (r.output) {
          triggerDownload(`sanitized-${r.filename}`, r.output, "text/plain;charset=utf-8");
        }
      });
      return;
    }
    triggerDownload(`sanitized-${currentArtifactName}`, lastResult.output, "text/plain;charset=utf-8");
  });

  copyCleanBtn?.addEventListener("click", async () => {
    if (lastResult?.output && navigator.clipboard) {
      await navigator.clipboard.writeText(lastResult.output);
      copyCleanBtn.textContent = "Copied";
      setTimeout(() => { copyCleanBtn.textContent = "Copy Sanitized Output"; }, 1200);
    }
  });

  downloadAuditJsonBtn?.addEventListener("click", () => {
    if (lastResult?.auditJson) {
      triggerDownload("redaction-audit-summary.json", lastResult.auditJson, "application/json;charset=utf-8");
    }
  });
  downloadAuditCsvBtn?.addEventListener("click", () => {
    if (lastResult?.auditCsv) {
      triggerDownload("redaction-audit-summary.csv", lastResult.auditCsv, "text/csv;charset=utf-8");
    }
  });
  downloadAuditXlsxBtn?.addEventListener("click", () => {
    if (lastResult?.auditXlsxBytes && proActive) {
      triggerDownload(
        "redaction-audit-summary.xlsx",
        lastResult.auditXlsxBytes,
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
      );
    }
  });

  activateLicenseBtn?.addEventListener("click", async () => {
    const key = licenseInput?.value?.trim() || "";
    const ver = await callEngine("VERIFY_LICENSE", { licenseKey: key });
    if (ver.valid) {
      proActive = true;
      activeLicenseKey = key;
      try {
        localStorage.setItem(STORAGE_LICENSE_KEY, key);
      } catch {
        // Ignore
      }
      if (licenseBadge) {
        licenseBadge.textContent = `PRO v${ver.version} Active (${ver.licenseId})`;
        licenseBadge.className = "badge badge-secure";
      }
      if (pendingFiles && pendingFiles.length > 0) {
        await handleFilesSelected(pendingFiles);
        return;
      }
      if (lastResult && !lastResult.auditXlsxBytes && inputArea?.value?.trim()) {
        await runTextSanitization();
        return;
      }
    } else {
      proActive = false;
      activeLicenseKey = "";
      if (licenseBadge) {
        licenseBadge.textContent = `Invalid Key (${ver.reason})`;
        licenseBadge.className = "badge";
      }
    }
    updateExportButtons();
  });

  demoPresetBtn?.addEventListener("click", () => {
    if (customDenyInput) {
      customDenyInput.value = "x-internal-token, customer_tax_id, webhook_secret";
    }
    if (customRegexInput && proActive) {
      customRegexInput.value = "INTERNAL_TICKET_[A-Z0-9]{10,24}";
    }
    renderSummary(null, "Loaded demo custom field-deny preset. Run sanitization to test it locally.", false);
  });

  exportPresetBtn?.addEventListener("click", () => {
    const preset = {
      schema: "silent-software-redact-preset-v1",
      customDenyFields: (customDenyInput?.value || "").split(",").map((s) => s.trim()).filter(Boolean),
      customRegexRules: (customRegexInput?.value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    };
    try {
      localStorage.setItem(STORAGE_PRESET_KEY, JSON.stringify(preset));
    } catch {
      // Ignore
    }
    triggerDownload("redact-preset.json", JSON.stringify(preset, null, 2), "application/json;charset=utf-8");
  });

  importPresetInput?.addEventListener("change", async () => {
    const file = importPresetInput.files?.[0];
    if (!file) {
      return;
    }
    try {
      const parsed = JSON.parse(await file.text());
      if (customDenyInput && Array.isArray(parsed.customDenyFields)) {
        customDenyInput.value = parsed.customDenyFields.join(", ");
      }
      if (customRegexInput && Array.isArray(parsed.customRegexRules)) {
        customRegexInput.value = parsed.customRegexRules.join("\n");
      }
      localStorage.setItem(STORAGE_PRESET_KEY, JSON.stringify(parsed));
    } catch {
      renderSummary(null, "Invalid preset JSON file.", true);
    }
  });

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    const swUrl = new URL("../sw.js", import.meta.url);
    navigator.serviceWorker.register(swUrl.href).catch(() => {});
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initApp);
  } else {
    initApp();
  }
}
