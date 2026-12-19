// Dedicated Web Worker for non-blocking local sanitization in Browser and MV3 Extension.

import {
  buildAuditReportCsv,
  buildAuditReportJson,
  buildAuditReportXlsx,
  previewBatch,
  previewSupportZipBundle,
  sanitizeArtifact,
  sanitizeBatch,
  sanitizeSupportZipBundle,
  verifyLicenseKey
} from "../core/index.mjs";

self.addEventListener("message", async (event) => {
  const { id, action, payload } = event.data || {};
  if (!id || !action) {
    return;
  }
  try {
    if (action === "VERIFY_LICENSE") {
      const result = await verifyLicenseKey(payload?.licenseKey || "");
      self.postMessage({ id, ok: true, result });
      return;
    }

    if (action === "SANITIZE_SINGLE") {
      const res = sanitizeArtifact({
        filename: payload.filename,
        content: payload.content,
        format: payload.format,
        options: payload.options,
        sessionSalt: payload.sessionSalt
      });
      const auditJson = buildAuditReportJson([res], res.summary);
      const auditCsv = buildAuditReportCsv(res.summary);
      let isPro = false;
      if (payload.licenseKey) {
        const ver = await verifyLicenseKey(payload.licenseKey);
        isPro = ver.valid === true;
      }
      const auditXlsxBytes = isPro ? buildAuditReportXlsx(res.summary) : null;
      const transfers = auditXlsxBytes instanceof Uint8Array ? [auditXlsxBytes.buffer] : [];
      self.postMessage(
        { id, ok: true, result: { ...res, auditJson, auditCsv, auditXlsxBytes } },
        transfers
      );
      return;
    }

    if (action === "PREVIEW_BATCH") {
      const previewRes = await previewBatch(payload.files || [], {
        options: payload.options,
        sessionSalt: payload.sessionSalt
      });
      self.postMessage({
        id,
        ok: true,
        result: { ...previewRes, auditJson: null, auditCsv: null, auditXlsxBytes: null }
      });
      return;
    }

    if (action === "PREVIEW_ZIP") {
      const previewRes = await previewSupportZipBundle(payload.zipBytes, {
        options: payload.options,
        sessionSalt: payload.sessionSalt
      });
      self.postMessage({
        id,
        ok: true,
        result: { ...previewRes, auditJson: null, auditCsv: null, auditXlsxBytes: null }
      });
      return;
    }

    if (action === "SANITIZE_BATCH") {
      const batchRes = await sanitizeBatch(payload.files || [], {
        licenseKey: payload.licenseKey,
        options: payload.options,
        sessionSalt: payload.sessionSalt
      });
      const auditJson = buildAuditReportJson(batchRes.results, batchRes.sessionSummary);
      const auditCsv = buildAuditReportCsv(batchRes.sessionSummary);
      const auditXlsxBytes = buildAuditReportXlsx(batchRes.sessionSummary);
      self.postMessage(
        { id, ok: true, result: { ...batchRes, auditJson, auditCsv, auditXlsxBytes } },
        [auditXlsxBytes.buffer]
      );
      return;
    }

    if (action === "SANITIZE_ZIP") {
      const zipRes = await sanitizeSupportZipBundle(payload.zipBytes, {
        licenseKey: payload.licenseKey,
        options: payload.options,
        sessionSalt: payload.sessionSalt
      });
      const auditJson = buildAuditReportJson(zipRes.results, zipRes.sessionSummary);
      const auditCsv = buildAuditReportCsv(zipRes.sessionSummary);
      const auditXlsxBytes = buildAuditReportXlsx(zipRes.sessionSummary);
      const transfers = [auditXlsxBytes.buffer];
      if (zipRes.outputZipBytes instanceof Uint8Array) {
        transfers.push(zipRes.outputZipBytes.buffer);
      }
      self.postMessage(
        { id, ok: true, result: { ...zipRes, auditJson, auditCsv, auditXlsxBytes } },
        transfers
      );
      return;
    }

    self.postMessage({ id, ok: false, error: `UNKNOWN_WORKER_ACTION: ${action}` });
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || String(err) });
  }
});
