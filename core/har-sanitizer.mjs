// Structural HAR 1.2 JSON sanitizer.
// Walks headers, cookies, queryString, postData.text, postData.params, response.content, and _webSocketMessages.

import { decodeBase64Utf8, encodeBase64Utf8, isSensitiveKeyName } from "./detectors.mjs";
import {
  DEFAULT_LIMITS,
  createTraversalBudget,
  redactSensitiveFieldValue,
  sanitizeAuthHeaderValue,
  sanitizeCookieHeaderValue,
  sanitizeStringPayload,
  sanitizeUrlString,
  sanitizeValueNode,
  tickNode
} from "./payload-sanitizer.mjs";

function sanitizeNameValueArray(items, kind, pseudonymizer, location, options, budget, depth) {
  if (!Array.isArray(items)) {
    return items;
  }
  return items.map((item, idx) => {
    if (!item || typeof item !== "object") {
      return item;
    }
    const itemLoc = `${location}[${idx}]`;
    tickNode(budget, depth, itemLoc);
    const name = String(item.name ?? "");
    const lowerName = name.toLowerCase();
    const clone = { ...item };

    if (typeof clone.value === "string") {
      if (kind === "headers" && (lowerName === "cookie" || lowerName === "set-cookie" || lowerName === "set-cookie2")) {
        clone.value = sanitizeCookieHeaderValue(lowerName, clone.value, pseudonymizer, `${itemLoc}(${name})`);
      } else if (kind === "headers" && (lowerName === "authorization" || lowerName === "proxy-authorization")) {
        clone.value = sanitizeAuthHeaderValue(clone.value, pseudonymizer, `${itemLoc}(${name})`);
      } else if (isSensitiveKeyName(name, options.customDenySet)) {
        clone.value = redactSensitiveFieldValue(name, clone.value, pseudonymizer, `${itemLoc}(${name})`);
      } else {
        clone.value = sanitizeStringPayload(clone.value, pseudonymizer, `${itemLoc}(${name})`, options, budget, depth + 1);
      }
    }
    if (typeof clone.comment === "string") {
      clone.comment = sanitizeStringPayload(clone.comment, pseudonymizer, `${itemLoc}.comment`, options, budget, depth + 1);
    }
    return clone;
  });
}

function sanitizeHarCookiesArray(cookies, pseudonymizer, location, options, budget, depth) {
  if (!Array.isArray(cookies)) {
    return cookies;
  }
  return cookies.map((cookie, idx) => {
    if (!cookie || typeof cookie !== "object") {
      return cookie;
    }
    const cLoc = `${location}[${idx}]`;
    tickNode(budget, depth, cLoc);
    const clone = { ...cookie };
    const cName = String(clone.name ?? `cookie_${idx}`);
    if (typeof clone.value === "string" && clone.value.length > 0) {
      clone.value = pseudonymizer.pseudonymize("COOKIE", clone.value, `${cLoc}(${cName})`);
    }
    if (typeof clone.comment === "string") {
      clone.comment = sanitizeStringPayload(clone.comment, pseudonymizer, `${cLoc}.comment`, options, budget, depth + 1);
    }
    return clone;
  });
}

function sanitizePostData(postData, pseudonymizer, location, options, budget, depth) {
  if (!postData || typeof postData !== "object") {
    return postData;
  }
  tickNode(budget, depth, location);
  const clone = { ...postData };
  const mimeType = String(clone.mimeType || "");

  if (Array.isArray(clone.params)) {
    clone.params = clone.params.map((param, idx) => {
      if (!param || typeof param !== "object") {
        return param;
      }
      const pLoc = `${location}.params[${idx}]`;
      tickNode(budget, depth + 1, pLoc);
      const pClone = { ...param };
      const pName = String(pClone.name ?? "");
      if (typeof pClone.value === "string") {
        if (isSensitiveKeyName(pName, options.customDenySet)) {
          pClone.value = redactSensitiveFieldValue(pName, pClone.value, pseudonymizer, `${pLoc}(${pName})`);
        } else {
          pClone.value = sanitizeStringPayload(pClone.value, pseudonymizer, `${pLoc}(${pName})`, options, budget, depth + 2);
        }
      }
      if (typeof pClone.fileName === "string") {
        pClone.fileName = sanitizeStringPayload(pClone.fileName, pseudonymizer, `${pLoc}.fileName`, options, budget, depth + 2);
      }
      return pClone;
    });
  }

  if (typeof clone.text === "string" && clone.text.length > 0) {
    clone.text = sanitizeStringPayload(clone.text, pseudonymizer, `${location}.text`, options, budget, depth + 1, mimeType);
  }
  return clone;
}

function sanitizeResponseContent(content, pseudonymizer, location, options, budget, depth) {
  if (!content || typeof content !== "object") {
    return content;
  }
  tickNode(budget, depth, location);
  const clone = { ...content };
  const mimeType = String(clone.mimeType || "");

  if (typeof clone.text === "string" && clone.text.length > 0) {
    if (String(clone.encoding || "").toLowerCase() === "base64") {
      const decoded = decodeBase64Utf8(clone.text.trim());
      if (decoded !== null && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(decoded)) {
        const cleaned = sanitizeStringPayload(decoded, pseudonymizer, `${location}.text(base64)`, options, budget, depth + 1, mimeType);
        clone.text = encodeBase64Utf8(cleaned);
      }
    } else {
      clone.text = sanitizeStringPayload(clone.text, pseudonymizer, `${location}.text`, options, budget, depth + 1, mimeType);
    }
  }
  return clone;
}

function sanitizeWebSocketMessages(messages, pseudonymizer, location, options, budget, depth) {
  if (!Array.isArray(messages)) {
    return messages;
  }
  return messages.map((msg, idx) => {
    if (!msg || typeof msg !== "object") {
      return msg;
    }
    const mLoc = `${location}[${idx}]`;
    tickNode(budget, depth, mLoc);
    const clone = { ...msg };
    if (typeof clone.data === "string" && clone.data.length > 0) {
      clone.data = sanitizeStringPayload(clone.data, pseudonymizer, `${mLoc}.data`, options, budget, depth + 1);
    }
    return clone;
  });
}

export function sanitizeHarText(rawText, pseudonymizer, options = {}) {
  if (typeof rawText !== "string") {
    throw new Error("FAIL_CLOSED_INVALID_INPUT: HAR content must be a UTF-8 string");
  }
  const maxBytes = options.maxInputBytes ?? DEFAULT_LIMITS.maxInputBytes;
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    throw new Error(`FAIL_CLOSED_SIZE_EXCEEDED: HAR size ${byteLen} exceeds ${maxBytes} bytes`);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`FAIL_CLOSED_MALFORMED_HAR_JSON: ${err.message}`);
  }

  if (!parsed || typeof parsed !== "object" || !parsed.log || typeof parsed.log !== "object" || !Array.isArray(parsed.log.entries)) {
    throw new Error("FAIL_CLOSED_INVALID_HAR_SCHEMA: missing root log.entries array");
  }

  const budget = createTraversalBudget(options);
  const outLog = { ...parsed.log };

  if (Array.isArray(outLog.pages)) {
    outLog.pages = outLog.pages.map((page, idx) => {
      if (!page || typeof page !== "object") {
        return page;
      }
      const pClone = { ...page };
      if (typeof pClone.title === "string") {
        pClone.title = sanitizeStringPayload(pClone.title, pseudonymizer, `log.pages[${idx}].title`, options, budget, 2);
      }
      return pClone;
    });
  }

  outLog.entries = outLog.entries.map((entry, idx) => {
    if (!entry || typeof entry !== "object") {
      throw new Error(`FAIL_CLOSED_INVALID_HAR_ENTRY: log.entries[${idx}] is not an object`);
    }
    const eLoc = `log.entries[${idx}]`;
    tickNode(budget, 1, eLoc);
    const outEntry = { ...entry };

    if (typeof outEntry.serverIPAddress === "string" && outEntry.serverIPAddress.length > 0 && options.redactIps !== false) {
      outEntry.serverIPAddress = sanitizeStringPayload(outEntry.serverIPAddress, pseudonymizer, `${eLoc}.serverIPAddress`, options, budget, 2);
    }

    if (outEntry.request && typeof outEntry.request === "object") {
      const reqLoc = `${eLoc}.request`;
      const req = { ...outEntry.request };
      if (typeof req.url === "string") {
        req.url = sanitizeUrlString(req.url, pseudonymizer, `${reqLoc}.url`, options, budget, 2);
      }
      req.headers = sanitizeNameValueArray(req.headers, "headers", pseudonymizer, `${reqLoc}.headers`, options, budget, 2);
      req.cookies = sanitizeHarCookiesArray(req.cookies, pseudonymizer, `${reqLoc}.cookies`, options, budget, 2);
      req.queryString = sanitizeNameValueArray(req.queryString, "query", pseudonymizer, `${reqLoc}.queryString`, options, budget, 2);
      if (req.postData) {
        req.postData = sanitizePostData(req.postData, pseudonymizer, `${reqLoc}.postData`, options, budget, 2);
      }
      outEntry.request = req;
    }

    if (outEntry.response && typeof outEntry.response === "object") {
      const resLoc = `${eLoc}.response`;
      const res = { ...outEntry.response };
      if (typeof res.redirectURL === "string" && res.redirectURL.length > 0) {
        res.redirectURL = sanitizeUrlString(res.redirectURL, pseudonymizer, `${resLoc}.redirectURL`, options, budget, 2);
      }
      res.headers = sanitizeNameValueArray(res.headers, "headers", pseudonymizer, `${resLoc}.headers`, options, budget, 2);
      res.cookies = sanitizeHarCookiesArray(res.cookies, pseudonymizer, `${resLoc}.cookies`, options, budget, 2);
      if (res.content) {
        res.content = sanitizeResponseContent(res.content, pseudonymizer, `${resLoc}.content`, options, budget, 2);
      }
      outEntry.response = res;
    }

    if (Array.isArray(outEntry._webSocketMessages)) {
      outEntry._webSocketMessages = sanitizeWebSocketMessages(
        outEntry._webSocketMessages,
        pseudonymizer,
        `${eLoc}._webSocketMessages`,
        options,
        budget,
        2
      );
    }

    // Sanitize any custom vendor fields on the entry except standard HAR keys
    for (const [k, v] of Object.entries(outEntry)) {
      if (
        k !== "request" &&
        k !== "response" &&
        k !== "_webSocketMessages" &&
        k !== "serverIPAddress" &&
        k !== "startedDateTime" &&
        k !== "time" &&
        k !== "timings" &&
        k !== "cache" &&
        k !== "pageref" &&
        k !== "connection"
      ) {
        outEntry[k] = sanitizeValueNode(v, pseudonymizer, `${eLoc}.${k}`, options, budget, 2);
      }
    }

    return outEntry;
  });

  return JSON.stringify({ ...parsed, log: outLog }, null, 2);
}
