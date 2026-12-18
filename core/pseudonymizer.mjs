// Session-consistent pseudonymizer for HAR, .env, and JSON sanitization.
// Preserves relational debugging chains within a single session without storing raw secrets in exported reports.

const VALID_CATEGORIES = new Set([
  "AUTH",
  "COOKIE",
  "TOKEN",
  "JWT",
  "SECRET",
  "APIKEY",
  "EMAIL",
  "IPV4",
  "IPV6",
  "IBAN",
  "CARD",
  "USER",
  "URLCRED",
  "CUSTOM"
]);

function fnv1aHex(input) {
  let hash = 0x811c9dc5;
  const str = String(input);
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

export class SessionPseudonymizer {
  #counters = new Map();
  #valueToToken = new Map();
  #events = [];
  #sessionSalt;

  constructor(options = {}) {
    this.#sessionSalt = String(options.sessionSalt || "session-default");
  }

  pseudonymize(category, rawValue, location = "") {
    const cat = VALID_CATEGORIES.has(category) ? category : "SECRET";
    const normalized = String(rawValue ?? "").trim();
    if (!normalized) {
      return "";
    }
    if (/^\[REDACTED:[A-Z0-9_]+\]$/.test(normalized) || /^(AUTH|COOKIE|TOKEN|JWT|SECRET|APIKEY|EMAIL|IPV4|IPV6|IBAN|CARD|USER|URLCRED|CUSTOM)_\d{2,}$/.test(normalized)) {
      return normalized;
    }

    const lookupKey = `${cat}::${normalized}`;
    let placeholder = this.#valueToToken.get(lookupKey);
    if (!placeholder) {
      const nextIndex = (this.#counters.get(cat) || 0) + 1;
      this.#counters.set(cat, nextIndex);
      const padded = String(nextIndex).padStart(2, "0");
      placeholder = `${cat}_${padded}`;
      this.#valueToToken.set(lookupKey, placeholder);
    }

    this.#events.push({
      category: cat,
      placeholder,
      location: String(location || "root"),
      fingerprint: fnv1aHex(`${this.#sessionSalt}:${cat}:${normalized}`),
      originalLength: normalized.length
    });

    return placeholder;
  }

  recordStructuralRedaction(category, placeholder, location, originalLength = 0) {
    const cat = VALID_CATEGORIES.has(category) ? category : "SECRET";
    this.#events.push({
      category: cat,
      placeholder: String(placeholder),
      location: String(location || "root"),
      fingerprint: fnv1aHex(`${this.#sessionSalt}:${cat}:${placeholder}:${location}`),
      originalLength: Number(originalLength) || 0
    });
  }

  getSummary() {
    const byCategory = {};
    for (const [cat, count] of this.#counters.entries()) {
      byCategory[cat] = count;
    }
    return {
      totalRedactions: this.#events.length,
      uniquePlaceholders: this.#valueToToken.size,
      byCategory,
      events: this.#events.map((ev) => ({ ...ev }))
    };
  }
}
