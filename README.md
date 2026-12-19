# Local HAR, .env & JSON Sanitizer

100% local in-browser diagnostic file sanitizer by **Silent Software**.

- **Live Local Web Workspace:** https://silentstudioco.github.io/auto-har-redact/
- **Zero-Upload Privacy Policy:** https://silentstudioco.github.io/auto-har-redact/privacy/
- **Offline ZIP & Browser Extensions:** https://github.com/silentstudioco/auto-har-redact/releases/latest
- **Support & B2B Licensing:** silentstudiopress@gmail.com

## Technical Capabilities

- **Structural `HAR 1.2` JSON Sanitization:** Cleans `headers`, `cookies`, `queryString`, `postData`, `response.content` (including Base64), and `_webSocketMessages` locally in a browser Web Worker.
- **`.env` & `.json` / `.ndjson` Redaction:** Scrubs database URI passwords, Bearer JWTs, API keys, PEM blocks, IBANs, IPs, and emails using consistent session pseudonyms (`EMAIL_01`, `COOKIE_01`, `JWT_01`, `IPV4_01`, `IBAN_01`).
- **Two-Stage Fail-Closed Verification:** Independent second-pass leak scanner blocks export if residual secrets or malformed structures remain, enforced under `Content-Security-Policy: connect-src 'none'`.
- **Free & PRO v1.x Editions:** Free single-file workspace (`0 EUR`) or offline `SILENTP1...` ECDSA P-256 PRO license (`29 EUR` one-time) for batch 100-file runs, `.zip` Support Bundles, custom regex presets, and formula-safe `.xlsx` audit summaries.

## Specialized Workflows

- [Sanitize Chrome & Edge HAR 1.2 Files](https://silentstudioco.github.io/auto-har-redact/sanitize-har-file/)
- [Strip Cookie & Set-Cookie Session Values](https://silentstudioco.github.io/auto-har-redact/strip-har-cookies/)
- [Redact .env Configuration Files](https://silentstudioco.github.io/auto-har-redact/redact-env-file/)
- [Remove Authorization Bearer JWTs](https://silentstudioco.github.io/auto-har-redact/remove-bearer-tokens-har/)
- [Sanitize Structured JSON & NDJSON Logs](https://silentstudioco.github.io/auto-har-redact/sanitize-json-logs/)
- [Prepare Clean Multi-File Support Bundles](https://silentstudioco.github.io/auto-har-redact/har-redactor-for-support/)
- [Sanitize HAR & Logs Before AI Debugging](https://silentstudioco.github.io/auto-har-redact/sanitize-har-for-ai/)
- [Redact Docker & Kubernetes .env Secrets](https://silentstudioco.github.io/auto-har-redact/redact-kubernetes-docker-env/)
- [Redact Postman Environments & Insomnia JSON Exports](https://silentstudioco.github.io/auto-har-redact/redact-postman-environment-json/)
- [Sanitize HAR & Logs in Local CLI & CI/CD](https://silentstudioco.github.io/auto-har-redact/sanitize-har-cli-ci-cd/)

Always review the generated Redaction Summary before distributing sensitive diagnostics externally.
