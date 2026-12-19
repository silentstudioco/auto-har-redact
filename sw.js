const CACHE_NAME = "har-redact-offline-v2";
const ASSETS = [
  "./",
  "./index.html",
  "./privacy/index.html",
  "./manifest.webmanifest",
  "./web/styles.css",
  "./web/app.mjs",
  "./web/commerce-config.mjs",
  "./worker/sanitizer-worker.mjs",
  "./core/index.mjs",
  "./core/sanitizer.mjs",
  "./core/detectors.mjs",
  "./core/pseudonymizer.mjs",
  "./core/payload-sanitizer.mjs",
  "./core/har-sanitizer.mjs",
  "./core/env-sanitizer.mjs",
  "./core/json-sanitizer.mjs",
  "./core/leak-scanner.mjs",
  "./core/license.mjs",
  "./core/zip-bundle.mjs",
  "./sanitize-har-file/index.html",
  "./strip-har-cookies/index.html",
  "./redact-env-file/index.html",
  "./remove-bearer-tokens-har/index.html",
  "./sanitize-json-logs/index.html",
  "./har-redactor-for-support/index.html",
  "./sanitize-har-for-ai/index.html",
  "./redact-kubernetes-docker-env/index.html",
  "./redact-postman-environment-json/index.html",
  "./sanitize-har-cli-ci-cd/index.html"
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request))
  );
});
