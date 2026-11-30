# `gwr-two-branch` fixture & ESM export-link verifier

Zero-network, zero-dependency two-branch workload fixture and standalone ESM export-link
readiness verifier (`esm-verify.mjs`) backing Layer A deterministic workload lifecycle tests.

## Contents

- `branch-a.json` / `branch-b.json` — two branch manifests with distinct build markers,
  lockfile hashes, and exported dependency symbols.
- `bundler.mjs` — Node HTTP server simulating a Vite-style ESM dev server with a disposable
  `.cache/deps.json` and a deterministic poisoned-cache mode (`--poison-cache` or on-disk
  `.cache/deps.json`) where every route returns `HTTP 200 OK` while `/deps/dayjs.js?v=stale`
  omits named export `t` imported by `/src/app.js`.
- `backend.py` — Python `http.server` exposing `/healthz` with `{ "ok": true, "marker": "..." }`.
- `esm-verify.mjs` — standalone argv ESM export-link `ready` verifier using a character-level
  JS/ESM lexer (skipping comments, strings, template literals, and regex literals), preserving
  query strings, following transitive `export * from` chains with cycle detection, and emitting
  bounded JSON (`ready`, `broken_export`, `http_error`, or `incomplete`).
- `test/esm-verify.test.mjs` — automated test suite compatible with `bun test` and `node --test`.

## Usage

```bash
node evals/fixtures/gwr-two-branch/esm-verify.mjs \
  --url http://127.0.0.1:<port>/ \
  --entry /src/lazy-route.js \
  --max-modules 256 \
  --timeout-ms 5000
```
