# AirProof

**Fail the release when a local-first web app tries to leave the machine — including attempts CSP already blocked — and generate a one-page offline evidence report your buyer or client can inspect.**

## Why AirProof Exists

If you ship a single-file offline HTML app, local-first PWA, or air-gapped client deliverable, you are always one accidental Google Font, tracking pixel, dependency update, or `<link rel="dns-prefetch">` away from breaking your privacy promise.

A regex grep for `http://` fails on SVG namespaces (`xmlns="http://www.w3.org/2000/svg"`) and misses `atob()`-folded URLs, HTTP 302 redirects, `navigator.sendBeacon`, WebSockets, CSS `@font-face`, and Blob workers. Worse, a browser check that only looks for HTTP 200 responses gives a **false PASS** when a page actively tries to call `fetch("https://tracker.example")` and gets blocked by CSP.

**AirProof** combines:
1. **Immutable artifact snapshotting** with deterministic SHA-256 manifests (rejecting symlinks, traversal, and special files).
2. **Inert static analysis** across HTML, CSS, and JavaScript (distinguishing active network sinks from passive disclosures like `<a href>`, `<link rel="canonical">`, and `og:url`).
3. **OS-enforced Linux network namespace isolation (`unshare -Urn`)** verified via kernel `ENETUNREACH` preflight before Chromium launches — zero packets can physically leave loopback.
4. **Multi-layer browser observation** (Playwright `context.route` + `context.routeWebSocket` + CDP `Network.*` + dedicated worker coverage + enforced `securitypolicyviolation` tracking + Cloudflare Pages `_headers` replay).
5. **Ingestion-time redaction** — raw credentials, query values, fragments, hostnames, paths, headers, bodies, and host filesystem paths are stripped before serialization.
6. **Self-contained offline HTML + canonical `airproof-evidence.v1` JSON reports** (zero scripts, zero external resources, zero "certified" marketing fluff, explicit coverage limits — AirProof's own reports pass AirProof with `PASS`).

## Quickstart

```bash
# Static + isolated Chromium audit with JSON and offline HTML report
airproof audit ./dist/my-offline-app.html --out ./airproof-report

# Exercise a declarative interaction scenario (clicks, fills, assertions)
airproof audit ./dist/satsledger-offline.html \
  --scenario ./scenarios/satsledger-reconcile.json \
  --out ./reports/satsledger

# Static-only inspection (no browser)
airproof inspect ./dist/index.html

# Re-render HTML from saved evidence JSON
airproof report ./reports/satsledger/evidence.json --html ./reports/satsledger/report.html
```

## Exit Codes (CI-Ready)

| Verdict | Exit Code | Meaning |
|---|---:|---|
| `PASS` | `0` | Required scenarios completed with no prohibited external network activity observed within reported coverage. |
| `FAIL` | `1` | Prohibited external dependency or contact attempt detected (including attempts blocked by CSP or harness). |
| `INCONCLUSIVE` | `2` | Coverage, kernel isolation, artifact integrity, or required scenario execution was incomplete. Never treated as a pass. |

## Built-In 18-Case Adversarial Oracle

AirProof ships with an independent 18-case hostile browser oracle (`oracle/fixtures/AP-01` through `AP-18`) covering local-only SVG/comments, benign links/metadata, `fetch` on load & click, `XMLHttpRequest`, `sendBeacon`, `WebSocket`, `EventSource`, `atob()`-folded URLs with secret credentials, remote stylesheets, CSS `@font-face` + `background-image`, XSS report-poisoning payloads, remote scripts, 302 local-to-external redirects, Blob workers, `dns-prefetch` + `<meta http-equiv="refresh">`, CSP-blocked `fetch`, and omitted required scenarios.

```bash
npm test
```

## License

MIT
