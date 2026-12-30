# REA v7.2.0 Architecture Teardown Memo (`airproof`)

This memo documents the lawful, local reverse-engineering and static-analysis experiments executed with [`morluto/rea`](https://github.com/morluto/rea) (`rea-agents@7.2.0`, MIT) against DevZane's own local release artifacts, and records the exact architectural patterns we distilled into **AirProof** (clean-room implementation; zero REA source code copied).

## 1. Local REA Evidence Inventory

All commands were executed locally on `omarchy 4.6.1` (`node 24.24.0`, `rea@7.2.0`, tool catalog SHA-256 `874ed7bd071851837ced2a47326d4feae70d89a398e7cc1f05a3e6fdab13af45`). Canonical Evidence bundles are preserved under `/home/sourthumbs/Work/rea-lab/evidence/`.

| Target | REA Command | Evidence ID | Subject SHA-256 | Key Measured Observation |
|---|---|---|---|---|
| `satsledger/dist/satsledger-offline.html` | `rea audit-release-exposure --json` | `ev_e2ed24043078547514ff9cde5bf481320d6cb1e88d24e195f6248bad5abae312` | `9356708a6cf88ee1f04f63145c388748d1f5790a71159b93ef24a7d64857fd5a` | `exposed: 0`, `not_observed: 5` (source maps, sourcesContent, extractable payload, debug companions, credential markers), `not_assessed: 1` (Android manifest). |
| `satsledger/src` | `rea analyze-javascript-application --detail summary` | `ev_2e6f07c86d25e6de4e4f6210959731f6f7ccfb71d28ca63be19c8793b8b35701` | `7eb616153c8f15bbc11223db9bace2478990eaa265585871e2feddb2f323e66e` | 4 JS files, 23,980 AST nodes visited, **0 `request` relations**, **0 `child-process` relations**, **0 `timer` relations**, 0 parse failures. |
| `devzane-site/index.html` | `rea audit-release-exposure --json` | `ev_69dd2b5163a6f3f4198b06753ef4c70833309e34999c7a788ebca8451e7f6b51` | `dbae27b58f559563640b6e0c9102f60a2b66bd4c2c1ae21307dde5edb244f824` | `exposed: 0`, `not_observed: 5`, `not_assessed: 1`. Zero credential markers or debug companions. |
| `proofcam/verifier/offline` | `rea analyze-javascript-application --detail summary` | `ev_45e1493757fc6fd655d70709653824aadc60342dbf6147535ddea37c5652ac1f` | `393266f75221f2b9a33e3dfea7c68c129c70d4974aec9e34cbfa82ec65befb5e` | 4 files, 11,116 AST nodes, **7 `request` relations (1 unknown)** and **7 `timer` relations** (service-worker cache & bootstrap fetches). Proves why service-worker offline apps must not receive a blanket green pass when analyzed statically or with blocked service workers. |
| `phantomdata/storefront/src` | `rea analyze-javascript-application --detail summary` | `ev_fda21d9a055569d0ade3dc254afa15f4143619adc378897978200c7cb80e2922` | `f3c9bdfdeca7a1120ddf5f3fa10f95597dab591b9188cdf48ca292bfe3e545c8` | 4 files, 5,580 AST nodes, **16 `request` relations (4 unknown)**; hit `javascript_semantic_primitive_bytes=1048576` on embedded bundle string and explicitly surfaced that budget limit in `limitations[]`. |

## 2. Five Concrete Engineering Mechanics Emulated in AirProof

1. **Three-state honesty (`not_observed` vs `not_assessed` vs `unknown`):**
   REA never collapses an unexamined surface (like `android.manifest` on an HTML file) into a pass. AirProof enforces an explicit 3-state verdict (`PASS` exit `0`, `FAIL` exit `1`, `INCONCLUSIVE` exit `2`) and emits an explicit `limits[]` array on every run.
2. **Cryptographic subject identity & immutable snapshotting:**
   REA binds every Evidence record to exact `sha256` content digests and never mutates the target. AirProof snapshots the target bytes into memory once (`src/manifest.mjs`), computes a deterministic binary root digest (`pathSha256 || uint64BE(bytes) || contentSha256`), and serves the exact same snapshotted bytes to the isolated Chromium instance.
3. **Explicit semantic unknowns for dynamic sinks:**
   REA tracks unresolved dynamic expressions explicitly (`semantic_unknowns`) rather than silently skipping them. AirProof's inert static analyzer (`src/static-scanner.mjs`) folds bounded literals (`const` + `atob()` + template literals + bounded `Blob` workers) and emits `policy: "unresolved"` for any remaining dynamic network sink or `eval`/`new Function`, preventing `PASS` on opaque code.
4. **Static-vs-observed endpoint reconciliation:**
   Inspired by `rea compare-static-and-observed-endpoints`, AirProof normalizes endpoints at ingestion (`src/redaction.mjs`) and reconciles every static finding against runtime observations (`src/reconcile.mjs`) into `both`, `staticOnly`, and `runtimeOnly` relations.
5. **Fail-closed budget & containment boundaries:**
   Just as REA refuses to silently truncate when hitting memory/byte budgets, AirProof refuses to downgrade if Linux kernel network namespace isolation (`unshare -Urn`) fails preflight (`ENETUNREACH` check on IPv4 & IPv6) — returning `INCONCLUSIVE` (exit `2`) without launching the browser.

## 3. Clean-Room Boundary Statement

AirProof contains **zero** copied code from `morluto/rea`. All modules under `airproof/src/`, `airproof/bin/`, `airproof/oracle/`, and `airproof/test/` are original MIT-licensed ESM JavaScript written from scratch by the 3-way Antigravity + Astra + Grok team.
