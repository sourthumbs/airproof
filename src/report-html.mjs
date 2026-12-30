/**
 * Self-contained, zero-JS, zero-external-resource HTML Evidence Report renderer.
 *
 * Security & honesty guarantees:
 * - Validates evidence via `validateEvidence()` BEFORE rendering (rejects tampered verdicts!).
 * - Zero `<script>` tags, zero external resources, computed `style-src 'sha256-...'` CSP.
 * - Strictly HTML-escapes every dynamic string; never uses the word "certified".
 * - Renders full 64-char SHA-256 digests, explicit `INCONCLUSIVE` causes, reconciliation
 *   breakdown (`both` / `staticOnly` / `runtimeOnly`), and accessible landmarks/tables.
 */

import crypto from 'node:crypto';
import { validateEvidence } from './schema.mjs';

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const VERDICT_COPY = {
  PASS: {
    exitMeaning: 'Exit 0 — Required scenarios completed with no prohibited external network activity observed within reported coverage.',
    accent: '#13684f',
    bg: '#eaf5ee',
    border: '#13684f',
  },
  FAIL: {
    exitMeaning: 'Exit 1 — Prohibited external network dependency or contact attempt was detected (including attempts blocked by CSP or harness).',
    accent: '#9c2222',
    bg: '#fdeeee',
    border: '#9c2222',
  },
  INCONCLUSIVE: {
    exitMeaning: 'Exit 2 — Coverage, kernel isolation, artifact integrity, or required scenario execution was incomplete. Treat as non-passing.',
    accent: '#8a5200',
    bg: '#fff6e5',
    border: '#b45d17',
  },
};

const LIMIT_DESCRIPTIONS = {
  staticOnly: 'Static inspection only — runtime browser observation was not executed.',
  runtimeOnly: 'Runtime observation only — static HTML/CSS/JS inspection was skipped.',
  bounded: 'Coverage is bounded to the snapshotted entry artifact, exercised scenario steps, and Chromium instrumentation boundaries (no login crawl, no native Electron IPC, dynamic sinks observed only if reached).',
  isolation: 'OS-level Linux network namespace isolation could not be verified before browser launch.',
  manifest: 'Artifact snapshot was incomplete (rejected symlink, special file, missing entry, or read error).',
  parse: 'One or more text files could not be decoded cleanly as UTF-8 during static inspection.',
  headers: 'Artifact `_headers` file contained syntax not replayed in v1.',
  unsupported: 'Artifact invoked a browser surface suppressed or unsupported by the isolated harness (e.g. same-origin service worker registration).',
  instrumentation: 'Browser or CDP instrumentation was incomplete during observation.',
  ambiguous: 'An intercepted network attempt had ambiguous abort attribution.',
  scenario: 'Declarative scenario did not complete all required steps.',
  pageError: 'An uncaught runtime page error occurred during observation.',
  localFailure: 'A same-origin local resource failed to load (HTTP 4xx/5xx).',
  timeout: 'Navigation, scenario action, or overall observation reached its timeout budget.',
  crash: 'Browser or observation worker exited unexpectedly.',
  overflow: 'Artifact or observation stream exceeded safety caps.',
};

export function renderHtmlReport(evidence, options = {}) {
  // Reject contradictory or schema-invalid evidence before rendering (P0-2)
  const check = validateEvidence(evidence);
  if (!check.valid) {
    throw new Error(`Cannot render invalid or contradictory evidence: ${check.errors.join('; ')}`);
  }

  const reproCommand = options.reproCommand || `airproof ${evidence.mode} <target-path>`;
  const attachedLabels = evidence[Symbol.for('airproof.endpointLabels')] || {};
  const endpointLabels = options.redactHosts === true ? {} : options.endpointLabels || attachedLabels;
  const formatEndpoint = (ep) => {
    if (!ep) return '<code>none</code>';
    const label = Object.hasOwn(endpointLabels, ep) ? endpointLabels[ep] : null;
    return label ? `<code>${escapeHtml(label)}</code> <span class="ep-id">(${escapeHtml(ep)})</span>` : `<code>${escapeHtml(ep)}</code>`;
  };
  const meta = VERDICT_COPY[evidence.verdict] || VERDICT_COPY.INCONCLUSIVE;

  const totalBytes = evidence.artifact.files.reduce((acc, f) => acc + f.bytes, 0);
  const totalRedactions = evidence.redactions.reduce((acc, r) => acc + r.count, 0);

  const externalRuntime = evidence.runtimeObservations.filter((r) => r.scope === 'external');
  const inconclusiveRuntime = evidence.runtimeObservations.filter(
    (r) => r.scope !== 'external' && (r.scope === 'unknown' || r.outcome === 'unknown' || r.kind === 'serviceWorker')
  );
  const activeStatic = evidence.staticFindings.filter((f) => f.scope === 'external' && f.policy === 'active');
  const unresolvedStatic = evidence.staticFindings.filter((f) => f.policy === 'unresolved');
  const disclosures = evidence.staticFindings.filter((f) => f.policy === 'disclosure');

  const recCounts = { both: 0, staticOnly: 0, runtimeOnly: 0 };
  for (const r of evidence.reconciliation) {
    if (Object.hasOwn(recCounts, r.relation)) recCounts[r.relation]++;
  }

  const externalDisclosures = disclosures.filter((d) => d.scope === 'external');

  let claimLine = '';
  if (evidence.environment.isolation === 'verified' && evidence.verdict === 'PASS') {
    claimLine =
      externalDisclosures.length > 0
        ? `No external network access was permitted during this isolated observation. No outbound contact was detected; ${externalDisclosures.length} external URL reference(s) appear in the file as passive disclosures and were not requested.`
        : 'No external network access was permitted during this isolated observation. No external activity was detected within the reported coverage.';
  } else if (evidence.environment.isolation === 'verified') {
    claimLine = 'No external network access was permitted during this isolated observation.';
  } else if (evidence.mode === 'inspect') {
    claimLine = 'Static inspection only. Runtime browser observation was not performed in this run.';
  } else {
    claimLine = 'Isolated runtime verification did not complete cleanly. Do not treat this report as a passing observation.';
  }

  const scenarioLabel =
    evidence.scenarioResult.status === 'skipped'
      ? `not run (${evidence.scenarioResult.reason})`
      : evidence.scenarioResult.status === 'unused'
        ? 'unused (static-only)'
        : `${evidence.scenarioResult.status} (${evidence.scenarioResult.completed}/${evidence.scenarioResult.planned} steps, reason: ${evidence.scenarioResult.reason})`;

  const scenarioHeadlineWarning =
    evidence.scenarioResult.status === 'skipped'
      ? '<p class="notice"><strong>Required scenario was not run.</strong> Verdict is INCONCLUSIVE (exit 2) regardless of zero observed runtime traffic.</p>'
      : '';

  const contactsRows = [];
  for (const r of externalRuntime) {
    contactsRows.push(
      `<tr><td>runtime</td><td><code>${escapeHtml(r.kind)}</code></td><td>${formatEndpoint(r.endpoint)}</td><td>${escapeHtml(r.source)} / ${escapeHtml(r.evidence)}</td><td><strong>${escapeHtml(r.outcome)}</strong> (step ${escapeHtml(r.step)})</td></tr>`
    );
  }
  for (const r of inconclusiveRuntime) {
    contactsRows.push(
      `<tr><td>runtime (boundary)</td><td><code>${escapeHtml(r.kind)}</code></td><td>${formatEndpoint(r.endpoint)}</td><td>${escapeHtml(r.source)} / ${escapeHtml(r.evidence)}</td><td><strong>${escapeHtml(r.outcome)}</strong> (scope: ${escapeHtml(r.scope)}, step ${escapeHtml(r.step)})</td></tr>`
    );
  }
  for (const f of activeStatic) {
    contactsRows.push(
      `<tr><td>static</td><td><code>${escapeHtml(f.kind)}</code></td><td>${formatEndpoint(f.endpoint)}</td><td>${escapeHtml(f.file)} @ byte ${escapeHtml(f.offset)}</td><td><strong>${escapeHtml(f.policy)}</strong></td></tr>`
    );
  }
  for (const f of unresolvedStatic) {
    contactsRows.push(
      `<tr><td>static (unresolved)</td><td><code>${escapeHtml(f.kind)}</code></td><td><code>unresolved</code></td><td>${escapeHtml(f.file)} @ byte ${escapeHtml(f.offset)}</td><td><strong>unresolved</strong></td></tr>`
    );
  }

  const contactsTable =
    contactsRows.length > 0
      ? `<div class="table-wrap"><table><caption>Attempted external contacts, active static findings, and unresolved or boundary observations</caption><thead><tr><th scope="col">Layer</th><th scope="col">Kind</th><th scope="col">Sanitized Destination</th><th scope="col">Source / Location</th><th scope="col">Outcome / Policy</th></tr></thead><tbody>${contactsRows.join('')}</tbody></table></div>`
      : '<p class="empty">None observed within reported coverage.</p>';

  const disclosureRows = disclosures.map(
    (d) =>
      `<tr><td><code>${escapeHtml(d.file)}</code> @ ${escapeHtml(d.offset)}</td><td><code>${escapeHtml(d.kind)}</code></td><td><code>${escapeHtml(d.scope)}</code></td><td>${d.endpoint ? formatEndpoint(d.endpoint) : '<code>inert</code>'}</td></tr>`
  );

  const disclosuresSection =
    disclosureRows.length > 0
      ? `<div class="table-wrap"><table><caption>Passive disclosures that made no outbound contact</caption><thead><tr><th scope="col">Location</th><th scope="col">Kind</th><th scope="col">Scope</th><th scope="col">Sanitized Reference</th></tr></thead><tbody>${disclosureRows.join('')}</tbody></table></div>`
      : '<p class="empty">No passive external or inert disclosures recorded.</p>';

  const redactionSummary =
    evidence.redactions.length > 0
      ? evidence.redactions.map((r) => `${escapeHtml(r.field)}: ${escapeHtml(r.count)}`).join(' &middot; ')
      : 'None required';

  // Deduplicate bounded description by emitting all limits cleanly from LIMIT_DESCRIPTIONS
  const limitItems = evidence.limits.map(
    (l) => `<li><code>${escapeHtml(l)}</code> &mdash; ${escapeHtml(LIMIT_DESCRIPTIONS[l] || l)}</li>`
  );

  const fileRows = evidence.artifact.files.map(
    (f) =>
      `<tr><td><code>${escapeHtml(f.id)}</code>${f.id === evidence.artifact.entry ? ' (entry)' : ''}</td><td>${escapeHtml(f.bytes)} B</td><td><code class="hash">${escapeHtml(f.sha256)}</code></td><td><code class="hash">${escapeHtml(f.pathSha256)}</code></td></tr>`
  );

  const cssBody = `
    :root { --paper:#f8f9f4; --ink:#102923; --muted:#435953; --rule:#d1d9ce; --surface:#ffffff; --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
    * { box-sizing:border-box; }
    html { background:var(--paper); color:var(--ink); font-family:var(--sans); font-size:16px; line-height:1.5; }
    body { margin:0; padding:24px 16px 48px; }
    .wrap { max-width:920px; margin:0 auto; }
    .banner { background:${meta.bg}; border:2px solid ${meta.border}; border-radius:10px; padding:18px 20px; margin-bottom:20px; }
    .verdict-row { display:flex; align-items:baseline; justify-content:space-between; gap:12px; flex-wrap:wrap; }
    .verdict { font-family:var(--mono); font-size:1.75rem; font-weight:800; color:${meta.accent}; margin:0; letter-spacing:-0.02em; }
    .schema-tag { font-family:var(--mono); font-size:0.8rem; color:var(--muted); }
    .exit-meaning { margin:8px 0 6px; font-weight:600; }
    .claim { margin:0; color:var(--muted); font-size:0.94rem; }
    .notice { background:#fff6e5; border-left:4px solid #b45d17; padding:10px 14px; margin:12px 0 0; }
    section { background:var(--surface); border:1px solid var(--rule); border-radius:10px; padding:16px 18px; margin-bottom:16px; }
    h2 { margin:0 0 10px; font-size:1.05rem; letter-spacing:-0.01em; }
    dl { display:grid; grid-template-columns:max-content 1fr; gap:6px 16px; margin:0; font-size:0.92rem; }
    dt { color:var(--muted); font-weight:600; }
    dd { margin:0; word-break:break-all; }
    code { font-family:var(--mono); font-size:0.84em; background:#f0f3ec; padding:1px 5px; border-radius:4px; }
    .hash { word-break:break-all; font-size:0.78em; }
    .ep-id { color:var(--muted); font-family:var(--mono); font-size:0.8em; }
    .table-wrap { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:0.88rem; }
    caption { position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0,0,0,0); white-space:nowrap; }
    th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--rule); vertical-align:top; }
    th { font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); }
    .empty { margin:0; color:var(--muted); font-size:0.92rem; }
    ul { margin:6px 0 0; padding-left:20px; font-size:0.9rem; }
    li { margin-bottom:5px; }
    pre { margin:6px 0 0; padding:10px 12px; background:#f0f3ec; border-radius:6px; overflow-x:auto; font-family:var(--mono); font-size:0.84rem; }
    footer { margin-top:20px; font-size:0.82rem; color:var(--muted); display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; }
  `;
  const styleHash = crypto.createHash('sha256').update(cssBody, 'utf8').digest('base64');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>AirProof evidence</title>
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-${styleHash}'; base-uri 'none'; form-action 'none'">
  <style>${cssBody}</style>
</head>
<body>
  <div class="wrap">
    <header class="banner">
      <div class="verdict-row">
        <h1 class="verdict">${escapeHtml(evidence.verdict)}</h1>
        <span class="schema-tag">${escapeHtml(evidence.schema)} &middot; mode: ${escapeHtml(evidence.mode)} &middot; exit ${escapeHtml(evidence.exitCode)}</span>
      </div>
      <p class="exit-meaning">${escapeHtml(meta.exitMeaning)}</p>
      <p class="claim">${escapeHtml(claimLine)}</p>
      ${scenarioHeadlineWarning}
    </header>

    <main>
      <section>
        <h2>Artifact &amp; Scenario</h2>
        <dl>
          <dt>Artifact SHA-256</dt><dd><code class="hash">${escapeHtml(evidence.artifact.sha256 || 'null (incomplete snapshot)')}</code></dd>
          <dt>Snapshot size</dt><dd>${escapeHtml(totalBytes)} bytes across ${escapeHtml(evidence.artifact.files.length)} file(s) &middot; complete: <code>${escapeHtml(String(evidence.artifact.complete))}</code></dd>
          <dt>Scenario</dt><dd>${escapeHtml(scenarioLabel)}${evidence.scenarioResult.sha256 ? ` &middot; sha256 <code class="hash">${escapeHtml(evidence.scenarioResult.sha256)}</code>` : ''}</dd>
          <dt>Environment</dt><dd>Node <code>${escapeHtml(evidence.environment.node || 'n/a')}</code> &middot; Playwright <code>${escapeHtml(evidence.environment.playwright || 'n/a')}</code> &middot; Chromium <code>${escapeHtml(evidence.environment.chromium || 'n/a')}</code> &middot; Isolation: <code>${escapeHtml(evidence.environment.isolation)}</code> &middot; Headers: <code>${escapeHtml(evidence.environment.headers)}</code></dd>
          <dt>Reconciliation</dt><dd><code>both: ${escapeHtml(recCounts.both)}</code> &middot; <code>staticOnly: ${escapeHtml(recCounts.staticOnly)}</code> &middot; <code>runtimeOnly: ${escapeHtml(recCounts.runtimeOnly)}</code></dd>
        </dl>
      </section>

      <section>
        <h2>Attempted External Contacts, Active Findings &amp; Boundaries (${escapeHtml(contactsRows.length)})</h2>
        ${contactsTable}
      </section>

      <section>
        <h2>Passive Disclosures Without Contact (${escapeHtml(disclosures.length)})</h2>
        ${disclosuresSection}
      </section>

      <section>
        <h2>Coverage Boundaries &amp; Active Limits</h2>
        <ul>
          <li><code>INCONCLUSIVE</code> (exit 2) is never a pass. Static findings alone do not prove execution; blocked external attempts remain failures.</li>
          <li>Chromium instrumentation has inherent coverage boundaries for browser-internal or non-HTTP channels; Linux network namespace isolation prevents egress when <code>isolation: verified</code>.</li>
          ${limitItems.join('')}
        </ul>
      </section>

      <section>
        <h2>Redaction &amp; Reproducibility</h2>
        <dl>
          <dt>Sensitive fields redacted</dt><dd><strong>${escapeHtml(totalRedactions)}</strong> (${redactionSummary}) &mdash; credentials replaced with <code>***:***@</code>, query values replaced with <code>***</code>, fragments/headers/bodies/host paths omitted; canonical JSON persists opaque IDs only.</dd>
          <dt>Reproduce locally</dt><dd><pre>${escapeHtml(reproCommand)}</pre></dd>
        </dl>
      </section>

      <section>
        <h2>Snapshotted Files (${escapeHtml(evidence.artifact.files.length)})</h2>
        <div class="table-wrap">
          <table>
            <caption>Snapshotted artifact files and SHA-256 digests</caption>
            <thead><tr><th scope="col">File ID</th><th scope="col">Bytes</th><th scope="col">Content SHA-256</th><th scope="col">Path SHA-256</th></tr></thead>
            <tbody>${fileRows.join('')}</tbody>
          </table>
        </div>
      </section>
    </main>

    <footer>
      <span>Generated offline by AirProof &middot; Zero scripts &middot; Zero external requests</span>
      <span>Reconciliation links: ${escapeHtml(evidence.reconciliation.length)}</span>
    </footer>
  </div>
</body>
</html>
`;
}
