/**
 * AirProof public programmatic API.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { snapshotArtifact } from './manifest.mjs';
import { RedactionLedger, sanitizeDiagnosticPath, stripControlChars } from './redaction.mjs';
import { scanArtifactStatic } from './static-scanner.mjs';
import { runIsolatedObserver } from './containment.mjs';
import { buildEvidenceReport } from './reconcile.mjs';
import { renderHtmlReport } from './report-html.mjs';
import { validateEvidence, decideVerdict, evidenceJsonSchema } from './schema.mjs';

const EVIDENCE_RANK = {
  csp: 5,
  route: 4,
  cdp: 3,
  playwright: 2,
  hook: 1,
  server: 0,
};

function cleanNodeVersion() {
  const m = /([0-9]+(?:\.[0-9]+){1,3})/.exec(process.versions.node || '');
  return m ? m[1] : null;
}

/**
 * Load a declarative scenario file or select a named scenario from the snapshotted
 * sidecar `scenario.json`. Malformed or symlinked sidecars fail closed (`skippedRequired: true`).
 */
function resolveScenarioInput(targetPath, snapshot, scenarioArg) {
  const sidecarId = snapshot.idByPath.get('scenario.json') || null;
  const sidecarBytes = sidecarId ? snapshot.snapshots.get(sidecarId) : null;

  // Also check if a symlinked/unreadable `scenario.json` existed on disk inside a directory target
  let diskSidecarBroken = false;
  if (!sidecarBytes && !snapshot.isSingleFile) {
    const absSidecar = path.join(path.resolve(targetPath), 'scenario.json');
    try {
      const st = fs.lstatSync(absSidecar);
      if (st.isSymbolicLink() || !st.isFile()) diskSidecarBroken = true;
    } catch {
      // does not exist
    }
  }
  if (diskSidecarBroken) {
    return { scenario: null, sha256: null, skippedRequired: true, reason: 'setup' };
  }

  let parsedSidecar = null;
  let sidecarSha256 = null;
  if (sidecarBytes) {
    try {
      parsedSidecar = JSON.parse(sidecarBytes.toString('utf8'));
      sidecarSha256 = crypto.createHash('sha256').update(sidecarBytes).digest('hex');
    } catch {
      return { scenario: null, sha256: null, skippedRequired: true, reason: 'setup' };
    }
  }

  if (scenarioArg) {
    const absScenario = path.resolve(scenarioArg);
    try {
      const st = fs.lstatSync(absScenario);
      if (st.isFile()) {
        const rawBytes = fs.readFileSync(absScenario);
        const parsed = JSON.parse(rawBytes.toString('utf8'));
        const sha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');
        return { scenario: parsed, sha256, skippedRequired: false };
      }
    } catch {
      // fall through to sidecar id lookup
    }
    if (parsedSidecar && parsedSidecar.id === scenarioArg) {
      return { scenario: parsedSidecar, sha256: sidecarSha256, skippedRequired: false };
    }
    return { scenario: null, sha256: null, skippedRequired: true, reason: 'setup' };
  }

  if (parsedSidecar && parsedSidecar.required === true) {
    return {
      scenario: null,
      sha256: sidecarSha256,
      skippedRequired: true,
      planned: 1 + (Array.isArray(parsedSidecar.steps) ? parsedSidecar.steps.length : 0),
      reason: 'setup',
    };
  }

  return { scenario: null, sha256: null, skippedRequired: false };
}

export const ENDPOINT_LABELS_SYM = Symbol.for('airproof.endpointLabels');

function attachEndpointLabels(evidence, ledger) {
  Object.defineProperty(evidence, ENDPOINT_LABELS_SYM, {
    value: ledger.getEndpointLabels(),
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return evidence;
}

export async function inspectArtifact(targetPath, options = {}) {
  const snapshot = snapshotArtifact(targetPath, options);
  const ledger = new RedactionLedger();
  const { staticFindings, limits: scanLimits } = scanArtifactStatic(snapshot, ledger, {
    permittedOrigin: null,
  });

  const limits = ['bounded', 'staticOnly', ...snapshot.limits, ...scanLimits];

  return attachEndpointLabels(
    buildEvidenceReport({
      mode: 'inspect',
      environment: {
        node: cleanNodeVersion(),
        playwright: null,
        chromium: null,
        isolation: 'unused',
        headers: 'unused',
      },
      artifact: snapshot.artifact,
      staticFindings,
      runtimeObservations: [],
      limits,
      redactions: ledger.toArray(),
      scenarioResult: {
        sha256: null,
        status: 'unused',
        planned: 0,
        completed: 0,
        reason: 'none',
      },
    }),
    ledger
  );
}

async function runDynamicAudit(mode, targetPath, options = {}) {
  const snapshot = snapshotArtifact(targetPath, options);
  const ledger = new RedactionLedger();

  const resolvedScenario = resolveScenarioInput(targetPath, snapshot, options.scenario || null);

  if (resolvedScenario.skippedRequired) {
    let staticFindings = [];
    let scanLimits = [];
    if (mode === 'audit') {
      const s = scanArtifactStatic(snapshot, ledger, { permittedOrigin: null });
      staticFindings = s.staticFindings;
      scanLimits = s.limits;
    }
    const limits = ['bounded', ...(mode === 'observe' ? ['runtimeOnly'] : []), 'scenario', ...snapshot.limits, ...scanLimits];
    return attachEndpointLabels(
      buildEvidenceReport({
        mode,
        environment: {
          node: cleanNodeVersion(),
          playwright: null,
          chromium: null,
          isolation: 'unused',
          headers: 'unused',
        },
        artifact: snapshot.artifact,
        staticFindings,
        runtimeObservations: [],
        limits,
        redactions: ledger.toArray(),
        scenarioResult: {
          sha256: resolvedScenario.sha256,
          status: 'skipped',
          planned: resolvedScenario.planned ?? 1,
          completed: 0,
          reason: resolvedScenario.reason || 'setup',
        },
      }),
      ledger
    );
  }

  if (!snapshot.artifact.complete || !snapshot.artifact.entry) {
    let staticFindings = [];
    let scanLimits = [];
    if (mode === 'audit') {
      const s = scanArtifactStatic(snapshot, ledger, { permittedOrigin: null });
      staticFindings = s.staticFindings;
      scanLimits = s.limits;
    }
    return buildEvidenceReport({
      mode,
      environment: {
        node: cleanNodeVersion(),
        playwright: null,
        chromium: null,
        isolation: 'unused',
        headers: 'unused',
      },
      artifact: snapshot.artifact,
      staticFindings,
      runtimeObservations: [],
      limits: ['bounded', ...(mode === 'observe' ? ['runtimeOnly'] : []), 'manifest', ...snapshot.limits, ...scanLimits],
      redactions: ledger.toArray(),
      scenarioResult: {
        sha256: resolvedScenario.sha256,
        status: 'skipped',
        planned: 1 + (resolvedScenario.scenario?.steps?.length || 0),
        completed: 0,
        reason: 'setup',
      },
    });
  }

  const serializedFiles = [];
  for (const f of snapshot.artifact.files) {
    const relPath = snapshot.pathById.get(f.id);
    const buf = snapshot.snapshots.get(f.id);
    serializedFiles.push({ relPath, b64: buf.toString('base64') });
  }
  const entryRelPath = snapshot.pathById.get(snapshot.artifact.entry);

  const workerResult = await runIsolatedObserver(
    {
      files: serializedFiles,
      entryRelPath,
      scenario: resolvedScenario.scenario,
      scenarioSha256: resolvedScenario.sha256,
      plannedSteps: 1 + (resolvedScenario.scenario?.steps?.length || 0),
      // Trusted test-harness redirect map ONLY — never parsed from untrusted artifacts!
      testRedirects: options._testRedirects || null,
      dwellMs: options.dwellMs ?? 1000,
      navigationTimeoutMs: options.navigationTimeoutMs ?? 10000,
      actionTimeoutMs: options.actionTimeoutMs ?? 5000,
    },
    {
      overallTimeoutMs: options.overallTimeoutMs ?? 60000,
      forcePreflightFail: options.forcePreflightFail === true,
    }
  );

  let staticFindings = [];
  let scanLimits = [];
  if (mode === 'audit') {
    const s = scanArtifactStatic(snapshot, ledger, {
      permittedOrigin: workerResult.permittedOrigin || null,
    });
    staticFindings = s.staticFindings;
    scanLimits = s.limits;
  }

  // Ingest and merge runtime observations preserving highest-specificity evidence channel
  const obsByKey = new Map();
  for (const ev of workerResult.observations || []) {
    const { scope, endpoint } = ledger.ingestUrl(ev.url, {
      permittedOrigin: workerResult.permittedOrigin,
      hasHeaders: ev.hasHeaders,
      hasBody: ev.hasBody,
    });
    const obsKey = `${ev.step}|${ev.kind}|${scope}|${endpoint}|${ev.source}|${ev.outcome}`;
    const existing = obsByKey.get(obsKey);
    if (!existing || (EVIDENCE_RANK[ev.evidence] ?? 0) > (EVIDENCE_RANK[existing.evidence] ?? 0)) {
      obsByKey.set(obsKey, {
        step: ev.step,
        kind: ev.kind,
        scope,
        endpoint,
        source: ev.source,
        evidence: ev.evidence,
        outcome: ev.outcome,
      });
    }
  }
  const runtimeObservations = [...obsByKey.values()];

  if (resolvedScenario.scenario?.steps?.length) {
    ledger.record('scenario', resolvedScenario.scenario.steps.length);
  }

  const limits = [
    'bounded',
    ...(mode === 'observe' ? ['runtimeOnly'] : []),
    ...snapshot.limits,
    ...scanLimits,
    ...(workerResult.limits || []),
  ];

  return attachEndpointLabels(
    buildEvidenceReport({
      mode,
      environment: {
        node: cleanNodeVersion(),
        playwright: workerResult.playwrightVersion || null,
        chromium: workerResult.chromiumVersion || null,
        isolation: workerResult.isolation || 'unverified',
        headers: workerResult.headersState || 'unused',
      },
      artifact: snapshot.artifact,
      staticFindings,
      runtimeObservations,
      limits,
      redactions: ledger.toArray(),
      scenarioResult: workerResult.scenarioResult,
    }),
    ledger
  );
}

export function observeArtifact(targetPath, options = {}) {
  return runDynamicAudit('observe', targetPath, options);
}

export function auditArtifact(targetPath, options = {}) {
  return runDynamicAudit('audit', targetPath, options);
}

export { renderHtmlReport, validateEvidence, decideVerdict, evidenceJsonSchema, sanitizeDiagnosticPath, stripControlChars };
