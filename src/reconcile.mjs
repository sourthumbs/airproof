/**
 * Indexed static-vs-runtime reconciliation by exact `(kind, endpoint)` identity
 * with bounded output expansion and strict `airproof-evidence.v1` validation.
 */

import { decideVerdict, validateEvidence } from './schema.mjs';

const MAX_RECONCILIATION_PAIRS = 50000;

export function reconcileFindings(staticFindings, runtimeObservations) {
  const obsByKey = new Map();
  for (let oi = 0; oi < runtimeObservations.length; oi++) {
    const o = runtimeObservations[oi];
    if (!o.endpoint) continue;
    const key = `${o.kind}|${o.endpoint}`;
    let bucket = obsByKey.get(key);
    if (!bucket) {
      bucket = [];
      obsByKey.set(key, bucket);
    }
    bucket.push(oi);
  }

  const matchedFindingIdx = new Set();
  const matchedObsIdx = new Set();
  const reconciliation = [];
  let overflow = false;

  for (let fi = 0; fi < staticFindings.length; fi++) {
    const f = staticFindings[fi];
    if (!f.endpoint) continue;
    const matches = obsByKey.get(`${f.kind}|${f.endpoint}`);
    if (!matches) continue;
    for (const oi of matches) {
      if (reconciliation.length >= MAX_RECONCILIATION_PAIRS) {
        overflow = true;
        break;
      }
      reconciliation.push({ finding: fi, observation: oi, relation: 'both' });
      matchedFindingIdx.add(fi);
      matchedObsIdx.add(oi);
    }
    if (overflow) break;
  }

  for (let fi = 0; fi < staticFindings.length && !overflow; fi++) {
    if (!matchedFindingIdx.has(fi)) {
      if (reconciliation.length >= MAX_RECONCILIATION_PAIRS) {
        overflow = true;
        break;
      }
      reconciliation.push({ finding: fi, observation: null, relation: 'staticOnly' });
    }
  }

  for (let oi = 0; oi < runtimeObservations.length && !overflow; oi++) {
    if (!matchedObsIdx.has(oi)) {
      if (reconciliation.length >= MAX_RECONCILIATION_PAIRS) {
        overflow = true;
        break;
      }
      reconciliation.push({ finding: null, observation: oi, relation: 'runtimeOnly' });
    }
  }

  return { reconciliation, overflow };
}

export function buildEvidenceReport({
  mode,
  environment,
  artifact,
  staticFindings,
  runtimeObservations,
  limits,
  redactions,
  scenarioResult,
}) {
  const { reconciliation, overflow } = reconcileFindings(staticFindings, runtimeObservations);
  const uniqueLimits = [...new Set(overflow ? [...limits, 'overflow'] : limits)];

  const draft = {
    schema: 'airproof-evidence.v1',
    mode,
    verdict: 'INCONCLUSIVE',
    exitCode: 2,
    environment,
    artifact,
    staticFindings,
    runtimeObservations,
    reconciliation,
    limits: uniqueLimits,
    redactions,
    scenarioResult,
  };

  const { verdict, exitCode } = decideVerdict(draft);
  draft.verdict = verdict;
  draft.exitCode = exitCode;

  const check = validateEvidence(draft);
  if (!check.valid) {
    throw new Error(`Internal evidence schema violation: ${check.errors.join('; ')}`);
  }

  return draft;
}
