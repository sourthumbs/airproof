/**
 * AirProof Evidence Schema (airproof-evidence.v1) + deterministic verdict & validator.
 * Strict zero-dependency ESM module aligned with Draft 2020-12 JSON Schema.
 */

const obj = (properties) => ({
  type: 'object',
  properties,
  required: Object.keys(properties),
  additionalProperties: false,
});

const list = (items) => ({ type: 'array', items });
const one = (s) => ({ enum: s.split(' ') });
const opt = (x) => ({ anyOf: [x, { type: 'null' }] });
const str = (pattern) => ({ type: 'string', pattern });

const nonNegInt = {
  type: 'integer',
  minimum: 0,
  maximum: Number.MAX_SAFE_INTEGER,
};

export const SHA256_RE = /^[a-f0-9]{64}$/;
export const FILE_ID_RE = /^f[1-9][0-9]*$/;
export const ENDPOINT_ID_RE = /^u[1-9][0-9]*$/;
export const VERSION_RE = /^[0-9]+([.][0-9]+){1,3}$/;

export const MODES = ['inspect', 'observe', 'audit'];
export const VERDICTS = ['PASS', 'FAIL', 'INCONCLUSIVE'];
export const SCOPES = ['self', 'external', 'inert', 'unknown'];
export const KINDS = [
  'navigation',
  'metadata',
  'resource',
  'hint',
  'connect',
  'worker',
  'serviceWorker',
  'socket',
  'other',
];
export const POLICIES = ['active', 'disclosure', 'unresolved'];
export const SOURCES = ['page', 'frame', 'dedicated', 'shared', 'service', 'unknown'];
export const EVIDENCE_CHANNELS = ['route', 'cdp', 'playwright', 'csp', 'hook', 'server'];
export const OUTCOMES = [
  'attempt',
  'cspBlocked',
  'harnessAborted',
  'browserFailed',
  'responded',
  'completed',
  'registered',
  'unknown',
];
export const RELATIONS = ['both', 'staticOnly', 'runtimeOnly'];
export const LIMITS = [
  'staticOnly',
  'runtimeOnly',
  'bounded',
  'isolation',
  'manifest',
  'parse',
  'headers',
  'unsupported',
  'instrumentation',
  'ambiguous',
  'scenario',
  'pageError',
  'localFailure',
  'timeout',
  'crash',
  'overflow',
];
export const REDACTION_FIELDS = [
  'userinfo',
  'query',
  'fragment',
  'host',
  'path',
  'headers',
  'body',
  'filesystem',
  'diagnostics',
  'scenario',
];
export const ISOLATION_STATES = ['unused', 'verified', 'unverified'];
export const HEADER_STATES = ['unused', 'replayed', 'absent', 'unsupported'];
export const SCENARIO_STATUSES = ['unused', 'passed', 'failed', 'skipped'];
export const SCENARIO_REASONS = [
  'none',
  'setup',
  'missing',
  'ambiguous',
  'timeout',
  'navigation',
  'assertion',
  'error',
  'crash',
];

const sha = str('^[a-f0-9]{64}$');
const id = str('^f[1-9][0-9]*$');
const scope = one(SCOPES.join(' '));
const endpoint = opt(str('^u[1-9][0-9]*$'));
const version = opt(str('^[0-9]+([.][0-9]+){1,3}$'));
const kind = one(KINDS.join(' '));

export const evidenceJsonSchema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  ...obj({
    schema: { const: 'airproof-evidence.v1' },
    mode: one(MODES.join(' ')),
    verdict: one(VERDICTS.join(' ')),
    exitCode: { enum: [0, 1, 2] },

    environment: obj({
      node: version,
      playwright: version,
      chromium: version,
      isolation: one(ISOLATION_STATES.join(' ')),
      headers: one(HEADER_STATES.join(' ')),
    }),

    artifact: obj({
      complete: { type: 'boolean' },
      sha256: opt(sha),
      entry: opt(id),
      files: list(
        obj({
          id,
          pathSha256: sha,
          bytes: nonNegInt,
          sha256: sha,
        })
      ),
    }),

    staticFindings: list(
      obj({
        file: id,
        offset: nonNegInt,
        kind,
        scope,
        endpoint,
        policy: one(POLICIES.join(' ')),
      })
    ),

    runtimeObservations: list(
      obj({
        step: nonNegInt,
        kind,
        scope,
        endpoint,
        source: one(SOURCES.join(' ')),
        evidence: one(EVIDENCE_CHANNELS.join(' ')),
        outcome: one(OUTCOMES.join(' ')),
      })
    ),

    reconciliation: list(
      obj({
        finding: opt(nonNegInt),
        observation: opt(nonNegInt),
        relation: one(RELATIONS.join(' ')),
      })
    ),

    limits: {
      ...list(one(LIMITS.join(' '))),
      uniqueItems: true,
    },

    redactions: list(
      obj({
        field: one(REDACTION_FIELDS.join(' ')),
        count: { ...nonNegInt, minimum: 1 },
      })
    ),

    scenarioResult: obj({
      sha256: opt(sha),
      status: one(SCENARIO_STATUSES.join(' ')),
      planned: nonNegInt,
      completed: nonNegInt,
      reason: one(SCENARIO_REASONS.join(' ')),
    }),
  }),

  oneOf: VERDICTS.map((v, i) => ({
    properties: {
      verdict: { const: v },
      exitCode: { const: i },
    },
  })),
};

/**
 * Deterministic verdict precedence.
 * A demonstrated violation always returns FAIL (1) even if a subsequent browser
 * crash or limitation also occurred.
 */
export function decideVerdict(report) {
  // Any observed external runtime contact attempt ALWAYS fails, even if an abort race
  // set outcome="unknown" or a subsequent step/browser crashed.
  const hasRuntimeViolation = report.runtimeObservations.some((r) => r.scope === 'external');
  const hasStaticViolation = report.staticFindings.some(
    (f) => f.scope === 'external' && f.policy === 'active'
  );

  // A demonstrated runtime violation always fails, even if a later step or browser crashes.
  if (hasRuntimeViolation) {
    return { verdict: 'FAIL', exitCode: 1 };
  }

  // If a required scenario was skipped or failed to run in audit/observe mode and no
  // external contact occurred at runtime, return INCONCLUSIVE (exit 2) while preserving
  // static findings so an unrun scenario never disguises itself as a completed FAIL or PASS.
  if (
    report.mode !== 'inspect' &&
    (report.scenarioResult.status === 'skipped' ||
      (report.scenarioResult.status === 'failed' && report.scenarioResult.reason === 'missing'))
  ) {
    return { verdict: 'INCONCLUSIVE', exitCode: 2 };
  }

  if (hasStaticViolation) {
    return { verdict: 'FAIL', exitCode: 1 };
  }

  const informational = new Set(['bounded']);
  if (report.mode === 'inspect') informational.add('staticOnly');
  if (report.mode === 'observe') informational.add('runtimeOnly');

  const incomplete =
    !report.artifact.complete ||
    report.limits.some((x) => !informational.has(x)) ||
    report.staticFindings.some((f) => f.policy === 'unresolved') ||
    report.runtimeObservations.some((r) => r.scope === 'unknown' || r.outcome === 'unknown') ||
    (report.mode !== 'inspect' &&
      (report.environment.isolation !== 'verified' ||
        report.scenarioResult.status !== 'passed' ||
        report.scenarioResult.completed !== report.scenarioResult.planned));

  return incomplete ? { verdict: 'INCONCLUSIVE', exitCode: 2 } : { verdict: 'PASS', exitCode: 0 };
}

function isPlainObj(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function checkExactKeys(objVal, expectedKeys, path, errors) {
  if (!isPlainObj(objVal)) {
    errors.push(`${path}: expected object`);
    return false;
  }
  const actualKeys = Object.keys(objVal);
  for (const k of expectedKeys) {
    if (!Object.prototype.hasOwnProperty.call(objVal, k)) {
      errors.push(`${path}: missing required key "${k}"`);
    }
  }
  for (const k of actualKeys) {
    if (!expectedKeys.includes(k)) {
      errors.push(`${path}: unexpected key "${k}"`);
    }
  }
  return true;
}

function checkNonNegInt(v, path, errors, min = 0) {
  if (!Number.isSafeInteger(v) || v < min) {
    errors.push(`${path}: expected integer >= ${min}`);
  }
}

function checkOptRegex(v, re, path, errors) {
  if (v !== null && (typeof v !== 'string' || !re.test(v))) {
    errors.push(`${path}: expected null or string matching ${re}`);
  }
}

function checkEnum(v, allowed, path, errors) {
  if (!allowed.includes(v)) {
    errors.push(`${path}: invalid value "${v}"`);
  }
}

/**
 * Strict runtime validator for airproof-evidence.v1 + cross-record invariants.
 */
export function validateEvidence(report) {
  const errors = [];
  const topKeys = [
    'schema',
    'mode',
    'verdict',
    'exitCode',
    'environment',
    'artifact',
    'staticFindings',
    'runtimeObservations',
    'reconciliation',
    'limits',
    'redactions',
    'scenarioResult',
  ];
  if (!checkExactKeys(report, topKeys, '$', errors)) {
    return { valid: false, errors };
  }

  if (report.schema !== 'airproof-evidence.v1') errors.push('$.schema: must be "airproof-evidence.v1"');
  checkEnum(report.mode, MODES, '$.mode', errors);
  checkEnum(report.verdict, VERDICTS, '$.verdict', errors);
  if (![0, 1, 2].includes(report.exitCode)) errors.push('$.exitCode: must be 0, 1, or 2');
  if (VERDICTS.indexOf(report.verdict) !== report.exitCode) {
    errors.push(`$.exitCode: verdict "${report.verdict}" does not match exitCode ${report.exitCode}`);
  }

  if (checkExactKeys(report.environment, ['node', 'playwright', 'chromium', 'isolation', 'headers'], '$.environment', errors)) {
    checkOptRegex(report.environment.node, VERSION_RE, '$.environment.node', errors);
    checkOptRegex(report.environment.playwright, VERSION_RE, '$.environment.playwright', errors);
    checkOptRegex(report.environment.chromium, VERSION_RE, '$.environment.chromium', errors);
    checkEnum(report.environment.isolation, ISOLATION_STATES, '$.environment.isolation', errors);
    checkEnum(report.environment.headers, HEADER_STATES, '$.environment.headers', errors);
  }

  const fileIds = new Set();
  if (checkExactKeys(report.artifact, ['complete', 'sha256', 'entry', 'files'], '$.artifact', errors)) {
    if (typeof report.artifact.complete !== 'boolean') errors.push('$.artifact.complete: must be boolean');
    checkOptRegex(report.artifact.sha256, SHA256_RE, '$.artifact.sha256', errors);
    checkOptRegex(report.artifact.entry, FILE_ID_RE, '$.artifact.entry', errors);
    if (!report.artifact.complete && report.artifact.sha256 !== null) {
      errors.push('$.artifact.sha256: must be null when complete is false');
    }
    if (!Array.isArray(report.artifact.files)) {
      errors.push('$.artifact.files: must be array');
    } else {
      report.artifact.files.forEach((f, idx) => {
        const p = `$.artifact.files[${idx}]`;
        if (checkExactKeys(f, ['id', 'pathSha256', 'bytes', 'sha256'], p, errors)) {
          if (typeof f.id !== 'string' || !FILE_ID_RE.test(f.id)) errors.push(`${p}.id: invalid`);
          else fileIds.add(f.id);
          if (typeof f.pathSha256 !== 'string' || !SHA256_RE.test(f.pathSha256)) errors.push(`${p}.pathSha256: invalid`);
          checkNonNegInt(f.bytes, `${p}.bytes`, errors);
          if (typeof f.sha256 !== 'string' || !SHA256_RE.test(f.sha256)) errors.push(`${p}.sha256: invalid`);
        }
      });
      if (report.artifact.entry !== null && !fileIds.has(report.artifact.entry)) {
        errors.push(`$.artifact.entry: "${report.artifact.entry}" not present in artifact.files`);
      }
    }
  }

  if (!Array.isArray(report.staticFindings)) {
    errors.push('$.staticFindings: must be array');
  } else {
    report.staticFindings.forEach((f, idx) => {
      const p = `$.staticFindings[${idx}]`;
      if (checkExactKeys(f, ['file', 'offset', 'kind', 'scope', 'endpoint', 'policy'], p, errors)) {
        if (!fileIds.has(f.file)) errors.push(`${p}.file: unknown file id "${f.file}"`);
        checkNonNegInt(f.offset, `${p}.offset`, errors);
        checkEnum(f.kind, KINDS, `${p}.kind`, errors);
        checkEnum(f.scope, SCOPES, `${p}.scope`, errors);
        checkOptRegex(f.endpoint, ENDPOINT_ID_RE, `${p}.endpoint`, errors);
        checkEnum(f.policy, POLICIES, `${p}.policy`, errors);
      }
    });
  }

  if (!Array.isArray(report.runtimeObservations)) {
    errors.push('$.runtimeObservations: must be array');
  } else {
    report.runtimeObservations.forEach((r, idx) => {
      const p = `$.runtimeObservations[${idx}]`;
      if (checkExactKeys(r, ['step', 'kind', 'scope', 'endpoint', 'source', 'evidence', 'outcome'], p, errors)) {
        checkNonNegInt(r.step, `${p}.step`, errors);
        checkEnum(r.kind, KINDS, `${p}.kind`, errors);
        checkEnum(r.scope, SCOPES, `${p}.scope`, errors);
        checkOptRegex(r.endpoint, ENDPOINT_ID_RE, `${p}.endpoint`, errors);
        checkEnum(r.source, SOURCES, `${p}.source`, errors);
        checkEnum(r.evidence, EVIDENCE_CHANNELS, `${p}.evidence`, errors);
        checkEnum(r.outcome, OUTCOMES, `${p}.outcome`, errors);
      }
    });
  }

  if (!Array.isArray(report.reconciliation)) {
    errors.push('$.reconciliation: must be array');
  } else {
    const sfLen = Array.isArray(report.staticFindings) ? report.staticFindings.length : 0;
    const roLen = Array.isArray(report.runtimeObservations) ? report.runtimeObservations.length : 0;
    report.reconciliation.forEach((rec, idx) => {
      const p = `$.reconciliation[${idx}]`;
      if (checkExactKeys(rec, ['finding', 'observation', 'relation'], p, errors)) {
        checkEnum(rec.relation, RELATIONS, `${p}.relation`, errors);
        if (rec.finding !== null) {
          checkNonNegInt(rec.finding, `${p}.finding`, errors);
          if (rec.finding >= sfLen) errors.push(`${p}.finding: out of range`);
        }
        if (rec.observation !== null) {
          checkNonNegInt(rec.observation, `${p}.observation`, errors);
          if (rec.observation >= roLen) errors.push(`${p}.observation: out of range`);
        }
        if (rec.relation === 'both' && (rec.finding === null || rec.observation === null)) {
          errors.push(`${p}: relation "both" requires both finding and observation`);
        }
        if (rec.relation === 'staticOnly' && (rec.finding === null || rec.observation !== null)) {
          errors.push(`${p}: relation "staticOnly" requires finding !== null and observation === null`);
        }
        if (rec.relation === 'runtimeOnly' && (rec.finding !== null || rec.observation === null)) {
          errors.push(`${p}: relation "runtimeOnly" requires finding === null and observation !== null`);
        }
      }
    });
  }

  if (!Array.isArray(report.limits)) {
    errors.push('$.limits: must be array');
  } else {
    const seen = new Set();
    report.limits.forEach((l, idx) => {
      checkEnum(l, LIMITS, `$.limits[${idx}]`, errors);
      if (seen.has(l)) errors.push(`$.limits[${idx}]: duplicate limit "${l}"`);
      seen.add(l);
    });
  }

  if (!Array.isArray(report.redactions)) {
    errors.push('$.redactions: must be array');
  } else {
    const seen = new Set();
    report.redactions.forEach((r, idx) => {
      const p = `$.redactions[${idx}]`;
      if (checkExactKeys(r, ['field', 'count'], p, errors)) {
        checkEnum(r.field, REDACTION_FIELDS, `${p}.field`, errors);
        checkNonNegInt(r.count, `${p}.count`, errors, 1);
        if (seen.has(r.field)) errors.push(`${p}.field: duplicate "${r.field}"`);
        seen.add(r.field);
      }
    });
  }

  if (checkExactKeys(report.scenarioResult, ['sha256', 'status', 'planned', 'completed', 'reason'], '$.scenarioResult', errors)) {
    checkOptRegex(report.scenarioResult.sha256, SHA256_RE, '$.scenarioResult.sha256', errors);
    checkEnum(report.scenarioResult.status, SCENARIO_STATUSES, '$.scenarioResult.status', errors);
    checkNonNegInt(report.scenarioResult.planned, '$.scenarioResult.planned', errors);
    checkNonNegInt(report.scenarioResult.completed, '$.scenarioResult.completed', errors);
    checkEnum(report.scenarioResult.reason, SCENARIO_REASONS, '$.scenarioResult.reason', errors);
    if (report.scenarioResult.completed > report.scenarioResult.planned) {
      errors.push('$.scenarioResult.completed: cannot exceed planned');
    }
  }

  // Recompute verdict from underlying evidence and reject contradictory tampering (P0-2)
  if (errors.length === 0) {
    const expected = decideVerdict(report);
    if (report.verdict !== expected.verdict || report.exitCode !== expected.exitCode) {
      errors.push(
        `$.verdict: contradictory verdict "${report.verdict}" (exit ${report.exitCode}); evidence requires "${expected.verdict}" (exit ${expected.exitCode})`
      );
    }
  }

  return { valid: errors.length === 0, errors };
}
