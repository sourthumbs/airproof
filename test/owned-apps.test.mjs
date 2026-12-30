import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditArtifact, inspectArtifact, renderHtmlReport, validateEvidence } from '../src/index.mjs';

describe('AirProof owned-product dogfood audits', () => {
  it('SatsLedger v1.1 single-file offline HTML passes with interactive 2026 demo scenario', async () => {
    const scenarioPath = path.resolve('scenarios/satsledger-reconcile.json');
    const ev = await auditArtifact('/home/sourthumbs/Work/satsledger/dist/satsledger-offline.html', {
      scenario: fs.existsSync(scenarioPath) ? scenarioPath : null,
      dwellMs: 800,
    });
    assert.equal(validateEvidence(ev).valid, true);
    assert.equal(ev.verdict, 'PASS');
    assert.equal(ev.exitCode, 0);
    assert.equal(ev.environment.isolation, 'verified');
    assert.equal(
      ev.runtimeObservations.filter((r) => r.scope === 'external').length,
      0,
      'SatsLedger must make zero external requests during interactive reconciliation'
    );

    // Self-audit the generated HTML report — must PASS (exit 0)!
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-self-'));
    try {
      const reportPath = path.join(tmpDir, 'satsledger-report.html');
      fs.writeFileSync(reportPath, renderHtmlReport(ev), 'utf8');
      const selfEv = await auditArtifact(reportPath, { dwellMs: 400 });
      assert.equal(validateEvidence(selfEv).valid, true);
      assert.equal(selfEv.verdict, 'PASS');
      assert.equal(selfEv.exitCode, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('devzane.ai homepage passes with disclosures and replayed _headers', async () => {
    const ev = await auditArtifact('/home/sourthumbs/Work/devzane-site/index.html', { dwellMs: 600 });
    assert.equal(validateEvidence(ev).valid, true);
    assert.equal(ev.verdict, 'PASS');
    assert.equal(ev.exitCode, 0);
    assert.equal(ev.environment.isolation, 'verified');
    assert.equal(ev.environment.headers, 'replayed');
    assert.ok(ev.staticFindings.some((f) => f.kind === 'metadata' && f.policy === 'disclosure'));
    assert.ok(ev.staticFindings.some((f) => f.kind === 'navigation' && f.scope === 'external' && f.policy === 'disclosure'));
  });

  it('devzane.ai /bruce-wedding/ fails loudly (detects external fonts & media)', async () => {
    const ev = await auditArtifact('/home/sourthumbs/Work/devzane-site/bruce-wedding/index.html', { dwellMs: 600 });
    assert.equal(validateEvidence(ev).valid, true);
    assert.equal(ev.verdict, 'FAIL');
    assert.equal(ev.exitCode, 1);
    assert.equal(ev.environment.isolation, 'verified');
    assert.ok(ev.runtimeObservations.filter((r) => r.scope === 'external').length >= 1);
  });

  it('ProofCam offline verifier surfaces service-worker/fetch boundaries honestly (never false PASS)', async () => {
    const ev = await inspectArtifact('/home/sourthumbs/Work/proofcam/verifier/offline');
    assert.equal(validateEvidence(ev).valid, true);
    // ProofCam offline verifier uses dynamic fetch/service-worker cache APIs,
    // so AirProof must report unresolved/serviceWorker boundaries rather than claiming a clean PASS!
    assert.notEqual(ev.verdict, 'PASS');
    assert.ok(ev.staticFindings.some((f) => f.kind === 'serviceWorker' || f.policy === 'unresolved'));
  });
});
