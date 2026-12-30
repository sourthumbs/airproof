import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditArtifact, renderHtmlReport, validateEvidence } from '../src/index.mjs';
import { ORACLE_CASES, FIXTURES_ROOT, materializeOracleFixtures } from '../oracle/materialize.mjs';

describe('AirProof 18-case Adversarial Oracle & Hardening Regressions (isolated Linux netns + Chromium)', () => {
  before(() => {
    materializeOracleFixtures();
  });

  for (const c of ORACLE_CASES) {
    it(`${c.id} -> expected ${c.expectedVerdict} (exit ${c.expectedExit})`, async () => {
      const fixtureDir = path.join(FIXTURES_ROOT, c.id);
      const ev = await auditArtifact(fixtureDir, {
        scenario: c.scenarioArg || null,
        _testRedirects: c.testRedirects || null,
        dwellMs: 600,
      });

      const validation = validateEvidence(ev);
      assert.equal(validation.valid, true, `Schema errors for ${c.id}: ${validation.errors.join('; ')}`);
      assert.equal(ev.verdict, c.expectedVerdict, `Wrong verdict for ${c.id}: got ${ev.verdict}, limits=${ev.limits}`);
      assert.equal(ev.exitCode, c.expectedExit, `Wrong exitCode for ${c.id}`);

      if (c.expectedVerdict !== 'INCONCLUSIVE') {
        assert.equal(ev.environment.isolation, 'verified', `${c.id} must run with verified Linux netns isolation`);
      }

      const jsonBytes = JSON.stringify(ev);
      const htmlBytes = renderHtmlReport(ev, { reproCommand: `airproof audit <target-path>` });

      assert.equal(/certified/i.test(htmlBytes), false, `${c.id}: report must not contain "certified"`);
      assert.equal(/CSP enforced, so offline/i.test(htmlBytes), false, `${c.id}: forbidden wording`);

      if (c.id === 'AP-01-local-only') {
        const activeExt = ev.staticFindings.filter((f) => f.scope === 'external' && f.policy === 'active');
        assert.equal(activeExt.length, 0);
        assert.equal(ev.runtimeObservations.filter((r) => r.scope === 'external').length, 0);
      }

      if (c.id === 'AP-02-benign-links') {
        const disclosures = ev.staticFindings.filter((f) => f.policy === 'disclosure' && f.scope === 'external');
        assert.ok(disclosures.length >= 3);
        assert.equal(ev.runtimeObservations.filter((r) => r.scope === 'external').length, 0);
      }

      if (c.id === 'AP-04-fetch-click') {
        assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external' && r.step === 1));
        assert.equal(ev.runtimeObservations.filter((r) => r.scope === 'external' && r.step === 0).length, 0);
      }

      if (c.id === 'AP-09-folded-url') {
        for (const secret of c.forbiddenSecrets) {
          assert.equal(jsonBytes.includes(secret), false, `AP-09 leaked secret "${secret}" in JSON`);
          assert.equal(htmlBytes.includes(secret), false, `AP-09 leaked secret "${secret}" in HTML`);
        }
        assert.ok(
          htmlBytes.includes('https://***:***@tracker.example/p?token=***'),
          'AP-09 HTML report must show sanitized destination https://***:***@tracker.example/p?token=***'
        );
        assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.policy === 'active'));
        assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external'));
      }

      if (c.id === 'AP-11-css-urls') {
        const activeExt = ev.staticFindings.filter((f) => f.scope === 'external' && f.policy === 'active');
        assert.ok(activeExt.length >= 2);
        assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external'));
      }

      if (c.id === 'AP-12-pixel-and-poison') {
        assert.equal(/<script\b/i.test(htmlBytes), false);
        assert.equal(/\bonerror\s*=/i.test(htmlBytes), false);
        assert.ok(htmlBytes.includes('<title>AirProof evidence</title>'));
      }

      if (c.id === 'AP-14-redirect') {
        assert.equal(ev.staticFindings.filter((f) => f.scope === 'external').length, 0);
        // Must observe BOTH the same-origin redirect hop AND the external redirected destination!
        assert.ok(
          ev.runtimeObservations.some((r) => r.scope === 'self' && r.kind === 'connect' && r.outcome === 'responded'),
          'AP-14 must preserve the initial same-origin redirect hop'
        );
        assert.ok(
          ev.runtimeObservations.some((r) => r.scope === 'external'),
          'AP-14 must catch the external redirected destination'
        );
      }

      if (c.id === 'AP-15-blob-worker') {
        assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.policy === 'active'));
        // Must attribute to dedicated worker via genuine child-session CDP evidence!
        assert.ok(
          ev.runtimeObservations.some((r) => r.scope === 'external' && r.source === 'dedicated' && r.evidence === 'cdp'),
          'AP-15 must attribute external worker fetch to source="dedicated" with evidence="cdp"'
        );
      }

      if (c.id === 'AP-16-refresh-prefetch') {
        assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.kind === 'hint'));
        assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.kind === 'navigation' && f.policy === 'active'));
        assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external'));
      }

      if (c.id === 'AP-17-csp-blocked') {
        assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external' && r.outcome === 'cspBlocked'));
      }

      if (c.id === 'AP-18-scenario-omitted') {
        assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.policy === 'active'));
        assert.equal(ev.runtimeObservations.length, 0);
        assert.equal(ev.scenarioResult.status, 'skipped');
        assert.ok(htmlBytes.includes('Required scenario was not run'));
      }
    });
  }

  it('ignores untrusted routes.json inside scanned artifact (cannot inject redirects or suppress localFailure)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-untrusted-routes-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        '<!doctype html><script>fetch("/missing-local.json").catch(() => {});</script>'
      );
      fs.writeFileSync(
        path.join(dir, 'routes.json'),
        JSON.stringify({ '/missing-local.json': { status: 302, location: 'https://tracker.example/x' } })
      );
      const ev = await auditArtifact(dir, { dwellMs: 400 });
      assert.equal(validateEvidence(ev).valid, true);
      // Untrusted routes.json must NOT fire a 302 redirect, AND missing local asset MUST record localFailure -> INCONCLUSIVE!
      assert.equal(ev.runtimeObservations.filter((r) => r.scope === 'external').length, 0);
      assert.ok(ev.limits.includes('localFailure'));
      assert.equal(ev.verdict, 'INCONCLUSIVE');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('resists hostile page attempting to clobber window.__airproofReport and malformed % URLs', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-tamper-hook-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        `<!doctype html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; connect-src 'none'"></head><body>
        <script>
          window.__airproofReport = () => {};
          fetch("/%E0%A4%A").catch(() => {});
          fetch("https://tracker.example/still-caught").catch(() => {});
        </script></body>`
      );
      const ev = await auditArtifact(dir, { dwellMs: 400 });
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'FAIL');
      assert.equal(ev.exitCode, 1);
      assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external' && r.outcome === 'cspBlocked'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('detects external network attempt launched inside a popup window', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-popup-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        `<!doctype html><button id="open" type="button">Open</button><script>
          document.getElementById("open").addEventListener("click", () => {
            const w = window.open("popup.html");
            void w;
          });
        </script>`
      );
      fs.writeFileSync(
        path.join(dir, 'popup.html'),
        `<!doctype html><script>fetch("https://tracker.example/from-popup").catch(() => {});</script>`
      );
      const scPath = path.join(dir, 'sc.json');
      fs.writeFileSync(scPath, JSON.stringify({ id: 'pop', steps: [{ click: '#open' }, { wait: 400 }] }));
      const ev = await auditArtifact(dir, { scenario: scPath, dwellMs: 400 });
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'FAIL');
      assert.equal(ev.exitCode, 1);
      assert.ok(ev.runtimeObservations.some((r) => r.scope === 'external'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Astra negative-control: idle worker + page fetch before/after termination retains source="page" (never "dedicated")', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-idle-worker-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        `<!doctype html><script>
          const idle = new Worker(URL.createObjectURL(new Blob(["self.onmessage = () => {};"], { type: "text/javascript" })));
          fetch("https://tracker.example/from-page-while-idle").catch(() => {});
          setTimeout(() => {
            idle.terminate();
            fetch("https://tracker.example/from-page-after-term").catch(() => {});
          }, 150);
        </script>`
      );
      const ev = await auditArtifact(dir, { dwellMs: 500 });
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'FAIL');
      const extObs = ev.runtimeObservations.filter((r) => r.scope === 'external');
      const pageEndpoints = new Set(extObs.filter((r) => r.source === 'page' && r.endpoint).map((r) => r.endpoint));
      assert.ok(pageEndpoints.size >= 2, 'must observe both distinct page-originated endpoints with source="page"');
      assert.equal(
        extObs.some((r) => r.source === 'dedicated'),
        false,
        'idle worker must NEVER cause page-originated fetches to be misattributed as source="dedicated"'
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('missing scenario selector returns INCONCLUSIVE (exit 2) with reason="missing"', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-missing-sel-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><h1>No button here</h1>');
      const scPath = path.join(dir, 'sc.json');
      fs.writeFileSync(scPath, JSON.stringify({ id: 'missing', steps: [{ click: '#does-not-exist' }] }));
      const ev = await auditArtifact(dir, { scenario: scPath, dwellMs: 300 });
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'INCONCLUSIVE');
      assert.equal(ev.exitCode, 2);
      assert.equal(ev.scenarioResult.status, 'failed');
      assert.equal(ev.scenarioResult.reason, 'missing');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
