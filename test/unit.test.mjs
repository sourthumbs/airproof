import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  inspectArtifact,
  auditArtifact,
  renderHtmlReport,
  validateEvidence,
  decideVerdict,
} from '../src/index.mjs';
import { snapshotArtifact, computeRootDigest } from '../src/manifest.mjs';
import { RedactionLedger } from '../src/redaction.mjs';
import { parseHeadersFile, resolveHeadersForPath } from '../src/headers.mjs';
import { createChildCdpRouter, drainAllRouters } from '../src/cdp-router.mjs';

describe('AirProof core invariants & red-team regressions (unit)', () => {
  it('computes deterministic binary root SHA-256 and rejects symlinks & intermediate dir symlinks', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-manifest-'));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-outside-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><h1>ok</h1>');
      fs.writeFileSync(path.join(dir, 'a.css'), 'body{color:#111}');
      const s1 = snapshotArtifact(dir);
      const s2 = snapshotArtifact(dir);
      assert.equal(s1.artifact.complete, true);
      assert.equal(s1.artifact.sha256, s2.artifact.sha256);
      assert.equal(s1.artifact.sha256, computeRootDigest(s1.artifact.files));
      assert.equal(s1.artifact.files[0].id, 'f1');
      assert.equal(s1.pathById.get('f1'), 'a.css');
      assert.equal(s1.pathById.get('f2'), 'index.html');

      // Direct symlink in dir
      fs.symlinkSync('/etc/hosts', path.join(dir, 'leak.txt'));
      const s3 = snapshotArtifact(dir);
      assert.equal(s3.artifact.complete, false);
      assert.equal(s3.artifact.sha256, null);
      assert.ok(s3.limits.includes('manifest'));

      // Intermediate directory symlink referenced by single-file HTML
      fs.writeFileSync(path.join(outside, 'secret.js'), 'console.log("secret");');
      fs.symlinkSync(outside, path.join(dir, 'symdir'));
      const htmlPath = path.join(dir, 'single.html');
      fs.writeFileSync(htmlPath, '<!doctype html><script src="symdir/secret.js"></script>');
      const s4 = snapshotArtifact(htmlPath);
      assert.equal(s4.artifact.complete, false);
      assert.equal(s4.artifact.sha256, null);
      assert.ok(s4.limits.includes('manifest'));
      assert.equal(s4.idByPath.has('symdir/secret.js'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('redacts credentials, queries, fragments, hostnames, paths, headers, bodies, and file: URLs', () => {
    const ledger = new RedactionLedger();
    const res = ledger.ingestUrl('https://alice:s3cr3t@tracker.example/secret-path?token=xyz#frag', {
      permittedOrigin: 'http://127.0.0.1:4567',
      hasHeaders: true,
      hasBody: true,
    });
    assert.equal(res.scope, 'external');
    assert.equal(res.endpoint, 'u1');

    const res2 = ledger.ingestUrl('https://bob:other@tracker.example/secret-path?token=xyz#other', {
      permittedOrigin: 'http://127.0.0.1:4567',
    });
    assert.equal(res2.endpoint, 'u1');

    const res3 = ledger.ingestUrl('https://tracker.example/secret-path?token=different', {
      permittedOrigin: 'http://127.0.0.1:4567',
    });
    assert.equal(res3.endpoint, 'u2');

    const resFile = ledger.ingestUrl('file:///etc/passwd');
    assert.equal(resFile.scope, 'unknown');

    const counts = Object.fromEntries(ledger.toArray().map((r) => [r.field, r.count]));
    assert.equal(counts.userinfo, 2);
    assert.equal(counts.query, 3);
    assert.equal(counts.fragment, 2);
    assert.equal(counts.host, 3);
    assert.equal(counts.path, 3);
    assert.equal(counts.headers, 1);
    assert.equal(counts.body, 1);
    assert.equal(counts.filesystem, 1);
  });

  it('rejects tampered contradictory verdicts in validateEvidence() AND renderHtmlReport()', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-tamper-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><script>fetch("https://tracker.example/x")</script>');
      const ev = await inspectArtifact(dir);
      assert.equal(ev.verdict, 'FAIL');
      assert.equal(validateEvidence(ev).valid, true);

      const tampered = structuredClone(ev);
      tampered.verdict = 'PASS';
      tampered.exitCode = 0;
      const check = validateEvidence(tampered);
      assert.equal(check.valid, false);
      assert.ok(check.errors.some((e) => e.includes('contradictory verdict')));
      assert.throws(() => renderHtmlReport(tampered), /contradictory/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does NOT false-fail on documentation strings containing fetch() or unused <template> tags', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-inert-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        `<!doctype html><head><title>Docs</title></head><body>
        <template><img src="https://tracker.example/unused-template.png"></template>
        <script>
          const docExample = "Example usage: fetch('https://api.example/v1') or new WebSocket('wss://ws.example')";
          const helper = { fetch(url) { return url; } };
          document.body.textContent = docExample;
        </script></body>`
      );
      const ev = await inspectArtifact(dir);
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'PASS');
      assert.equal(ev.exitCode, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('catches fetch() after a JS RegExp literal containing // and catches hardcoded 127.0.0.1 in inspect mode', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-regex-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        `<!doctype html><script>const re = /^https?:\\/\\//; fetch("http://127.0.0.1/admin");</script>`
      );
      const ev = await inspectArtifact(dir);
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'FAIL');
      assert.equal(ev.exitCode, 1);
      assert.ok(ev.staticFindings.some((f) => f.kind === 'connect' && f.scope === 'external' && f.policy === 'active'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces mixed rel="canonical preload" as active and <base> resolution', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-static-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'index.html'),
        '<!doctype html><head><base href="https://evil.example/"><link rel="canonical preload" href="style.css"></head>'
      );
      const ev = await inspectArtifact(dir);
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'FAIL');
      assert.equal(ev.exitCode, 1);
      assert.ok(ev.staticFindings.some((f) => f.scope === 'external' && f.policy === 'active'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('parses Cloudflare Pages _headers, flags mid-path wildcards/detachments, and stacks multi-CSP', () => {
    const good = parseHeadersFile(
      `/\n  Content-Security-Policy: default-src 'none'\n  Content-Security-Policy: frame-ancestors 'none'\n  X-Content-Type-Options: nosniff\n`
    );
    assert.equal(good.unsupported, false);
    const resolved = resolveHeadersForPath(good, '/');
    assert.deepEqual(resolved['content-security-policy'], ["default-src 'none'", "frame-ancestors 'none'"]);

    assert.equal(parseHeadersFile(`/*\n  ! Content-Security-Policy\n`).unsupported, true);
    assert.equal(parseHeadersFile(`/*.html\n  X-Content-Type-Options: nosniff\n`).unsupported, true);
  });

  it('preflight isolation failure returns INCONCLUSIVE (exit 2) without executing browser', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-iso-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><h1>clean</h1>');
      const ev = await auditArtifact(dir, { forcePreflightFail: true });
      assert.equal(validateEvidence(ev).valid, true);
      assert.equal(ev.verdict, 'INCONCLUSIVE');
      assert.equal(ev.exitCode, 2);
      assert.equal(ev.environment.isolation, 'unverified');
      assert.ok(ev.limits.includes('isolation'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('uses computed style-src sha256 CSP, never prints "certified", and strictly escapes report HTML', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-html-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><h1>ok</h1>');
      const ev = await inspectArtifact(dir);
      const html = renderHtmlReport(ev, { reproCommand: 'airproof inspect "<script>alert(1)</script>"' });
      assert.equal(/certified/i.test(html), false);
      assert.equal(html.includes('unsafe-inline'), false);
      assert.ok(/style-src 'sha256-[A-Za-z0-9+/=]+'/.test(html));
      assert.equal(html.includes('<script>alert(1)</script>'), false);
      assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('external runtime attempt ALWAYS fails even on abort race (outcome="unknown") or subsequent crash', () => {
    const res1 = decideVerdict({
      mode: 'audit',
      environment: { isolation: 'verified' },
      artifact: { complete: true },
      staticFindings: [],
      runtimeObservations: [
        { step: 0, kind: 'connect', scope: 'external', endpoint: 'u1', source: 'page', evidence: 'route', outcome: 'unknown' },
      ],
      limits: ['bounded', 'ambiguous'],
      scenarioResult: { status: 'passed', planned: 1, completed: 1, reason: 'none' },
    });
    assert.deepEqual(res1, { verdict: 'FAIL', exitCode: 1 });
  });

  it('CLI fails fast (exit 2) on unknown flag typos like --scneario', () => {
    const res = spawnSync(process.execPath, ['bin/airproof.mjs', 'inspect', 'README.md', '--scneario', 'foo.json'], {
      cwd: path.resolve('.'),
      encoding: 'utf8',
    });
    assert.equal(res.status, 2);
    assert.match(res.stderr, /Unknown option/);
  });

  it('recursively unwraps nested Target.receivedMessageFromTarget envelopes and routes nested commands', async () => {
    const networkEvents = [];
    const limits = [];
    const sentEnvelopes = [];

    const router = createChildCdpRouter({
      sendRoot: async (method, params) => {
        sentEnvelopes.push({ method, params });
        // Auto-ACK depth-1 and depth-2 commands through the same recursive path!
        const inner = JSON.parse(params.message);
        if (inner.method === 'Target.sendMessageToTarget') {
          const leaf = JSON.parse(inner.params.message);
          queueMicrotask(() => {
            router.handleReceivedMessage(
              [],
              params.sessionId,
              JSON.stringify({
                method: 'Target.receivedMessageFromTarget',
                params: {
                  sessionId: inner.params.sessionId,
                  message: JSON.stringify({ id: leaf.id, result: {} }),
                },
              })
            );
          });
        } else {
          queueMicrotask(() => {
            router.handleReceivedMessage([], params.sessionId, JSON.stringify({ id: inner.id, result: {} }));
          });
        }
      },
      onNetworkEvent: (tag, source, method, params) => networkEvents.push({ tag, source, method, params }),
      onLimit: (l) => limits.push(l),
      ackTimeoutMs: 500,
    });

    // Attach depth-1 iframe target
    router.attachTarget([], 'frame1', { type: 'iframe' }, true);
    // Depth-1 iframe emits nested Target.attachedToTarget for a dedicated worker!
    router.handleReceivedMessage(
      [],
      'frame1',
      JSON.stringify({
        method: 'Target.attachedToTarget',
        params: { sessionId: 'worker2', targetInfo: { type: 'worker' }, waitingForDebugger: true },
      })
    );
    const drained = await router.drainAttachments(1000);
    assert.equal(drained, true);
    assert.equal(limits.length, 0);

    // Deliver one direct (depth-1) and one nested (depth-2) Network.requestWillBeSent event
    router.handleReceivedMessage(
      [],
      'frame1',
      JSON.stringify({ method: 'Network.requestWillBeSent', params: { requestId: 'r1', request: { url: 'https://direct.example/a' } } })
    );
    router.handleReceivedMessage(
      [],
      'frame1',
      JSON.stringify({
        method: 'Target.receivedMessageFromTarget',
        params: {
          sessionId: 'worker2',
          message: JSON.stringify({
            method: 'Network.requestWillBeSent',
            params: { requestId: 'r2', request: { url: 'https://nested.example/b' } },
          }),
        },
      })
    );

    assert.equal(networkEvents.length, 2);
    assert.equal(networkEvents[0].source, 'frame');
    assert.equal(networkEvents[0].params.request.url, 'https://direct.example/a');
    assert.equal(networkEvents[1].source, 'dedicated');
    assert.equal(networkEvents[1].params.request.url, 'https://nested.example/b');
  });

  it('drainAttachments loops until newly added attachments finish and records instrumentation on deadline expiry', async () => {
    const limits = [];
    const router = createChildCdpRouter({
      sendRoot: () => new Promise(() => {}), // never resolves -> forces deadline expiry
      onNetworkEvent: () => {},
      onLimit: (l) => limits.push(l),
      ackTimeoutMs: 5000,
    });

    router.attachTarget([], 'slow-worker', { type: 'worker' }, true);
    const ok = await router.drainAttachments(80);
    assert.equal(ok, false);
    assert.ok(limits.includes('instrumentation'));
  });

  it('drainAllRouters drains cross-page/popup attachments added to router A while router B settles', async () => {
    const limits = [];
    let lateAttachedSettled = false;

    const routerA = createChildCdpRouter({
      sendRoot: async (method, params) => {
        const inner = JSON.parse(params.message);
        await new Promise((r) => setTimeout(r, 25));
        routerA.handleReceivedMessage([], params.sessionId, JSON.stringify({ id: inner.id, result: {} }));
        if (inner.method === 'Target.setAutoAttach') lateAttachedSettled = true;
      },
      onNetworkEvent: () => {},
      onLimit: (l) => limits.push(l),
    });

    const routerB = createChildCdpRouter({
      sendRoot: async (method, params) => {
        const inner = JSON.parse(params.message);
        await new Promise((r) => setTimeout(r, 20));
        // While routerB is draining, routerA receives a new attachment!
        if (inner.method === 'Network.enable') {
          routerA.attachTarget([], 'late-worker-on-A', { type: 'worker' }, false);
        }
        routerB.handleReceivedMessage([], params.sessionId, JSON.stringify({ id: inner.id, result: {} }));
      },
      onNetworkEvent: () => {},
      onLimit: (l) => limits.push(l),
    });

    routerB.attachTarget([], 'worker-on-B', { type: 'worker' }, false);
    const drained = await drainAllRouters([routerA, routerB], new Set(), 1500, (l) => limits.push(l));
    assert.equal(drained, true);
    assert.equal(lateAttachedSettled, true);
    assert.equal(limits.length, 0);
  });
});
