/**
 * Isolated browser observation worker (executed inside `unshare -Urn` Linux netns).
 *
 * Security & correctness guarantees:
 * - Layer A: Verifies distinct netns inode, loopback-only interfaces, zero non-loopback
 *   routes in `/proc/net/route`, and kernel-blocked IPv4 + IPv6 external TCP probes.
 * - Strict separation: NEVER reads `routes.json` from the scanned artifact; test-only
 *   redirects come exclusively via trusted `testRedirects` payload option.
 * - Loopback server guards against `URIError`, prototype lookups, CRLF headers, and
 *   sentinel collisions (`entryRelPath` passed out-of-band, never in `filesByPath`).
 * - Layer B: Context-wide Playwright `route` + `routeWebSocket` + `context.on('page')`
 *   for popups + closure-protected nonce-authenticated `context.exposeFunction` hooks
 *   with strict allowlists and event caps.
 * - Layer C: CDP `Network.*` (preserving every redirect hop!) + non-flattened
 *   `Target.setAutoAttach({ waitForDebuggerOnStart: true })` with `Target.sendMessageToTarget`
 *   + `Target.receivedMessageFromTarget` for dedicated/shared workers and iframes.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { parseHeadersFile, resolveHeadersForPath } from './headers.mjs';

const require = createRequire(import.meta.url);

const MAX_RAW_EVENTS = 5000;
const MAX_URL_LENGTH = 4096;
const ALLOWED_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const MIME_BY_EXT = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.cjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
};

function emitResult(obj) {
  process.stdout.write(`__AIRPROOF_RESULT__${JSON.stringify(obj)}\n`);
}

function readStdinJson() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => {
      data += c;
    });
    process.stdin.on('end', () => {
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(e);
      }
    });
    process.stdin.on('error', reject);
  });
}

function probeTcpBlocked(host, port) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port, timeout: 1000 });
    let done = false;
    const finish = (ok, code) => {
      if (done) return;
      done = true;
      try {
        sock.destroy();
      } catch {
        // ignore
      }
      resolve({ blocked: ok, code });
    };
    sock.on('connect', () => finish(false, 'CONNECTED'));
    sock.on('timeout', () => finish(false, 'TIMEOUT'));
    sock.on('error', (err) => {
      const blockedCodes = new Set(['ENETUNREACH', 'EHOSTUNREACH', 'ENETDOWN', 'EACCES', 'EPERM', 'EADDRNOTAVAIL']);
      finish(blockedCodes.has(err.code), err.code || 'ERROR');
    });
  });
}

function hasZeroNonLoopbackRoutes() {
  try {
    const content = fs.readFileSync('/proc/net/route', 'utf8');
    const lines = content.trim().split('\n').slice(1);
    for (const line of lines) {
      const iface = line.trim().split(/\s+/)[0];
      if (iface && iface !== 'lo') return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function verifyKernelIsolation() {
  const parentNs = process.env.AIRPROOF_PARENT_NETNS || '';
  let childNs = '';
  try {
    childNs = fs.readlinkSync('/proc/self/ns/net');
  } catch {
    return false;
  }
  if (!childNs || (parentNs && childNs === parentNs)) return false;

  const ifaces = os.networkInterfaces();
  const names = Object.keys(ifaces);
  if (names.length === 0 || names.some((n) => n !== 'lo')) return false;

  if (!hasZeroNonLoopbackRoutes()) return false;

  const v4 = await probeTcpBlocked('1.1.1.1', 80);
  const v6 = await probeTcpBlocked('2606:4700:4700::1111', 80);
  return v4.blocked && v6.blocked;
}

function loadPlaywright() {
  const candidates = [process.env.AIRPROOF_PLAYWRIGHT_PATH, 'playwright-core'].filter(Boolean);
  for (const mod of candidates) {
    try {
      const pw = require(mod);
      let version = null;
      try {
        const pkgPath = require.resolve(path.join(mod, 'package.json'));
        version = JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || null;
      } catch {
        try {
          const pkgPath = require.resolve('playwright-core/package.json');
          version = JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || null;
        } catch {
          version = null;
        }
      }
      return { pw, version };
    } catch {
      // continue
    }
  }
  return { pw: null, version: null };
}

function findChromiumExecutable() {
  const candidates = [
    process.env.AIRPROOF_CHROMIUM,
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

function normalizeVersion(v) {
  if (!v) return null;
  const m = /([0-9]+(?:\.[0-9]+){1,3})/.exec(String(v));
  return m ? m[1] : null;
}

function mapResourceTypeToKind(rt, urlStr = '') {
  const t = String(rt || '').toLowerCase();
  if (urlStr.startsWith('ws:') || urlStr.startsWith('wss:') || t === 'websocket') return 'socket';
  if (t === 'document' || t === 'navigation') return 'navigation';
  if (t === 'fetch' || t === 'xhr' || t === 'beacon' || t === 'eventsource' || t === 'ping') return 'connect';
  if (
    ['script', 'stylesheet', 'image', 'font', 'media', 'manifest', 'object', 'texttrack', 'cspviolationreport'].includes(t)
  ) {
    return 'resource';
  }
  if (t === 'worker' || t === 'sharedworker') return 'worker';
  if (t === 'serviceworker') return 'serviceWorker';
  return 'other';
}

function buildValidatedRedirectMap(testRedirects) {
  const map = new Map();
  if (!testRedirects || typeof testRedirects !== 'object' || Array.isArray(testRedirects)) return map;
  for (const [routePath, rule] of Object.entries(testRedirects)) {
    if (!Object.hasOwn(testRedirects, routePath)) continue;
    if (!routePath.startsWith('/')) continue;
    if (!rule || typeof rule !== 'object') continue;
    const status = Number(rule.status ?? 302);
    const location = rule.location;
    if (!ALLOWED_REDIRECT_STATUSES.has(status)) continue;
    if (typeof location !== 'string' || !location || /[\r\n\0]/.test(location)) continue;
    map.set(routePath, { status, location });
  }
  return map;
}

function startLoopbackServer(filesByPath, entryRelPath, parsedHeaders, redirectMap) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const host = req.headers.host || '';
      const addr = server.address();
      const expectedHost = `127.0.0.1:${addr.port}`;
      if (host !== expectedHost) {
        res.writeHead(421, { 'Content-Type': 'text/plain' });
        res.end('Misdirected Request');
        return;
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { 'Content-Type': 'text/plain' });
        res.end('Method Not Allowed');
        return;
      }

      let reqUrl;
      let cleanPath;
      try {
        reqUrl = new URL(req.url || '/', `http://${expectedHost}`);
        cleanPath = decodeURIComponent(reqUrl.pathname);
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Bad Request');
        return;
      }

      if (redirectMap.has(cleanPath)) {
        const rule = redirectMap.get(cleanPath);
        res.writeHead(rule.status, { Location: rule.location });
        res.end();
        return;
      }

      let relKey = cleanPath.replace(/^\/+/, '');
      if (!relKey || relKey.endsWith('/')) {
        relKey = `${relKey}index.html`;
      }
      if (!filesByPath.has(relKey) && cleanPath === '/' && entryRelPath && filesByPath.has(entryRelPath)) {
        relKey = entryRelPath;
      }

      const buf = filesByPath.get(relKey);
      if (!buf) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
        return;
      }

      const ext = path.extname(relKey).toLowerCase();
      const headers = {
        'Content-Type': MIME_BY_EXT[ext] || 'application/octet-stream',
        'Content-Length': String(buf.length),
        ...resolveHeadersForPath(parsedHeaders, cleanPath),
      };
      res.writeHead(200, headers);
      if (req.method === 'HEAD') res.end();
      else res.end(buf);
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function main() {
  const payload = await readStdinJson();
  const {
    files = [],
    entryRelPath = null,
    scenario = null,
    scenarioSha256 = null,
    testRedirects = null,
    dwellMs = 1000,
    navigationTimeoutMs = 10000,
    actionTimeoutMs = 5000,
  } = payload;

  const steps = Array.isArray(scenario?.steps) ? scenario.steps : [];
  const planned = 1 + steps.length;

  // Layer A: OS-enforced kernel isolation preflight
  const isolated = await verifyKernelIsolation();
  if (!isolated) {
    emitResult({
      isolation: 'unverified',
      headersState: 'unused',
      playwrightVersion: null,
      chromiumVersion: null,
      observations: [],
      limits: ['isolation'],
      scenarioResult: {
        sha256: scenarioSha256,
        status: 'skipped',
        planned,
        completed: 0,
        reason: 'setup',
      },
      permittedOrigin: null,
    });
    return;
  }

  const { pw, version: playwrightVersion } = loadPlaywright();
  if (!pw?.chromium) {
    emitResult({
      isolation: 'verified',
      headersState: 'unused',
      playwrightVersion: null,
      chromiumVersion: null,
      observations: [],
      limits: ['instrumentation'],
      scenarioResult: {
        sha256: scenarioSha256,
        status: 'skipped',
        planned,
        completed: 0,
        reason: 'setup',
      },
      permittedOrigin: null,
    });
    return;
  }

  const filesByPath = new Map();
  for (const f of files) {
    filesByPath.set(f.relPath, Buffer.from(f.b64, 'base64'));
  }

  let parsedHeaders = null;
  let headersState = 'absent';
  const limits = new Set();
  if (filesByPath.has('_headers')) {
    const res = parseHeadersFile(filesByPath.get('_headers').toString('utf8'));
    parsedHeaders = res;
    if (res.unsupported) {
      headersState = 'unsupported';
      limits.add('headers');
    } else {
      headersState = 'replayed';
    }
  }

  // Trusted test-harness redirects ONLY (never loaded from untrusted scanned artifact!)
  const redirectMap = buildValidatedRedirectMap(testRedirects);
  const { server, origin } = await startLoopbackServer(filesByPath, entryRelPath, parsedHeaders, redirectMap);
  const entryUrl = entryRelPath ? `${origin}/${entryRelPath}` : `${origin}/`;

  let browser = null;
  let chromiumVersion = null;
  let currentStep = 0;
  let completedSteps = 0;
  let scenarioStatus = 'passed';
  let scenarioReason = 'none';

  const rawEvents = [];
  const cdpRequests = new Map();
  const networkIdMeta = new Map(); // exact Chromium CDP networkId -> { url, kind, step }
  const childFailedByReqId = new Map(); // exact Chromium CDP requestId -> { sourceType, blockedReason }
  const routeAbortedUrls = new Set();
  const cspBlockedUrls = new Set();
  const hookNonce = crypto.randomBytes(16).toString('hex');
  const pendingAttachments = new Set();

  const recordRaw = (ev) => {
    if (rawEvents.length >= MAX_RAW_EVENTS) {
      limits.add('overflow');
      return;
    }
    const urlStr = typeof ev.url === 'string' ? ev.url.slice(0, MAX_URL_LENGTH) : '';
    rawEvents.push({
      step: ev.step ?? currentStep,
      url: urlStr,
      kind: ev.kind || 'other',
      source: ev.source || 'page',
      evidence: ev.evidence || 'cdp',
      outcome: ev.outcome || 'attempt',
      hasHeaders: Boolean(ev.hasHeaders),
      hasBody: Boolean(ev.hasBody),
    });
  };

  try {
    const executablePath = findChromiumExecutable();
    browser = await pw.chromium.launch({
      executablePath,
      headless: true,
      args: [
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-domain-reliability',
        '--disable-sync',
        '--metrics-recording-only',
        '--no-first-run',
        '--no-default-browser-check',
      ],
    });
    chromiumVersion = normalizeVersion(browser.version());

    const context = await browser.newContext({
      serviceWorkers: 'block',
      acceptDownloads: false,
      bypassCSP: false,
      ignoreHTTPSErrors: false,
    });

    // Context-wide nonce-authenticated bindings (inherited by ALL pages and popups!)
    await context.exposeFunction('__airproofReport', (nonce, channel, rawUrl, directive) => {
      if (nonce !== hookNonce || typeof rawUrl !== 'string') return;
      const safeUrl = rawUrl.slice(0, MAX_URL_LENGTH);
      if (channel === 'credFetch') {
        recordRaw({
          step: currentStep,
          url: safeUrl,
          kind: 'connect',
          source: 'page',
          evidence: 'hook',
          outcome: 'browserFailed',
        });
      } else if (channel === 'sw') {
        const isLocal = safeUrl.startsWith(`${origin}/`) || safeUrl === origin;
        if (isLocal) limits.add('unsupported');
        recordRaw({
          step: currentStep,
          url: safeUrl,
          kind: 'serviceWorker',
          source: 'page',
          evidence: 'hook',
          outcome: isLocal ? 'harnessAborted' : 'attempt',
        });
      } else if (channel === 'csp') {
        if (!safeUrl || safeUrl === 'inline' || safeUrl === 'eval' || safeUrl === 'data' || safeUrl === 'blob') return;
        cspBlockedUrls.add(safeUrl);
        const dir = typeof directive === 'string' ? directive : '';
        const kind = dir.startsWith('connect') ? 'connect' : dir.startsWith('worker') ? 'worker' : 'resource';
        recordRaw({
          step: currentStep,
          url: safeUrl,
          kind,
          source: 'page',
          evidence: 'csp',
          outcome: 'cspBlocked',
        });
      }
    });

    // Closure-protected init script: captures exposed binding + native URL/fetch/SW before
    // any artifact script executes, then deletes the global property from window!
    await context.addInitScript((nonce) => {
      const report = window.__airproofReport;
      try {
        delete window.__airproofReport;
      } catch {
        // ignore
      }
      if (typeof report !== 'function') return;
      const NativeURL = window.URL;
      const locHref = () => {
        try {
          return String(window.location.href);
        } catch {
          return '';
        }
      };

      try {
        if (typeof window.fetch === 'function') {
          const origFetch = window.fetch.bind(window);
          window.fetch = function (input, init) {
            try {
              const raw = typeof input === 'string' ? input : input instanceof NativeURL ? input.href : input?.url;
              if (typeof raw === 'string') {
                const u = new NativeURL(raw, locHref());
                if (u.username || u.password) {
                  report(nonce, 'credFetch', u.href, '');
                }
              }
            } catch {
              // ignore
            }
            return origFetch(input, init);
          };
        }
      } catch {
        // ignore
      }

      try {
        if (navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function') {
          const origReg = navigator.serviceWorker.register.bind(navigator.serviceWorker);
          navigator.serviceWorker.register = function (scriptURL, opts) {
            try {
              const resolved = new NativeURL(String(scriptURL), locHref()).href;
              report(nonce, 'sw', resolved, '');
            } catch {
              // ignore
            }
            return origReg(scriptURL, opts);
          };
        }
      } catch {
        // ignore
      }

      try {
        window.addEventListener(
          'securitypolicyviolation',
          (ev) => {
            if (ev && ev.isTrusted && ev.disposition === 'enforce' && ev.blockedURI) {
              report(nonce, 'csp', String(ev.blockedURI), String(ev.effectiveDirective || ''));
            }
          },
          true
        );
      } catch {
        // ignore
      }
    }, hookNonce);

    // Layer B: Playwright context-wide route & WebSocket interception
    await context.route('**/*', async (route) => {
      const req = route.request();
      const urlStr = req.url();
      const kind = mapResourceTypeToKind(req.resourceType(), urlStr);

      let parsed;
      try {
        parsed = new URL(urlStr);
      } catch {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      if (parsed.protocol === 'data:' || parsed.protocol === 'blob:' || parsed.protocol === 'about:') {
        await route.continue().catch(() => {});
        return;
      }

      if (parsed.origin === origin) {
        await route.continue().catch(() => {});
        return;
      }

      routeAbortedUrls.add(urlStr);
      let outcome = 'attempt';
      try {
        await route.abort('blockedbyclient');
        outcome = 'harnessAborted';
      } catch {
        limits.add('ambiguous');
        outcome = 'unknown';
      }

      let source = 'page';
      try {
        const f = req.frame();
        if (f && f !== f.page()?.mainFrame()) source = 'frame';
      } catch {
        source = 'dedicated';
      }

      recordRaw({
        step: currentStep,
        url: urlStr,
        kind,
        source,
        evidence: 'route',
        outcome,
        hasHeaders: true,
        hasBody: Boolean(req.postData()),
      });
    });

    if (typeof context.routeWebSocket === 'function') {
      await context.routeWebSocket('**/*', async (ws) => {
        const urlStr = ws.url();
        let isLocal = false;
        try {
          const u = new URL(urlStr);
          const perm = new URL(origin);
          isLocal = u.hostname === perm.hostname && u.port === perm.port;
        } catch {
          isLocal = false;
        }
        if (isLocal) {
          ws.connectToServer();
          return;
        }
        routeAbortedUrls.add(urlStr);
        let outcome = 'attempt';
        try {
          await ws.close();
          outcome = 'harnessAborted';
        } catch {
          limits.add('ambiguous');
          outcome = 'unknown';
        }
        recordRaw({
          step: currentStep,
          url: urlStr,
          kind: 'socket',
          source: 'page',
          evidence: 'route',
          outcome,
          hasHeaders: true,
          hasBody: false,
        });
      });
    }

    const emitMatchedChildFailure = (reqId, meta, failInfo) => {
      let outcome = 'browserFailed';
      if (failInfo.blockedReason === 'csp' || cspBlockedUrls.has(meta.url)) {
        outcome = 'cspBlocked';
      } else if (routeAbortedUrls.has(meta.url)) {
        outcome = 'harnessAborted';
      }
      recordRaw({
        step: meta.step,
        url: meta.url,
        kind: meta.kind,
        source: failInfo.sourceType,
        evidence: 'cdp',
        outcome,
        hasHeaders: true,
        hasBody: false,
      });
    };

    // Browser-level Fetch observation records exact Chromium `networkId -> { url, kind, step }`
    // so child-worker CDP `Network.loadingFailed(requestId)` correlates 1-to-1 by exact requestId
    // in either arrival order with zero heuristic guessing across targets or steps.
    let browserCdp = null;
    try {
      browserCdp = await browser.newBrowserCDPSession();
      browserCdp.on('Fetch.requestPaused', (ev) => {
        if (ev.networkId && ev.request?.url) {
          const meta = {
            url: ev.request.url,
            kind: mapResourceTypeToKind(ev.resourceType, ev.request.url),
            step: currentStep,
          };
          networkIdMeta.set(ev.networkId, meta);
          if (childFailedByReqId.has(ev.networkId)) {
            const failInfo = childFailedByReqId.get(ev.networkId);
            childFailedByReqId.delete(ev.networkId);
            emitMatchedChildFailure(ev.networkId, meta, failInfo);
          }
        }
        browserCdp.send('Fetch.continueRequest', { requestId: ev.requestId }).catch(() => {});
      });
      await browserCdp.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    } catch {
      limits.add('instrumentation');
    }

    // Layer C: CDP Network + Recursive Target/Worker/Popup Instrumentation
    let nextCdpId = 1;
    const wiredPages = new WeakSet();
    const wirePage = async (targetPage, label) => {
      if (wiredPages.has(targetPage)) return;
      wiredPages.add(targetPage);
      targetPage.on('pageerror', () => {
        limits.add('pageError');
      });

      targetPage.on('worker', (worker) => {
        try {
          const wUrl = worker.url();
          if (wUrl && !wUrl.startsWith(`${origin}/`) && !wUrl.startsWith('blob:') && !wUrl.startsWith('data:')) {
            recordRaw({
              step: currentStep,
              url: wUrl,
              kind: 'worker',
              source: 'dedicated',
              evidence: 'playwright',
              outcome: routeAbortedUrls.has(wUrl) ? 'harnessAborted' : 'attempt',
            });
          }
        } catch {
          // ignore
        }
      });

      let cdp;
      try {
        cdp = await context.newCDPSession(targetPage);
      } catch {
        limits.add('instrumentation');
        return;
      }

      const handleNetworkEvent = (sessionTag, sourceType, method, params) => {
        if (method === 'Network.requestWillBeSent') {
          const key = `${sessionTag}:${params.requestId}`;
          // Preserve intermediate redirect hop BEFORE overwriting with redirected destination!
          if (params.redirectResponse) {
            const prev = cdpRequests.get(key);
            if (prev && !prev.emitted) {
              prev.outcome = 'responded';
              prev.emitted = true;
              recordRaw({ ...prev, evidence: 'cdp' });
            }
          }
          const urlStr = params.request?.url || '';
          cdpRequests.set(key, {
            step: currentStep,
            url: urlStr,
            kind: mapResourceTypeToKind(params.type, urlStr),
            source: sourceType,
            hasHeaders: Boolean(params.request?.headers && Object.keys(params.request.headers).length),
            hasBody: Boolean(params.request?.postData),
            outcome: 'attempt',
            emitted: false,
          });
        } else if (method === 'Network.webSocketCreated') {
          recordRaw({
            step: currentStep,
            url: params.url || '',
            kind: 'socket',
            source: sourceType,
            evidence: 'cdp',
            outcome: routeAbortedUrls.has(params.url) ? 'harnessAborted' : 'attempt',
            hasHeaders: true,
          });
        } else if (method === 'Network.responseReceived') {
          const rec = cdpRequests.get(`${sessionTag}:${params.requestId}`);
          if (rec) rec.outcome = 'responded';
        } else if (method === 'Network.loadingFinished') {
          const rec = cdpRequests.get(`${sessionTag}:${params.requestId}`);
          if (rec && !rec.emitted) {
            rec.outcome = 'completed';
            rec.emitted = true;
            recordRaw({ ...rec, evidence: 'cdp' });
          }
        } else if (method === 'Network.loadingFailed') {
          const rec = cdpRequests.get(`${sessionTag}:${params.requestId}`);
          if (rec && !rec.emitted) {
            let outcome = 'browserFailed';
            if (params.blockedReason === 'csp' || cspBlockedUrls.has(rec.url)) {
              outcome = 'cspBlocked';
            } else if (routeAbortedUrls.has(rec.url)) {
              outcome = 'harnessAborted';
            }
            rec.outcome = outcome;
            rec.emitted = true;
            recordRaw({ ...rec, evidence: 'cdp' });
          } else if (!rec && params.requestId) {
            // Exact 1-to-1 Chromium requestId === networkId correlation (bidirectional arrival order)
            const failInfo = { sourceType, blockedReason: params.blockedReason || '' };
            if (networkIdMeta.has(params.requestId)) {
              emitMatchedChildFailure(params.requestId, networkIdMeta.get(params.requestId), failInfo);
            } else {
              childFailedByReqId.set(params.requestId, failInfo);
            }
          }
        }
      };

      for (const method of [
        'Network.requestWillBeSent',
        'Network.webSocketCreated',
        'Network.responseReceived',
        'Network.loadingFinished',
        'Network.loadingFailed',
      ]) {
        cdp.on(method, (params) => handleNetworkEvent(label, 'page', method, params));
      }

      // Real CDP child-target worker/frame instrumentation using non-flattened protocol messages.
      // Awaits genuine child acknowledgements and records `instrumentation` limit on protocol error or timeout.
      const childSessions = new Map(); // sessionId -> sourceType
      const pendingChildReplies = new Map(); // `${sessionId}:${id}` -> (msg) => void
      const sendToChildAndWait = (sessionId, method, params = {}) =>
        new Promise((resolve, reject) => {
          const id = nextCdpId++;
          const key = `${sessionId}:${id}`;
          const t = setTimeout(() => {
            pendingChildReplies.delete(key);
            reject(new Error(`CDP child timeout: ${method}`));
          }, 2000);
          pendingChildReplies.set(key, (msg) => {
            clearTimeout(t);
            pendingChildReplies.delete(key);
            if (msg.error) {
              const err = new Error(msg.error.message || `CDP child error: ${method}`);
              err.code = msg.error.code;
              reject(err);
            } else {
              resolve(msg.result);
            }
          });
          cdp
            .send('Target.sendMessageToTarget', {
              sessionId,
              message: JSON.stringify({ id, method, params }),
            })
            .catch((err) => {
              clearTimeout(t);
              pendingChildReplies.delete(key);
              reject(err);
            });
        });

      const attachChildSession = (sessionId, targetInfo, waitingForDebugger) => {
        const tType = targetInfo?.type || '';
        const sourceType =
          tType === 'worker'
            ? 'dedicated'
            : tType === 'shared_worker'
              ? 'shared'
              : tType === 'service_worker'
                ? 'service'
                : tType === 'iframe'
                  ? 'frame'
                  : 'unknown';
        childSessions.set(sessionId, sourceType);
        const task = (async () => {
          try {
            await sendToChildAndWait(sessionId, 'Network.enable');
            if (waitingForDebugger) {
              await sendToChildAndWait(sessionId, 'Runtime.runIfWaitingForDebugger');
            }
            try {
              await sendToChildAndWait(sessionId, 'Target.setAutoAttach', {
                autoAttach: true,
                waitForDebuggerOnStart: true,
                flatten: false,
              });
            } catch (subErr) {
              if (subErr?.code !== -32601) {
                limits.add('instrumentation');
              }
            }
          } catch {
            limits.add('instrumentation');
          }
        })();
        pendingAttachments.add(task);
        task.finally(() => pendingAttachments.delete(task));
      };

      cdp.on('Target.receivedMessageFromTarget', (ev) => {
        const sourceType = childSessions.get(ev.sessionId) || 'unknown';
        try {
          const msg = JSON.parse(ev.message);
          if (msg.id !== undefined) {
            const cb = pendingChildReplies.get(`${ev.sessionId}:${msg.id}`);
            if (cb) cb(msg);
          }
          if (msg.method === 'Target.attachedToTarget' && msg.params?.sessionId) {
            attachChildSession(msg.params.sessionId, msg.params.targetInfo, msg.params.waitingForDebugger);
          } else if (msg.method && msg.method.startsWith('Network.')) {
            handleNetworkEvent(`child:${ev.sessionId}`, sourceType, msg.method, msg.params || {});
          }
        } catch {
          limits.add('instrumentation');
        }
      });

      cdp.on('Target.attachedToTarget', (ev) => {
        attachChildSession(ev.sessionId, ev.targetInfo, ev.waitingForDebugger);
      });

      try {
        await cdp.send('Network.enable');
        await cdp.send('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: false,
        });
      } catch {
        limits.add('instrumentation');
      }
    };

    const page = await context.newPage();
    await wirePage(page, 'main');

    // Wire any subsequent popups (`window.open`) automatically without double-wiring `page`!
    context.on('page', (popup) => {
      wirePage(popup, `popup-${nextCdpId++}`).catch(() => {
        limits.add('instrumentation');
      });
    });

    // Context-wide requestfailed captures worker and popup failures too
    context.on('requestfailed', (req) => {
      const urlStr = req.url();
      let parsed;
      try {
        parsed = new URL(urlStr);
      } catch {
        return;
      }
      if (parsed.protocol === 'data:' || parsed.protocol === 'blob:' || parsed.protocol === 'about:') return;
      if (parsed.origin === origin) return;

      const errText = req.failure()?.errorText || '';
      const kind = mapResourceTypeToKind(req.resourceType(), urlStr);
      let outcome = 'browserFailed';
      if (errText.includes('BLOCKED_BY_CSP') || cspBlockedUrls.has(urlStr)) {
        outcome = 'cspBlocked';
      } else if (routeAbortedUrls.has(urlStr)) {
        outcome = 'harnessAborted';
      }
      let source = 'page';
      try {
        const f = req.frame();
        if (f && f !== f.page()?.mainFrame()) source = 'frame';
      } catch {
        source = 'dedicated';
      }
      recordRaw({
        step: currentStep,
        url: urlStr,
        kind,
        source,
        evidence: 'playwright',
        outcome,
        hasHeaders: true,
        hasBody: Boolean(req.postData()),
      });
    });

    // Local resource 4xx/5xx failure accounting (independent of testRedirects!)
    context.on('response', (res) => {
      const urlStr = res.url();
      if (!urlStr.startsWith(`${origin}/`)) return;
      if (res.status() >= 400 && !urlStr.endsWith('/favicon.ico')) {
        limits.add('localFailure');
      }
    });

    // Step 0: Initial navigation
    currentStep = 0;
    try {
      await page.goto(entryUrl, { waitUntil: 'domcontentloaded', timeout: navigationTimeoutMs });
      await Promise.race([
        page.waitForLoadState('load', { timeout: 3000 }).catch(() => {}),
        new Promise((r) => setTimeout(r, 3000)),
      ]);
      await page
        .evaluate(() => Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 1500))]))
        .catch(() => {});
      completedSteps = 1;
    } catch (err) {
      const msg = String(err?.message || '');
      const alreadyCaughtExternal = rawEvents.some((e) => {
        try {
          const u = new URL(e.url);
          return u.origin !== origin && ['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol);
        } catch {
          return false;
        }
      });
      if (alreadyCaughtExternal) {
        completedSteps = 1;
      } else {
        scenarioStatus = 'failed';
        scenarioReason = msg.includes('Timeout') ? 'timeout' : 'navigation';
        limits.add(scenarioReason === 'timeout' ? 'timeout' : 'scenario');
      }
    }

    // Declarative scenario steps (1-based) with retrying visibility & text assertions
    if (scenarioStatus === 'passed') {
      for (let i = 0; i < steps.length; i++) {
        currentStep = i + 1;
        const st = steps[i];
        try {
          if (st.click) {
            const loc = page.locator(st.click);
            const count = await loc.count();
            if (count === 0) {
              scenarioStatus = 'failed';
              scenarioReason = 'missing';
              limits.add('scenario');
              break;
            }
            if (count > 1) {
              scenarioStatus = 'failed';
              scenarioReason = 'ambiguous';
              limits.add('scenario');
              break;
            }
            await loc.click({ timeout: actionTimeoutMs });
          } else if (st.fill && typeof st.fill === 'object') {
            const loc = page.locator(st.fill.selector);
            const count = await loc.count();
            if (count !== 1) {
              scenarioStatus = 'failed';
              scenarioReason = count === 0 ? 'missing' : 'ambiguous';
              limits.add('scenario');
              break;
            }
            await loc.fill(String(st.fill.value ?? ''), { timeout: actionTimeoutMs });
          } else if (typeof st.wait === 'number') {
            await page.waitForTimeout(Math.min(Math.max(0, st.wait), actionTimeoutMs));
          } else if (st.assertVisible) {
            try {
              await page.locator(st.assertVisible).first().waitFor({ state: 'visible', timeout: actionTimeoutMs });
            } catch {
              scenarioStatus = 'failed';
              scenarioReason = 'assertion';
              limits.add('scenario');
              break;
            }
          } else if (st.assertText && typeof st.assertText === 'object') {
            const targetSub = String(st.assertText.contains ?? '');
            const deadline = Date.now() + actionTimeoutMs;
            let matched = false;
            while (Date.now() <= deadline) {
              const txt = await page.locator(st.assertText.selector).first().textContent({ timeout: 500 }).catch(() => null);
              if (txt !== null && txt.includes(targetSub)) {
                matched = true;
                break;
              }
              await page.waitForTimeout(100);
            }
            if (!matched) {
              scenarioStatus = 'failed';
              scenarioReason = 'assertion';
              limits.add('scenario');
              break;
            }
          } else {
            scenarioStatus = 'failed';
            scenarioReason = 'setup';
            limits.add('scenario');
            break;
          }
          completedSteps++;
        } catch (err) {
          const msg = String(err?.message || '');
          scenarioStatus = 'failed';
          scenarioReason = msg.includes('Timeout') ? 'timeout' : 'error';
          limits.add(scenarioReason === 'timeout' ? 'timeout' : 'scenario');
          break;
        }
      }
    }

    // Honor requested dwell time up to bounded maximum (30s)
    const effectiveDwell = Math.min(Math.max(0, Number(dwellMs) || 0), 30000);
    if (effectiveDwell > 0) {
      await page.waitForTimeout(effectiveDwell).catch(() => {});
    }

    // Wait for any in-flight child target attachment handshakes before finalizing evidence
    if (pendingAttachments.size > 0) {
      await Promise.race([Promise.allSettled([...pendingAttachments]), new Promise((r) => setTimeout(r, 2000))]);
    }

    // Flush any pending CDP requests that never finished (e.g. hanging EventSource / WebSocket)
    for (const rec of cdpRequests.values()) {
      if (!rec.emitted) {
        rec.emitted = true;
        recordRaw({ ...rec, evidence: 'cdp' });
      }
    }

    if (browserCdp) await browserCdp.detach().catch(() => {});

    await context.close().catch(() => {});
    await browser.close().catch(() => {});
  } catch {
    scenarioStatus = 'failed';
    scenarioReason = 'crash';
    limits.add('crash');
    if (browser) await browser.close().catch(() => {});
  } finally {
    server.close();
  }

  emitResult({
    isolation: 'verified',
    headersState,
    playwrightVersion: normalizeVersion(playwrightVersion),
    chromiumVersion,
    observations: rawEvents,
    limits: [...limits],
    scenarioResult: {
      sha256: scenarioSha256,
      status: scenarioStatus,
      planned,
      completed: completedSteps,
      reason: scenarioReason,
    },
    permittedOrigin: origin,
  });
}

main().catch(() => {
  emitResult({
    isolation: 'unverified',
    headersState: 'unused',
    playwrightVersion: null,
    chromiumVersion: null,
    observations: [],
    limits: ['crash'],
    scenarioResult: {
      sha256: null,
      status: 'failed',
      planned: 1,
      completed: 0,
      reason: 'crash',
    },
    permittedOrigin: null,
  });
});
