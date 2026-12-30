/**
 * OS-enforced Linux network namespace containment launcher.
 *
 * Hardened against:
 * - Proxy/IPC environment leaks (strips proxy vars, XDG_RUNTIME_DIR, and host HOME).
 * - Orphaned Chromium processes on timeout (detached process group killed via `-pid`).
 * - Unbounded stdout/stderr memory DoS (capped at 32 MiB).
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_SCRIPT = path.join(__dirname, 'observer-worker.mjs');
const MAX_IPC_BYTES = 32 * 1024 * 1024;

function getParentNetNsInode() {
  try {
    return fs.readlinkSync('/proc/self/ns/net');
  } catch {
    return null;
  }
}

function buildSanitizedChildEnv(isolatedHome, extra = {}) {
  const env = {
    HOME: isolatedHome,
    TMPDIR: isolatedHome,
    XDG_CONFIG_HOME: path.join(isolatedHome, '.config'),
    XDG_CACHE_HOME: path.join(isolatedHome, '.cache'),
  };
  const allow = ['PATH', 'LANG', 'LC_ALL', 'TZ', 'NODE_PATH', 'AIRPROOF_CHROMIUM', 'AIRPROOF_PLAYWRIGHT_PATH'];
  for (const k of allow) {
    if (process.env[k] !== undefined) env[k] = process.env[k];
  }
  return { ...env, ...extra };
}

export function runIsolatedObserver(payload, options = {}) {
  const overallTimeoutMs = options.overallTimeoutMs ?? 60000;
  const forcePreflightFail = options.forcePreflightFail === true;

  if (forcePreflightFail) {
    return Promise.resolve({
      isolation: 'unverified',
      headersState: 'unused',
      playwrightVersion: null,
      chromiumVersion: null,
      observations: [],
      limits: ['isolation'],
      scenarioResult: {
        sha256: payload.scenarioSha256 ?? null,
        status: 'skipped',
        planned: payload.plannedSteps ?? 1,
        completed: 0,
        reason: 'setup',
      },
      permittedOrigin: null,
    });
  }

  if (process.platform !== 'linux') {
    return Promise.resolve({
      isolation: 'unverified',
      headersState: 'unused',
      playwrightVersion: null,
      chromiumVersion: null,
      observations: [],
      limits: ['isolation', 'unsupported'],
      scenarioResult: {
        sha256: payload.scenarioSha256 ?? null,
        status: 'skipped',
        planned: payload.plannedSteps ?? 1,
        completed: 0,
        reason: 'setup',
      },
      permittedOrigin: null,
    });
  }

  const parentNetNs = getParentNetNsInode();
  const nodeBin = process.execPath;
  const isolatedHome = fs.mkdtempSync(path.join(os.tmpdir(), 'airproof-home-'));

  return new Promise((resolve) => {
    const child = spawn(
      'unshare',
      ['-Urn', '--', 'sh', '-c', 'ip link set lo up && exec "$1" "$2"', 'airproof-ns', nodeBin, WORKER_SCRIPT],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: true,
        env: buildSanitizedChildEnv(isolatedHome, {
          AIRPROOF_PARENT_NETNS: parentNetNs || '',
        }),
      }
    );

    let stdout = '';
    let stdoutOverflow = false;
    let settled = false;

    const killGroup = () => {
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL');
      } catch {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
    };

    const cleanup = () => {
      try {
        fs.rmSync(isolatedHome, { recursive: true, force: true });
      } catch {
        // ignore
      }
    };

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      resolve(result);
    };

    const timer = setTimeout(() => {
      killGroup();
      finish({
        isolation: 'unverified',
        headersState: 'unused',
        playwrightVersion: null,
        chromiumVersion: null,
        observations: [],
        limits: ['timeout'],
        scenarioResult: {
          sha256: payload.scenarioSha256 ?? null,
          status: 'failed',
          planned: payload.plannedSteps ?? 1,
          completed: 0,
          reason: 'timeout',
        },
        permittedOrigin: null,
      });
    }, overallTimeoutMs + 10000);

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (stdout.length + chunk.length > MAX_IPC_BYTES) {
        stdoutOverflow = true;
        killGroup();
        return;
      }
      stdout += chunk;
    });
    child.stderr.resume();

    child.on('error', () => {
      finish({
        isolation: 'unverified',
        headersState: 'unused',
        playwrightVersion: null,
        chromiumVersion: null,
        observations: [],
        limits: ['isolation'],
        scenarioResult: {
          sha256: payload.scenarioSha256 ?? null,
          status: 'skipped',
          planned: payload.plannedSteps ?? 1,
          completed: 0,
          reason: 'setup',
        },
        permittedOrigin: null,
      });
    });

    child.on('close', (code) => {
      if (settled) return;
      if (stdoutOverflow) {
        finish({
          isolation: 'unverified',
          headersState: 'unused',
          playwrightVersion: null,
          chromiumVersion: null,
          observations: [],
          limits: ['overflow'],
          scenarioResult: {
            sha256: payload.scenarioSha256 ?? null,
            status: 'failed',
            planned: payload.plannedSteps ?? 1,
            completed: 0,
            reason: 'error',
          },
          permittedOrigin: null,
        });
        return;
      }
      try {
        const marker = '__AIRPROOF_RESULT__';
        const idx = stdout.lastIndexOf(marker);
        if (idx === -1) throw new Error(`Worker exited ${code}`);
        const parsed = JSON.parse(stdout.slice(idx + marker.length).trim());
        finish(parsed);
      } catch {
        finish({
          isolation: 'unverified',
          headersState: 'unused',
          playwrightVersion: null,
          chromiumVersion: null,
          observations: [],
          limits: [code === 0 ? 'instrumentation' : 'crash'],
          scenarioResult: {
            sha256: payload.scenarioSha256 ?? null,
            status: 'failed',
            planned: payload.plannedSteps ?? 1,
            completed: 0,
            reason: 'crash',
          },
          permittedOrigin: null,
        });
      }
    });

    try {
      child.stdin.write(JSON.stringify(payload));
      child.stdin.end();
    } catch {
      // handled by close/error
    }
  });
}
