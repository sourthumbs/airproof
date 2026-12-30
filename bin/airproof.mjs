#!/usr/bin/env node
/**
 * AirProof CLI — strict fail-fast argument parsing & exit codes 0 / 1 / 2.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  inspectArtifact,
  observeArtifact,
  auditArtifact,
  renderHtmlReport,
  validateEvidence,
  sanitizeDiagnosticPath,
  stripControlChars,
} from '../src/index.mjs';

function printHelp() {
  process.stdout.write(`AirProof 1.0.0 — Offline release network-isolation verifier

Usage:
  airproof inspect <path> [options]   Static HTML/CSS/JS inspection only
  airproof observe <path> [options]   Isolated Linux netns + Chromium observation only
  airproof audit   <path> [options]   Combined static + isolated browser observation
  airproof report  <json> --html <f>  Render self-contained offline HTML from evidence JSON

Options:
  --scenario <id|file>   Declarative scenario JSON file or sidecar scenario id
  --entry <relpath>      Explicit entry HTML file inside a directory
  --out <dir>            Write both evidence.json and report.html into <dir>
  --json <file>          Write canonical airproof-evidence.v1 JSON to <file>
  --html <file>          Write self-contained offline HTML report to <file>
  --dwell-ms <ms>        Final post-scenario observation dwell 0..30000 (default 1000)
  --redact-hosts         Omit sanitized host/path labels from HTML report (opaque IDs only)
  --help, -h             Show this help
  --version, -v          Show version

Exit codes:
  0  PASS          Required scenarios completed with no prohibited external activity
  1  FAIL          Prohibited external dependency or contact attempt detected
  2  INCONCLUSIVE  Incomplete coverage, isolation, scenario, or usage error
`);
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const opts = {
    command: null,
    target: null,
    scenario: null,
    entry: null,
    outDir: null,
    jsonOut: null,
    htmlOut: null,
    dwellMs: 1000,
    redactHosts: false,
    help: false,
    version: false,
    error: null,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= args.length || args[idx + 1].startsWith('-')) {
      opts.error = `Missing value for ${flag}`;
      return null;
    }
    return args[idx + 1];
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--version' || a === '-v') opts.version = true;
    else if (a === '--redact-hosts') opts.redactHosts = true;
    else if (a === '--scenario') {
      opts.scenario = requireValue(a, i);
      i++;
    } else if (a === '--entry') {
      opts.entry = requireValue(a, i);
      i++;
    } else if (a === '--out') {
      opts.outDir = requireValue(a, i);
      i++;
    } else if (a === '--json') {
      opts.jsonOut = requireValue(a, i);
      i++;
    } else if (a === '--html') {
      opts.htmlOut = requireValue(a, i);
      i++;
    } else if (a === '--dwell-ms') {
      const raw = requireValue(a, i);
      i++;
      if (raw !== null) {
        const parsed = Number(raw);
        if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < 0 || parsed > 30000) {
          opts.error = 'Invalid --dwell-ms value (expected integer 0..30000)';
        } else {
          opts.dwellMs = parsed;
        }
      }
    } else if (a.startsWith('-')) {
      opts.error = `Unknown option: ${stripControlChars(a)}`;
    } else if (!opts.command) {
      opts.command = a;
    } else if (!opts.target) {
      opts.target = a;
    } else {
      opts.error = `Unexpected extra argument: ${stripControlChars(a)}`;
    }
    if (opts.error) break;
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv);

  if (opts.version) {
    process.stdout.write('airproof 1.0.0\n');
    process.exit(0);
  }
  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.error) {
    process.stderr.write(`airproof error: ${opts.error}\n`);
    process.exit(2);
  }
  if (!opts.command) {
    printHelp();
    process.exit(2);
  }

  const targetRoot = opts.target ? path.resolve(opts.target) : '';

  try {
    if (opts.command === 'report') {
      if (!opts.target || !opts.htmlOut) {
        process.stderr.write('Usage: airproof report <evidence.json> --html <report.html>\n');
        process.exit(2);
      }
      const raw = JSON.parse(fs.readFileSync(opts.target, 'utf8'));
      const check = validateEvidence(raw);
      if (!check.valid) {
        process.stderr.write(`Invalid evidence JSON: ${stripControlChars(check.errors.join('; '))}\n`);
        process.exit(2);
      }
      const html = renderHtmlReport(raw);
      fs.mkdirSync(path.dirname(path.resolve(opts.htmlOut)), { recursive: true });
      fs.writeFileSync(opts.htmlOut, html, 'utf8');
      process.exit(raw.exitCode);
    }

    if (!['inspect', 'observe', 'audit'].includes(opts.command) || !opts.target) {
      printHelp();
      process.exit(2);
    }

    const runOptions = {
      scenario: opts.scenario,
      entry: opts.entry,
      dwellMs: opts.dwellMs,
    };

    let evidence;
    if (opts.command === 'inspect') evidence = await inspectArtifact(opts.target, runOptions);
    else if (opts.command === 'observe') evidence = await observeArtifact(opts.target, runOptions);
    else evidence = await auditArtifact(opts.target, runOptions);

    const jsonPath = opts.jsonOut || (opts.outDir ? path.join(opts.outDir, 'evidence.json') : null);
    const htmlPath = opts.htmlOut || (opts.outDir ? path.join(opts.outDir, 'report.html') : null);

    const targetDisplay = opts.redactHosts ? '<target-path>' : `./${path.basename(path.resolve(opts.target))}`;
    const scenarioDisplay = opts.scenario
      ? opts.redactHosts
        ? ' --scenario <scenario.json>'
        : ` --scenario ./${path.basename(opts.scenario)}`
      : '';
    const entryDisplay = opts.entry ? (opts.redactHosts ? ' --entry <entry-html>' : ` --entry ${opts.entry}`) : '';
    const repro = `airproof ${opts.command} ${targetDisplay}${entryDisplay}${scenarioDisplay}`;

    if (jsonPath) {
      fs.mkdirSync(path.dirname(path.resolve(jsonPath)), { recursive: true });
      fs.writeFileSync(jsonPath, JSON.stringify(evidence, null, 2) + '\n', 'utf8');
    }
    if (htmlPath) {
      fs.mkdirSync(path.dirname(path.resolve(htmlPath)), { recursive: true });
      fs.writeFileSync(htmlPath, renderHtmlReport(evidence, { reproCommand: repro, redactHosts: opts.redactHosts }), 'utf8');
    }

    if (!jsonPath) {
      process.stdout.write(JSON.stringify(evidence, null, 2) + '\n');
    } else {
      process.stdout.write(
        `AIRPROOF ${evidence.verdict} (exit ${evidence.exitCode}) | sha256=${evidence.artifact.sha256 || 'incomplete'} | static=${evidence.staticFindings.length} | runtime=${evidence.runtimeObservations.length} | limits=${evidence.limits.join(',') || 'none'}\n`
      );
    }

    process.exit(evidence.exitCode);
  } catch (err) {
    process.stderr.write(`airproof error: ${sanitizeDiagnosticPath(err?.message || 'unexpected failure', targetRoot)}\n`);
    process.exit(2);
  }
}

main();
