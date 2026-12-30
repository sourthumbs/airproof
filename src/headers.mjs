/**
 * Cloudflare Pages `_headers` parser & safe subset replayer.
 *
 * Flags unsupported patterns (placeholder `:slug`, mid-path wildcards like `/*.html`,
 * `! Header` detachments, unknown headers, or control chars) as `unsupported: true`
 * and preserves multiple values for repeated headers (e.g. stacked CSPs).
 */

const SAFE_REPLAY_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'x-frame-options',
  'cache-control',
]);

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function parseHeadersFile(text) {
  const rules = [];
  let current = null;
  let unsupported = false;

  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!/^\s/.test(rawLine)) {
      const pattern = trimmed;
      const starIdx = pattern.indexOf('*');
      const hasMidWildcard = starIdx !== -1 && !(pattern === '/*' || (pattern.endsWith('/*') && starIdx === pattern.length - 1));
      if (pattern.includes(':') || hasMidWildcard || CONTROL_CHAR_RE.test(pattern)) {
        unsupported = true;
      }
      current = { pattern, headers: [] };
      rules.push(current);
    } else {
      if (!current) {
        unsupported = true;
        continue;
      }
      if (trimmed.startsWith('!')) {
        unsupported = true;
        continue;
      }
      const colon = trimmed.indexOf(':');
      if (colon <= 0) {
        unsupported = true;
        continue;
      }
      const name = trimmed.slice(0, colon).trim().toLowerCase();
      const value = trimmed.slice(colon + 1).trim();
      if (!SAFE_REPLAY_HEADERS.has(name) || CONTROL_CHAR_RE.test(value)) {
        unsupported = true;
        continue;
      }
      current.headers.push([name, value]);
    }
  }

  return { rules, unsupported };
}

function matchPathPattern(pattern, reqPath) {
  if (pattern === reqPath) return true;
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*') && pattern.indexOf('*') === pattern.length - 1) {
    const prefix = pattern.slice(0, -1);
    return reqPath.startsWith(prefix) || reqPath === prefix.slice(0, -1);
  }
  return false;
}

export function resolveHeadersForPath(parsed, reqPath) {
  if (!parsed || !parsed.rules.length) return {};
  const out = Object.create(null);
  for (const rule of parsed.rules) {
    if (matchPathPattern(rule.pattern, reqPath)) {
      for (const [k, v] of rule.headers) {
        if (k === 'content-security-policy' || k === 'content-security-policy-report-only') {
          if (out[k] === undefined) out[k] = [v];
          else if (Array.isArray(out[k])) out[k].push(v);
          else out[k] = [out[k], v];
        } else {
          out[k] = v;
        }
      }
    }
  }
  return out;
}
