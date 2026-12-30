/**
 * Ingestion-time redaction and canonical report-local endpoint registry.
 *
 * Uses an unroutable synthetic origin (`https://airproof-local.invalid`) during
 * static-only inspection so hardcoded `http://127.0.0.1` URLs inside an artifact
 * are never misclassified as `self`.
 */

import { REDACTION_FIELDS } from './schema.mjs';

export const STATIC_SYNTHETIC_ORIGIN = 'https://airproof-local.invalid';

const INERT_SCHEMES = new Set(['data:', 'blob:', 'about:', 'javascript:', 'mailto:', 'tel:', 'sms:', 'cid:', 'urn:']);
const NETWORK_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:', 'ftp:', 'ftps:']);

export class RedactionLedger {
  constructor() {
    this._counts = new Map();
    this._endpointIds = new Map();
    this._displayByEndpoint = new Map(); // u1 -> sanitized display URL (userinfo=***:***@, query values=***)
    this._nextEndpoint = 1;
  }

  getEndpointLabels() {
    return Object.fromEntries(this._displayByEndpoint.entries());
  }

  record(field, n = 1) {
    if (!REDACTION_FIELDS.includes(field)) {
      throw new Error(`Unknown redaction field: ${field}`);
    }
    if (n <= 0) return;
    this._counts.set(field, (this._counts.get(field) || 0) + n);
  }

  toArray() {
    const out = [];
    for (const field of REDACTION_FIELDS) {
      const count = this._counts.get(field) || 0;
      if (count > 0) out.push({ field, count });
    }
    return out;
  }

  ingestUrl(rawUrl, options = {}) {
    const {
      permittedOrigin = null,
      baseUrl = permittedOrigin ? `${permittedOrigin}/` : `${STATIC_SYNTHETIC_ORIGIN}/`,
      hasHeaders = false,
      hasBody = false,
    } = options;

    if (hasHeaders) this.record('headers');
    if (hasBody) this.record('body');

    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
      return { scope: 'unknown', endpoint: null };
    }

    const trimmed = rawUrl.trim();

    if (trimmed.startsWith('#')) {
      return { scope: 'inert', endpoint: null };
    }

    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(trimmed);
    if (schemeMatch) {
      const scheme = `${schemeMatch[1].toLowerCase()}:`;
      if (scheme === 'file:') {
        this.record('filesystem');
        return { scope: 'unknown', endpoint: null };
      }
      if (INERT_SCHEMES.has(scheme)) {
        if (trimmed.includes('?')) this.record('query');
        if (trimmed.includes('#')) this.record('fragment');
        return { scope: 'inert', endpoint: null };
      }
      if (!NETWORK_SCHEMES.has(scheme)) {
        if (trimmed.includes('?')) this.record('query');
        if (trimmed.includes('#')) this.record('fragment');
        this.record('path');
        return { scope: 'inert', endpoint: null };
      }
    }

    let parsed;
    try {
      parsed = new URL(trimmed, baseUrl);
    } catch {
      this.record('diagnostics');
      return { scope: 'unknown', endpoint: null };
    }

    if (parsed.protocol === 'file:') {
      this.record('filesystem');
      return { scope: 'unknown', endpoint: null };
    }
    if (INERT_SCHEMES.has(parsed.protocol)) {
      return { scope: 'inert', endpoint: null };
    }
    if (!NETWORK_SCHEMES.has(parsed.protocol)) {
      return { scope: 'unknown', endpoint: null };
    }

    let scope = 'external';
    if (permittedOrigin) {
      const perm = new URL(permittedOrigin);
      const sameHost = parsed.hostname === perm.hostname;
      const samePort = (parsed.port || defaultPort(parsed.protocol)) === (perm.port || defaultPort(perm.protocol));
      const sameProtoFamily =
        parsed.protocol === perm.protocol ||
        (perm.protocol === 'http:' && parsed.protocol === 'ws:') ||
        (perm.protocol === 'https:' && parsed.protocol === 'wss:');
      if (sameHost && samePort && sameProtoFamily) {
        scope = 'self';
      }
    } else if (parsed.origin === STATIC_SYNTHETIC_ORIGIN) {
      scope = 'self';
    }

    if (parsed.username || parsed.password) {
      this.record('userinfo');
    }
    if (parsed.search && parsed.search.length > 1) {
      this.record('query');
    }
    if (parsed.hash && parsed.hash.length > 1) {
      this.record('fragment');
    }

    if (scope === 'external') {
      if (parsed.host) this.record('host');
      if (parsed.pathname && parsed.pathname !== '/') this.record('path');
    } else if (parsed.pathname && parsed.pathname !== '/') {
      this.record('path');
    }

    const canonicalPort = parsed.port || defaultPort(parsed.protocol);
    const key = `${parsed.protocol}//${parsed.hostname.toLowerCase()}:${canonicalPort}${parsed.pathname}${parsed.search}`;

    let endpoint = this._endpointIds.get(key);
    if (!endpoint) {
      endpoint = `u${this._nextEndpoint++}`;
      this._endpointIds.set(key, endpoint);
      // Build sanitized display label: replace userinfo with ***:***@, replace every query value
      // with *** while keeping parameter keys, omit fragment. Never persists raw secrets!
      const auth = parsed.username || parsed.password ? '***:***@' : '';
      const portPart = parsed.port ? `:${parsed.port}` : '';
      let safeQuery = '';
      if (parsed.search && parsed.search.length > 1) {
        const keys = [];
        for (const [qk] of parsed.searchParams.entries()) {
          keys.push(`${qk}=***`);
        }
        safeQuery = keys.length ? `?${keys.join('&')}` : '?***';
      }
      const hostDisp = scope === 'self' ? '<local-origin>' : parsed.hostname.toLowerCase();
      this._displayByEndpoint.set(endpoint, `${parsed.protocol}//${auth}${hostDisp}${portPart}${parsed.pathname}${safeQuery}`);
    }

    return { scope, endpoint };
  }
}

function defaultPort(proto) {
  if (proto === 'http:' || proto === 'ws:') return '80';
  if (proto === 'https:' || proto === 'wss:') return '443';
  if (proto === 'ftp:') return '21';
  if (proto === 'ftps:') return '990';
  return '';
}

export function stripControlChars(text) {
  return String(text ?? '').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
}

export function sanitizeDiagnosticPath(text, targetRoot = '') {
  let out = stripControlChars(text);
  if (targetRoot) {
    out = out.split(targetRoot).join('<target-root>');
  }
  const home = process.env.HOME || process.env.USERPROFILE;
  if (home) {
    out = out.split(home).join('<home>');
  }
  return out;
}
