/**
 * Inert, syntax-aware static analyzer for HTML, CSS, and JavaScript artifacts.
 *
 * Hardened features:
 * - Never executes target code.
 * - O(N) precomputed UTF-8 byte offset table (no O(N^2) slicing).
 * - Proper UTF-16 JS lexer handling RegExp literals (e.g. /^https?:\/\//),
 *   nested `${...}` template expressions, and masked string bodies so example
 *   code inside documentation strings (`"fetch('https://example.com')"`) never
 *   triggers false active FAILs.
 * - Masks inert `<template>...</template>` blocks; preserves `<script>`/`<style>`
 *   raw text before HTML comment stripping; handles `</script >`, WHATWG JS MIME
 *   types, `<iframe srcdoc>`, SVG `image`/`use`/`feImage` `href`/`xlink:href`,
 *   `formaction`, optional chaining (`window?.fetch`), `location.*`, `window.open`,
 *   balanced `new Blob([...])`, and unroutable static synthetic origin.
 */

import { STATIC_SYNTHETIC_ORIGIN } from './redaction.mjs';

const HTML_EXT_RE = /\.html?$/i;
const CSS_EXT_RE = /\.css$/i;
const JS_EXT_RE = /\.(?:[cm]?js|jsx)$/i;

const XML_NAMESPACE_URIS = new Set([
  'http://www.w3.org/2000/svg',
  'http://www.w3.org/1999/xhtml',
  'http://www.w3.org/1999/xlink',
  'http://www.w3.org/XML/1998/namespace',
  'http://www.w3.org/2000/xmlns/',
]);

const ACTIVE_LINK_RELS = new Set([
  'stylesheet',
  'preload',
  'prefetch',
  'preconnect',
  'dns-prefetch',
  'modulepreload',
  'prerender',
  'icon',
  'shortcut',
  'apple-touch-icon',
  'apple-touch-icon-precomposed',
  'mask-icon',
  'manifest',
  'pingback',
  'import',
]);

const HINT_LINK_RELS = new Set(['preload', 'prefetch', 'preconnect', 'dns-prefetch', 'modulepreload', 'prerender']);
const METADATA_LINK_RELS = new Set(['canonical', 'alternate', 'author', 'license', 'me', 'help', 'prev', 'next', 'bookmark']);

const JS_MIME_TYPES = new Set([
  '',
  'module',
  'text/javascript',
  'application/javascript',
  'application/ecmascript',
  'text/ecmascript',
  'application/x-javascript',
  'application/x-ecmascript',
  'text/javascript1.0',
  'text/javascript1.1',
  'text/javascript1.2',
  'text/javascript1.3',
  'text/javascript1.4',
  'text/javascript1.5',
  'text/jscript',
  'text/livescript',
  'text/x-ecmascript',
  'text/x-javascript',
]);

const HTTP_VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE']);

const REGEX_PREV_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'new',
  'yield',
  'await',
  'else',
  'do',
]);

/**
 * Build O(1) lookup table mapping UTF-16 code-unit index -> UTF-8 byte offset.
 */
function buildByteOffsetTable(str) {
  const len = str.length;
  const table = new Uint32Array(len + 1);
  let bytes = 0;
  for (let i = 0; i < len; i++) {
    table[i] = bytes;
    const cp = str.charCodeAt(i);
    if (cp <= 0x7f) {
      bytes += 1;
    } else if (cp <= 0x7ff) {
      bytes += 2;
    } else if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < len) {
      const low = str.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        // Surrogate pair = 4 UTF-8 bytes across 2 UTF-16 code units
        table[i + 1] = bytes + 2;
        bytes += 4;
        i++;
        continue;
      }
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  table[len] = bytes;
  return table;
}

function stripCssCommentsPreserveOffsets(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}

function stripHtmlCommentsPreserveOffsets(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));
}

/**
 * Single-pass UTF-16 JS lexer producing two equal-length offset-preserved views:
 * - `clean`: comments replaced with spaces; strings, template literals, and regex literals intact.
 * - `codeOnly`: comments, string literal interiors, and regex literal interiors replaced with spaces
 *   so sink searches NEVER match `"fetch('https://example.com')"` inside documentation strings!
 */
function lexJsPreserveOffsets(js) {
  const len = js.length;
  const clean = new Array(len);
  const codeOnly = new Array(len);

  // Stack of contexts: { kind: 'code' | 'tplExpr', braceDepth: number }
  const stack = [{ kind: 'code', braceDepth: 0 }];
  let prevNonWs = '';
  let prevIdent = '';

  const canStartRegex = () => {
    if (!prevNonWs) return true;
    if ('([{:;,=!&|?+-*%^~<>'.includes(prevNonWs)) return true;
    if (REGEX_PREV_KEYWORDS.has(prevIdent)) return true;
    return false;
  };

  let i = 0;
  while (i < len) {
    const ch = js[i];
    const next = i + 1 < len ? js[i + 1] : '';

    // Line comment
    if (ch === '/' && next === '/') {
      clean[i] = ' ';
      codeOnly[i] = ' ';
      clean[i + 1] = ' ';
      codeOnly[i + 1] = ' ';
      i += 2;
      while (i < len && js[i] !== '\n') {
        clean[i] = ' ';
        codeOnly[i] = ' ';
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      clean[i] = ' ';
      codeOnly[i] = ' ';
      clean[i + 1] = ' ';
      codeOnly[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (js[i] === '*' && js[i + 1] === '/') {
          clean[i] = ' ';
          codeOnly[i] = ' ';
          clean[i + 1] = ' ';
          codeOnly[i + 1] = ' ';
          i += 2;
          break;
        }
        const rep = js[i] === '\n' ? '\n' : ' ';
        clean[i] = rep;
        codeOnly[i] = rep;
        i++;
      }
      continue;
    }

    // RegExp literal
    if (ch === '/' && canStartRegex()) {
      clean[i] = ch;
      codeOnly[i] = ch;
      i++;
      let inClass = false;
      while (i < len) {
        const c = js[i];
        clean[i] = c;
        if (c === '\n') {
          codeOnly[i] = '\n';
          i++;
          break;
        }
        if (c === '\\' && i + 1 < len) {
          clean[i + 1] = js[i + 1];
          codeOnly[i] = ' ';
          codeOnly[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) {
          codeOnly[i] = '/';
          i++;
          while (i < len && /[a-z]/i.test(js[i])) {
            clean[i] = js[i];
            codeOnly[i] = js[i];
            i++;
          }
          break;
        }
        codeOnly[i] = ' ';
        i++;
      }
      prevNonWs = '/';
      prevIdent = '';
      continue;
    }

    // Single or double quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      clean[i] = ch;
      codeOnly[i] = ch;
      i++;
      while (i < len) {
        const c = js[i];
        clean[i] = c;
        if (c === '\\' && i + 1 < len) {
          clean[i + 1] = js[i + 1];
          codeOnly[i] = ' ';
          codeOnly[i + 1] = js[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (c === quote) {
          codeOnly[i] = c;
          i++;
          break;
        }
        codeOnly[i] = c === '\n' ? '\n' : ' ';
        i++;
      }
      prevNonWs = quote;
      prevIdent = '';
      continue;
    }

    // Template literal
    if (ch === '`') {
      clean[i] = '`';
      codeOnly[i] = '`';
      i++;
      const scanTplTail = () => {
        while (i < len) {
          const c = js[i];
          clean[i] = c;
          if (c === '\\' && i + 1 < len) {
            clean[i + 1] = js[i + 1];
            codeOnly[i] = ' ';
            codeOnly[i + 1] = js[i + 1] === '\n' ? '\n' : ' ';
            i += 2;
            continue;
          }
          if (c === '$' && js[i + 1] === '{') {
            clean[i + 1] = '{';
            codeOnly[i] = '$';
            codeOnly[i + 1] = '{';
            i += 2;
            stack.push({ kind: 'tplExpr', braceDepth: 0 });
            prevNonWs = '{';
            prevIdent = '';
            return;
          }
          if (c === '`') {
            codeOnly[i] = '`';
            i++;
            prevNonWs = '`';
            prevIdent = '';
            return;
          }
          codeOnly[i] = c === '\n' ? '\n' : ' ';
          i++;
        }
      };
      scanTplTail();
      continue;
    }

    // Track braces for nested template `${...}` expressions
    const top = stack[stack.length - 1];
    if (ch === '{') {
      top.braceDepth++;
      clean[i] = ch;
      codeOnly[i] = ch;
      prevNonWs = ch;
      prevIdent = '';
      i++;
      continue;
    }
    if (ch === '}') {
      clean[i] = ch;
      codeOnly[i] = ch;
      if (top.kind === 'tplExpr' && top.braceDepth === 0) {
        stack.pop();
        i++;
        // Continue scanning template literal tail
        while (i < len) {
          const c = js[i];
          clean[i] = c;
          if (c === '\\' && i + 1 < len) {
            clean[i + 1] = js[i + 1];
            codeOnly[i] = ' ';
            codeOnly[i + 1] = js[i + 1] === '\n' ? '\n' : ' ';
            i += 2;
            continue;
          }
          if (c === '$' && js[i + 1] === '{') {
            clean[i + 1] = '{';
            codeOnly[i] = '$';
            codeOnly[i + 1] = '{';
            i += 2;
            stack.push({ kind: 'tplExpr', braceDepth: 0 });
            prevNonWs = '{';
            prevIdent = '';
            break;
          }
          if (c === '`') {
            codeOnly[i] = '`';
            i++;
            prevNonWs = '`';
            prevIdent = '';
            break;
          }
          codeOnly[i] = c === '\n' ? '\n' : ' ';
          i++;
        }
        continue;
      }
      if (top.braceDepth > 0) top.braceDepth--;
      prevNonWs = ch;
      prevIdent = '';
      i++;
      continue;
    }

    // Identifier tracking for regex-after-keyword heuristic
    if (/[A-Za-z_$]/.test(ch)) {
      let end = i + 1;
      while (end < len && /[\w$]/.test(js[end])) end++;
      const ident = js.slice(i, end);
      for (let k = i; k < end; k++) {
        clean[k] = js[k];
        codeOnly[k] = js[k];
      }
      prevIdent = ident;
      prevNonWs = js[end - 1];
      i = end;
      continue;
    }

    clean[i] = ch;
    codeOnly[i] = ch;
    if (!/\s/.test(ch)) {
      prevNonWs = ch;
      prevIdent = '';
    }
    i++;
  }

  return { clean: clean.join(''), codeOnly: codeOnly.join('') };
}

function parseAttributes(attrStr) {
  const attrs = new Map();
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs.set(name, val);
  }
  return attrs;
}

function decodeBasicHtmlEntities(s) {
  return s
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

function parseSrcsetUrls(srcset) {
  return srcset
    .split(',')
    .map((part) => part.trim().split(/\s+/)[0])
    .filter(Boolean);
}

/**
 * Extract balanced call argument from `clean` JS starting right after `(`.
 */
function extractNthCallArg(js, openParenIdx, targetIndex) {
  let i = openParenIdx + 1;
  let argIdx = 0;
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let quote = null;

  const advanceToArg = () => {
    while (i < js.length && argIdx < targetIndex) {
      const ch = js[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') quote = ch;
      else if (ch === '(') depthParen++;
      else if (ch === ')') {
        if (depthParen === 0 && depthBracket === 0 && depthBrace === 0) return false;
        depthParen--;
      } else if (ch === '[') depthBracket++;
      else if (ch === ']') depthBracket--;
      else if (ch === '{') depthBrace++;
      else if (ch === '}') depthBrace--;
      else if (ch === ',' && depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
        argIdx++;
      }
      i++;
    }
    return argIdx === targetIndex;
  };

  if (targetIndex > 0 && !advanceToArg()) return null;

  while (i < js.length && /\s/.test(js[i])) i++;
  if (i >= js.length || js[i] === ')') return null;

  const start = i;
  depthParen = 0;
  depthBracket = 0;
  depthBrace = 0;
  quote = null;

  while (i < js.length) {
    const ch = js[i];
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') {
      if (depthParen === 0 && depthBracket === 0 && depthBrace === 0) break;
      depthParen--;
    } else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket--;
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace--;
    else if (ch === ',' && depthParen === 0 && depthBracket === 0 && depthBrace === 0) break;
    i++;
  }

  const expr = js.slice(start, i).trim();
  if (!expr) return null;

  if (
    (expr.startsWith("'") && expr.endsWith("'") && expr.length >= 2 && !expr.slice(1, -1).includes("'")) ||
    (expr.startsWith('"') && expr.endsWith('"') && expr.length >= 2 && !expr.slice(1, -1).includes('"'))
  ) {
    return { text: expr, isLiteral: true, literalValue: expr.slice(1, -1), endIdx: i };
  }
  if (expr.startsWith('`') && expr.endsWith('`') && !expr.includes('${')) {
    return { text: expr, isLiteral: true, literalValue: expr.slice(1, -1), endIdx: i };
  }
  return { text: expr, isLiteral: false, literalValue: null, endIdx: i };
}

function isMethodDefinition(codeOnly, matchIndex, openParenIdx) {
  const before = codeOnly.slice(Math.max(0, matchIndex - 24), matchIndex);
  if (/\bfunction\s*\*?\s*$/.test(before)) return true;
  // Find matching ')' and see if '{' immediately follows (method syntax: `fetch(x) { ... }`)
  let i = openParenIdx + 1;
  let depth = 1;
  while (i < codeOnly.length && depth > 0) {
    if (codeOnly[i] === '(') depth++;
    else if (codeOnly[i] === ')') depth--;
    i++;
  }
  while (i < codeOnly.length && /\s/.test(codeOnly[i])) i++;
  if (codeOnly[i] === '{') {
    if (/(?:^|[{;,\n]\s*(?:async\s+|static\s+|get\s+|set\s+)?)$/.test(before)) return true;
  }
  return false;
}

/**
 * Balanced extraction of elements inside `new Blob([ ... ])`.
 */
function extractBlobArrayParts(expr) {
  const idx = expr.search(/new\s+Blob\s*\(\s*\[/);
  if (idx === -1) return null;
  const openBracket = expr.indexOf('[', idx);
  if (openBracket === -1) return null;
  let i = openBracket + 1;
  let depth = 1;
  let quote = null;
  let curStart = i;
  const parts = [];
  while (i < expr.length && depth > 0) {
    const ch = expr[i];
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '[' || ch === '(' || ch === '{') depth++;
    else if (ch === ']' || ch === ')' || ch === '}') {
      depth--;
      if (depth === 0) {
        const piece = expr.slice(curStart, i).trim();
        if (piece) parts.push(piece);
        break;
      }
    } else if (ch === ',' && depth === 1) {
      const piece = expr.slice(curStart, i).trim();
      if (piece) parts.push(piece);
      curStart = i + 1;
    }
    i++;
  }
  return parts;
}

function scanCssBlock(css, fileId, baseOffsetBytes, baseUrl, permittedOrigin, ledger, findings) {
  const offsets = buildByteOffsetTable(css);
  const clean = stripCssCommentsPreserveOffsets(css);

  const importRe = /@import\s+(?:url\(\s*)?(?:"([^"]+)"|'([^']+)'|([^)\s;]+))/gi;
  let m;
  while ((m = importRe.exec(clean)) !== null) {
    const raw = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (!raw) continue;
    const offset = baseOffsetBytes + offsets[m.index];
    const { scope, endpoint } = ledger.ingestUrl(raw, { permittedOrigin, baseUrl });
    findings.push({
      file: fileId,
      offset,
      kind: 'resource',
      scope,
      endpoint,
      policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
    });
  }

  const urlRe = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)/gi;
  while ((m = urlRe.exec(clean)) !== null) {
    const raw = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (!raw) continue;
    const before = clean.slice(Math.max(0, m.index - 16), m.index);
    if (/@import\s+$/i.test(before)) continue;
    const offset = baseOffsetBytes + offsets[m.index];
    const { scope, endpoint } = ledger.ingestUrl(raw, { permittedOrigin, baseUrl });
    findings.push({
      file: fileId,
      offset,
      kind: 'resource',
      scope,
      endpoint,
      policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
    });
  }
}

function scanJsBlock(js, fileId, baseOffsetBytes, baseUrl, permittedOrigin, ledger, findings) {
  const offsets = buildByteOffsetTable(js);
  const { clean, codeOnly } = lexJsPreserveOffsets(js);

  // Bounded inert constant table from `clean` at positions confirmed as real declarations in `codeOnly`
  const constStrings = new Map();
  let cm;
  const constDeclRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g;
  while ((cm = constDeclRe.exec(codeOnly)) !== null) {
    const varName = cm[1];
    let rhsStart = cm.index + cm[0].length;
    while (rhsStart < clean.length && /\s/.test(clean[rhsStart])) rhsStart++;
    const slice = clean.slice(rhsStart, rhsStart + 4096);
    const litMatch = /^(?:"([^"\\]*)"|'([^'\\]*)'|`([^`$\\]*)`)/.exec(slice);
    if (litMatch) {
      constStrings.set(varName, litMatch[1] ?? litMatch[2] ?? litMatch[3] ?? '');
      continue;
    }
    const atobMatch = /^atob\s*\(\s*(?:"([A-Za-z0-9+/=]+)"|'([A-Za-z0-9+/=]+)')\s*\)/.exec(slice);
    if (atobMatch) {
      try {
        constStrings.set(varName, Buffer.from(atobMatch[1] ?? atobMatch[2], 'base64').toString('utf8'));
      } catch {
        // ignore invalid base64
      }
    }
  }

  const resolveBoundedExpr = (arg) => {
    if (!arg) return null;
    if (arg.isLiteral) return arg.literalValue;
    const expr = arg.text.trim();
    if (/^[A-Za-z_$][\w$]*$/.test(expr) && constStrings.has(expr)) {
      return constStrings.get(expr);
    }
    const inlineAtob = /^atob\s*\(\s*(?:"([A-Za-z0-9+/=]+)"|'([A-Za-z0-9+/=]+)')\s*\)$/.exec(expr);
    if (inlineAtob) {
      try {
        return Buffer.from(inlineAtob[1] ?? inlineAtob[2], 'base64').toString('utf8');
      } catch {
        return null;
      }
    }
    if (expr.startsWith('`') && expr.endsWith('`')) {
      let ok = true;
      const expanded = expr.slice(1, -1).replace(/\$\{\s*([A-Za-z_$][\w$]*)\s*\}/g, (_, id) => {
        if (constStrings.has(id)) return constStrings.get(id);
        ok = false;
        return '';
      });
      if (ok && !expanded.includes('${')) return expanded;
    }
    return null;
  };

  const recordSink = (matchIndex, kind, arg) => {
    const offset = baseOffsetBytes + offsets[matchIndex];
    if (!arg) {
      findings.push({ file: fileId, offset, kind, scope: 'unknown', endpoint: null, policy: 'unresolved' });
      return;
    }
    const resolved = resolveBoundedExpr(arg);
    if (resolved !== null) {
      const { scope, endpoint } = ledger.ingestUrl(resolved, { permittedOrigin, baseUrl });
      findings.push({
        file: fileId,
        offset,
        kind,
        scope,
        endpoint,
        policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
      });
    } else {
      findings.push({ file: fileId, offset, kind, scope: 'unknown', endpoint: null, policy: 'unresolved' });
    }
  };

  // All sink regexes run against `codeOnly` (string interiors masked!) while arguments
  // are extracted from `clean` at the exact same index!
  let m;

  // 1. fetch(url, ...) including window?.fetch(...)
  const fetchRe = /(?:^|[^\w$])(?:(?:window|self|globalThis)\??\.)?fetch\s*\(/g;
  while ((m = fetchRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    // Skip `foo.fetch(` unless receiver is window/self/globalThis
    const before = codeOnly.slice(Math.max(0, m.index - 1), m.index + 1);
    if (before.startsWith('.') && !/(?:window|self|globalThis)\??\.fetch/.test(m[0])) continue;
    if (isMethodDefinition(codeOnly, m.index, openIdx)) continue;
    recordSink(m.index, 'connect', extractNthCallArg(clean, openIdx, 0));
  }

  // 2. XMLHttpRequest.open(method, url) — guard against indexedDB.open / caches.open / window.open
  if (/\bXMLHttpRequest\b/.test(codeOnly)) {
    const xhrOpenRe = /([A-Za-z_$][\w$]*)\??\.open\s*\(/g;
    while ((m = xhrOpenRe.exec(codeOnly)) !== null) {
      const recv = m[1];
      if (recv === 'indexedDB' || recv === 'caches' || recv === 'window' || recv === 'self' || recv === 'globalThis') continue;
      const openIdx = m.index + m[0].length - 1;
      const methodArg = extractNthCallArg(clean, openIdx, 0);
      const urlArg = extractNthCallArg(clean, openIdx, 1);
      if (methodArg && urlArg) {
        const verb = methodArg.isLiteral ? methodArg.literalValue.toUpperCase() : null;
        if (verb === null || HTTP_VERBS.has(verb)) {
          recordSink(m.index, 'connect', urlArg);
        }
      }
    }
  }

  // 3. sendBeacon(url, ...)
  const beaconRe = /\??\.sendBeacon\s*\(/g;
  while ((m = beaconRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    recordSink(m.index, 'connect', extractNthCallArg(clean, openIdx, 0));
  }

  // 4. new WebSocket(url)
  const wsRe = /\bnew\s+(?:(?:window|self|globalThis)\.)?WebSocket\s*\(/g;
  while ((m = wsRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    recordSink(m.index, 'socket', extractNthCallArg(clean, openIdx, 0));
  }

  // 5. new EventSource(url)
  const esRe = /\bnew\s+(?:(?:window|self|globalThis)\.)?EventSource\s*\(/g;
  while ((m = esRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    recordSink(m.index, 'connect', extractNthCallArg(clean, openIdx, 0));
  }

  // 6. new Worker(url) / new SharedWorker(url) — including balanced Blob-worker inspection
  const workerRe = /\bnew\s+(?:(?:window|self|globalThis)\.)?(?:Shared)?Worker\s*\(/g;
  while ((m = workerRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const arg = extractNthCallArg(clean, openIdx, 0);
    const blobParts = arg ? extractBlobArrayParts(arg.text) : null;
    if (blobParts && blobParts.length > 0) {
      let resolvedBlobSrc = '';
      let allResolved = true;
      for (const p of blobParts) {
        if ((p.startsWith("'") && p.endsWith("'")) || (p.startsWith('"') && p.endsWith('"')) || (p.startsWith('`') && p.endsWith('`') && !p.includes('${'))) {
          resolvedBlobSrc += p.slice(1, -1);
        } else if (/^[A-Za-z_$][\w$]*$/.test(p) && constStrings.has(p)) {
          resolvedBlobSrc += constStrings.get(p);
        } else {
          allResolved = false;
        }
      }
      if (allResolved && resolvedBlobSrc) {
        const offset = baseOffsetBytes + offsets[m.index];
        scanJsBlock(resolvedBlobSrc, fileId, offset, baseUrl, permittedOrigin, ledger, findings);
      } else {
        recordSink(m.index, 'worker', arg);
      }
    } else {
      recordSink(m.index, 'worker', arg);
    }
  }

  // 7. serviceWorker.register(url)
  const swRe = /\??\.serviceWorker\??\.\s*register\s*\(/g;
  while ((m = swRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    recordSink(m.index, 'serviceWorker', extractNthCallArg(clean, openIdx, 0));
  }

  // 8. Dynamic import(specifier)
  const dynImportRe = /(?:^|[^\w.$])import\s*\(/g;
  while ((m = dynImportRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    if (isMethodDefinition(codeOnly, m.index, openIdx)) continue;
    recordSink(m.index, 'resource', extractNthCallArg(clean, openIdx, 0));
  }

  // 9. Static ESM import/export from "https://..." (bounded linear match)
  const staticImportRe = /\b(?:import|export)\b[^;\n]{0,512}?\bfrom\s*(?:"|')/g;
  while ((m = staticImportRe.exec(codeOnly)) !== null) {
    const qIdx = m.index + m[0].length - 1;
    const q = clean[qIdx];
    const endQ = clean.indexOf(q, qIdx + 1);
    if (endQ === -1) continue;
    const spec = clean.slice(qIdx + 1, endQ);
    if (/^(?:https?:|\/\/)/i.test(spec)) {
      const offset = baseOffsetBytes + offsets[m.index];
      const { scope, endpoint } = ledger.ingestUrl(spec, { permittedOrigin, baseUrl });
      findings.push({ file: fileId, offset, kind: 'resource', scope, endpoint, policy: 'active' });
    }
  }

  // 10. Dynamic code execution (eval / new Function) -> unresolved
  const evalRe = /(?:^|[^\w.$])(?:eval\s*\(|new\s+Function\s*\()/g;
  while ((m = evalRe.exec(codeOnly)) !== null) {
    const offset = baseOffsetBytes + offsets[m.index];
    findings.push({ file: fileId, offset, kind: 'other', scope: 'unknown', endpoint: null, policy: 'unresolved' });
  }

  // 11. Active navigation & DOM resource sinks: location.assign/replace, window.open, .src/.action/.href =, .setAttribute('src'|'href'|'action', ...)
  const locCallRe = /\b(?:(?:window|self|globalThis)\??\.)?(?:location\??\.(?:assign|replace)|open)\s*\(/g;
  while ((m = locCallRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const arg = extractNthCallArg(clean, openIdx, 0);
    const resolved = resolveBoundedExpr(arg);
    if (resolved !== null) {
      const { scope, endpoint } = ledger.ingestUrl(resolved, { permittedOrigin, baseUrl });
      if (scope === 'external') {
        findings.push({ file: fileId, offset: baseOffsetBytes + offsets[m.index], kind: 'navigation', scope, endpoint, policy: 'active' });
      }
    }
  }

  const domAssignRe = /\.(src|action|href)\s*=\s*(?:"|')/gi;
  while ((m = domAssignRe.exec(codeOnly)) !== null) {
    const prop = m[1].toLowerCase();
    const qIdx = m.index + m[0].length - 1;
    const q = clean[qIdx];
    const endQ = clean.indexOf(q, qIdx + 1);
    if (endQ === -1) continue;
    const raw = clean.slice(qIdx + 1, endQ);
    if (/^(?:https?:|\/\/)/i.test(raw)) {
      const offset = baseOffsetBytes + offsets[m.index];
      const { scope, endpoint } = ledger.ingestUrl(raw, { permittedOrigin, baseUrl });
      if (scope === 'external') {
        const beforeProp = codeOnly.slice(Math.max(0, m.index - 12), m.index);
        const isLoc = prop === 'href' && /\blocation$/.test(beforeProp);
        findings.push({
          file: fileId,
          offset,
          kind: isLoc ? 'navigation' : 'resource',
          scope,
          endpoint,
          policy: isLoc || prop !== 'href' ? 'active' : 'disclosure',
        });
      }
    }
  }

  const setAttrRe = /\.setAttribute\s*\(/g;
  while ((m = setAttrRe.exec(codeOnly)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const nameArg = extractNthCallArg(clean, openIdx, 0);
    const valArg = extractNthCallArg(clean, openIdx, 1);
    if (nameArg?.isLiteral && ['src', 'action', 'formaction'].includes(nameArg.literalValue.toLowerCase())) {
      const resolved = resolveBoundedExpr(valArg);
      if (resolved && /^(?:https?:|\/\/)/i.test(resolved)) {
        const { scope, endpoint } = ledger.ingestUrl(resolved, { permittedOrigin, baseUrl });
        if (scope === 'external') {
          findings.push({ file: fileId, offset: baseOffsetBytes + offsets[m.index], kind: 'resource', scope, endpoint, policy: 'active' });
        }
      }
    }
  }

  // 12. Bare external URL strings in non-sink JS code -> disclosure only (never automatic FAIL)
  const bareUrlRe = /(?:"((?:https?|wss?):\/\/[^"\s<>]+)"|'((?:https?|wss?):\/\/[^'\s<>]+)')/gi;
  while ((m = bareUrlRe.exec(clean)) !== null) {
    const raw = m[1] ?? m[2];
    if (XML_NAMESPACE_URIS.has(raw)) continue;
    const offset = baseOffsetBytes + offsets[m.index];
    const alreadyActive = findings.some(
      (f) => f.file === fileId && f.policy === 'active' && Math.abs(f.offset - offset) < 48
    );
    if (alreadyActive) continue;
    const { scope, endpoint } = ledger.ingestUrl(raw, { permittedOrigin, baseUrl });
    if (scope === 'external') {
      findings.push({ file: fileId, offset, kind: 'other', scope, endpoint, policy: 'disclosure' });
    }
  }
}

/**
 * Find raw-text HTML blocks (`<script>`, `<style>`, `<template>`) cleanly without
 * breaking on `<!--` inside scripts, `</script >`, or `>` inside quoted attrs.
 */
function findRawBlocks(html, tagName) {
  const blocks = [];
  const openRe = new RegExp(`<${tagName}(?:\\s+(?:"[^"]*"|'[^']*'|[^>"'])*)?>`, 'gi');
  const closeRe = new RegExp(`</${tagName}[\\t\\n\\f\\r /]*>`, 'gi');
  let m;
  while ((m = openRe.exec(html)) !== null) {
    const openEnd = m.index + m[0].length;
    closeRe.lastIndex = openEnd;
    const cm = closeRe.exec(html);
    const bodyEnd = cm ? cm.index : html.length;
    const closeEnd = cm ? cm.index + cm[0].length : html.length;
    const attrStr = m[0].slice(tagName.length + 1, -1);
    blocks.push({
      start: m.index,
      bodyStart: openEnd,
      bodyEnd,
      end: closeEnd,
      attrStr,
      body: html.slice(openEnd, bodyEnd),
    });
    openRe.lastIndex = closeEnd;
  }
  return blocks;
}

function maskRanges(str, ranges) {
  if (!ranges.length) return str;
  const out = [...str];
  // Use UTF-16 code units via array slice to keep exact length
  const parts = [];
  let cursor = 0;
  const sorted = [...ranges].sort((a, b) => a.start - b.start);
  for (const r of sorted) {
    if (r.start > cursor) {
      parts.push(str.slice(cursor, r.start));
      cursor = r.start;
    }
    const s = Math.max(cursor, r.start);
    if (r.end > s) {
      parts.push(str.slice(s, r.end).replace(/[^\n]/g, ' '));
      cursor = r.end;
    }
  }
  if (cursor < str.length) parts.push(str.slice(cursor));
  void out;
  return parts.join('');
}

function scanHtmlFile(html, fileId, relPath, permittedOrigin, ledger, findings, baseOffsetBytes = 0, depth = 0) {
  if (depth > 4) return;
  const offsets = buildByteOffsetTable(html);
  const originBase = permittedOrigin || STATIC_SYNTHETIC_ORIGIN;
  const defaultBase = `${originBase}/${relPath.replace(/^\/+/, '')}`;

  // 1. Extract `<template>`, `<script>`, `<style>` BEFORE stripping HTML comments!
  //    `<template>` contents are inert until cloned by JS, so mask them completely.
  const templateBlocks = findRawBlocks(html, 'template');
  const htmlWithoutTemplates = maskRanges(
    html,
    templateBlocks.map((b) => ({ start: b.start, end: b.end }))
  );

  const scriptBlocks = findRawBlocks(htmlWithoutTemplates, 'script');
  const styleBlocks = findRawBlocks(htmlWithoutTemplates, 'style');

  // Mask script/style bodies (keeping opening tags so `<script src=...>` is scanned!) then strip HTML comments
  const maskedForTags = stripHtmlCommentsPreserveOffsets(
    maskRanges(htmlWithoutTemplates, [
      ...scriptBlocks.map((b) => ({ start: b.bodyStart, end: b.bodyEnd })),
      ...styleBlocks.map((b) => ({ start: b.bodyStart, end: b.bodyEnd })),
    ])
  );

  // Resolve <base href="..."> first
  let baseUrl = defaultBase;
  const baseMatch = /<base\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/i.exec(maskedForTags);
  if (baseMatch) {
    const attrs = parseAttributes(baseMatch[1]);
    const href = attrs.get('href');
    if (href) {
      const decoded = decodeBasicHtmlEntities(href.trim());
      try {
        baseUrl = new URL(decoded, defaultBase).href;
      } catch {
        // keep defaultBase
      }
      const { scope, endpoint } = ledger.ingestUrl(decoded, { permittedOrigin, baseUrl: defaultBase });
      if (scope === 'external') {
        findings.push({
          file: fileId,
          offset: baseOffsetBytes + offsets[baseMatch.index],
          kind: 'metadata',
          scope,
          endpoint,
          policy: 'disclosure',
        });
      }
    }
  }

  // Scan opening tags (quoted attributes containing `>` handled safely)
  const tagRe = /<([a-zA-Z][a-zA-Z0-9-]*)(\s+(?:"[^"]*"|'[^']*'|[^>"'])*)?\/?>/g;
  let m;
  while ((m = tagRe.exec(maskedForTags)) !== null) {
    const tag = m[1].toLowerCase();
    const attrStr = m[2] || '';
    if (!attrStr) continue;
    const attrs = parseAttributes(attrStr);
    const offset = baseOffsetBytes + offsets[m.index];

    if (attrs.has('style')) {
      scanCssBlock(decodeBasicHtmlEntities(attrs.get('style')), fileId, offset, baseUrl, permittedOrigin, ledger, findings);
    }

    if (tag === 'a' || tag === 'area') {
      const href = attrs.get('href');
      if (href) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(href), { permittedOrigin, baseUrl });
        if (scope === 'external' || scope === 'inert') {
          findings.push({ file: fileId, offset, kind: 'navigation', scope, endpoint, policy: 'disclosure' });
        }
      }
      if (attrs.has('ping')) {
        for (const u of attrs.get('ping').split(/\s+/).filter(Boolean)) {
          const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(u), { permittedOrigin, baseUrl });
          findings.push({
            file: fileId,
            offset,
            kind: 'connect',
            scope,
            endpoint,
            policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
          });
        }
      }
      continue;
    }

    if (tag === 'link') {
      const href = attrs.get('href');
      if (!href) continue;
      const relTokens = (attrs.get('rel') || '')
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
      const hasActive = relTokens.some((t) => ACTIVE_LINK_RELS.has(t));
      const hasHint = relTokens.some((t) => HINT_LINK_RELS.has(t));
      const onlyMeta = relTokens.length > 0 && !hasActive && relTokens.every((t) => METADATA_LINK_RELS.has(t));

      const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(href), { permittedOrigin, baseUrl });
      if (onlyMeta) {
        if (scope === 'external') {
          findings.push({ file: fileId, offset, kind: 'metadata', scope, endpoint, policy: 'disclosure' });
        }
      } else {
        const kind = hasHint && !relTokens.includes('stylesheet') ? 'hint' : 'resource';
        findings.push({
          file: fileId,
          offset,
          kind,
          scope,
          endpoint,
          policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
        });
      }
      continue;
    }

    if (tag === 'meta') {
      const httpEquiv = (attrs.get('http-equiv') || '').toLowerCase();
      const prop = (attrs.get('property') || attrs.get('name') || '').toLowerCase();
      const content = decodeBasicHtmlEntities(attrs.get('content') || '');

      if (httpEquiv === 'refresh') {
        const urlMatch = /url\s*=\s*['"]?([^'";\s]+)/i.exec(content);
        if (urlMatch) {
          const { scope, endpoint } = ledger.ingestUrl(urlMatch[1], { permittedOrigin, baseUrl });
          findings.push({
            file: fileId,
            offset,
            kind: 'navigation',
            scope,
            endpoint,
            policy: scope === 'external' ? 'active' : 'disclosure',
          });
        }
      } else if (prop === 'og:url' || prop === 'twitter:url' || prop === 'og:image' || prop === 'twitter:image') {
        const { scope, endpoint } = ledger.ingestUrl(content, { permittedOrigin, baseUrl });
        if (scope === 'external') {
          findings.push({ file: fileId, offset, kind: 'metadata', scope, endpoint, policy: 'disclosure' });
        }
      }
      continue;
    }

    if (tag === 'form' || tag === 'button' || tag === 'input') {
      const action = attrs.get('action') || attrs.get('formaction');
      if (action) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(action), { permittedOrigin, baseUrl });
        if (scope === 'external') {
          findings.push({ file: fileId, offset, kind: 'connect', scope, endpoint, policy: 'active' });
        }
      }
      if (tag === 'input' && attrs.get('type')?.toLowerCase() === 'image' && attrs.has('src')) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(attrs.get('src')), { permittedOrigin, baseUrl });
        findings.push({
          file: fileId,
          offset,
          kind: 'resource',
          scope,
          endpoint,
          policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
        });
      }
      continue;
    }

    // SVG resource tags (`<image href>`, `<use xlink:href>`, `<feImage href>`)
    if (tag === 'image' || tag === 'use' || tag === 'feimage') {
      const href = attrs.get('href') || attrs.get('xlink:href');
      if (href) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(href), { permittedOrigin, baseUrl });
        findings.push({
          file: fileId,
          offset,
          kind: 'resource',
          scope,
          endpoint,
          policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
        });
      }
      continue;
    }

    if (['script', 'img', 'iframe', 'embed', 'audio', 'video', 'source', 'track'].includes(tag)) {
      const src = attrs.get('src') || (tag === 'script' ? attrs.get('href') || attrs.get('xlink:href') : null);
      if (src) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(src), { permittedOrigin, baseUrl });
        findings.push({
          file: fileId,
          offset,
          kind: 'resource',
          scope,
          endpoint,
          policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
        });
      }
      if (tag === 'iframe' && attrs.has('srcdoc')) {
        scanHtmlFile(decodeBasicHtmlEntities(attrs.get('srcdoc')), fileId, relPath, permittedOrigin, ledger, findings, offset, depth + 1);
      }
      const srcset = attrs.get('srcset');
      if (srcset) {
        for (const u of parseSrcsetUrls(decodeBasicHtmlEntities(srcset))) {
          const { scope, endpoint } = ledger.ingestUrl(u, { permittedOrigin, baseUrl });
          findings.push({
            file: fileId,
            offset,
            kind: 'resource',
            scope,
            endpoint,
            policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
          });
        }
      }
      const poster = attrs.get('poster');
      if (poster) {
        const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(poster), { permittedOrigin, baseUrl });
        findings.push({
          file: fileId,
          offset,
          kind: 'resource',
          scope,
          endpoint,
          policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
        });
      }
      continue;
    }

    if (tag === 'object' && attrs.has('data')) {
      const { scope, endpoint } = ledger.ingestUrl(decodeBasicHtmlEntities(attrs.get('data')), { permittedOrigin, baseUrl });
      findings.push({
        file: fileId,
        offset,
        kind: 'resource',
        scope,
        endpoint,
        policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
      });
    }
  }

  // Scan inline <style> blocks
  for (const sb of styleBlocks) {
    if (sb.body.trim()) {
      scanCssBlock(sb.body, fileId, baseOffsetBytes + offsets[sb.bodyStart], baseUrl, permittedOrigin, ledger, findings);
    }
  }

  // Scan inline <script> blocks (accepting full WHATWG JS MIME types)
  for (const sc of scriptBlocks) {
    const attrs = parseAttributes(sc.attrStr);
    const rawType = (attrs.get('type') || '').toLowerCase().trim();
    const essence = rawType.split(';')[0].trim();
    const blockByteOffset = baseOffsetBytes + offsets[sc.bodyStart];

    if (essence === 'importmap') {
      try {
        const map = JSON.parse(sc.body);
        const imports = map?.imports || {};
        for (const target of Object.values(imports)) {
          if (typeof target === 'string') {
            const { scope, endpoint } = ledger.ingestUrl(target, { permittedOrigin, baseUrl });
            findings.push({
              file: fileId,
              offset: blockByteOffset,
              kind: 'resource',
              scope,
              endpoint,
              policy: scope === 'unknown' ? 'unresolved' : scope === 'inert' ? 'disclosure' : 'active',
            });
          }
        }
      } catch {
        findings.push({ file: fileId, offset: blockByteOffset, kind: 'resource', scope: 'unknown', endpoint: null, policy: 'unresolved' });
      }
      continue;
    }

    if (!JS_MIME_TYPES.has(essence)) continue;
    if (sc.body.trim()) {
      scanJsBlock(sc.body, fileId, blockByteOffset, baseUrl, permittedOrigin, ledger, findings);
    }
  }
}

export function scanArtifactStatic(snapshot, ledger, options = {}) {
  const permittedOrigin = options.permittedOrigin ?? null;
  const findings = [];
  const limits = new Set();

  for (const file of snapshot.artifact.files) {
    const relPath = snapshot.pathById.get(file.id);
    const buf = snapshot.snapshots.get(file.id);
    if (!buf) continue;

    const isHtml = HTML_EXT_RE.test(relPath);
    const isCss = CSS_EXT_RE.test(relPath);
    const isJs = JS_EXT_RE.test(relPath);
    if (!isHtml && !isCss && !isJs) continue;

    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
    } catch {
      limits.add('parse');
      continue;
    }

    const originBase = permittedOrigin || STATIC_SYNTHETIC_ORIGIN;
    const baseUrl = `${originBase}/${relPath.replace(/^\/+/, '')}`;

    if (isHtml) {
      scanHtmlFile(text, file.id, relPath, permittedOrigin, ledger, findings);
    } else if (isCss) {
      scanCssBlock(text, file.id, 0, baseUrl, permittedOrigin, ledger, findings);
    } else if (isJs) {
      scanJsBlock(text, file.id, 0, baseUrl, permittedOrigin, ledger, findings);
    }
  }

  findings.sort((a, b) => {
    const fa = Number(a.file.slice(1));
    const fb = Number(b.file.slice(1));
    if (fa !== fb) return fa - fb;
    if (a.offset !== b.offset) return a.offset - b.offset;
    if (a.kind !== b.kind) return a.kind.localeCompare(b.kind);
    if (a.scope !== b.scope) return a.scope.localeCompare(b.scope);
    return (a.endpoint || '').localeCompare(b.endpoint || '');
  });

  const deduped = [];
  const seen = new Set();
  for (const f of findings) {
    const key = `${f.file}|${f.offset}|${f.kind}|${f.scope}|${f.endpoint}|${f.policy}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }

  return { staticFindings: deduped, limits: [...limits] };
}
