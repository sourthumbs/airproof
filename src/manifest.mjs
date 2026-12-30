/**
 * Immutable single-snapshot artifact manifest loader.
 *
 * Security & determinism invariants:
 * - Captures file bytes once via O_NOFOLLOW | O_NONBLOCK + fstat regular-file verification.
 * - Rejects symlinks (including intermediate directory symlinks), special files,
 *   path traversal, and invalid UTF-8 filenames; marks complete=false with limit "manifest".
 * - Sorts relative POSIX paths strictly by UTF-8 bytes and assigns f1..fN.
 * - Computes deterministic root SHA-256 over binary concatenation:
 *     binaryPathDigest(32B) || uint64BE(byteLength)(8B) || binaryContentDigest(32B)
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const DEFAULT_MAX_FILES = 5000;
export const DEFAULT_MAX_TOTAL_BYTES = 128 * 1024 * 1024; // 128 MiB
export const DEFAULT_MAX_FILE_BYTES = 32 * 1024 * 1024; // 32 MiB

const SKIP_VCS_DIRS = new Set(['.git', '.hg', '.svn']);

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function isValidUtf8Buffer(buf) {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

function compareUtf8Bytes(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/**
 * Safely open and read a regular file without following symlinks or blocking on FIFOs.
 */
function readRegularFileBounded(absPath, maxBytes) {
  const flags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(absPath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { ok: false, reason: 'manifest' };
    if (st.size > maxBytes) return { ok: false, reason: 'overflow' };
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) return { ok: false, reason: 'overflow' };
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, content: Buffer.concat(chunks, total) };
  } catch {
    return { ok: false, reason: 'manifest' };
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Verify every intermediate segment from `baseDir` down to `relPath` is symlink-free.
 */
function hasSymlinkSegment(baseDir, relPosix) {
  const parts = relPosix.split('/').filter(Boolean);
  let cur = baseDir;
  for (const part of parts) {
    if (part === '.' || part === '..') return true;
    cur = path.join(cur, part);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) return true;
    } catch {
      return true;
    }
  }
  return false;
}

export function computeRootDigest(entries) {
  const hash = crypto.createHash('sha256');
  for (const e of entries) {
    const pathDigest = Buffer.from(e.pathSha256, 'hex');
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeBigUInt64BE(BigInt(e.bytes), 0);
    const contentDigest = Buffer.from(e.sha256, 'hex');
    hash.update(pathDigest);
    hash.update(lenBuf);
    hash.update(contentDigest);
  }
  return hash.digest('hex');
}

/**
 * Snapshot a single file or directory into an immutable in-memory artifact manifest.
 */
export function snapshotArtifact(targetPath, options = {}) {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const entryOverride = options.entry ?? null;

  const absTarget = path.resolve(targetPath);
  const limits = new Set();
  let complete = true;
  const rawRecords = [];
  let totalBytes = 0;

  let rootStat;
  try {
    rootStat = fs.lstatSync(absTarget);
  } catch {
    return {
      artifact: { complete: false, sha256: null, entry: null, files: [] },
      snapshots: new Map(),
      pathById: new Map(),
      idByPath: new Map(),
      isSingleFile: false,
      limits: ['manifest'],
    };
  }

  if (rootStat.isSymbolicLink() || (!rootStat.isFile() && !rootStat.isDirectory())) {
    return {
      artifact: { complete: false, sha256: null, entry: null, files: [] },
      snapshots: new Map(),
      pathById: new Map(),
      idByPath: new Map(),
      isSingleFile: false,
      limits: ['manifest'],
    };
  }

  const isSingleFile = rootStat.isFile();

  if (isSingleFile) {
    const baseName = path.basename(absTarget);
    const parentDir = path.dirname(absTarget);
    if (baseName.includes('\uFFFD') || baseName.includes('\0')) {
      complete = false;
      limits.add('manifest');
    } else {
      const readRes = readRegularFileBounded(absTarget, Math.min(maxFileBytes, maxTotalBytes));
      if (!readRes.ok) {
        complete = false;
        limits.add('manifest');
        if (readRes.reason === 'overflow') limits.add('overflow');
      } else {
        const content = readRes.content;
        totalBytes += content.length;
        rawRecords.push({
          relPosix: baseName,
          bytes: content.length,
          content,
          pathSha256: sha256Hex(Buffer.from(baseName, 'utf8')),
          sha256: sha256Hex(content),
        });

        // For single HTML entry files, snapshot direct same-origin local assets
        // (and optional `_headers`) while strictly rejecting symlinked directories
        // or paths escaping `parentDir`.
        if (/\.html?$/i.test(baseName)) {
          const htmlStr = content.toString('utf8');
          const seenRel = new Set([baseName]);
          const tryIncludeSibling = (relCandidate, optional = false) => {
            const stripped = relCandidate.replace(/^\/+/, '').replace(/^(?:\.\/)+/, '');
            if (!stripped || stripped.includes('\0') || seenRel.has(stripped)) return;
            const absSibling = path.resolve(parentDir, stripped);
            const relFromParent = path.relative(parentDir, absSibling);
            if (!relFromParent || relFromParent.startsWith('..') || path.isAbsolute(relFromParent)) {
              if (!optional) {
                complete = false;
                limits.add('manifest');
              }
              return;
            }
            const relPosix = relFromParent.split(path.sep).join('/');
            if (seenRel.has(relPosix)) return;

            if (!fs.existsSync(absSibling)) {
              return;
            }
            if (hasSymlinkSegment(parentDir, relPosix)) {
              complete = false;
              limits.add('manifest');
              return;
            }
            if (rawRecords.length >= maxFiles) {
              complete = false;
              limits.add('manifest');
              limits.add('overflow');
              return;
            }
            const sibRes = readRegularFileBounded(absSibling, Math.min(maxFileBytes, maxTotalBytes - totalBytes));
            if (!sibRes.ok) {
              complete = false;
              limits.add('manifest');
              if (sibRes.reason === 'overflow') limits.add('overflow');
              return;
            }
            totalBytes += sibRes.content.length;
            seenRel.add(relPosix);
            rawRecords.push({
              relPosix,
              bytes: sibRes.content.length,
              content: sibRes.content,
              pathSha256: sha256Hex(Buffer.from(relPosix, 'utf8')),
              sha256: sha256Hex(sibRes.content),
            });
          };

          const refRe = /\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
          let rm;
          while ((rm = refRe.exec(htmlStr)) !== null) {
            const rawRef = (rm[1] ?? rm[2] ?? '').trim();
            if (!rawRef || /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|\/\/|#)/.test(rawRef)) continue;
            const noQuery = rawRef.split(/[?#]/)[0];
            if (noQuery && noQuery !== '/') tryIncludeSibling(noQuery, false);
          }
          tryIncludeSibling('_headers', true);
        }
      }
    }
  } else {
    const walk = (absDir, relPrefix) => {
      let dirents;
      try {
        dirents = fs.readdirSync(absDir, { withFileTypes: true, encoding: 'buffer' });
      } catch {
        complete = false;
        limits.add('manifest');
        return;
      }

      for (const dirent of dirents) {
        const nameBuf = Buffer.isBuffer(dirent.name) ? dirent.name : Buffer.from(String(dirent.name), 'utf8');
        if (!isValidUtf8Buffer(nameBuf)) {
          complete = false;
          limits.add('manifest');
          continue;
        }
        const name = nameBuf.toString('utf8');
        if (SKIP_VCS_DIRS.has(name)) continue;
        if (name === '.' || name === '..' || name.includes('/') || name.includes('\\') || name.includes('\0')) {
          complete = false;
          limits.add('manifest');
          continue;
        }

        const absChild = path.join(absDir, name);
        const relPosix = relPrefix ? `${relPrefix}/${name}` : name;

        let st;
        try {
          st = fs.lstatSync(absChild);
        } catch {
          complete = false;
          limits.add('manifest');
          continue;
        }

        if (st.isSymbolicLink()) {
          complete = false;
          limits.add('manifest');
          continue;
        }

        if (st.isDirectory()) {
          walk(absChild, relPosix);
          continue;
        }

        if (!st.isFile()) {
          complete = false;
          limits.add('manifest');
          continue;
        }

        if (rawRecords.length >= maxFiles) {
          complete = false;
          limits.add('manifest');
          limits.add('overflow');
          return;
        }

        const readRes = readRegularFileBounded(absChild, Math.min(maxFileBytes, maxTotalBytes - totalBytes));
        if (!readRes.ok) {
          complete = false;
          limits.add('manifest');
          if (readRes.reason === 'overflow') limits.add('overflow');
          continue;
        }

        totalBytes += readRes.content.length;
        rawRecords.push({
          relPosix,
          bytes: readRes.content.length,
          content: readRes.content,
          pathSha256: sha256Hex(Buffer.from(relPosix, 'utf8')),
          sha256: sha256Hex(readRes.content),
        });
      }
    };

    walk(absTarget, '');
  }

  rawRecords.sort((a, b) => compareUtf8Bytes(a.relPosix, b.relPosix));

  const files = [];
  const snapshots = new Map();
  const pathById = new Map();
  const idByPath = new Map();

  rawRecords.forEach((rec, i) => {
    const id = `f${i + 1}`;
    files.push({
      id,
      pathSha256: rec.pathSha256,
      bytes: rec.bytes,
      sha256: rec.sha256,
    });
    snapshots.set(id, rec.content);
    pathById.set(id, rec.relPosix);
    idByPath.set(rec.relPosix, id);
  });

  let entry = null;
  if (entryOverride) {
    const normalized = entryOverride.replace(/^\/+/, '').replace(/\\/g, '/');
    entry = idByPath.get(normalized) ?? null;
    if (!entry) {
      complete = false;
      limits.add('manifest');
    }
  } else if (isSingleFile) {
    entry = idByPath.get(path.basename(absTarget)) ?? (files.length === 1 ? files[0].id : null);
  } else {
    entry =
      idByPath.get('index.html') ??
      idByPath.get('index.htm') ??
      files.find((f) => /\.html?$/i.test(pathById.get(f.id)))?.id ??
      null;
  }

  const sha256 = complete ? computeRootDigest(files) : null;

  return {
    artifact: {
      complete,
      sha256,
      entry,
      files,
    },
    snapshots,
    pathById,
    idByPath,
    isSingleFile,
    limits: [...limits],
  };
}
