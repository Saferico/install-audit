'use strict';

const path = require('path');
const { isFile, readText, relPosix, isInside, stripComments } = require('./util');

// `node setup.mjs` is one line. The payload is usually one require away from
// it. This follows the local require chain so the report reads the code that
// actually runs, not just the file the script names.

const MAX_DEPTH = 3;
const MAX_FILES = 12;
const CODE_EXTENSIONS = ['', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts'];
const INDEX_EXTENSIONS = ['.js', '.mjs', '.cjs'];

const SPECIFIER_RE = /(?:require|import)\s*\(\s*['"](\.[^'"\n]+)['"]\s*\)|(?:^|[^.\w])import\s+[^;'"\n]*?from\s+['"](\.[^'"\n]+)['"]|(?:^|[^.\w])import\s+['"](\.[^'"\n]+)['"]/gm;

function specifiersIn(text) {
  const out = [];
  const seen = new Set();
  SPECIFIER_RE.lastIndex = 0;
  let match;
  while ((match = SPECIFIER_RE.exec(text)) !== null) {
    const spec = match[1] || match[2] || match[3];
    if (!spec || seen.has(spec)) continue;
    seen.add(spec);
    out.push(spec);
  }
  return out;
}

function resolveLocal(fromFile, spec) {
  const base = path.resolve(path.dirname(fromFile), spec);
  for (const ext of CODE_EXTENSIONS) {
    const candidate = base + ext;
    if (isFile(candidate)) return candidate;
  }
  for (const ext of INDEX_EXTENSIONS) {
    const candidate = path.join(base, `index${ext}`);
    if (isFile(candidate)) return candidate;
  }
  return null;
}

// Breadth-first over local relative requires, bounded on both depth and file
// count so a big package cannot turn one audit into a full source scan.
function followRequires(entryFiles, pkgDir, pkgRel, opts = {}) {
  const maxDepth = Number.isInteger(opts.maxDepth) ? opts.maxDepth : MAX_DEPTH;
  const maxFiles = Number.isInteger(opts.maxFiles) ? opts.maxFiles : MAX_FILES;

  const seen = new Set();
  const queue = [];
  for (const file of entryFiles) {
    const abs = path.resolve(file);
    if (seen.has(abs)) continue;
    seen.add(abs);
    queue.push({ file: abs, depth: 0 });
  }

  const reached = [];
  while (queue.length && reached.length < maxFiles) {
    const current = queue.shift();
    if (current.depth >= maxDepth) continue;
    const raw = readText(current.file);
    if (raw == null) continue;
    const text = stripComments(raw, current.file);

    for (const spec of specifiersIn(text)) {
      if (reached.length >= maxFiles) break;
      const target = resolveLocal(current.file, spec);
      if (!target) continue;
      if (target.endsWith('.json')) continue;
      if (!isInside(pkgDir, target)) continue;
      const abs = path.resolve(target);
      if (seen.has(abs)) continue;
      seen.add(abs);
      reached.push({
        file: abs,
        shown: `${pkgRel}/${relPosix(pkgDir, abs)}`.replace(/^\.\//, ''),
      });
      queue.push({ file: abs, depth: current.depth + 1 });
    }
  }
  return reached;
}

module.exports = { followRequires, specifiersIn, resolveLocal, MAX_DEPTH, MAX_FILES };
