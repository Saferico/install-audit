'use strict';

const fs = require('fs');
const path = require('path');

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    return null;
  }
}

function readText(file, maxBytes = 512 * 1024) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return fs.readFileSync(file, 'utf8');
  } catch (err) {
    return null;
  }
}

function statSafe(p) {
  try {
    return fs.statSync(p);
  } catch (err) {
    return null;
  }
}

function isFile(p) {
  const s = statSafe(p);
  return !!s && s.isFile();
}

function isDir(p) {
  const s = statSafe(p);
  return !!s && s.isDirectory();
}

function listDir(p) {
  try {
    return fs.readdirSync(p, { withFileTypes: true });
  } catch (err) {
    return [];
  }
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function oneLine(value, max = 160) {
  const text = String(value == null ? '' : value).replace(/\s+/g, ' ').trim();
  return text.length > max ? text.slice(0, max - 1) + '\u2026' : text;
}

function relPosix(root, abs) {
  return path.relative(root, abs).split(path.sep).join('/');
}

function isInside(parent, child) {
  const rel = path.relative(parent, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

// Replace comment bodies with spaces so line numbers survive but comment text
// does not trigger pattern matches.
function stripJsComments(src) {
  const out = src.split('');
  let i = 0;
  let mode = null;
  let quote = null;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (mode === 'block') {
      if (c === '*' && n === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        mode = null;
        continue;
      }
      if (c !== '\n') out[i] = ' ';
      i++;
      continue;
    }
    if (mode === 'line') {
      if (c === '\n') {
        mode = null;
        i++;
        continue;
      }
      out[i] = ' ';
      i++;
      continue;
    }
    if (mode === 'string') {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === quote) mode = null;
      i++;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      mode = 'string';
      quote = c;
      i++;
      continue;
    }
    if (c === '/' && n === '/') {
      mode = 'line';
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }
    if (c === '/' && n === '*') {
      mode = 'block';
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      continue;
    }
    i++;
  }
  return out.join('');
}

function stripShellComments(src) {
  return src
    .split('\n')
    .map((line) => {
      const trimmed = line.trimStart();
      if (trimmed.startsWith('#')) return '';
      return line.replace(/(^|\s)#(?!\!).*$/, '$1');
    })
    .join('\n');
}

function stripComments(src, file) {
  if (/\.(js|mjs|cjs|ts|jsx|tsx)$/.test(file || '')) return stripJsComments(src);
  if (/\.(sh|bash)$/.test(file || '')) return stripShellComments(src);
  // Script bodies from package.json are shell, but often wrap `node -e` strings.
  return stripShellComments(src);
}

function formatCount(n) {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

module.exports = {
  readJson,
  readText,
  statSafe,
  isFile,
  isDir,
  listDir,
  lineOf,
  oneLine,
  relPosix,
  isInside,
  stripComments,
  formatCount,
};
