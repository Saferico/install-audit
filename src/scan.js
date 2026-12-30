'use strict';

const fs = require('fs');
const path = require('path');
const { readJson, listDir, relPosix, isDir } = require('./util');
const { parseLockfile, sourceOf, dependencyKind } = require('./lockfile');

const MAX_DEPTH = 30;
const SKIP_DIRS = new Set(['.bin', '.cache', '.package-lock.json', '.git', '.npm']);

function walkNodeModules(nmDir, relBase, out, seen, depth) {
  if (depth > MAX_DEPTH) return;
  for (const entry of listDir(nmDir)) {
    if (SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
    if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;

    let names;
    if (entry.name.startsWith('@')) {
      names = listDir(path.join(nmDir, entry.name))
        .filter((e) => e.isDirectory() || e.isSymbolicLink())
        .map((e) => `${entry.name}/${e.name}`);
    } else {
      names = [entry.name];
    }

    for (const name of names) {
      const abs = path.join(nmDir, name);
      let real;
      try {
        real = fs.realpathSync(abs);
      } catch (err) {
        continue;
      }
      if (seen.has(real)) continue;
      seen.add(real);

      const pkg = readJson(path.join(real, 'package.json'));
      const isLink = real !== abs;
      if (pkg) {
        out.push({
          dir: real,
          shownDir: abs,
          rel: relBase + name,
          link: isLink,
          pkg,
        });
      }
      walkNodeModules(path.join(real, 'node_modules'), `${relBase}${name}/node_modules/`, out, seen, depth + 1);
    }
  }
}

function readRootPackage(dir) {
  const pkg = readJson(path.join(dir, 'package.json'));
  return pkg && typeof pkg === 'object' ? pkg : null;
}

// Returns the packages installed under <dir>/node_modules, annotated with what
// the lockfile says about them.
function scanProject(dir) {
  const root = path.resolve(dir);
  const lock = parseLockfile(root);
  const rootPkg = readRootPackage(root);
  const nodeModules = path.join(root, 'node_modules');

  if (!rootPkg && !isDir(nodeModules)) {
    const err = new Error(`no package.json and no node_modules in ${root}`);
    err.code = 'ENOPROJECT';
    throw err;
  }

  const found = [];
  walkNodeModules(nodeModules, 'node_modules/', found, new Set(), 0);

  const packages = found.map((item) => {
    const lockEntry = lock ? lock.entries.get(item.rel) || null : null;
    const version = (item.pkg && item.pkg.version) || (lockEntry && lockEntry.version) || 'unknown';
    return {
      name: (item.pkg && item.pkg.name) || (lockEntry && lockEntry.name) || path.basename(item.rel),
      version,
      dir: item.dir,
      rel: item.rel,
      isRoot: false,
      isLink: item.link,
      source: sourceOf(lockEntry),
      dependency: lockEntry ? dependencyKind(lockEntry) : 'unknown',
      hasInstallScriptFlag: !!(lockEntry && lockEntry.hasInstallScript),
      lockEntry,
      pkg: item.pkg,
      fromLockfileOnly: false,
    };
  });

  if (rootPkg) {
    packages.unshift({
      name: rootPkg.name || path.basename(root),
      version: rootPkg.version || '0.0.0',
      dir: root,
      rel: '.',
      isRoot: true,
      isLink: false,
      source: 'root',
      dependency: 'root',
      hasInstallScriptFlag: false,
      lockEntry: null,
      pkg: rootPkg,
      fromLockfileOnly: false,
    });
  }

  // Lockfile entries that declare an install script but are not on disk. This is
  // what you see right after `npm ci --ignore-scripts`, or in a partial checkout.
  const notInstalled = [];
  if (lock) {
    const installed = new Set(packages.map((p) => p.rel));
    for (const [lockPath, entry] of lock.entries) {
      if (installed.has(lockPath)) continue;
      if (!entry.hasInstallScript) continue;
      notInstalled.push({
        name: entry.name,
        version: entry.version || 'unknown',
        rel: lockPath,
        dependency: dependencyKind(entry),
        source: sourceOf(entry),
      });
    }
  }
  notInstalled.sort((a, b) => a.name.localeCompare(b.name));

  return {
    root,
    lock: lock ? { file: lock.file, version: lock.version, root: lock.root } : null,
    lockEntries: lock ? lock.entries : null,
    rootPackage: rootPkg,
    packages,
    notInstalled,
    relOf: (abs) => relPosix(root, abs),
  };
}

module.exports = { scanProject };
