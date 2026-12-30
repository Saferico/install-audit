'use strict';

const path = require('path');
const { readJson } = require('./util');

const LOCKFILE_NAMES = ['npm-shrinkwrap.json', 'package-lock.json'];

function nameFromPath(lockPath) {
  // "node_modules/a/node_modules/@scope/pkg" -> "@scope/pkg"
  const parts = lockPath.split('/node_modules/');
  const tail = parts[parts.length - 1].replace(/^node_modules\//, '');
  return tail;
}

function dependencyKind(entry) {
  if (entry.dev && entry.optional) return 'dev+optional';
  if (entry.dev) return 'dev';
  if (entry.optional) return 'optional';
  return 'prod';
}

function flattenV1(deps, parentPath, entries) {
  for (const [name, dep] of Object.entries(deps || {})) {
    const lockPath = parentPath ? `${parentPath}/node_modules/${name}` : `node_modules/${name}`;
    entries.set(lockPath, {
      path: lockPath,
      name,
      version: dep.version || null,
      dev: !!dep.dev,
      optional: !!dep.optional,
      link: !!dep.link,
      resolved: dep.resolved || null,
      integrity: dep.integrity || null,
      hasInstallScript: false,
    });
    if (dep.dependencies) flattenV1(dep.dependencies, lockPath, entries);
  }
}

function parseLockfile(dir) {
  for (const name of LOCKFILE_NAMES) {
    const json = readJson(path.join(dir, name));
    if (!json) continue;
    const entries = new Map();

    if (json.packages && typeof json.packages === 'object') {
      for (const [lockPath, entry] of Object.entries(json.packages)) {
        if (lockPath === '') continue;
        entries.set(lockPath, {
          path: lockPath,
          name: entry.name || nameFromPath(lockPath),
          version: entry.version || null,
          dev: !!entry.dev,
          optional: !!entry.optional,
          link: !!entry.link,
          resolved: entry.resolved || null,
          integrity: entry.integrity || null,
          hasInstallScript: !!entry.hasInstallScript,
        });
      }
      return {
        file: name,
        version: json.lockfileVersion || 2,
        entries,
        root: json.packages[''] || null,
      };
    }

    flattenV1(json.dependencies, '', entries);
    return { file: name, version: 1, entries, root: null };
  }
  return null;
}

// Where a package came from decides whether `prepare` runs for it.
function sourceOf(entry) {
  if (!entry || !entry.resolved) return 'registry';
  const resolved = entry.resolved;
  if (/^git\+|^git:|\.git#/.test(resolved)) return 'git';
  if (/^file:/.test(resolved)) return 'file';
  if (/^link:/.test(resolved)) return 'link';
  return 'registry';
}

module.exports = { parseLockfile, sourceOf, dependencyKind };
