'use strict';

const path = require('path');
const { sourceOf } = require('./lockfile');
const { rank } = require('./patterns');
const { isFile } = require('./util');

// Everything here comes from the lockfile and the installed tree. No registry
// call, no advisory feed: these are the checks that only need what is already
// on disk, and they are the ones a tampered lockfile fails.

const LIFECYCLE = ['preinstall', 'install', 'postinstall'];

const RULE_META = {
  'manifest-confusion': {
    severity: 'critical',
    title: 'the lockfile under-reports what runs at install',
    detail: 'the installed package has an install script the lockfile does not record',
  },
  'insecure-tarball': {
    severity: 'high',
    title: 'a package is fetched over plain HTTP',
    detail: 'anyone on the network path can replace the tarball',
  },
  'version-mismatch': {
    severity: 'high',
    title: 'installed version does not match the lockfile',
    detail: 'the tree on disk is not the tree the lockfile pins',
  },
  'name-mismatch': {
    severity: 'high',
    title: 'installed package name does not match the lockfile',
    detail: 'the directory holds a different package than the lockfile entry',
  },
  'no-integrity': {
    severity: 'medium',
    title: 'a package has no integrity hash in the lockfile',
    detail: 'npm cannot verify the tarball it downloads',
  },
  'foreign-registry': {
    severity: 'medium',
    title: 'a package comes from a host the rest of the tree does not use',
    detail: 'one entry pointing somewhere new is how a lockfile gets poisoned',
  },
  'unlocked-package': {
    severity: 'medium',
    title: 'an installed package is not in the lockfile',
    detail: 'npm ci would remove it, and nothing pins what is running now',
  },
  'not-immutable': {
    severity: 'low',
    title: 'a dependency resolves to a source that can change under you',
    detail: 'git, file and tarball sources are not pinned by an integrity hash',
  },
  'stale-lock-flag': {
    severity: 'low',
    title: 'the lockfile records an install script the package no longer has',
    detail: 'the lockfile is stale for this entry',
  },
};

function hostOf(resolved) {
  if (!resolved || typeof resolved !== 'string') return null;
  const cleaned = resolved.replace(/^git\+/, '');
  const match = /^(?:https?|git|ssh):\/\/(?:[^@/]+@)?([^/:]+)/i.exec(cleaned);
  if (match) return match[1].toLowerCase();
  return null;
}

function commonHost(entries) {
  const counts = new Map();
  for (const entry of entries.values()) {
    if (sourceOf(entry) !== 'registry') continue;
    const host = hostOf(entry.resolved);
    if (!host) continue;
    counts.set(host, (counts.get(host) || 0) + 1);
  }
  let best = null;
  let bestCount = 0;
  for (const [host, count] of counts) {
    if (count > bestCount) {
      best = host;
      bestCount = count;
    }
  }
  return best;
}

function declaredInstallScripts(pkg) {
  const scripts = (pkg && pkg.scripts) || {};
  return LIFECYCLE.filter((name) => typeof scripts[name] === 'string' && scripts[name].trim());
}

function shipsGyp(pkg) {
  if (!pkg) return false;
  if (pkg.gypfile === true) return true;
  return !!pkg.dir && isFile(path.join(pkg.dir, 'binding.gyp'));
}

function checkIntegrity(project, packages) {
  const entries = project.lockEntries instanceof Map ? project.lockEntries : new Map();
  const issues = [];
  if (!entries.size) return { issues: [], counts: bySeverity([]) };

  const expectedHost = commonHost(entries);
  const installed = new Map();
  for (const pkg of packages) {
    if (pkg.isRoot) continue;
    installed.set(pkg.rel, pkg);
  }

  const add = (rule, entry, name, detail) => {
    issues.push({
      rule,
      severity: RULE_META[rule].severity,
      package: name || entry.name || entry.path,
      rel: entry.path,
      version: entry.version || 'unknown',
      detail: detail || RULE_META[rule].detail,
    });
  };

  for (const entry of entries.values()) {
    const source = sourceOf(entry);
    const host = hostOf(entry.resolved);

    if (source === 'registry') {
      if (entry.resolved && /^http:\/\//i.test(entry.resolved)) add('insecure-tarball', entry);
      else if (host && expectedHost && host !== expectedHost) add('foreign-registry', entry, entry.name, `resolved from ${host}, and the rest of the tree comes from ${expectedHost}`);
      if (!entry.integrity && !entry.link) add('no-integrity', entry);
    } else if (source === 'git' || source === 'file') {
      add('not-immutable', entry, entry.name, `resolved from ${source === 'git' ? 'git' : 'a local path'}, which no integrity hash covers`);
    }

    const pkg = installed.get(entry.path);
    if (!pkg || !pkg.pkg) continue;

    const declared = declaredInstallScripts(pkg.pkg);
    const runs = declared.length > 0 || shipsGyp(pkg);

    if (!entry.hasInstallScript && runs) {
      add('manifest-confusion', entry, entry.name, `the lockfile does not record an install script, but ${declared.length ? `the package declares ${declared.join(', ')}` : 'the package ships binding.gyp'}`);
    } else if (entry.hasInstallScript && !runs && !(pkg.pkg.scripts && typeof pkg.pkg.scripts.prepare === 'string')) {
      add('stale-lock-flag', entry, entry.name);
    }

    if (entry.version && pkg.pkg.version && entry.version !== pkg.pkg.version) {
      add('version-mismatch', entry, entry.name, `lockfile pins ${entry.version}, ${pkg.rel} holds ${pkg.pkg.version}`);
    }
    if (entry.name && pkg.pkg.name && entry.name !== pkg.pkg.name) {
      add('name-mismatch', entry, entry.name, `lockfile entry is ${entry.name}, ${pkg.rel} holds ${pkg.pkg.name}`);
    }
  }

  for (const pkg of packages) {
    if (pkg.isRoot || !pkg.pkg) continue;
    if (entries.has(pkg.rel)) continue;
    issues.push({
      rule: 'unlocked-package',
      severity: RULE_META['unlocked-package'].severity,
      package: pkg.name,
      rel: pkg.rel,
      version: pkg.version,
      detail: RULE_META['unlocked-package'].detail,
    });
  }

  issues.sort((a, b) => rank(b.severity) - rank(a.severity) || a.package.localeCompare(b.package));
  return { issues, counts: bySeverity(issues) };
}

function bySeverity(issues) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const issue of issues) counts[issue.severity] = (counts[issue.severity] || 0) + 1;
  counts.total = issues.length;
  return counts;
}

// One line per rule, with the packages that hit it: twelve entries missing an
// integrity hash is one problem, not twelve.
function groupIssues(issues, limit = 8) {
  const groups = new Map();
  for (const issue of issues) {
    let group = groups.get(issue.rule);
    if (!group) {
      group = {
        rule: issue.rule,
        severity: issue.severity,
        title: RULE_META[issue.rule].title,
        count: 0,
        packages: [],
        examples: [],
      };
      groups.set(issue.rule, group);
    }
    group.count += 1;
    if (group.packages.length < limit) group.packages.push(issue.package);
    if (group.examples.length < limit) {
      group.examples.push({ package: issue.package, version: issue.version, detail: issue.detail });
    }
  }
  return [...groups.values()].sort((a, b) => rank(b.severity) - rank(a.severity) || a.rule.localeCompare(b.rule));
}

module.exports = { checkIntegrity, groupIssues, RULE_META, hostOf };
