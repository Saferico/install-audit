'use strict';

const { rank } = require('./patterns');

// A dependency update is a lockfile diff, and the only question that matters
// about one is: which of the packages that now run code were not running code
// before. Save a baseline once, then every later run answers it.

const SNAPSHOT_SCHEMA = 1;

function entryOf(pkg) {
  return {
    name: pkg.name,
    version: pkg.version,
    risk: pkg.risk,
    verdict: pkg.ignoreScripts.verdict,
    capabilities: pkg.capabilities,
    scripts: pkg.scripts
      .filter((script) => script.runsAtInstall)
      .map((script) => ({ name: script.name, body: script.body, risk: script.risk })),
  };
}

function snapshot(result) {
  return {
    schemaVersion: SNAPSHOT_SCHEMA,
    tool: { name: result.tool.name, version: result.tool.version },
    project: {
      rootName: result.project.rootName,
      lockfile: result.project.lockfile,
    },
    packages: result.packages
      .filter((pkg) => pkg.runsAtInstall && !pkg.isRoot)
      .map(entryOf)
      .sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`)),
    integrity: (result.integrity ? result.integrity.issues : []).map((issue) => ({
      rule: issue.rule,
      severity: issue.severity,
      package: issue.package,
    })),
  };
}

function keyOf(entry) {
  return `${entry.name}@${entry.version}`;
}

function scriptSignature(entry) {
  return (entry.scripts || [])
    .map((script) => `${script.name}:${script.body}`)
    .sort()
    .join('|');
}

function diffAgainst(baseline, result) {
  if (!baseline || !Array.isArray(baseline.packages)) {
    const err = new Error('baseline file has no packages array');
    err.code = 'EBADBASELINE';
    throw err;
  }

  const before = new Map(baseline.packages.map((entry) => [keyOf(entry), entry]));
  const after = new Map(snapshot(result).packages.map((entry) => [keyOf(entry), entry]));

  const added = [];
  const changed = [];
  const removed = [];

  for (const [key, entry] of after) {
    const old = before.get(key);
    if (!old) {
      added.push({
        name: entry.name,
        version: entry.version,
        risk: entry.risk,
        verdict: entry.verdict,
        capabilities: entry.capabilities,
        scripts: entry.scripts,
      });
      continue;
    }
    const changes = [];
    if (old.risk !== entry.risk) changes.push(`risk ${old.risk} to ${entry.risk}`);
    if (old.verdict !== entry.verdict) changes.push(`verdict ${old.verdict} to ${entry.verdict}`);
    if (scriptSignature(old) !== scriptSignature(entry)) changes.push('script body changed');
    if (changes.length) {
      changed.push({
        name: entry.name,
        version: entry.version,
        risk: entry.risk,
        verdict: entry.verdict,
        capabilities: entry.capabilities,
        scripts: entry.scripts,
        changes,
      });
    }
  }

  for (const [key, entry] of before) {
    if (after.has(key)) continue;
    removed.push({ name: entry.name, version: entry.version, risk: entry.risk, verdict: entry.verdict });
  }

  const remaining = new Map();
  for (const issue of baseline.integrity || []) {
    remaining.set(issue.rule, (remaining.get(issue.rule) || 0) + 1);
  }
  const integrityAdded = [];
  for (const issue of result.integrity ? result.integrity.issues : []) {
    const seen = remaining.get(issue.rule) || 0;
    if (seen > 0) {
      remaining.set(issue.rule, seen - 1);
      continue;
    }
    integrityAdded.push({ rule: issue.rule, severity: issue.severity, package: issue.package });
  }

  const byRisk = (a, b) => rank(b.risk) - rank(a.risk) || a.name.localeCompare(b.name);
  const notable = [...added, ...changed].filter((entry) => rank(entry.risk) >= rank('medium'));

  return {
    baseline: {
      tool: baseline.tool || null,
      project: baseline.project || null,
      packages: before.size,
    },
    added: added.sort(byRisk),
    changed: changed.sort(byRisk),
    removed: removed.sort((a, b) => a.name.localeCompare(b.name)),
    integrityAdded,
    counts: {
      added: added.length,
      changed: changed.length,
      removed: removed.length,
      notable: notable.length,
      integrityAdded: integrityAdded.length,
    },
  };
}

// --fail-on-new: the entries at or above a level that were not there before.
function newAtOrAbove(diff, level) {
  const hits = [];
  for (const entry of [...diff.added, ...diff.changed]) {
    if (rank(entry.risk) >= rank(level)) hits.push(entry);
  }
  for (const issue of diff.integrityAdded) {
    if (rank(issue.severity) >= rank(level)) hits.push(issue);
  }
  return hits;
}

module.exports = { snapshot, diffAgainst, newAtOrAbove, SNAPSHOT_SCHEMA };
