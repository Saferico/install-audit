'use strict';

const { scanProject } = require('./scan');
const { analyzePackage } = require('./analyze');
const { inspectPackage, verdictFor } = require('./impact');
const { rank } = require('./patterns');
const { checkIntegrity, groupIssues } = require('./integrity');
const { buildAllowlist } = require('./allowlist');
const { readPolicy, checkPolicy } = require('./policy');
const { diffAgainst } = require('./baseline');
const pkg = require('../package.json');

const SCHEMA_VERSION = 1;

// Most alarming evidence first: a token read matters more than a mkdir.
const EVIDENCE_ORDER = [
  'remote-code',
  'credentials',
  'persistence',
  'network',
  'download',
  'home',
  'filesystem',
  'exec',
  'opaque',
  'native-build',
  'env',
  'git-hooks',
];

function evidenceRank(tag) {
  const i = EVIDENCE_ORDER.indexOf(tag);
  return i === -1 ? EVIDENCE_ORDER.length : i;
}

function evidenceOf(script, limit = 6) {
  const seen = new Set();
  const out = [];
  const findings = [...script.findings].sort((a, b) => evidenceRank(a.tag) - evidenceRank(b.tag));
  for (const finding of findings) {
    const key = `${finding.file || 'script'}:${finding.line || 0}:${finding.rule}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      tag: finding.tag,
      rule: finding.rule,
      label: finding.label,
      file: finding.file,
      line: finding.line,
      match: finding.match,
    });
    if (out.length >= limit) break;
  }
  return out;
}

function audit(dir, opts = {}) {
  const project = scanProject(dir);
  const groups = new Map();

  for (const pkgRec of project.packages) {
    const analysis = analyzePackage(pkgRec);
    if (!analysis.scripts.length) continue;

    const key = `${pkgRec.name}@${pkgRec.version}`;
    let group = groups.get(key);
    if (!group) {
      const checks = inspectPackage(pkgRec, analysis);
      group = {
        key,
        name: pkgRec.name,
        version: pkgRec.version,
        dependency: pkgRec.dependency,
        source: pkgRec.source,
        isRoot: pkgRec.isRoot,
        locations: [],
        analysis,
        verdict: verdictFor(pkgRec, analysis, checks),
      };
      groups.set(key, group);
    }
    group.locations.push(pkgRec.rel);
  }

  const packages = [...groups.values()]
    .map((group) => {
      const scripts = group.analysis.scripts.map((script) => ({
        name: script.name,
        body: script.body,
        implicit: script.implicit,
        runsAtInstall: script.runsAtInstall,
        why: script.why,
        risk: script.risk,
        capabilities: script.capabilities,
        does: script.description,
        files: script.files,
        chain: script.chain,
        touches: script.touches,
        evidence: evidenceOf(script),
      }));
      return {
        name: group.name,
        version: group.version,
        dependency: group.dependency,
        source: group.source,
        isRoot: group.isRoot,
        locations: group.locations,
        risk: group.analysis.risk,
        capabilities: group.analysis.capabilities,
        touches: group.analysis.touches,
        runsAtInstall: group.analysis.hasInstallTimeCode,
        ignoreScripts: group.verdict,
        scripts,
      };
    })
    .sort((a, b) => {
      const byRank = rank(b.risk) - rank(a.risk);
      if (byRank !== 0) return byRank;
      return a.name.localeCompare(b.name);
    });

  const integrity = checkIntegrity(project, project.packages);

  const count = (predicate) => packages.filter(predicate).length;
  const counts = {
    scanned: project.packages.filter((p) => !p.isRoot).length,
    withScripts: packages.length,
    runsAtInstall: count((p) => p.runsAtInstall),
    prepareOnly: count((p) => !p.runsAtInstall),
    breaks: count((p) => p.ignoreScripts.verdict === 'breaks'),
    mayBreak: count((p) => p.ignoreScripts.verdict === 'may-break'),
    safe: count((p) => p.ignoreScripts.verdict === 'safe'),
    risky: count((p) => rank(p.risk) >= rank('high')),
    critical: count((p) => p.risk === 'critical'),
    notInstalled: project.notInstalled.length,
    integrity: integrity.issues.length,
    integrityCritical: integrity.counts.critical || 0,
  };

  const result = {
    schemaVersion: SCHEMA_VERSION,
    tool: { name: pkg.name, version: pkg.version },
    project: {
      dir: project.root,
      lockfile: project.lock ? project.lock.file : null,
      lockfileVersion: project.lock ? project.lock.version : null,
      rootName: project.rootPackage ? project.rootPackage.name || null : null,
      rootVersion: project.rootPackage ? project.rootPackage.version || null : null,
    },
    counts,
    packages,
    integrity: {
      issues: integrity.issues,
      groups: groupIssues(integrity.issues),
      counts: integrity.counts,
    },
    allowlist: buildAllowlist({ packages }),
    notInstalled: project.notInstalled,
  };

  result.policy = checkPolicy(readPolicy(project.root), result);
  counts.policy = result.policy.counts.total;

  if (opts.baseline) result.diff = diffAgainst(opts.baseline, result);

  return result;
}

module.exports = { audit, SCHEMA_VERSION };
