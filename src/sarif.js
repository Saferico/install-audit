'use strict';

const { RULES, rank } = require('./patterns');
const { RULE_META } = require('./integrity');

// SARIF 2.1.0, so the findings land in GitHub code scanning, in any editor
// that reads the format, and in a CI tab that is not a wall of text.

const SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const LEVELS = { critical: 'error', high: 'error', medium: 'warning', low: 'note', none: 'none' };

const POLICY_RULES = {
  'blocked-but-needed': { severity: 'high', title: 'a package needs its build step and is not allowed to run one' },
  'needs-rebuild': { severity: 'high', title: 'scripts are off, so this package needs a manual rebuild' },
  'allowed-but-safe': { severity: 'low', title: 'allowed to run a build script it does not need' },
  'stale-allowlist-entry': { severity: 'low', title: 'the allowlist names a package that is not installed' },
  'scripts-enabled': { severity: 'low', title: 'install scripts are on for everything in this project' },
  'no-policy': { severity: 'low', title: 'nothing in this project turns install scripts off' },
};

const EXTRA_RULES = {
  'implicit-node-gyp': {
    tag: 'native-build',
    severity: 'medium',
    label: 'compiles a native addon with node-gyp',
  },
  'install-time-script': {
    tag: 'exec',
    severity: 'medium',
    label: 'runs a command at install time',
  },
};

function ruleCatalog() {
  const rules = [];
  const seen = new Set();
  for (const rule of RULES) {
    if (seen.has(rule.id)) continue;
    seen.add(rule.id);
    rules.push({ id: rule.id, tag: rule.tag, severity: rule.severity, label: rule.label });
  }
  for (const [id, rule] of Object.entries(EXTRA_RULES)) {
    if (seen.has(id)) continue;
    seen.add(id);
    rules.push({ id, ...rule });
  }
  for (const [id, meta] of Object.entries(POLICY_RULES)) {
    if (seen.has(id)) continue;
    seen.add(id);
    rules.push({ id, tag: 'policy', severity: meta.severity, label: meta.title });
  }
  for (const [id, meta] of Object.entries(RULE_META)) {
    if (seen.has(id)) continue;
    seen.add(id);
    rules.push({ id, tag: 'integrity', severity: meta.severity, label: meta.title });
  }
  return rules;
}

function severityOfRule(id) {
  const extra = EXTRA_RULES[id] || POLICY_RULES[id];
  if (extra) return extra.severity;
  const meta = RULE_META[id];
  if (meta) return meta.severity;
  const rule = RULES.find((item) => item.id === id);
  return rule ? rule.severity : 'medium';
}

function toSarif(result, opts = {}) {
  const min = opts.level || 'medium';
  const catalog = ruleCatalog();
  const known = new Set(catalog.map((rule) => rule.id));
  const results = [];

  for (const pkg of result.packages) {
    const manifest = `${pkg.locations && pkg.locations.length ? pkg.locations[0] : `node_modules/${pkg.name}`}/package.json`;
    for (const script of pkg.scripts) {
      if (!script.runsAtInstall && !opts.all) continue;
      const evidence = script.evidence && script.evidence.length ? script.evidence : [];
      const items = evidence.length
        ? evidence
        : [{ rule: script.implicit ? 'implicit-node-gyp' : null, file: manifest, line: null, match: script.body, label: script.does }];

      for (const item of items) {
        const severity = item.rule ? severityOfRule(item.rule) : script.risk;
        if (rank(severity) < rank(min)) continue;
        const ruleId = item.rule && known.has(item.rule) ? item.rule : 'install-time-script';
        const location = item.file || manifest;
        results.push({
          ruleId,
          level: LEVELS[severity] || 'warning',
          message: {
            text: `${pkg.name}@${pkg.version} ${script.name}: ${item.label || script.does}${
              item.match ? ` (${item.match})` : ''
            }`,
          },
          properties: {
            package: pkg.name,
            version: pkg.version,
            script: script.name,
            severity,
            verdict: pkg.ignoreScripts.verdict,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: location, uriBaseId: '%SRCROOT%' },
                region: { startLine: item.line || 1 },
              },
            },
          ],
        });
      }
    }
  }

  for (const issue of result.integrity ? result.integrity.issues : []) {
    if (rank(issue.severity) < rank(min)) continue;
    results.push({
      ruleId: issue.rule,
      level: LEVELS[issue.severity] || 'warning',
      message: { text: `${issue.package}: ${issue.detail}` },
      properties: { package: issue.package, severity: issue.severity, lockfile: result.project.lockfile },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: result.project.lockfile || 'package-lock.json', uriBaseId: '%SRCROOT%' },
            region: { startLine: 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: result.tool.name,
            version: result.tool.version,
            informationUri: 'https://github.com/Saferico/install-audit',
            rules: catalog.map((rule) => ({
              id: rule.id,
              shortDescription: { text: rule.label },
              defaultConfiguration: { level: LEVELS[rule.severity] || 'warning' },
              properties: { tags: [rule.tag], severity: rule.severity },
            })),
          },
        },
        results,
      },
    ],
  };
}

module.exports = { toSarif, ruleCatalog, LEVELS };
