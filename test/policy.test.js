'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { audit } = require('../src/index');
const { readPolicy, checkPolicy, parseAllowBuilds } = require('../src/policy');
const { buildAllowlist, render } = require('../src/allowlist');

const APP = path.join(__dirname, 'fixtures', 'app');
const result = audit(APP);

function projectWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'install-audit-policy-'));
  fs.cpSync(APP, dir, { recursive: true });
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), body);
  }
  return dir;
}

test('reads ignore-scripts out of .npmrc', () => {
  const dir = projectWith({ '.npmrc': 'ignore-scripts=true\nfund=false\n' });
  const policy = readPolicy(dir);
  assert.equal(policy.manager, 'npm');
  assert.equal(policy.scriptsOff, true);
  assert.deepEqual(policy.configFiles, ['.npmrc']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('reads allowBuilds out of pnpm-workspace.yaml', () => {
  const dir = projectWith({
    'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nallowBuilds:\n  native-addon: true\n  loader-pkg: false\n',
  });
  const policy = readPolicy(dir);
  assert.equal(policy.manager, 'pnpm');
  assert.equal(policy.scriptsOff, true);
  assert.equal(policy.allowlist['native-addon'], true);
  assert.equal(policy.allowlist['loader-pkg'], false);
  assert.equal(policy.allowlistFile, 'pnpm-workspace.yaml');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('reads the older onlyBuiltDependencies list too', () => {
  const dir = projectWith({ 'pnpm-workspace.yaml': 'onlyBuiltDependencies:\n  - native-addon\n  - binary-downloader\n' });
  const policy = readPolicy(dir);
  assert.deepEqual(policy.allowlist, { 'native-addon': true, 'binary-downloader': true });
  fs.rmSync(dir, { recursive: true, force: true });
});

test('reads enableScripts and dependenciesMeta out of a yarn project', () => {
  const dir = projectWith({
    '.yarnrc.yml': 'nodeLinker: node-modules\nenableScripts: false\n',
    'package.json': JSON.stringify({
      name: 'fixture-app',
      version: '1.0.0',
      dependencies: {},
      dependenciesMeta: { 'native-addon': { built: true } },
    }),
  });
  const policy = readPolicy(dir);
  assert.equal(policy.manager, 'yarn');
  assert.equal(policy.scriptsOff, true);
  assert.equal(policy.allowlist['native-addon'], true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a project with no config at all has no policy', () => {
  const dir = projectWith({});
  const policy = readPolicy(dir);
  assert.equal(policy.scriptsOff, false);
  assert.deepEqual(policy.configFiles, []);
  const checked = checkPolicy(policy, result);
  assert.equal(checked.findings.length, 1);
  assert.equal(checked.findings[0].rule, 'no-policy');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('scripts off plus a needed package missing from the allowlist is high', () => {
  const dir = projectWith({ 'pnpm-workspace.yaml': 'allowBuilds:\n  native-addon: true\n' });
  const checked = checkPolicy(readPolicy(dir), result);
  const rule = checked.findings.filter((finding) => finding.rule === 'blocked-but-needed').map((finding) => finding.package);
  assert.deepEqual(rule.sort(), ['binary-downloader', 'generated-entry', 'git-dep']);
  assert.equal(checked.counts.high, 3);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('npm has no allowlist, so the same case is a rebuild instruction', () => {
  const dir = projectWith({ '.npmrc': 'ignore-scripts=true\n' });
  const checked = checkPolicy(readPolicy(dir), result);
  const finding = checked.findings.find((item) => item.rule === 'needs-rebuild' && item.package === 'native-addon');
  assert.ok(finding);
  assert.match(finding.detail, /npm rebuild native-addon/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('allowing a package that does not need its script is flagged as exposure', () => {
  const dir = projectWith({ 'pnpm-workspace.yaml': 'allowBuilds:\n  loader-pkg: true\n' });
  const checked = checkPolicy(readPolicy(dir), result);
  const finding = checked.findings.find((item) => item.rule === 'allowed-but-safe');
  assert.equal(finding.package, 'loader-pkg');
  assert.equal(finding.severity, 'low');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('an allowlist entry for a package that is gone is flagged as stale', () => {
  const dir = projectWith({ 'pnpm-workspace.yaml': 'allowBuilds:\n  deleted-pkg: true\n' });
  const checked = checkPolicy(readPolicy(dir), result);
  const finding = checked.findings.find((item) => item.rule === 'stale-allowlist-entry');
  assert.equal(finding.package, 'deleted-pkg');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a config that does not turn scripts off says so once', () => {
  const dir = projectWith({ '.npmrc': 'fund=false\n' });
  const checked = checkPolicy(readPolicy(dir), result);
  assert.equal(checked.findings.length, 1);
  assert.equal(checked.findings[0].rule, 'scripts-enabled');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('the emitted allowlist, applied, makes the policy check pass', () => {
  const dir = projectWith({});
  const emitted = render(buildAllowlist(result), '9.9.9', 'pnpm');
  fs.writeFileSync(path.join(dir, 'pnpm-workspace.yaml'), emitted);

  const policy = readPolicy(dir);
  assert.equal(policy.manager, 'pnpm');
  assert.equal(policy.scriptsOff, true);

  const checked = checkPolicy(policy, result);
  assert.deepEqual(checked.findings, [], 'a freshly emitted allowlist must be a clean policy');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('the emitted npm block, applied, turns the same case into rebuild lines', () => {
  const dir = projectWith({});
  fs.writeFileSync(path.join(dir, '.npmrc'), render(buildAllowlist(result), '9.9.9', 'npm'));

  const checked = checkPolicy(readPolicy(dir), result);
  assert.equal(checked.scriptsOff, true);
  assert.equal(checked.findings.every((finding) => finding.rule === 'needs-rebuild'), true);
  assert.equal(checked.counts.high, 4);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('parseAllowBuilds ignores keys that are not allowBuilds', () => {
  const parsed = parseAllowBuilds('packages:\n  - apps/*\nsideEffectsCache:\n  read: true\nallowBuilds:\n  "a-pkg": true\n');
  assert.deepEqual(parsed, { 'a-pkg': true });
});
