'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const BIN = path.join(__dirname, '..', 'bin', 'install-audit.js');
const FIXTURE = path.join(__dirname, 'fixtures', 'app');

function run(args) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
}

test('prints a readable report and exits 0', () => {
  const out = run([FIXTURE, '--no-color']);
  assert.equal(out.status, 0);
  assert.match(out.stdout, /if you set ignore-scripts=true/);
  assert.match(out.stdout, /4 of 10 packages break/);
  assert.match(out.stdout, /BREAKS \(4\)/);
  assert.match(out.stdout, /loader-pkg@6\.6\.6/);
  assert.equal(out.stdout.includes('\u001b['), false);
});

test('--json emits one parseable object with the full result', () => {
  const out = run([FIXTURE, '--json']);
  assert.equal(out.status, 0);
  const data = JSON.parse(out.stdout);
  assert.equal(data.schemaVersion, 1);
  assert.equal(data.tool.name, 'install-audit');
  assert.equal(data.counts.breaks, 4);
  assert.ok(Array.isArray(data.packages));
  const loader = data.packages.find((pkg) => pkg.name === 'loader-pkg');
  assert.equal(loader.ignoreScripts.verdict, 'safe');
  assert.equal(loader.scripts[0].runsAtInstall, true);
});

test('--fail-on critical exits 1 and names the package', () => {
  const out = run([FIXTURE, '--fail-on', 'critical', '--no-color']);
  assert.equal(out.status, 1);
  assert.match(out.stderr, /at or above critical/);
  assert.match(out.stderr, /loader-pkg@6\.6\.6 \(critical\)/);
});

test('--fail-on none never fails on findings', () => {
  assert.equal(run([FIXTURE, '--fail-on', 'none']).status, 0);
});

test('a missing project exits 2 with a hint', () => {
  const out = run([path.join(os.tmpdir(), 'install-audit-does-not-exist')]);
  assert.equal(out.status, 2);
  assert.match(out.stderr, /no package\.json and no node_modules/);
});

test('--help and --version exit 0', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage/);
  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test('an unknown flag exits 2', () => {
  const out = run(['--nope']);
  assert.equal(out.status, 2);
  assert.match(out.stderr, /unknown option/);
});

test('auditing does not write anything into the project', () => {
  const startedAt = Date.now();
  assert.equal(run([FIXTURE, '--json']).status, 0);

  const touched = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (fs.statSync(full).mtimeMs >= startedAt) touched.push(full);
    }
  };
  walk(FIXTURE);
  assert.deepEqual(touched, []);
});
