'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { audit } = require('../src/index');
const { snapshot, diffAgainst, newAtOrAbove } = require('../src/baseline');

const APP = path.join(__dirname, 'fixtures', 'app');
const result = audit(APP);

test('a snapshot keeps what runs at install, and nothing else', () => {
  const snap = snapshot(result);
  assert.equal(snap.schemaVersion, 1);
  assert.ok(snap.packages.length > 0);
  for (const entry of snap.packages) {
    assert.ok(entry.scripts.length > 0, `${entry.name} must run something`);
    assert.ok(entry.name);
    assert.ok(entry.verdict);
  }
  assert.equal(snap.packages.some((entry) => entry.name === 'fixture-app'), false, 'the root project is not a dependency');
  assert.ok(snap.packages.some((entry) => entry.name === 'loader-pkg'));
});

test('a snapshot of the same tree shows no change', () => {
  const diff = diffAgainst(snapshot(result), result);
  assert.deepEqual(diff.counts, { added: 0, changed: 0, removed: 0, notable: 0, integrityAdded: 0 });
});

test('a package that starts running code at install shows up as added', () => {
  const baseline = snapshot(result);
  baseline.packages = baseline.packages.filter((entry) => entry.name !== 'loader-pkg');
  const diff = diffAgainst(baseline, result);
  assert.equal(diff.counts.added, 1);
  assert.equal(diff.added[0].name, 'loader-pkg');
  assert.equal(diff.added[0].risk, 'critical');
  assert.deepEqual(diff.added[0].scripts.map((script) => script.name), ['preinstall']);
});

test('a package that stops running code at install shows up as removed', () => {
  const baseline = snapshot(result);
  baseline.packages.push({
    name: 'gone-pkg',
    version: '1.0.0',
    risk: 'low',
    verdict: 'safe',
    capabilities: [],
    scripts: [{ name: 'postinstall', body: 'echo hi', risk: 'none' }],
  });
  const diff = diffAgainst(baseline, result);
  assert.deepEqual(diff.removed.map((entry) => entry.name), ['gone-pkg']);
});

test('a changed script body or risk shows up as changed', () => {
  const baseline = snapshot(result);
  const loader = baseline.packages.find((entry) => entry.name === 'loader-pkg');
  loader.risk = 'low';
  loader.scripts[0].body = 'echo harmless';
  const diff = diffAgainst(baseline, result);
  const change = diff.changed.find((entry) => entry.name === 'loader-pkg');
  assert.ok(change);
  assert.ok(change.changes.includes('risk low to critical'));
  assert.ok(change.changes.includes('script body changed'));
});

test('a new lockfile issue counts as new, an old one does not', () => {
  const baseline = snapshot(result);
  const diff = diffAgainst(baseline, result);
  assert.equal(diff.counts.integrityAdded, 0);

  baseline.integrity = [];
  const again = diffAgainst(baseline, result);
  assert.equal(again.counts.integrityAdded, 1);
  assert.equal(again.integrityAdded[0].rule, 'not-immutable');
});

test('--fail-on-new only counts what is at or above the level', () => {
  const baseline = snapshot(result);
  baseline.packages = baseline.packages.filter((entry) => entry.name !== 'loader-pkg');
  const diff = diffAgainst(baseline, result);
  assert.equal(newAtOrAbove(diff, 'critical').length, 1);
  assert.equal(newAtOrAbove(diff, 'none').length, 1);
});

test('a baseline file that is not a baseline is rejected', () => {
  assert.throws(() => diffAgainst({ nope: true }, result), /no packages array/);
});

test('a baseline round-trips through JSON', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'install-audit-baseline-')), 'baseline.json');
  fs.writeFileSync(file, JSON.stringify(snapshot(result), null, 2));
  const reloaded = JSON.parse(fs.readFileSync(file, 'utf8'));
  const diff = diffAgainst(reloaded, result);
  assert.equal(diff.counts.added, 0);
  assert.equal(diff.baseline.packages, reloaded.packages.length);
  fs.rmSync(path.dirname(file), { recursive: true, force: true });
});
