'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { audit } = require('../src/index');
const { checkIntegrity, groupIssues } = require('../src/integrity');

const APP = path.join(__dirname, 'fixtures', 'app');
const BAD = path.join(__dirname, 'fixtures', 'integrity');

const bad = audit(BAD);
const rules = bad.integrity.issues.map((issue) => issue.rule);

test('a clean lockfile reports only the dependency that cannot be pinned', () => {
  const clean = audit(APP);
  assert.equal(clean.integrity.counts.total, 1);
  assert.equal(clean.integrity.issues[0].rule, 'not-immutable');
  assert.equal(clean.integrity.issues[0].package, 'git-dep');
});

test('a lockfile that records no script for a package that has one is critical', () => {
  assert.ok(rules.includes('manifest-confusion'));
  const issue = bad.integrity.issues.find((item) => item.rule === 'manifest-confusion');
  assert.equal(issue.severity, 'critical');
  assert.equal(issue.package, 'quiet-pkg');
  assert.match(issue.detail, /declares postinstall/);
});

test('plain http tarballs are flagged', () => {
  assert.ok(rules.includes('insecure-tarball'));
  const issue = bad.integrity.issues.find((item) => item.rule === 'insecure-tarball');
  assert.equal(issue.package, 'plain-http');
  assert.equal(issue.severity, 'high');
});

test('one entry from a host the rest of the tree does not use is flagged', () => {
  assert.ok(rules.includes('foreign-registry'));
  const issue = bad.integrity.issues.find((item) => item.rule === 'foreign-registry');
  assert.equal(issue.package, 'foreign-host');
  assert.match(issue.detail, /mirror\.example\.net/);
});

test('a registry entry with no integrity hash is flagged', () => {
  assert.ok(rules.includes('no-integrity'));
  assert.equal(bad.integrity.issues.find((item) => item.rule === 'no-integrity').package, 'no-hash');
});

test('an installed version that differs from the lockfile is flagged', () => {
  assert.ok(rules.includes('version-mismatch'));
  const issue = bad.integrity.issues.find((item) => item.rule === 'version-mismatch');
  assert.match(issue.detail, /pins 1\.0\.0/);
  assert.match(issue.detail, /holds 1\.0\.1/);
});

test('an installed package name that differs from the lockfile is flagged', () => {
  assert.ok(rules.includes('name-mismatch'));
  assert.equal(bad.integrity.issues.find((item) => item.rule === 'name-mismatch').package, 'renamed-pkg');
});

test('an installed package that is not in the lockfile is flagged', () => {
  assert.ok(rules.includes('unlocked-package'));
  assert.equal(bad.integrity.issues.find((item) => item.rule === 'unlocked-package').package, 'unlocked-pkg');
});

test('issues are grouped by rule for the report, worst first', () => {
  const groups = groupIssues(bad.integrity.issues);
  assert.equal(groups[0].severity, 'critical');
  assert.equal(new Set(groups.map((group) => group.rule)).size, groups.length);
  const noHash = groups.find((group) => group.rule === 'no-integrity');
  assert.equal(noHash.count, 1);
  assert.deepEqual(noHash.packages, ['no-hash']);
});

test('twelve entries with the same problem are one group, not twelve', () => {
  const many = Array.from({ length: 12 }, (_, i) => ({
    rule: 'no-integrity',
    severity: 'medium',
    package: `pkg-${i}`,
    rel: `node_modules/pkg-${i}`,
    version: '1.0.0',
    detail: 'no hash',
  }));
  const [group] = groupIssues(many);
  assert.equal(group.count, 12);
  assert.equal(group.packages.length, 8);
  assert.equal(group.examples.length, 8);
});

test('a project with no lockfile has nothing to check', () => {
  const result = checkIntegrity({ lockEntries: null }, []);
  assert.deepEqual(result.issues, []);
  assert.equal(result.counts.total, 0);
});
