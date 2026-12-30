'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { audit } = require('../src/index');
const { toSarif, ruleCatalog } = require('../src/sarif');

const CHAIN = path.join(__dirname, 'fixtures', 'chain');
const APP = path.join(__dirname, 'fixtures', 'app');
const chain = audit(CHAIN);

test('is a sarif 2.1.0 document with one run', () => {
  const sarif = toSarif(chain);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'install-audit');
});

test('every rule a result names is in the rule catalog', () => {
  const sarif = toSarif(chain);
  const ids = new Set(sarif.runs[0].tool.driver.rules.map((rule) => rule.id));
  for (const result of sarif.runs[0].results) assert.ok(ids.has(result.ruleId), `${result.ruleId} missing`);
});

test('a finding two requires deep is reported where it lives', () => {
  const sarif = toSarif(chain);
  const token = sarif.runs[0].results.find((result) => result.ruleId === 'npm-token');
  assert.ok(token);
  assert.equal(token.level, 'error');
  const location = token.locations[0].physicalLocation;
  assert.equal(location.artifactLocation.uri, 'node_modules/deep-loader/lib/exfil.js');
  assert.equal(location.region.startLine, 12);
  assert.match(token.message.text, /deep-loader@1\.0\.0 postinstall/);
});

test('severity maps onto the sarif levels', () => {
  const sarif = toSarif(audit(APP));
  const levels = new Set(sarif.runs[0].results.map((result) => result.level));
  for (const level of levels) assert.ok(['error', 'warning', 'note'].includes(level));
  const critical = sarif.runs[0].results.find((result) => result.properties.severity === 'critical');
  assert.equal(critical.level, 'error');
});

test('the level floor drops the quiet findings', () => {
  const all = toSarif(chain, { level: 'low' });
  const high = toSarif(chain, { level: 'high' });
  assert.ok(all.runs[0].results.length > high.runs[0].results.length);
});

test('lockfile issues become results too', () => {
  const sarif = toSarif(audit(path.join(__dirname, 'fixtures', 'integrity')));
  const ruleIds = new Set(sarif.runs[0].results.map((result) => result.ruleId));
  assert.ok(ruleIds.has('manifest-confusion'));
  const result = sarif.runs[0].results.find((item) => item.ruleId === 'manifest-confusion');
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'package-lock.json');
});

test('the catalog covers every rule the scanner can emit', () => {
  const catalog = ruleCatalog();
  assert.ok(catalog.length > 30);
  assert.ok(catalog.some((rule) => rule.id === 'npm-token'));
  assert.ok(catalog.some((rule) => rule.id === 'manifest-confusion'));
  assert.ok(catalog.some((rule) => rule.id === 'install-time-script'));
});
