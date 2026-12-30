'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { audit } = require('../src/index');
const { buildAllowlist, render } = require('../src/allowlist');

const APP = path.join(__dirname, 'fixtures', 'app');
const result = audit(APP);
const allowlist = buildAllowlist(result);

test('packages that need their build step are kept, the rest are denied', () => {
  assert.equal(allowlist.pnpm.allowBuilds['binary-downloader'], true);
  assert.equal(allowlist.pnpm.allowBuilds['native-addon'], true);
  assert.equal(allowlist.pnpm.allowBuilds['loader-pkg'], false);
  assert.equal(allowlist.pnpm.allowBuilds['esbuildish'], false);
});

test('a package that may break is kept, because blocking it is the risky direction', () => {
  assert.equal(allowlist.pnpm.allowBuilds['generated-entry'], true);
  assert.equal(allowlist.counts.review, 1);
});

test('the root project is not in the allowlist', () => {
  assert.equal(Object.prototype.hasOwnProperty.call(allowlist.pnpm.allowBuilds, 'fixture-app'), false);
  assert.deepEqual(allowlist.npm.run, ['postinstall', 'prepare']);
});

test('the npm list is the exact rebuild set', () => {
  assert.deepEqual(allowlist.npm.rebuild, ['binary-downloader', 'git-dep', 'native-addon']);
});

test('pnpm output is a yaml block with one decision per package', () => {
  const text = render(allowlist, '9.9.9', 'pnpm');
  assert.match(text, /# pnpm-workspace\.yaml for install-audit 9\.9\.9/);
  assert.match(text, /^allowBuilds:$/m);
  assert.match(text, /^  binary-downloader: true$/m);
  assert.match(text, /^  loader-pkg: false$/m);
  assert.equal(/fixture-app/.test(text), false);
});

test('yarn output is a package.json fragment with built flags', () => {
  const text = render(allowlist, '9.9.9', 'yarn');
  assert.match(text, /"dependenciesMeta": \{/);
  assert.match(text, /"native-addon": \{ "built": true \}/);
  assert.match(text, /"loader-pkg": \{ "built": false \}/);
  assert.match(text, /enableScripts: false/);
});

test('npm output is the npmrc line plus what to run by hand', () => {
  const text = render(allowlist, '9.9.9', 'npm');
  assert.match(text, /^ignore-scripts=true$/m);
  assert.match(text, /npm rebuild binary-downloader git-dep native-addon/);
  assert.match(text, /npm run postinstall/);
});

test('all three formats can be printed at once', () => {
  const text = render(allowlist, '9.9.9', 'all');
  assert.match(text, /allowBuilds:/);
  assert.match(text, /dependenciesMeta/);
  assert.match(text, /ignore-scripts=true/);
});

test('a project where nothing runs at install produces an empty allowlist', () => {
  const empty = buildAllowlist({ packages: [] });
  assert.deepEqual(empty.pnpm.allowBuilds, {});
  assert.match(render(empty, '9.9.9', 'pnpm'), /nothing to decide/);
  assert.match(render(empty, '9.9.9', 'npm'), /nothing needs a build step/);
});
