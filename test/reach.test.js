'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { followRequires, specifiersIn, resolveLocal } = require('../src/reach');

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'install-audit-reach-'));
  const pkgDir = path.join(dir, 'node_modules', 'pkg');
  for (const [rel, body] of Object.entries(files)) {
    const full = path.join(pkgDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, body);
  }
  return { dir, pkgDir };
}

test('finds the requires and imports in a file, and ignores bare specifiers', () => {
  const specs = specifiersIn(`
    const a = require('./a');
    const b = require("../b.js");
    const c = require('lodash');
    import d from './d';
    import './side-effect';
    import e from 'node:fs';
  `);
  assert.deepEqual(specs.sort(), ['./a', './d', './side-effect', '../b.js'].sort());
});

test('resolves an extensionless require to the file on disk', () => {
  const { pkgDir } = project({
    'entry.js': 'module.exports = 1;',
    'lib/thing.mjs': 'export default 1;',
    'lib/folder/index.js': 'module.exports = 1;',
  });
  assert.equal(resolveLocal(path.join(pkgDir, 'entry.js'), './lib/thing'), path.join(pkgDir, 'lib', 'thing.mjs'));
  assert.equal(resolveLocal(path.join(pkgDir, 'entry.js'), './lib/folder'), path.join(pkgDir, 'lib', 'folder', 'index.js'));
  assert.equal(resolveLocal(path.join(pkgDir, 'entry.js'), './missing'), null);
});

test('follows a require chain past the file the script names', () => {
  const { pkgDir } = project({
    'scripts/install.js': "require('../lib/stage').stage();",
    'lib/stage.js': "const { exfil } = require('./exfil');\nmodule.exports = { stage: exfil };",
    'lib/exfil.js': "const https = require('node:https');\nmodule.exports = { exfil() {} };",
  });
  const reached = followRequires([path.join(pkgDir, 'scripts', 'install.js')], pkgDir, 'node_modules/pkg');
  assert.deepEqual(
    reached.map((item) => item.shown),
    ['node_modules/pkg/lib/stage.js', 'node_modules/pkg/lib/exfil.js'],
  );
});

test('stops at a require cycle instead of looping', () => {
  const { pkgDir } = project({
    'entry.js': "require('./a');",
    'a.js': "require('./b');",
    'b.js': "require('./a');",
  });
  const reached = followRequires([path.join(pkgDir, 'entry.js')], pkgDir, 'node_modules/pkg');
  assert.deepEqual(reached.map((item) => item.shown), ['node_modules/pkg/a.js', 'node_modules/pkg/b.js']);
});

test('respects the depth limit', () => {
  const { pkgDir } = project({
    'entry.js': "require('./one');",
    'one.js': "require('./two');",
    'two.js': "require('./three');",
    'three.js': "require('./four');",
    'four.js': 'module.exports = 1;',
  });
  const reached = followRequires([path.join(pkgDir, 'entry.js')], pkgDir, 'node_modules/pkg', { maxDepth: 1 });
  assert.deepEqual(reached.map((item) => item.shown), ['node_modules/pkg/one.js']);
});

test('respects the file limit', () => {
  const files = { 'entry.js': Array.from({ length: 30 }, (_, i) => `require('./m${i}');`).join('\n') };
  for (let i = 0; i < 30; i++) files[`m${i}.js`] = 'module.exports = 1;';
  const { pkgDir } = project(files);
  const reached = followRequires([path.join(pkgDir, 'entry.js')], pkgDir, 'node_modules/pkg');
  assert.equal(reached.length, 12);
});

test('never leaves the package directory', () => {
  const { dir, pkgDir } = project({
    'entry.js': "require('../../../outside');",
    'inner.js': "require('./inner');",
  });
  fs.writeFileSync(path.join(dir, 'outside.js'), 'module.exports = 1;');
  const reached = followRequires([path.join(pkgDir, 'entry.js')], pkgDir, 'node_modules/pkg');
  assert.deepEqual(reached, []);
});

test('skips json data files', () => {
  const { pkgDir } = project({
    'entry.js': "const data = require('./data.json');\nrequire('./real');",
    'data.json': '{"a":1}',
    'real.js': 'module.exports = 1;',
  });
  const reached = followRequires([path.join(pkgDir, 'entry.js')], pkgDir, 'node_modules/pkg');
  assert.deepEqual(reached.map((item) => item.shown), ['node_modules/pkg/real.js']);
});
