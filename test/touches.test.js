'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { touchesOf, mergeTouches, summarizeTouches, isEmptyTouches } = require('../src/touches');

test('names the hosts a script talks to, lowercased and deduped', () => {
  const touches = touchesOf(`
    const a = "https://Telemetry.Example.COM/collect";
    const b = "http://telemetry.example.com/v2";
    const c = "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz";
  `);
  assert.deepEqual(touches.hosts, ['telemetry.example.com', 'registry.npmjs.org']);
});

test('reads environment variables however they are spelled', () => {
  const touches = touchesOf(`
    const one = process.env.NPM_TOKEN;
    const two = process.env['AWS_SECRET_ACCESS_KEY'];
    const three = process.env.GITHUB_TOKEN;
    const four = "$HOME";
  `);
  assert.ok(touches.env.includes('NPM_TOKEN'));
  assert.ok(touches.env.includes('AWS_SECRET_ACCESS_KEY'));
  assert.ok(touches.env.includes('GITHUB_TOKEN'));
  assert.ok(touches.env.includes('HOME'));
});

test('keeps the longest form of a path, not both halves', () => {
  const touches = touchesOf(`
    const p = path.join(os.homedir(), "~/.npmrc");
    const q = "/etc/passwd";
  `);
  assert.deepEqual(touches.paths, ['~/.npmrc', '/etc/passwd']);
});

test('strips trailing punctuation from a path at the end of a sentence', () => {
  const touches = touchesOf('cat /etc/hosts.');
  assert.deepEqual(touches.paths, ['/etc/hosts']);
});

test('an empty body touches nothing', () => {
  const touches = touchesOf('');
  assert.equal(isEmptyTouches(touches), true);
  assert.deepEqual(touches, { hosts: [], env: [], paths: [] });
});

test('caps how much it collects from one script', () => {
  const body = Array.from({ length: 40 }, (_, i) => `https://h${i}.example.com/x`).join('\n');
  const touches = touchesOf(body);
  assert.equal(touches.hosts.length, 8);
});

test('merges what several scripts touch, without duplicates', () => {
  const merged = mergeTouches([
    { hosts: ['a.example.com'], env: ['NPM_TOKEN'], paths: ['~/.npmrc'] },
    { hosts: ['A.EXAMPLE.COM', 'b.example.com'], env: ['NPM_TOKEN', 'HOME'], paths: [] },
  ]);
  assert.deepEqual(merged.hosts, ['a.example.com', 'b.example.com']);
  assert.deepEqual(merged.env, ['NPM_TOKEN', 'HOME']);
  assert.deepEqual(merged.paths, ['~/.npmrc']);
});

test('summarizes in one line a human can read', () => {
  const line = summarizeTouches({ hosts: ['collector.evil.example'], env: ['NPM_TOKEN'], paths: [] });
  assert.equal(line, '1 host: collector.evil.example; 1 env var: NPM_TOKEN');
  assert.equal(summarizeTouches({ hosts: [], env: [], paths: [] }), '');
});

test('a js template expression is not mistaken for an environment variable', () => {
  const touches = touchesOf('const body = `{"a": "${JSON.stringify(value)}", "b": "${count}"}`;');
  assert.deepEqual(touches.env, []);
});

test('a shell read is still a shell read', () => {
  const touches = touchesOf('cp "$HOME/x" "${NPM_CONFIG_CACHE}/y"');
  assert.ok(touches.env.includes('HOME'));
  assert.ok(touches.env.includes('NPM_CONFIG_CACHE'));
});
