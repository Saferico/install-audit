'use strict';

const { audit } = require('./index');
const { renderText } = require('./report');
const { render: renderAllowlist } = require('./allowlist');
const { snapshot, newAtOrAbove } = require('./baseline');
const { toSarif } = require('./sarif');
const { SEVERITY_ORDER, rank } = require('./patterns');
const pkg = require('../package.json');

const fs = require('fs');
const path = require('path');

const HELP = `install-audit ${pkg.version}

Every npm install runs other people's code. This shows what it runs, what it
touches, and what breaks if you set ignore-scripts=true. Reads node_modules and
package-lock.json. Runs nothing, calls nothing.

Usage
  install-audit [dir] [options]

  dir                    project directory (default: .)

Output
  --json                 print the full result as JSON
  --format FORMAT        text, json or sarif (default: text)
  --emit WHICH           print the allowlist your package manager reads:
                         pnpm, yarn, npm or all
  --all                  also show scripts that never run, like prepare on a registry package
  --no-color             plain text, no ANSI codes

Gates
  --fail-on LEVEL        exit 1 if any install-time script reaches LEVEL
  --fail-on-integrity LEVEL
                         exit 1 if a lockfile check reaches LEVEL
  --baseline FILE        compare against a saved snapshot
  --save-baseline FILE   write a snapshot for later --baseline runs
  --fail-on-policy LEVEL exit 1 if the repo's own script policy is wrong at LEVEL
  --fail-on-new LEVEL    exit 1 if something at LEVEL is new since --baseline

  LEVEL is one of: critical, high, medium, low, none

Other
  -h, --help             this text
  -v, --version          version

Exit codes
  0  nothing tripped a gate
  1  a gate tripped
  2  could not read the project, or the baseline

Examples
  npx install-audit
  npx install-audit --emit pnpm >> pnpm-workspace.yaml
  npx install-audit --fail-on critical
  npx install-audit --save-baseline .install-audit-baseline.json
  npx install-audit --baseline .install-audit-baseline.json --fail-on-new medium
  npx install-audit --format sarif > install-audit.sarif
`;

function parseArgs(argv) {
  const opts = {
    dir: process.cwd(),
    json: false,
    format: null,
    color: process.stdout.isTTY === true,
    all: false,
    failOn: 'none',
    failOnIntegrity: 'none',
    failOnNew: 'none',
    failOnPolicy: 'none',
    emit: null,
    baseline: null,
    saveBaseline: null,
    help: false,
    version: false,
  };
  const positional = [];

  const levelOf = (value, flag) => {
    if (!value) throw new Error(`${flag} needs a level`);
    if (!SEVERITY_ORDER.includes(value)) throw new Error(`${flag} must be one of ${SEVERITY_ORDER.join(', ')}`);
    return value;
  };
  const takeValue = (arg, flag, index) => {
    const inline = arg.startsWith(`${flag}=`);
    if (inline) return { value: arg.slice(flag.length + 1), next: index };
    return { value: argv[index + 1], next: index + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--no-color') opts.color = false;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--format' || arg.startsWith('--format=')) {
      const { value, next } = takeValue(arg, '--format', i);
      if (!value) throw new Error('--format needs text, json or sarif');
      if (!['text', 'json', 'sarif'].includes(value)) throw new Error('--format must be text, json or sarif');
      opts.format = value;
      i = next;
    } else if (arg === '--emit' || arg.startsWith('--emit=')) {
      const { value, next } = takeValue(arg, '--emit', i);
      if (!value) throw new Error('--emit needs pnpm, yarn, npm or all');
      if (!['pnpm', 'yarn', 'npm', 'all'].includes(value)) throw new Error('--emit must be pnpm, yarn, npm or all');
      opts.emit = value;
      i = next;
    } else if (arg === '--baseline' || arg.startsWith('--baseline=')) {
      const { value, next } = takeValue(arg, '--baseline', i);
      if (!value) throw new Error('--baseline needs a file');
      opts.baseline = value;
      i = next;
    } else if (arg === '--save-baseline' || arg.startsWith('--save-baseline=')) {
      const { value, next } = takeValue(arg, '--save-baseline', i);
      if (!value) throw new Error('--save-baseline needs a file');
      opts.saveBaseline = value;
      i = next;
    } else if (arg === '--fail-on' || arg.startsWith('--fail-on=')) {
      const { value, next } = takeValue(arg, '--fail-on', i);
      opts.failOn = levelOf(value, '--fail-on');
      i = next;
    } else if (arg === '--fail-on-integrity' || arg.startsWith('--fail-on-integrity=')) {
      const { value, next } = takeValue(arg, '--fail-on-integrity', i);
      opts.failOnIntegrity = levelOf(value, '--fail-on-integrity');
      i = next;
    } else if (arg === '--fail-on-policy' || arg.startsWith('--fail-on-policy=')) {
      const { value, next } = takeValue(arg, '--fail-on-policy', i);
      opts.failOnPolicy = levelOf(value, '--fail-on-policy');
      i = next;
    } else if (arg === '--fail-on-new' || arg.startsWith('--fail-on-new=')) {
      const { value, next } = takeValue(arg, '--fail-on-new', i);
      opts.failOnNew = levelOf(value, '--fail-on-new');
      i = next;
    } else if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    } else if (arg.startsWith('-')) {
      throw new Error(`unknown option ${arg}`);
    } else {
      positional.push(arg);
    }
  }

  if (positional.length > 1) throw new Error(`expected one directory, got ${positional.length}`);
  if (positional.length === 1) opts.dir = positional[0];
  if (opts.json) opts.format = 'json';
  if (!opts.format) opts.format = 'text';
  if (opts.failOnNew !== 'none' && !opts.baseline) throw new Error('--fail-on-new needs --baseline');
  return opts;
}

function readBaseline(file) {
  const raw = fs.readFileSync(file, 'utf8');
  const data = JSON.parse(raw);
  if (!data || !Array.isArray(data.packages)) {
    const err = new Error(`${file} is not an install-audit baseline`);
    err.code = 'EBADBASELINE';
    throw err;
  }
  return data;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`install-audit: ${err.message}\n\n${HELP}`);
    return 2;
  }

  if (opts.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (opts.version) {
    process.stdout.write(`${pkg.version}\n`);
    return 0;
  }

  let baseline = null;
  if (opts.baseline) {
    try {
      baseline = readBaseline(opts.baseline);
    } catch (err) {
      process.stderr.write(`install-audit: could not read baseline ${opts.baseline}: ${err.message}\n`);
      return 2;
    }
  }

  let result;
  try {
    result = audit(opts.dir, baseline ? { baseline } : {});
  } catch (err) {
    if (err.code === 'ENOPROJECT') {
      process.stderr.write(
        `install-audit: ${err.message}\n` +
          'install dependencies first, or point it at the project directory.\n',
      );
      return 2;
    }
    process.stderr.write(`install-audit: ${err.message}\n`);
    return 2;
  }

  if (opts.saveBaseline) {
    try {
      const target = path.resolve(opts.saveBaseline);
      fs.writeFileSync(target, JSON.stringify(snapshot(result), null, 2) + '\n');
      process.stderr.write(`install-audit: baseline written to ${opts.saveBaseline}\n`);
    } catch (err) {
      process.stderr.write(`install-audit: could not write baseline: ${err.message}\n`);
      return 2;
    }
  }

  if (opts.emit) {
    process.stdout.write(renderAllowlist(result.allowlist, pkg.version, opts.emit));
    return 0;
  }

  if (opts.format === 'json') {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else if (opts.format === 'sarif') {
    process.stdout.write(JSON.stringify(toSarif(result, { all: opts.all }), null, 2) + '\n');
  } else {
    process.stdout.write(renderText(result, { color: opts.color, all: opts.all }));
  }

  let failed = false;

  if (opts.failOn !== 'none') {
    const hits = result.packages.filter(
      (entry) => entry.runsAtInstall && rank(entry.risk) >= rank(opts.failOn),
    );
    if (hits.length) {
      failed = true;
      const names = hits.map((entry) => `${entry.name}@${entry.version} (${entry.risk})`).join(', ');
      process.stderr.write(
        `install-audit: ${hits.length} package(s) with a script at or above ${opts.failOn}: ${names}\n`,
      );
    }
  }

  if (opts.failOnIntegrity !== 'none') {
    const hits = result.integrity.issues.filter((issue) => rank(issue.severity) >= rank(opts.failOnIntegrity));
    if (hits.length) {
      failed = true;
      const names = [...new Set(hits.map((issue) => issue.rule))].join(', ');
      process.stderr.write(
        `install-audit: ${hits.length} lockfile issue(s) at or above ${opts.failOnIntegrity}: ${names}\n`,
      );
    }
  }

  if (opts.failOnPolicy !== 'none') {
    const hits = result.policy.findings.filter((finding) => rank(finding.severity) >= rank(opts.failOnPolicy));
    if (hits.length) {
      failed = true;
      const names = hits.map((hit) => (hit.package ? `${hit.package} (${hit.rule})` : hit.rule)).join(', ');
      process.stderr.write(
        `install-audit: ${hits.length} policy problem(s) at or above ${opts.failOnPolicy}: ${names}\n`,
      );
    }
  }

  if (opts.failOnNew !== 'none' && result.diff) {
    const hits = newAtOrAbove(result.diff, opts.failOnNew);
    if (hits.length) {
      failed = true;
      const names = hits
        .map((hit) => (hit.name ? `${hit.name}@${hit.version} (${hit.risk})` : `${hit.package} (${hit.rule})`))
        .join(', ');
      process.stderr.write(
        `install-audit: ${hits.length} new item(s) at or above ${opts.failOnNew} since the baseline: ${names}\n`,
      );
    }
  }

  return failed ? 1 : 0;
}

module.exports = { main, parseArgs };
