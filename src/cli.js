'use strict';

const { audit } = require('./index');
const { renderText } = require('./report');
const { SEVERITY_ORDER, rank } = require('./patterns');
const pkg = require('../package.json');

const HELP = `install-audit ${pkg.version}

Every npm install runs other people's code. This shows what it runs, what it
touches, and what breaks if you set ignore-scripts=true. Reads node_modules and
package-lock.json. Runs nothing, calls nothing.

Usage
  install-audit [dir] [options]

  dir                  project directory (default: .)

Options
  --json               print the full result as JSON
  --all                also show scripts that never run, like prepare on a registry package
  --fail-on LEVEL      exit 1 if any install-time script reaches LEVEL:
                       critical, high, medium or low (default: none)
  --no-color           plain text, no ANSI codes
  -h, --help           this text
  -v, --version        version

Exit codes
  0  nothing at or above --fail-on
  1  a script at or above --fail-on was found
  2  could not read the project

Examples
  npx install-audit
  npx install-audit ../api --json | jq '.counts'
  npx install-audit --fail-on critical
`;

function parseArgs(argv) {
  const opts = {
    dir: process.cwd(),
    json: false,
    color: process.stdout.isTTY === true,
    all: false,
    failOn: 'none',
    help: false,
    version: false,
  };
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--no-color') opts.color = false;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--fail-on') {
      opts.failOn = argv[++i];
      if (!opts.failOn) throw new Error('--fail-on needs a level');
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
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
  if (!SEVERITY_ORDER.includes(opts.failOn)) {
    throw new Error(`--fail-on must be one of ${SEVERITY_ORDER.join(', ')}`);
  }
  return opts;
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

  let result;
  try {
    result = audit(opts.dir);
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

  if (opts.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    process.stdout.write(renderText(result, { color: opts.color, all: opts.all }));
  }

  if (opts.failOn !== 'none') {
    const hits = result.packages.filter(
      (entry) => entry.runsAtInstall && rank(entry.risk) >= rank(opts.failOn),
    );
    if (hits.length) {
      const names = hits.map((entry) => `${entry.name}@${entry.version} (${entry.risk})`).join(', ');
      process.stderr.write(
        `install-audit: ${hits.length} package(s) with a script at or above ${opts.failOn}: ${names}\n`,
      );
      return 1;
    }
  }

  return 0;
}

module.exports = { main };
