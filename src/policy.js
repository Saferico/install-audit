'use strict';

const fs = require('fs');
const path = require('path');
const { readJson, readText, isFile } = require('./util');
const { rank } = require('./patterns');

// Every other tool tells you what a package could do. This answers the next
// question, which nothing offline answers today: is the script policy in this
// repo actually in effect? A package that needs its build step and is missing
// from the allowlist is broken right now, and npm/pnpm/yarn all fail quietly.

const FILES = {
  npmrc: '.npmrc',
  pnpm: 'pnpm-workspace.yaml',
  yarn: '.yarnrc.yml',
  manifest: 'package.json',
};

function parseAllowBuilds(text) {
  // pnpm: allowBuilds is a map, onlyBuiltDependencies is the older list form.
  const out = {};
  const lines = String(text).split('\n');
  let mode = null;
  for (const raw of lines) {
    const line = raw.replace(/\s+#.*$/, '');
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const top = /^([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (top) {
      mode = top[1] === 'allowBuilds' || top[1] === 'onlyBuiltDependencies' ? top[1] : null;
      continue;
    }
    if (!mode) continue;
    const entry = /^\s+(?:'([^']+)'|"([^"]+)"|([\w@./-]+)):\s*(true|false)\s*$/.exec(line);
    if (entry && mode === 'allowBuilds') {
      out[entry[1] || entry[2] || entry[3]] = entry[4] === 'true';
      continue;
    }
    const item = /^\s+-\s*(?:'([^']+)'|"([^"]+)"|([\w@./-]+))\s*$/.exec(line);
    if (item && mode === 'onlyBuiltDependencies') {
      out[item[1] || item[2] || item[3]] = true;
    }
  }
  return out;
}

function readPolicy(dir) {
  const root = path.resolve(dir);
  const configFiles = [];
  const policy = {
    root,
    manager: 'npm',
    scriptsOff: false,
    allowlist: {},
    allowlistFile: null,
    configFiles,
  };

  const npmrc = readText(path.join(root, FILES.npmrc));
  if (npmrc != null) {
    configFiles.push(FILES.npmrc);
    if (/^\s*ignore-scripts\s*=\s*true\s*$/im.test(npmrc)) {
      policy.scriptsOff = true;
      policy.manager = 'npm';
      policy.configFiles = configFiles;
    }
  }

  const pnpmFile = path.join(root, FILES.pnpm);
  if (isFile(pnpmFile)) {
    configFiles.push(FILES.pnpm);
    const text = readText(pnpmFile) || '';
    const allow = parseAllowBuilds(text);
    policy.manager = 'pnpm';
    // pnpm 10 and later do not run dependency build scripts unless allowed.
    policy.scriptsOff = true;
    policy.allowlist = allow;
    policy.allowlistFile = FILES.pnpm;
  }

  const yarnFile = path.join(root, FILES.yarn);
  const yarnLock = isFile(path.join(root, 'yarn.lock'));
  if (isFile(yarnFile) || yarnLock) {
    if (isFile(yarnFile)) configFiles.push(FILES.yarn);
    if (yarnLock) configFiles.push('yarn.lock');
    const text = isFile(yarnFile) ? readText(yarnFile) || '' : '';
    const disabled = /^\s*enableScripts\s*:\s*false\s*$/im.test(text);
    if (!policy.allowlistFile || policy.manager === 'npm') {
      policy.manager = 'yarn';
      // Yarn Berry defaults enableScripts to false.
      policy.scriptsOff = disabled || !/^\s*enableScripts\s*:\s*true\s*$/im.test(text);
    }
  }

  const manifest = readJson(path.join(root, FILES.manifest));
  const meta = (manifest && manifest.dependenciesMeta) || null;
  // dependenciesMeta is Yarn's allowlist. In a pnpm project it means nothing,
  // so it must not overwrite the allowBuilds decisions read above.
  if (meta && typeof meta === 'object' && policy.manager !== 'pnpm') {
    if (!configFiles.includes(FILES.manifest)) configFiles.push(FILES.manifest);
    for (const [name, entry] of Object.entries(meta)) {
      if (entry && typeof entry === 'object' && typeof entry.built === 'boolean') {
        policy.allowlist[name] = entry.built;
        if (!policy.allowlistFile) policy.allowlistFile = FILES.manifest;
      }
    }
    if (policy.manager === 'npm' && Object.keys(policy.allowlist).length) policy.manager = 'yarn';
  }

  policy.configFiles = [...new Set(configFiles)];
  return policy;
}

function allows(policy, name) {
  if (!Object.prototype.hasOwnProperty.call(policy.allowlist, name)) return undefined;
  return policy.allowlist[name];
}

const SEVERITY = {
  'blocked-but-needed': 'high',
  'needs-rebuild': 'high',
  'allowed-but-safe': 'low',
  'stale-allowlist-entry': 'low',
  'scripts-enabled': 'low',
  'no-policy': 'low',
};

const TITLE = {
  'blocked-but-needed': 'a package needs its build step and is not allowed to run one',
  'needs-rebuild': 'scripts are off, so this package needs a manual rebuild',
  'allowed-but-safe': 'allowed to run a build script it does not need',
  'stale-allowlist-entry': 'the allowlist names a package that is not installed',
  'scripts-enabled': 'install scripts are on for everything in this project',
  'no-policy': 'nothing in this project turns install scripts off',
};

function checkPolicy(policy, result) {
  const findings = [];
  const add = (rule, name, detail) => findings.push({ rule, severity: SEVERITY[rule], title: TITLE[rule], package: name, detail });

  const installed = new Set();
  const needsBuild = [];
  const safe = [];

  for (const pkg of result.packages) {
    if (pkg.isRoot || !pkg.runsAtInstall) continue;
    installed.add(pkg.name);
    if (pkg.ignoreScripts.verdict === 'breaks' || pkg.ignoreScripts.verdict === 'may-break') needsBuild.push(pkg);
    else if (pkg.ignoreScripts.verdict === 'safe') safe.push(pkg);
  }

  if (!policy.configFiles.length) {
    add(
      'no-policy',
      null,
      'no .npmrc, pnpm-workspace.yaml or .yarnrc.yml found, so every install-time script runs',
    );
  } else if (!policy.scriptsOff) {
    add('scripts-enabled', null, `${policy.configFiles.join(', ')} does not turn install scripts off`);
  }

  if (policy.scriptsOff) {
    if (policy.manager === 'npm') {
      for (const pkg of needsBuild) {
        add('needs-rebuild', pkg.name, `${pkg.name}@${pkg.version} ${pkg.ignoreScripts.verdict === 'breaks' ? 'breaks' : 'may break'} without its script; run npm rebuild ${pkg.name}`);
      }
    } else {
      for (const pkg of needsBuild) {
        if (allows(policy, pkg.name) === true) continue;
        add(
          'blocked-but-needed',
          pkg.name,
          `${pkg.name}@${pkg.version} needs its build step and is not in ${policy.allowlistFile || 'the allowlist'}, so it is blocked`,
        );
      }
    }
    for (const pkg of safe) {
      if (allows(policy, pkg.name) === true) {
        add('allowed-but-safe', pkg.name, `${pkg.name}@${pkg.version} is allowed to run a script it does not need`);
      }
    }
    for (const name of Object.keys(policy.allowlist)) {
      if (!installed.has(name)) add('stale-allowlist-entry', name, `${name} is in the allowlist but not installed`);
    }
  }

  findings.sort((a, b) => rank(b.severity) - rank(a.severity) || String(a.package).localeCompare(String(b.package)));

  const counts = { high: 0, low: 0, total: findings.length };
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;

  return {
    manager: policy.manager,
    scriptsOff: policy.scriptsOff,
    configFiles: policy.configFiles,
    allowlistFile: policy.allowlistFile,
    allowlist: policy.allowlist,
    findings,
    counts,
  };
}

module.exports = { readPolicy, checkPolicy, parseAllowBuilds, allows, FILES };
