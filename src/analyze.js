'use strict';

const path = require('path');
const { isFile, readText, relPosix, isInside, stripComments, oneLine } = require('./util');
const { scanText, summarize, isBenignBody, rank, maxSeverity } = require('./patterns');
const { followRequires } = require('./reach');
const { touchesOf, mergeTouches } = require('./touches');

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];

// `prepare` is the one lifecycle script whose meaning depends on where the
// package came from: npm runs it for git and local-path dependencies and for the
// project itself, but never for a package pulled from the registry.
function runInfo(scriptName, pkgRec) {
  if (scriptName === 'prepare') {
    if (pkgRec.isRoot) {
      return { runsAtInstall: true, why: "npm install in the project root runs the project's own prepare" };
    }
    if (pkgRec.source === 'git') {
      return { runsAtInstall: true, why: 'prepare runs for dependencies installed from git' };
    }
    if (pkgRec.source === 'file' || pkgRec.source === 'link') {
      return { runsAtInstall: true, why: 'prepare runs for dependencies installed from a local path' };
    }
    return { runsAtInstall: false, why: 'npm does not run prepare for packages installed from the registry' };
  }
  if (scriptName === 'preinstall') return { runsAtInstall: true, why: 'runs before the package is installed' };
  if (scriptName === 'install') return { runsAtInstall: true, why: 'runs while the package is installed' };
  return { runsAtInstall: true, why: 'runs after the package is installed' };
}

function extractFileRefs(body) {
  const refs = new Set();
  const re = /(?:^|[\s"'=;&|(])((?:\.\/)?(?:[\w@.\-]+\/)*[\w.\-]+\.(?:js|mjs|cjs|ts|sh|bash|py|rb|ps1))/g;
  let match;
  while ((match = re.exec(body)) !== null) refs.add(match[1]);
  return [...refs];
}

// Scripts usually shell out to a file that ships with the package. Reading that
// file is the difference between "node install.js" and knowing what it does.
function scanReferencedFiles(body, pkgDir, pkgRel) {
  const findings = [];
  const files = [];
  const abs = [];
  const texts = [];
  for (const ref of extractFileRefs(body)) {
    const target = path.resolve(pkgDir, ref);
    if (!isInside(pkgDir, target) && target !== pkgDir) continue;
    if (!isFile(target)) continue;
    const raw = readText(target);
    if (raw == null) continue;
    const shown = `${pkgRel}/${relPosix(pkgDir, target)}`.replace(/^\.\//, '');
    files.push(shown);
    abs.push(target);
    const text = stripComments(raw, target);
    texts.push(text);
    for (const finding of scanText(text, { source: 'file', file: shown })) {
      findings.push(finding);
    }
  }
  return { findings, files, abs, text: texts.join('\n') };
}

// The file a script names is rarely the file that does the work. Follow its
// local requires, bounded, and scan what comes back.
function scanRequireChain(absFiles, pkgDir, pkgRel, already) {
  const findings = [];
  const chain = [];
  const texts = [];
  for (const reached of followRequires(absFiles, pkgDir, pkgRel)) {
    if (already.includes(reached.shown)) continue;
    const raw = readText(reached.file);
    if (raw == null) continue;
    chain.push(reached.shown);
    const text = stripComments(raw, reached.file);
    texts.push(text);
    for (const finding of scanText(text, { source: 'file', file: reached.shown })) {
      findings.push(finding);
    }
  }
  return { findings, chain, text: texts.join('\n') };
}

function analyzeBody(body, pkgDir, pkgRel) {
  if (isBenignBody(body)) {
    return {
      findings: [],
      tags: [],
      risk: 'none',
      files: [],
      chain: [],
      benign: true,
      text: body,
      searchText: body.toLowerCase(),
      touches: touchesOf(body),
    };
  }
  const cleaned = stripComments(body, 'script.sh');
  const own = scanText(cleaned, { source: 'script' });
  const referenced = scanReferencedFiles(body, pkgDir, pkgRel);
  const deeper = scanRequireChain(referenced.abs, pkgDir, pkgRel, referenced.files);
  const findings = own.concat(referenced.findings, deeper.findings);
  const { tags, risk } = summarize(findings);
  const allText = `${cleaned}\n${referenced.text}\n${deeper.text}`;
  const searchText = allText.toLowerCase().slice(0, 40000);
  return {
    findings,
    tags,
    risk,
    files: referenced.files,
    chain: deeper.chain,
    benign: false,
    text: cleaned,
    searchText,
    touches: touchesOf(allText),
  };
}

const CAPABILITY_WORDS = {
  'remote-code': 'remote code',
  network: 'network',
  download: 'binary download',
  'native-build': 'native build',
  filesystem: 'files',
  home: 'home directory',
  env: 'environment variables',
  credentials: 'credentials',
  persistence: 'persistence',
  'git-hooks': 'git hooks',
  opaque: 'runtime code',
  exec: 'other programs',
};

const CAPABILITY_ORDER = [
  'remote-code',
  'credentials',
  'persistence',
  'download',
  'native-build',
  'network',
  'home',
  'filesystem',
  'env',
  'exec',
  'opaque',
  'git-hooks',
];

function capabilitiesOf(tags) {
  return CAPABILITY_ORDER.filter((tag) => tags.includes(tag)).map((tag) => CAPABILITY_WORDS[tag]);
}

function describe(analysis) {
  const tags = new Set(analysis.tags);
  const parts = [];
  const builds = tags.has('native-build') || tags.has('download');

  if (tags.has('remote-code')) parts.push('Downloads a script from the network and runs it in a shell.');
  if (tags.has('credentials')) parts.push('Reads credentials from the environment or from your home directory.');
  if (tags.has('native-build')) parts.push('Compiles a native addon with node-gyp, so it needs a C++ toolchain and Node headers.');
  if (tags.has('download')) parts.push('Downloads a prebuilt binary for this platform.');
  if (tags.has('persistence')) parts.push('Installs something that runs again later, outside this project.');

  if (!builds) {
    if (tags.has('network') && tags.has('filesystem')) parts.push('Fetches something over the network and writes it to disk.');
    else if (tags.has('network')) parts.push('Talks to the network.');
    if (tags.has('home')) parts.push('Writes outside the project, into your home directory.');
    else if (tags.has('filesystem') && !tags.has('network')) parts.push('Writes files inside the package.');
  }

  if (tags.has('git-hooks')) parts.push('Installs git hooks.');
  if (tags.has('exec')) parts.push('Spawns other programs.');
  if (tags.has('opaque')) parts.push('Builds code at runtime, so the body cannot be read as written.');
  if (!parts.length) parts.push(analysis.benign ? 'Prints a message. Nothing else.' : 'Runs a shell command.');
  return parts.join(' ');
}

function analyzePackage(pkgRec) {
  const scripts = [];
  const declared = (pkgRec.pkg && pkgRec.pkg.scripts) || {};

  for (const name of LIFECYCLE) {
    const body = declared[name];
    if (typeof body !== 'string' || !body.trim()) continue;
    const run = runInfo(name, pkgRec);
    const analysis = analyzeBody(body, pkgRec.dir, pkgRec.rel);
    scripts.push({
      name,
      body: oneLine(body, 300),
      rawBody: body,
      implicit: false,
      runsAtInstall: run.runsAtInstall,
      why: run.why,
      findings: analysis.findings,
      tags: analysis.tags,
      capabilities: capabilitiesOf(analysis.tags),
      risk: analysis.risk,
      files: analysis.files,
      chain: analysis.chain,
      touches: analysis.touches,
      description: describe(analysis),
      benign: analysis.benign,
      searchText: analysis.searchText,
    });
  }

  // npm runs `node-gyp rebuild` as the default install script for any package
  // that ships a binding.gyp and defines no install/preinstall script.
  const hasInstall = scripts.some((s) => s.name === 'install' || s.name === 'preinstall');
  const hasGyp = isFile(path.join(pkgRec.dir, 'binding.gyp')) || pkgRec.pkg.gypfile === true;
  if (!hasInstall && hasGyp) {
    const binding = isFile(path.join(pkgRec.dir, 'binding.gyp')) ? `${pkgRec.rel}/binding.gyp` : `${pkgRec.rel}/package.json (gypfile)`;
    scripts.push({
      name: 'install',
      body: 'node-gyp rebuild',
      rawBody: 'node-gyp rebuild',
      implicit: true,
      runsAtInstall: true,
      why: 'npm runs node-gyp rebuild by default when a package has binding.gyp and no install script',
      findings: [
        {
          rule: 'implicit-node-gyp',
          tag: 'native-build',
          severity: 'medium',
          label: 'compiles a native addon with node-gyp',
          match: 'node-gyp rebuild',
          line: 1,
          source: 'implicit',
          file: binding,
        },
      ],
      tags: ['native-build'],
      capabilities: ['native build'],
      risk: 'medium',
      files: [binding],
      chain: [],
      touches: { hosts: [], env: [], paths: [] },
      description: 'Compiles a native addon with node-gyp. The package ships no install script; npm adds this one itself.',
      benign: false,
    });
  }

  const risk = maxSeverity(scripts.map((s) => s.risk));
  const tags = [...new Set(scripts.flatMap((s) => s.tags))];
  const runsAtInstall = scripts.filter((s) => s.runsAtInstall);

  return {
    scripts,
    tags,
    risk,
    runsAtInstallCount: runsAtInstall.length,
    hasInstallTimeCode: runsAtInstall.length > 0,
    capabilities: capabilitiesOf(tags),
    touches: mergeTouches(scripts.map((s) => s.touches)),
    isRisky: rank(risk) >= rank('high'),
  };
}

module.exports = { analyzePackage };
