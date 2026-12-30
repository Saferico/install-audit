'use strict';

// The report says "keep this one, block that one". This turns that into the
// file each package manager actually reads, because the next question after
// "which scripts are safe to block" is always "so what do I write down".
//
// npm has no per-package allowlist, so for npm the answer is the .npmrc line
// plus the exact rebuild list. pnpm (allowBuilds) and Yarn Berry
// (dependenciesMeta.built with enableScripts: false) both do have one.

function buildAllowlist(result) {
  const keep = [];
  const review = [];
  const block = [];

  for (const pkg of result.packages) {
    if (pkg.isRoot || !pkg.runsAtInstall) continue;
    if (pkg.ignoreScripts.verdict === 'breaks') keep.push(pkg);
    else if (pkg.ignoreScripts.verdict === 'may-break') review.push(pkg);
    else if (pkg.ignoreScripts.verdict === 'safe') block.push(pkg);
  }

  const byName = (a, b) => a.name.localeCompare(b.name);
  keep.sort(byName);
  review.sort(byName);
  block.sort(byName);

  const root = result.packages.find((pkg) => pkg.isRoot && pkg.runsAtInstall);
  const rootScripts =
    root && root.ignoreScripts.verdict === 'breaks'
      ? root.scripts.filter((script) => script.runsAtInstall).map((script) => script.name)
      : [];

  const allowBuilds = {};
  const dependenciesMeta = {};
  for (const pkg of keep) {
    allowBuilds[pkg.name] = true;
    dependenciesMeta[pkg.name] = { built: true };
  }
  for (const pkg of review) {
    allowBuilds[pkg.name] = true;
    dependenciesMeta[pkg.name] = { built: true };
  }
  for (const pkg of block) {
    allowBuilds[pkg.name] = false;
    dependenciesMeta[pkg.name] = { built: false };
  }

  return {
    pnpm: { allowBuilds },
    yarn: { dependenciesMeta },
    npm: {
      ignoreScripts: true,
      rebuild: keep.map((pkg) => pkg.name),
      run: rootScripts,
    },
    counts: { keep: keep.length, review: review.length, block: block.length },
  };
}

function header(version, what) {
  return [
    `# ${what} for install-audit ${version}`,
    '# true: the package needs its build step. false: it runs code you do not need.',
  ];
}

function renderPnpm(allowlist, version) {
  const lines = [...header(version, 'pnpm-workspace.yaml')];
  const names = Object.keys(allowlist.pnpm.allowBuilds);
  if (!names.length) {
    lines.push('# nothing to decide: no dependency runs an install-time script');
    return lines.join('\n') + '\n';
  }
  lines.push('allowBuilds:');
  for (const name of names) lines.push(`  ${name}: ${allowlist.pnpm.allowBuilds[name]}`);
  lines.push('');
  lines.push('# then: pnpm install');
  return lines.join('\n') + '\n';
}

function renderYarn(allowlist, version) {
  const lines = [...header(version, 'package.json fragment')];
  lines.push('# .yarnrc.yml: enableScripts: false');
  lines.push('"dependenciesMeta": {');
  const names = Object.keys(allowlist.yarn.dependenciesMeta);
  names.forEach((name, index) => {
    const comma = index === names.length - 1 ? '' : ',';
    lines.push(`  ${JSON.stringify(name)}: { "built": ${allowlist.yarn.dependenciesMeta[name].built} }${comma}`);
  });
  lines.push('}');
  return lines.join('\n') + '\n';
}

function renderNpm(allowlist, version) {
  const lines = [...header(version, '.npmrc')];
  lines.push('ignore-scripts=true');
  lines.push('');
  if (allowlist.npm.rebuild.length) {
    lines.push('# npm has no per-package allowlist, so run the build steps by hand:');
    lines.push(`npm rebuild ${allowlist.npm.rebuild.join(' ')}`);
    lines.push('');
  }
  if (allowlist.npm.run.length) {
    lines.push("# the project's own install scripts do not run either:");
    for (const name of allowlist.npm.run) lines.push(`npm run ${name}`);
    lines.push('');
  }
  if (!allowlist.npm.rebuild.length && !allowlist.npm.run.length) {
    lines.push('# nothing needs a build step after this');
  }
  return lines.join('\n') + '\n';
}

function render(allowlist, version, which = 'all') {
  if (which === 'pnpm') return renderPnpm(allowlist, version);
  if (which === 'yarn') return renderYarn(allowlist, version);
  if (which === 'npm') return renderNpm(allowlist, version);
  return [renderPnpm(allowlist, version), renderYarn(allowlist, version), renderNpm(allowlist, version)].join('\n');
}

module.exports = { buildAllowlist, render };
