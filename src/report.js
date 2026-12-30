'use strict';

const path = require('path');
const { rank } = require('./patterns');
const { formatCount } = require('./util');
const { summarizeTouches } = require('./touches');

function makeColor(enabled) {
  const wrap = (code) => (text) => (enabled ? `\u001b[${code}m${text}\u001b[0m` : String(text));
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    yellow: wrap('33'),
    green: wrap('32'),
    cyan: wrap('36'),
  };
}

// Print the project the way the user typed it: `demo`, not /home/me/src/demo.
function displayDir(dir) {
  const rel = path.relative(process.cwd(), dir);
  if (!rel) return '.';
  if (!rel.startsWith('..') && !path.isAbsolute(rel)) return rel.split(path.sep).join('/');
  return dir;
}

function plural(n, one, many) {
  return n === 1 ? one : many || `${one}s`;
}

function labelFor(entry) {
  const caps = entry.capabilities.length ? `  [${entry.capabilities.join(', ')}]` : '';
  return `${entry.name}@${entry.version}${caps}`;
}

function evidenceLines(script, color) {
  const lines = [];
  for (const item of script.evidence) {
    const where = item.file ? `${item.file}${item.line ? `:${item.line}` : ''}` : 'script body';
    const what = item.match ? `  ${item.match}` : '';
    lines.push(color.dim(`      ${where}${what}`));
  }
  return lines;
}

const VERDICT_TEXT = {
  breaks: 'breaks',
  'may-break': 'may break',
  safe: 'safe to block',
  'not-run': 'does not run',
};

function verdictColor(verdict, color) {
  if (verdict === 'breaks') return color.red;
  if (verdict === 'may-break') return color.yellow;
  if (verdict === 'safe') return color.green;
  return color.dim;
}

function renderEntry(entry, color, opts) {
  const lines = [];
  const marker = rank(entry.risk) >= rank('high') ? color.red('!') : ' ';
  lines.push(`${marker} ${color.bold(labelFor(entry))}`);

  const paint = verdictColor(entry.ignoreScripts.verdict, color);
  const verdictWord = VERDICT_TEXT[entry.ignoreScripts.verdict] || entry.ignoreScripts.verdict;

  const shown = entry.scripts.filter((script) => script.runsAtInstall || opts.all);
  for (const script of shown) {
    const tag = script.implicit ? `${script.name} (implicit)` : script.name;
    const skipped = script.runsAtInstall ? '' : color.dim('  - does not run for a registry install');
    lines.push(`    ${color.cyan(tag)}${skipped}`);
    lines.push(`    ${script.body}`);
    if (opts.all || rank(entry.risk) >= rank('medium')) lines.push(`    ${script.does}`);
    const touches = summarizeTouches(script.touches);
    if (touches && (opts.all || rank(entry.risk) >= rank('medium'))) {
      lines.push(color.dim(`    touches ${touches}`));
    }
    if (script.chain && script.chain.length) {
      lines.push(color.dim(`    also reads ${script.chain.join(', ')}`));
    }
  }

  lines.push(`    ${paint(verdictWord)}: ${entry.ignoreScripts.reason}`);

  if (rank(entry.risk) >= rank('high') || entry.ignoreScripts.verdict === 'breaks') {
    for (const script of shown) {
      for (const line of evidenceLines(script, color)) lines.push(line);
    }
  }
  return lines;
}

function renderDiff(diff, color) {
  const out = [];
  const { counts } = diff;
  out.push(color.bold('SINCE THE BASELINE'));
  out.push(
    color.dim(
      `  ${counts.added} new, ${counts.changed} changed, ${counts.removed} gone, ` +
        `${counts.integrityAdded} new lockfile issue(s)`,
    ),
  );
  out.push('');

  if (!counts.added && !counts.changed && !counts.integrityAdded && !counts.removed) {
    out.push(color.green('  nothing that runs at install changed.'));
    out.push('');
    return out;
  }

  for (const entry of diff.added) {
    const marker = rank(entry.risk) >= rank('medium') ? color.red('!') : color.dim('+');
    out.push(`  ${marker} new      ${labelFor(entry)}`);
    for (const script of entry.scripts) out.push(`      ${script.name}  ${script.body}`);
    out.push(`      ${verdictColor(entry.verdict, color)(VERDICT_TEXT[entry.verdict] || entry.verdict)}`);
  }
  for (const entry of diff.changed) {
    const marker = rank(entry.risk) >= rank('medium') ? color.red('!') : color.dim('~');
    out.push(`  ${marker} changed  ${labelFor(entry)}  ${color.dim(entry.changes.join('; '))}`);
    for (const script of entry.scripts) out.push(`      ${script.name}  ${script.body}`);
  }
  for (const entry of diff.removed) {
    out.push(`  ${color.dim('-')} gone     ${color.dim(`${entry.name}@${entry.version}`)}`);
  }
  for (const issue of diff.integrityAdded) {
    out.push(`  ${color.red('!')} lockfile ${issue.package}  ${issue.rule} (${issue.severity})`);
  }
  out.push('');
  return out;
}

function renderIntegrity(result, color) {
  const out = [];
  const groups = result.integrity ? result.integrity.groups : [];
  if (!groups.length) return out;

  out.push(color.bold(`LOCKFILE (${result.integrity.counts.total})`));
  out.push(color.dim('  checks that need nothing but the lockfile and the installed tree'));
  out.push('');
  for (const group of groups) {
    const paint = group.severity === 'critical' || group.severity === 'high' ? color.red : color.yellow;
    const names = group.packages.join(', ');
    const more = group.count > group.packages.length ? ` and ${group.count - group.packages.length} more` : '';
    out.push(`  ${paint(group.severity)}  ${group.title}`);
    out.push(color.dim(`      ${names}${more}`));
    if (group.examples.length) {
      out.push(color.dim(`      ${group.examples[0].detail}`));
    }
  }
  out.push('');
  return out;
}

function renderPolicy(result, color) {
  const out = [];
  const policy = result.policy;
  if (!policy) return out;

  const state = policy.scriptsOff ? 'scripts off' : 'scripts on';
  const where = policy.configFiles.length ? policy.configFiles.join(', ') : 'no config file';
  out.push(color.bold(`POLICY  ${policy.manager}, ${state}`) + color.dim(`  (${where})`));

  if (!policy.findings.length) {
    out.push(color.green('  the allowlist matches what needs a build step'));
    out.push('');
    return out;
  }

  const shown = policy.findings.slice(0, 12);
  for (const finding of shown) {
    const paint = finding.severity === 'high' ? color.red : color.yellow;
    const marker = finding.severity === 'high' ? '!' : '-';
    out.push(`  ${paint(marker)} ${finding.detail}`);
  }
  if (policy.findings.length > shown.length) {
    out.push(color.dim(`  and ${policy.findings.length - shown.length} more`));
  }
  if (!policy.scriptsOff) {
    out.push(color.dim('  to turn them off: install-audit --emit pnpm (or yarn, or npm)'));
  } else if (policy.counts.high) {
    out.push(color.dim('  to fix the allowlist: install-audit --emit pnpm (or yarn, or npm)'));
  }
  out.push('');
  return out;
}

function renderText(result, opts = {}) {
  const color = makeColor(opts.color !== false);
  const out = [];
  const { counts, project } = result;

  out.push(`${color.bold(`install-audit ${result.tool.version}`)}`);
  out.push(`project    ${displayDir(project.dir)}`);
  out.push(
    `lockfile   ${
      project.lockfile
        ? `${project.lockfile} (v${project.lockfileVersion})`
        : 'none, so this is a node_modules scan only'
    }`,
  );
  out.push(
    `scanned    ${formatCount(counts.scanned)} ${plural(counts.scanned, 'package')}, ` +
      `${counts.withScripts} with lifecycle scripts, ` +
      `${counts.runsAtInstall} that ${counts.runsAtInstall === 1 ? 'runs' : 'run'} at install`,
  );
  if (counts.integrity) {
    out.push(`lockfile   ${counts.integrity} issue${counts.integrity === 1 ? '' : 's'} (see LOCKFILE below)`);
  }
  out.push('');

  if (result.diff) out.push(...renderDiff(result.diff, color));

  if (counts.withScripts === 0) {
    out.push(color.green('Nothing runs at install time. Setting ignore-scripts=true changes nothing here.'));
    out.push(...renderPolicy(result, color));
    out.push(...renderIntegrity(result, color));
    return out.join('\n') + '\n';
  }

  out.push(color.bold('if you set ignore-scripts=true'));
  if (counts.breaks === 0) {
    out.push(color.green('  nothing breaks.'));
  } else {
    out.push(
      color.red(
        `  ${counts.breaks} of ${counts.runsAtInstall} ${plural(counts.breaks, 'package')} ${counts.breaks === 1 ? 'breaks' : 'break'}`,
      ),
    );
  }
  if (counts.mayBreak) {
    out.push(color.yellow(`  ${counts.mayBreak} may break, check by hand`));
  }
  out.push(color.green(`  ${counts.safe} ${counts.safe === 1 ? 'is' : 'are'} safe to block`));
  if (counts.prepareOnly) {
    out.push(
      color.dim(
        `  ${counts.prepareOnly} more ${counts.prepareOnly === 1 ? 'has' : 'have'} only a prepare script, which does not run from the registry`,
      ),
    );
  }
  out.push('');

  out.push(...renderPolicy(result, color));

  if (counts.risky) {
    const names = result.packages
      .filter((p) => rank(p.risk) >= rank('high'))
      .map((p) => `${p.name}@${p.version}`);
    out.push(
      `${color.red('!')} ${counts.risky} ${plural(counts.risky, 'package')} with scripts worth reading even if you keep scripts on: ${names.join(', ')}`,
    );
    out.push('');
  }

  out.push(...renderIntegrity(result, color));

  const section = (title, note, predicate) => {
    const items = result.packages.filter(predicate);
    if (!items.length) return;
    out.push(color.bold(`${title} (${items.length})`));
    if (note) out.push(color.dim(`  ${note}`));
    out.push('');
    for (const entry of items) {
      for (const line of renderEntry(entry, color, opts)) out.push(line);
      out.push('');
    }
  };

  section(
    'BREAKS',
    'with ignore-scripts=true these packages install but do not work',
    (p) => p.ignoreScripts.verdict === 'breaks',
  );
  section('MAY BREAK', 'the script is doing something the package might need; check by hand', (p) => p.ignoreScripts.verdict === 'may-break');
  section('SAFE TO BLOCK', 'these run code at install, but nothing in the package needs the result', (p) => p.ignoreScripts.verdict === 'safe');
  const notRun = result.packages.filter((p) => p.ignoreScripts.verdict === 'not-run');
  if (notRun.length) {
    out.push(color.bold(`DOES NOT RUN (${notRun.length})`));
    out.push(color.dim('  prepare scripts on packages installed from the registry: npm skips them'));
    out.push('');
    for (const entry of notRun) {
      for (const script of entry.scripts) {
        out.push(`  ${entry.name}@${entry.version}  ${color.cyan(script.name)}  ${script.body}`);
      }
    }
    out.push('');
  }

  if (result.notInstalled.length) {
    out.push(color.bold(`DECLARED BUT NOT INSTALLED (${result.notInstalled.length})`));
    out.push(color.dim('  the lockfile marks these as having an install script, but they are not in node_modules'));
    out.push('');
    for (const item of result.notInstalled) {
      out.push(`  ${item.name}@${item.version}  ${color.dim(item.rel)}`);
    }
    out.push('');
  }

  const hosts = new Set();
  for (const entry of result.packages) {
    for (const script of entry.scripts) {
      if (!script.runsAtInstall) continue;
      for (const host of script.touches ? script.touches.hosts : []) hosts.add(host);
    }
  }
  if (hosts.size) {
    out.push(color.bold(`HOSTS AT INSTALL (${hosts.size})`));
    out.push(color.dim('  every host an install-time script can reach, from string literals'));
    out.push('');
    for (const host of [...hosts].sort()) out.push(`  ${host}`);
    out.push('');
  }

  if (result.allowlist && result.allowlist.counts.keep + result.allowlist.counts.block > 0) {
    out.push(
      color.dim('to keep scripts off and the build working: install-audit --emit pnpm (or yarn, or npm)'),
    );
  }
  out.push(
    color.dim(
      'static analysis: nothing here was executed, and no network calls were made. ' +
        'A "may break" verdict means the script could not be resolved either way.',
    ),
  );

  return out.join('\n') + '\n';
}

module.exports = { renderText };
