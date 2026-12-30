'use strict';

const path = require('path');
const { listDir, isFile, isDir, statSafe, relPosix } = require('./util');

// Anything a package needs at runtime that only a build step can produce shows
// up as one of these: a compiled addon, a downloaded platform binary, a bundle.
function looksBinary(file) {
  const name = path.basename(file);
  if (/\.(node|so|dylib|dll|exe|wasm)$/i.test(name)) return true;
  const stat = statSafe(file);
  if (!stat || !stat.isFile() || stat.size < 50 * 1024) return false;
  if ((stat.mode & 0o111) !== 0) return true;
  // A git checkout, a zip or an npm tarball can drop the executable bit, so
  // the bit is a hint and not the test: a large file shipped in bin,
  // prebuilds or vendor is the binary either way.
  return /(^|\/)(bin|prebuilds|vendor)(\/|$)/.test(file.split(path.sep).join('/'));
}

function findBinaries(dir, limit = 5) {
  const out = [];
  const walk = (current, depth) => {
    if (depth > 3 || out.length >= limit) return;
    for (const entry of listDir(current)) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
        continue;
      }
      if (looksBinary(full)) {
        out.push(relPosix(dir, full));
        if (out.length >= limit) return;
      }
    }
  };
  walk(dir, 0);
  return out;
}

function nodeModulesDirOf(dir) {
  let current = dir;
  while (current !== path.dirname(current)) {
    if (path.basename(current) === 'node_modules') return current;
    current = path.dirname(current);
  }
  return null;
}

// esbuild, sharp, rollup and friends ship their binary as a separate
// platform-specific optional dependency. If that package is installed, the
// postinstall is a validator, not a download.
function findPlatformPackages(pkgRec) {
  const optional = (pkgRec.pkg && pkgRec.pkg.optionalDependencies) || {};
  const nodeModules = nodeModulesDirOf(pkgRec.dir);
  if (!nodeModules) return [];
  const out = [];
  for (const name of Object.keys(optional)) {
    if (!/(linux|darwin|win32|android|freebsd|openbsd|sunos|musl|x64|arm64|armv7|ia32|ppc64|s390x|riscv64|loong64)/.test(name)) {
      continue;
    }
    const dir = path.join(nodeModules, name);
    if (!isDir(dir)) continue;
    const binaries = findBinaries(dir, 2);
    out.push({ name, binary: binaries[0] || null });
  }
  return out;
}

function mainMissing(pkgRec) {
  const main = pkgRec.pkg && pkgRec.pkg.main;
  if (!main) return null;
  const target = path.join(pkgRec.dir, main);
  if (isFile(target) || isDir(target)) return null;
  return main;
}

function patchFileCount(pkgRec) {
  const patchesDir = path.join(pkgRec.dir, 'patches');
  if (!isDir(patchesDir)) return 0;
  return listDir(patchesDir).filter((e) => e.isFile() && e.name.endsWith('.patch')).length;
}

function inspectPackage(pkgRec, analysis) {
  const binaries = findBinaries(pkgRec.dir);
  const platformPackages = findPlatformPackages(pkgRec);
  const missingMain = mainMissing(pkgRec);
  const patches = pkgRec.isRoot ? patchFileCount(pkgRec) : 0;

  const bodies = analysis.scripts.map((s) => s.rawBody).join('\n');
  const lower = analysis.scripts.map((s) => s.searchText || '').join('\n');
  const downloadsBinary =
    analysis.tags.includes('download') ||
    (analysis.tags.includes('network') && /binary|prebuild|\.node\b|\.tgz|platform/.test(lower));

  return { binaries, platformPackages, missingMain, patches, downloadsBinary, bodies };
}

const BUILD_TOOL = /\b(tsc|npm run build|npm run (?:compile|prepare)|rollup|webpack|esbuild|babel|vite|tsup|swc|make|gyp)\b/;

function verdictFor(pkgRec, analysis, checks) {
  const running = analysis.scripts.filter((s) => s.runsAtInstall);

  if (!running.length) {
    const prepare = analysis.scripts.find((s) => s.name === 'prepare');
    return {
      verdict: 'not-run',
      reason: prepare
        ? 'prepare does not run for a package installed from the registry'
        : 'no install-time script',
    };
  }

  if (pkgRec.isRoot && checks.patches > 0 && /patch-package/.test(checks.bodies)) {
    return {
      verdict: 'breaks',
      reason:
        checks.patches === 1
          ? 'skips patch-package, so the patch in patches/ is never applied'
          : `skips patch-package, so the ${checks.patches} patches in patches/ are never applied`,
    };
  }

  const needsBinary = analysis.tags.includes('native-build') || checks.downloadsBinary;
  if (needsBinary) {
    const platform = checks.platformPackages.find((pkg) => pkg.binary);
    const provided = platform ? `${platform.name}/${platform.binary}` : checks.binaries[0];
    if (provided) {
      return {
        verdict: 'safe',
        reason: `the binary it produces is already in the tree (${provided}), so the script only rebuilds or verifies it`,
      };
    }
    const what = [];
    if (analysis.tags.includes('native-build')) what.push('compiles a native addon');
    if (checks.downloadsBinary) what.push('downloads a prebuilt binary');
    return {
      verdict: 'breaks',
      reason: `${what.join(' and ')} that the package needs at runtime, and nothing on disk provides it`,
    };
  }

  const prepareScript = running.find((s) => s.name === 'prepare');
  const fromSource = pkgRec.source === 'git' || pkgRec.source === 'file' || pkgRec.source === 'link';
  if (prepareScript && fromSource && BUILD_TOOL.test(prepareScript.rawBody)) {
    if (checks.missingMain) {
      return {
        verdict: 'breaks',
        reason: `this is a ${pkgRec.source} dependency and prepare builds ${checks.missingMain}, which is not present`,
      };
    }
    return {
      verdict: 'may-break',
      reason: 'prepare is the build step for this dependency; the published files may be enough, but check',
    };
  }

  if (checks.missingMain) {
    return {
      verdict: 'may-break',
      reason: `the package entry ${checks.missingMain} is not on disk, and this script may be what creates it`,
    };
  }

  if (analysis.tags.includes('credentials')) {
    return {
      verdict: 'safe',
      reason: 'nothing in the package reads what this script produces; blocking it removes the payload, not functionality',
    };
  }

  // A remote script is unknown code: it might be installing something the
  // package needs, so this is not a "safe" call to make from the outside.
  if (analysis.tags.includes('remote-code')) {
    return {
      verdict: 'may-break',
      reason: 'pipes a remote script into a shell, so what it installs cannot be checked here',
    };
  }

  if (analysis.tags.some((tag) => ['home', 'persistence'].includes(tag))) {
    return {
      verdict: 'safe',
      reason: 'it writes outside the package, and nothing in the package reads that',
    };
  }

  if (analysis.risk === 'none' || (analysis.risk === 'low' && !analysis.tags.includes('opaque'))) {
    return {
      verdict: 'safe',
      reason: analysis.risk === 'none' ? 'it only prints a message' : 'it only installs git hooks or reads the environment',
    };
  }

  if (analysis.tags.includes('opaque')) {
    return {
      verdict: 'may-break',
      reason: 'the script body is opaque (inline or encoded code), so what it produces cannot be checked',
    };
  }

  return {
    verdict: 'may-break',
    reason: 'it writes inside the package, and nothing on disk proves the runtime needs that output',
  };
}

module.exports = { inspectPackage, verdictFor };
