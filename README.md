# install-audit

**Turn install scripts off, for real.**

Every `npm install` runs other people's code on your machine. The advice is
always the same, "set `ignore-scripts=true`", and almost nobody follows it,
because it breaks some packages and no tool says which.

install-audit answers the whole question, not just the first half: which scripts
run, which packages actually need theirs, **the allowlist your package manager
reads**, and whether that allowlist is still true on your next commit. Offline.
No account, no service, no telemetry.

```console
$ npx github:Saferico/install-audit
```

![install-audit finding a credential harvest two requires behind a one-line postinstall, then printing the allowlist it writes](https://raw.githubusercontent.com/Saferico/install-audit/main/docs/demo.gif)

## The loop nobody else closes

Socket tells you what could run. pnpm and Yarn ask you to decide. npm has no
mechanism at all. Between "here is what could run" and "tell me what to allow"
is the work this tool does:

```console
$ install-audit                 # which scripts run, and which packages need theirs
$ install-audit --emit pnpm     # the allowBuilds block, decided and annotated
$ install-audit --fail-on-policy high   # is that policy still true?
$ install-audit --baseline .baseline.json --fail-on-new high   # did a PR change it?
```

pnpm 10 and later will not run a dependency's build script unless you allow it,
and `pnpm approve-builds` writes `set this to true or false` next to anything it
cannot decide. That placeholder is exactly the question install-audit answers,
from what is on disk rather than from the script text.

## What it does

1. **Finds every script that runs at install.** `preinstall`, `install`,
   `postinstall`, and `prepare` where npm actually runs it (git and local
   dependencies, the project itself), plus the `node-gyp rebuild` npm adds to a
   package that ships `binding.gyp` and no install script.
2. **Reads the code, not just the one line.** `node setup.mjs` is one line; the
   payload is usually one `require` away. It follows local requires up to three
   hops and twelve files, then reports `file:line` for what it finds.
3. **Names what the code reaches for.** Not "network", but
   `1 host: telemetry-sync.invalid; 1 env var: NPM_TOKEN; 1 path: ~/.npmrc`.
4. **Decides whether your build needs the script.** The verdict comes from what
   is on disk: the compiled addon that already shipped, the platform package
   that provides the binary, the `main` file that does not exist yet. `breaks`,
   `may break`, `safe to block`.
5. **Writes the policy.** `allowBuilds` for pnpm, `dependenciesMeta.built` for
   Yarn Berry, `.npmrc` plus the exact `npm rebuild` list for npm.
6. **Checks the policy.** `--fail-on-policy` reads your repo's own config and
   reports the package that needs a build step and is not allowed (broken right
   now, silently), or the one that is allowed and does not need it (exposure for
   nothing). `--baseline` + `--fail-on-new` does the same across a dependency
   update.
7. **Checks the lockfile against the tree.** Plain-HTTP tarballs, a registry
   host the rest of the tree does not use, missing integrity hashes, a package
   whose installed `package.json` has an install script the lockfile does not
   record, version and name drift.

Nothing is executed and nothing is fetched: it reads `node_modules`, the
lockfile and the project's own config files.

## Why this exists

2026 was the year the install hook became the attack surface.

- **Mini Shai-Hulud** hit 2,225 package versions. The malware ran from a
  `preinstall` hook that invoked a file called `setup.mjs`, and harvested npm,
  GitHub, cloud, Kubernetes, Vault and CI credentials before using the stolen npm
  tokens to publish more poisoned versions. ([Sonatype, 5 Aug 2026](https://www.sonatype.com/blog/mini-shai-hulud-npm-attack-more-than-2200-components-impacted))
- **ChainDrop** republished 1,557 malicious versions across 435 packages in a
  two-hour burst on 4 Aug 2026, starting from `keyv@6.0.0`. Same shape: an
  obfuscated loader wired into `preinstall`, a second stage downloaded with Bun,
  then credential theft aimed at developer machines and CI runners.
  ([Semgrep](https://semgrep.dev/blog/2026/its-not-npm-ver-yet-npm-worm-chaindrop-hits-400-packages-including-jaredwray-servicetitan-ornikar-qlik-and-nebulajs/),
  [StepSecurity](https://www.stepsecurity.io/blog/chaindrop-npm-worm), 4 Aug 2026)

Both execute during dependency resolution. The package never has to be imported
by your code. Merely installing the tree is enough, which is why "we don't use
that package directly" is not a defense.

## Real output

`demo/` is a real tree of published packages (`cd demo && npm install --ignore-scripts`
to recreate it). The top of a run:

```console
$ node bin/install-audit.js demo
install-audit 0.2.0
project    demo
lockfile   package-lock.json (v3)
scanned    77 packages, 19 with lifecycle scripts, 1 that runs at install

if you set ignore-scripts=true
  nothing breaks.
  1 is safe to block
  18 more have only a prepare script, which does not run from the registry

POLICY  npm, scripts on  (no config file)
  - no .npmrc, pnpm-workspace.yaml or .yarnrc.yml found, so every install-time script runs
  to turn them off: install-audit --emit pnpm (or yarn, or npm)

! 1 package with scripts worth reading even if you keep scripts on: esbuild@0.28.2

SAFE TO BLOCK (1)
  these run code at install, but nothing in the package needs the result

! esbuild@0.28.2  [network, files, environment variables, other programs]
    postinstall
    node install.js
    Fetches something over the network and writes it to disk. Spawns other programs.
    touches 1 host: registry.npmjs.org; 1 env var: ESBUILD_BINARY_PATH; 2 paths: /usr/bin/env, /usr/bin/esbuild
    safe to block: the binary it produces is already in the tree (@esbuild/linux-x64/bin/esbuild), so the script only rebuilds or verifies it
      node_modules/esbuild/install.js:188  npm install
      node_modules/esbuild/install.js:245  https://registry.npmjs.org/${pkg}/-/${pkg.replace(
      node_modules/esbuild/install.js:93  require("https")
      node_modules/esbuild/install.js:184  mkdirSync
```

`esbuild` runs `node install.js`, opens HTTPS, writes files and spawns npm. It is
still safe to block, because the binary it would fetch is already provided by
`@esbuild/linux-x64`, and the tool names that file instead of hand-waving. A grep
for `postinstall` gets this wrong in both directions.

Then the decision, written where pnpm reads it:

```console
$ node bin/install-audit.js demo --emit pnpm
# pnpm-workspace.yaml for install-audit 0.2.0
# true: the package needs its build step. false: it runs code you do not need.
allowBuilds:
  esbuild: false

# then: pnpm install
```

And a commit later, when someone allows it "just in case":

```console
$ node bin/install-audit.js demo --fail-on-policy low; echo "exit $?"
POLICY  pnpm, scripts off  (pnpm-workspace.yaml)
  - esbuild@0.28.2 is allowed to run a script it does not need

install-audit: 1 policy problem(s) at or above low: esbuild (allowed-but-safe)
exit 1
```

The recorded session behind the GIF, command for command, is in
[`docs/demo-output.txt`](docs/demo-output.txt).

## Install

```console
# run it straight from this repo, nothing to install
$ npx github:Saferico/install-audit

# or clone it
$ git clone https://github.com/Saferico/install-audit
$ node install-audit/bin/install-audit.js /path/to/project
```

Node 18 or newer. No dependencies. Not on npm yet: once it is, `npx install-audit`
and `npm install -g install-audit` work the same way.

## Usage

```console
install-audit 0.2.0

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
```

Exit codes: `0` nothing tripped a gate, `1` a gate tripped, `2` the project or
the baseline could not be read.

## In CI

```yaml
- uses: actions/checkout@v4
- run: npm ci --ignore-scripts
- run: npx github:Saferico/install-audit --fail-on critical --fail-on-integrity high --format sarif > install-audit.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: install-audit.sarif
```

For the update-review gate, commit a baseline once and diff against it on every
pull request:

```yaml
- run: npx github:Saferico/install-audit --baseline .install-audit-baseline.json --fail-on-new high
```

The baseline records only what runs at install, so it stays small and the diff
answers one question: which of the packages that now run code were not running
code before.

## How it compares

|  | install-audit | guarddog | Socket | npm audit / OSV / Dependabot | lockfile-lint | npq |
| --- | --- | --- | --- | --- | --- | --- |
| What runs in *your* installed tree | yes | per package | yes | no | no | warns only |
| What breaks if scripts are off | **yes** | no | no | no | no | no |
| Writes the allowlist the package manager reads | **yes** | no | no | no | no | no |
| Verifies the repo's policy is still in effect | **yes** | no | no | no | no | no |
| New install-time script in a dependency update | **yes, offline** | no | yes, server-side | no | no | no |
| Known malware and advisories | no, by design | partly | yes | yes | no | yes |
| Offline, no account, no telemetry | **yes** | partly | no | no | yes | no |

The full capability-by-capability research, with what each tool says about
itself and the sources, is in [`docs/COMPARISON.md`](docs/COMPARISON.md).

## What it does not do

- **No advisory data, no malware feed, no typosquat scoring.** Those need a
  network feed to stay current; a stale offline copy would be worse than none.
  npm audit, OSV, Dependabot, Socket and npq already do them well.
- **npm only, for now.** It walks `node_modules`, so it works under pnpm and
  Yarn `node-modules` installs; the lockfile checks read `package-lock.json` and
  `npm-shrinkwrap.json`.
- **Static analysis.** A `may break` verdict means the script could not be
  resolved either way, not that it is fine. Nothing here is a substitute for
  reading a script that reads your credentials.

## Tests

```console
$ npm test
# 119 tests, node --test, no dependencies
```

The fixtures are built to be read: `test/fixtures/app` has one package of each
kind the tool has to tell apart, `test/fixtures/chain` hides a credential
harvest two `require`s away from a one-line `postinstall`, and
`test/fixtures/integrity` is a lockfile with one of every tampering signal.

## Licence

MIT.
