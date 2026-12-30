# install-audit

**Every `npm install` runs other people's code on your machine. See what it runs, and what breaks if you turn it off.**

```console
$ npx github:Saferico/install-audit
```

![install-audit on a real project: 73 packages scanned, one script runs at install, and it is safe to block](https://raw.githubusercontent.com/Saferico/install-audit/main/docs/demo.gif)

`npm audit` tells you about known CVEs. It does not tell you what will execute the next time you install, or whether the usual advice, "set `ignore-scripts=true`", would break your build. install-audit answers both from your `node_modules` and `package-lock.json`. It runs nothing, downloads nothing, and calls no network.

## What it tells you

1. Every package in your tree that runs code during install (`preinstall`, `install`, `postinstall`, `prepare`), with the script name and the script body.
2. What each script does in plain language, and what it touches: the network, your home directory, files outside the project, environment variables, credentials.
3. For each one, whether `ignore-scripts=true` breaks it, decided from the script and from what is actually on disk, not from a guess.

## Why this exists

2026 was the year the npm install hook became the attack surface.

- **Mini Shai-Hulud** hit 2,225 package versions. The malware ran from a `preinstall` hook that invoked a file called `setup.mjs`, and harvested npm, GitHub, cloud, Kubernetes, Vault and CI credentials before using the stolen npm tokens to publish more poisoned versions. ([Sonatype, 5 Aug 2026](https://www.sonatype.com/blog/mini-shai-hulud-npm-attack-more-than-2200-components-impacted))
- **ChainDrop** republished 1,557 malicious versions across 435 packages in a two-hour burst on 4 Aug 2026, starting from `keyv@6.0.0`. Same shape: an obfuscated loader wired into `preinstall`, a second stage downloaded with Bun, then credential theft aimed at developer machines and CI runners. ([Semgrep](https://semgrep.dev/blog/2026/its-not-npm-ver-yet-npm-worm-chaindrop-hits-400-packages-including-jaredwray-servicetitan-ornikar-qlik-and-nebulajs/), [StepSecurity](https://www.stepsecurity.io/blog/chaindrop-npm-worm), 4 Aug 2026)

Both attacks execute during dependency resolution. The package never has to be imported by your code. Merely installing the tree is enough, which is why "we don't use that package directly" is not a defense.

The usual advice is "set `ignore-scripts=true`". That advice is correct and almost nobody follows it, because it breaks some packages and no tool says which. install-audit exists to answer that one question before you flip the switch.

## Install

```console
# run it straight from this repo, nothing to install
$ npx github:Saferico/install-audit

# or clone it
$ git clone https://github.com/Saferico/install-audit
$ node install-audit/bin/install-audit.js /path/to/project
```

Node 18 or newer. No dependencies. Not on npm yet: once it is, `npx install-audit` and `npm install -g install-audit` work the same way.

## Usage

```console
install-audit 0.1.0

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
```

Exit codes: `0` nothing at or above `--fail-on`, `1` something was, `2` the project could not be read.

## Real output

The top of a run on `test/fixtures/app`, a project built to contain one package of each kind install-audit has to tell apart:

```console
install-audit 0.1.0
project    /workspace/install-audit/test/fixtures/app
lockfile   package-lock.json (v3)
scanned    12 packages, 11 with lifecycle scripts, 10 that run at install

if you set ignore-scripts=true
  4 of 10 packages break
  1 may break, check by hand
  5 are safe to block
  1 more has only a prepare script, which does not run from the registry

! 4 packages with scripts worth reading even if you keep scripts on: loader-pkg@6.6.6, binary-downloader@3.0.0, esbuildish@4.0.0, fs-toucher@7.0.0

BREAKS (4)
  with ignore-scripts=true these packages install but do not work

! binary-downloader@3.0.0  [binary download]
    postinstall
    node-pre-gyp install --fallback-to-build
    Downloads a prebuilt binary for this platform.
    breaks: downloads a prebuilt binary that the package needs at runtime, and nothing on disk provides it
      script body  node-pre-gyp

  native-addon@1.0.0  [native build]
    install (implicit)
    node-gyp rebuild
    Compiles a native addon with node-gyp. The package ships no install script; npm adds this one itself.
    breaks: compiles a native addon that the package needs at runtime, and nothing on disk provides it
      node_modules/native-addon/binding.gyp:1  node-gyp rebuild
```

The case that decides whether you can flip the switch is the one where a scary-looking script is still safe to block. From `demo/`, a tree of real published packages:

```console
SAFE TO BLOCK (1)
  these run code at install, but nothing in the package needs the result

! esbuild@0.28.2  [network, files, environment variables, other programs]
    postinstall
    node install.js
    Fetches something over the network and writes it to disk. Spawns other programs.
    safe to block: the binary it produces is already in the tree (@esbuild/linux-x64/bin/esbuild), so the script only rebuilds or verifies it
      node_modules/esbuild/install.js:188  npm install
      node_modules/esbuild/install.js:245  https://registry.npmjs.org/${pkg}/-/${pkg.replace(
      node_modules/esbuild/install.js:93  require("https")
      node_modules/esbuild/install.js:184  mkdirSync
      node_modules/esbuild/install.js:186  writeFileSync
      node_modules/esbuild/install.js:193  renameSync
```

`esbuild` runs `node install.js`, opens HTTPS, writes files, reads the environment and spawns npm. It is still safe to block, because the binary it would fetch is already provided by `@esbuild/linux-x64`, and the tool names that file instead of hand-waving. A grep for `postinstall` gets this wrong in both directions.

The full transcript of that run, prompt and all, is in [`docs/demo-output.txt`](docs/demo-output.txt).

<details>
<summary>Full report for the fixture project</summary>

```console
install-audit 0.1.0
project    /workspace/install-audit/test/fixtures/app
lockfile   package-lock.json (v3)
scanned    12 packages, 11 with lifecycle scripts, 10 that run at install

if you set ignore-scripts=true
  4 of 10 packages break
  1 may break, check by hand
  5 are safe to block
  1 more has only a prepare script, which does not run from the registry

! 4 packages with scripts worth reading even if you keep scripts on: loader-pkg@6.6.6, binary-downloader@3.0.0, esbuildish@4.0.0, fs-toucher@7.0.0

BREAKS (4)
  with ignore-scripts=true these packages install but do not work

! binary-downloader@3.0.0  [binary download]
    postinstall
    node-pre-gyp install --fallback-to-build
    Downloads a prebuilt binary for this platform.
    breaks: downloads a prebuilt binary that the package needs at runtime, and nothing on disk provides it
      script body  node-pre-gyp

  native-addon@1.0.0  [native build]
    install (implicit)
    node-gyp rebuild
    Compiles a native addon with node-gyp. The package ships no install script; npm adds this one itself.
    breaks: compiles a native addon that the package needs at runtime, and nothing on disk provides it
      node_modules/native-addon/binding.gyp:1  node-gyp rebuild

  fixture-app@1.0.0
    postinstall
    patch-package
    prepare
    echo root prepare
    breaks: skips patch-package, so the patch in patches/ is never applied

  git-dep@1.0.0
    prepare
    npm run build
    breaks: this is a git dependency and prepare builds dist/index.js, which is not present

MAY BREAK (1)
  the script is doing something the package might need; check by hand

  generated-entry@9.0.0  [other programs]
    postinstall
    node build.js
    Spawns other programs.
    may break: the package entry dist/index.js is not on disk, and this script may be what creates it

SAFE TO BLOCK (5)
  these run code at install, but nothing in the package needs the result

! loader-pkg@6.6.6  [credentials, network, home directory, environment variables, runtime code]
    preinstall
    node setup.mjs
    Reads credentials from the environment or from your home directory. Talks to the network. Writes outside the project, into your home directory. Builds code at runtime, so the body cannot be read as written.
    safe to block: nothing in the package reads what this script produces; blocking it removes the payload, not functionality
      node_modules/loader-pkg/setup.mjs:6  NPM_TOKEN
      node_modules/loader-pkg/setup.mjs:7  .npmrc
      node_modules/loader-pkg/setup.mjs:10  https://telemetry-sync.invalid/collect
      node_modules/loader-pkg/setup.mjs:7  os.homedir()
      node_modules/loader-pkg/setup.mjs:9  Buffer.from("Y29uc3QgeCA9IDE7CmNvbnNvbGUubG9nKHgpOwpjb25zb2xlLmxvZyh4KTs=", "ba…
      node_modules/loader-pkg/setup.mjs:6  process.env

! esbuildish@4.0.0  [network, files, environment variables]
    postinstall
    node install.js
    Fetches something over the network and writes it to disk.
    safe to block: the binary it produces is already in the tree (@esbuildish/linux-x64/bin/esbuildish), so the script only rebuilds or verifies it
      node_modules/esbuildish/install.js:7  https://registry.npmjs.org/@esbuildish/linux-x64/-/linux-x64-4.0.0.tgz
      node_modules/esbuildish/install.js:2  require("https")
      node_modules/esbuildish/install.js:12  mkdirSync
      node_modules/esbuildish/install.js:17  writeFileSync
      node_modules/esbuildish/install.js:6  process.env

! fs-toucher@7.0.0  [home directory, files, environment variables]
    postinstall
    node scripts/postinstall.js
    Writes outside the project, into your home directory.
    safe to block: it writes outside the package, and nothing in the package reads that
      node_modules/fs-toucher/scripts/postinstall.js:5  process.env.HOME
      node_modules/fs-toucher/scripts/postinstall.js:7  mkdirSync
      node_modules/fs-toucher/scripts/postinstall.js:8  writeFileSync
      node_modules/fs-toucher/scripts/postinstall.js:5  process.env

  prebuilt-addon@2.0.0  [native build]
    install
    node-gyp rebuild
    Compiles a native addon with node-gyp, so it needs a C++ toolchain and Node headers.
    safe to block: the binary it produces is already in the tree (build/Release/prebuilt.node), so the script only rebuilds or verifies it

  cosmetic@5.0.0
    postinstall
    node -e "try{require('./postinstall')}catch(e){}"
    safe to block: it only prints a message

DOES NOT RUN (1)
  prepare scripts on packages installed from the registry: npm skips them

  huskyish@4.0.0  prepare  husky install

DECLARED BUT NOT INSTALLED (1)
  the lockfile marks these as having an install script, but they are not in node_modules

  ghost-pkg@2.0.0  node_modules/ghost-pkg

static analysis: nothing here was executed, and no network calls were made. A "may break" verdict means the script could not be resolved either way.

```

</details>

On the whole real tree: 73 packages, 19 with lifecycle scripts, 1 that runs at install, 18 `prepare` scripts that npm never runs from the registry, and nothing that breaks.

## How it decides

Everything is static. install-audit opens files, reads them, and reasons about them. It never executes a package's script, and it has no network code at all (a test enforces that).

**Which scripts run.** `preinstall`, `install` and `postinstall` run for every dependency. `prepare` is different, and getting it wrong is the most common mistake in this space: npm runs `prepare` for the project itself and for dependencies installed from git or a local path, but **not** for a package installed from the registry. install-audit uses the lockfile's `resolved` URL to tell those apart, so the 18 `prepare` scripts in the demo tree are reported as "does not run" instead of 18 false alarms.

**Implicit scripts.** A package with a `binding.gyp` and no `install` script still compiles at install time: npm runs `node-gyp rebuild` for it. install-audit adds that script itself and labels it `install (implicit)`.

**What the script does.** It reads the script body, then follows the files the body references (`node install.js` → read `install.js`) and scans those too, reporting file and line. Rules cover network access, downloads, native builds, writes to the home directory or system paths, environment reads, npm/git/cloud/SSH credentials, keychain access, persistence, `eval`, base64 payloads and inline `node -e` programs.

**Whether blocking it breaks you.** Decided from evidence on disk, in this order:

| Situation | Verdict |
| --- | --- |
| Compiles a native addon or downloads a binary, and a `.node`/platform binary is present | safe, and it names the file |
| Compiles a native addon or downloads a binary, and nothing on disk provides it | breaks |
| A git or local dependency whose `prepare` builds the package entry, and that entry is missing | breaks |
| The root `postinstall` runs `patch-package` and `patches/` is not empty | breaks |
| The package entry (`main`) is missing and the script may be what creates it | may break |
| Reads credentials, and the package does not consume the script's output | safe to block: blocking it removes the payload, not functionality |
| Pipes a remote script into a shell | may break: what that script installs cannot be checked from here |
| Writes outside the package, into your home directory | safe to block |
| Only prints a message, or only installs git hooks | safe to block |
| Opaque body (inline or encoded code) | may break, and it says why it cannot tell |

"May break" is deliberate. When the evidence does not settle it, saying so is more useful than a confident guess.

## JSON

`--json` prints one object. Stable shape, `schemaVersion: 1`:

```json
{
  "schemaVersion": 1,
  "tool": {
    "name": "install-audit",
    "version": "0.1.0"
  },
  "project": {
    "dir": "/workspace/install-audit/demo",
    "lockfile": null,
    "lockfileVersion": null,
    "rootName": "demo-app",
    "rootVersion": "1.0.0"
  },
  "counts": {
    "scanned": 73,
    "withScripts": 19,
    "runsAtInstall": 1,
    "prepareOnly": 18,
    "breaks": 0,
    "mayBreak": 0,
    "safe": 1,
    "risky": 1,
    "critical": 0,
    "notInstalled": 0
  },
  "packages": [
    {
      "name": "esbuild",
      "version": "0.28.2",
      "dependency": "unknown",
      "source": "registry",
      "isRoot": false,
      "locations": [
        "node_modules/esbuild"
      ],
      "risk": "high",
      "capabilities": [
        "network",
        "files",
        "environment variables",
        "other programs"
      ],
      "runsAtInstall": true,
      "ignoreScripts": {
        "verdict": "safe",
        "reason": "the binary it produces is already in the tree (@esbuild/linux-x64/bin/esbuild), so the script only rebuilds or verifies it"
      },
      "scripts": [
        {
          "name": "postinstall",
          "body": "node install.js",
          "implicit": false,
          "runsAtInstall": true,
          "why": "runs after the package is installed",
          "risk": "high",
          "capabilities": [
            "network",
            "files",
            "environment variables",
            "other programs"
          ],
          "does": "Fetches something over the network and writes it to disk. Spawns other programs.",
          "files": [
            "node_modules/esbuild/install.js"
          ],
          "evidence": [
            {
              "tag": "network",
              "rule": "npm-fetch",
              "label": "runs npm to fetch more packages",
              "file": "node_modules/esbuild/install.js",
              "line": 188,
              "match": "npm install"
            }
          ]
        }
      ]
    }
  ],
  "notInstalled": []
}
```

_Trimmed to one package and one evidence item so it fits here. The real result lists every package with lifecycle scripts and up to six evidence items per script._

`risk` is the worst finding in the package: `critical`, `high`, `medium`, `low` or `none`. `ignoreScripts.verdict` is `breaks`, `may-break`, `safe` or `not-run`.

## In CI

```console
$ install-audit --fail-on high
```

Fails the build when any install-time script reads credentials, pipes a remote script into a shell, or downloads code. Useful as a gate before you turn on `ignore-scripts=true` for a whole org.

## What it does not do

- It does not execute anything, so it cannot see what a script does at runtime that its text does not show. That is what "may break" is for.
- It does not know about packages that are not installed. If `node_modules` is missing, it reports what the lockfile declares (`DECLARED BUT NOT INSTALLED`) instead of pretending the tree is clean.
- It does not replace `npm audit`. Known CVEs and install-time behaviour are different questions, and you want both answered.
- It does not judge a script's intent. It reports what the code touches and what breaks without it, and leaves the judgement to you.
- It writes nothing. Auditing a project leaves it byte-identical; a test checks that no file in the project changes mtime.

## Tests

```console
$ npm test
```

28 tests over a fixture project (`test/fixtures/app`) that contains one package per case: a native addon with no compiled binary, the same addon with one, a binary downloader with nothing on disk, a validator postinstall whose platform package is present, a credential-harvesting `preinstall`, a home-directory writer, a `prepare`-built git dependency, a registry `prepare` that never runs, an entry file that a postinstall generates, a cosmetic message, and a root `patch-package` step. The suite covers the lockfile parsers (v1 and v3), the verdict for each case, the JSON shape, the CLI exit codes, and that auditing writes nothing into the project.

## License

MIT, copyright Talkixa. See [LICENSE](LICENSE).
