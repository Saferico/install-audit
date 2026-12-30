# What else is out there, and what install-audit does about it

This is the research behind 0.2.0. Every entry was read from the project's own
README or documentation on 30-31 December 2026, not from a listicle. The links
are at the bottom.

## The tools

| Tool | What it actually does, per its own docs |
| --- | --- |
| **npm audit** | Sends your dependency tree to the registry and gets known advisories back. `npm audit signatures` verifies registry signatures and provenance attestations. Both need the network. Neither says anything about lifecycle scripts. |
| **Dependabot** | Alerts on advisories in the GitHub Advisory Database, plus optional reachability analysis for JS/TS. Opens update PRs. No install-script analysis. |
| **Renovate** | Opens dependency update PRs on a schedule. No security analysis of its own. |
| **OSV-Scanner** | Frontend to OSV.dev: vulnerabilities, licence checks, container scanning, guided remediation, offline mode against a downloaded database, SARIF out. Its `fix` command warns that it may trigger package-manager scripts. It does not inspect them. |
| **guarddog** (DataDog) | The closest in spirit. Downloads a package and runs Semgrep rules over its **source**, plus metadata heuristics: `npm-install-script`, `npm-serialize-environment`, `npm-exec-base64`, `npm-obfuscation`, `npm-exfiltrate-sensitive-data`, `shady-links`, typosquatting, bundled binaries, direct-URL dependencies. SARIF and JSON out. Needs the network to fetch the package and a Python/Semgrep toolchain to run. |
| **Socket** | Server-side analysis with the richest taxonomy: 70 supply-chain alerts including install scripts, network access, shell access, filesystem access, `usesEval`, obfuscated code, telemetry, manifest confusion, native code, typosquats, known malware. `socket npm install` (Firewall) blocks installs. Requires an account, a token, and their API. |
| **lockfile-lint** | Validates lockfile entries against policy: allowed hosts, https only, integrity presence. Offline, no account. Answers "was the lockfile tampered with", not "what will run". |
| **npq** | Pre-install gate: package age, publisher history, download counts, README/licence presence, pre/post-install scripts, typosquatting, provenance and signature checks. All of it needs registry metadata, so it is online by construction. |
| **Snyk CLI** | Open source vulnerabilities, code, container, IaC, secrets. No lifecycle-script analysis. |
| **pnpm / Yarn** | pnpm 10+ does not run dependency build scripts unless allowed; `pnpm approve-builds` records decisions in `allowBuilds` in `pnpm-workspace.yaml`, and writes the placeholder `set this to true or false` for anything undecided. Yarn Berry defaults `enableScripts` to false and takes per-package `dependenciesMeta.built`. Both ask **you** to make the call; neither analyses the package to help. |

## Gap by gap

`Yes` = it is the tool's job. `Part` = it does something adjacent. `-` = absent.

| Capability | install-audit 0.2 | guarddog | Socket | npm audit / OSV / Dependabot | lockfile-lint | npq | pnpm / Yarn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Enumerates the lifecycle scripts in *your installed tree* | Yes | Part (per downloaded package) | Yes | - | - | Part (warns a script exists) | - |
| Says what breaks if you set `ignore-scripts=true` | **Yes** | - | - | - | - | - | - |
| Writes the allowlist your package manager reads | **Yes** | - | - | - | - | - | Part (`approve-builds` asks you) |
| Checks whether the policy in the repo is actually in effect | **Yes** | - | - | - | - | - | - |
| Fails when a dependency update adds a new install-time script | **Yes, offline** | - | Part (PR comments, server-side) | - | - | - | - |
| Reads the code the script actually runs, not just the one line | Part (bounded require chain) | Yes (whole source) | Yes | - | - | - | - |
| Capability tagging: network, shell, fs, env, credentials, obfuscation | Part (regex, fewer tags) | Yes (Semgrep) | Yes (70 alerts) | - | - | - | - |
| Names the hosts / variables / paths a script reaches for | **Yes** | - | Part (in the UI) | - | - | - | - |
| Lockfile integrity: hosts, http, missing hashes | - | - | Part (alerts) | - | Yes | - | - |
| Lockfile vs installed tree: manifest confusion, version and name drift | **Yes** | - | Part (manifest confusion, server-side) | - | - | - | - |
| Known malware and advisories | - (by design) | Part | Yes | Yes | - | Yes | - |
| Typosquats, maintainer age, download counts | - (by design) | Yes | Yes | - | - | Yes | - |
| Opens dependency update PRs | - | - | - | Dependabot, Renovate | - | - | - |
| SARIF for code scanning | Yes | Yes | - | OSV | - | - | - |
| Works offline, no account, no telemetry | **Yes** | Part (needs the package archive) | - | - | Yes | - | Yes |
| Multi-ecosystem | - (npm only) | Yes | Yes | Yes | Part | - | - |

## The angle

Most of the table above is catch-up: they have capability tags, I have some
tags; they have SARIF, I have SARIF. That is the floor, not the reason to use
this tool.

The one column nobody else fills is the middle of it. Every tool on the list
stops at **"here is what could run"**. The package managers stop at **"tell me
what to allow"**. Between those two sentences is the work nobody automated:
deciding which of these scripts your build actually needs, writing that decision
into the file the package manager reads, and then noticing when the decision
goes stale.

install-audit 0.2 is built around that loop:

1. **Which scripts run, and what each one does.** The tree, the script bodies,
   the files they name, the requires behind those files, and the hosts,
   variables and paths they reach for.
2. **Which of them your build actually needs.** The `ignore-scripts` verdict,
   decided from what is on disk (the compiled addon, the platform package, the
   missing entry point), not from the script text.
3. **The policy file.** `allowBuilds` for pnpm, `dependenciesMeta.built` for
   Yarn, `.npmrc` plus the exact `npm rebuild` list for npm. Emitted, ready to
   paste, with the reasons in comments.
4. **The check that it is still true.** `--fail-on-policy` reads the repo's own
   config and reports the package that needs a build step and is not allowed
   (broken right now), or the one that is allowed and does not need it
   (exposure for nothing). `--baseline` + `--fail-on-new` catches the same drift
   across a dependency update.

Step 4 is the part with no equivalent anywhere: it treats the package manager's
allowlist as something to be verified, not just written.

## What I deliberately did not build

- **Advisory data and known-malware lists.** npm audit, OSV, Dependabot and
  Socket already do this, they need a network feed to stay current, and a stale
  offline copy would be worse than none.
- **Typosquat scoring.** It needs a popularity list, which goes stale offline.
  Shipping a frozen list of "popular package names" would produce confident
  nonsense within a year.
- **Metadata heuristics** (maintainer age, download counts, unclaimed email
  domains). All registry reads. npq and Socket do them well.
- **pnpm/yarn lockfile parsing.** The scan walks the installed tree, so it works
  under all three package managers today; parsing three lockfile formats to add
  the integrity checks is worth doing, but it is not what makes this tool
  different.

## Sources

- guarddog README: https://github.com/DataDog/guarddog
- OSV-Scanner README: https://github.com/google/osv-scanner
- npm audit docs: https://docs.npmjs.com/cli/v11/commands/npm-audit
- Dependabot alerts: https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts
- Renovate docs: https://docs.renovatebot.com/
- Socket CLI: https://github.com/SocketDev/socket-cli
- Socket alert taxonomy: https://docs.socket.dev/docs/supply-chain-risk
- Socket `socket package` output (capabilities, alerts): https://docs.socket.dev/docs/socket-package
- lockfile-lint: https://github.com/lirantal/lockfile-lint
- npq: https://github.com/lirantal/npq
- Snyk CLI: https://github.com/snyk/cli
- pnpm settings (`allowBuilds`): https://pnpm.io/settings
- pnpm `approve-builds`: https://pnpm.io/cli/approve-builds
- Yarn `.yarnrc.yml` (`enableScripts`): https://yarnpkg.com/configuration/yarnrc
- Yarn manifest (`dependenciesMeta.built`): https://yarnpkg.com/configuration/manifest
