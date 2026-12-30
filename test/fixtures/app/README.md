# fixture project

This tree is built on purpose: one package per answer install-audit has to give.
Do not "fix" it, and do not install anything into it. The packages are fake, the
lockfile is hand-written, and the files under `node_modules/` are the input the
tests assert against.

| package | what it is there to prove |
| --- | --- |
| `native-addon` | `binding.gyp` with no install script: npm adds `node-gyp rebuild`, and nothing compiled is on disk, so blocking scripts breaks it |
| `prebuilt-addon` | the same build script, but the compiled `.node` ships with the package, so blocking scripts is safe |
| `binary-downloader` | downloads a binary and nothing provides it: breaks |
| `esbuildish` | a validator postinstall whose binary comes from a platform package: safe |
| `loader-pkg` | the 2026 worm shape: `preinstall` runs `setup.mjs`, which reads `NPM_TOKEN` and `~/.npmrc` and posts them out |
| `fs-toucher` | writes into `~/.config`: outside the project, and nothing reads it |
| `generated-entry` | postinstall may generate the missing `main` entry: may break |
| `git-dep` | git dependency whose `prepare` builds the missing entry: breaks |
| `huskyish` | `prepare` on a registry package: never runs |
| `cosmetic` | a postinstall that only prints a message |
| `ghost-pkg` | in the lockfile with `hasInstallScript`, not installed: reported, not guessed |
