# npm-update-audit

**When a pull request bumps your npm dependencies, npm-update-audit shows what each updated package can now do that its previous version couldn't.**

No account, no API key, no token. It reads your `package-lock.json`, downloads the old and new version of every package that changed from the public npm registry, and compares them.

Here it is on two real releases of `nx`. The first is an ordinary update; the second is the version that carried the August 2025 "s1ngularity" attack, which npm has since removed:

```
$ npm-update-audit -v pkg nx 21.3.0 21.4.1
INFO  nx 21.3.0 → 21.4.1
      · postinstall script reworded but runs the same programs and files: "node ./bin/post-install" → "node ./bin/post-install || exit 0"
      · postinstall runs bin/post-install.js, whose content changed
      published 2025-08-22 19:16 UTC · publisher jameshenry

$ npm-update-audit pkg nx 21.4.1 21.5.0
FAIL  nx 21.4.1 → 21.5.0
      + nx@21.5.0 is not on the registry any more; npm removes versions it finds malicious, and authors can unpublish recent ones, so find out which before installing
```

In a repository you run it on a git range (`npm-update-audit main..HEAD`) and it does the same for every package your lockfile changes. For what it reports on the attack itself, see the reconstructions in `cmd/npm-update-audit/main_test.go`: an added `postinstall` that reads `NPM_TOKEN` is a FAIL, and so is a changed one.

## Why

The npm attacks of 2025 (Shai-Hulud, the nx `s1ngularity` release, the chalk and debug takeover) all shipped as a normal-looking patch or minor version. A version bump in a pull request tells a reviewer nothing about what changed inside the package. npm-update-audit answers one question for each bump: **what can this version do that the last one couldn't?**

Because it compares old against new, code a package has always had cancels out. A bundler that has always spawned processes doesn't get flagged for spawning processes. Only the change shows up.

## Install

```
go install github.com/rayanban-bit/npm-update-audit/cmd/npm-update-audit@latest
```

## Use

```
npm-update-audit                         # main..HEAD in the current repository
npm-update-audit origin/main..           # base branch against your working tree
npm-update-audit --old a.json --new b.json
npm-update-audit pkg nx 21.4.1 21.5.0    # two versions of one package
```

Useful flags: `--format md` (pull-request comment) or `--format json`, `--fail-on fail|warn|info|never` (default `fail`), `--min-age 72h`, `--lockfile path`, `-v` to list everything including OK packages.

Exit codes: `0` nothing reached `--fail-on`, `1` something did, `2` usage or run error.

### GitHub Action

```yaml
name: npm-update-audit
on: pull_request
permissions:
  contents: read
  pull-requests: write   # to post the comment; drop it and set comment: false to skip
jobs:
  npm-update-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: rayanban-bit/npm-update-audit@v0.1.0
        with:
          fail-on: fail   # fail | warn | info | never
```

The action posts one comment per pull request and updates it on each push. The report also goes to the job summary, so pull requests from forks (which get a read-only token) still see it.

## What it checks

For every package whose version changed, npm-update-audit compares the two published tarballs.

| Level | Finding |
|---|---|
| FAIL | An install script (`preinstall`, `install`, `postinstall`) was added, or its command changed (a switch between standard native-build tools such as `node-gyp` and `prebuild-install` is a WARN) |
| FAIL | The file an install script runs is new in this version |
| FAIL | The install script's own file reads credentials, makes network requests, runs processes or is obfuscated, in a version where the script was added or changed |
| FAIL | New code that touches credentials: credential files (`.npmrc`, SSH and cloud keys) near a home-directory lookup or file read, token variables (`NPM_TOKEN`, `GITHUB_TOKEN`, cloud secrets), a dump of the whole environment, or secret scanners |
| FAIL | New obfuscated code (large `_0x…` name tables or dense hex escapes) |
| FAIL | The version is no longer on the registry |
| FAIL | The lockfile's integrity hash doesn't match what the registry serves |
| WARN | Other new capabilities: running processes, network requests to literal URLs, `eval`/`new Function`, global hooks, native binaries |
| WARN | Provenance (npm's build attestation) was present on the old version and missing on the new one |
| WARN | The version was published less than `--min-age` ago (default 72 hours) |
| WARN | A newly added dependency has an install script, reads credentials or is obfuscated |
| INFO | Different publisher account, install script reworded but running the same programs, the install script's file changed, install script removed, package too large to scan in full |

Test files (`test/`, `__tests__/`, `*.test.js`, …) are ignored. Every finding names a file and line.

## How noisy is it?

npm-update-audit was run on 490 pairs of consecutive releases of 98 popular packages (details and raw results in [`study/`](study/)).

- On 150 release pairs it had never been tuned on, 4 failed CI. Three were noise (a bug and two routine switches between native-build tools) and are now fixed. The fourth, `@parcel/watcher` 2.5.0, really did add an install script that spawns a compiler.
- With the current rules, 1 of the 490 pairs fails CI and 3 get a warning.

That is a small sample of well-maintained packages, and the fixed rules haven't been measured on a fresh set yet, so treat these numbers as a first estimate.

## What it doesn't do

- **It is not a malware verdict.** It reports changes in what code can do, with evidence. A FAIL means "a person should read this before merging", not "this is malicious". A clean result doesn't mean a package is safe.
- It matches patterns in source text. Code built to evade pattern matching, or a malicious change that uses only capabilities the package already had, will get through.
- It only reads `package-lock.json` (v2 and v3) and `npm-shrinkwrap.json`. Yarn, pnpm and Bun lockfiles aren't supported yet.
- Git, file and link dependencies are skipped.
- It downloads every changed package, so a large update takes a while (TypeScript alone is about 9 MB to scan).

## Prior work

- [lockvet](https://github.com/matteo-sung/lockvet) reviews lockfile diffs across many ecosystems: known vulnerabilities, release age, licence changes, typosquats, newly added install scripts, dropped provenance, integrity changes and more. It is much broader than npm-update-audit. What it doesn't do, as far as its documentation says, is look inside the package code or flag an install script that was *changed* rather than added (the nx attack changed one). If you use lockvet, npm-update-audit is a complement, not a replacement.
- [Socket](https://socket.dev) does much deeper behaviour analysis of npm packages, with an account and an app installed on your repository.
- The [e18e](https://e18e.dev) project's tooling reports provenance and dependency changes.

npm-update-audit is for one question, answered without signing up for anything: what can this version do that the last one couldn't?

## Privacy

npm-update-audit sends nothing but package names and versions to the registry you point it at (`https://registry.npmjs.org` by default), with no credentials, even if you have an `.npmrc`. It has no telemetry.

## Tests

`go test ./...` runs the unit tests plus end-to-end scenarios against a fake registry: reconstructions of the tinycolor, nx and chalk attacks built from inert placeholder code, a benign update, a removed version, a young release and an integrity mismatch. No real malware is stored in this repository.

## License

MIT
