# False-alarm study

How often does npm-update-audit flag an ordinary release of a popular package?

## Method

- `pairs.py` takes the last five consecutive stable releases (x.y.z, no prereleases) of each package and prints each pair.
- `run.sh` runs `npm-update-audit --min-age 0 --format json pkg <name> <old> <new>` on every pair. `--min-age 0` turns off the "published recently" warning, which says nothing about the code.
- `summarize.py` turns the JSON reports into a CSV and totals.

Two sets, run on 2026-12-15 against registry.npmjs.org:

- **Tuning set** (`packages.txt`, 68 widely used packages, 340 pairs). The rules were adjusted after looking at these results.
- **Held-out set** (`holdout-packages.txt`, 30 other packages, 150 pairs, weighted towards packages with native builds and install scripts). Run once with the rules as they stood after tuning.

## Results

| | Pairs | FAIL | WARN | INFO | OK |
|---|---|---|---|---|---|
| Tuning set, first run (`results-first-pass.csv`) | 340 | 2 | 1 | 37 | 300 |
| Tuning set, after fixes (`results-tuned.csv`) | 340 | 0 | 1 | 33 | 306 |
| Held-out set, first run (`results-holdout.csv`) | 150 | 4 | 0 | 14 | 132 |

What the FAILs were:

- vitest 5.0.5 listed `.npmrc` in a deny list of files the dev server must not serve. Fixed: a credential file name now only counts near a home-directory lookup or a file read.
- firebase 13.2.0 bundles the `debug` package, which reads `Object.keys(process.env)` to find its own settings. Fixed: that pattern was dropped; dumping the whole environment with `JSON.stringify(process.env)` still counts.
- better-sqlite3 13.0.2 dropped its explicit `node-gyp rebuild` install script, so npm runs the same command implicitly. This was a bug and is fixed.
- sqlite3 5.1.7 and bcrypt 6.0.0 switched from one standard native-build tool to another (`node-pre-gyp` to `prebuild-install` or `node-gyp-build`). Changed to WARN when both the old and new script run nothing but standard native-build tools.
- @parcel/watcher 2.5.0 added an install script that runs `node scripts/build-from-source.js`, which spawns a compiler. That is exactly what the FAIL rule is for, and it stays a FAIL: a person should look before merging, even though this one is benign.

The one WARN in the tuning set is real: prisma 7.10.0 was published by a person's account without provenance, while 7.9.1 came from GitHub Actions with provenance.

## Limits

- The held-out first run is the honest number: 3 of 150 pairs (2%) failed CI for no good reason, and all three are now fixed. Fixed rules have not yet been measured on a third, untouched set.
- 98 popular, well-maintained packages are not a random sample of npm. Smaller packages may be noisier or quieter.
- No real attack is in either set: the malicious versions were removed from the registry, so npm-update-audit reports them as missing. Detection is tested only against the reconstructions in `cmd/npm-update-audit/main_test.go`.
