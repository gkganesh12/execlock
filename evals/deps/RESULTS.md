# Dependency advisories: execlock and osv-scanner

[`corpus/`](corpus) has one lockfile per format execlock reads (package-lock.json,
pnpm-lock.yaml v9, yarn.lock v1 and Berry, bun.lock, Cargo.lock, uv.lock,
poetry.lock, requirements.txt, go.mod with go.sum, Gemfile.lock, composer.lock):
29 real public packages, most at versions with published advisories, some without.
[`run.sh`](run.sh) checks the folder with `execlock deps --json` and with
osv-scanner, and [`compare.py`](compare.py) lists, per package, the advisory IDs
each tool reports.

Run on 2026-12-18 with execlock 0.5.0 (pre-release build) and osv-scanner 2.8.0
(official release binary, checksum verified), both online against api.osv.dev.

## Result

The same 22 packages with advisories, and the same 319 advisory IDs, package by
package. No lockfile was skipped by either tool.

| Package | execlock | osv-scanner | Only execlock | Only osv-scanner |
|---|---:|---:|---|---|
| crates.io `smallvec@1.6.0` | 2 | 2 |  |  |
| crates.io `time@0.1.43` | 2 | 2 |  |  |
| go `github.com/gin-gonic/gin@1.6.0` | 5 | 5 |  |  |
| go `golang.org/x/text@0.3.0` | 8 | 8 |  |  |
| npm `axios@0.21.0` | 25 | 25 |  |  |
| npm `express@4.17.1` | 2 | 2 |  |  |
| npm `follow-redirects@1.13.0` | 5 | 5 |  |  |
| npm `jsonwebtoken@8.5.1` | 3 | 3 |  |  |
| npm `lodash@4.17.20` | 4 | 4 |  |  |
| npm `minimist@1.2.0` | 2 | 2 |  |  |
| npm `node-fetch@2.6.0` | 2 | 2 |  |  |
| npm `tar@6.1.0` | 31 | 31 |  |  |
| npm `ws@7.4.5` | 4 | 4 |  |  |
| packagist `guzzlehttp/guzzle@6.5.0` | 14 | 14 |  |  |
| pypi `django@3.2` | 72 | 72 |  |  |
| pypi `flask@0.12.2` | 8 | 8 |  |  |
| pypi `jinja2@2.10` | 12 | 12 |  |  |
| pypi `pyyaml@5.3` | 4 | 4 |  |  |
| pypi `requests@2.19` | 10 | 10 |  |  |
| pypi `urllib3@1.26.4` | 22 | 22 |  |  |
| rubygems `nokogiri@1.10.0` | 43 | 43 |  |  |
| rubygems `rack@2.2.3` | 39 | 39 |  |  |
Two differences in how the tools read the files, neither changing a result:

- For Go, osv-scanner reads `go.mod` and execlock reads `go.sum`. Here both list
  the same two modules.
- osv-scanner prints the PyPI version `2.10` as `2.10.0`; `compare.py` treats
  the two as one version (PEP 440 says they are equal).

On execlock's own `Cargo.lock` (177 crates) both report no advisories.

The corpus is small and written by execlock's author. It shows that execlock's
parsers and version matching agree with osv-scanner's on common lockfiles; it
does not show they agree on every lockfile in the wild. osv-scanner reads more
formats (for example `pom.xml`, `gradle.lockfile`, `packages.lock.json`,
`pubspec.lock`, `mix.lock` and container images); execlock reads the eleven
above and the packages that agent configs run at an exact version.
