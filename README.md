# dependency-vuln-reporter

[![CI](https://github.com/DaveyD347/dependency-vuln-reporter/actions/workflows/ci.yml/badge.svg)](https://github.com/DaveyD347/dependency-vuln-reporter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

`depvuln` reads the lockfiles in a project (npm, Python and Go), checks every resolved package
against the [OSV.dev](https://osv.dev) vulnerability database, and writes a single-file HTML report
that tells you **what is vulnerable, how it got into your tree, and which version fixes it**.
It also writes JSON, Markdown and SARIF (for GitHub code scanning), and can gate CI on a severity.

It is plain Python 3.11+ with no third-party dependencies, so it runs anywhere `python` does.

![Sample HTML report](docs/screenshot.png)

*The report above comes from scanning [`examples/demo-app`](examples/demo-app), a small polyglot
app pinned to old versions on purpose. Open [`docs/sample-report.html`](docs/sample-report.html)
locally to click through it, or read the [Markdown version](docs/sample-report.md).*

## Features

- **Lockfile parsers for three ecosystems**, written from scratch:
  - npm: `package-lock.json` / `npm-shrinkwrap.json` (lockfile v1, v2, v3), `yarn.lock` (classic and Berry), `pnpm-lock.yaml` (v5 to v9)
  - Python: `requirements*.txt` (including `-r` includes, hashes, markers and pip-compile `# via` annotations), `poetry.lock`, `uv.lock`, `Pipfile.lock`
  - Go: `go.mod` (with `replace` directives and the Go toolchain itself as `stdlib`), with `go.sum` as a fallback
- **Direct vs. transitive and dev vs. prod** for every package, plus up to three example
  dependency chains (`express@4.17.1 → body-parser@1.19.0 → qs@6.7.0`) so you know which
  top-level dependency to bump.
- **One finding per vulnerability, not per database.** OSV often holds the same issue as a GHSA,
  a PYSEC and a GO record. `depvuln` merges them through their aliases and keeps the best-rated one.
- **Severity you can sort by.** CVSS v3.x base scores are computed from the vector in the record
  (own implementation of the FIRST v3.1 formula); otherwise the advisory's own rating is used.
  Published malicious packages (`MAL-*`) are always critical.
- **"Fix first" upgrade plan**: per vulnerable package, the lowest version that fixes every
  advisory against it, or a clear "no fix published" when there isn't one.
- **Offline mode** for air-gapped CI or locked-down networks: download OSV's public data exports
  once and match versions locally, with real SemVer and PEP 440 ordering.
- **Self-contained HTML**: no external scripts, fonts or images, light and dark themes, filters
  by severity, ecosystem, dev dependencies and free text. All advisory text is HTML-escaped and
  only `http(s)` links are rendered, because advisory content is third-party input.
- **Ignore file with reasons and expiry dates**, so accepted risks are documented and come back
  when the exception runs out.

## Install

```bash
pip install git+https://github.com/DaveyD347/dependency-vuln-reporter
# or, from a clone
pip install .
```

## Usage

```bash
# Scan the current directory (finds lockfiles recursively) and write depvuln-report.html
depvuln scan

# Choose targets and outputs
depvuln scan services/ web/package-lock.json \
  --html report.html --json report.json --md report.md --sarif depvuln.sarif \
  --title "Payments platform"

# Fail the build on high or critical findings, skipping dev dependencies
depvuln scan --no-dev --fail-on high

# Just list what the parsers found (no network)
depvuln list
```

Terminal output from the demo:

```text
$ depvuln scan examples/demo-app --offline osv-data
Scanned 33 packages in 3 lockfile(s) using offline OSV data (osv-data).
Found 224 vulnerabilities in 27 packages: 17 critical, 65 high, 70 moderate, 10 low, 62 unrated

  Critical django@3.2.4                                             34 adv  -> 5.2.17
  Critical golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f   26 adv  -> v0.58.1-0.20261009181718-2f1f834330b2
  Critical certifi@2020.12.5                                         3 adv  -> 2026.10.18
  Critical minimist@1.2.5                                            1 adv  -> 1.2.6
  Critical pyyaml@5.3.1                                              1 adv  -> 5.4
  High     golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110      30 adv  -> v0.62.0
  High     axios@0.21.1                                             24 adv  -> 0.33.0
  ...
```

| Option | Meaning |
|---|---|
| `--html/--json/--md/--sarif FILE` | Report files to write. With none of them, `depvuln-report.html` is written. |
| `--fail-on LEVEL` | `critical`, `high`, `moderate`, `low`, `any` or `none` (default). Exit code 1 when an un-ignored finding is at or above it. |
| `--no-dev` | Skip packages that only development dependencies pull in. |
| `--no-go-stdlib` | Don't check the Go version from `go.mod` (`toolchain` wins over `go`). |
| `--exclude GLOB` | Skip paths, e.g. `--exclude "examples/*"`. `node_modules`, `vendor`, virtualenvs and `.git` are always skipped. |
| `--offline DIR` | Use downloaded OSV data instead of the API (see below). |
| `--cache-dir DIR` | Cache OSV records between runs when using the API. |
| `--ignore-file FILE` | Ignore rules; defaults to `.depvuln-ignore.toml` in the working directory. |

Exit codes: `0` success, `1` the `--fail-on` threshold was hit, `2` usage or data-source error.

### Offline mode

```bash
depvuln db download osv-data                   # npm, PyPI and Go exports (about 280 MB, mostly npm)
depvuln db download osv-data --ecosystem PyPI  # or just one ecosystem
depvuln scan --offline osv-data
```

The exports come from OSV's public bucket (`osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`).
`--offline` also accepts `<dir>/<Ecosystem>.zip` or folders of loose `*.json` records, which is
how the test suite works (`tests/fixtures/osv`).

### Ignoring accepted risks

```toml
# .depvuln-ignore.toml
[[ignore]]
id = "CVE-2021-23337"            # any id or alias: GHSA-..., CVE-..., PYSEC-..., GO-...
package = "lodash"               # optional
reason = "_.template is never called with user input"
expires = 2027-03-01             # optional; the finding comes back after this date
```

Ignored findings stay in the JSON and HTML reports (hidden behind a toggle, with the reason) but
don't count towards `--fail-on` or SARIF.

### In GitHub Actions

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.13" }
- run: pip install git+https://github.com/DaveyD347/dependency-vuln-reporter
- run: depvuln scan --html depvuln-report.html --sarif depvuln.sarif --fail-on high
- if: always()
  uses: actions/upload-artifact@v4
  with: { name: dependency-report, path: depvuln-report.html }
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: depvuln.sarif }
```

This repository's own CI runs the same scan against the live OSV API on every push and uploads
the HTML report as a build artifact.

## How it works

```
lockfiles ──► parsers ──► packages (name, version, direct?, dev?, chains)
                              │
                              ▼
               OSV.dev querybatch  ──or──  offline exports + local range matching
                              │
                              ▼
     alias merge (GHSA ⇄ PYSEC ⇄ GO ⇄ CVE) ─► severity (CVSS v3 / advisory rating)
                              │
                              ▼
          fixed versions per package ─► upgrade plan ─► HTML / JSON / Markdown / SARIF
```

- **API mode** sends up to 1,000 package queries per `POST /v1/querybatch`, follows per-query
  pagination, then fetches each distinct record from `GET /v1/vulns/{id}` in parallel (with retries
  on 429/5xx).
- **Range matching** follows the OSV schema: events in a `SEMVER` or `ECOSYSTEM` range are sorted
  with the ecosystem's own ordering and walked (`introduced`, `fixed`, `last_affected`, `limit`),
  plus explicit `versions` lists. npm and Go use SemVer 2.0 (Go pseudo-versions included); PyPI uses
  PEP 440 (epochs, pre/post/dev releases, local versions). Package names follow each ecosystem's
  rules (PEP 503 normalisation for PyPI).
- **Fixed version** for a finding is the first `fixed` event above the installed version in the
  range that matched. In the plan, the target is the highest of those across the package's advisories.

## Limitations

- Only lockfiles with resolved versions can be checked. Unpinned `requirements.txt` lines are
  skipped with a note telling you to lock them.
- `pnpm-lock.yaml` is read with a small line parser rather than a full YAML parser, and doesn't
  record dependency chains.
- For Go, the `stdlib` entry uses the version from `go.mod`. If you build with a newer toolchain,
  pass `--no-go-stdlib` or set the `toolchain` directive.
- Go's vulnerability database doesn't assign severities, so GO-only advisories show as "Unrated"
  unless a linked GHSA has a score.
- CVSS v4 vectors are shown but not scored; the advisory's own rating is used for them.
- Reachability is out of scope: a finding means a vulnerable version is installed, not that the
  vulnerable function is called.

## Development

```bash
pip install -e ".[dev]"
pytest -q              # 90 tests, no network needed
ruff check . && ruff format --check .
```

Tests use real OSV records for a handful of packages (`tests/fixtures/osv`), a local HTTP server
standing in for api.osv.dev, and inline lockfile samples for every supported format.

## License

MIT. Vulnerability data comes from [OSV.dev](https://osv.dev) and its upstream databases
(GitHub Advisory Database, PyPA Advisory Database, Go Vulnerability Database), available under CC-BY 4.0.
