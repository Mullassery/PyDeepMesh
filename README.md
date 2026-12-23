# PyDeepMesh

**Deterministic, extensible dependency-graph, vulnerability, and attack-surface
intelligence for Python, Rust, Node.js, and container projects.**

<!-- badges:start -->
[![PyPI Version](https://img.shields.io/pypi/v/pydeepmesh?logo=pypi&logoColor=white)](https://pypi.org/project/pydeepmesh/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/pydeepmesh?label=downloads%2Fmonth&logo=pypi&logoColor=white)](https://pypistats.org/packages/pydeepmesh)
[![Python Versions](https://img.shields.io/pypi/pyversions/pydeepmesh?logo=python&logoColor=white)](https://pypi.org/project/pydeepmesh/)
[![License](https://img.shields.io/github/license/Mullassery/PyDeepMesh)](https://github.com/Mullassery/PyDeepMesh/blob/main/LICENSE)

[![CI](https://github.com/Mullassery/PyDeepMesh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mullassery/PyDeepMesh/actions/workflows/ci.yml)

[![GitHub Stars](https://img.shields.io/github/stars/Mullassery/PyDeepMesh?style=social)](https://github.com/Mullassery/PyDeepMesh/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/Mullassery/PyDeepMesh?style=social)](https://github.com/Mullassery/PyDeepMesh/forks)
[![Last Commit](https://img.shields.io/github/last-commit/Mullassery/PyDeepMesh)](https://github.com/Mullassery/PyDeepMesh/commits/main)
[![Open Issues](https://img.shields.io/github/issues/Mullassery/PyDeepMesh)](https://github.com/Mullassery/PyDeepMesh/issues)
<!-- badges:end -->

PyDeepMesh statically parses the dependency metadata already in your repository
(manifests, lockfiles, Dockerfiles, Compose files), normalizes it into a single
canonical dependency graph, matches it against advisory data, and emits
explainable security and dependency intelligence in machine- and human-readable
formats — all without executing any of your code.

> PyDeepMesh is a standalone product. It has no dependency on, and shares no code
> with, any other repository. See [`REPOSITORY_BOUNDARIES.md`](REPOSITORY_BOUNDARIES.md).

## Scope: what PyDeepMesh is, and is not

PyDeepMesh is scoped to **repository-wide dependency-graph and vulnerability
intelligence**: it discovers manifests and lockfiles, builds a canonical
dependency graph, and matches packages against advisory data across Python,
Rust, Node.js, and containers.

It deliberately does **not** do dependency provenance/usage attribution, dbt or
Airflow project linting, pipeline cost analysis, runtime data-quality checks,
network discovery, or API/agent-failure diagnosis. Those are separate concerns
with their own tooling; PyDeepMesh neither depends on nor bundles them.

## The problem

Dependency risk is spread across ecosystems and file formats. A single service
may have a `pyproject.toml`, a `Cargo.lock`, a `package-lock.json`, and three
Dockerfiles — each with its own versioning rules, scopes, and lockfile
semantics. Answering "which of my projects are exposed, through what path, and
what should I upgrade?" requires a normalized graph plus evidence-based advisory
matching. PyDeepMesh builds that graph and answers those questions, locally and
deterministically.

## What PyDeepMesh does

- **Discovers** manifests and lockfiles across four ecosystems.
- **Parses** them defensively, preserving provenance and resolution confidence,
  and reporting diagnostics instead of inventing data.
- **Builds** a canonical directed dependency graph with scopes, resolution
  status, transitive edges, and multiple project roots.
- **Matches** packages against advisory data with ecosystem-aware version
  semantics (PEP 440 for PyPI, SemVer for npm/crates.io).
- **Analyzes** exposure: direct vs. transitive, reachable paths, dependency
  concentration, and fix candidates.
- **Reports** a terminal summary, a versioned JSON document, SARIF 2.1.0, a
  CycloneDX 1.5 SBOM, and a self-contained local HTML graph view (static HTML +
  inline SVG; no JavaScript, no CDN, no telemetry).

PyDeepMesh distinguishes **confirmed**, **potential**, **unmatched**,
**unavailable**, and **error** outcomes. **A package is never reported as
"safe" merely because no advisory was found.**

## Container image scanning (Syft)

Dockerfile parsing is not the same as scanning a built image. The optional
Syft adapter catalogs packages inside an image and feeds them into the same
canonical graph:

```bash
# install the Apache-2.0 Syft binary (not a vendored dependency)
brew install syft

pydeepmesh image ghcr.io/example/app:latest --format terminal
pydeepmesh image ghcr.io/example/app:latest --format json
```

```python
from pydeepmesh.integrations import scan_image

result = scan_image("ghcr.io/example/app:latest")
print(len(result.components), result.graph.nodes)
```

Syft is never vendored; a missing binary raises `SyftUnavailable` instead of
pretending the image has no packages.

## What is tested

**Well**: automated tests run the real code, including failures, against the real database or service it needs. **Partly**: only some paths are tested, or a local stand-in replaces the outside service. **No**: no automated test runs it. Try anything not marked **Well** with your own setup before you rely on it.

| Area | Tested | How | Not tested |
|---|---|---|---|
| Reading lock files | **Well** | Python tests with sample files | Unusual Poetry, pnpm and Cargo workspaces |
| Dependency graph, version matching, risk | **Well** | Python tests with known answers | No known gap |
| JSON, SARIF, CycloneDX and SPDX | **Well** | Python tests | No known gap |
| Vulnerabilities from OSV | **Partly** | Saved replies | The live service |
| Container images with Syft | **Partly** | Saved Syft output | A real image |

Last checked: 2026-12-23.

## Installation

Requires Python 3.10+.

Install the published package from PyPI:

```bash
pip install pydeepmesh

# or, as an isolated CLI tool
uv tool install pydeepmesh
```

Or install from source:

```bash
git clone ../PyDeepMesh
cd PyDeepMesh
python -m venv .venv && . .venv/bin/activate
pip install .
```

## CLI usage

```bash
pydeepmesh scan   <path>     # discover + parse + build graph; summary or --format json
pydeepmesh graph  <path>     # graph queries: paths, reverse-deps; --format html export
pydeepmesh audit  <path>     # vulnerability + exposure findings (offline by default)
pydeepmesh image  <image>    # catalog packages in a container image via Syft
pydeepmesh sbom   <path>     # emit a CycloneDX 1.5 or SPDX 2.3 SBOM
pydeepmesh report <path>     # combined report: --format json|sarif|paif|terminal
pydeepmesh advisories update # refresh the local advisory cache (explicit, online)
```

Common options: `--output PATH`, `--offline/--online`,
`--fail-on {critical,high,medium,low,never}`, `--config PATH`, `--verbose`,
`--quiet`. `--format` depends on the command: `terminal`/`json` everywhere,
`sarif` and `paif` for `audit`/`report`, and `html` for `graph`.

`--output` must stay inside the output root (default: the current directory).
To write elsewhere (for example `/tmp`), pass `--output-root DIR`; otherwise the
command fails with a security error.

### Examples

```bash
# Structure only, deterministic JSON to stdout
pydeepmesh scan . --format json

# Audit using a local OSV snapshot (fully offline)
pydeepmesh audit . --offline --advisory-dir ./osv-snapshot --format sarif --output findings.sarif

# Audit against live OSV, failing CI on high severity
pydeepmesh audit . --online --fail-on high

# SBOM
pydeepmesh sbom . --output sbom.cdx.json

# Self-contained HTML graph view (no JavaScript, no network)
pydeepmesh graph . --format html --output graph.html
```

### Pipeline findings (PAIF)

`audit --format paif` writes the audit as PAIF 1.0, a versioned JSON format
for pipeline findings, so a PAIF reader can merge it with findings from other
tools. Every outcome is a finding: vulnerabilities (`MESH.VULN.CONFIRMED` /
`MESH.VULN.POTENTIAL`, at PyDeepMesh's priority), packages that could not be
checked (`MESH.ADVISORY.UNAVAILABLE`, `MESH.ADVISORY.INCOMPLETE`), and parser
diagnostics (`MESH.DIAGNOSTIC.*`). Packages are `<ecosystem>.package:<name>`
(`pypi.package:requests`), part of their project (`python.project:<name>`).

```bash
pydeepmesh audit . --online --format paif --output deps.paif.json
```

`TRACEPARENT` joins the document to a caller's trace; with `PAIF_OUTPUT_DIR`
set a copy also goes to that directory. The `--fail-on` gate is unchanged: it
counts vulnerability findings only.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success; no finding met the `--fail-on` threshold |
| `1` | A finding met the `--fail-on` threshold |
| `2` | Usage / configuration error |
| `3` | An input error prevented analysis (e.g. a fatal read/parse failure) |
| `4` | Advisory data unavailable when results were required |

## Offline vs. online

PyDeepMesh is **offline by default**. No network request is made unless you pass
`--online`. Offline analysis uses `--advisory-dir` snapshots or the local cache
at `.pydeepmesh-cache/`. `pydeepmesh advisories update` is the only command that
refreshes the cache, and it is explicit.

## Advisory sources

- **OSV** (`https://api.osv.dev`) — provider-neutral, aggregates GHSA and
  ecosystem advisories. Used for online queries with timeout, bounded retries,
  and a response size cap.
- **Offline snapshots** — a directory of OSV-format JSON records.

Integrations with other vendors are documented as future interoperability
opportunities, not dependencies.

## Supported formats

See [`SUPPORT_MATRIX.md`](SUPPORT_MATRIX.md) for the authoritative list of
implemented, partial, planned, and unsupported formats and capabilities.

## Architecture

See [`ARCHITECTURE.md`](ARCHITECTURE.md). Core logic (models, parsers, graph,
advisories, risk) is independent of the CLI, network, and presentation layers.

## Security model

PyDeepMesh treats every scanned file and advisory response as untrusted: it never
executes scanned code, never runs package managers or builds, bounds input
sizes, confines output writes to a configured directory, and never logs or
reports secrets. See [`SECURITY.md`](SECURITY.md).

## Development

```bash
uv pip install -e ".[dev]"
ruff format --check . && ruff check .
mypy
python scripts/check_boundaries.py
pytest --cov=pydeepmesh --cov-report=term-missing
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Limitations

- PyDeepMesh reports **graph reachability**, not proven runtime exploitability.
- Advisory coverage depends on the providers and snapshots available; absence of
  a match is reported as `unmatched`/`unavailable`, never as "safe".
- `yarn.lock` and `Cargo.toml` workspaces are partially supported (see the
  support matrix).
- SBOM export supports CycloneDX 1.5 and SPDX 2.3.

## Known issues and deferred work

**Blocked / failed:**
- Official GitHub Action (SARIF output already exists).
- Reachability precision (graph reachability, not proven runtime exploitability).

**Rejected / deferred:**
- Another dependency-provenance tool; merge with PyDependencyCheck.

Full shipped/blocked/rejected detail: [`docs/internal/QUEUE_STATUS.md`](docs/internal/QUEUE_STATUS.md).

## Documentation

- [Documentation index](docs/README.md)
- [Quickstart](docs/QUICKSTART.md)
- [Install](docs/INSTALL.md)
- [Project status](docs/STATUS.md)
- [Comparison](docs/COMPARISON.md)
- [Architecture](ARCHITECTURE.md)
- [Support matrix](SUPPORT_MATRIX.md)
- [Security policy](SECURITY.md)
- [Repository boundaries](REPOSITORY_BOUNDARIES.md)

## Which family tools are here: `pydeepmesh family`

PyDeepMesh is one of the 16 tools of the Data Pipeline Reliability & Quality family, which hand
findings to each other as PAIF 1.0 files ([who owns what](https://github.com/Mullassery/PyTaskWireCheck/blob/main/docs/family/ownership.md)).
`pydeepmesh family` shows, from what is on this machine:

- which of the other tools are installed (in this Python environment, or on `PATH`), their
  versions and what each one covers; a tool found on `PATH` that cannot run is reported as
  broken, with the reason;
- which pipeline phases none of the installed tools covers, and which tool would;
- each tool's newest report in the findings inbox (`PAIF_OUTPUT_DIR`, or `--inbox DIR`):
  when it ran, which command, and how many findings of each severity.

```bash
pydeepmesh family              # readable report
pydeepmesh family --json       # family-report/1 JSON
pydeepmesh family --no-probe   # do not run '<tool> --version' on the tools found
```

It exits 0, or 2 when `--inbox` names a directory that does not exist. Every PAIF report PyDeepMesh writes carries the
same view, without running anything, under `provenance.family`; `PAIF_FAMILY=0` leaves it
out.

The tool list is a data file shipped with PyDeepMesh (`_family.json`); the code that reads it is PyDeepMesh's own and imports nothing from the other tools (see [REPOSITORY_BOUNDARIES.md](REPOSITORY_BOUNDARIES.md)).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
