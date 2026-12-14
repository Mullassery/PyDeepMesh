# Changelog

All notable changes to PyDeepMesh are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-14

### Added
- `pydeepmesh family [--json] [--inbox DIR] [--no-probe]`: which tools of the Data Pipeline
  Reliability & Quality family are installed (versions, what each covers, and any found on
  `PATH` that cannot run), which pipeline phases none of them covers, and each tool's newest
  report in the findings inbox. Every PAIF report carries the same view under
  `provenance.family` (`PAIF_FAMILY=0` leaves it out).
- `REPOSITORY_BOUNDARIES.md` allows the family tool list (`src/pydeepmesh/_family.json`)
  as interchange data; the reader (`family.py`) is PyDeepMesh's own code.
- `audit` and `report --format paif`: vulnerabilities as `MESH.VULN.*` on
  `<ecosystem>.package:<name>`, `part_of` their project and downstream of the direct dependency
  that pulls them in; unchecked packages, provider errors and parser diagnostics are findings too.
  Part of the Data Pipeline Reliability & Quality family: findings are written as PAIF 1.0, the family's shared format, and with `PAIF_OUTPUT_DIR` set a copy goes to the family's inbox, where PyTaskWireCheck merges them.
- SPDX 2.3 JSON SBOM export (`pydeepmesh sbom --format spdx`, `make_spdx()`)
  alongside the existing CycloneDX 1.5 output.

### Fixed
- Choosing `pypi` in a manual run of the publish workflow built the distributions and
  published nothing; it now publishes.
- An unreadable file in an offline advisory snapshot was skipped silently, so the audit looked
  complete. The gap is shown in terminal and JSON output and reported as
  `MESH.ADVISORY.INCOMPLETE`.

### Changed
- Renamed the project from DepMesh to **PyDeepMesh**: distribution name
  `pydeepmesh`, import package `pydeepmesh`, CLI command `pydeepmesh`,
  environment variables `PYDEEPMESH_*`, config `pydeepmesh.toml`, and cache
  directories `.pydeepmesh*`.

## [0.1.1] - 2026-10-24

### Fixed
- `pydeepmesh image --output` now resolves and confines the output path to the
  current working directory through the shared `_emit` helper, matching the
  other commands and fixing the mypy failure from the missing `output_root`
  argument.

## [0.1.0]

### Added

- Dependency discovery and parsers for:
  - Python: `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`.
  - Rust: `Cargo.toml`, `Cargo.lock`.
  - Node.js: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`.
  - Containers: `Dockerfile`, Compose manifests.
- Canonical dependency graph with provenance, scopes, resolution status,
  traversal, reverse-dependency queries, path analysis, and cycle detection.
- Provider-neutral advisory interface with an OSV provider, offline snapshot
  provider, and on-disk cache.
- Ecosystem-aware version and affected-range matching (PEP 440 for PyPI,
  semantic versioning for npm/crates.io, OSV event semantics).
- Risk analysis: direct vs. transitive exposure, dependency concentration,
  reachable paths, fix candidates, and explainable prioritization.
- Reports: terminal summary, versioned JSON, SARIF 2.1.0, CycloneDX 1.5 SBOM.
- Self-contained, dependency-free local HTML graph viewer (static HTML + inline
  SVG; no JavaScript, no CDN, no telemetry).
- Repository-boundary enforcement (`scripts/check_boundaries.py`) and CI.
