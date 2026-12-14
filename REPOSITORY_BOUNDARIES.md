# Repository Boundaries

PyDeepMesh is a **standalone product**. It must install, run, test, build, and release
without any other Mullassery repository being present. This document defines the
hard boundaries that keep it independent, and the one-way, artifact-based
interoperability that is permitted.

## 1. Forbidden coupling

PyDeepMesh MUST NOT, at any time:

- import, copy, vendor, or depend at runtime on source code from any sibling
  repository, including but not limited to:
  `PyDependencyCheck`, `PyNetworkIntel`, `StatGuardian`, `PyTaskWireCheck`/`CronMesh`,
  `CodeAtlas`, `PyDBTGuard`, `PyBlastGuard`, `PyAirflowTester`, `PyTokenCalc`,
  `PyVectorHound`, `PyAgentHound`, `PyRoboSimulator`, `PyTerrainMap`,
  `PyTagManager`.
- add a sibling repository as a Git submodule, editable install, path
  dependency, workspace member, or mandatory service.
- create symlinks pointing into a sibling source directory.
- create cross-repository scripts that mutate a sibling repository.
- require a sibling repository to be present for its own tests, CI, build, or
  release.

## 2. Permitted interoperability (optional, one-way, artifact-based)

Interoperability is allowed only when it is:

1. **Optional** — PyDeepMesh works fully without it.
2. **One-way** — PyDeepMesh produces artifacts; it does not reach into another
   project's internals.
3. **Artifact-based** — the only interface is a documented, versioned file or
   standard format (JSON, SARIF, CycloneDX, SPDX).

PyDeepMesh's stable interchange surfaces are:

| Artifact | Format | Stability |
| --- | --- | --- |
| Scan/report output | PyDeepMesh JSON (`schema_version`) | Versioned |
| Security findings | SARIF 2.1.0 | Standard |
| Software bill of materials | CycloneDX 1.5 JSON | Standard |
| Dependency graph export | PyDeepMesh JSON graph | Versioned |
| Pipeline findings (`audit --format paif`) | PAIF 1.0 JSON | Versioned |
| Family scan (`family --json`) | `family-report/1` JSON | Versioned |

A consumer may ingest these artifacts without importing PyDeepMesh internals, and
without calling PyDeepMesh as a service. PyDeepMesh never requires a consumer to be
present.

## 3. Automated enforcement

`scripts/check_boundaries.py` enforces the rules above and runs in CI and the
local quality suite. It fails the build if it finds:

- references to sibling repository names in source, config, or build files
  (except this document, the boundary checker itself, tests that assert the
  checker works, and the vendored PAIF 1.0 schema, which is interchange data).
  The PAIF writer is PyDeepMesh's own code (`report/paif_writer.py`), not a copy.
  The family tool list (`src/pydeepmesh/_family.json`) is also allowed: it is
  data in the family's published registry format, listing the pipeline tools a
  user may have installed (name, distribution, command, the phases each covers)
  so that `pydeepmesh family` can report which are present and read their PAIF
  reports from the findings inbox. The code that reads it (`family.py`) is
  PyDeepMesh's own and names no other tool; it detects tools only through
  installed-package metadata and `PATH`, imports nothing from them, and every
  PyDeepMesh command works without the file. The file is refreshed by copying
  the published registry, never by a script in this repository. Prose documentation (`.md`/`.rst`) is exempt: portfolio/bundle
  docs name sibling projects to describe positioning, which is not coupling;
- local path dependencies (`file:` / `path =` pointing outside the repository)
  in `pyproject.toml`;
- Git submodules or nested Git repositories inside the project tree;
- symlinks escaping the repository root.

Run it directly with:

```bash
python scripts/check_boundaries.py
```

## 4. Naming note

The `PyTaskWireCheck` directory (formerly checked out as `TaskWire`) observed under the working directory at project
initialization is an unrelated, untracked directory that is **not** part of
PyDeepMesh. It is excluded via `.gitignore` and is never read, imported, modified,
or executed by PyDeepMesh. PyDeepMesh contains no code that references it.
