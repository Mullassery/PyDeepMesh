"""PAIF 1.0 output of ``pydeepmesh audit --format paif``.

PAIF (Pipeline Assurance Interchange Format) is a versioned JSON format for
pipeline findings, written by :mod:`pydeepmesh.report.paif_writer`. It is an
optional, one-way artifact (see REPOSITORY_BOUNDARIES.md): any PAIF reader can
merge it with findings from other tools.

Nothing an audit learns is dropped:

* ``MESH.VULN.CONFIRMED`` / ``MESH.VULN.POTENTIAL``: one per package version
  and advisory, at PyDeepMesh's priority (advisory severity adjusted for
  exposure; the explanation is in the evidence).
* ``MESH.ADVISORY.UNAVAILABLE``: advisory data could not be consulted, so the
  packages listed in the evidence were not checked. Never a clean result.
* ``MESH.ADVISORY.INCOMPLETE`` / ``MESH.ADVISORY.ERROR``: advisory data that
  was only partly usable, or a provider error.
* ``MESH.DIAGNOSTIC.<CODE>``: parser and resolver diagnostics (a manifest
  that could not be read, a constraint that was not expanded, ...).

Packages are ``<ecosystem>.package:<name>`` with the name normalized the way
the ecosystem does (PEP 503 for PyPI), so findings on one package from any
tool that follows the same convention meet in a merged report. Each is
``part_of`` its project (``python.project:<name>``, ``npm.project:<name>``,
...) and, for a transitive package, ``downstream`` of the direct dependency
that pulls it in.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

from pydeepmesh.family import provenance_summary
from pydeepmesh.models.finding import AnalysisResult
from pydeepmesh.report.paif_writer import SEVERITIES, PaifDocument
from pydeepmesh.version import __version__

TOOL = "PyDeepMesh"
CATEGORY = "supply_chain"
_DIAGNOSTIC_SEVERITY = {"error": "medium", "warning": "low", "info": "info"}
_PROJECT_TYPES = {
    "pyproject.toml": "python",
    "poetry.lock": "python",
    "uv.lock": "python",
    "pipfile": "python",
    "pipfile.lock": "python",
    "setup.py": "python",
    "setup.cfg": "python",
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "cargo.toml": "cargo",
    "cargo.lock": "cargo",
    "go.mod": "go",
    "go.sum": "go",
    "pom.xml": "maven",
    "build.gradle": "maven",
    "gemfile.lock": "rubygems",
    "composer.lock": "packagist",
}


def _code(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", text.upper()).strip("_") or "UNKNOWN"


def package_resource(ecosystem: str, name: str) -> str:
    eco = (ecosystem or "unknown").lower()
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return f"{eco}.package:{name}"


def _node_name(node_id: str) -> tuple[str, str]:
    """``pypi:requests@2.31.0`` -> (``pypi``, ``requests``)."""
    eco, _, rest = node_id.partition(":")
    name = rest.rsplit("@", 1)[0] if "@" in rest[1:] else rest
    return eco, name


def _project_resource(node: Mapping[str, Any], root: str) -> str:
    meta = node.get("metadata") or {}
    manifest = os.path.basename(str(meta.get("manifest") or "")).lower()
    if manifest.startswith("requirements") and manifest.endswith(".txt"):
        kind = "python"
    else:
        kind = _PROJECT_TYPES.get(manifest, "")
    name = meta.get("project.name") or node.get("name") or "."
    if name in (".", ""):
        name = os.path.basename(root.rstrip("/")) or "project"
    return f"{kind}.project:{name}" if kind else f"project:{name}"


def build_paif(
    document: Mapping[str, Any],
    analysis: AnalysisResult,
    *,
    command: Sequence[str],
    inputs: Sequence[str] = (),
) -> PaifDocument:
    """Turn an audit's JSON report (``build_report``) into a PAIF document."""
    root = str(document.get("root") or ".")
    doc = PaifDocument(
        TOOL,
        __version__,
        command=command,
        inputs=inputs,
        scope_key="deps:" + os.path.abspath(root),
    )
    family = provenance_summary()
    if family is not None:
        doc.provenance["family"] = family
    nodes = {n["id"]: n for n in document.get("nodes", [])}
    projects = {
        nid: _project_resource(n, root) for nid, n in nodes.items() if n.get("kind") == "project"
    }
    default_project = next(
        iter(projects.values()), f"project:{os.path.basename(root) or 'project'}"
    )

    for item in document.get("findings", []):
        _add_vulnerability(doc, item, nodes, projects)

    advisory = document.get("advisory_data") or {}
    unavailable = advisory.get("unavailable_packages") or []
    if unavailable or advisory.get("available") is False:
        reasons = sorted({u.get("reason", "") for u in unavailable if u.get("reason")})
        reason = advisory.get("error") or "; ".join(reasons) or "advisory source unavailable"
        doc.add(
            "MESH.ADVISORY.UNAVAILABLE",
            "medium",
            CATEGORY,
            default_project,
            f"{len(unavailable)} package(s) were not checked for vulnerabilities: {reason}. "
            "No vulnerability findings for them does not mean they have none.",
            evidence={
                "provider": advisory.get("provider"),
                "source": advisory.get("source"),
                "unchecked_packages": [u.get("package") for u in unavailable][:200],
                "unchecked_count": len(unavailable),
                "reason": reason,
            },
            recommendation="Run with --online, or --advisory-dir pointing at an OSV snapshot.",
        )

    for warning in advisory.get("warnings") or []:
        doc.add(
            "MESH.ADVISORY.INCOMPLETE",
            "medium",
            CATEGORY,
            default_project,
            f"Some advisory data could not be used ({warning}); vulnerabilities it describes are "
            "missing from this audit.",
            evidence={"source": advisory.get("source"), "warning": warning},
            recommendation="Repair or re-download the advisory snapshot (pydeepmesh advisories update).",
            discriminator=warning,
        )

    # Provider-level errors; the one that made advisory data unavailable is
    # already reported above.
    for provider, error in analysis.errors:
        if error == advisory.get("error"):
            continue
        doc.add(
            "MESH.ADVISORY.ERROR",
            "medium",
            CATEGORY,
            default_project,
            f"The advisory provider {provider} reported an error: {error}.",
            evidence={"provider": provider, "error": error},
            recommendation="Check connectivity or the advisory source, and run the audit again.",
            discriminator=f"{provider}|{error}",
        )

    for diag in document.get("diagnostics", []):
        file = diag.get("file")
        doc.add(
            "MESH.DIAGNOSTIC." + _code(str(diag.get("code", ""))),
            _DIAGNOSTIC_SEVERITY.get(str(diag.get("severity")), "info"),
            CATEGORY,
            f"file:{file}" if file else default_project,
            str(diag.get("message", "")),
            evidence={k: diag[k] for k in ("code", "severity", "line") if diag.get(k) is not None},
            recommendation=diag.get("hint"),
            related=[{"id": default_project, "relation": "part_of"}] if file else [],
            discriminator=f"{file}:{diag.get('line')}:{diag.get('message')}",
            path=file,
            line=diag.get("line"),
        )

    summary = document.get("summary") or {}
    if "packages" in summary:
        doc.count(default_project, int(summary["packages"]), "input")
    return doc


def _add_vulnerability(
    doc: PaifDocument,
    item: Mapping[str, Any],
    nodes: Mapping[str, Mapping[str, Any]],
    projects: Mapping[str, str],
) -> None:
    advisory = item.get("advisory") or {}
    exposure = item.get("exposure") or {}
    status = str(item.get("status", "potential"))
    resource = package_resource(str(item.get("ecosystem", "")), str(item.get("package_name", "")))
    related: list[dict[str, Any]] = [
        {"id": projects.get(root, root), "relation": "part_of"}
        for root in exposure.get("root_projects") or []
    ]
    parents = set()
    for path in exposure.get("sample_paths") or []:
        if len(path) >= 3:  # project -> direct dependency -> ... -> this package
            eco, name = _node_name(path[1])
            parents.add(package_resource(eco, name))
    related += [{"id": p, "relation": "downstream", "distance": 1} for p in sorted(parents)]
    node = nodes.get(str(item.get("package_id"))) or {}
    origins = node.get("origins") or []
    first = origins[0] if origins else {}
    version = item.get("version") or "(unresolved)"
    remediation = item.get("remediation") or {}
    message = (
        f"{item.get('package_name')} {version} is affected by {advisory.get('id')}"
        f" ({advisory.get('severity')}): {advisory.get('summary') or 'no summary'}."
    )
    if status == "potential":
        message += " The version is not pinned, so the match is potential."
    doc.add(
        f"MESH.VULN.{status.upper()}",
        str(item.get("priority", "info")),
        CATEGORY,
        resource,
        message,
        evidence={
            "advisory_id": advisory.get("id"),
            "aliases": advisory.get("aliases") or [],
            "advisory_severity": advisory.get("severity"),
            "cvss_score": advisory.get("cvss_score"),
            "version": item.get("version"),
            "package_id": item.get("package_id"),
            "status": status,
            "priority_explanation": item.get("priority_explanation") or [],
            "direct": exposure.get("direct"),
            "depth": exposure.get("depth"),
            "scopes": exposure.get("scopes") or [],
            "dependent_count": exposure.get("dependent_count"),
            "sample_paths": exposure.get("sample_paths") or [],
            "fixed_versions": remediation.get("fixed_versions") or [],
            "references": (advisory.get("references") or [])[:5],
        },
        recommendation=remediation.get("recommendation")
        or "No fixed version is known; consider replacing the package or isolating its use.",
        related=related,
        discriminator=f"{advisory.get('id')}|{item.get('package_id')}",
        resource_name=str(item.get("package_name", "")),
        path=first.get("file"),
        line=first.get("line"),
    )


def exit_code(doc: PaifDocument, fail_on: str) -> int:
    if fail_on == "never" or doc.worst is None:
        return 0
    return int(SEVERITIES.index(doc.worst) <= SEVERITIES.index(fail_on))
