"""``audit --format paif``: every outcome of an audit, as schema-valid PAIF."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from helpers import FIXTURES
from pydeepmesh.cli.main import EXIT_FINDINGS, EXIT_OK, main
from pydeepmesh.report.paif import package_resource

NODE = str(FIXTURES / "node_project")
PYTHON = str(FIXTURES / "python_project")
SNAPSHOT = str(FIXTURES / "osv_snapshot")
SCHEMA = json.loads((Path(__file__).parent / "schemas" / "paif-1.0.schema.json").read_text())


def _validate(doc: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(doc, SCHEMA)


def _audit(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict]:
    code = main(["audit", *argv, "--format", "paif"])
    return code, json.loads(capsys.readouterr().out)


def test_vulnerabilities_use_the_shared_package_ids(capsys: pytest.CaptureFixture[str]) -> None:
    code, doc = _audit(capsys, PYTHON, "--advisory-dir", SNAPSHOT, "--fail-on", "high")
    assert code == EXIT_FINDINGS
    _validate(doc)
    assert doc["tool"]["name"] == "PyDeepMesh"
    [vuln] = [f for f in doc["findings"] if f["rule_id"].startswith("MESH.VULN.")]
    assert vuln["rule_id"] == "MESH.VULN.CONFIRMED"
    assert vuln["severity"] == "critical"
    assert vuln["category"] == "supply_chain"
    assert vuln["resource"]["id"] == "pypi.package:requests"
    assert vuln["evidence"]["advisory_id"] == "OSV-2023-0001"
    assert "CVE-2023-0001" in vuln["evidence"]["aliases"]
    assert vuln["recommendation"] == "upgrade requests from 2.31.0 to 2.32.0"
    assert {"id": "python.project:demo-python", "relation": "part_of"} in vuln["related_resources"]
    # diagnostics are findings too, never dropped
    assert any(f["rule_id"].startswith("MESH.DIAGNOSTIC.") for f in doc["findings"])
    assert doc["scope"]["key"].startswith("deps:")


def test_unavailable_advisories_are_reported_not_clean(capsys: pytest.CaptureFixture[str]) -> None:
    code, doc = _audit(capsys, NODE)
    assert code == EXIT_OK  # the gate is about vulnerabilities, as before
    _validate(doc)
    [gap] = [f for f in doc["findings"] if f["rule_id"] == "MESH.ADVISORY.UNAVAILABLE"]
    assert gap["resource"]["id"] == "npm.project:demo-node"
    assert gap["evidence"]["unchecked_count"] == 5
    assert "--online" in gap["evidence"]["reason"]
    # the same error is not reported twice
    assert not [f for f in doc["findings"] if f["rule_id"] == "MESH.ADVISORY.ERROR"]


def test_an_unreadable_snapshot_file_is_reported(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    snapshot = tmp_path / "snap"
    shutil.copytree(SNAPSHOT, snapshot)
    (snapshot / "broken.json").write_text("{not json")
    _code, doc = _audit(capsys, PYTHON, "--advisory-dir", str(snapshot), "--fail-on", "never")
    _validate(doc)
    [warning] = [f for f in doc["findings"] if f["rule_id"] == "MESH.ADVISORY.INCOMPLETE"]
    assert "broken.json" in warning["message"]
    # the readable advisories still matched
    assert any(f["rule_id"] == "MESH.VULN.CONFIRMED" for f in doc["findings"])


def test_output_file_and_inbox_copy(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox = tmp_path / "inbox"
    monkeypatch.setenv("PAIF_OUTPUT_DIR", str(inbox))
    monkeypatch.setenv("TRACEPARENT", "00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    out = tmp_path / "mesh.paif.json"
    code = main(
        [
            "audit",
            PYTHON,
            "--advisory-dir",
            SNAPSHOT,
            "--format",
            "paif",
            "--output",
            str(out),
            "--output-root",
            str(tmp_path),
            "--fail-on",
            "never",
        ]
    )
    assert code == EXIT_OK
    doc = json.loads(out.read_text())
    assert doc["trace"]["trace_id"] == "a" * 32
    [copy] = list(inbox.glob("pydeepmesh-*.paif.json"))
    assert json.loads(copy.read_text())["findings"] == doc["findings"]


def test_package_ids_normalize_like_the_ecosystem() -> None:
    assert package_resource("pypi", "Typing_Extensions") == "pypi.package:typing-extensions"
    assert package_resource("npm", "@types/node") == "npm.package:@types/node"
