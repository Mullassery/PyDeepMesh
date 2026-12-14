"""``pydeepmesh family`` and the ``provenance.family`` block of PAIF reports.

The tool lists here are synthetic; detection runs real executables on a
temporary PATH, and the inbox is a real directory of PAIF files.
"""

from __future__ import annotations

import datetime as dt
import json
import stat
from pathlib import Path

import pytest

from pydeepmesh import family
from pydeepmesh.cli.main import main
from pydeepmesh.errors import InputError, UsageError

NOW = dt.datetime(2026, 12, 14, 12, 0, tzinfo=dt.timezone.utc)


def tool_list(*extra):
    return {
        "family": "Test family",
        "registry_version": "1",
        "phases": [
            {"id": "deps", "name": "Dependencies", "question": "?"},
            {"id": "run", "name": "Run", "question": "?"},
        ],
        "tools": [
            {
                "name": "PyDeepMesh",
                "distribution": "pydeepmesh",
                "commands": ["pydeepmesh"],
                "phases": ["deps"],
                "owns": "vulnerabilities",
            },
            *extra,
        ],
    }


def entry(name, command, phases):
    return {
        "name": name,
        "distribution": f"no-such-dist-{name.lower()}",
        "commands": [command],
        "phases": phases,
        "owns": f"{name} things",
    }


def script(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def bin_dir(tmp_path, monkeypatch):
    path = tmp_path / "bin"
    path.mkdir()
    monkeypatch.setenv("PATH", str(path))
    return path


def test_shipped_tool_list_is_valid_and_includes_pydeepmesh():
    data = family.load_tool_list()
    assert any(t["name"] == "PyDeepMesh" for t in data["tools"])
    assert len(data["tools"]) >= 2


def test_invalid_tool_list_names_each_problem(tmp_path):
    bad = tool_list({"name": "X", "distribution": "x", "commands": ["x"], "phases": ["fly"]})
    del bad["family"]
    path = tmp_path / "list.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(InputError) as err:
        family.load_tool_list(path)
    assert "'family' is missing" in str(err.value)
    assert "has no 'owns'" in str(err.value)
    assert "unknown phases fly" in str(err.value)


def test_presence_on_path_broken_and_missing(bin_dir):
    script(bin_dir, "runner", "#!/bin/sh\necho 'runner 2.3.4'\n")
    script(bin_dir, "stale", "#!/gone/python3.11\n")
    assert family.presence(entry("R", "runner", ["run"]), probe=True) == family.Presence(
        "on_path", "2.3.4", str(bin_dir / "runner")
    )
    broken = family.presence(entry("S", "stale", ["run"]), probe=True)
    assert broken.status == "broken"
    assert "interpreter /gone/python3.11 no longer exists" in broken.error
    assert family.presence(entry("M", "absent", ["run"])).status == "missing"


def test_report_coverage_and_inbox(tmp_path, bin_dir):
    script(bin_dir, "runner", "#!/bin/sh\necho 1.0\n")
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    doc = {
        "tool": {"name": "Runner", "version": "1.0"},
        "generated_at": "2026-12-14T11:00:00Z",
        "provenance": {"command": ["runner", "check", "--x"]},
        "findings": [{"severity": "high"}, {"severity": "low"}],
    }
    (inbox / "runner-20261214T110000Z-a.paif.json").write_text(json.dumps(doc))
    (inbox / "runner-20261214T120000Z-b.paif.json").write_text("{bad")
    lst = tool_list(entry("Runner", "runner", ["run"]), entry("Gone", "gone", ["run"]))
    report = family.family_report(inbox=str(inbox), tool_list=lst, env={}, now=NOW)
    assert report["format"] == "family-report/1"
    assert [t["status"] for t in report["tools"]] == ["this_tool", "on_path", "missing"]
    assert report["uncovered_phases"] == []
    latest = report["inbox"]["reports"]["Runner"]["latest"]
    assert latest["command"] == "check"
    assert latest["by_severity"] == {"high": 1, "low": 1}
    assert latest["age_seconds"] == 3600
    assert report["inbox"]["unreadable"][0]["file"].endswith("b.paif.json")
    text = family.render_family_text(report)
    assert "Runner" in text and "1 high, 1 low" in text


def test_missing_inbox_is_a_usage_error(tmp_path):
    with pytest.raises(UsageError, match="does not exist"):
        family.family_report(inbox=str(tmp_path / "nope"), tool_list=tool_list(), env={})


def test_provenance_summary(tmp_path, bin_dir):
    assert family.provenance_summary(env={"PAIF_FAMILY": "0"}) is None
    summary = family.provenance_summary(env={}, tool_list=tool_list(entry("O", "o", ["run"])))
    assert summary["uncovered_phases"] == ["run"]
    assert summary["installed"][0]["name"] == "PyDeepMesh"
    # Not created yet: tools create the inbox with their first report.
    fresh = family.provenance_summary(env={"PAIF_OUTPUT_DIR": str(tmp_path / "later")})
    assert fresh["inbox"] == {}
    not_a_dir = tmp_path / "file"
    not_a_dir.write_text("x")
    failed = family.provenance_summary(env={"PAIF_OUTPUT_DIR": str(not_a_dir)})
    assert failed["error"].startswith("family scan failed:")


def test_family_command(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("PAIF_OUTPUT_DIR", raising=False)
    assert main(["family", "--json", "--no-probe"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["self"]["name"] == "PyDeepMesh"
    assert report["inbox"]["path"] is None
    assert main(["family", "--inbox", str(tmp_path / "nope")]) == 2
    assert "does not exist" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("output", "version"),
    [("tool 1.2.3", "1.2.3"), ("v0.5.0-rc1", "0.5.0-rc1"), ("abc1.2 then 3.4", "3.4"), ("7", None)],
)
def test_version_is_read_from_version_output(output, version):
    match = family._VERSION.search(output)
    assert (match.group(1) if match else None) == version
