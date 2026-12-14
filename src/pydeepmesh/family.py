"""``pydeepmesh family``: the pipeline tools around PyDeepMesh, and their reports.

PyDeepMesh is one tool in a family of data-pipeline tools that exchange
findings as PAIF 1.0 files. This module answers, from what is on this
machine:

* which tools of the family are installed (their Python distribution is
  installed here, or their command is on ``PATH`` and runs);
* which pipeline phases no installed tool covers, and what would cover them;
* what each tool last reported in the findings inbox (``PAIF_OUTPUT_DIR``,
  where every tool drops a copy of its PAIF reports).

Per ``REPOSITORY_BOUNDARIES.md`` this is PyDeepMesh's own code and imports
nothing from any other project. The tool list is interchange *data*:
``_family.json`` next to this module, in the published family registry
format. The output is the published ``family-report/1`` format, so any
reader of that format can read PyDeepMesh's report too. Nothing here is
required: without the data file, ``pydeepmesh family`` says so and every
other command works as before.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Any

from pydeepmesh.errors import InputError, UsageError

REPORT_FORMAT = "family-report/1"
TOOL_LIST = Path(__file__).with_name("_family.json")
SELF_NAME = "PyDeepMesh"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_DISABLED = frozenset({"0", "off", "false", "no"})
_NOT_PRESENT = frozenset({"missing", "broken"})
_VERSION = re.compile(r"(?:^|[^0-9A-Za-z.])[vV]?(\d+\.\d+(?:\.\d+)?(?:[-.+]?[0-9A-Za-z.]+)?)")


@dataclass(frozen=True)
class Presence:
    """How a tool was found: status is this_tool, installed, on_path, broken or missing."""

    status: str
    version: str | None = None
    path: str | None = None
    error: str | None = None


# -- tool list --------------------------------------------------------------


def load_tool_list(path: Path | None = None) -> dict[str, Any]:
    """Read the family tool list; InputError says what is wrong and how to fix it."""
    source = path or TOOL_LIST
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InputError(
            f"the family tool list {source} is missing from this installation; reinstall pydeepmesh"
        ) from exc
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read the family tool list {source}: {exc}") from exc
    issues = _tool_list_issues(data)
    if issues:
        raise InputError(f"the family tool list {source} is invalid: " + "; ".join(issues))
    tool_list: dict[str, Any] = data
    return tool_list


def _tool_list_issues(data: object) -> list[str]:
    if not isinstance(data, dict):
        return ["expected a JSON object"]
    issues = [
        f"'{k}' is missing"
        for k in ("family", "registry_version", "phases", "tools")
        if k not in data
    ]
    known_phases = {p.get("id") for p in data.get("phases", ()) if isinstance(p, dict)}
    names: set[str] = set()
    for index, entry in enumerate(data.get("tools", ())):
        if not isinstance(entry, dict):
            issues.append(f"tools[{index}] is not an object")
            continue
        required = ("name", "distribution", "commands", "phases", "owns")
        issues += [f"tools[{index}] has no '{k}'" for k in required if k not in entry]
        name = str(entry.get("name", index)).lower()
        if name in names:
            issues.append(f"tool {entry.get('name')} is listed twice")
        names.add(name)
        stray = sorted(set(entry.get("phases", ())) - known_phases)
        if stray:
            issues.append(f"tool {entry.get('name')} names unknown phases {', '.join(stray)}")
    return issues


# -- presence ---------------------------------------------------------------


def _installed_version(distribution: str) -> str | None:
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return None


def _interpreter_of(script: str) -> str | None:
    try:
        with open(script, "rb") as handle:
            head = handle.readline(512)
    except OSError:
        return None
    words = head[2:].decode("utf-8", "replace").split() if head.startswith(b"#!") else []
    return words[0] if words else None


def _run_version(executable: str, timeout: float = 10.0) -> tuple[str | None, str | None]:
    """``<executable> --version`` -> (version, None) or (None, the reason it failed)."""
    try:
        proc = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return None, f"'{executable} --version' did not finish within {timeout:g}s"
    except FileNotFoundError as exc:
        interpreter = _interpreter_of(executable)
        if interpreter and not Path(interpreter).exists():
            return None, f"{executable} cannot run: its interpreter {interpreter} no longer exists"
        return None, f"'{executable} --version' could not start: {exc}"
    except OSError as exc:
        return None, f"'{executable} --version' could not start: {exc}"
    if proc.returncode:
        last = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:]
        detail = f": {last[0][:200]}" if last else ""
        return None, f"'{executable} --version' exited {proc.returncode}{detail}"
    found = _VERSION.search(f"{proc.stdout} {proc.stderr}")
    return (found.group(1) if found else None), None


def presence(entry: Mapping[str, Any], *, is_self: bool = False, probe: bool = False) -> Presence:
    """Find one tool: by its distribution here first, then by its command on PATH."""
    path = next((hit for hit in map(shutil.which, entry["commands"]) if hit), None)
    version = _installed_version(entry["distribution"])
    if is_self:
        return Presence("this_tool", version, path)
    if version is not None:
        return Presence("installed", version, path)
    if path is None:
        return Presence("missing")
    if not probe:
        return Presence("on_path", None, path)
    version, error = _run_version(path)
    return Presence("broken", None, path, error) if error else Presence("on_path", version, path)


# -- inbox ------------------------------------------------------------------


def _timestamp(value: object) -> _dt.datetime | None:
    if not isinstance(value, str):
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip().replace("Z", "+00:00"))
    try:
        stamp = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=_dt.timezone.utc)


def _report_summary(doc: Mapping[str, Any], file: Path, now: _dt.datetime) -> dict[str, Any]:
    severities = [f.get("severity") for f in doc.get("findings") or () if isinstance(f, dict)]
    tally = {s: severities.count(s) for s in SEVERITY_ORDER if s in severities}
    argv = (doc.get("provenance") or {}).get("command") or []
    command = next((a for a in argv[1:] if isinstance(a, str) and not a.startswith("-")), None)
    when = _timestamp(doc.get("generated_at"))
    scope = doc.get("scope")
    return {
        "file": file.name,
        "tool_version": (doc.get("tool") or {}).get("version"),
        "generated_at": doc.get("generated_at"),
        "age_seconds": int((now - when).total_seconds()) if when else None,
        "command": command,
        "scope": scope.get("key") if isinstance(scope, dict) else None,
        "findings": len(severities),
        "by_severity": tally,
        "worst": next(iter(tally), None),
    }


def latest_reports(inbox: Path, tool_list: Mapping[str, Any], now: _dt.datetime) -> dict[str, Any]:
    """Each family tool's newest readable PAIF report in ``inbox``."""
    if not inbox.is_dir():
        # A wrong --inbox is a usage error (exit 2), as in every family tool.
        raise UsageError(
            f"the findings inbox {inbox} does not exist or is not a directory; point "
            "--inbox (or PAIF_OUTPUT_DIR) at the directory the tools write PAIF copies to"
        )
    grouped: dict[str, list[Path]] = {}
    for file in inbox.glob("*-*.paif.json"):
        if file.is_file():
            grouped.setdefault(file.name.split("-", 1)[0].lower(), []).append(file)
    names = {entry["name"].lower(): entry["name"] for entry in tool_list["tools"]}
    reports: dict[str, Any] = {}
    unreadable: list[dict[str, str]] = []
    for key in sorted(set(grouped) & set(names)):
        newest = None
        for file in sorted(grouped[key], key=lambda f: f.name, reverse=True):
            try:
                doc = json.loads(file.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                unreadable.append({"file": file.name, "reason": str(exc)})
                continue
            if not isinstance(doc, dict) or "findings" not in doc:
                unreadable.append(
                    {"file": file.name, "reason": "not a PAIF document (no 'findings')"}
                )
                continue
            newest = _report_summary(doc, file, now)
            break
        reports[names[key]] = {"reports": len(grouped[key]), "latest": newest}
    return {
        "path": str(inbox),
        "reports": reports,
        "other_tools": {k: len(v) for k, v in grouped.items() if k not in names},
        "unreadable": unreadable,
    }


# -- report -----------------------------------------------------------------


def family_report(
    *,
    inbox: str | None = None,
    probe: bool = True,
    tool_list: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    now: _dt.datetime | None = None,
) -> dict[str, Any]:
    """The ``family-report/1`` document for PyDeepMesh."""
    env = os.environ if env is None else env
    tool_list = tool_list or load_tool_list()
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if not any(t["name"] == SELF_NAME for t in tool_list["tools"]):
        raise InputError(f"{SELF_NAME} is not in the family tool list; update _family.json")
    rows = []
    for entry in tool_list["tools"]:
        found = presence(entry, is_self=entry["name"] == SELF_NAME, probe=probe)
        row = dict(entry, status=found.status, version=found.version, path=found.path)
        if found.error:
            row["error"] = found.error
        row["install"] = f"pip install {entry['distribution']}"
        rows.append(row)
    here = [r for r in rows if r["status"] not in _NOT_PRESENT]
    phases = []
    for phase in tool_list["phases"]:
        covered = [r["name"] for r in here if phase["id"] in r["phases"]]
        candidates = [
            r["name"] for r in rows if phase["id"] in r["phases"] and r["status"] in _NOT_PRESENT
        ]
        phases.append(
            {
                **phase,
                "covered_by": covered,
                "status": "covered" if covered else "uncovered",
                "would_cover": candidates,
            }
        )
    directory = inbox or env.get("PAIF_OUTPUT_DIR")
    inbox_view: dict[str, Any]
    if directory and not inbox and not os.path.lexists(directory):
        # Tools create PAIF_OUTPUT_DIR with their first report: nothing yet.
        inbox_view = {
            "path": directory,
            "source": "PAIF_OUTPUT_DIR",
            "reports": {},
            "other_tools": {},
            "unreadable": [],
            "note": "does not exist yet; tools create it with their first report",
        }
    elif directory:
        inbox_view = latest_reports(Path(directory), tool_list, now)
        inbox_view["source"] = "--inbox" if inbox else "PAIF_OUTPUT_DIR"
    else:
        inbox_view = {
            "path": None,
            "note": "no findings inbox: set PAIF_OUTPUT_DIR (where the tools drop PAIF "
            "copies) or pass --inbox DIR",
        }
    me = next(r for r in rows if r["status"] == "this_tool")
    return {
        "format": REPORT_FORMAT,
        "family": tool_list["family"],
        "registry_version": tool_list["registry_version"],
        "ownership": tool_list.get("ownership"),
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "self": {"name": SELF_NAME, "version": me["version"]},
        "installed": len(here),
        "total": len(rows),
        "tools": rows,
        "phases": phases,
        "uncovered_phases": [p["id"] for p in phases if p["status"] == "uncovered"],
        "inbox": inbox_view,
    }


def provenance_summary(
    env: Mapping[str, str] | None = None, tool_list: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """The ``provenance.family`` block of PyDeepMesh's PAIF reports.

    No command is run. ``PAIF_FAMILY=0`` returns None (no block). Any failure
    becomes ``{"error": ...}`` so the PAIF report is still written.
    """
    env = os.environ if env is None else env
    if env.get("PAIF_FAMILY", "").strip().lower() in _DISABLED:
        return None
    try:
        report = family_report(probe=False, env=env, tool_list=tool_list)
    except Exception as exc:  # the audit report must not fail over this
        return {"error": f"family scan failed: {exc}"}
    summary: dict[str, Any] = {
        "registry_version": report["registry_version"],
        "installed": [
            {"name": r["name"], "version": r["version"], "phases": r["phases"]}
            for r in report["tools"]
            if r["status"] not in _NOT_PRESENT
        ],
        "uncovered_phases": report["uncovered_phases"],
    }
    if report["inbox"]["path"]:
        summary["inbox"] = {
            name: {k: item["latest"][k] for k in ("generated_at", "command", "findings", "worst")}
            for name, item in report["inbox"]["reports"].items()
            if item["latest"]
        }
    return summary


# -- text -------------------------------------------------------------------


def _ago(seconds: int | None) -> str:
    if seconds is None:
        return "unknown age"
    if seconds < 0:
        return "in the future (clock skew)"
    for suffix, span in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= span:
            return f"{seconds // span}{suffix} ago"
    return f"{seconds}s ago"


def render_family_text(report: Mapping[str, Any]) -> str:
    """The report as the terminal shows it."""
    w = max(len(r["name"]) for r in report["tools"])
    pad = " " * w
    lines = [f"{report['family']} family, seen from {SELF_NAME} {report['self']['version'] or ''}"]
    if report.get("ownership"):
        lines.append(f"Who owns what: {report['ownership']}")
    lines += ["", f"Installed: {report['installed']} of {report['total']}"]
    label = {"this_tool": "this tool", "installed": "installed", "on_path": "on PATH"}
    for row in report["tools"]:
        if row["status"] in _NOT_PRESENT:
            continue
        lines.append(
            f"  {row['name']:<{w}}  {row['version'] or '?':<10} {label[row['status']]:<12} "
            f"{', '.join(row['phases'])}"
        )
        lines.append(f"  {pad}  {row['owns']}")
        if row.get("paif_command"):
            lines.append(f"  {pad}  PAIF: {row['paif_command']}")
    broken = [r for r in report["tools"] if r["status"] == "broken"]
    if broken:
        lines += ["", f"Found but not working: {len(broken)}"]
        for row in broken:
            lines += [
                f"  {row['name']:<{w}}  {row['path']}",
                f"  {pad}  {row['error']}; reinstall with: {row['install']}",
            ]
    missing = [r for r in report["tools"] if r["status"] == "missing"]
    if missing:
        iw = max(len(r["install"]) for r in missing)
        lines += ["", f"Not installed: {len(missing)}"]
        lines += [f"  {r['name']:<{w}}  {r['install']:<{iw}}  {r['owns']}" for r in missing]
    pw = max(len(p["name"]) for p in report["phases"])
    lines += ["", "Pipeline phases"]
    for phase in report["phases"]:
        if phase["covered_by"]:
            lines.append(f"  {phase['name']:<{pw}}  covered by {', '.join(phase['covered_by'])}")
        else:
            hint = f" (install {' or '.join(phase['would_cover'])})" if phase["would_cover"] else ""
            lines.append(f"  {phase['name']:<{pw}}  NOT COVERED{hint}")
    lines.append("")
    inbox = report["inbox"]
    if not inbox["path"]:
        lines.append(f"Findings inbox: {inbox['note']}")
        return "\n".join(lines) + "\n"
    lines.append(f"Findings inbox: {inbox['path']} ({inbox['source']})")
    if inbox.get("note"):
        lines.append(f"  {inbox['note']}")
    elif not inbox["reports"]:
        lines.append("  no reports from family tools yet")
    for name, item in sorted(inbox["reports"].items()):
        latest = item["latest"]
        if latest is None:
            lines.append(f"  {name:<{w}}  {item['reports']} report(s), none readable")
            continue
        counts = ", ".join(f"{n} {s}" for s, n in latest["by_severity"].items()) or "no findings"
        lines.append(
            f"  {name:<{w}}  {latest['command'] or '-':<10} {_ago(latest['age_seconds']):<14} "
            f"{counts}  ({item['reports']} report(s) in the inbox)"
        )
    lines += [f"  unreadable: {u['file']} ({u['reason']})" for u in inbox["unreadable"]]
    lines += [
        f"  {n} report(s) from {k}, which is not in the family list"
        for k, n in sorted(inbox["other_tools"].items())
    ]
    return "\n".join(lines) + "\n"
