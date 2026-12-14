"""A minimal, dependency-free writer for PAIF 1.0 documents.

PAIF (Pipeline Assurance Interchange Format) is a versioned JSON interchange
format for pipeline findings; its schema is vendored in
``tests/schemas/paif-1.0.schema.json`` and every document written here is
validated against it in the tests. This module implements the format; it
does not import or require any other project.

Environment (all optional):

* ``TRACEPARENT``: a W3C trace context; the document joins that trace.
* ``PAIF_CORRELATION_ID``: overrides the correlation id (default: trace id).
* ``PAIF_OUTPUT_DIR``: also drop a copy here, named
  ``<tool>-<generated_at>-<span_id>.paif.json`` (a shared "inbox" directory).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

PAIF_VERSION = "1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")
_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


def fingerprint(tool: str, rule_id: str, resource_id: str, discriminator: str = "") -> str:
    """Stable identity of a finding across runs (and across tools that use PAIF)."""
    joined = "\x1f".join((tool, rule_id, resource_id, discriminator))
    return "sha256:" + hashlib.sha256(joined.encode("utf-8")).hexdigest()


def _now() -> str:
    now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    return now.isoformat().replace("+00:00", "Z")


def _trace(environ: Mapping[str, str]) -> dict[str, str]:
    span = secrets.token_hex(8)
    match = _TRACEPARENT.match(environ.get("TRACEPARENT", "").strip().lower())
    if match and set(match.group(1)) != {"0"} and set(match.group(2)) != {"0"}:
        return {"trace_id": match.group(1), "span_id": span, "parent_span_id": match.group(2)}
    return {"trace_id": secrets.token_hex(16), "span_id": span}


def _input(path: str) -> dict[str, Any]:
    entry: dict[str, Any] = {"path": path}
    p = Path(path)
    if p.is_file():
        entry["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        entry["size"] = p.stat().st_size
    return entry


class PaifDocument:
    """One run's findings and counts."""

    def __init__(
        self,
        tool: str,
        version: str,
        *,
        command: Sequence[str] = (),
        inputs: Sequence[str] = (),
        scope_key: str | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        env = os.environ if environ is None else environ
        self.tool = tool
        self.version = version
        self.trace = _trace(env)
        self.correlation_id = env.get("PAIF_CORRELATION_ID") or self.trace["trace_id"]
        self.generated_at = _now()
        self.scope: dict[str, Any] = {"mode": "batch"}
        if scope_key:
            self.scope["key"] = scope_key
        self.provenance = {"command": list(command), "inputs": [_input(p) for p in inputs]}
        self.findings: list[dict[str, Any]] = []
        self.counts: list[dict[str, Any]] = []

    def add(
        self,
        rule_id: str,
        severity: str,
        category: str,
        resource_id: str,
        message: str,
        *,
        evidence: Mapping[str, Any] | None = None,
        recommendation: str | None = None,
        related: Sequence[Mapping[str, Any]] = (),
        discriminator: str = "",
        resource_name: str = "",
        path: str | None = None,
        line: int | None = None,
    ) -> None:
        if severity not in SEVERITIES:
            raise ValueError(f"unknown PAIF severity {severity!r}; expected one of {SEVERITIES}")
        resource: dict[str, Any] = {"id": resource_id, "type": resource_id.split(":", 1)[0]}
        if resource_name:
            resource["name"] = resource_name
        if path:
            resource["location"] = {"path": path, **({"line": line} if line else {})}
        self.findings.append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "category": category,
                "resource": resource,
                "message": message,
                "evidence": dict(evidence or {}),
                "recommendation": recommendation,
                "related_resources": [dict(r) for r in related],
                "fingerprint": fingerprint(self.tool, rule_id, resource_id, discriminator),
            }
        )

    def count(self, resource_id: str, value: int, stage: str = "input") -> None:
        self.counts.append({"resource": resource_id, "count": int(value), "stage": stage})

    @property
    def worst(self) -> str | None:
        ranks = [SEVERITIES.index(f["severity"]) for f in self.findings]
        return SEVERITIES[min(ranks)] if ranks else None

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "paif_version": PAIF_VERSION,
            "tool": {"name": self.tool, "version": self.version},
            "generated_at": self.generated_at,
            "correlation_id": self.correlation_id,
            "trace": dict(self.trace),
            "scope": dict(self.scope),
            "provenance": self.provenance,
            "findings": self.findings,
        }
        if self.counts:
            doc["counts"] = self.counts
        return doc

    def dumps(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str) + "\n"

    def write(self, path: str | None) -> None:
        """Write to ``path`` (atomically) or stdout, plus the inbox copy if configured."""
        text = self.dumps()
        inbox = os.environ.get("PAIF_OUTPUT_DIR")
        if inbox:
            stamp = re.sub(r"[^0-9A-Za-z]", "", self.generated_at)
            name = f"{self.tool.lower()}-{stamp}-{self.trace['span_id']}.paif.json"
            _atomic_write(Path(inbox) / name, text)
        if not path or path == "-":
            sys.stdout.write(text)
            return
        _atomic_write(Path(path), text)


def _atomic_write(target: Path, text: str) -> None:
    try:
        if target.exists() and not target.is_file():  # /dev/null, a pipe
            with target.open("w", encoding="utf-8") as handle:
                handle.write(text)
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(target)
    except OSError as exc:
        raise OSError(
            f"could not write the PAIF document to {target}: {exc.strerror or exc}. "
            "Check that the directory is writable, or pass another --output."
        ) from exc
