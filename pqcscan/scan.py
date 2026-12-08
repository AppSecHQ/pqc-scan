"""Scan stage: run every scanner over a source tree and write their raw output plus metadata.

The output directory is an untrusted artifact. It is produced by tools that parsed hostile input, so the report
stage (report.py) validates everything it reads from it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, languages, scanners
from .config import LIMITS, Limits, ToolPaths

RAW_SCHEMA_VERSION = 1


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_scan(
    target: Path,
    out: Path,
    slug: str | None = None,
    sha: str | None = None,
    ref: str | None = None,
    tools: ToolPaths | None = None,
    limits: Limits = LIMITS,
) -> dict:
    target = target.resolve()
    out.mkdir(parents=True, exist_ok=True)
    out = out.resolve()
    started = utcnow()

    langs = languages.detect(target)
    (out / "languages.json").write_text(json.dumps(langs, indent=2))

    statuses = scanners.run_all(target, out, langs, tools, limits)

    meta = {
        "schema_version": RAW_SCHEMA_VERSION,
        "pqcscan_version": __version__,
        "target": {"slug": slug, "sha": sha, "ref": ref, "path": str(target), "name": target.name},
        "started_at": started,
        "finished_at": utcnow(),
        "tools": scanners.tool_versions(tools),
        "scanners": [s.to_dict() for s in statuses],
    }
    (out / "scan-meta.json").write_text(json.dumps(meta, indent=2))
    return meta
