"""The index of published reports: ``README.md`` and ``index.json`` at the root of the ``reports`` branch.

GitHub shows that README to anyone who opens the branch, so it is where a visitor learns which repositories have
been scanned. It is rebuilt from the files on the branch every time a report is published.

Those files were written by this pipeline, but they are derived from scanner output on hostile repositories, so
they are read as data under the rules of the report stage. A repository's name comes only from its directory
name, its commit only from a validated ``latest.json``, and from ``summary.json`` only a timestamp and three
integers are taken. No free text from the branch is rendered, and an entry that fails any check is left out.

This module needs only the standard library, so the index can be rebuilt by hand without installing anything.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .config import LIMITS, Limits
from .sanitize import md_code, md_text, to_int
from .target import SHA_RE, TargetError, validate_slug

INDEX_SCHEMA_VERSION = 1
REPORTS_BRANCH = "reports"
INVALID_NAME = "(a directory whose name is not a repository name)"
_TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


@dataclass(frozen=True)
class Entry:
    """The latest scan of one repository. Every field has been validated; none is free text."""

    slug: str
    sha: str
    scanned_at: str
    findings: int
    high: int
    assets: int


def latest_sha(data: object, slug: str) -> str | None:
    """The commit a parsed ``latest.json`` points to, or None unless it is well-formed.

    The pointer must name the repository's own directory for that commit, so a ``path`` that leads anywhere else
    (``../``, another repository, an absolute path) disqualifies the file rather than being followed.
    """
    if not isinstance(data, dict):
        return None
    sha = data.get("sha")
    if not isinstance(sha, str) or not SHA_RE.match(sha) or data.get("path") != f"reports/{slug}/{sha}":
        return None
    return sha


def _load_json(path: Path, max_bytes: int) -> object:
    """Parse a JSON file from the checkout, or None if it is missing, a symlink, oversized or malformed."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > max_bytes:
            return None
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return None


def _subdirs(path: Path) -> list[str]:
    """Names of the real directories inside ``path``, sorted. Symlinks are neither followed nor listed."""
    try:
        if path.is_symlink():
            return []
        with os.scandir(path) as found:
            return sorted(item.name for item in found if item.is_dir(follow_symlinks=False))
    except OSError:
        return []


def _timestamp(value: object) -> str | None:
    """``generated_at`` exactly as the report stage writes it (UTC, to the second), or None."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        return None
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return value


def _entry(root: Path, slug: str, limits: Limits) -> Entry | None:
    """The latest scan of one repository, or None when any part of it is missing or malformed."""
    repo_dir = root / "reports" / slug
    sha = latest_sha(_load_json(repo_dir / "latest.json", limits.max_latest_file_bytes), slug)
    if sha is None or (repo_dir / sha).is_symlink():
        return None
    summary = _load_json(repo_dir / sha / "summary.json", limits.max_summary_file_bytes)
    if not isinstance(summary, dict):
        return None
    pqc, inventory = summary.get("pqc"), summary.get("inventory")
    if not isinstance(pqc, dict) or not isinstance(inventory, dict):
        return None
    scanned_at = _timestamp(summary.get("generated_at"))
    findings, assets = to_int(pqc.get("total")), to_int(inventory.get("total"))
    # by_severity lists only the severities that occurred, so a missing "high" is zero, not an error.
    by_severity = pqc.get("by_severity")
    high = to_int(by_severity.get("high", 0)) if isinstance(by_severity, dict) else None
    if scanned_at is None or findings is None or assets is None or high is None or high > findings:
        return None
    return Entry(slug, sha, scanned_at, findings, high, assets)


def collect(root: Path, limits: Limits = LIMITS) -> tuple[list[Entry], list[str]]:
    """Every repository with a readable latest report, and the directories that were skipped.

    Entries are sorted newest scan first, then by repository name, so the same branch always gives the same
    index. Skipped directories are named only when the name is a valid ``owner/repo``; other names are never
    repeated, because they would end up in a workflow log.
    """
    entries: list[Entry] = []
    skipped: list[str] = []
    reports = root / "reports"
    for owner in _subdirs(reports):
        for name in _subdirs(reports / owner):
            try:
                slug = validate_slug(f"{owner}/{name}")
            except TargetError:
                skipped.append(INVALID_NAME)
                continue
            entry = _entry(root, slug, limits)
            if entry is None:
                skipped.append(slug)
            else:
                entries.append(entry)
    entries.sort(key=lambda e: (e.slug.lower(), e.slug))
    entries.sort(key=lambda e: e.scanned_at, reverse=True)  # stable, so ties stay in name order
    return entries, skipped


def _report_url(entry: Entry, base: str) -> str:
    return f"{base}/blob/{REPORTS_BRANCH}/reports/{entry.slug}/{entry.sha}"


def _row(entry: Entry, base: str) -> str:
    target = f"https://github.com/{entry.slug}"
    report = _report_url(entry, base)
    findings = f"{entry.findings}" + (f" ({entry.high} high)" if entry.high else "")
    return (
        f"| [{md_code(entry.slug)}]({target}) | [{md_code(entry.sha[:12])}]({target}/tree/{entry.sha}) "
        f"| {md_text(entry.scanned_at[:10])} | {findings} | {entry.assets} "
        f"| [report.md]({report}/report.md) | [cbom.cdx.json]({report}/cbom.cdx.json) |"
    )


def readme_md(entries: list[Entry], repo: str, limits: Limits = LIMITS) -> str:
    """The page GitHub shows for the ``reports`` branch. ``repo`` is the pqc-scan repository itself."""
    base = f"https://github.com/{validate_slug(repo)}"
    count = len(entries)
    lines = [
        "# pqc-scan reports",
        "",
        f"This branch holds the reports published by [pqc-scan]({base}#readme), which scans public repositories "
        "for quantum-vulnerable cryptography and writes a Cryptography Bill of Materials (CBOM) for each. To have "
        f"a repository scanned, [request a scan]({base}/issues/new?template=scan-request.yml).",
        "",
    ]
    if not entries:
        lines += ["No reports have been published yet.", ""]
    else:
        lines += [
            f"**{count} {'repository' if count == 1 else 'repositories'} scanned.** "
            "Each row is the latest scan of one repository, newest first.",
            "",
            "| Repository | Commit | Scanned | PQC findings | Cryptographic assets | Report | CBOM |",
            "|---|---|---|---:|---:|---|---|",
            *(_row(entry, base) for entry in entries[: limits.max_index_rows]),
            "",
        ]
        if count > limits.max_index_rows:
            lines += [f"{count - limits.max_index_rows} older scans are not shown here; `index.json` lists them all.", ""]
        lines += [
            "Findings are migration items, not vulnerabilities that can be exploited today. A short list can mean "
            "the scanners could not read the repository's languages; every report says how much of the code it covered.",
            "",
        ]
    lines += [
        "Every scan is kept at `reports/<owner>/<repo>/<sha>/`, and the `latest.json` beside those directories "
        f"names the most recent one. The same list is in [`index.json`]({base}/blob/{REPORTS_BRANCH}/index.json) "
        "for tools. This page is rebuilt whenever a report is published, so changes made to it by hand are "
        "overwritten. If a report about your repository should come down, "
        f"[ask for its removal]({base}/issues/new?template=report-removal.yml).",
    ]
    return "\n".join(lines) + "\n"


def index_json(entries: list[Entry], repo: str) -> dict:
    """The same list for tools. It carries no timestamp of its own, so an unchanged branch gives an unchanged file."""
    base = f"https://github.com/{validate_slug(repo)}"
    return {
        "schema_version": INDEX_SCHEMA_VERSION,
        "publisher": repo,
        "branch": REPORTS_BRANCH,
        "count": len(entries),
        "reports": [
            {
                "repository": entry.slug,
                "repository_url": f"https://github.com/{entry.slug}",
                "sha": entry.sha,
                "scanned_at": entry.scanned_at,
                "pqc_findings": entry.findings,
                "pqc_findings_high": entry.high,
                "crypto_assets": entry.assets,
                "path": f"reports/{entry.slug}/{entry.sha}",
                "report_url": f"{_report_url(entry, base)}/report.md",
                "cbom_url": f"{_report_url(entry, base)}/cbom.cdx.json",
                "summary_url": f"{_report_url(entry, base)}/summary.json",
            }
            for entry in entries
        ],
    }


def _write(path: Path, text: str) -> None:
    """Write a regular file. A symlink left at that name in the checkout is removed, never written through."""
    if path.is_symlink():
        path.unlink()
    path.write_text(text, encoding="utf-8")


def write_index(root: Path, repo: str, limits: Limits = LIMITS) -> tuple[list[Entry], list[str]]:
    """Rebuild ``README.md`` and ``index.json`` at the root of a checkout of the reports branch."""
    entries, skipped = collect(root, limits)
    readme = readme_md(entries, repo, limits)
    data = json.dumps(index_json(entries, repo), indent=2) + "\n"
    _write(root / "README.md", readme)
    _write(root / "index.json", data)
    return entries, skipped
