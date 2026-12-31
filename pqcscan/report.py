"""Report stage: turn a raw scan directory into the published report.

The raw directory was written by scanners that parsed a hostile repository, so it is treated as untrusted
input: sizes are capped, every value is validated, and nothing from it is executed or interpolated.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import languages, pqnames, render, sarif
from . import summary as summary_mod
from .cbom import derive, merge
from .config import LIMITS, Limits, tools_lock
from .findings import mark_hybrid, normalize_pqc, normalize_weak
from .sanitize import clean_text
from .target import REF_RE, SHA_RE, SLUG_RE

SCANNERS = ("bearer-pqc", "bearer-weak", "cbomkit", "theia", pqnames.SCANNER)
_STATUSES = {"ok", "failed", "timeout", "skipped"}
_KNOWN_LANGUAGES = set(languages.EXTENSIONS.values())


def _load_json(path: Path, limits: Limits) -> object:
    """Parse a JSON file from the raw directory, or None if it is missing, oversized or malformed."""
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > limits.max_raw_file_bytes:
            return None
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return None


def _scanner_statuses(meta: object) -> list[dict]:
    reported = {}
    if isinstance(meta, dict) and isinstance(meta.get("scanners"), list):
        for item in meta["scanners"]:
            if isinstance(item, dict) and item.get("name") in SCANNERS:
                duration = item.get("duration_s")
                reported[item["name"]] = {
                    "name": item["name"],
                    "status": item["status"] if item.get("status") in _STATUSES else "failed",
                    "duration_s": round(float(duration), 1) if isinstance(duration, (int, float)) and 0 <= duration < 1e6 else 0,
                    "detail": clean_text(item.get("detail"), 80),
                }
    return [reported.get(name, {"name": name, "status": "missing", "duration_s": 0, "detail": ""}) for name in SCANNERS]


def _coverage(raw: object) -> dict:
    sizes, files = {}, {}
    if isinstance(raw, dict) and isinstance(raw.get("languages"), list):
        for row in raw["languages"]:
            if isinstance(row, dict) and row.get("name") in _KNOWN_LANGUAGES:
                size, count = row.get("bytes"), row.get("files")
                if isinstance(size, int) and 0 <= size < 1 << 50:
                    sizes[row["name"]] = size
                    files[row["name"]] = count if isinstance(count, int) and 0 <= count < 1 << 32 else None
    return languages.breakdown_from_bytes(sizes, files)


def _tools(meta: object) -> dict[str, str]:
    """Tool versions. Pinned values are authoritative; the scan may only refine the Bearer version string."""
    lock = tools_lock()
    tools = {
        "bearer": lock["bearer"]["version"],
        "pqc-rules": lock["pqc_rules"]["commit"],
        "bearer-rules": lock["bearer_rules"]["version"],
        "cbomkit-action": lock["cbomkit_action"]["version"],
        "cbomkit-theia": lock["cbomkit_theia"]["version"],
    }
    if isinstance(meta, dict) and isinstance(meta.get("tools"), dict):
        reported = meta["tools"].get("bearer")
        if isinstance(reported, str) and reported.replace(".", "").isdigit() and len(reported) < 20:
            tools["bearer"] = reported
    return tools


def _target(meta: object, slug: str | None, sha: str | None, ref: str | None) -> dict:
    """The scanned target. In the hosted pipeline slug and sha come from the approval, never from the artifact."""
    recorded = meta.get("target") if isinstance(meta, dict) and isinstance(meta.get("target"), dict) else {}
    if slug is None and sha is None:
        slug = recorded.get("slug") if isinstance(recorded.get("slug"), str) and SLUG_RE.match(recorded["slug"]) else None
        sha = recorded.get("sha") if isinstance(recorded.get("sha"), str) and SHA_RE.match(recorded["sha"]) else None
        ref = recorded.get("ref") if isinstance(recorded.get("ref"), str) and REF_RE.match(recorded["ref"]) else None
    return {
        "slug": slug,
        "url": f"https://github.com/{slug}" if slug else None,
        "sha": sha,
        "ref": ref,
        "name": clean_text(recorded.get("name"), 100) or None,
        "path": recorded.get("path") if isinstance(recorded.get("path"), str) else None,
    }


def build_report(
    raw: Path,
    out: Path,
    slug: str | None = None,
    sha: str | None = None,
    ref: str | None = None,
    links: dict | None = None,
    limits: Limits = LIMITS,
    now: datetime | None = None,
) -> dict:
    """Write the report directory and return the summary. Raises merge.CbomError if the CBOM is invalid."""
    now = now or datetime.now(timezone.utc)
    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = _load_json(raw / "scan-meta.json", limits)
    target = _target(meta, slug, sha, ref)
    scanners = _scanner_statuses(meta)
    status = {s["name"]: s["status"] for s in scanners}
    tools = _tools(meta)
    coverage = _coverage(_load_json(raw / "languages.json", limits))
    prefixes = [target["path"]] if target["path"] else []

    def output(name: str, scanner: str) -> object:
        return _load_json(raw / name, limits) if status[scanner] == "ok" else None

    findings, dropped = normalize_pqc(output("bearer-pqc.json", "bearer-pqc"), prefixes, limits)
    weak_hits, _ = normalize_weak(output("bearer-weak.json", "bearer-weak"), prefixes, limits)
    raw_names = output("pq-names.json", pqnames.SCANNER)
    name_hits, _ = pqnames.normalize(raw_names, limits.max_findings)
    # Classical key exchange inside a hybrid is not the risk the rule describes: mark it before anything counts it.
    mark_hybrid(findings, {h.path.rpartition("/")[0] for h in name_hits if h.name in pqnames.HYBRID_KEMS})
    derived = [d for f in findings for d in derive.from_finding(f)] + [d for h in weak_hits for d in derive.from_weak_hit(h)]
    derived += [derive.from_name_hit(h) for h in name_hits]

    sources = {"cbomkit": output("cbomkit.json", "cbomkit"), "theia": output("theia.json", "theia")}
    unreadable = [n for n in ("cbomkit", "theia") if sources[n] is None]
    unreadable += [] if isinstance(raw_names, dict) else [pqnames.SCANNER]
    for name in unreadable:
        if status[name] == "ok":
            # The scanner said it succeeded but its output is unreadable: report that, do not call it clean.
            next(s for s in scanners if s["name"] == name).update(status="failed", detail="unreadable output")
    cbom, cbom_stats = merge.build(target, sources, derived, tools, limits, now)

    public_target = {k: v for k, v in target.items() if k != "path"}
    summary = summary_mod.build(public_target, tools, scanners, coverage, findings, dropped, cbom, cbom_stats, generated_at, links or {})
    views = summary_mod.asset_views(cbom)

    out.mkdir(parents=True, exist_ok=True)

    def write(name: str, data: object) -> None:
        text = data if isinstance(data, str) else json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        (out / name).write_text(text, encoding="utf-8")

    write("report.md", render.report_md(summary, findings, views, limits))
    write("comment.md", render.comment_md(summary, findings, limits))
    write("summary.json", summary)
    write("cbom.cdx.json", cbom)
    write("pqc.sarif", sarif.build(findings, public_target, tools))
    write("pqc-findings.json", {"schema_version": 1, "target": public_target, "tools": tools, "findings": [f.to_dict() for f in findings]})
    write("scan-meta.json", {
        "schema_version": 1, "target": public_target, "generated_at": generated_at, "tools": tools, "scanners": scanners,
        "started_at": clean_text(meta.get("started_at"), 30) if isinstance(meta, dict) else "",
        "limits": {"max_repo_mb": limits.max_repo_mb, "max_findings": limits.max_findings, "max_components": limits.max_components},
    })  # fmt: skip
    return summary
