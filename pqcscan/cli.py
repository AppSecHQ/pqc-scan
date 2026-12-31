"""Command line entry point.

    pqc-scan run <dir> --out <dir>        scan a source tree and write the report (local use)
    pqc-scan scan <dir> --out <raw>       scan stage only: run the scanners, write raw output
    pqc-scan report --raw <raw> --out <d> report stage only: validate raw output, write the report
    pqc-scan clone --slug o/r --sha <sha> --dest <dir>
    pqc-scan triage | authorize | notify  GitHub pipeline steps (read the event from the Actions environment)
    pqc-scan index <checkout> --repo o/r  rebuild README.md and index.json in a checkout of the reports branch
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import tempfile
from pathlib import Path

from . import __version__
from .config import LIMITS

_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.\-/#]+$")


def _url(value: str) -> str:
    if not _URL_RE.match(value):
        raise argparse.ArgumentTypeError("expected an https://github.com/ URL")
    return value


def _max_mb(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,6}", value) or not 1 <= int(value) <= LIMITS.max_repo_mb_override:
        raise argparse.ArgumentTypeError(f"must be a whole number from 1 to {LIMITS.max_repo_mb_override}")
    return int(value)


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--slug", help="owner/repo of the scanned repository, for permalinks")
    parser.add_argument("--sha", help="scanned commit SHA")
    parser.add_argument("--ref", help="branch or tag the commit was resolved from")


def _validated_target(args) -> tuple[str | None, str | None, str | None]:
    from .target import validate_ref, validate_sha, validate_slug

    slug = validate_slug(args.slug) if args.slug else None
    sha = validate_sha(args.sha) if args.sha else None
    ref = validate_ref(args.ref) if args.ref else None
    return slug, sha, ref


def _print_summary(summary: dict, out: Path) -> None:
    pqc, inventory = summary["pqc"], summary["inventory"]
    print(f"PQC findings: {pqc['total']} {pqc['by_severity'] or ''}")
    print(f"Inventory: {inventory['total']} assets {inventory['by_risk'] or ''}")
    for scanner in summary["scanners"]:
        print(f"  {scanner['name']}: {scanner['status']} {scanner.get('detail', '')}".rstrip())
    print(f"Report written to {out}")


def cmd_scan(args) -> int:
    from .scan import run_scan

    slug, sha, ref = _validated_target(args)
    meta = run_scan(Path(args.target), Path(args.out), slug, sha, ref)
    failed = [s["name"] for s in meta["scanners"] if s["status"] not in ("ok", "skipped")]
    for scanner in meta["scanners"]:
        print(f"{scanner['name']}: {scanner['status']} ({scanner['duration_s']}s) {scanner['detail']}".rstrip())
    # Partial results are still worth reporting; only a scan where nothing worked is an error.
    return 1 if len(failed) == len(meta["scanners"]) else 0


def cmd_report(args) -> int:
    from .report import build_report

    slug, sha, ref = _validated_target(args)
    pairs = (("issue", args.issue_url), ("run", args.run_url), ("report", args.report_url), ("index", args.index_url))
    links = {k: v for k, v in pairs if v}
    limits = dataclasses.replace(LIMITS, max_repo_mb=args.max_mb)
    summary = build_report(Path(args.raw), Path(args.out), slug, sha, ref, links, limits=limits)
    _print_summary(summary, Path(args.out))
    return 0


def cmd_run(args) -> int:
    from .report import build_report
    from .scan import run_scan

    slug, sha, ref = _validated_target(args)
    out = Path(args.out)
    with tempfile.TemporaryDirectory(prefix="pqcscan-raw-") as tmp:
        raw = Path(args.keep_raw) if args.keep_raw else Path(tmp)
        run_scan(Path(args.target), raw, slug, sha, ref)
        summary = build_report(raw, out, slug, sha, ref)
    (out / "comment.md").unlink(missing_ok=True)
    _print_summary(summary, out)
    return 0


def cmd_clone(args) -> int:
    from .target import TargetError, clone

    try:
        clone(args.slug, args.sha, Path(args.dest), args.max_mb)
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        Path(args.error_file).write_text(str(exc)) if args.error_file else None
        return 1
    return 0


def cmd_triage(args) -> int:
    from .pipeline import run_triage

    return run_triage()


def cmd_authorize(args) -> int:
    from .pipeline import run_authorize

    return run_authorize()


def cmd_notify(args) -> int:
    from .pipeline import run_notify

    return run_notify(args.issue, args.status, args.comment_file, args.reason_file, args.run_url)


def cmd_index(args) -> int:
    from .index import write_index
    from .target import validate_slug

    root = Path(args.root)
    if not (root / "reports").is_dir():
        print("error: no reports/ directory there; give the root of a checkout of the reports branch", file=sys.stderr)
        return 2
    entries, skipped = write_index(root, validate_slug(args.repo))
    for name in skipped:
        print(f"left out of the index: {name}", file=sys.stderr)
    print(f"indexed the latest report of {len(entries)} {'repository' if len(entries) == 1 else 'repositories'}")
    return 0


def cmd_tools(args) -> int:
    from .config import tools_lock

    print(json.dumps(tools_lock(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqc-scan", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"pqc-scan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="scan a source tree and write the report")
    p.add_argument("target")
    p.add_argument("--out", required=True)
    p.add_argument("--keep-raw", help="also keep the raw scanner output in this directory")
    _add_target_args(p)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("scan", help="run the scanners and write raw output")
    p.add_argument("target")
    p.add_argument("--out", required=True)
    _add_target_args(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("report", help="build the report from raw scanner output")
    p.add_argument("--raw", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--issue-url", type=_url)
    p.add_argument("--run-url", type=_url)
    p.add_argument("--report-url", type=_url)
    p.add_argument("--index-url", type=_url, help="page listing every completed scan, linked from the issue comment")
    p.add_argument("--max-mb", type=_max_mb, default=LIMITS.max_repo_mb, help="size limit the scan ran with, recorded in scan-meta.json")
    _add_target_args(p)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("clone", help="fetch one commit of a public GitHub repository, without executing anything")
    p.add_argument("--slug", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--dest", required=True)
    p.add_argument("--max-mb", type=_max_mb, default=LIMITS.max_repo_mb, help="largest checkout accepted, in MB")
    p.add_argument("--error-file", help="write a requester-safe error message here on failure")
    p.set_defaults(func=cmd_clone)

    sub.add_parser("triage", help="pipeline: validate a scan request issue").set_defaults(func=cmd_triage)
    sub.add_parser("authorize", help="pipeline: handle /approve, /reject and /rescan").set_defaults(func=cmd_authorize)
    p = sub.add_parser("notify", help="pipeline: post the result on the issue")
    p.add_argument("--issue", type=int, required=True)
    p.add_argument("--status", choices=("completed", "failed"), required=True)
    p.add_argument("--comment-file")
    p.add_argument("--reason-file")
    p.add_argument("--run-url", type=_url)
    p.set_defaults(func=cmd_notify)

    p = sub.add_parser("index", help="rebuild README.md and index.json in a checkout of the reports branch")
    p.add_argument("root", help="root of the checkout: the directory that contains reports/")
    p.add_argument("--repo", required=True, help="owner/name of the pqc-scan repository the links point to")
    p.set_defaults(func=cmd_index)

    sub.add_parser("tools", help="print the pinned tool versions").set_defaults(func=cmd_tools)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        from .target import TargetError

        if isinstance(exc, TargetError):
            print(f"error: {exc}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    sys.exit(main())
