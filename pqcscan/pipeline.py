"""The GitHub request pipeline: triage a scan request, authorize a command, post the result.

Every function here handles text typed by anonymous users. The rules:

* The event is read from ``GITHUB_EVENT_PATH`` in Python. Workflows never interpolate event fields into shell.
* A request is reduced to ``owner/repo`` plus a commit SHA, both validated and confirmed through the API, before
  anything else happens. Only those values travel onward.
* What gets scanned is what the triage comment showed. ``/approve`` is refused if the issue changed afterwards.
* Authorization is a live permission check on the commenter, not a list of names.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from . import languages
from .config import LIMITS, Limits
from .github import GitHub, GitHubError
from .index import latest_sha
from .sanitize import md_code, md_text
from .target import SHA_RE, SLUG_RE, TargetError, parse_request, validate_ref

L_REQUEST = "scan-request"
L_AWAITING = "awaiting-approval"
L_SCANNING = "scanning"
L_COMPLETED = "scan-completed"
L_FAILED = "scan-failed"
L_REJECTED = "scan-rejected"

MARKER_RE = re.compile(r"<!-- pqc-scan:triage (\{.*?\}) -->")
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
FORM_HEADING = "### Repository URL"
_KNOWN_LANGUAGES = set(languages.EXTENSIONS.values())

_EDIT_QUERY = """
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) { issue(number: $number) { lastEditedAt } }
}"""


def bot_login() -> str:
    return os.environ.get("PQCSCAN_BOT_LOGIN", "github-actions[bot]")


def _labels(issue: dict) -> set[str]:
    return {label.get("name") for label in issue.get("labels", []) if isinstance(label, dict)}


def _time(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


class Issue:
    """Comment and label operations on one issue of the pqc-scan repository."""

    def __init__(self, gh: GitHub, repo: str, number: int):
        if not SLUG_RE.match(repo) or not isinstance(number, int):
            raise ValueError("invalid issue reference")
        self.gh, self.repo, self.number = gh, repo, number
        self.path = f"/repos/{repo}/issues/{number}"

    def comment(self, body: str) -> None:
        self.gh.post(f"{self.path}/comments", {"body": body[:65000]})

    def set_labels(self, add: tuple[str, ...] = (), remove: tuple[str, ...] = ()) -> None:
        for label in remove:
            self.gh.delete(f"{self.path}/labels/{quote(label)}")
        if add:
            self.gh.post(f"{self.path}/labels", {"labels": list(add)})

    def set_state(self, state: str, reason: str | None = None) -> None:
        body = {"state": state}
        if reason:
            body["state_reason"] = reason
        self.gh.patch(self.path, body)


# -- triage ---------------------------------------------------------------------------------------------------


@dataclass
class Triage:
    accepted: bool
    comment: str
    record: dict | None = None


def _rejected(reason: str) -> Triage:
    body = (
        "### Scan request not accepted\n\n"
        f"{reason}\n\n"
        "Edit this issue to correct the request and it will be checked again."
    )
    return Triage(False, body)


def _latest_report(gh: GitHub, repo: str, slug: str, limits: Limits) -> str | None:
    """The commit of the newest published report for ``slug``, read from ``latest.json`` on the reports branch.

    The file is data derived from earlier scans, so it is checked like any other: small, valid JSON, a valid SHA,
    and a path inside the repository's own report directory. The note it feeds is a convenience, so anything
    else, an API error included, means "no earlier report" and triage carries on.
    """
    try:
        found = gh.try_get(f"/repos/{repo}/contents/reports/{slug}/latest.json", ref="reports")
    except GitHubError:
        return None
    if not isinstance(found, dict) or found.get("encoding") != "base64" or not isinstance(found.get("content"), str):
        return None
    try:
        raw = base64.b64decode(found["content"])
        return latest_sha(json.loads(raw), slug) if len(raw) <= limits.max_latest_file_bytes else None
    except (ValueError, RecursionError):
        return None


def triage(gh: GitHub, repo: str, issue: dict, limits: Limits = LIMITS) -> Triage:
    """Validate a scan request. Reads the target's metadata through the API; fetches none of its code."""
    try:
        request = parse_request(issue.get("body") or "")
    except TargetError as exc:
        return _rejected(str(exc))

    meta = gh.try_get(f"/repos/{request.slug}")
    if not isinstance(meta, dict):
        return _rejected("The repository was not found. Only public GitHub repositories can be scanned.")
    slug = meta.get("full_name")
    if meta.get("private") or meta.get("visibility") not in (None, "public") or not isinstance(slug, str) or not SLUG_RE.match(slug):
        return _rejected("Only public GitHub repositories can be scanned.")
    if meta.get("disabled"):
        return _rejected("The repository is disabled.")
    # GitHub's figure counts the whole history. The scan fetches one commit, so this is only an upper bound:
    # the limit is enforced on the checkout itself (target.clone), and triage just warns.
    size = meta.get("size")
    size_mb = size / 1024 if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 0.0

    ref = request.ref or meta.get("default_branch")
    try:
        ref = validate_ref(ref or "")
    except TargetError:
        return _rejected("The repository's default branch has a name this pipeline does not accept. Please give a commit SHA as the git ref.")
    commit = gh.try_get(f"/repos/{slug}/commits/{quote(ref, safe='')}")
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        return _rejected(f"The git ref {md_code(ref)} was not found in the repository.")

    author = (issue.get("user") or {}).get("login", "")
    if LOGIN_RE.match(author):
        open_requests = gh.get(f"/repos/{repo}/issues", state="open", labels=L_REQUEST, creator=author, per_page=30)
        others = [i for i in open_requests if isinstance(i, dict) and i.get("number") != issue.get("number") and "pull_request" not in i]
        if len(others) >= limits.open_requests_per_requester:
            return _rejected(
                f"You already have {len(others)} open scan requests; the limit is {limits.open_requests_per_requester}. "
                "Please wait for those to finish."
            )

    stats = gh.try_get(f"/repos/{slug}/languages")
    sizes = {k: v for k, v in stats.items() if k in _KNOWN_LANGUAGES and isinstance(v, int)} if isinstance(stats, dict) else {}
    coverage = languages.breakdown_from_bytes(sizes)

    existing = gh.try_get(f"/repos/{repo}/contents/reports/{slug}/{sha}/summary.json", ref="reports")
    latest = _latest_report(gh, repo, slug, limits)

    record = {"v": 1, "repo": slug, "repo_id": meta.get("id") if isinstance(meta.get("id"), int) else 0, "sha": sha, "ref": ref}
    notes = [n for n, on in (("archived", meta.get("archived")), ("fork", meta.get("fork"))) if on]
    lines = [
        "### Scan request triage",
        "",
        "| | |",
        "|---|---|",
        f"| Repository | [{md_code(slug)}](https://github.com/{slug})" + (f" ({', '.join(notes)})" if notes else "") + " |",
        f"| Commit | [{md_code(sha[:12])}](https://github.com/{slug}/tree/{sha}) on {md_code(ref)} |",
        f"| Size | {size_mb:.0f} MB including history |",
        "",
    ]
    if size_mb > limits.max_repo_mb:
        lines += [
            f"**Large repository.** GitHub reports {size_mb:.0f} MB including history. The scan fetches one commit; "
            f"if those files come to more than {limits.max_repo_mb} MB, the scan stops after cloning and reports "
            f"that here. An admin can raise the limit for one scan with `/approve max-mb=N`, up to "
            f"{limits.max_repo_mb_override}.",
            "",
        ]
    if coverage["languages"]:
        lines += [
            f"The PQC rules can read **{coverage['pqc_rules_percent']}%** of the code and the source-level inventory "
            f"scanner **{coverage['cbomkit_percent']}%**, going by GitHub's language statistics.",
            "",
            "| Language | Share of code | PQC findings | Source inventory |",
            "|---|---:|---|---|",
        ]
        for row in coverage["languages"][:8]:
            pqc = "covered" if "bearer-pqc-rules" in row["scanners"] else "**not covered**"
            inv = "covered" if "cbomkit" in row["scanners"] else ("rule-derived only" if "bearer-pqc-rules" in row["scanners"] else "**not covered**")
            lines.append(f"| {md_text(row['name'])} | {row['percent']}% | {pqc} | {inv} |")
        lines.append("")
        if coverage["pqc_rules_percent"] < 50:
            lines += ["> Most of this repository is in languages the scanners do not read. The report will say so, and will be thin.", ""]
    else:
        lines += ["> GitHub reports no source code in a programming language for this repository. The report will likely be empty.", ""]
    if existing is not None:
        lines += [f"A report for this exact commit already exists: [view it](https://github.com/{repo}/tree/reports/reports/{slug}/{sha}).", ""]
    if latest is not None and latest != sha:
        lines += [
            f"The latest published report for this repository is for a different commit, {md_code(latest[:12])}: "
            f"[view it](https://github.com/{repo}/tree/reports/reports/{slug}/{latest}).",
            "",
        ]
    lines += [
        "A repository admin can start the scan by commenting `/approve`, or decline with `/reject <reason>`.",
        "",
        f"<!-- pqc-scan:triage {json.dumps(record, separators=(',', ':'), sort_keys=True)} -->",
    ]
    return Triage(True, "\n".join(lines), record)


def _event() -> dict:
    return json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())


def run_triage() -> int:
    event = _event()
    issue = event.get("issue") or {}
    labels = _labels(issue)
    if "pull_request" in issue or issue.get("state") != "open":
        return 0
    if L_REQUEST not in labels and FORM_HEADING not in (issue.get("body") or ""):
        return 0
    if labels & {L_SCANNING, L_COMPLETED}:
        return 0  # already approved; edits no longer change what is scanned
    if event.get("action") == "edited" and "body" not in (event.get("changes") or {}):
        return 0
    if (issue.get("user") or {}).get("type") == "Bot":
        return 0

    gh = GitHub()
    repo = os.environ["GITHUB_REPOSITORY"]
    handle = Issue(gh, repo, issue["number"])
    try:
        result = triage(gh, repo, issue)
    except GitHubError as exc:
        print(f"triage failed: {exc}", file=sys.stderr)
        handle.comment("### Scan request triage\n\nThe request could not be checked because the GitHub API returned an error. Edit the issue to try again.")
        return 1
    handle.comment(result.comment)
    if result.accepted:
        handle.set_labels(add=(L_REQUEST, L_AWAITING), remove=(L_REJECTED,))
    else:
        handle.set_labels(add=(L_REQUEST, L_REJECTED), remove=(L_AWAITING,))
    return 0


# -- authorize ------------------------------------------------------------------------------------------------


@dataclass
class Decision:
    action: str  # none | reject | scan
    comment: str | None = None
    record: dict | None = None
    add: tuple[str, ...] = ()
    remove: tuple[str, ...] = ()
    close: bool = False
    reopen: bool = False


_MAX_MB_RE = re.compile(r"^max-mb=([0-9]{1,6})$")


def parse_command(body: str) -> tuple[str, str] | None:
    """``/approve``, ``/rescan`` or ``/reject <reason>`` as the first line of a comment.

    ``/approve`` and ``/rescan`` take one optional argument, ``max-mb=N``. Anything that starts with
    ``max-mb`` is returned for :func:`parse_max_mb` to judge, so a mistyped override gets an answer; any
    other trailing text means the line is not a command.
    """
    lines = (body or "").strip().splitlines()
    first = lines[0].strip() if lines else ""
    if first in ("/approve", "/rescan"):
        return first[1:], ""
    verb, _, rest = first.partition(" ")
    if verb in ("/approve", "/rescan") and rest.strip().startswith("max-mb"):
        return verb[1:], rest.strip()
    if first == "/reject" or first.startswith("/reject "):
        return "reject", first[len("/reject") :].strip()
    return None


def parse_max_mb(argument: str, limits: Limits = LIMITS) -> int | None:
    """The size limit asked for by ``max-mb=N``, or None if it is malformed or outside 1..ceiling."""
    match = _MAX_MB_RE.match(argument)
    if not match:
        return None
    value = int(match.group(1))
    return value if 1 <= value <= limits.max_repo_mb_override else None


def latest_triage(comments: list[dict]) -> tuple[dict, datetime] | None:
    """The most recent accepted-triage record posted by the pipeline's own account."""
    for comment in reversed(comments):
        user = comment.get("user") or {}
        if user.get("login") != bot_login() or user.get("type") != "Bot":
            continue
        match = MARKER_RE.search(comment.get("body") or "")
        if not match:
            if (comment.get("body") or "").startswith("### Scan request not accepted"):
                return None  # the latest triage rejected the request
            continue
        try:
            record = json.loads(match.group(1))
        except ValueError:
            return None
        created = _time(comment.get("created_at"))
        if (
            isinstance(record, dict) and isinstance(record.get("repo"), str) and SLUG_RE.match(record["repo"])
            and isinstance(record.get("sha"), str) and SHA_RE.match(record["sha"]) and created is not None
        ):  # fmt: skip
            return record, created
        return None
    return None


_NOT_TRIAGED = (
    "Triage has not accepted this request, so there is nothing to approve or repeat yet. To run triage again, "
    "edit the issue (any change will do) or close and reopen it. When the new triage comment shows the "
    "repository and commit, a repository admin can `/approve`."
)


def authorize(gh: GitHub, repo: str, event: dict, limits: Limits = LIMITS) -> Decision:
    issue, comment = event.get("issue") or {}, event.get("comment") or {}
    command = parse_command(comment.get("body") or "")
    labels = _labels(issue)
    if command is None or "pull_request" in issue or L_REQUEST not in labels:
        return Decision("none")
    verb, argument = command
    login = (comment.get("user") or {}).get("login", "")
    if not LOGIN_RE.match(login):
        return Decision("none")

    permission = gh.try_get(f"/repos/{repo}/collaborators/{login}/permission")
    if not isinstance(permission, dict) or permission.get("permission") != "admin":
        return Decision("none", comment=f"Sorry @{login}, only an admin of this repository can use `/{verb}`.")

    if verb == "reject":
        if issue.get("state") != "open" or labels & {L_SCANNING, L_COMPLETED}:
            return Decision("none", comment="This request is not waiting for approval, so there is nothing to reject.")
        reason = f"\n\nReason: {md_text(argument, 500)}" if argument else ""
        return Decision(
            "reject", comment=f"Scan request declined by @{login}.{reason}",
            add=(L_REJECTED,), remove=(L_AWAITING, L_FAILED), close=True,
        )  # fmt: skip

    max_mb = limits.max_repo_mb
    if argument:
        override = parse_max_mb(argument, limits)
        if override is None:
            return Decision(
                "none",
                comment=f"The size limit could not be read, so nothing was started. Use `/{verb} max-mb=N`, where N "
                f"is a whole number of megabytes from 1 to {limits.max_repo_mb_override}.",
            )
        max_mb = override

    if L_SCANNING in labels:
        return Decision("none", comment="A scan of this request is already running.")
    # Each refusal names the step that does work from here, so the two commands never point at each other.
    scanned = bool(labels & {L_COMPLETED, L_FAILED})
    awaiting = issue.get("state") == "open" and L_AWAITING in labels
    if verb == "approve" and not awaiting:
        if scanned:
            return Decision("none", comment="This request is not waiting for approval. Use `/rescan` to repeat a finished or failed scan.")
        return Decision("none", comment=_NOT_TRIAGED)
    if verb == "rescan" and not scanned:
        if awaiting:
            return Decision("none", comment="There is no finished or failed scan to repeat. Use `/approve` to start the first one.")
        return Decision("none", comment=_NOT_TRIAGED)

    found = latest_triage(gh.paginate(f"/repos/{repo}/issues/{issue['number']}/comments"))
    if found is None:
        return Decision("none", comment="This request has no accepted triage yet. Wait for the triage comment, then approve.")
    record, triaged_at = found

    owner, name = repo.split("/", 1)
    data = gh.graphql(_EDIT_QUERY, {"owner": owner, "name": name, "number": issue["number"]})
    edited_at = _time((((data.get("repository") or {}).get("issue")) or {}).get("lastEditedAt"))
    if edited_at is not None and edited_at > triaged_at:
        return Decision(
            "none",
            comment="The issue was edited after it was triaged, so the approval does not apply. "
            "Wait for the new triage comment, check the target it shows, then approve again.",
        )

    ref = record.get("ref") if isinstance(record.get("ref"), str) else ""
    try:
        ref = validate_ref(ref)
    except TargetError:
        ref = ""
    record = {"repo": record["repo"], "sha": record["sha"], "ref": ref, "max_mb": max_mb}
    override_note = f" Size limit for this scan: {max_mb} MB." if max_mb != limits.max_repo_mb else ""
    return Decision(
        "scan",
        comment=f"Scan approved by @{login}. Scanning {md_code(record['repo'])} at {md_code(record['sha'][:12])}."
        f"{override_note} The report will be posted here when it is ready.",
        record=record, add=(L_SCANNING,), remove=(L_AWAITING, L_FAILED, L_COMPLETED), reopen=issue.get("state") != "open",
    )  # fmt: skip


def _write_outputs(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{key}={value}" for key, value in values.items()]
    if any("\n" in line or "\r" in line for line in lines):
        raise ValueError("refusing to write a multi-line output")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def run_authorize() -> int:
    event = _event()
    gh = GitHub()
    repo = os.environ["GITHUB_REPOSITORY"]
    decision = authorize(gh, repo, event)
    number = (event.get("issue") or {}).get("number")
    if isinstance(number, int) and (decision.comment or decision.add or decision.remove):
        handle = Issue(gh, repo, number)
        if decision.reopen:
            handle.set_state("open")
        if decision.comment:
            handle.comment(decision.comment)
        handle.set_labels(add=decision.add, remove=decision.remove)
        if decision.close:
            handle.set_state("closed", "not_planned")
    outputs = {"action": decision.action}
    if decision.action == "scan" and decision.record:
        outputs |= {
            "slug": decision.record["repo"], "sha": decision.record["sha"], "ref": decision.record["ref"],
            "issue": str(number), "max_mb": str(int(decision.record["max_mb"])),
        }  # fmt: skip
    _write_outputs(outputs)
    return 0


# -- notify ---------------------------------------------------------------------------------------------------


def run_notify(number: int, status: str, comment_file: str | None, reason_file: str | None, run_url: str | None) -> int:
    gh = GitHub()
    handle = Issue(gh, os.environ["GITHUB_REPOSITORY"], number)
    if status == "completed" and comment_file and Path(comment_file).is_file():
        handle.comment(Path(comment_file).read_text(encoding="utf-8"))
        handle.set_labels(add=(L_COMPLETED,), remove=(L_SCANNING,))
        handle.set_state("closed", "completed")
        return 0
    reason = ""
    if reason_file and Path(reason_file).is_file():
        # Written by the scan job, which handled the target: untrusted, so escaped like any scanner output.
        reason = md_text(Path(reason_file).read_text(encoding="utf-8", errors="replace"), 300)
    body = "### Scan did not complete\n\n" + (f"{reason}\n\n" if reason else "")
    if run_url:
        body += f"Details are in the [workflow run]({run_url}). "
    body += "A repository admin can retry with `/rescan`."
    if "MB limit" in reason:
        body += f" To raise the size limit for one scan, use `/rescan max-mb=N`, up to {LIMITS.max_repo_mb_override}."
    handle.comment(body)
    handle.set_labels(add=(L_FAILED,), remove=(L_SCANNING,))
    return 0
