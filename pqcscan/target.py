"""Scan targets: parsing what a requester typed, and cloning a repository without trusting it."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9_.-]{1,100}"
# Anchored with \Z, not $: $ also matches before a trailing newline, which would let "owner/repo\n" through.
REPO_URL_RE = re.compile(rf"^https://github\.com/({_OWNER})/({_REPO})/?\Z")
SLUG_RE = re.compile(rf"^({_OWNER})/({_REPO})\Z")
SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}\Z")

NO_RESPONSE = "_No response_"


class TargetError(ValueError):
    """The requested target is not acceptable. The message is safe to show to the requester."""


def parse_repo_url(text: str) -> str:
    """Return ``owner/repo`` from a github.com repository URL, or raise TargetError.

    Only the exact form ``https://github.com/owner/repo`` is accepted: no query, fragment, credentials,
    extra path segments or other hosts.
    """
    match = REPO_URL_RE.match((text or "").strip())
    if not match:
        raise TargetError("The repository URL must look like `https://github.com/owner/repo`.")
    owner, repo = match.group(1), match.group(2)
    repo = repo.removesuffix(".git")
    if repo in ("", ".", "..") or owner.endswith("-"):
        raise TargetError("The repository URL must look like `https://github.com/owner/repo`.")
    return f"{owner}/{repo}"


def validate_slug(slug: str) -> str:
    match = SLUG_RE.match(slug or "")
    if not match or match.group(2) in (".", ".."):
        raise TargetError("Invalid repository name.")
    return slug


def validate_sha(sha: str) -> str:
    if not SHA_RE.match(sha or ""):
        raise TargetError("Invalid commit SHA.")
    return sha


def validate_ref(ref: str) -> str:
    ref = (ref or "").strip()
    if not REF_RE.match(ref) or ".." in ref or ref.startswith(("-", "/")) or ref.endswith("/"):
        raise TargetError("The git ref may contain only letters, digits, `.`, `_`, `-` and `/`.")
    return ref


def parse_issue_form(body: str) -> dict[str, str]:
    """Split a GitHub issue-form body into ``{heading: value}``. Empty answers are omitted."""
    fields: dict[str, str] = {}
    heading = None
    lines: list[str] = []

    def flush() -> None:
        if heading is not None:
            value = "\n".join(lines).strip()
            if value and value != NO_RESPONSE:
                fields[heading] = value

    for line in (body or "").replace("\r\n", "\n").split("\n"):
        if line.startswith("### "):
            flush()
            heading = line[4:].strip().lower()
            lines = []
        elif heading is not None:
            lines.append(line)
    flush()
    return fields


@dataclass(frozen=True)
class Request:
    slug: str
    ref: str | None


def parse_request(body: str) -> Request:
    """Extract the scan target from a scan-request issue body, or raise TargetError."""
    fields = parse_issue_form(body)
    url = fields.get("repository url")
    if not url:
        raise TargetError("The request has no repository URL. Please use the scan request form.")
    slug = parse_repo_url(url.splitlines()[0])
    ref = fields.get("git ref")
    return Request(slug=slug, ref=validate_ref(ref.splitlines()[0]) if ref else None)


# Git settings for fetching a repository whose content is hostile: no hooks, no local-file transports, no
# credential prompts, no filters or helpers configured by the repository or the user.
_GIT_CONFIG = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.recurseSubmodules=false",
    "-c", "submodule.recurse=false",
    "-c", "credential.helper=",
    "-c", "advice.detachedHead=false",
]  # fmt: skip


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("PQCSCAN_GIT_HOME", "/nonexistent"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ASKPASS": "/bin/false",
        "LANG": "C",
    }


def _git(args: list[str], cwd: Path, timeout: int) -> None:
    subprocess.run(
        ["git", *_GIT_CONFIG, *args], cwd=cwd, env=_git_env(), check=True, timeout=timeout,
        stdin=subprocess.DEVNULL, capture_output=True,
    )  # fmt: skip


def tree_size_mb(root: Path) -> float:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for name in filenames:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(dirpath, name)).st_size
    return total / (1024 * 1024)


def clone(slug: str, sha: str, dest: Path, max_mb: int, timeout: int = 600, base_url: str = "https://github.com") -> None:
    """Fetch exactly one commit of a public repository into ``dest``. Nothing from it is executed.

    The checkout is a single commit with no history, submodules or LFS objects, and ``.git`` is removed
    afterwards so scanners see only the source tree.
    """
    validate_slug(slug)
    validate_sha(sha)
    if dest.exists() and any(dest.iterdir()):
        raise TargetError("Clone destination is not empty.")
    dest.mkdir(parents=True, exist_ok=True)
    try:
        _git(["init", "--quiet"], dest, 60)
        _git(["remote", "add", "origin", f"{base_url}/{slug}.git"], dest, 60)
        _git(["fetch", "--quiet", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", sha], dest, timeout)
        _git(["checkout", "--quiet", "--detach", "FETCH_HEAD"], dest, timeout)
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=dest, env=_git_env(), check=True, capture_output=True, text=True, timeout=60
        ).stdout.strip()
    except subprocess.TimeoutExpired as exc:
        raise TargetError("Cloning the repository timed out.") from exc
    except subprocess.CalledProcessError as exc:
        raise TargetError("Cloning the repository failed.") from exc
    if head != sha:
        raise TargetError("The fetched commit does not match the approved commit.")
    shutil.rmtree(dest / ".git", ignore_errors=True)
    size = tree_size_mb(dest)
    if size > max_mb:
        raise TargetError(f"The checkout is {size:.0f} MB, over the {max_mb} MB limit.")
