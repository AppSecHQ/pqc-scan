"""The reports-branch index: built only from validated names, SHAs, dates and integers."""

import dataclasses
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pqcscan import index
from pqcscan.cli import main
from pqcscan.config import LIMITS
from pqcscan.report import build_report

from .conftest import FIXTURES, HOSTILE, SHA

ROOT = Path(__file__).parent.parent
REPO = "AppSecHQ/pqc-scan"
SAMPLE_RAW = FIXTURES / "sample-raw"
SHA_B = "b" * 40
SHA_C = "c" * 40
INDEX_URL = "https://github.com/AppSecHQ/pqc-scan/tree/reports#readme"


def summary(generated_at="2026-12-06T12:00:00Z", total=3, high=1, assets=7, **extra) -> dict:
    """The parts of summary.json the index reads, in the shape pqcscan/summary.py writes."""
    by_severity = {"high": high} if high else {}  # only the severities that occurred are listed
    return {"schema_version": 1, "generated_at": generated_at, "pqc": {"total": total, "by_severity": by_severity}, "inventory": {"total": assets}, **extra}


def publish(root: Path, slug: str, sha: str = SHA, data: object = None, latest: object = None) -> Path:
    """Lay out one report the way scripts/publish-report.sh does. ``latest`` overrides the pointer file."""
    repo_dir = root / "reports" / slug
    (repo_dir / sha).mkdir(parents=True, exist_ok=True)
    data = summary() if data is None else data
    (repo_dir / sha / "summary.json").write_text(data if isinstance(data, str) else json.dumps(data))
    latest = {"sha": sha, "path": f"reports/{slug}/{sha}"} if latest is None else latest
    (repo_dir / "latest.json").write_text(latest if isinstance(latest, str) else json.dumps(latest))
    return repo_dir


def build(root: Path, limits=LIMITS) -> tuple[str, dict, list[str]]:
    entries, skipped = index.write_index(root, REPO, limits)
    readme = (root / "README.md").read_text()
    data = json.loads((root / "index.json").read_text())
    assert data["count"] == len(entries) == len(data["reports"])
    return readme, data, skipped


def assert_nothing_hostile(*texts: str) -> None:
    for text in texts:
        for hostile in HOSTILE:
            assert hostile not in text
        assert "evil.example" not in text and "<script" not in text and "@attacker" not in text


def test_index_of_a_real_report(tmp_path):
    """A report built by the report stage, so the field names are the real ones."""
    out = tmp_path / "reports" / "o" / "r" / SHA
    build_report(SAMPLE_RAW, out, slug="o/r", sha=SHA, now=datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc))
    (out.parent / "latest.json").write_text(json.dumps({"sha": SHA, "path": f"reports/o/r/{SHA}"}))
    assets = json.loads((out / "summary.json").read_text())["inventory"]["total"]

    readme, data, skipped = build(tmp_path)
    report = f"https://github.com/{REPO}/blob/reports/reports/o/r/{SHA}"
    assert skipped == []
    assert "**1 repository scanned.**" in readme
    assert (
        f"| [`o/r`](https://github.com/o/r) | [`{SHA[:12]}`](https://github.com/o/r/tree/{SHA}) | 2026-12-06 | 18 (2 high) | {assets} "
        f"| [report.md]({report}/report.md) | [cbom.cdx.json]({report}/cbom.cdx.json) |"
    ) in readme
    assert f"[pqc-scan](https://github.com/{REPO}#readme)" in readme
    assert f"[request a scan](https://github.com/{REPO}/issues/new?template=scan-request.yml)" in readme
    assert data == {
        "schema_version": 1, "publisher": REPO, "branch": "reports", "count": 1,
        "reports": [{
            "repository": "o/r", "repository_url": "https://github.com/o/r", "sha": SHA, "scanned_at": "2026-12-06T12:00:00Z",
            "pqc_findings": 18, "pqc_findings_high": 2, "crypto_assets": assets, "path": f"reports/o/r/{SHA}",
            "report_url": f"{report}/report.md", "cbom_url": f"{report}/cbom.cdx.json", "summary_url": f"{report}/summary.json",
        }],
    }  # fmt: skip


def test_newest_scan_first_then_by_name_and_only_the_latest_commit(tmp_path):
    publish(tmp_path, "zeta/old", data=summary("2026-12-01T00:00:00Z", total=0, high=0))
    publish(tmp_path, "beta/tie", data=summary("2026-12-05T09:00:00Z"))
    publish(tmp_path, "Alpha/tie", data=summary("2026-12-05T09:00:00Z"))
    publish(tmp_path, "mid/new", SHA, data=summary("2026-12-02T00:00:00Z"))
    publish(tmp_path, "mid/new", SHA_B, data=summary("2026-12-09T00:00:00Z", total=5, high=0, assets=2))  # a rescan

    readme, data, skipped = build(tmp_path)
    assert [r["repository"] for r in data["reports"]] == ["mid/new", "Alpha/tie", "beta/tie", "zeta/old"]
    assert data["reports"][0]["sha"] == SHA_B and SHA not in readme.split("mid/new")[1].splitlines()[0]
    rows = [line for line in readme.splitlines() if line.startswith("| [")]
    assert [row.split("`")[1] for row in rows] == ["mid/new", "Alpha/tie", "beta/tie", "zeta/old"]
    assert "| 2026-12-09 | 5 | 2 |" in rows[0] and "| 2026-12-01 | 0 | 7 |" in rows[3]  # no "(0 high)"
    assert "**4 repositories scanned.**" in readme and skipped == []

    # The same branch always gives the same bytes, so republishing a report changes nothing.
    before = (tmp_path / "README.md").read_bytes(), (tmp_path / "index.json").read_bytes()
    build(tmp_path)
    assert before == ((tmp_path / "README.md").read_bytes(), (tmp_path / "index.json").read_bytes())


def test_an_empty_branch_gets_a_readme_without_a_table(tmp_path):
    (tmp_path / "reports").mkdir()
    readme, data, skipped = build(tmp_path)
    assert "No reports have been published yet." in readme and "| Repository |" not in readme
    assert data["reports"] == [] and skipped == []


def test_hostile_text_in_summary_json_is_never_rendered(tmp_path):
    """Free text anywhere in summary.json is ignored; a hostile value where a date or number belongs drops the entry."""
    for i, hostile in enumerate(HOSTILE):
        # Valid numbers, hostile text everywhere else: listed, with none of the text.
        publish(tmp_path, f"text/r{i}", data=summary(
            target={"slug": hostile, "url": hostile, "sha": hostile, "ref": hostile, "name": hostile},
            links={"report": hostile, "issue": hostile}, highlights=[hostile], pqcscan_version=hostile,
            tools={hostile: hostile}, coverage={"languages": [{"name": hostile}]},
        ))  # fmt: skip
        # Hostile values in the fields the index does read: left out.
        publish(tmp_path, f"date/r{i}", data=summary(generated_at=hostile))
        publish(tmp_path, f"date-prefix/r{i}", data=summary(generated_at=f"2026-12-06T12:00:00Z{hostile}"))
        publish(tmp_path, f"total/r{i}", data={**summary(), "pqc": {"total": hostile, "by_severity": {}}})
        publish(tmp_path, f"high/r{i}", data={**summary(), "pqc": {"total": 3, "by_severity": {"high": hostile}}})
        publish(tmp_path, f"severity/r{i}", data={**summary(), "pqc": {"total": 3, "by_severity": hostile}})
        publish(tmp_path, f"assets/r{i}", data={**summary(), "inventory": {"total": hostile}})
        publish(tmp_path, f"key/r{i}", data={**summary(), hostile: hostile, "pqc": {"total": 3, "by_severity": {hostile: 1}}})

    readme, data, skipped = build(tmp_path)
    assert_nothing_hostile(readme, json.dumps(data, ensure_ascii=False))
    listed = {r["repository"].split("/")[0] for r in data["reports"]}
    assert listed == {"text", "key"} and data["count"] == 2 * len(HOSTILE)
    assert len(skipped) == 6 * len(HOSTILE) and all(name != index.INVALID_NAME for name in skipped)


@pytest.mark.parametrize(
    "data",
    [
        summary(total="16"), summary(total=True), summary(total=1.5), summary(total=-1), summary(total=10**12),
        summary(assets=None), summary(assets=[7]), summary(total=1, high=2),
        summary(generated_at="2026-13-45T00:00:00Z"), summary(generated_at="2026-12-06T12:00:00Z\n"), summary(generated_at="2026-12-06"),
        summary(generated_at=20261206), {"generated_at": "2026-12-06T12:00:00Z"}, {**summary(), "pqc": []}, {**summary(), "inventory": "7"},
        [], "null", "not json", "", "[" * 200_000, '{"pqc": {"total": 1',
    ],
)  # fmt: skip
def test_malformed_summaries_are_skipped_not_fatal(tmp_path, data):
    publish(tmp_path, "good/repo", data=summary())
    publish(tmp_path, "bad/repo", data=data)
    readme, data, skipped = build(tmp_path)
    assert [r["repository"] for r in data["reports"]] == ["good/repo"] and skipped == ["bad/repo"]
    assert "bad/repo" not in readme


@pytest.mark.parametrize(
    "latest",
    [
        {"sha": SHA, "path": "../../../outside"},
        {"sha": SHA, "path": f"reports/bad/repo/../../../outside/{SHA}"},
        {"sha": SHA, "path": f"reports/good/repo/{SHA}"},  # another repository's report
        {"sha": SHA, "path": f"/reports/bad/repo/{SHA}"},
        {"sha": SHA, "path": f"reports/bad/repo/{SHA}/"},
        {"sha": SHA, "path": f"reports/bad/repo/{SHA_B}"},
        {"sha": SHA, "path": None}, {"sha": SHA}, {"sha": SHA, "path": ["reports", "bad", "repo", SHA]},
        {"sha": SHA.upper(), "path": f"reports/bad/repo/{SHA.upper()}"},
        {"sha": SHA[:39], "path": f"reports/bad/repo/{SHA[:39]}"},
        {"sha": SHA + "\n", "path": f"reports/bad/repo/{SHA}\n"},
        {"sha": "../../good/repo", "path": "reports/bad/repo/../../good/repo"},
        {"sha": HOSTILE[1], "path": f"reports/bad/repo/{HOSTILE[1]}"},
        {"sha": int(SHA[:8], 16), "path": f"reports/bad/repo/{SHA}"},
        {"path": f"reports/bad/repo/{SHA}"}, [SHA], "null", "not json", "",
        json.dumps({"sha": SHA, "path": f"reports/bad/repo/{SHA}"}) + " " * LIMITS.max_latest_file_bytes,  # oversized
    ],
)  # fmt: skip
def test_a_bad_latest_pointer_is_skipped_and_never_followed(tmp_path, latest):
    root = tmp_path / "checkout"
    publish(root, "good/repo", data=summary())
    publish(root, "bad/repo", data=summary(total=4242, high=0), latest=latest)
    # Something a traversal would reach if the path were followed.
    (tmp_path / "outside" / SHA).mkdir(parents=True)
    (tmp_path / "outside" / SHA / "summary.json").write_text(json.dumps(summary(total=4242, high=0)))

    readme, data, skipped = build(root)
    assert [r["repository"] for r in data["reports"]] == ["good/repo"] and skipped == ["bad/repo"]
    assert "bad/repo" not in readme and "4242" not in readme
    assert_nothing_hostile(readme)


def test_directory_names_that_are_not_repository_names_are_skipped_and_not_repeated(tmp_path, capsys):
    names = [h for h in HOSTILE if "/" not in h] + ["name\n", "x" * 101, "sp ace"]
    assert len(names) >= 6
    for i, name in enumerate(names):
        publish(tmp_path, f"{name}/repo{i}")  # as the owner
        publish(tmp_path, f"owner{i}/{name}")  # as the repository
    publish(tmp_path, "-leading-dash/repo")  # allowed in a repository name, not in an owner
    publish(tmp_path, "good/repo")
    (tmp_path / "reports" / "stray-file").write_text("x")
    (tmp_path / "reports" / "empty-owner").mkdir()

    assert main(["index", str(tmp_path), "--repo", REPO]) == 0
    readme, listing = (tmp_path / "README.md").read_text(), (tmp_path / "index.json").read_text()
    captured = capsys.readouterr()
    assert [r["repository"] for r in json.loads(listing)["reports"]] == ["good/repo"]
    assert "indexed the latest report of 1 repository" in captured.out
    assert captured.err.count(index.INVALID_NAME) == 2 * len(names) + 1
    for text in (readme, listing, captured.out, captured.err):
        assert_nothing_hostile(text)
        assert "leading-dash" not in text and "sp ace" not in text and "x" * 101 not in text


def test_oversized_files_are_not_read(tmp_path):
    limits = dataclasses.replace(LIMITS, max_summary_file_bytes=2000)
    publish(tmp_path, "good/repo")
    publish(tmp_path, "big/repo", data=summary(highlights=["x" * 3000]))
    _, data, skipped = build(tmp_path, limits)
    assert [r["repository"] for r in data["reports"]] == ["good/repo"] and skipped == ["big/repo"]
    assert len(build(tmp_path)[1]["reports"]) == 2  # within the real limit


def test_symlinks_in_the_checkout_are_not_followed_or_written_through(tmp_path):
    root = tmp_path / "checkout"
    good = publish(root, "good/repo")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("untouched")

    linked_file = publish(root, "link/file")
    (linked_file / "latest.json").unlink()
    (linked_file / "latest.json").symlink_to(good / "latest.json")
    linked_summary = publish(root, "link/summary")
    (linked_summary / SHA / "summary.json").unlink()
    (linked_summary / SHA / "summary.json").symlink_to(good / SHA / "summary.json")
    linked_dir = root / "reports" / "link" / "dir"
    linked_dir.mkdir()
    (linked_dir / SHA).symlink_to(good / SHA, target_is_directory=True)
    (linked_dir / "latest.json").write_text(json.dumps({"sha": SHA, "path": f"reports/link/dir/{SHA}"}))
    (root / "reports" / "link" / "repo").symlink_to(good, target_is_directory=True)
    (root / "reports" / "linked-owner").symlink_to(root / "reports" / "good", target_is_directory=True)
    (root / "README.md").symlink_to(outside / "keep.txt")
    (root / "index.json").symlink_to(outside / "new.json")

    _, data, skipped = build(root)
    assert [r["repository"] for r in data["reports"]] == ["good/repo"]
    assert sorted(skipped) == ["link/dir", "link/file", "link/summary"]
    assert (outside / "keep.txt").read_text() == "untouched" and not (outside / "new.json").exists()
    assert not (root / "README.md").is_symlink() and not (root / "index.json").is_symlink()

    shutil.rmtree(root / "reports")
    publish(tmp_path / "elsewhere", "x/y")
    (root / "reports").symlink_to(tmp_path / "elsewhere" / "reports", target_is_directory=True)
    assert index.collect(root) == ([], []) and len(index.collect(tmp_path / "elsewhere")[0]) == 1


def test_the_readme_table_is_capped_but_index_json_is_complete(tmp_path):
    for i in range(5):
        publish(tmp_path, f"o/r{i}", data=summary(f"2026-12-0{i + 1}T00:00:00Z"))
    readme, data, _ = build(tmp_path, dataclasses.replace(LIMITS, max_index_rows=3))
    assert len([line for line in readme.splitlines() if line.startswith("| [")]) == 3
    assert "`o/r4`" in readme and "`o/r1`" not in readme and "2 older scans are not shown here" in readme
    assert data["count"] == 5 and "**5 repositories scanned.**" in readme


@pytest.mark.parametrize(
    "data, expected",
    [
        ({"sha": SHA, "path": f"reports/o/r/{SHA}"}, SHA),
        ({"sha": SHA, "path": f"reports/o/r/{SHA}", "extra": HOSTILE[0]}, SHA),
        ({"sha": SHA, "path": f"reports/o/other/{SHA}"}, None),
        ({"sha": SHA, "path": f"reports/o/r/../r/{SHA}"}, None),
        ({"sha": "main", "path": "reports/o/r/main"}, None),
        (None, None), ("x", None), ([{"sha": SHA}], None),
    ],
)  # fmt: skip
def test_latest_sha(data, expected):
    assert index.latest_sha(data, "o/r") == expected


def test_cli_refuses_a_bad_repository_or_a_directory_without_reports(tmp_path, capsys):
    publish(tmp_path / "checkout", "o/r")
    assert main(["index", str(tmp_path / "checkout"), "--repo", "not a slug"]) == 2
    assert main(["index", str(tmp_path / "checkout"), "--repo", f"{REPO}\n"]) == 2
    assert main(["index", str(tmp_path / "nowhere"), "--repo", REPO]) == 2
    assert not (tmp_path / "checkout" / "README.md").exists()
    assert "no reports/ directory" in capsys.readouterr().err


def test_landing_pages_link_to_the_index():
    readme = (ROOT / "README.md").read_text()
    assert "## Completed scans" in readme and INDEX_URL in readme
    assert "https://github.com/AppSecHQ/pqc-scan/issues?q=is%3Aissue+label%3Ascan-completed" in readme
    assert readme.index("## Completed scans") < readme.index("## What a report contains")
    template = (ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml").read_text()
    assert "Browse completed scans" in template and INDEX_URL in template


# -- scripts/publish-report.sh, against a local bare repository ---------------------------------------------------


class Remote:
    """A bare repository standing in for GitHub, and the environment the publish step runs in."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.bare = tmp_path / "server" / "AppSecHQ" / "pqc-scan.git"
        self.bare.mkdir(parents=True)
        (tmp_path / "work").mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "TMPDIR": str(tmp_path / "work"),
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            "GITHUB_TOKEN": "not-a-real-token", "GITHUB_REPOSITORY": REPO, "GITHUB_SERVER_URL": f"file://{tmp_path / 'server'}",
            "PYTHON": sys.executable,
        }  # fmt: skip
        subprocess.run(["git", "init", "--quiet", "--bare", str(self.bare)], check=True, env=self.env, capture_output=True)

    def report(self, slug: str, sha: str, day: int) -> Path:
        out = self.tmp / "built" / slug.replace("/", "-") / sha
        build_report(SAMPLE_RAW, out, slug=slug, sha=sha, now=datetime(2026, 12, day, 12, 0, tzinfo=timezone.utc))
        return out

    def publish(self, report: Path, slug: str, sha: str, **env) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / "publish-report.sh"), str(report), slug, sha],
            env={**self.env, **env}, capture_output=True, text=True, timeout=120, check=True, cwd=self.tmp,
        )  # fmt: skip

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "--git-dir", str(self.bare), *args], check=True, env=self.env, capture_output=True, text=True).stdout

    def rows(self) -> list[str]:
        return [line.split("`")[1] for line in self.git("show", "reports:README.md").splitlines() if line.startswith("| [")]

    def listed(self) -> list[tuple[str, str]]:
        return [(r["repository"], r["sha"]) for r in json.loads(self.git("show", "reports:index.json"))["reports"]]


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")), reason="needs bash and git")
def test_publish_script_rebuilds_the_index_on_every_publish(tmp_path):
    remote = Remote(tmp_path)
    first, second = remote.report("o/r", SHA, 6), remote.report("a/b", SHA_B, 8)

    assert "published reports/o/r/" in remote.publish(first, "o/r", SHA).stdout  # creates the branch
    assert remote.rows() == ["o/r"] and remote.listed() == [("o/r", SHA)]
    assert "**1 repository scanned.**" in remote.git("show", "reports:README.md")

    remote.publish(second, "a/b", SHA_B)
    assert remote.rows() == ["a/b", "o/r"] and remote.listed() == [("a/b", SHA_B), ("o/r", SHA)]  # newest first
    assert remote.git("rev-list", "--count", "reports").strip() == "2"

    again = remote.publish(second, "a/b", SHA_B)
    assert "nothing to commit" in again.stdout and remote.git("rev-list", "--count", "reports").strip() == "2"

    # A rescan of o/r at a new commit moves its row; the earlier report stays on the branch.
    remote.publish(remote.report("o/r", SHA_C, 9), "o/r", SHA_C)
    assert remote.rows() == ["o/r", "a/b"] and remote.listed() == [("o/r", SHA_C), ("a/b", SHA_B)]
    files = remote.git("ls-tree", "-r", "--name-only", "reports").splitlines()
    assert f"reports/o/r/{SHA}/report.md" in files and f"reports/o/r/{SHA_C}/report.md" in files
    assert [f for f in files if "/" not in f] == ["README.md", "index.json"]
    assert remote.git("log", "-1", "--format=%an|%s", "reports").strip() == f"github-actions[bot]|Report for o/r at {SHA_C[:12]}"


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")), reason="needs bash and git")
def test_publish_script_publishes_the_report_even_if_the_index_cannot_be_built(tmp_path):
    remote = Remote(tmp_path)
    result = remote.publish(remote.report("o/r", SHA, 6), "o/r", SHA, PYTHON="false")
    assert "::warning::The reports index could not be rebuilt" in result.stdout and "published reports/o/r/" in result.stdout
    files = remote.git("ls-tree", "-r", "--name-only", "reports").splitlines()
    assert f"reports/o/r/{SHA}/summary.json" in files and "index.json" not in files
    assert "one directory per scanned commit" in remote.git("show", "reports:README.md")  # the placeholder

    # The next publish that can build the index picks up everything on the branch.
    remote.publish(remote.report("a/b", SHA_B, 8), "a/b", SHA_B)
    assert remote.rows() == ["a/b", "o/r"]


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")), reason="needs bash and git")
def test_publish_script_never_imports_python_from_the_reports_branch(tmp_path):
    """A module planted on the branch must not shadow the pipeline's own when the index is rebuilt."""
    remote = Remote(tmp_path)
    remote.publish(remote.report("o/r", SHA, 6), "o/r", SHA)
    seed = tmp_path / "seed"
    marker = tmp_path / "planted-code-ran"
    planted = f"open({str(marker)!r}, 'w').close()\n"
    subprocess.run(["git", "clone", "--quiet", "--branch", "reports", str(remote.bare), str(seed)], check=True, env=remote.env, capture_output=True)
    (seed / "pqcscan").mkdir()
    for name in ("pqcscan/__init__.py", "pqcscan/cli.py", "json.py", "sitecustomize.py"):
        (seed / name).write_text(planted)
    for args in (["add", "--all"], ["-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "--quiet", "-m", "plant"], ["push", "--quiet", "origin", "reports"]):
        subprocess.run(["git", "-C", str(seed), *args], check=True, env=remote.env, capture_output=True)

    result = remote.publish(remote.report("a/b", SHA_B, 8), "a/b", SHA_B)
    assert not marker.exists() and "::warning::" not in result.stdout
    assert remote.rows() == ["a/b", "o/r"]
