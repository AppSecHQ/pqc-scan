"""Checks on the project itself: pins, vendored data, workflow hygiene, small utilities."""

import hashlib
import importlib.util
import json
import re
from pathlib import Path

import pytest

from pqcscan import languages
from pqcscan.config import data_path, tools_lock
from pqcscan.github import _SameHostRedirect

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def test_vendored_rule_mapping_matches_the_pinned_ruleset():
    digest = hashlib.sha256(data_path("pqc-rules-mapping.csv").read_bytes()).hexdigest()
    assert digest == tools_lock()["pqc_rules"]["mapping_sha256"]


def test_vendored_nist_table_matches_the_lock():
    """The risk policy's dates are checked against this file, so it must be the one the lock names."""
    entry = tools_lock()["nist_transitions"]
    assert hashlib.sha256(data_path(entry["file"]).read_bytes()).hexdigest() == entry["sha256"]
    assert entry["source"].startswith("https://csrc.nist.gov/") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry["updated"])


def test_everything_in_the_lock_is_pinned_immutably():
    lock = tools_lock()
    assert re.fullmatch(r"[0-9a-f]{40}", lock["pqc_rules"]["commit"])
    for key in ("cbomkit_action", "cbomkit_theia"):
        assert re.search(r"@sha256:[0-9a-f]{64}$", lock[key]["image"])
    assert re.search(r"@sha256:[0-9a-f]{64}$", lock["base_image"])
    digests = [*lock["bearer"]["sha256"].values(), *lock["bearer_rules"]["sha256"].values()]
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in digests)


def test_python_requirements_are_hash_pinned():
    lines = [line for line in (ROOT / "requirements.txt").read_text().splitlines() if line and not line.startswith((" ", "#"))]
    assert lines and all("==" in line for line in lines)
    assert "--hash=sha256:" in (ROOT / "requirements.txt").read_text()


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_hygiene(workflow):
    text = workflow.read_text()
    # Every action is pinned to a full commit SHA.
    for use in re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, flags=re.MULTILINE):
        assert re.search(r"@[0-9a-f]{40}$", use), f"{workflow.name}: {use} is not pinned to a commit"
    # No event data is ever interpolated into a script. Expressions may only read safe contexts.
    for expression in re.findall(r"\$\{\{(.*?)\}\}", text):
        expression = expression.strip()
        assert not re.search(r"github\.event\.(issue|comment)\.(body|title)|github\.event\.\w+\.user|github\.head_ref", expression), f"{workflow.name}: {expression}"
    for block in re.findall(r"run:\s*\|\n((?:\s{8,}.*\n)+)", text):
        assert "${{" not in block, f"{workflow.name}: expression inside a run script:\n{block}"
    assert "pull_request_target" not in text
    assert re.search(r"^permissions:", text, flags=re.MULTILINE), f"{workflow.name}: no top-level permissions"


def test_workflows_exist():
    assert {p.name for p in WORKFLOWS} >= {"triage.yml", "scan.yml", "ci.yml"}


def test_language_detection(tmp_path):
    (tmp_path / "a.go").write_text("x" * 300)
    (tmp_path / "b.rs").write_text("x" * 100)
    (tmp_path / "README.md").write_text("x" * 5000)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("x" * 9000)
    (tmp_path / "link.py").symlink_to("/etc/passwd")
    result = languages.detect(tmp_path)
    assert [(r["name"], r["bytes"], r["scanners"]) for r in result["languages"]] == [("Go", 300, ["bearer-pqc-rules", "cbomkit"]), ("Rust", 100, [])]
    assert result["pqc_rules_percent"] == 75.0 and result["cbomkit_percent"] == 75.0


def test_redirects_never_leave_the_api_host():
    handler = _SameHostRedirect()
    assert handler.redirect_request(None, None, 302, "", {}, "https://evil.example/steal") is None


def _fetch_tools():
    spec = importlib.util.spec_from_file_location("fetch_tools", ROOT / "scripts" / "fetch_tools.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_weak_rule_selection_follows_imports(tmp_path):
    fetch_tools = _fetch_tools()
    source = tmp_path / "rules"
    (source / "ruby" / "lang").mkdir(parents=True)
    (source / "ruby" / "shared").mkdir()
    (source / "ruby" / "lang" / "weak_hash_md.yml").write_text("imports:\n  - ruby_shared_lang_md_init\nmetadata:\n  id: ruby_lang_weak_hash_md\n")
    (source / "ruby" / "shared" / "md_init.yml").write_text("type: shared\nmetadata:\n  id: ruby_shared_lang_md_init\n")
    (source / "ruby" / "lang" / "sql_injection.yml").write_text("metadata:\n  id: ruby_lang_sql_injection\n")
    (source / "ruby" / "lang" / "weak_hash_crc32.yml").write_text("metadata:\n  id: ruby_lang_weak_hash_crc32\n")
    assert fetch_tools.select_weak_rules(source, tmp_path / "out") == 2
    assert sorted(p.name for p in (tmp_path / "out").rglob("*.yml")) == ["md_init.yml", "weak_hash_md.yml"]


def test_fetch_refuses_wrong_checksums_and_hosts(tmp_path, monkeypatch):
    fetch_tools = _fetch_tools()
    with pytest.raises(SystemExit):
        fetch_tools.download("https://evil.example/bearer.tar.gz", "0" * 64, tmp_path / "x")

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"tampered"

    monkeypatch.setattr(fetch_tools.urllib.request, "urlopen", lambda url, timeout: Response())
    with pytest.raises(SystemExit, match="checksum mismatch"):
        fetch_tools.download("https://github.com/Bearer/bearer/releases/download/v1/x.tar.gz", "0" * 64, tmp_path / "x")
    assert not (tmp_path / "x").exists()


def test_issue_form_headings_match_the_parser():
    form = (ROOT / ".github" / "ISSUE_TEMPLATE" / "scan-request.yml").read_text()
    assert "label: Repository URL" in form and "label: Git ref" in form
    assert json.dumps("scan-request") in form or "scan-request" in form
