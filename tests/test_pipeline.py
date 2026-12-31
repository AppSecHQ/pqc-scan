import base64
import json

import pytest

from pqcscan import pipeline
from pqcscan.pipeline import authorize, latest_triage, parse_command, parse_max_mb, triage

from .conftest import HOSTILE, SHA, FakeGitHub

REPO = "AppSecHQ/pqc-scan"
FORM = "### Repository URL\n\nhttps://github.com/paramiko/paramiko\n\n### Git ref\n\n_No response_\n"
BOT = {"login": "github-actions[bot]", "type": "Bot"}


def target_routes(**overrides):
    meta = {"full_name": "paramiko/paramiko", "id": 42, "private": False, "visibility": "public", "size": 20480, "default_branch": "main"}
    meta.update(overrides)
    return {
        ("GET", "/repos/paramiko/paramiko"): meta,
        ("GET", "/repos/paramiko/paramiko/commits/main"): {"sha": SHA},
        ("GET", "/repos/paramiko/paramiko/languages"): {"Python": 9000, "Shell": 1000, "HTML": 50000},
        ("GET", f"/repos/{REPO}/issues"): [],
    }


def issue(body=FORM, number=7, labels=("scan-request",), state="open", author="requester"):
    return {"number": number, "body": body, "state": state, "user": {"login": author, "type": "User"}, "labels": [{"name": n} for n in labels]}


# -- triage -----------------------------------------------------------------------------------------------------


def test_triage_accepts_and_records_exactly_what_will_be_scanned():
    result = triage(FakeGitHub(target_routes()), REPO, issue())
    assert result.accepted
    assert result.record == {"v": 1, "repo": "paramiko/paramiko", "repo_id": 42, "sha": SHA, "ref": "main"}
    match = pipeline.MARKER_RE.search(result.comment)
    assert json.loads(match.group(1)) == result.record
    assert "20 MB" in result.comment and "`/approve`" in result.comment
    assert "| Python | 90.0% | covered | covered |" in result.comment  # HTML is not a programming language
    assert "| Shell | 10.0% | **not covered** | **not covered** |" in result.comment


def test_triage_warns_about_a_large_history_but_does_not_refuse():
    # GitHub's size includes history; the limit is enforced on the checkout after cloning.
    result = triage(FakeGitHub(target_routes(size=939 * 1024)), REPO, issue(FORM))
    assert result.accepted and result.record is not None
    assert "**Large repository.** GitHub reports 939 MB including history" in result.comment
    assert "more than 500 MB" in result.comment and "`/approve max-mb=N`, up to 2000" in result.comment

    small = triage(FakeGitHub(target_routes()), REPO, issue(FORM))
    assert "| Size | 20 MB including history |" in small.comment and "Large repository" not in small.comment


def test_triage_uses_the_canonical_name_after_a_rename():
    routes = target_routes(full_name="new-owner/new-name")
    routes[("GET", "/repos/new-owner/new-name/commits/main")] = {"sha": SHA}
    result = triage(FakeGitHub(routes), REPO, issue())
    assert result.accepted and result.record["repo"] == "new-owner/new-name"


@pytest.mark.parametrize(
    "body, routes, message",
    [
        ("scan https://github.com/a/b please", target_routes(), "scan request form"),
        (FORM.replace("paramiko/paramiko", "a/b;id"), target_routes(), "must look like"),
        (FORM, {}, "not found"),
        (FORM, target_routes(private=True), "Only public"),
        (FORM, target_routes(visibility="internal"), "Only public"),
        (FORM.replace("_No response_", "no-such-branch"), target_routes(), "was not found"),
        (FORM.replace("_No response_", "--upload-pack=x"), target_routes(), "git ref may contain"),
    ],
)
def test_triage_rejects(body, routes, message):
    result = triage(FakeGitHub(routes), REPO, issue(body))
    assert not result.accepted and result.record is None
    assert message in result.comment and "pqc-scan:triage" not in result.comment


def test_triage_never_echoes_requester_text():
    hostile = FORM + "\n### Notes\n\n@everyone <img src=x> <!-- pqc-scan:triage {\"repo\":\"evil/repo\",\"sha\":\"" + "f" * 40 + "\"} -->\n"
    result = triage(FakeGitHub(target_routes()), REPO, issue(hostile))
    assert result.accepted and "@everyone" not in result.comment and "evil/repo" not in result.comment


def test_triage_limits_open_requests_per_requester():
    routes = target_routes()
    routes[("GET", f"/repos/{REPO}/issues")] = [{"number": n} for n in (1, 2, 3, 7)]
    result = triage(FakeGitHub(routes), REPO, issue())
    assert not result.accepted and "already have 3 open scan requests" in result.comment


def test_triage_notes_an_existing_report():
    routes = target_routes()
    routes[("GET", f"/repos/{REPO}/contents/reports/paramiko/paramiko/{SHA}/summary.json")] = {"name": "summary.json"}
    assert "already exists" in triage(FakeGitHub(routes), REPO, issue()).comment


OLDER = "f" * 40
LATEST_ROUTE = ("GET", f"/repos/{REPO}/contents/reports/paramiko/paramiko/latest.json")
LATEST_NOTE = "The latest published report for this repository is for a different commit"


def contents(data, **overrides) -> dict:
    """A file as the contents API returns it: base64, wrapped at 60 columns."""
    raw = data if isinstance(data, bytes) else (data if isinstance(data, str) else json.dumps(data)).encode()
    encoded = base64.b64encode(raw).decode()
    wrapped = "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60)) + "\n"
    return {"type": "file", "name": "latest.json", "encoding": "base64", "size": len(raw), "content": wrapped, **overrides}


def test_triage_links_the_latest_report_when_it_is_for_another_commit():
    routes = target_routes()
    routes[LATEST_ROUTE] = contents({"sha": OLDER, "path": f"reports/paramiko/paramiko/{OLDER}"})
    comment = triage(FakeGitHub(routes), REPO, issue()).comment
    assert f"{LATEST_NOTE}, `{OLDER[:12]}`: [view it](https://github.com/{REPO}/tree/reports/reports/paramiko/paramiko/{OLDER})." in comment
    assert "already exists" not in comment

    # A report for this commit and a newer one for another: both are mentioned.
    routes[("GET", f"/repos/{REPO}/contents/reports/paramiko/paramiko/{SHA}/summary.json")] = {"name": "summary.json"}
    comment = triage(FakeGitHub(routes), REPO, issue()).comment
    assert "already exists" in comment and LATEST_NOTE in comment

    # The latest report is the one for this commit: the same-commit note says it all.
    routes[LATEST_ROUTE] = contents({"sha": SHA, "path": f"reports/paramiko/paramiko/{SHA}"})
    comment = triage(FakeGitHub(routes), REPO, issue()).comment
    assert "already exists" in comment and LATEST_NOTE not in comment


@pytest.mark.parametrize(
    "answer",
    [
        contents({"sha": "F" * 40, "path": f"reports/paramiko/paramiko/{'F' * 40}"}),
        contents({"sha": OLDER[:12], "path": f"reports/paramiko/paramiko/{OLDER[:12]}"}),
        contents({"sha": OLDER + "\n", "path": f"reports/paramiko/paramiko/{OLDER}\n"}),
        contents({"sha": OLDER, "path": "../../../etc"}),
        contents({"sha": OLDER, "path": f"reports/evil/repo/{OLDER}"}),
        contents({"sha": OLDER}),
        contents({"sha": HOSTILE[2], "path": HOSTILE[3]}),
        contents([OLDER]), contents("not json"), contents(b"\xff\xfe\x00"), contents(""),
        contents(json.dumps({"sha": OLDER, "path": f"reports/paramiko/paramiko/{OLDER}"}) + " " * 5000),  # oversized
        contents({"sha": OLDER, "path": f"reports/paramiko/paramiko/{OLDER}"}, encoding="none"),
        contents({"sha": OLDER, "path": f"reports/paramiko/paramiko/{OLDER}"}, content=None),
        {"type": "file", "encoding": "base64", "content": "@@@not base64@@@="},
        [{"type": "dir", "name": "latest.json"}],
        HOSTILE[0],
        (500, {"message": "boom"}),
    ],
)  # fmt: skip
def test_triage_ignores_a_malformed_latest_pointer(answer):
    routes = target_routes()
    routes[LATEST_ROUTE] = answer
    result = triage(FakeGitHub(routes), REPO, issue())
    assert result.accepted and LATEST_NOTE not in result.comment and OLDER[:12] not in result.comment
    assert "evil" not in result.comment and "../" not in result.comment
    assert all(hostile not in result.comment for hostile in HOSTILE)


def test_run_triage_posts_and_labels(tmp_path, monkeypatch):
    gh = FakeGitHub(target_routes())
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"action": "opened", "issue": issue()}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setattr(pipeline, "GitHub", lambda: gh)
    assert pipeline.run_triage() == 0
    assert len(gh.sent("POST", "/issues/7/comments")) == 1
    assert gh.sent("POST", "/issues/7/labels") == [{"labels": ["scan-request", "awaiting-approval"]}]


@pytest.mark.parametrize(
    "event",
    [
        {"action": "opened", "issue": issue(labels=(), body="just a question")},
        {"action": "opened", "issue": {**issue(), "pull_request": {}}},
        {"action": "edited", "changes": {"title": {"from": "x"}}, "issue": issue()},
        {"action": "edited", "changes": {"body": {"from": "x"}}, "issue": issue(labels=("scan-request", "scanning"))},
        {"action": "opened", "issue": issue(state="closed")},
    ],
)
def test_run_triage_ignores_unrelated_events(event, tmp_path, monkeypatch):
    gh = FakeGitHub(target_routes())
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setattr(pipeline, "GitHub", lambda: gh)
    assert pipeline.run_triage() == 0 and gh.calls == []


# -- authorize --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        ("/approve", ("approve", "")),
        ("  /approve  \n\nthanks", ("approve", "")),
        ("/rescan", ("rescan", "")),
        ("/reject not a source repo", ("reject", "not a source repo")),
        ("/reject", ("reject", "")),
        ("please /approve", None),
        ("/approve now", None),
        ("/approve max-mb=1500", ("approve", "max-mb=1500")),
        ("/rescan   max-mb=800  \nbig repo", ("rescan", "max-mb=800")),
        ("/approve max-mb=lots", ("approve", "max-mb=lots")),  # returned so the admin gets an error, not silence
        ("/approve 1500", None),
        ("/reject max-mb=1500", ("reject", "max-mb=1500")),  # for /reject it is just the reason
        ("/approved", None),
        ("> /approve", None),
        ("", None),
    ],
)
def test_parse_command(body, expected):
    assert parse_command(body) == expected


@pytest.mark.parametrize(
    "argument, expected",
    [
        ("max-mb=1500", 1500),
        ("max-mb=1", 1),
        ("max-mb=2000", 2000),
        ("max-mb=2001", None),
        ("max-mb=0", None),
        ("max-mb=-5", None),
        ("max-mb=1e3", None),
        ("max-mb=1500 --dest /etc", None),
        ("max-mb=١٥٠٠", None),  # non-ASCII digits
        ("max-mb=9999999999999999999999", None),
        ("max-mb", None),
        ("max-mb=", None),
    ],
)
def test_parse_max_mb(argument, expected):
    assert parse_max_mb(argument) == expected


def test_an_admin_can_raise_the_size_limit_for_one_scan():
    decision = authorize(FakeGitHub(auth_routes()), REPO, comment_event("/approve max-mb=1500"))
    assert decision.action == "scan" and decision.record["max_mb"] == 1500
    assert "Size limit for this scan: 1500 MB." in decision.comment

    plain = authorize(FakeGitHub(auth_routes()), REPO, comment_event())
    assert plain.record["max_mb"] == 500 and "Size limit" not in plain.comment

    rescan = authorize(
        FakeGitHub(auth_routes()), REPO, comment_event("/rescan max-mb=900", labels=("scan-request", "scan-failed"))
    )
    assert rescan.action == "scan" and rescan.record["max_mb"] == 900


@pytest.mark.parametrize("body", ["/approve max-mb=5000", "/approve max-mb=abc", "/approve max-mb=1500; rm -rf /", "/approve max-mb"])
def test_a_bad_size_override_starts_nothing_and_is_not_echoed(body):
    decision = authorize(FakeGitHub(auth_routes()), REPO, comment_event(body))
    assert decision.action == "none" and decision.record is None
    assert "from 1 to 2000" in decision.comment and "rm -rf" not in decision.comment and "abc" not in decision.comment


def test_a_non_admin_cannot_use_the_size_override():
    decision = authorize(FakeGitHub(auth_routes("write")), REPO, comment_event("/approve max-mb=1500"))
    assert decision.action == "none" and "only an admin" in decision.comment


def triage_comment(record=None, created="2026-12-06T10:00:00Z", user=BOT):
    record = record or {"v": 1, "repo": "paramiko/paramiko", "repo_id": 42, "sha": SHA, "ref": "main"}
    return {"user": user, "created_at": created, "body": f"### Scan request triage\n\n<!-- pqc-scan:triage {json.dumps(record)} -->"}


def auth_routes(permission="admin", comments=None, edited=None):
    return {
        ("GET", f"/repos/{REPO}/collaborators/maintainer/permission"): {"permission": permission},
        ("GET", f"/repos/{REPO}/issues/7/comments"): comments if comments is not None else [triage_comment()],
        ("POST", "/graphql"): {"data": {"repository": {"issue": {"lastEditedAt": edited}}}},
    }


def comment_event(body="/approve", labels=("scan-request", "awaiting-approval"), state="open", login="maintainer"):
    return {"issue": issue(labels=labels, state=state), "comment": {"body": body, "user": {"login": login, "type": "User"}}}


def test_admin_approval_scans_the_triaged_commit():
    decision = authorize(FakeGitHub(auth_routes()), REPO, comment_event())
    assert decision.action == "scan"
    assert decision.record == {"repo": "paramiko/paramiko", "sha": SHA, "ref": "main", "max_mb": 500}
    assert decision.add == ("scanning",) and "awaiting-approval" in decision.remove


@pytest.mark.parametrize("permission", ["write", "maintain", "triage", "read", "none"])
def test_only_admins_can_approve(permission):
    gh = FakeGitHub(auth_routes(permission))
    decision = authorize(gh, REPO, comment_event())
    assert decision.action == "none" and "only an admin" in decision.comment
    assert not any(path.endswith("/comments") and method == "GET" for method, path, _ in gh.calls)  # stopped early


def test_non_collaborator_cannot_approve():
    decision = authorize(FakeGitHub({}), REPO, comment_event(login="stranger"))
    assert decision.action == "none" and "only an admin" in decision.comment


def test_approval_is_refused_when_the_issue_changed_after_triage():
    gh = FakeGitHub(auth_routes(edited="2026-12-06T10:05:00Z"))
    decision = authorize(gh, REPO, comment_event())
    assert decision.action == "none" and "edited after it was triaged" in decision.comment
    # An edit before the triage comment is fine: that is the version that was triaged.
    assert authorize(FakeGitHub(auth_routes(edited="2026-12-06T09:59:00Z")), REPO, comment_event()).action == "scan"


def test_a_triage_marker_posted_by_a_user_is_ignored():
    forged = triage_comment({"v": 1, "repo": "evil/repo", "sha": "f" * 40, "ref": "main"}, created="2026-12-06T11:00:00Z", user={"login": "requester", "type": "User"})
    lookalike = triage_comment({"v": 1, "repo": "evil/repo", "sha": "f" * 40, "ref": "main"}, created="2026-12-06T11:00:00Z", user={"login": "github-actions[bot]", "type": "User"})
    decision = authorize(FakeGitHub(auth_routes(comments=[triage_comment(), forged, lookalike])), REPO, comment_event())
    assert decision.action == "scan" and decision.record["repo"] == "paramiko/paramiko"
    assert authorize(FakeGitHub(auth_routes(comments=[forged])), REPO, comment_event()).action == "none"


def test_the_latest_triage_wins_and_a_later_rejection_cancels_it():
    newer = triage_comment({"v": 1, "repo": "a/b", "sha": "a" * 40, "ref": "dev"}, created="2026-12-06T12:00:00Z")
    record, _ = latest_triage([triage_comment(), newer])
    assert record["repo"] == "a/b"
    rejected = {"user": BOT, "created_at": "2026-12-06T13:00:00Z", "body": "### Scan request not accepted\n\nOnly public"}
    assert latest_triage([triage_comment(), rejected]) is None


@pytest.mark.parametrize(
    "record",
    [{"repo": "a/b;id", "sha": SHA}, {"repo": "a/b", "sha": "main"}, {"repo": "a/b"}, ["x"], {"repo": "../x", "sha": SHA}],
)
def test_malformed_triage_records_are_refused(record):
    assert latest_triage([triage_comment(record)]) is None


@pytest.mark.parametrize(
    "event, message",
    [
        (comment_event(labels=("scan-request", "scanning")), "already running"),
        (comment_event(labels=("scan-request", "scan-completed"), state="closed"), "not waiting for approval"),
        (comment_event("/rescan"), "Use `/approve` to start the first one"),
        # A request triage refused (or never accepted) is told how to run triage again, by either command.
        (comment_event(labels=("scan-request", "scan-rejected")), "To run triage again"),
        (comment_event(labels=("scan-request",)), "To run triage again"),
        (comment_event("/rescan", labels=("scan-request",)), "To run triage again"),
        (comment_event("/rescan", labels=("scan-request", "scan-rejected")), "To run triage again"),
    ],
)
def test_commands_in_the_wrong_state_are_refused(event, message):
    decision = authorize(FakeGitHub(auth_routes()), REPO, event)
    assert decision.action == "none" and message in decision.comment


def test_rescan_reopens_a_finished_request():
    decision = authorize(FakeGitHub(auth_routes()), REPO, comment_event("/rescan", labels=("scan-request", "scan-completed"), state="closed"))
    assert decision.action == "scan" and decision.reopen


def test_reject_closes_with_an_escaped_reason():
    decision = authorize(FakeGitHub(auth_routes()), REPO, comment_event("/reject not ours <img src=x> @someone"))
    assert decision.action == "reject" and decision.close and decision.add == ("scan-rejected",)
    assert "<img" not in decision.comment and "@someone" not in decision.comment


@pytest.mark.parametrize(
    "event",
    [
        comment_event("looks good to me"),
        comment_event(labels=("bug",)),
        {**comment_event(), "issue": {**issue(labels=("scan-request", "awaiting-approval")), "pull_request": {}}},
        comment_event(login="bad login; id"),
    ],
)
def test_unrelated_comments_do_nothing(event):
    gh = FakeGitHub(auth_routes())
    decision = authorize(gh, REPO, event)
    assert decision.action == "none" and decision.comment is None and gh.calls == []


def test_run_authorize_writes_validated_outputs(tmp_path, monkeypatch):
    gh = FakeGitHub(auth_routes())
    event, output = tmp_path / "event.json", tmp_path / "output"
    event.write_text(json.dumps(comment_event()))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(pipeline, "GitHub", lambda: gh)
    assert pipeline.run_authorize() == 0
    assert output.read_text().splitlines() == ["action=scan", "slug=paramiko/paramiko", f"sha={SHA}", "ref=main", "issue=7", "max_mb=500"]
    assert gh.sent("POST", "/issues/7/labels") == [{"labels": ["scanning"]}]
    assert "Scan approved by @maintainer" in gh.sent("POST", "/issues/7/comments")[0]["body"]


def test_outputs_cannot_carry_newlines(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "o"))
    with pytest.raises(ValueError):
        pipeline._write_outputs({"slug": "a/b\nsha=evil"})


# -- notify -----------------------------------------------------------------------------------------------------


def test_notify_completed_and_failed(tmp_path, monkeypatch):
    gh = FakeGitHub()
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setattr(pipeline, "GitHub", lambda: gh)
    comment = tmp_path / "comment.md"
    comment.write_text("## PQC scan report")
    assert pipeline.run_notify(7, "completed", str(comment), None, None) == 0
    assert gh.sent("POST", "/issues/7/comments") == [{"body": "## PQC scan report"}]
    assert gh.sent("PATCH", "/issues/7") == [{"state": "closed", "state_reason": "completed"}]

    gh.calls.clear()
    reason = tmp_path / "reason.txt"
    reason.write_text("Cloning failed @attacker <img src=x>\nsecond line")
    assert pipeline.run_notify(7, "failed", None, str(reason), "https://github.com/AppSecHQ/pqc-scan/actions/runs/1") == 0
    body = gh.sent("POST", "/issues/7/comments")[0]["body"]
    assert "Scan did not complete" in body and "@attacker" not in body and "<img" not in body and "`/rescan`" in body
    assert gh.sent("POST", "/issues/7/labels") == [{"labels": ["scan-failed"]}] and gh.sent("PATCH", "/issues/7") == []
    assert "max-mb" not in body

    # A checkout over the limit tells the admin how to raise it for one scan.
    gh.calls.clear()
    reason.write_text("The checkout is 812 MB, over the 500 MB limit.")
    assert pipeline.run_notify(7, "failed", None, str(reason), None) == 0
    body = gh.sent("POST", "/issues/7/comments")[0]["body"]
    assert "812 MB" in body and "`/rescan max-mb=N`, up to 2000" in body
