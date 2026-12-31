import subprocess

import pytest

from pqcscan.target import (
    TargetError,
    clone,
    parse_issue_form,
    parse_repo_url,
    parse_request,
    validate_ref,
    validate_sha,
    validate_slug,
)

FORM = """### Repository URL

https://github.com/paramiko/paramiko

### Git ref

_No response_

### Notes

Used by our deploy tooling.

### Acknowledgement

- [x] I confirm
"""


@pytest.mark.parametrize(
    "url, slug",
    [
        ("https://github.com/paramiko/paramiko", "paramiko/paramiko"),
        ("https://github.com/paramiko/paramiko/", "paramiko/paramiko"),
        ("  https://github.com/Bearer/pqc-rules.git  ", "Bearer/pqc-rules"),
        ("https://github.com/a/b.c_d-e", "a/b.c_d-e"),
    ],
)
def test_parse_repo_url_accepts(url, slug):
    assert parse_repo_url(url) == slug


@pytest.mark.parametrize(
    "url",
    [
        "",
        "paramiko/paramiko",
        "http://github.com/a/b",
        "https://github.com/a",
        "https://github.com/a/b/tree/main",
        "https://github.com/a/b?x=1",
        "https://github.com/a/b#frag",
        "https://user:pw@github.com/a/b",
        "https://github.com.evil.example/a/b",
        "https://evil.example/github.com/a/b",
        "https://gitlab.com/a/b",
        "https://github.com/a/..",
        "https://github.com/a/.",
        "https://github.com/-a/b",
        "https://github.com/a/b; rm -rf /",
        "https://github.com/a/b$(id)",
        "https://github.com/a/b`id`",
        "https://github.com/a/b\nhttps://github.com/c/d",
        "https://github.com/a/b ${{ github.token }}",
        "https://github.com/" + "a" * 40 + "/b",
    ],
)
def test_parse_repo_url_rejects(url):
    with pytest.raises(TargetError):
        parse_repo_url(url)


def test_parse_issue_form():
    fields = parse_issue_form(FORM)
    assert fields["repository url"] == "https://github.com/paramiko/paramiko"
    assert "git ref" not in fields  # "_No response_" is an empty answer
    assert fields["notes"] == "Used by our deploy tooling."


def test_parse_request():
    request = parse_request(FORM.replace("_No response_", "release/v3.5"))
    assert (request.slug, request.ref) == ("paramiko/paramiko", "release/v3.5")
    assert parse_request(FORM).ref is None


def test_parse_request_requires_the_form():
    with pytest.raises(TargetError):
        parse_request("please scan https://github.com/a/b")


def test_parse_request_ignores_urls_outside_the_field():
    body = "https://github.com/evil/first\n\n" + FORM
    assert parse_request(body).slug == "paramiko/paramiko"


@pytest.mark.parametrize("ref", ["main", "v1.2.3", "feature/x_y", "0123456789abcdef0123456789abcdef01234567"])
def test_validate_ref_accepts(ref):
    assert validate_ref(ref) == ref


@pytest.mark.parametrize("ref", ["", "-x", "--upload-pack=evil", "a..b", "a b", "a;b", "a$b", "/abs", "a/", "x" * 201, "refs/heads/~1", "a\nb"])
def test_validate_ref_rejects(ref):
    with pytest.raises(TargetError):
        validate_ref(ref)


def test_slug_and_sha_validation_is_anchored_at_the_very_end():
    """``$`` matches before a trailing newline; a name or SHA that ends in one must still be refused."""
    sha = "0123456789abcdef0123456789abcdef01234567"
    assert validate_slug("a/b.c_d-e") == "a/b.c_d-e" and validate_sha(sha) == sha
    for slug in ("a/b\n", "a/b\r\n", "a/b ", "a/.", "a/..", "a/b/c", "-a/b", "a b/c"):
        with pytest.raises(TargetError):
            validate_slug(slug)
    for value in (sha + "\n", sha[:39], sha.upper(), sha + "0"):
        with pytest.raises(TargetError):
            validate_sha(value)


def _git(cwd, *args):
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}  # fmt: skip
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def origin(tmp_path):
    """A local repository served over file://, laid out as <base>/<owner>/<repo>.git, with a hostile hook."""
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "--quiet", "-b", "main")
    (work / "app.py").write_text("print('hello')\n")
    (work / "link").symlink_to("/etc/passwd")
    _git(work, "add", ".")
    _git(work, "commit", "--quiet", "-m", "one")
    sha = _git(work, "rev-parse", "HEAD")
    bare = tmp_path / "base" / "owner" / "repo.git"
    bare.parent.mkdir(parents=True)
    _git(tmp_path, "clone", "--quiet", "--bare", str(work), str(bare))
    _git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
    return tmp_path / "base", sha


def test_clone_refuses_the_local_file_transport(origin, tmp_path):
    base, sha = origin
    # A repository must not be able to point git at local files; the hardened configuration refuses file://.
    with pytest.raises(TargetError):
        clone("owner/repo", sha, tmp_path / "refused", max_mb=10, base_url=f"file://{base}")


def test_clone_rejects_invalid_input(tmp_path):
    with pytest.raises(TargetError):
        clone("owner/repo; id", "0" * 40, tmp_path / "x", max_mb=10)
    with pytest.raises(TargetError):
        clone("owner/repo", "main", tmp_path / "y", max_mb=10)
