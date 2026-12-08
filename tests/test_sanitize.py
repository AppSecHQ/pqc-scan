import re

import pytest

from pqcscan.sanitize import (
    clean_text,
    html_code,
    location_md,
    md_code,
    md_text,
    permalink,
    safe_rel_path,
    strip_prefix,
    to_int,
)

from .conftest import HOSTILE, SHA


def test_clean_text_removes_control_and_invisible_characters():
    assert clean_text("a\nb\tc\x00d") == "a b c d"
    assert clean_text("abc\u202edef\u200b") == "abcdef"
    assert clean_text("x" * 500, 10) == "x" * 9 + "…"
    assert clean_text(None) == ""
    assert clean_text(12) == "12"


@pytest.mark.parametrize("value", HOSTILE)
def test_md_text_neutralizes(value):
    out = md_text(value)
    assert "@attacker" not in out  # no mention
    assert "<" not in out and ">" not in out  # no HTML
    assert not re.search(r"(?<!\\)\]\(", out)  # no Markdown link: every "]" is escaped
    assert "://" not in out  # no autolink
    assert "\n" not in out and "\u202e" not in out
    assert not any(ch == "|" and out[i - 1] != "\\" for i, ch in enumerate(out))  # no unescaped table separator
    assert not any(ch == "`" and out[i - 1] != "\\" for i, ch in enumerate(out))


def test_md_text_keeps_ordinary_text_readable():
    assert md_text("SHA-256 or stronger (SHA-2 or SHA-3).") == "SHA-256 or stronger (SHA-2 or SHA-3)."
    assert md_text("2026-12-06 18:00 UTC") == "2026-12-06 18:00 UTC"


@pytest.mark.parametrize("value", HOSTILE)
def test_md_code_cannot_break_out_of_the_span_or_a_table(value):
    out = md_code(value)
    assert out.startswith("`") and out.endswith("`")
    assert "`" not in out[1:-1]
    assert "|" not in out.replace("\\|", "")
    assert "\n" not in out


def test_html_code_escapes_for_raw_html_blocks():
    assert html_code("<img src=x>&\"'") == "<code>&lt;img src=x&gt;&amp;&quot;&#x27;</code>"


@pytest.mark.parametrize(
    "value, expected",
    [("src/a.py", "src/a.py"), ("./src//a.py", "src/a.py"), ("src\\a.py", "src/a.py"), ("a b/ü.py", "a b/ü.py")],
)
def test_safe_rel_path_accepts(value, expected):
    assert safe_rel_path(value) == expected


@pytest.mark.parametrize("value", ["", "/etc/passwd", "../x", "a/../../x", "C:\\x", "a\nb", "a\x00b", "a\u202eb", None, 5, "x" * 500])
def test_safe_rel_path_rejects(value):
    assert safe_rel_path(value) is None


def test_strip_prefix():
    assert strip_prefix("/src/a/b.py", ["/src"]) == "a/b.py"
    assert strip_prefix("src/a/b.py", ["/src", "src"]) == "a/b.py"
    assert strip_prefix("a/b.py", ["/src"]) == "a/b.py"
    assert strip_prefix("/elsewhere/a.py", ["/src"]) == "/elsewhere/a.py"  # still absolute, so rejected later


def test_to_int():
    assert to_int(5) == 5
    assert to_int(0, 1) is None
    assert to_int("5") is None
    assert to_int(True) is None
    assert to_int(10**9) is None


def test_permalink_quotes_the_path():
    url = permalink("o/r", SHA, "dir/a b#c?.py", 7)
    assert url == f"https://github.com/o/r/blob/{SHA}/dir/a%20b%23c%3F.py#L7"
    assert permalink(None, None, "a.py", 1) is None


def test_location_md_with_hostile_path():
    out = location_md("o/r", SHA, "a)](https://evil.example)/`x`.py", 3)
    label, url = out.rsplit("](", 1)
    assert label.startswith("[`") and label.endswith("`") and "`" not in label[2:-1]  # one code span, which binds tighter than a link
    assert url.startswith("https://github.com/o/r/blob/") and "(" not in url and "evil.example)" not in url  # percent-encoded
