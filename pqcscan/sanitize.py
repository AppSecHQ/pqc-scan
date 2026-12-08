"""Escaping and validation for text that originates in a scanned repository or in scanner output.

Everything a scanner emits (paths, asset names, messages) is attacker-influenced: the repository owner chooses
file names and the strings in the code. Nothing reaches Markdown or a URL without going through this module.
"""

from __future__ import annotations

import html
import re
import unicodedata
from urllib.parse import quote

# Bidirectional overrides and zero-width characters can make rendered text differ from what is stored.
_INVISIBLE = {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}

_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")


def clean_text(value: object, max_len: int = 200) -> str:
    """Single-line text with control and invisible characters removed, capped in length."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    out = []
    for ch in value:
        if ord(ch) in _INVISIBLE:
            continue
        if unicodedata.category(ch)[0] == "C":  # control, format, surrogate, private use, unassigned
            out.append(" ")
            continue
        out.append(ch)
    text = " ".join("".join(out).split())
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


def md_text(value: object, max_len: int = 200) -> str:
    """Escape for use inside a line of Markdown: no formatting, links, HTML or @mentions survive.

    GitHub turns ``@name`` into a notification and bare URLs into links after Markdown is parsed, so escaping
    alone does not stop them. They are defanged the way security reports usually do it: ``(at)``, ``[:]//``.
    """
    text = clean_text(value, max_len)
    text = text.replace("@", "(at)").replace("://", "[:]//")
    text = re.sub(r"(?i)\bwww\.", "www[.]", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", text)


def md_code(value: object, max_len: int = 200) -> str:
    """Render as an inline code span, safe inside table cells."""
    text = clean_text(value, max_len).replace("`", "'").replace("|", "\\|")
    return f"`{text}`" if text else ""


def html_code(value: object, max_len: int = 200) -> str:
    """A ``<code>`` element for use inside a raw HTML block such as ``<summary>``, where Markdown is not parsed."""
    return f"<code>{html.escape(clean_text(value, max_len), quote=True)}</code>"


def safe_rel_path(value: object, max_len: int = 400) -> str | None:
    """A normalized relative POSIX path, or None when the value is not one."""
    if not isinstance(value, str) or not value or len(value) > max_len:
        return None
    if any(unicodedata.category(ch)[0] == "C" or ord(ch) in _INVISIBLE for ch in value):
        return None
    path = value.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        return None
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def strip_prefix(path: str, prefixes: list[str]) -> str:
    """Remove a scanner's mount-point prefix (absolute target path, or its directory name) from a location."""
    normalized = path.replace("\\", "/")
    for prefix in prefixes:
        prefix = prefix.rstrip("/")
        if prefix and normalized.startswith(prefix + "/"):
            return normalized[len(prefix) + 1 :]
    return normalized


def to_int(value: object, minimum: int = 0, maximum: int = 10_000_000) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if minimum <= value <= maximum else None


def permalink(slug: str | None, sha: str | None, path: str, line: int | None = None) -> str | None:
    """GitHub permalink pinned to the scanned commit. None when the target is not a GitHub repository."""
    if not slug or not sha:
        return None
    url = f"https://github.com/{slug}/blob/{sha}/{quote(path, safe='/')}"
    if line:
        url += f"#L{line}"
    return url


def location_md(slug: str | None, sha: str | None, path: str, line: int | None = None) -> str:
    label = md_code(f"{path}:{line}" if line else path, 300)
    url = permalink(slug, sha, path, line)
    return f"[{label}]({url})" if url else label
