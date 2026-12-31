"""Reading algorithm names out of a line of code. Shared by the name scanner and the Bearer-derived inventory."""

from __future__ import annotations

import re


def variants(code: str) -> list[str]:
    """Upper-cased readings of a line of code, with identifiers split into words.

    ``createECDH`` reads as ``CREATE ECDH`` and ``RSAKey`` as ``RSA KEY``. Splitting an acronym from the word
    after it is a guess that is wrong for names like ``DESede`` and ``TLSv1``, so the line is also read without
    that split, and tokens are looked for in both readings.
    """
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", code)
    acronyms = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", words)
    return [acronyms.upper(), words.upper()]


def tok(pattern: str) -> re.Pattern:
    """A pattern that must match a whole token: not preceded or followed by a letter or digit."""
    return re.compile(rf"(?<![A-Z0-9])(?:{pattern})(?![A-Z0-9])")
