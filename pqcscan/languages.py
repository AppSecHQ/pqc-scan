"""Language breakdown of a source tree, for the coverage statement.

A findings list means little without knowing how much of the code the scanners could read, so every scan
records what languages the repository is written in.
"""

from __future__ import annotations

import os
from pathlib import Path

from .config import CBOMKIT_LANGUAGES, PQC_RULES_LANGUAGES

EXTENSIONS = {
    ".go": "Go",
    ".java": "Java",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".php": "PHP",
    ".py": "Python",
    ".rb": "Ruby",
    ".c": "C", ".h": "C",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++",
    ".cs": "C#",
    ".rs": "Rust",
    ".kt": "Kotlin", ".kts": "Kotlin",
    ".swift": "Swift",
    ".scala": "Scala",
    ".m": "Objective-C", ".mm": "Objective-C",
    ".dart": "Dart",
    ".ex": "Elixir", ".exs": "Elixir",
    ".erl": "Erlang",
    ".hs": "Haskell",
    ".lua": "Lua",
    ".pl": "Perl", ".pm": "Perl",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell",
    ".ps1": "PowerShell",
    ".groovy": "Groovy",
    ".vb": "Visual Basic",
    ".zig": "Zig",
    ".sol": "Solidity",
}  # fmt: skip

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
MAX_FILES = 300_000


def scanners_for(language: str) -> list[str]:
    scanners = []
    if language in PQC_RULES_LANGUAGES:
        scanners.append("bearer-pqc-rules")
    if language in CBOMKIT_LANGUAGES:
        scanners.append("cbomkit")
    return scanners


def breakdown_from_bytes(by_language: dict[str, int], files: dict[str, int] | None = None) -> dict:
    """Coverage table from a language -> bytes map (ours, or the one the GitHub API returns)."""
    total = sum(by_language.values())
    rows = []
    for name, size in sorted(by_language.items(), key=lambda kv: (-kv[1], kv[0])):
        rows.append({
            "name": name,
            "bytes": size,
            "files": (files or {}).get(name),
            "percent": round(100 * size / total, 1) if total else 0.0,
            "scanners": scanners_for(name),
        })  # fmt: skip
    pqc = sum(r["bytes"] for r in rows if "bearer-pqc-rules" in r["scanners"])
    inventory = sum(r["bytes"] for r in rows if "cbomkit" in r["scanners"])
    return {
        "languages": rows,
        "total_bytes": total,
        "pqc_rules_percent": round(100 * pqc / total, 1) if total else 0.0,
        "cbomkit_percent": round(100 * inventory / total, 1) if total else 0.0,
    }


def detect(root: Path) -> dict:
    """Walk a tree and count source bytes per language. Symlinks are never followed."""
    sizes: dict[str, int] = {}
    files: dict[str, int] = {}
    seen = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            language = EXTENSIONS.get(os.path.splitext(name)[1].lower())
            if not language:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.islink(path):
                    continue
                size = os.path.getsize(path)
            except OSError:
                continue
            sizes[language] = sizes.get(language, 0) + size
            files[language] = files.get(language, 0) + 1
            seen += 1
            if seen >= MAX_FILES:
                truncated = True
                break
        if truncated:
            break
    result = breakdown_from_bytes(sizes, files)
    result["truncated"] = truncated
    return result
