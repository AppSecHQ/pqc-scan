"""Names of post-quantum algorithms written in source and configuration files.

The other scanners report cryptography that needs replacing. None of them reports the replacement once it is
there, so a codebase that has moved to ML-KEM would show an inventory without it. This scanner looks for the
names of post-quantum algorithms, and of hybrids that pair one with a classical key exchange, in every file it
can read as text. It finds a name; it does not know how the algorithm is used.

``scan_tree`` runs in the scan stage and reads the target, which is hostile input. The patterns are fixed and
run in linear time, line length and file size are capped, and the only things written out are names from the
fixed list below, relative paths and line numbers. ``normalize`` runs in the report stage and validates that
output again, like every other scanner's.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from . import languages
from .sanitize import safe_rel_path, to_int
from .tokens import tok, variants

SCHEMA_VERSION = 1
SCANNER = "pq-names"

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_CHARS = 1000
MAX_LINES_PER_NAME_PER_FILE = 3
MAX_HITS = 5000

# Configuration files where a key-exchange group or algorithm list is usually set.
CONFIG_EXTENSIONS = {".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties"}
CONFIG_NAMES = {"sshd_config", "ssh_config"}
# Directories Bearer leaves out as test or example code, plus vendored third-party code.
SKIP_DIRS = languages.SKIP_DIRS | {
    "test", "tests", "spec", "__tests__", "fixtures", "examples", "mocks", "testdata", "vendor", "third_party",
}  # fmt: skip
_TEST_FILE = re.compile(r"(^test_|_test\.|\.test\.|\.spec\.|Tests?\.(java|kt|cs|scala)$)")
_HASH_COMMENT = {".py", ".rb", ".sh", ".bash", ".zsh", ".pl", ".pm", ".ex", ".exs", ".ps1"} | CONFIG_EXTENSIONS

_S = r"[-_ ]?"
_P256 = rf"(?:(?:SEC|NIST){_S})?P{_S}256(?:{_S}R1)?"
_P384 = rf"(?:(?:SEC|NIST){_S})?P{_S}384(?:{_S}R1)?"
_KYBER768 = rf"KYBER{_S}768(?:{_S}DRAFT{_S}\d+)?"


def _both(a: str, b: str) -> str:
    return rf"{a}{_S}{b}|{b}{_S}{a}"


def _sized(prefix: str):
    return lambda match: f"{prefix}-{match.group(1)}" if match.group(1) else prefix


# (pattern, name or callable(match) -> name). Hybrids first; a hybrid's parts are not also reported for its line.
_TOKENS = [
    (tok(_both("X25519", rf"ML{_S}KEM{_S}768")), "X25519MLKEM768"),
    (tok(_both(_P256, rf"ML{_S}KEM{_S}768")), "SecP256r1MLKEM768"),
    (tok(_both(_P384, rf"ML{_S}KEM{_S}1024")), "SecP384r1MLKEM1024"),
    (tok(rf"X{_S}WING"), "X-Wing"),
    (tok(_both("X25519", _KYBER768)), "X25519Kyber768"),
    (tok(_both(_P256, _KYBER768)), "SecP256r1Kyber768"),
    (tok(rf"SNTRUP{_S}761{_S}X25519"), "sntrup761x25519"),
    (tok(rf"ML{_S}KEM(?:{_S}(512|768|1024))?"), _sized("ML-KEM")),
    (tok(rf"ML{_S}DSA(?:{_S}(44|65|87))?"), _sized("ML-DSA")),
    (tok(rf"SLH{_S}DSA"), "SLH-DSA"),
    (tok(rf"FN{_S}DSA(?:{_S}(?:512|1024))?"), "FN-DSA"),
    (tok(rf"(?:CRYSTALS{_S})?KYBER{_S}(?:512|768|1024)(?:{_S}DRAFT{_S}\d+)?|CRYSTALS{_S}KYBER"), "Kyber"),
    (tok(rf"(?:ED{_S})?(?:CRYSTALS{_S})?DILITHIUM{_S}[235]|CRYSTALS{_S}DILITHIUM"), "Dilithium"),
    (tok(r"SPHINCS\+?[A-Z0-9-]*"), "SPHINCS+"),
    (tok(rf"FALCON{_S}(?:512|1024)"), "Falcon"),
    (tok(rf"HQC{_S}(?:128|192|256|KEM)"), "HQC"),
    (tok(rf"FRODO{_S}KEM[A-Z0-9-]*|FRODO{_S}(?:640|976|1344)[A-Z0-9-]*"), "FrodoKEM"),
    (tok(rf"(?:CLASSIC{_S})?MC{_S}ELIECE[A-Z0-9-]*"), "Classic McEliece"),
    (tok(rf"SNTRUP{_S}\d+|NTRU{_S}PRIME"), "NTRU Prime"),
    (tok(rf"NTRU{_S}(?:HPS|HRSS)[A-Z0-9-]*"), "NTRU"),
    (tok(rf"BIKE{_S}L[135]"), "BIKE"),
]

# Every name this scanner can report, with its CycloneDX primitive. The report stage accepts no other name.
NAMES = {
    "X25519MLKEM768": "kem", "SecP256r1MLKEM768": "kem", "SecP384r1MLKEM1024": "kem", "X-Wing": "kem",
    "X25519Kyber768": "kem", "SecP256r1Kyber768": "kem", "sntrup761x25519": "kem",
    "ML-KEM": "kem", "ML-KEM-512": "kem", "ML-KEM-768": "kem", "ML-KEM-1024": "kem",
    "ML-DSA": "signature", "ML-DSA-44": "signature", "ML-DSA-65": "signature", "ML-DSA-87": "signature",
    "SLH-DSA": "signature", "FN-DSA": "signature", "Kyber": "kem", "Dilithium": "signature",
    "SPHINCS+": "signature", "Falcon": "signature", "HQC": "kem", "FrodoKEM": "kem", "Classic McEliece": "kem",
    "NTRU Prime": "kem", "NTRU": "kem", "BIKE": "kem",
}  # fmt: skip

# A classical key exchange combined with a post-quantum KEM, and the single names each one contains.
HYBRID_KEMS = {
    "X25519MLKEM768": {"ML-KEM", "ML-KEM-768"},
    "SecP256r1MLKEM768": {"ML-KEM", "ML-KEM-768"},
    "SecP384r1MLKEM1024": {"ML-KEM", "ML-KEM-1024"},
    "X-Wing": set(),
    "X25519Kyber768": {"Kyber"},
    "SecP256r1Kyber768": {"Kyber"},
    "sntrup761x25519": {"NTRU Prime"},
}


def names_in(text: str) -> list[str]:
    """The post-quantum names written in one line of text, most specific only."""
    found: list[str] = []
    for reading in variants(text):
        for pattern, name in _TOKENS:
            for match in pattern.finditer(reading):
                resolved = name(match) if callable(name) else name
                if resolved not in found:
                    found.append(resolved)
    drop: set[str] = set()
    for name in found:
        drop |= HYBRID_KEMS.get(name, set())
        if name.count("-") == 2 and name.startswith("ML-"):  # ML-KEM-768 makes the bare ML-KEM redundant
            drop.add(name.rsplit("-", 1)[0])
    return [name for name in found if name not in drop]


def _is_comment(line: str, extension: str) -> bool:
    text = line.lstrip()
    if extension in _HASH_COMMENT:
        return text.startswith("#")
    return text.startswith(("//", "/*", "*", "--", "<!--"))


def _wanted(name: str) -> str | None:
    """The file's extension if this scanner reads it ("" for a named configuration file), else None."""
    if _TEST_FILE.search(name):
        return None
    extension = os.path.splitext(name)[1].lower()
    if extension in languages.EXTENSIONS or extension in CONFIG_EXTENSIONS:
        return extension
    return "" if name in CONFIG_NAMES else None


def scan_tree(root: Path, timeout_s: float = 120.0) -> dict:
    """Walk a source tree and record where post-quantum algorithm names appear. Symlinks are never followed."""
    deadline = time.monotonic() + timeout_s
    hits: list[dict] = []
    files = 0
    truncated = None
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            extension = _wanted(filename)
            if extension is None:
                continue
            if time.monotonic() > deadline:
                truncated = "time limit"
            elif files >= languages.MAX_FILES:
                truncated = "file limit"
            elif len(hits) >= MAX_HITS:
                truncated = "hit limit"
            if truncated:
                break
            path = os.path.join(dirpath, filename)
            try:
                if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "rb") as handle:
                    data = handle.read(MAX_FILE_BYTES + 1)
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            files += 1
            relative = os.path.relpath(path, root).replace(os.sep, "/")
            per_name: dict[str, int] = {}
            for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), start=1):
                if len(line) > MAX_LINE_CHARS or _is_comment(line, extension):
                    continue
                for name in names_in(line):
                    if per_name.get(name, 0) < MAX_LINES_PER_NAME_PER_FILE:
                        per_name[name] = per_name.get(name, 0) + 1
                        hits.append({"path": relative, "line": number, "name": name})
        if truncated:
            break
    hits = sorted(hits[:MAX_HITS], key=lambda h: (h["path"], h["line"], h["name"]))
    return {"schema_version": SCHEMA_VERSION, "files_scanned": files, "truncated": truncated, "hits": hits}


@dataclass(frozen=True)
class NameHit:
    name: str
    path: str
    line: int


def normalize(raw: object, max_hits: int = MAX_HITS) -> tuple[list[NameHit], int]:
    """Validate the scanner's output file. Returns (hits, number of entries dropped as invalid)."""
    hits: list[NameHit] = []
    dropped = 0
    seen = set()
    items = raw.get("hits") if isinstance(raw, dict) else None
    for item in items if isinstance(items, list) else []:
        name = item.get("name") if isinstance(item, dict) else None
        path = safe_rel_path(item.get("path")) if isinstance(item, dict) else None
        line = to_int(item.get("line"), 1) if isinstance(item, dict) else None
        if not isinstance(name, str) or name not in NAMES or path is None or line is None:
            dropped += 1
            continue
        if (name, path, line) not in seen:
            seen.add((name, path, line))
            hits.append(NameHit(name, path, line))
        if len(hits) >= max_hits:
            break
    return hits, dropped
