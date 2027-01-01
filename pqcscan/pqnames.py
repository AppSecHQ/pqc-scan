"""Names of cryptographic algorithms written in source and configuration files.

This scanner fills two gaps the other scanners leave, and in both it finds a name; it does not know how the
algorithm is used.

Post-quantum algorithms, in every language. The other scanners report cryptography that needs replacing. None
of them reports the replacement once it is there, so a codebase that has moved to ML-KEM would show an
inventory without it. The names of post-quantum algorithms, and of hybrids that pair one with a classical key
exchange, are looked for in every file that can be read as text.

Classical algorithms, in languages no other scanner reads. Bearer's rules and CBOMkit cover seven languages
between them. A repository written in C, C++, Rust, C#, Swift or Kotlin would otherwise show an empty
inventory, so in those languages the names of classical public-key algorithms, weak algorithms and the common
symmetric ones are looked for too. Words that are also ordinary identifiers (``dh``, ``dsa``, ``des``) only
count next to a word that makes them cryptography.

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
MAX_HITS = 20000

# Configuration files where a key-exchange group or algorithm list is usually set.
CONFIG_EXTENSIONS = {".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties"}
CONFIG_NAMES = {"sshd_config", "ssh_config"}
# Directories Bearer leaves out as test or example code, plus vendored third-party code and documentation.
SKIP_DIRS = languages.SKIP_DIRS | {
    "test", "tests", "spec", "__tests__", "fixtures", "examples", "mocks", "testdata", "vendor", "third_party",
    "doc", "docs",
}  # fmt: skip
# The same kinds of directory under a longer name: rustls-test, openssl-tests, ci-bench, benchmark.
_SKIP_DIR = re.compile(r"(?:^|[-_.])(?:tests?|testing|bench|benches|benchmarks?|examples?|mocks?|fixtures?)$", re.IGNORECASE)
_TEST_FILE = re.compile(r"(^test_|^tests?\.[a-z]+$|_test\.|\.test\.|\.spec\.|Tests?\.(java|kt|cs|scala)$)")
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
    (tok(_both("X448", rf"ML{_S}KEM{_S}1024")), "MLKEM1024X448"),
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

# Every post-quantum name this scanner can report, with its CycloneDX primitive.
NAMES = {
    "X25519MLKEM768": "kem", "SecP256r1MLKEM768": "kem", "SecP384r1MLKEM1024": "kem", "MLKEM1024X448": "kem",
    "X-Wing": "kem",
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
    "MLKEM1024X448": {"ML-KEM", "ML-KEM-1024"},
    "X-Wing": set(),
    "X25519Kyber768": {"Kyber"},
    "SecP256r1Kyber768": {"Kyber"},
    "sntrup761x25519": {"NTRU Prime"},
}


# A classical exchange written as one name with a post-quantum KEM, in either order: x25519_mlkem768,
# MLKEM1024X448, P384_ML_KEM_768. That is a hybrid, whichever pair it is, and its classical half is not reported
# as an algorithm in use on its own.
_EXCHANGE = rf"X25519|X448|{_P256}|{_P384}|(?:(?:SEC|NIST){_S})?P{_S}521(?:{_S}R1)?"
_KEM = rf"ML{_S}KEM(?:{_S}(?:512|768|1024))?|KYBER{_S}(?:512|768|1024)(?:{_S}DRAFT{_S}\d+)?|SNTRUP{_S}761"
_FUSED = tok(rf"(?:{_EXCHANGE}){_S}(?:{_KEM})|(?:{_KEM}){_S}(?:{_EXCHANGE})")
# "NO_MD4" and "without-rsa" say the algorithm is switched off, not that it is used.
_NEGATED = re.compile(r"(?<![A-Z])(?:NO|WITHOUT|DISABLED?)[-_ ]$")

# -- classical names, for languages no other scanner reads ---------------------------------------------------

_J = r"(?:[-_ .]|::)"  # what joins an ambiguous word to the word that makes it cryptography
# "dsa" is also "data structures and algorithms" and a kind of network switch; "dh" is a height difference;
# "des" is a word in French and Spanish. Each needs a neighbour. The look-behinds keep ML-DSA, SLH-DSA, FN-DSA,
# EdDSA and "EccDsa" from being read as DSA, which NIST disallows today.
_NOT_OTHER_DSA = r"(?<![A-Z0-9])(?<!ED[-_ ])(?<!EC[-_ ])(?<!ECC[-_ ])(?<!ML[-_ ])(?<!SLH[-_ ])(?<!HASH[-_ ])(?<!FN[-_ ])"
_DSA = re.compile(
    rf"{_NOT_OTHER_DSA}(?:DSA{_J}(?:KEYS?|SIG|SIGN(?:ING|ATURE|ER)?|VERIFY(?:ING)?|GENERATE|PARAMS?|PARAMETERS?"
    rf"|PUBLIC|PRIVATE|WITH|SHA\d*|CREATE|CRYPTO|CNG|\d{{4}})"
    rf"|(?:EVP{_J}PKEY|SSH|NID|WITH|INIT|ALG|KEY){_J}DSA|SSH{_S}DSS)(?![A-Z0-9])"
)
_DH = tok(
    rf"DIFFIE{_S}HELLMAN|FFDHE?(?:{_S}\d+)?|DHE|MODP{_S}\d{{3,4}}|EVP{_J}PKEY{_J}DH"
    rf"|DH{_J}(?:KEYS?|KEX|GEX|GROUP|PARAMS?|PARAMETERS?|GENERATE|COMPUTE|AGREE|CHECK|METHOD)"
)
_DES = tok(
    rf"DES{_J}(?:CBC|ECB|CFB|OFB|KEYS?|ENCRYPT|DECRYPT|CRYPT|SET|INIT|BLOCK|CIPHER)|(?:EVP|CIPHER|ALG|WITH|SINGLE){_J}DES"
)
_AES_MODES = "GCM|CBC|CTR|CCM|ECB|XTS|CFB|OFB|SIV|KW"
_AES = re.compile(rf"(?<![A-Z0-9])AES(?:{_S}(128|192|256))?(?={_S}(?:{_AES_MODES})|(?![A-Z0-9]))")

# (pattern, name or callable(match) -> name). A name made of others comes before its parts.
_CLASSICAL_TOKENS = [
    (tok(rf"HMAC{_S}(?:WITH{_S})?SHA{_S}1"), "HMAC-SHA-1"),
    (tok(rf"X?CHA{_S}CHA{_S}20{_S}POLY{_S}1305"), "ChaCha20-Poly1305"),
    (tok(rf"3{_S}DES|DES{_S}3|TRIPLE{_S}DES|TDES|TDEA|DES{_S}EDE3?"), "3DES"),
    # Public-key algorithms a quantum computer breaks.
    (tok(r"RSA|RSASSA|RSAES"), "RSA"),
    (_DSA, "DSA"),
    (tok(rf"ED{_S}DSA"), "EdDSA"),
    (tok(r"ED25519"), "Ed25519"),
    (tok(r"ED448"), "Ed448"),
    (tok(r"X25519|CURVE25519"), "X25519"),
    (tok(r"X448|CURVE448"), "X448"),
    (tok(r"ECDSA"), "ECDSA"),
    (tok(r"ECDHE?"), "ECDH"),
    (tok(r"ECIES"), "ECIES"),
    (_DH, "DH"),
    (tok(rf"EL{_S}GAMAL"), "ElGamal"),
    (tok(r"P[-_]?256|PRIME256V1|SECP256R1|NISTP256"), "EC-secp256r1"),
    (tok(r"P[-_]?384|SECP384R1|NISTP384"), "EC-secp384r1"),
    (tok(r"P[-_]?521|SECP521R1|NISTP521"), "EC-secp521r1"),
    (tok(r"SECP256K1"), "EC-secp256k1"),
    # Weak or deprecated today.
    (tok(r"MD4"), "MD4"),
    (tok(r"MD5"), "MD5"),
    (tok(r"SHA[-_]?1"), "SHA-1"),
    (_DES, "DES"),
    (tok(r"RC4|ARC4|ARCFOUR"), "RC4"),
    (tok(r"BLOWFISH"), "Blowfish"),
    # The common symmetric algorithms, so the inventory is not public-key only.
    (_AES, _sized("AES")),
    (tok(rf"SHA{_S}(?:2{_S})?(224|256|384|512)"), lambda match: f"SHA-{match.group(1)}"),
    (tok(rf"SHA{_S}3(?:{_S}(?:224|256|384|512))?"), "SHA-3"),
    (tok(rf"X?CHA{_S}CHA{_S}20"), "ChaCha20"),
    (tok(rf"POLY{_S}1305"), "Poly1305"),
    (tok(r"HMAC"), "HMAC"),
    (tok(r"HKDF"), "HKDF"),
    (tok(r"PBKDF2"), "PBKDF2"),
    (tok(r"ARGON2(?:ID|I|D)?"), "Argon2"),
    (tok(rf"BLAKE2[BSX]?P?(?:{_S}\d+)?"), "BLAKE2"),
    (tok(r"BLAKE3"), "BLAKE3"),
]

# Every classical name this scanner can report, with its CycloneDX primitive. The names are the ones the
# Bearer-derived inventory uses (cbom/derive.py), so the same algorithm found both ways is one asset.
CLASSICAL_NAMES = {
    "RSA": "pke", "DSA": "signature", "EdDSA": "signature", "Ed25519": "signature", "Ed448": "signature",
    "X25519": "key-agree", "X448": "key-agree", "ECDSA": "signature", "ECDH": "key-agree", "ECIES": "pke",
    "DH": "key-agree", "ElGamal": "pke", "EC-secp256r1": "pke", "EC-secp384r1": "pke", "EC-secp521r1": "pke",
    "EC-secp256k1": "pke",
    "MD4": "hash", "MD5": "hash", "SHA-1": "hash", "3DES": "block-cipher", "DES": "block-cipher",
    "RC4": "stream-cipher", "Blowfish": "block-cipher",
    "AES": "block-cipher", "AES-128": "block-cipher", "AES-192": "block-cipher", "AES-256": "block-cipher",
    "SHA-224": "hash", "SHA-256": "hash", "SHA-384": "hash", "SHA-512": "hash", "SHA-3": "hash",
    "ChaCha20": "stream-cipher", "Poly1305": "mac", "ChaCha20-Poly1305": "ae", "HMAC": "mac", "HMAC-SHA-1": "mac",
    "HKDF": "kdf", "PBKDF2": "kdf", "Argon2": "kdf", "BLAKE2": "hash", "BLAKE3": "hash",
}  # fmt: skip
# A name made of others, and the names it makes redundant on its line.
_CLASSICAL_PARTS = {
    "HMAC-SHA-1": {"HMAC", "SHA-1"}, "ChaCha20-Poly1305": {"ChaCha20", "Poly1305"}, "3DES": {"DES"},
    "AES-128": {"AES"}, "AES-192": {"AES"}, "AES-256": {"AES"},
}  # fmt: skip

# The report stage accepts no name outside this list.
ALL_NAMES = NAMES | CLASSICAL_NAMES

# Source languages with neither Bearer rules nor CBOMkit: the only place classical names are looked for.
CLASSICAL_EXTENSIONS = frozenset(ext for ext, language in languages.EXTENSIONS.items() if not languages.scanners_for(language))

# A line that matches neither of these cannot contain a name, and most lines do not: this is what keeps a
# million-line repository inside the time limit.
_HINT = re.compile(r"kem|dsa|wing|kyber|dilithium|sphincs|falcon|hqc|frodo|eliece|ntru|bike", re.IGNORECASE)
_CLASSICAL_HINT = re.compile(
    r"rsa|dsa|dss|ecd|ecies|25519|448|dh|diffie|modp|gamal|256|384|521|md[45]|sha|des|tdea|rc4|arcfour|blowfish"
    r"|aes|cha|1305|hmac|hkdf|pbkdf|argon|blake",
    re.IGNORECASE,
)


def _search(readings: list[str], tokens: list) -> list[str]:
    found: list[str] = []
    for reading in readings:
        for pattern, name in tokens:
            for match in pattern.finditer(reading):
                if _NEGATED.search(reading, max(0, match.start() - 9), match.start()):
                    continue
                resolved = name(match) if callable(name) else name
                if resolved not in found:
                    found.append(resolved)
    return found


def names_in(text: str) -> list[str]:
    """The post-quantum names written in one line of text, most specific only."""
    if not _HINT.search(text):
        return []
    found = _search(variants(text), _TOKENS)
    drop: set[str] = set()
    for name in found:
        drop |= HYBRID_KEMS.get(name, set())
        if name.count("-") == 2 and name.startswith("ML-"):  # ML-KEM-768 makes the bare ML-KEM redundant
            drop.add(name.rsplit("-", 1)[0])
    return [name for name in found if name not in drop]


def classical_names_in(text: str) -> list[str]:
    """The classical names written in one line of text, leaving out the classical half of a hybrid's name."""
    if not _CLASSICAL_HINT.search(text):
        return []
    readings = [_FUSED.sub(lambda match: " " * len(match.group()), reading) for reading in variants(text)]
    found = _search(readings, _CLASSICAL_TOKENS)
    drop: set[str] = set()
    for name in found:
        drop |= _CLASSICAL_PARTS.get(name, set())
    return [name for name in found if name not in drop]


def reads_classical(path: str) -> bool:
    """Whether classical names are looked for in this file: only where no other scanner reads the language."""
    return os.path.splitext(path)[1].lower() in CLASSICAL_EXTENSIONS


def _is_comment(line: str, extension: str) -> bool:
    text = line.lstrip()
    if extension in _HASH_COMMENT:
        return text.startswith("#")
    return text.startswith(("//", "/*", "*", "--", "<!--"))


def _code_lines(text: str, extension: str):
    """(line number, line) for the lines that are not comments.

    A block comment is recognised only when a line starts with ``/*``: looking for ``/*`` anywhere would take a
    string such as ``"*/*"`` for the start of one and skip the code after it.
    """
    block = extension not in _HASH_COMMENT
    inside = False
    for number, line in enumerate(text.splitlines(), start=1):
        if inside:
            inside = "*/" not in line
        elif len(line) > MAX_LINE_CHARS:
            continue
        elif block and line.lstrip().startswith("/*"):
            inside = "*/" not in line
        elif not _is_comment(line, extension):
            yield number, line


def _wanted(name: str) -> str | None:
    """The file's extension if this scanner reads it ("" for a named configuration file), else None."""
    if _TEST_FILE.search(name):
        return None
    extension = os.path.splitext(name)[1].lower()
    if extension in languages.EXTENSIONS or extension in CONFIG_EXTENSIONS:
        return extension
    return "" if name in CONFIG_NAMES else None


def scan_tree(root: Path, timeout_s: float = 120.0) -> dict:
    """Walk a source tree and record where algorithm names appear. Symlinks are never followed."""
    deadline = time.monotonic() + timeout_s
    hits: list[dict] = []
    files = 0
    truncated = None
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not _SKIP_DIR.search(d))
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
            classical = extension in CLASSICAL_EXTENSIONS
            per_name: dict[str, int] = {}
            for number, line in _code_lines(data.decode("utf-8", errors="replace"), extension):
                found = names_in(line)
                if classical:
                    found += classical_names_in(line)
                for name in found:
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
        known = isinstance(name, str) and (name in NAMES or (name in CLASSICAL_NAMES and path and reads_classical(path)))
        if not known or path is None or line is None:
            dropped += 1
            continue
        if (name, path, line) not in seen:
            seen.add((name, path, line))
            hits.append(NameHit(name, path, line))
        if len(hits) >= max_hits:
            break
    return hits, dropped
