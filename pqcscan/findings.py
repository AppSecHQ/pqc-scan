"""PQC findings: rule metadata shipped with pqc-scan, and validation of Bearer's JSON output."""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from functools import lru_cache

import yaml

from . import pqnames
from .config import LIMITS, SEVERITIES, Limits, data_path
from .sanitize import safe_rel_path, strip_prefix, to_int
from .tokens import tok, variants

RULE_ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,99}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{8,64}(_\d{1,6})?$")


@dataclass(frozen=True)
class Rule:
    id: str
    language: str
    family: str
    title: str
    severity: str
    cwe: str
    nist_ir_8547: str
    replacement: str
    cnsa_2_0: str
    standards: tuple[tuple[str, str], ...]
    detects: str


_STANDARD_COLUMNS = (
    ("owasp_top10", "OWASP Top 10"), ("owasp_asvs", "OWASP ASVS"), ("pci_dss", "PCI DSS"),
    ("nist_800_53", "NIST SP 800-53"), ("iso_27001", "ISO/IEC 27001"), ("nist_csf", "NIST CSF"), ("nis2", "NIS2"),
)  # fmt: skip


@lru_cache(maxsize=1)
def load_rules() -> dict[str, Rule]:
    """Rule metadata from the pinned pqc-rules ``mapping.csv`` (vendored; checksum in tools.lock.json)."""
    rules = {}
    with open(data_path("pqc-rules-mapping.csv"), newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rules[row["rule_id"]] = Rule(
                id=row["rule_id"], language=row["language"], family=row["family"], title=row["title"],
                severity=row["severity"].lower(), cwe=row["cwe"], nist_ir_8547=row["nist_ir_8547"],
                replacement=row["replacement"], cnsa_2_0=row["cnsa_2_0"],
                standards=tuple((label, row[col]) for col, label in _STANDARD_COLUMNS if row.get(col)),
                detects=row["detects"],
            )  # fmt: skip
    return rules


@lru_cache(maxsize=1)
def load_families() -> dict[str, dict]:
    return yaml.safe_load(data_path("families.yml").read_text())


@dataclass
class Finding:
    rule_id: str
    language: str
    family: str
    severity: str
    title: str
    path: str
    line: int
    end_line: int | None = None
    column: int | None = None
    end_column: int | None = None
    fingerprint: str | None = None
    # Set when the location is the classical half of a hybrid key exchange; see mark_hybrid. ``rule_severity``
    # then keeps the severity the rule itself gives.
    context: str | None = None
    rule_severity: str | None = None
    # The matched source line. Used only to recognise algorithm names; never written to any output.
    code: str = field(default="", repr=False, compare=False)

    def to_dict(self) -> dict:
        data = {k: v for k, v in self.__dict__.items() if k != "code" and v is not None}
        return data


def _iter_raw(raw: object):
    """Bearer groups findings by severity: ``{"high": [...], "medium": [...]}``."""
    if not isinstance(raw, dict):
        return
    for severity in SEVERITIES:
        items = raw.get(severity)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    yield item


def _location(item: dict, prefixes: list[str]):
    path = item.get("filename")
    path = safe_rel_path(strip_prefix(path, prefixes)) if isinstance(path, str) else None
    line = to_int(item.get("line_number"), 1)
    return path, line


def _code(item: dict) -> str:
    code = item.get("code_extract")
    return code[:2000] if isinstance(code, str) else ""


def normalize_pqc(raw: object, prefixes: list[str] | None = None, limits: Limits = LIMITS) -> tuple[list[Finding], int]:
    """Validate Bearer + pqc-rules output. Returns (findings, number of entries dropped as invalid).

    Only the rule id, the location and the fingerprint are taken from the scanner output. Titles, severities and
    remediation text come from the rule metadata shipped with pqc-scan.
    """
    rules = load_rules()
    findings: list[Finding] = []
    dropped = 0
    seen = set()
    for item in _iter_raw(raw):
        rule = rules.get(item.get("id")) if isinstance(item.get("id"), str) else None
        path, line = _location(item, prefixes or [])
        if rule is None or path is None or line is None:
            dropped += 1
            continue
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        column = source.get("column") if isinstance(source.get("column"), dict) else {}
        fingerprint = item.get("fingerprint")
        finding = Finding(
            rule_id=rule.id, language=rule.language, family=rule.family, severity=rule.severity, title=rule.title,
            path=path, line=line, end_line=to_int(source.get("end"), line),
            column=to_int(column.get("start"), 1), end_column=to_int(column.get("end"), 1),
            fingerprint=fingerprint if isinstance(fingerprint, str) and FINGERPRINT_RE.match(fingerprint) else None,
            code=_code(item),
        )  # fmt: skip
        key = (finding.rule_id, finding.path, finding.line, finding.column)
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
        if len(findings) >= limits.max_findings:
            break
    _sort(findings)
    return findings, dropped


def _sort(findings: list[Finding]) -> None:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    families = load_families()
    findings.sort(key=lambda f: (order[f.severity], families.get(f.family, {}).get("order", 99), f.path, f.line))


HYBRID = "hybrid"
HYBRID_SEVERITY = "low"
_HYBRID_FAMILIES = ("key_agreement", "key_generation")
# A directory or file named for a hybrid scheme. "hybrid" alone also means hybrid encryption (HPKE, ECIES), so
# the name counts only when the same directory names a hybrid KEM in its code.
_HYBRID_PATH = tok(r"HYBRID|X[-_ ]?WING|COMPOSITE")


def mark_hybrid(findings: list[Finding], hybrid_dirs: set[str]) -> int:
    """Lower the severity of classical key exchange that is one half of a hybrid with a post-quantum KEM.

    NIST keeps allowing a classical exchange as one input to a hybrid after it disallows the exchange on its
    own, and what a hybrid protects is not exposed to "record now, decrypt later". Two things count as evidence:
    the matched line itself names a hybrid KEM (``X25519MLKEM768``), or the file sits in a directory or file
    named for a hybrid scheme and code in that directory names a hybrid KEM (``hybrid_dirs``, from the name
    search). Returns the number of findings marked.
    """
    marked = 0
    for finding in findings:
        if finding.family not in _HYBRID_FAMILIES:
            continue
        directory = finding.path.rsplit("/", 1)[0] if "/" in finding.path else ""
        in_line = any(name in pqnames.HYBRID_KEMS for name in pqnames.names_in(finding.code))
        in_package = directory in hybrid_dirs and any(_HYBRID_PATH.search(text) for text in variants(finding.path))
        if in_line or in_package:
            finding.context = HYBRID
            if finding.severity != HYBRID_SEVERITY:
                finding.rule_severity, finding.severity = finding.severity, HYBRID_SEVERITY
            marked += 1
    if marked:
        _sort(findings)
    return marked


@dataclass
class WeakHit:
    """A hit from Bearer's own weak-cryptography rules. It only feeds the inventory."""

    rule_id: str
    path: str
    line: int
    code: str = field(default="", repr=False)


def normalize_weak(raw: object, prefixes: list[str] | None = None, limits: Limits = LIMITS) -> tuple[list[WeakHit], int]:
    hits: list[WeakHit] = []
    dropped = 0
    for item in _iter_raw(raw):
        rule_id = item.get("id")
        path, line = _location(item, prefixes or [])
        if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id) or path is None or line is None:
            dropped += 1
            continue
        hits.append(WeakHit(rule_id, path, line, _code(item)))
        if len(hits) >= limits.max_findings:
            break
    return hits, dropped
