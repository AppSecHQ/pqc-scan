"""Tool locations, limits and packaged data. Everything a deployment may need to change is here."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path


def data_path(name: str) -> Path:
    return Path(str(resources.files("pqcscan") / "data" / name))


@lru_cache(maxsize=1)
def tools_lock() -> dict:
    return json.loads(data_path("tools.lock.json").read_text())


@dataclass(frozen=True)
class ToolPaths:
    """Where the scanners live. The defaults match the container image; override with environment variables."""

    bearer: str = field(default_factory=lambda: os.environ.get("PQCSCAN_BEARER_BIN", "bearer"))
    pqc_rules: str = field(default_factory=lambda: os.environ.get("PQCSCAN_PQC_RULES_DIR", "/opt/pqc-rules/rules"))
    weak_rules: str = field(default_factory=lambda: os.environ.get("PQCSCAN_WEAK_RULES_DIR", "/opt/bearer-weak-rules"))
    cbomkit_jar: str = field(
        default_factory=lambda: os.environ.get("PQCSCAN_CBOMKIT_JAR", "/opt/cbomkit-action/CBOMkit-action.jar")
    )
    cbomkit_jar_dir: str = field(
        default_factory=lambda: os.environ.get("PQCSCAN_CBOMKIT_JAVA_JAR_DIR", "/opt/cbomkit-action/java/scan")
    )
    theia: str = field(default_factory=lambda: os.environ.get("PQCSCAN_THEIA_BIN", "cbomkit-theia"))
    java: str = field(default_factory=lambda: os.environ.get("PQCSCAN_JAVA_BIN", "java"))


@dataclass(frozen=True)
class Limits:
    max_repo_mb: int = 500
    # Ceiling for an admin's per-request override (`/approve max-mb=N`).
    max_repo_mb_override: int = 2000
    bearer_timeout_s: int = 900
    cbomkit_timeout_s: int = 600
    theia_timeout_s: int = 300
    pqnames_timeout_s: int = 120
    cbomkit_heap_mb: int = 3072
    # Report stage: caps applied to scanner output, which is untrusted.
    max_raw_file_bytes: int = 100 * 1024 * 1024
    max_findings: int = 20000
    max_components: int = 5000
    max_occurrences_per_asset: int = 2000
    max_occurrences_in_report: int = 50
    max_findings_in_report: int = 500
    max_comment_chars: int = 60000
    # Reports index: caps on files read back from the reports branch, which are untrusted like scanner output.
    max_latest_file_bytes: int = 4096
    max_summary_file_bytes: int = 20 * 1024 * 1024
    max_index_rows: int = 1000
    open_requests_per_requester: int = 3


LIMITS = Limits()

# Languages each source scanner understands, by the names used in languages.py.
PQC_RULES_LANGUAGES = frozenset({"Go", "Java", "JavaScript", "TypeScript", "PHP", "Python", "Ruby"})
CBOMKIT_LANGUAGES = frozenset({"Java", "Python", "Go"})

SEVERITIES = ("critical", "high", "medium", "low", "warning")
