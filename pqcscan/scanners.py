"""Adapters for the external scanners. Each one runs a pinned tool against a read-only source tree.

No adapter builds, installs or executes anything from the target. The scan stage is meant to run inside the
container image with no network; see Dockerfile and docs/SECURITY-MODEL.md.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from . import pqnames
from .config import CBOMKIT_LANGUAGES, LIMITS, Limits, ToolPaths

# Plugins of cbomkit-theia we run. "secrets" also reports API keys and tokens; those are dropped in the report
# stage (cbom/merge.py) because secret scanning is not what this tool does.
THEIA_PLUGINS = "certificates,javasecurity,opensslconf,problematicca,secrets"


@dataclass
class ScannerStatus:
    name: str
    status: str  # ok | failed | timeout | skipped
    duration_s: float = 0.0
    detail: str = ""
    output: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _base_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("PQCSCAN_SCANNER_HOME", tempfile.gettempdir()),
        "LANG": "C.UTF-8",
        "TMPDIR": tempfile.gettempdir(),
    }
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    return env


def _run(name: str, cmd: list[str], timeout: int, env: dict[str, str], cwd: Path, stdout_path: Path | None = None):
    """Run one scanner. Returns (status, duration_s, detail). Scanner logs go to ``<out>/logs``."""
    started = time.monotonic()
    log_dir = cwd / "logs"
    log_dir.mkdir(exist_ok=True)
    stdout_file = stdout_path or log_dir / f"{name}.stdout.log"
    try:
        with open(stdout_file, "wb") as stdout, open(log_dir / f"{name}.stderr.log", "wb") as stderr:
            proc = subprocess.run(
                cmd, env=env, cwd=cwd, timeout=timeout, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, check=False
            )
    except subprocess.TimeoutExpired:
        return "timeout", time.monotonic() - started, f"exceeded {timeout}s"
    except OSError as exc:
        return "failed", time.monotonic() - started, f"could not start: {exc.__class__.__name__}"
    duration = time.monotonic() - started
    if proc.returncode != 0:
        return "failed", duration, f"exit code {proc.returncode}"
    return "ok", duration, ""


def _nonempty(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 2


def run_bearer(name: str, target: Path, out: Path, rules_dir: str, tools: ToolPaths, limits: Limits) -> ScannerStatus:
    """Bearer CLI with one external rule directory and its built-in rules disabled."""
    output = out / f"{name}.json"
    if not Path(rules_dir).is_dir():
        return ScannerStatus(name, "failed", detail="rules directory not found")
    cmd = [
        tools.bearer, "scan", str(target),
        "--external-rule-dir", rules_dir,
        "--disable-default-rules",
        "--format", "json",
        "--output", str(output),
        "--exit-code", "0",
        "--quiet", "--hide-progress-bar", "--disable-version-check",
    ]  # fmt: skip
    status, duration, detail = _run(name, cmd, limits.bearer_timeout_s, _base_env(), out)
    if status == "ok" and not _nonempty(output):
        # Bearer writes nothing at all for a tree with no file in a supported language.
        output.write_text("{}")
    return ScannerStatus(name, status, round(duration, 1), detail, output.name if status == "ok" else None)


def run_cbomkit(target: Path, out: Path, languages: dict, tools: ToolPaths, limits: Limits) -> ScannerStatus:
    """CBOMkit (sonar-cryptography) in source-only mode: Java is analysed without a build."""
    name = "cbomkit"
    present = {row["name"] for row in languages.get("languages", [])}
    if not present & CBOMKIT_LANGUAGES:
        return ScannerStatus(name, "skipped", detail="no Java, Python or Go source")
    if not Path(tools.cbomkit_jar).is_file():
        return ScannerStatus(name, "failed", detail="CBOMkit jar not found")
    with tempfile.TemporaryDirectory(prefix="cbomkit-") as work:
        env = _base_env() | {
            "GITHUB_WORKSPACE": str(target),
            "GITHUB_OUTPUT": os.path.join(work, "github_output"),
            "CBOMKIT_OUTPUT_DIR": work,
            "CBOMKIT_JAVA_REQUIRE_BUILD": "false",
            "CBOMKIT_GENERATE_MODULE_CBOMS": "false",
            "CBOMKIT_JAVA_JAR_DIR": tools.cbomkit_jar_dir,
        }
        Path(env["GITHUB_OUTPUT"]).touch()
        cmd = [tools.java, f"-Xmx{limits.cbomkit_heap_mb}m", "-jar", tools.cbomkit_jar]
        status, duration, detail = _run(name, cmd, limits.cbomkit_timeout_s, env, out)
        produced = Path(work) / "cbom.json"
        output = out / "cbomkit.json"
        if status == "ok":
            if _nonempty(produced):
                output.write_bytes(produced.read_bytes())
            else:
                status, detail = "failed", "no CBOM produced"
    return ScannerStatus(name, status, round(duration, 1), detail, output.name if status == "ok" else None)


def run_theia(target: Path, out: Path, tools: ToolPaths, limits: Limits) -> ScannerStatus:
    """CBOMkit-theia in directory mode: certificates, key files, OpenSSL and java.security configuration."""
    name = "theia"
    output = out / "theia.json"
    cmd = [tools.theia, "dir", str(target), "-p", THEIA_PLUGINS, "--log-level", "warn"]
    status, duration, detail = _run(name, cmd, limits.theia_timeout_s, _base_env(), out, stdout_path=output)
    if status == "ok" and not _nonempty(output):
        # theia exits 0 on configuration errors and prints nothing; an empty result is a failure, not a clean scan.
        status, detail = "failed", "no output"
    if status != "ok":
        output.unlink(missing_ok=True)
    return ScannerStatus(name, status, round(duration, 1), detail, output.name if status == "ok" else None)


def run_pqnames(target: Path, out: Path, limits: Limits) -> ScannerStatus:
    """pqc-scan's own search for the names of post-quantum algorithms. Runs in this process; see pqnames.py."""
    started = time.monotonic()
    output = out / "pq-names.json"
    try:
        result = pqnames.scan_tree(target, limits.pqnames_timeout_s)
        output.write_text(json.dumps(result))
    except (OSError, ValueError, RecursionError) as exc:
        return ScannerStatus(pqnames.SCANNER, "failed", round(time.monotonic() - started, 1), exc.__class__.__name__)
    detail = f"stopped at the {result['truncated']}; partial" if result["truncated"] else ""
    return ScannerStatus(pqnames.SCANNER, "ok", round(time.monotonic() - started, 1), detail, output.name)


def run_all(target: Path, out: Path, languages: dict, tools: ToolPaths | None = None, limits: Limits = LIMITS) -> list[ScannerStatus]:
    tools = tools or ToolPaths()
    return [
        run_bearer("bearer-pqc", target, out, tools.pqc_rules, tools, limits),
        run_bearer("bearer-weak", target, out, tools.weak_rules, tools, limits),
        run_cbomkit(target, out, languages, tools, limits),
        run_theia(target, out, tools, limits),
        run_pqnames(target, out, limits),
    ]


def tool_versions(tools: ToolPaths | None = None) -> dict[str, str]:
    """Versions of the installed tools. Pinned versions come from tools.lock.json; Bearer is also asked directly."""
    from .config import tools_lock

    lock = tools_lock()
    versions = {
        "bearer": lock["bearer"]["version"],
        "pqc-rules": lock["pqc_rules"]["commit"],
        "bearer-rules": lock["bearer_rules"]["version"],
        "cbomkit-action": lock["cbomkit_action"]["version"],
        "cbomkit-theia": lock["cbomkit_theia"]["version"],
    }
    tools = tools or ToolPaths()
    try:
        out = subprocess.run([tools.bearer, "version"], capture_output=True, text=True, timeout=30, env=_base_env(), check=False)
        first = (out.stdout or out.stderr).strip().splitlines()[0]
        if first.startswith("bearer version "):
            versions["bearer"] = first.removeprefix("bearer version ").split(",")[0].strip()
    except (OSError, subprocess.SubprocessError, IndexError):
        pass
    return versions
