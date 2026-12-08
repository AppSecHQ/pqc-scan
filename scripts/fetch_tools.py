#!/usr/bin/env python3
"""Download the pinned scanners and rulesets named in tools.lock.json, verifying every checksum.

Used by the Dockerfile. Standard library only, so it can run before anything else is installed.

    fetch_tools.py --lock pqcscan/data/tools.lock.json --dest /fetch --platform linux_amd64

Writes:
    <dest>/bin/bearer
    <dest>/pqc-rules/{rules/,mapping.csv,LICENSE.txt}
    <dest>/bearer-weak-rules/   the cryptography subset of Bearer's default rules
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

# Bearer's default rules that concern weak cryptography. Their hits feed the inventory (see cbom/derive.py).
WEAK_RULE = re.compile(
    r"weak_(encryption|hash|password_encryption|password_hash|key_strength|crypto|tls_version)"
    r"|blocklist_(des|md5|rc4|sha1)|bad_tls_settings|missing_tls_minversion|rsa_no_padding"
)
NOT_CRYPTO = re.compile(r"adler32|crc32")
RULE_ID = re.compile(r'^\s+id:\s*"?([a-z0-9_]+)"?\s*$', re.MULTILINE)
IMPORTS = re.compile(r"^imports:\n((?:\s+-\s+\S+\n)+)", re.MULTILINE)


def download(url: str, sha256: str, dest: Path) -> None:
    if not url.startswith("https://github.com/"):
        raise SystemExit(f"refusing to download from {url}")
    with urllib.request.urlopen(url, timeout=120) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != sha256:
        raise SystemExit(f"checksum mismatch for {url}: expected {sha256}, got {digest}")
    dest.write_bytes(data)


def extract(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")


def fetch_bearer(lock: dict, platform: str, dest: Path, tmp: Path) -> None:
    version = lock["bearer"]["version"]
    name = f"bearer_{version}_{platform}.tar.gz"
    archive = tmp / name
    download(f"https://github.com/Bearer/bearer/releases/download/v{version}/{name}", lock["bearer"]["sha256"][platform], archive)
    extract(archive, tmp / "bearer")
    (dest / "bin").mkdir(parents=True, exist_ok=True)
    shutil.copy(tmp / "bearer" / "bearer", dest / "bin" / "bearer")
    (dest / "bin" / "bearer").chmod(0o755)
    shutil.copy(tmp / "bearer" / "LICENSE.txt", dest / "bin" / "bearer.LICENSE.txt") if (tmp / "bearer" / "LICENSE.txt").exists() else None


def fetch_pqc_rules(lock: dict, dest: Path, tmp: Path) -> None:
    """Fetched by commit SHA, which is its own integrity check."""
    repo, commit = lock["pqc_rules"]["repo"], lock["pqc_rules"]["commit"]
    work = tmp / "pqc-rules"
    work.mkdir()
    git = ["git", "-c", "advice.detachedHead=false", "-C", str(work)]
    subprocess.run([*git, "init", "--quiet"], check=True)
    subprocess.run([*git, "fetch", "--quiet", "--depth", "1", f"https://github.com/{repo}.git", commit], check=True)
    subprocess.run([*git, "checkout", "--quiet", "FETCH_HEAD"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != commit:
        raise SystemExit(f"pqc-rules: expected {commit}, got {head}")
    mapping = hashlib.sha256((work / "mapping.csv").read_bytes()).hexdigest()
    if mapping != lock["pqc_rules"]["mapping_sha256"]:
        raise SystemExit("pqc-rules mapping.csv does not match tools.lock.json; update the vendored copy and the lock together")
    out = dest / "pqc-rules"
    out.mkdir(parents=True)
    shutil.copytree(work / "rules", out / "rules")
    for name in ("mapping.csv", "LICENSE.txt"):
        shutil.copy(work / name, out / name)


def select_weak_rules(source: Path, out: Path) -> int:
    """Copy the weak-cryptography rules and every auxiliary rule they import."""
    files, imports = {}, {}
    for path in sorted(source.rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        match = RULE_ID.search(text)
        if not match:
            continue
        files[match.group(1)] = path
        block = IMPORTS.search(text)
        imports[match.group(1)] = re.findall(r"-\s+(\S+)", block.group(1)) if block else []
    todo = [rule for rule in files if WEAK_RULE.search(rule) and not NOT_CRYPTO.search(rule)]
    selected: set[str] = set()
    while todo:
        rule = todo.pop()
        if rule in selected or rule not in files:
            continue
        selected.add(rule)
        todo.extend(imports[rule])
    for rule in sorted(selected):
        target = out / files[rule].relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(files[rule], target)
    return len(selected)


def fetch_bearer_rules(lock: dict, dest: Path, tmp: Path) -> None:
    repo, version = lock["bearer_rules"]["repo"], lock["bearer_rules"]["version"]
    source = tmp / "bearer-rules"
    for language, sha256 in sorted(lock["bearer_rules"]["sha256"].items()):
        archive = tmp / f"{language}.tar.gz"
        download(f"https://github.com/{repo}/releases/download/{version}/{language}.tar.gz", sha256, archive)
        extract(archive, source / language)
    count = select_weak_rules(source, dest / "bearer-weak-rules")
    if count < 20:
        raise SystemExit(f"only {count} weak-cryptography rules selected; the upstream layout may have changed")
    print(f"selected {count} weak-cryptography rules", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", required=True)
    parser.add_argument("--dest", required=True)
    parser.add_argument("--platform", required=True, help="linux_amd64 or linux_arm64")
    args = parser.parse_args()
    lock = json.loads(Path(args.lock).read_text())
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        fetch_bearer(lock, args.platform, dest, Path(tmp))
        fetch_pqc_rules(lock, dest, Path(tmp))
        fetch_bearer_rules(lock, dest, Path(tmp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
