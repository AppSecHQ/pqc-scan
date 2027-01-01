"""Runs the real scanners in the container image against tests/fixtures/sample-app.

Needs Docker and a built image (scripts/build-image.sh). Select with ``pytest -m integration``.
"""

import json
import os
import shutil
import subprocess

import pytest

from pqcscan.cbom.validate import bom_errors

from .conftest import FIXTURES

pytestmark = pytest.mark.integration

IMAGE = os.environ.get("PQCSCAN_IMAGE", "pqc-scan:local")
SAMPLE_APP = FIXTURES / "sample-app"

# What Bearer + pqc-rules must report for the sample app: (rule, file, line).
EXPECTED_FINDINGS = {
    ("go_pqc_key_generation", "go/main.go", 15),
    ("go_pqc_key_generation", "go/main.go", 16),
    ("go_pqc_tls_max_version", "go/main.go", 19),
    ("go_pqc_key_generation", "go/hybrid/kex.go", 12),
    ("go_pqc_key_agreement", "go/hybrid/kex.go", 16),
    ("java_pqc_key_generation", "java/src/main/java/demo/App.java", 13),
    ("java_pqc_signature", "java/src/main/java/demo/App.java", 17),
    ("javascript_pqc_key_agreement", "js/app.js", 5),
    ("javascript_pqc_jwt_algorithm", "js/app.js", 10),
    ("javascript_pqc_key_generation", "js/app.js", 14),
    ("php_pqc_key_generation", "php/app.php", 5),
    ("php_pqc_signature", "php/app.php", 10),
    ("python_pqc_key_generation", "python/app.py", 8),
    ("python_pqc_key_generation", "python/app.py", 9),
    ("python_pqc_key_agreement", "python/app.py", 14),
    ("python_pqc_signature", "python/app.py", 18),
    ("ruby_pqc_key_generation", "ruby/app.rb", 5),
    ("ruby_pqc_signature", "ruby/app.rb", 9),
}


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    if shutil.which("docker") is None:
        pytest.skip("docker is not available")
    out = tmp_path_factory.mktemp("report")
    out.chmod(0o777)
    cmd = [
        "docker", "run", "--rm",
        "--network", "none",
        "--read-only", "--tmpfs", "/tmp:exec,size=2g",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{SAMPLE_APP}:/src:ro",
        "-v", f"{out}:/out",
        IMAGE, "run", "/src", "--out", "/out", "--keep-raw", "/out/raw",
    ]  # fmt: skip
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=900, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    return out


def load(report, name):
    return json.loads((report / name).read_text())


def test_every_scanner_ran_offline_in_the_locked_down_container(report):
    statuses = {s["name"]: s["status"] for s in load(report, "summary.json")["scanners"]}
    assert statuses == {"bearer-pqc": "ok", "bearer-weak": "ok", "cbomkit": "ok", "theia": "ok", "pq-names": "ok"}


def test_pqc_findings_match_the_sample_app(report):
    found = {(f["rule_id"], f["path"], f["line"]) for f in load(report, "pqc-findings.json")["findings"]}
    assert found == EXPECTED_FINDINGS


def test_cbom_is_valid_and_merges_all_three_sources(report):
    cbom = load(report, "cbom.cdx.json")
    assert bom_errors(cbom) == []
    detectors = {}
    for component in cbom["components"]:
        key = (component["name"], component["cryptoProperties"]["assetType"])
        detectors[key] = {p["value"] for p in component["properties"] if p["name"] == "pqcscan:detector"}
    assert detectors[("RSA-2048", "algorithm")] >= {"cbomkit", "bearer-pqc-rules"}
    assert detectors[("MD5", "algorithm")] >= {"cbomkit", "bearer-rules"}  # Java, Python, Go via CBOMkit; the rest via rules
    assert detectors[("ECDH", "algorithm")] == {"bearer-pqc-rules", "pqc-scan name search"}  # JavaScript by rule, C by name
    assert detectors[("pqc-scan-test-fixture.invalid", "certificate")] == {"cbomkit-theia"}
    assert detectors[("RSA-2048", "related-crypto-material")] == {"cbomkit-theia"}  # the key file
    assert detectors[("TLSv1.2", "protocol")] == {"bearer-pqc-rules"}


def test_post_quantum_names_are_found_and_the_hybrid_is_not_reported_as_high(report):
    """The name search runs in the container too: it reads Rust, which no other scanner does."""
    cbom = load(report, "cbom.cdx.json")
    found = {c["name"]: c for c in cbom["components"] if any(p["value"] == "pqc-scan name search" for p in c["properties"])}
    risk = {name: {p["value"] for p in c["properties"] if p["name"] == "pqcscan:risk"} for name, c in found.items()}
    assert {name for name, flags in risk.items() if flags == {"post-quantum"}} == {"ML-KEM", "X25519MLKEM768", "ML-DSA-65"}
    assert [o["location"] for o in found["ML-DSA-65"]["evidence"]["occurrences"]] == ["rust/main.rs", "rust/main.rs"]
    # Classical names, in the two languages nothing else reads.
    assert set(found) - {"ML-KEM", "X25519MLKEM768", "ML-DSA-65"} == {"RSA", "ECDH", "EC-secp256r1", "MD5", "3DES", "Ed448"}
    assert [(o["location"], o["line"]) for o in found["3DES"]["evidence"]["occurrences"]] == [("c/legacy.c", 21)]
    assert (risk["3DES"], risk["Ed448"]) == ({"weak"}, {"quantum-vulnerable"})
    assert "c/legacy.c" in {o["location"] for o in found["ECDH"]["evidence"]["occurrences"]}
    assert "RC4" not in {c["name"] for c in cbom["components"]}  # named only in a comment and in "#define NO_RC4"

    findings = {(f["path"], f["line"]): f for f in load(report, "pqc-findings.json")["findings"]}
    exchange = findings[("go/hybrid/kex.go", 16)]
    assert (exchange["severity"], exchange["context"], exchange["rule_severity"]) == ("low", "hybrid", "high")
    assert "context" not in findings[("go/main.go", 15)]


def test_key_material_is_never_extracted(report):
    published = "".join(p.read_text() for p in report.iterdir() if p.is_file())
    key_body = (SAMPLE_APP / "certs" / "test-only-key.pem").read_text().splitlines()[1]
    assert key_body not in published and "BEGIN" not in published


def test_coverage_statement_names_what_was_not_read(report):
    coverage = load(report, "summary.json")["coverage"]
    assert {r["name"] for r in coverage["languages"] if r["scanners"] == []} == {"Rust", "C"}
    text = (report / "report.md").read_text()
    assert "| Rust | 9.3% | **not covered** | **names only** |" in text and "| C | 17.8% | **not covered** | **names only** |" in text


def test_recorded_fixture_is_current(report):
    """tests/fixtures/sample-raw is this scan's raw output, recorded. Fail when the tools start to disagree with it."""
    recorded = json.loads((FIXTURES / "sample-raw" / "bearer-pqc.json").read_text())
    fresh = json.loads((report / "raw" / "bearer-pqc.json").read_text())
    def key(doc):
        return sorted((f["id"], f["filename"], f["line_number"]) for group in doc.values() for f in group)
    assert key(recorded) == key(fresh)
