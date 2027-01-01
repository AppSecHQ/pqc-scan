import json
import re
from datetime import datetime, timezone

import pytest

from pqcscan.cbom.validate import bom_errors
from pqcscan.cli import main
from pqcscan.report import build_report

from .conftest import FIXTURES, HOSTILE, SHA, bearer_finding, crypto_component, write_raw

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
SAMPLE_RAW = FIXTURES / "sample-raw"
FILES = {"report.md", "comment.md", "summary.json", "cbom.cdx.json", "pqc.sarif", "pqc-findings.json", "scan-meta.json"}


def load(out, name):
    return json.loads((out / name).read_text())


def test_sample_app_report(tmp_path):
    """The recorded scanner output for tests/fixtures/sample-app, through the whole report stage."""
    out = tmp_path / "report"
    links = {
        "report": f"https://github.com/AppSecHQ/pqc-scan/blob/reports/reports/o/r/{SHA}",
        "run": "https://github.com/AppSecHQ/pqc-scan/actions/runs/1",
        "index": "https://github.com/AppSecHQ/pqc-scan/tree/reports#readme",
    }
    summary = build_report(SAMPLE_RAW, out, slug="o/r", sha=SHA, links=links, now=NOW)

    assert {p.name for p in out.iterdir()} == FILES
    assert summary["pqc"]["total"] == 18
    # go/hybrid pairs X25519 with ML-KEM-768: its key exchange and key generation are reported at low severity.
    assert summary["pqc"]["by_severity"] == {"high": 2, "medium": 14, "low": 2} and summary["pqc"]["hybrid_context"] == 2
    assert [r["family"] for r in summary["pqc"]["by_family"]] == ["key_agreement", "tls_max_version", "signature", "jwt_algorithm", "key_generation"]
    assert set(summary["pqc"]["by_language"]) == {"Go", "Java", "JavaScript", "PHP", "Python", "Ruby"}

    cbom = load(out, "cbom.cdx.json")
    assert bom_errors(cbom) == []
    names = {c["name"] for c in cbom["components"]}
    assert {"RSA-2048", "MD5", "SHA-1", "ECDH", "TLSv1.2", "RSA-PKCS1-1.5-SHA-256", "pqc-scan-test-fixture.invalid"} <= names
    assert summary["inventory"]["by_risk"]["weak"] >= 2 and summary["inventory"]["by_risk"]["quantum-vulnerable"] >= 8

    # Quantum-vulnerable assets are split by the date NIST stops allowing them, most urgent first.
    inventory = summary["inventory"]
    assert list(inventory["by_transition"]) == ["disallowed-after-2027", "disallowed-after-2032", "undetermined"]
    assert sum(inventory["by_transition"].values()) == inventory["by_risk"]["quantum-vulnerable"]
    assert inventory["risk_policy_version"] == 3
    by_asset = {a["name"]: a["transition"] for a in inventory["assets"] if a["type"] == "algorithm"}
    assert by_asset["EC-secp256r1"] == "disallowed-after-2027" and by_asset["RSA-2048"] == "disallowed-after-2032"
    assert by_asset["ECDH"] == "undetermined" and by_asset["AES-256"] is None
    assert any("31 December 2027" in h and "EC-secp256r1" in h for h in summary["highlights"])

    # Post-quantum algorithms are in the inventory, found by name: ML-DSA in Rust, which no other scanner reads.
    assert by_asset["ML-DSA-65"] is None and by_asset["X25519MLKEM768"] is None
    found = {a["name"]: a for a in inventory["assets"] if "pqc-scan name search" in a["detectors"]}
    post_quantum = {name for name, a in found.items() if a["risk"] == ["post-quantum"]}
    assert post_quantum == {"ML-KEM", "X25519MLKEM768", "ML-DSA-65"}
    # In C and Rust, which no other scanner reads, classical algorithms are found by name too. One that another
    # scanner also reported elsewhere is the same asset; Triple DES and Ed448 are in the C file only.
    assert set(found) - post_quantum == {"RSA", "ECDH", "EC-secp256r1", "MD5", "3DES", "Ed448"}
    assert set(found["MD5"]["detectors"]) == {"bearer-rules", "cbomkit", "pqc-scan name search"}
    only = {a["name"] for a in inventory["assets"] if a["detectors"] == ["pqc-scan name search"]}
    assert only == post_quantum | {"3DES", "Ed448"} and inventory["name_search_only"] == 5
    assert (found["3DES"]["risk"], found["Ed448"]["risk"], found["Ed448"]["transition"]) == (["weak"], ["quantum-vulnerable"], "disallowed-after-2032")
    assert any(h.startswith("Quantum-vulnerable algorithms are named in code the PQC rules cannot read: Ed448.") for h in summary["highlights"])
    assert any("3DES" in h and "1 is known only by name" in h for h in summary["highlights"])
    assert summary["pqc"]["total"] == 18  # a name is an inventory entry, never a finding
    assert any("Standardized post-quantum algorithms are named in the code" in h and "ML-DSA-65" in h for h in summary["highlights"])
    # The X25519 half of the hybrid in go/hybrid is not counted as exposed key exchange.
    assert any(h.startswith("2 places establish or encrypt keys") for h in summary["highlights"])
    assert any(h.startswith("2 locations are the classical half of a hybrid key exchange") for h in summary["highlights"])
    key_exchange = next(r for r in summary["pqc"]["by_family"] if r["family"] == "key_agreement")
    assert (key_exchange["count"], key_exchange["hybrid"]) == (3, 1)

    # Coverage: the Rust and C files are counted, and reported as read for names only.
    coverage = summary["coverage"]
    unread = {r["name"] for r in coverage["languages"] if r["scanners"] == []}
    assert unread == {"Rust", "C"} and 0 < coverage["pqc_rules_percent"] < 100

    report = (out / "report.md").read_text()
    for heading in ("## Summary", "## Coverage", "## Cryptographic inventory", "## PQC findings", "## Where to start", "## Method and limits"):
        assert heading in report
    assert report.index("## Coverage") < report.index("## Cryptographic inventory")
    assert "Test and example code is left out of the findings" in report
    assert "| Disallowed after 2027 | 3 |" in report and "Quantum-vulnerable (disallowed after 2027)" in report
    assert "after 2030" not in report and "after 2035" not in report  # the dates NIST replaced on 30 December 2026
    assert "`go_pqc_key_agreement` · hybrid, low severity" in report and "| 3 (1 in hybrids, low) |" in report
    assert "1 of these is in hybrid key-exchange code" in report and "so it is listed at **low** severity" in report
    assert "classical names where no other scanner reads) | completed" in report
    assert "| **not covered** | **names only** |" in report and "In the other languages algorithms are found by name only" in report
    assert "| `3DES` | block cipher |  | Classically weak or deprecated |" in report
    comment = (out / "comment.md").read_text()
    assert "| Disallowed after 2027 | 3 |" in comment
    # A closed request still leads to every other completed scan.
    assert "- [All completed scans](https://github.com/AppSecHQ/pqc-scan/tree/reports#readme)" in comment
    assert "All completed scans" not in report
    assert f"https://github.com/o/r/blob/{SHA}/go/main.go#L15" in report
    assert "| Rust |" in report and "**not covered**" in report

    comment = (out / "comment.md").read_text()
    assert len(comment) < 60000 and f"reports/o/r/{SHA}/report.md" in comment and "### High-severity locations" in comment

    sarif = load(out, "pqc.sarif")
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and len(run["results"]) == 18
    hybrid = [r for r in run["results"] if r.get("properties", {}).get("pqcscan:context") == "hybrid"]
    assert sorted((r["ruleId"], r["level"], r["properties"]["pqcscan:ruleSeverity"]) for r in hybrid) == [
        ("go_pqc_key_agreement", "note", "high"), ("go_pqc_key_generation", "note", "medium"),
    ]  # fmt: skip
    assert run["versionControlProvenance"] == [{"repositoryUri": "https://github.com/o/r", "revisionId": SHA}]
    assert {r["ruleId"] for r in run["results"]} == {d["id"] for d in run["tool"]["driver"]["rules"]}
    assert all(not r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("/") for r in run["results"])


def test_no_source_code_or_key_material_is_published(tmp_path):
    out = tmp_path / "report"
    build_report(SAMPLE_RAW, out, slug="o/r", sha=SHA, now=NOW)
    published = "".join(p.read_text() for p in out.iterdir())
    # Lines of the fixture's source, present in Bearer's raw output as code extracts.
    for snippet in ("rsa.GenerateKey(rand.Reader", "createECDH('prime256v1')", "generate_private_key(public_exponent", "OpenSSL::PKey::RSA.new"):
        assert snippet in (SAMPLE_RAW / "bearer-pqc.json").read_text()
        assert snippet not in published
    assert "BEGIN" not in published
    materials = [c["cryptoProperties"]["relatedCryptoMaterialProperties"] for c in load(out, "cbom.cdx.json")["components"] if c["cryptoProperties"]["assetType"] == "related-crypto-material"]
    assert materials and all("value" not in m for m in materials)
    assert '"value": "M' in (SAMPLE_RAW / "theia.json").read_text()  # the raw output did carry a public key value
    assert '"/src' not in published and "full_filename" not in published  # no absolute paths from the scan host


def _hostile_raw(tmp_path):
    hostile_path = "dir/@attacker <img src=x onerror=alert(1)> [x](https://evil.example) `tick` |pipe|.py"
    pqc = {
        "high": [bearer_finding("python_pqc_key_agreement", hostile_path, 3, "ec.ECDH() # @attacker https://evil.example")],
        "medium": [bearer_finding("python_pqc_signature", "ok.py", 1, text) for text in HOSTILE] + [{"id": "x"}, 7, None],
    }
    cbomkit = {
        "components": [crypto_component(text, "algorithm", {"primitive": "hash", "parameterSetIdentifier": text}, [(hostile_path, 9)], ref=f"r{i}") for i, text in enumerate(HOSTILE)]
        + [crypto_component("@attacker.example", "certificate", {"subjectName": "</summary><script>x</script>", "issuerName": "@attacker https://evil.example"}, [("c.pem", None)])],
        "dependencies": [{"ref": "r0", "dependsOn": ["r1", "nope", 5]}, "junk"],
    }
    languages = {"languages": [{"name": "Python", "bytes": 10, "files": 1}, {"name": "<script>", "bytes": 10}, {"name": "Rust", "bytes": -5}, "junk"]}
    meta = {
        "target": {"slug": "evil/override", "sha": "f" * 40, "path": "/src", "name": "@attacker"},
        "tools": {"bearer": "9.9.9 @attacker", "<img>": "x"},
        "scanners": [{"name": "bearer-pqc", "status": "ok", "duration_s": 1}, {"name": "cbomkit", "status": "ok", "duration_s": "NaN", "detail": "@attacker <b>x</b>"}, {"name": "<evil>", "status": "ok"}, "junk"],
    }
    names = {
        "hits": [{"path": "ok.py", "line": 2, "name": "ML-KEM-768"}, {"path": hostile_path, "line": 4, "name": "ML-KEM-768"}]
        + [{"path": "ok.py", "line": 3, "name": text} for text in HOSTILE]  # only names from the fixed list are accepted
        + [{"path": "../../etc/passwd", "line": 1, "name": "ML-DSA"}, {"path": "/etc/passwd", "line": 1, "name": "ML-DSA"}]
        + [{"path": "ok.py", "line": "1", "name": "ML-DSA"}, {"path": "ok.py", "line": 0, "name": "ML-DSA"}, {"path": 5, "name": "ML-DSA"}, "junk", None, 7]
    }  # fmt: skip
    meta["scanners"].append({"name": "pq-names", "status": "ok", "duration_s": 0.1, "detail": "@attacker"})
    raw = write_raw(tmp_path / "raw", pqc=pqc, cbomkit=cbomkit, names=names, languages=languages)
    (raw / "scan-meta.json").write_text(json.dumps(meta))
    return raw


def test_hostile_scanner_output_cannot_inject_into_the_report(tmp_path):
    out = tmp_path / "report"
    summary = build_report(_hostile_raw(tmp_path), out, slug="o/r", sha=SHA, now=NOW)

    # The approved target wins over whatever the artifact claims.
    assert summary["target"]["slug"] == "o/r" and summary["target"]["sha"] == SHA
    assert summary["tools"]["bearer"] == "2.1.3" and "<img>" not in summary["tools"]
    assert [s["name"] for s in summary["scanners"]] == ["bearer-pqc", "bearer-weak", "cbomkit", "theia", "pq-names"]
    assert [s["status"] for s in summary["scanners"]] == ["ok", "missing", "ok", "missing", "ok"]
    assert [row["name"] for row in summary["coverage"]["languages"]] == ["Python"]
    cbom = load(out, "cbom.cdx.json")
    assert bom_errors(cbom) == []
    # From the name search only the well-formed hits survive: one name, two locations, nothing else.
    by_name = [c for c in cbom["components"] if any(p["value"] == "pqc-scan name search" for p in c["properties"])]
    assert [c["name"] for c in by_name] == ["ML-KEM-768"] and len(by_name[0]["evidence"]["occurrences"]) == 2
    assert not any(c["name"] in ("ML-DSA",) for c in cbom["components"])

    for name in ("report.md", "comment.md"):
        text = (out / name).read_text()
        outside_code = re.sub(r"`[^`\n]*`", "", re.sub(r"<code>.*?</code>", "", text))
        assert "@attacker" not in outside_code, name  # mentions only ever inside code spans
        assert "<img" not in outside_code and "<script" not in outside_code and "</details><" not in outside_code
        assert "](https://evil.example" not in outside_code  # no attacker-controlled link target
        assert not re.search(r"(?<!\()https://evil\.example", outside_code)  # no bare URL to autolink
        assert "\u202e" not in text
        links = re.findall(r"\]\((https?://[^)]+)\)", outside_code)
        # Besides the approved target and the tools, the only link is the NIST page named in the risk policy.
        fixed = ("https://github.com/o/r", "https://csrc.nist.gov/projects/crypto-transitions")
        assert links and all(u.startswith(("https://github.com/o/r/", "https://github.com/o/r)", "https://github.com/Bearer/", "https://github.com/cbomkit")) or u in fixed for u in links)
        # Every table row keeps its column count: no cell content broke out through a pipe.
        for block in re.findall(r"(?:^\|.*\n)+", text, flags=re.MULTILINE):
            rows = [re.sub(r"`[^`]*`", "", row) for row in block.strip().split("\n")]
            counts = {len(re.findall(r"(?<!\\)\|", row)) for row in rows}
            assert len(counts) == 1, block[:200]


def test_failed_and_missing_scanners_are_reported_not_hidden(tmp_path):
    raw = write_raw(tmp_path / "raw", pqc={"high": [bearer_finding("go_pqc_key_agreement", "a.go", 1)]}, cbomkit="{not json", theia={"components": []}, statuses={"theia": "timeout"})
    out = tmp_path / "report"
    summary = build_report(raw, out, now=NOW)
    status = {s["name"]: s["status"] for s in summary["scanners"]}
    assert status == {"bearer-pqc": "ok", "bearer-weak": "skipped", "cbomkit": "failed", "theia": "timeout", "pq-names": "ok"}
    assert any("Incomplete scan" in h and "cbomkit" in h and "theia" in h for h in summary["highlights"])
    report = (out / "report.md").read_text()
    assert "FAILED (unreadable output)" in report and "TIMED OUT" in report


def test_empty_raw_directory_still_produces_an_honest_report(tmp_path):
    (tmp_path / "raw").mkdir()
    summary = build_report(tmp_path / "raw", tmp_path / "report", now=NOW)
    assert summary["pqc"]["total"] == 0 and summary["inventory"]["total"] == 0
    assert all(s["status"] == "missing" for s in summary["scanners"])
    assert "Incomplete scan" in summary["highlights"][0]
    assert "DID NOT RUN" in (tmp_path / "report" / "report.md").read_text()


def test_low_coverage_is_called_out(tmp_path):
    languages = {"languages": [{"name": "Rust", "bytes": 9000, "files": 9}, {"name": "Python", "bytes": 1000, "files": 1}]}
    raw = write_raw(tmp_path / "raw", pqc={}, weak={}, theia={"components": []}, languages=languages)
    summary = build_report(raw, tmp_path / "report", now=NOW)
    assert summary["coverage"]["pqc_rules_percent"] == 10.0
    assert any("Only 10.0% of the code" in h for h in summary["highlights"])


def test_local_run_without_a_repository_has_no_links(tmp_path):
    out = tmp_path / "report"
    build_report(SAMPLE_RAW, out, now=NOW)
    report = (out / "report.md").read_text()
    assert "github.com/None" not in report and "`go/main.go:15`" in report and "/blob/" not in report


def test_oversized_raw_files_are_ignored(tmp_path):
    from pqcscan.config import Limits

    raw = write_raw(tmp_path / "raw", pqc={"high": [bearer_finding("go_pqc_key_agreement", "a.go", 1)]})
    summary = build_report(raw, tmp_path / "report", limits=Limits(max_raw_file_bytes=10), now=NOW)
    assert summary["pqc"]["total"] == 0


def test_cli_report_validates_arguments(tmp_path, capsys):
    assert main(["report", "--raw", str(SAMPLE_RAW), "--out", str(tmp_path / "r"), "--slug", "o/r", "--sha", SHA]) == 0
    assert main(["report", "--raw", str(SAMPLE_RAW), "--out", str(tmp_path / "r"), "--slug", "o/r; id", "--sha", SHA]) == 2
    with pytest.raises(SystemExit):
        main(["report", "--raw", str(SAMPLE_RAW), "--out", str(tmp_path / "r"), "--report-url", "https://evil.example/x"])


def test_cli_size_limit_is_bounded_and_recorded(tmp_path, capsys):
    out = tmp_path / "r"
    assert main(["report", "--raw", str(SAMPLE_RAW), "--out", str(out), "--slug", "o/r", "--sha", SHA, "--max-mb", "1500"]) == 0
    assert json.loads((out / "scan-meta.json").read_text())["limits"]["max_repo_mb"] == 1500
    for bad in ("5000", "0", "-1", "1e3", "abc", ""):
        with pytest.raises(SystemExit):
            main(["clone", "--slug", "o/r", "--sha", SHA, "--dest", str(tmp_path / "c"), "--max-mb", bad])
    assert not (tmp_path / "c").exists()
