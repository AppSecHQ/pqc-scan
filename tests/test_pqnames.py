import csv
import json
import os

import pytest

from pqcscan import pqnames
from pqcscan.cbom import classify
from pqcscan.config import data_path
from pqcscan.findings import HYBRID, Finding, load_rules, mark_hybrid
from pqcscan.scanners import run_pqnames

from .conftest import HOSTILE


@pytest.mark.parametrize(
    "line, names",
    [
        ('import "github.com/cloudflare/circl/kem/mlkem/mlkem768"', ["ML-KEM-768"]),  # the bare ML-KEM is implied
        ("priv, _ := mlkem.GenerateKey768()", ["ML-KEM"]),
        ("let (dk, ek) = MlKem768::generate(&mut rng);", ["ML-KEM-768"]),
        ("OQS_KEM_alg_ml_kem_1024", ["ML-KEM-1024"]),
        ('Signature.getInstance("ML-DSA-65")', ["ML-DSA-65"]),
        ("from cryptography.hazmat.primitives.asymmetric import mldsa", ["ML-DSA"]),
        ("slhdsa.NewKey(slhdsa.SHA2_128s)", ["SLH-DSA"]),
        # Hybrids, in either order and spelling. A hybrid's parts are not reported again for the same line.
        ("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768}", ["X25519MLKEM768", "SecP256r1MLKEM768"]),
        ("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com", ["X25519MLKEM768", "sntrup761x25519"]),
        ("ssl_ecdh_curve X25519MLKEM768:X25519;", ["X25519MLKEM768"]),
        ("mlkem1024nistp384-sha384", ["SecP384r1MLKEM1024"]),
        ("func Scheme() kem.Scheme { return xwing.Scheme() }", ["X-Wing"]),
        ("hybrid.Kyber768X25519()", ["X25519Kyber768"]),
        ("tls.X25519Kyber768Draft00", ["X25519Kyber768"]),
        # Not final NIST standards.
        ("kyber768.Scheme(),", ["Kyber"]),
        ('KeyPairGenerator.getInstance("Dilithium3")', ["Dilithium"]),
        ("eddilithium2.Scheme()", ["Dilithium"]),
        ("OQS_SIG_alg_falcon_512", ["Falcon"]),
        ("FN-DSA-512", ["FN-DSA"]),
        ("frodo640shake.Scheme(),", ["FrodoKEM"]),
        ("mceliece348864", ["Classic McEliece"]),
        ("hqc128", ["HQC"]),
        # Ordinary words that only look like algorithm names, and classical code, are left alone.
        ("html_kemal = 1", []),
        ("bike := NewBike()", []),
        ("app = falcon.App()", []),
        ("// swap on the kyber network", []),
        ("x25519.Shared(&ss, &sk, &pk)", []),
        ("ed25519.Sign(key, msg) // EdDSA", []),
        ("rsa.GenerateKey(rand.Reader, 2048)", []),
    ],
)
def test_names_in_a_line(line, names):
    assert pqnames.names_in(line) == names


def test_every_reportable_name_has_a_post_quantum_class_and_no_other():
    """A name the search reports must never come out as quantum-vulnerable or weak: FN-DSA is not DSA."""
    policy = classify.load_policy()
    for name in pqnames.NAMES:
        flags = policy.classify_name(name).flags
        assert len(flags) == 1 and flags[0] in ("post-quantum", "pre-standard-pqc", "pqc-not-nist"), (name, flags)
    for name, parts in pqnames.HYBRID_KEMS.items():
        assert name in pqnames.NAMES and parts <= set(pqnames.NAMES)


def write(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target


def test_scan_tree_reads_source_and_configuration_and_skips_the_rest(tmp_path):
    src = tmp_path / "src"
    write(src, "kex/hybrid.go", "package kex\n// X25519MLKEM768 is only named in this comment\nvar group = tls.X25519MLKEM768\n")
    write(src, "sig.rs", "use ml_dsa::MlDsa65;\n")
    write(src, "deploy/nginx.conf", "# ssl_ecdh_curve X25519MLKEM768;\nssl_ecdh_curve SecP256r1MLKEM768;\n")
    write(src, "sshd_config", "KexAlgorithms mlkem768x25519-sha256\n")
    write(src, "many.py", "".join(f"k{i} = MLKEM768()\n" for i in range(10)))  # capped per file
    write(src, "long.js", "const a = 'mlkem768'; " + "x" * 2000 + "\n")  # minified: line too long to be code someone wrote
    write(src, "binary.c", "mlkem768\0\0")
    write(src, "README.md", "We use ML-KEM-768.\n")  # documentation is not code
    for skipped in ("tests/kem_test.go", "vendor/lib/mlkem.go", "node_modules/pq/index.js", "kex/hybrid_test.go", "test_kem.py", "examples/demo.py"):
        write(src, skipped, "var group = tls.X25519MLKEM768\n")
    write(tmp_path, "outside.go", "var group = mlkem768.New()\n")
    os.symlink(tmp_path / "outside.go", src / "link.go")

    result = pqnames.scan_tree(src)
    assert result["truncated"] is None and result["files_scanned"] == 6
    assert [(h["path"], h["line"], h["name"]) for h in result["hits"]] == [
        ("deploy/nginx.conf", 2, "SecP256r1MLKEM768"),
        ("kex/hybrid.go", 3, "X25519MLKEM768"),
        ("many.py", 1, "ML-KEM-768"), ("many.py", 2, "ML-KEM-768"), ("many.py", 3, "ML-KEM-768"),
        ("sig.rs", 1, "ML-DSA-65"),
        ("sshd_config", 1, "X25519MLKEM768"),
    ]  # fmt: skip


def test_scan_tree_stops_at_its_limits_and_says_so(tmp_path, monkeypatch):
    for i in range(5):
        write(tmp_path, f"f{i}.go", "var k = mlkem768.New()\n")
    monkeypatch.setattr(pqnames, "MAX_HITS", 2)
    result = pqnames.scan_tree(tmp_path)
    assert result["truncated"] == "hit limit" and len(result["hits"]) == 2
    assert pqnames.scan_tree(tmp_path, timeout_s=-1)["truncated"] == "time limit"


def test_scanner_adapter_writes_the_file_the_report_stage_reads(tmp_path):
    from pqcscan.config import LIMITS

    write(tmp_path / "src", "a.go", "var k = mlkem768.New()\n")
    out = tmp_path / "out"
    out.mkdir()
    status = run_pqnames(tmp_path / "src", out, LIMITS)
    assert (status.name, status.status, status.output, status.detail) == ("pq-names", "ok", "pq-names.json", "")
    hits, dropped = pqnames.normalize(json.loads((out / "pq-names.json").read_text()))
    assert hits == [pqnames.NameHit("ML-KEM-768", "a.go", 1)] and dropped == 0


def test_normalize_accepts_only_names_from_the_fixed_list_and_safe_locations():
    good = {"path": "a/b.go", "line": 3, "name": "ML-KEM-768"}
    raw = {
        "hits": [good, dict(good), {**good, "name": "ml-kem-768"}, {**good, "path": "../x"}, {**good, "path": "/abs"}, {**good, "line": "3"}]
        + [{**good, "line": 0}, {**good, "line": True}, {"name": "ML-DSA"}, "junk", None]
        + [{**good, "name": text} for text in HOSTILE]
    }  # fmt: skip
    hits, dropped = pqnames.normalize(raw)
    assert hits == [pqnames.NameHit("ML-KEM-768", "a/b.go", 3)]  # the duplicate is merged, not counted as invalid
    assert dropped == len(raw["hits"]) - 2
    for junk in (None, [], "x", {"hits": "x"}, {"hits": None}):
        assert pqnames.normalize(junk) == ([], 0)
    assert len(pqnames.normalize({"hits": [{**good, "line": n} for n in range(1, 50)]}, max_hits=10)[0]) == 10


def finding(rule_id, path, line=1, code=""):
    rule = load_rules()[rule_id]
    return Finding(rule.id, rule.language, rule.family, rule.severity, rule.title, path, line, code=code)


def test_classical_key_exchange_inside_a_hybrid_is_reported_at_low_severity():
    findings = [
        finding("go_pqc_key_agreement", "kem/hybrid/xkem.go", 144, "if !x25519.Shared(&ss2, &sk2, &pk2) {"),
        finding("go_pqc_key_generation", "kem/hybrid/xkem.go", 74, "x25519.KeyGen(&pk2, &sk2)"),
        finding("go_pqc_key_agreement", "kem/xwing/xwing.go", 258, "x25519.Shared(&ssx, &ekx, &pk.x)"),
        finding("go_pqc_key_agreement", "tls/groups.go", 9, "return tls.X25519MLKEM768, x25519.Shared(a, b)"),  # the line says so itself
        # Not marked: a registry that lists standalone and hybrid KEMs side by side.
        finding("go_pqc_key_agreement", "kem/schemes/schemes.go", 39, "hpke.KEM_X25519_HKDF_SHA256.Scheme(),"),
        # Not marked: HPKE is "hybrid public key encryption", which is not a post-quantum hybrid.
        finding("go_pqc_key_agreement", "hpke/xkem.go", 35, "if !x25519.Shared(&ss, &sKey, &pKey) {"),
        # Not marked: a directory called hybrid with no hybrid KEM named in it.
        finding("java_pqc_key_agreement", "src/hybrid/Ecies.java", 20, 'KeyAgreement.getInstance("ECDH")'),
        # Not marked: signatures are a different question, even next to a hybrid KEM.
        finding("go_pqc_signature", "kem/hybrid/sign.go", 5, "ed25519.Sign(key, msg)"),
    ]
    hybrid_dirs = {"kem/hybrid", "kem/xwing", "kem/schemes", "hpke"}  # directories where the name search saw a hybrid KEM
    assert mark_hybrid(findings, hybrid_dirs) == 4

    by_location = {(f.path, f.line): f for f in findings}
    for location in (("kem/hybrid/xkem.go", 144), ("kem/hybrid/xkem.go", 74), ("kem/xwing/xwing.go", 258), ("tls/groups.go", 9)):
        assert (by_location[location].context, by_location[location].severity) == (HYBRID, "low")
    assert by_location[("kem/hybrid/xkem.go", 144)].rule_severity == "high"
    assert by_location[("kem/hybrid/xkem.go", 74)].rule_severity == "medium"
    for location in (("kem/schemes/schemes.go", 39), ("hpke/xkem.go", 35), ("src/hybrid/Ecies.java", 20), ("kem/hybrid/sign.go", 5)):
        unmarked = by_location[location]
        assert unmarked.context is None and unmarked.rule_severity is None and "context" not in unmarked.to_dict()
    assert by_location[("hpke/xkem.go", 35)].severity == "high"
    # Still sorted most severe first, so the report's "high-severity locations" are the exposed ones.
    assert [f.severity for f in findings] == sorted((f.severity for f in findings), key=["high", "medium", "low"].index)
    assert by_location[("kem/hybrid/xkem.go", 144)].to_dict()["context"] == "hybrid"


def test_nist_has_not_approved_the_algorithms_the_policy_calls_pending():
    """Falcon (FN-DSA) and HQC are classed as awaiting a standard. When NIST's table lists them, move them."""
    with data_path("nist-crypto-status.csv").open(encoding="utf-8-sig", newline="") as handle:
        algorithms = {row["Algorithm"].upper() for row in csv.DictReader(handle)}
    assert {"ML-KEM", "ML-DSA", "SLH-DSA"} <= algorithms
    assert not any(pending in name for name in algorithms for pending in ("FN-DSA", "FALCON", "HQC", "FRODO", "MCELIECE"))
