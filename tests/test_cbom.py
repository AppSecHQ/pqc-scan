from datetime import datetime, timezone

import pytest

from pqcscan.cbom import classify, merge
from pqcscan.cbom.derive import DETECTOR_PQC, DETECTOR_WEAK, Derived
from pqcscan.cbom.validate import bom_errors, component_valid

from .conftest import SHA, crypto_component

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
TARGET = {"slug": "o/r", "sha": SHA, "name": "src", "path": "/src"}
TOOLS = {"bearer": "2.1.3"}


def build(cbomkit=None, theia=None, derived=()):
    sources = {"cbomkit": {"components": cbomkit} if cbomkit is not None else None, "theia": {"components": theia} if theia is not None else None}
    return merge.build(TARGET, sources, list(derived), TOOLS, now=NOW)


def by_name(bom, name, asset_type=None):
    matches = [c for c in bom["components"] if c["name"] == name and (asset_type is None or c["cryptoProperties"]["assetType"] == asset_type)]
    assert len(matches) == 1, [c["name"] for c in bom["components"]]
    return matches[0]


def risk(component):
    return classify.props(component, classify.P_RISK)


@pytest.mark.parametrize(
    "name, flags",
    [
        ("RSA-2048", ["quantum-vulnerable"]),
        ("RSA-1024", ["weak", "quantum-vulnerable"]),
        ("SHA256withRSA", ["quantum-vulnerable"]),
        ("ECDSA-SHA-256", ["quantum-vulnerable"]),
        ("X25519", ["quantum-vulnerable"]),
        ("X25519MLKEM768", ["post-quantum"]),
        ("ML-KEM-768", ["post-quantum"]),
        ("ML-DSA-65", ["post-quantum"]),
        ("Kyber768", ["pre-standard-pqc"]),
        ("Dilithium3", ["pre-standard-pqc"]),
        ("SIKEp434", ["weak"]),
        ("MD5", ["weak"]),
        ("SHA-1", ["weak"]),
        ("HMAC-SHA1", ["needs-review"]),
        ("3DES", ["weak"]),
        ("AES-128-ECB", ["weak", "needs-review"]),
        ("AES-128-GCM", ["needs-review"]),
        ("AES256-GCM", ["no-known-issue"]),
        ("SHA-256", ["no-known-issue"]),
        ("HMAC-SHA-256", ["no-known-issue"]),
        ("ChaCha20-Poly1305", ["no-known-issue"]),
        ("TLSv1.0", ["weak"]),
        ("TLSv1.2", []),
        ("TLSv1.3", ["no-known-issue"]),
        ("SSLv3", ["weak"]),
        ("something-else", []),
    ],
)
def test_classify_name(name, flags):
    policy = classify.load_policy()
    assert policy.sort_flags(policy.classify_name(name).flags) == flags


def test_quantum_security_levels():
    policy = classify.load_policy()
    assert policy.classify_name("RSA-4096").quantum_level == 0
    assert policy.classify_name("AES-256-GCM").quantum_level == 5
    assert policy.classify_name("ML-KEM-768").quantum_level == 3
    assert policy.classify_name("HMAC-SHA-256").quantum_level is None  # the level describes SHA-256, not the MAC


def test_merge_deduplicates_across_tools_and_keeps_evidence():
    cbomkit = [crypto_component("SHA256", "algorithm", {"primitive": "hash"}, [("src/a/App.java", 10)])]
    theia = [crypto_component("SHA-256", "algorithm", {"primitive": "hash"}, [("certs/c.pem", None)])]
    bom, stats = build(cbomkit, theia)
    component = by_name(bom, "SHA-256")
    assert component["evidence"]["occurrences"] == [{"location": "a/App.java", "line": 10}, {"location": "certs/c.pem"}]
    assert classify.props(component, classify.P_DETECTOR) == ["cbomkit", "cbomkit-theia"]
    assert risk(component) == ["no-known-issue"]
    assert stats["total"] == 1
    assert bom_errors(bom) == []


def test_cbomkit_location_prefix_is_removed_but_theia_paths_are_not():
    # CBOMkit reports "<scanned dir name>/<path>"; theia reports "<path>". A real top-level "src" dir must survive.
    cbomkit = [crypto_component("MD5", "algorithm", {"primitive": "hash"}, [("src/src/main.py", 3)])]
    theia = [crypto_component("localhost", "certificate", {"subjectName": "localhost"}, [("src/tls/cert.pem", None)])]
    bom, _ = build(cbomkit, theia)
    assert by_name(bom, "MD5")["evidence"]["occurrences"] == [{"location": "src/main.py", "line": 3}]
    assert by_name(bom, "localhost")["evidence"]["occurrences"] == [{"location": "src/tls/cert.pem"}]


def test_secrets_and_key_values_never_reach_the_cbom():
    theia = [
        crypto_component("jwt", "related-crypto-material", {"type": "token"}, [("a.java", 1)]),
        crypto_component("generic-api-key", "related-crypto-material", {"type": "key"}, [("b.java", 2)]),
        crypto_component("hunter2", "related-crypto-material", {"type": "password"}, [("c.java", 3)]),
        crypto_component("RSA-2048", "related-crypto-material", {"type": "public-key", "size": 2048, "value": "MIIBIjANBgkq"}, [("k.pem", None)]),
        crypto_component("RSA-2048", "related-crypto-material", {"type": "private-key", "size": 2048}, [("k.pem", None)]),
    ]
    bom, stats = build(theia=theia)
    assert sorted(c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] for c in bom["components"]) == ["private-key", "public-key"]
    assert "MIIBIjANBgkq" not in str(bom) and "hunter2" not in str(bom)
    assert stats["dropped_filtered"] == 3
    private = next(c for c in bom["components"] if c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "private-key")
    assert risk(private) == ["quantum-vulnerable", "needs-review"]
    assert "Private key file committed to the repository." in classify.props(private, classify.P_REASON)


def test_references_are_rewritten_and_certificates_inherit_risk():
    theia = [
        crypto_component("SHA1-RSA", "algorithm", {"primitive": "signature"}, [("c.pem", None)], ref="sig"),
        crypto_component("RSA-1024", "related-crypto-material", {"type": "public-key", "size": 1024}, [("c.pem", None)], ref="pub"),
        crypto_component(
            "example.test", "certificate",
            {"subjectName": "example.test", "issuerName": "example.test", "notValidAfter": "2020-01-01T00:00:00Z",
             "signatureAlgorithmRef": "sig", "subjectPublicKeyRef": "pub"},
            [("c.pem", None)], ref="cert",
        ),
        crypto_component("orphan.test", "certificate", {"subjectName": "orphan.test", "signatureAlgorithmRef": "missing"}, [("d.pem", None)]),
    ]  # fmt: skip
    bom, _ = build(theia=theia)
    cert = by_name(bom, "example.test")
    props = cert["cryptoProperties"]["certificateProperties"]
    refs = {c["bom-ref"] for c in bom["components"]}
    assert props["signatureAlgorithmRef"] in refs and props["subjectPublicKeyRef"] in refs
    assert by_name(bom, "RSA-PKCS1-1.5-SHA-1")["bom-ref"] == props["signatureAlgorithmRef"]
    assert risk(cert) == ["weak", "quantum-vulnerable", "needs-review"]
    assert any("Expired on 2020-01-01" in r for r in classify.props(cert, classify.P_REASON))
    assert "signatureAlgorithmRef" not in by_name(bom, "orphan.test")["cryptoProperties"]["certificateProperties"]
    assert bom_errors(bom) == []


def test_code_level_keys_are_grouped_and_inherit_from_their_algorithm():
    cbomkit = [
        crypto_component("RSA-2048", "algorithm", {"primitive": "pke"}, [("src/A.java", 5)], ref="alg"),
        crypto_component("private-key@11111111-2222-3333-4444-555555555555", "related-crypto-material", {"type": "private-key", "algorithmRef": "alg"}, [("src/A.java", 5)]),
        crypto_component("private-key@99999999-2222-3333-4444-555555555555", "related-crypto-material", {"type": "private-key", "algorithmRef": "alg"}, [("src/B.java", 8)]),
    ]
    bom, _ = build(cbomkit)
    key = by_name(bom, "private-key")
    assert len(key["evidence"]["occurrences"]) == 2
    assert risk(key) == ["quantum-vulnerable"]


def test_derived_assets_fill_gaps_but_do_not_duplicate_tool_findings():
    cbomkit = [crypto_component("RSA-2048", "algorithm", {"primitive": "pke"}, [("src/A.java", 5)])]
    derived = [
        Derived("RSA", "algorithm", "pke", "A.java", 5, DETECTOR_PQC, "java_pqc_key_generation", "key_generation"),
        Derived("ECDH", "algorithm", "key-agree", "app.js", 9, DETECTOR_PQC, "javascript_pqc_key_agreement", "key_agreement"),
        Derived("MD5", "algorithm", "hash", "app.rb", 2, DETECTOR_WEAK, "ruby_lang_weak_hash_md"),
        Derived("TLSv1.2", "protocol", None, "main.go", 3, DETECTOR_PQC, "go_pqc_tls_max_version", "tls_max_version", "tls", "1.2"),
        Derived("Classical signature (unspecified)", "algorithm", "signature", "x.php", 1, DETECTOR_PQC, "php_pqc_signature", "signature"),
    ]
    bom, stats = build(cbomkit, derived=derived)
    assert stats["derived_skipped"] == 1 and stats["derived_added"] == 4
    assert [c["name"] for c in bom["components"] if c["name"].startswith("RSA")] == ["RSA-2048"]
    ecdh = by_name(bom, "ECDH")
    assert classify.props(ecdh, classify.P_PQC_RULE) == ["javascript_pqc_key_agreement"]
    assert risk(ecdh) == ["quantum-vulnerable"] and ecdh["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert risk(by_name(bom, "MD5")) == ["weak"]
    tls = by_name(bom, "TLSv1.2")
    assert tls["cryptoProperties"]["protocolProperties"] == {"type": "tls", "version": "1.2"}
    assert risk(tls) == ["quantum-vulnerable"]
    assert risk(by_name(bom, "Classical signature (unspecified)")) == ["quantum-vulnerable"]
    assert bom_errors(bom) == []


def test_hostile_tool_output_is_dropped_or_cleaned():
    cbomkit = [
        "not a component",
        {"type": "library", "name": "x"},
        {"type": "cryptographic-asset", "name": "x"},
        crypto_component("bad-primitive", "algorithm", {"primitive": "<script>"}),
        crypto_component("", "algorithm", {"primitive": "hash"}),
        crypto_component("unknown-field", "algorithm", {"primitive": "hash", "extra": {"deep": [1, {"x": object}]}}),
        crypto_component("ok\u202e\nname" + "x" * 500, "algorithm", {"primitive": "hash"}, [("../../etc/passwd", 1), ("/abs", 2), ("src/fine.py", 3)]),
    ]
    bom, stats = build(cbomkit)
    assert stats["dropped_invalid"] == 2  # the bad primitive, and the field the schema does not know
    (component,) = bom["components"]
    assert "\u202e" not in component["name"] and "\n" not in component["name"] and len(component["name"]) <= 120
    assert component["evidence"]["occurrences"] == [{"location": "fine.py", "line": 3}]
    assert bom_errors(bom) == []


def test_bom_metadata_is_reproducible():
    bom, _ = build([crypto_component("SHA-256", "algorithm", {"primitive": "hash"})])
    again, _ = build([crypto_component("SHA-256", "algorithm", {"primitive": "hash"})])
    assert bom == again
    assert bom["specVersion"] == "1.6" and bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["component"] == {"type": "application", "bom-ref": "target", "name": "o/r", "version": SHA, "externalReferences": [{"type": "vcs", "url": "https://github.com/o/r"}]}
    assert {t["name"] for t in bom["metadata"]["tools"]["components"]} == {"pqc-scan", "bearer"}


def test_component_valid_rejects_non_schema_shapes():
    assert component_valid(crypto_component("a", "algorithm", {"primitive": "hash"}))
    assert not component_valid(crypto_component("a", "algorithm", {"primitive": "nope"}))
