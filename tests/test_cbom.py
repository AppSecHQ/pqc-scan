from datetime import datetime, timezone

import pytest

from pqcscan.cbom import classify, merge
from pqcscan.cbom.derive import DETECTOR_NAMES, DETECTOR_PQC, DETECTOR_WEAK, Derived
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
        ("X25519Kyber768Draft00", ["pre-standard-pqc"]),
        ("Falcon-512", ["pre-standard-pqc"]),  # selected by NIST, standard not final
        ("FN-DSA-512", ["pre-standard-pqc"]),  # and not DSA, which NIST disallows today
        ("HQC-128", ["pre-standard-pqc"]),
        ("FrodoKEM-640-SHAKE", ["pqc-not-nist"]),  # not a draft of any NIST standard
        ("frodo640shake", ["pqc-not-nist"]),
        ("Classic McEliece", ["pqc-not-nist"]),
        ("sntrup761x25519", ["pqc-not-nist"]),
        ("NTRU-HPS-2048-509", ["pqc-not-nist"]),
        ("BIKE-L1", ["pqc-not-nist"]),
        ("X-Wing", ["post-quantum"]),
        ("XWing", ["post-quantum"]),
        ("SecP256r1MLKEM768", ["post-quantum"]),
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


@pytest.mark.parametrize(
    "name, curve, bits, tier",
    [
        # Disallowed now: what the 30 December 2026 statement asks to be mitigated immediately, and short keys.
        ("DSA", None, None, "disallowed-now"),
        ("SHA256withDSA", None, None, "disallowed-now"),
        ("RSA-1024", None, None, "disallowed-now"),
        ("RSA", None, 1024, "disallowed-now"),
        ("DH-1024", None, None, "disallowed-now"),
        ("modp1536", None, None, "disallowed-now"),
        ("ECDSA", "secp192r1", None, "disallowed-now"),
        ("BLS12-381", None, None, "disallowed-now"),
        # Curves under 384 bits: deprecated now, disallowed after 2027.
        ("Ed25519", None, None, "disallowed-after-2027"),
        ("ECDSA", "secp256r1", None, "disallowed-after-2027"),
        ("ECDH", "prime256v1", None, "disallowed-after-2027"),
        ("EC-secp256r1", None, None, "disallowed-after-2027"),
        ("ECDSA-P256-SHA-256", None, None, "disallowed-after-2027"),
        ("ES256", None, None, "disallowed-after-2027"),
        ("ECDSA", "sect283k1", None, "disallowed-after-2027"),
        ("X25519", None, None, "disallowed-after-2027"),  # not in NIST's tables; by security strength
        ("ECDH", "Curve25519", None, "disallowed-after-2027"),
        ("EC-secp256k1", None, None, "disallowed-after-2027"),
        ("ES256K", None, None, "disallowed-after-2027"),
        ("brainpoolP256r1", None, None, "disallowed-after-2027"),
        # Everything else with known parameters: deprecated after 2028, disallowed after 2032.
        ("RSA-2048", None, None, "disallowed-after-2032"),
        ("RSA", None, None, "disallowed-after-2032"),
        ("SHA256withRSA", None, None, "disallowed-after-2032"),
        ("RS256", None, None, "disallowed-after-2032"),
        ("ECDSA", "secp384r1", None, "disallowed-after-2032"),
        ("EC-secp521r1", None, None, "disallowed-after-2032"),
        ("ES384", None, None, "disallowed-after-2032"),
        ("Ed448", None, None, "disallowed-after-2032"),
        ("X448", None, None, "disallowed-after-2032"),
        ("ECDH", "sect409k1", None, "disallowed-after-2032"),
        ("brainpoolP384r1", None, None, "disallowed-after-2032"),
        ("ffdhe3072", None, None, "disallowed-after-2032"),
        # No date without the curve or group. A known date for one part must not hide an unknown one.
        ("ECDSA", None, None, "undetermined"),
        ("ECDH", None, None, "undetermined"),
        ("EdDSA", None, None, "undetermined"),  # Ed25519 or Ed448; must not be read as DSA
        ("SHA256withECDSA", None, None, "undetermined"),
        ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", None, None, "undetermined"),
        ("DH", None, None, "undetermined"),
        ("ElGamal", None, None, "undetermined"),
        # Not quantum-vulnerable, so no tier at all.
        ("ML-DSA-65", None, None, None),
        ("SLH-DSA-SHA2-128s", None, None, None),
        ("X25519MLKEM768", None, None, None),
        ("Kyber768", None, None, None),
        ("AES-256-GCM", None, None, None),
        ("SHA-1", None, None, None),
    ],
)
def test_transition_tier(name, curve, bits, tier):
    policy = classify.load_policy()
    risk = policy.classify_name(name, None, bits, curve)
    assert risk.transition == tier
    assert ("quantum-vulnerable" in risk.flags) == (tier is not None)
    # What NIST disallows today is also listed as weak, so it leads the report.
    assert ("weak" in risk.flags) or tier != "disallowed-now"
    if tier and tier != "undetermined":
        assert any("NIST" in reason or "statement" in reason for reason in risk.reasons)


def _nist_tier(row: dict) -> str:
    """The tier NIST's own table implies for a row about applying new protection."""
    if row["Through 2027"] == "Disallowed":
        return "disallowed-now"
    if row["2028–2032"] == "Disallowed":
        return "disallowed-after-2027"
    assert row["2033 and later"] == "Disallowed", row
    return "disallowed-after-2032"


@pytest.mark.parametrize(
    "name, curve, bits, algorithm, parameters, use",
    [
        ("DSA", None, None, "DSA", "", "Signing"),
        ("RSA-PKCS1-1.5-SHA-256", None, 2048, "RSASSA-PKCS1-v1_5", "Modulus: ≥ 2048 bits", "Signing"),
        ("RSASSA-PSS", None, 1024, "RSASSA-PSS", "Modulus: < 2048 bits", "Signing"),
        ("RSA-OAEP", None, 3072, "KTS-OAEP", "Modulus: ≥ 2048 bits", "New key establishment"),
        ("ECDSA", "secp192r1", None, "ECDSA", "Curve: P-192, K-163, B-163", "Signing"),
        ("ECDSA", "P-224", None, "ECDSA", "Curve: P-224, P-256", "Signing"),
        ("ECDSA", "secp256r1", None, "ECDSA", "Curve: P-224, P-256", "Signing"),
        ("ECDSA", "sect233k1", None, "ECDSA", "Curve: K-233, K-283, B-233, B-283", "Signing"),
        ("ECDSA", "secp384r1", None, "ECDSA", "Curve: P-384, P-521", "Signing"),
        ("ECDSA", "P-521", None, "ECDSA", "Curve: P-384, P-521", "Signing"),
        ("ECDSA", "K-409", None, "ECDSA", "Curve: K-409, K-571, B-409, B-571", "Signing"),
        ("Ed25519", None, None, "EdDSA", "Curve: Ed25519", "Signing"),
        ("Ed448", None, None, "EdDSA", "Curve: Ed448", "Signing"),
        ("ECDH", "K-163", None, "ECDH", "Curve: P-192, K-163, B-163", "New key establishment"),
        ("ECDH", "P-256", None, "ECDH", "Curve: P-224, P-256, K-233, K-283, B-233, B-283", "New key establishment"),
        ("ECDH", "secp384r1", None, "ECDH", "Curve: P-384, P-521", "New key establishment"),
        ("ECDH", "sect571r1", None, "ECDH", "Curve: K-409, K-571, B-409, B-571", "New key establishment"),
        ("ECMQV", "P-256", None, "ECMQV", "Curve: P-224, P-256, K-233, K-283, B-233, B-283", "New key establishment"),
        ("ffdhe2048", None, None, "Finite-field DH", "Prime p: ≥ 2048 bits; Domain parameters: Safe-prime group", "New key establishment"),
        ("DH-1024", None, None, "Finite-field DH", "Prime p: < 2048 bits", "New key establishment"),
    ],
)
def test_transition_tiers_agree_with_nists_published_table(name, curve, bits, algorithm, parameters, use):
    """The policy's dates are checked against the copy of NIST's table that ships with it."""
    import csv

    from pqcscan.config import data_path

    with data_path("nist-crypto-status.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if (r["Algorithm"], r["Parameters"], r["Use"]) == (algorithm, parameters, use)]
    assert len(rows) == 1, f"no single NIST row for {algorithm} / {parameters} / {use}"
    assert classify.load_policy().classify_name(name, None, bits, curve).transition == _nist_tier(rows[0])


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


def transition(component):
    return classify.props(component, classify.P_TRANSITION)


def test_assets_carry_the_nist_date_and_certificates_take_the_most_urgent_one():
    theia = [
        crypto_component("SHA256-RSA", "algorithm", {"primitive": "signature"}, [("c.pem", None)], ref="sig"),
        crypto_component("ECDSA", "algorithm", {"primitive": "signature", "curve": "secp256r1"}, [("c.pem", None)], ref="spk"),
        crypto_component(
            "example.test", "certificate",
            {"subjectName": "example.test", "issuerName": "example.test", "notValidAfter": "2036-01-01T00:00:00Z",
             "signatureAlgorithmRef": "sig", "subjectPublicKeyRef": "spk"},
            [("c.pem", None)], ref="cert",
        ),
        crypto_component("AES-256", "algorithm", {"primitive": "block-cipher"}, [("a.py", 1)]),
    ]  # fmt: skip
    derived = [
        # Flagged only because a Bearer rule matched; the name still decides the date.
        Derived("Ed25519", "algorithm", "signature", "a.go", 3, DETECTOR_PQC, "go_pqc_signature", "signature"),
        Derived("DSA", "algorithm", "signature", "b.java", 4, DETECTOR_PQC, "java_pqc_signature", "signature"),
        Derived("Classical signature (unspecified)", "algorithm", "signature", "x.php", 1, DETECTOR_PQC, "php_pqc_signature", "signature"),
        Derived("TLSv1.2", "protocol", None, "main.go", 3, DETECTOR_PQC, "go_pqc_tls_max_version", "tls_max_version", "tls", "1.2"),
    ]
    bom, _ = build(theia=theia, derived=derived)

    assert transition(by_name(bom, "RSA-PKCS1-1.5-SHA-256")) == ["disallowed-after-2032"]
    assert transition(by_name(bom, "ECDSA")) == ["disallowed-after-2027"]  # from its curve
    assert transition(by_name(bom, "example.test")) == ["disallowed-after-2027"]  # the earlier of its two algorithms
    assert transition(by_name(bom, "Ed25519")) == ["disallowed-after-2027"]
    assert transition(by_name(bom, "Classical signature (unspecified)")) == ["undetermined"]
    assert transition(by_name(bom, "TLSv1.2")) == ["undetermined"]
    assert transition(by_name(bom, "AES-256")) == []

    dsa = by_name(bom, "DSA")
    assert transition(dsa) == ["disallowed-now"] and risk(dsa) == ["weak", "quantum-vulnerable"]
    assert any("mitigate immediately" in reason for reason in classify.props(dsa, classify.P_REASON))
    assert bom_errors(bom) == []


def test_a_rule_match_does_not_override_what_the_name_says_about_a_post_quantum_algorithm():
    """pqc-rules has one family for every post-quantum name that is not a final standard. The name says which kind."""
    rule = ("go_pqc_prestandard_algorithm", "prestandard_algorithm")
    derived = [
        Derived("Kyber", "algorithm", "kem", "a.go", 1, DETECTOR_PQC, *rule),
        Derived("FrodoKEM", "algorithm", "kem", "a.go", 2, DETECTOR_PQC, *rule),
        Derived("SIKE", "algorithm", "kem", "a.go", 3, DETECTOR_PQC, *rule),
        Derived("Pre-standard PQC algorithm (unspecified)", "algorithm", "other", "a.go", 4, DETECTOR_PQC, *rule),
        Derived("FrodoKEM", "algorithm", "kem", "b.rs", 9, DETECTOR_NAMES, None),  # the name search found it too
        Derived("ML-KEM-768", "algorithm", "kem", "b.rs", 10, DETECTOR_NAMES, None),
    ]
    bom, _ = build(derived=derived)
    assert risk(by_name(bom, "Kyber")) == ["pre-standard-pqc"]
    assert risk(by_name(bom, "FrodoKEM")) == ["pqc-not-nist"]
    assert risk(by_name(bom, "SIKE")) == ["weak"]
    assert risk(by_name(bom, "Pre-standard PQC algorithm (unspecified)")) == ["pre-standard-pqc"]  # only the rule knows

    frodo = by_name(bom, "FrodoKEM")
    assert classify.props(frodo, classify.P_DETECTOR) == ["bearer-pqc-rules", "pqc-scan name search"]
    assert len(frodo["evidence"]["occurrences"]) == 2
    assert any("BSI" in reason for reason in classify.props(frodo, classify.P_REASON))
    assert any("NIST-approved" in text for text in classify.props(frodo, classify.P_REPLACEMENT))

    mlkem = by_name(bom, "ML-KEM-768")
    assert risk(mlkem) == ["post-quantum"] and classify.props(mlkem, classify.P_PQC_RULE) == []
    assert mlkem["cryptoProperties"]["algorithmProperties"] == {"primitive": "kem", "nistQuantumSecurityLevel": 3}
    assert bom_errors(bom) == []


def test_a_name_joins_the_asset_another_scanner_described_under_that_name():
    derived = [
        Derived("RSA", "algorithm", "pke", "src/tls.c", 40, DETECTOR_NAMES, None),  # listed first, still joined
        Derived("RSA", "algorithm", "signature", "app.js", 3, DETECTOR_PQC, "javascript_pqc_signature", "signature"),
        Derived("Ed448", "algorithm", "signature", "src/sig.c", 7, DETECTOR_NAMES, None),
        Derived("Ed448", "algorithm", "signature", "src/sig.c", 9, DETECTOR_NAMES, None),
    ]
    bom, _ = build(derived=derived)
    rsa = [c for c in bom["components"] if c["name"] == "RSA"]
    assert len(rsa) == 1 and rsa[0]["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert classify.props(rsa[0], classify.P_DETECTOR) == ["bearer-pqc-rules", "pqc-scan name search"]
    assert [(o["location"], o["line"]) for o in rsa[0]["evidence"]["occurrences"]] == [("app.js", 3), ("src/tls.c", 40)]
    # Nothing else names Ed448, so the name search's own entry stands, with both locations.
    ed448 = by_name(bom, "Ed448")
    assert classify.props(ed448, classify.P_DETECTOR) == ["pqc-scan name search"] and len(ed448["evidence"]["occurrences"]) == 2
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
