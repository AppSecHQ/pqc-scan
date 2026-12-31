import pytest

from pqcscan.cbom.derive import from_finding, from_weak_hit
from pqcscan.findings import Finding, WeakHit, load_families, load_rules, normalize_pqc, normalize_weak

from .conftest import bearer_finding


def test_rule_metadata_is_complete():
    rules, families = load_rules(), load_families()
    assert len(rules) == 66
    assert {r.family for r in rules.values()} == set(families)
    assert {r.severity for r in rules.values()} <= {"high", "medium", "low"}
    assert rules["go_pqc_key_agreement"].severity == "high"


def test_normalize_keeps_valid_findings_and_uses_trusted_metadata():
    raw = {"medium": [bearer_finding("go_pqc_key_agreement", "cmd/main.go", 12, title="<b>evil</b>")]}
    findings, dropped = normalize_pqc(raw)
    assert dropped == 0
    (finding,) = findings
    assert finding.severity == "high"  # from the rule metadata, not the "medium" bucket the scanner used
    assert finding.title == "Quantum-vulnerable key exchange"
    assert (finding.path, finding.line, finding.column) == ("cmd/main.go", 12, 5)
    assert "code" not in finding.to_dict()


@pytest.mark.parametrize(
    "item",
    [
        bearer_finding("made_up_rule", "a.go", 1),
        bearer_finding("go_pqc_signature", "/etc/passwd", 1),
        bearer_finding("go_pqc_signature", "../../x.go", 1),
        bearer_finding("go_pqc_signature", "a.go", 0),
        bearer_finding("go_pqc_signature", "a.go", "12"),
        bearer_finding("go_pqc_signature", "a\nb.go", 1),
        {"id": ["go_pqc_signature"], "filename": "a.go", "line_number": 1},
        "not a dict",
    ],
)
def test_normalize_drops_invalid_entries(item):
    findings, dropped = normalize_pqc({"high": [item]})
    assert findings == []
    assert dropped == (1 if isinstance(item, dict) else 0)


@pytest.mark.parametrize("raw", [None, [], "x", {"high": "x"}, {"unknown-severity": [{}]}])
def test_normalize_tolerates_malformed_documents(raw):
    assert normalize_pqc(raw) == ([], 0)


def test_normalize_deduplicates_and_orders_by_urgency():
    raw = {
        "medium": [bearer_finding("go_pqc_signature", "b.go", 2), bearer_finding("go_pqc_signature", "b.go", 2)],
        "high": [bearer_finding("go_pqc_rsa_encryption", "z.go", 9), bearer_finding("go_pqc_key_agreement", "a.go", 1)],
    }
    findings, _ = normalize_pqc(raw)
    assert [f.family for f in findings] == ["key_agreement", "rsa_encryption", "signature"]


def _finding(rule_id: str, code: str) -> Finding:
    rule = load_rules()[rule_id]
    return Finding(rule.id, rule.language, rule.family, rule.severity, rule.title, "f", 1, code=code)


@pytest.mark.parametrize(
    "rule_id, code, expected",
    [
        ("go_pqc_key_generation", "key, _ := rsa.GenerateKey(rand.Reader, 2048)", {("RSA-2048", "pke")}),
        ("go_pqc_key_generation", "return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", {("ECDSA", "signature"), ("EC-secp256r1", "pke")}),
        ("javascript_pqc_key_agreement", "const ecdh = crypto.createECDH('prime256v1');", {("ECDH", "key-agree"), ("EC-secp256r1", "pke")}),
        ("javascript_pqc_jwt_algorithm", "jwt.sign(c, k, { algorithm: 'RS256' })", {("RSA-PKCS1-1.5-SHA-256", "signature")}),
        ("java_pqc_jwt_algorithm", 'return new ECDSAAlgorithm("ES384", "SHA384withECDSA", 48, p);', {("ECDSA-P384-SHA-384", "signature")}),
        # EdDSA, ML-DSA and SLH-DSA end in "DSA" but are not DSA, which NIST disallows today.
        ("javascript_pqc_jwt_algorithm", "alg: 'EdDSA',", {("EdDSA", "signature")}),
        ("javascript_pqc_jwt_algorithm", "const algs = ['EdDSA', 'ML-DSA-65', 'SLH-DSA-SHA2-128s']", {("EdDSA", "signature")}),
        ("java_pqc_signature", 'Signature.getInstance("SHA256withDSA")', {("DSA", "signature")}),
        ("go_pqc_signature", "dsa.Sign(rand.Reader, priv, hash)", {("DSA", "signature")}),
        ("java_pqc_jwt_algorithm", 'new RSAAlgorithm("PS256", "RSASSA-PSS", x)', {("RSASSA-PSS-SHA-256", "signature")}),
        ("python_pqc_key_generation", "k = Ed25519PrivateKey.generate()", {("Ed25519", "signature")}),
        ("python_pqc_key_agreement", "shared = key.exchange(ec.ECDH(), peer)", {("ECDH", "key-agree")}),
        ("ruby_pqc_key_generation", "OpenSSL::PKey::RSA.new(4096)", {("RSA-4096", "pke")}),
        ("php_pqc_signature", "openssl_sign($m, $s, $k, OPENSSL_ALGO_SHA256);", {("Classical signature (unspecified)", "signature")}),
        ("go_pqc_rsa_encryption", "rsa.EncryptOAEP(h, r, pub, msg, nil)", {("RSA", "pke")}),
        ("go_pqc_prestandard_algorithm", "kyber768.GenerateKeyPair(rand.Reader)", {("Kyber", "kem")}),
        ("python_pqc_kms_algorithm", "KeySpec='RSA_2048'", {("RSA-2048", "pke")}),
        ("python_pqc_kms_algorithm", "KeySpec='ECC_NIST_P384'", {("EC-secp384r1", "pke")}),
        ("java_pqc_key_agreement", 'KeyAgreement.getInstance("X25519")', {("X25519", "key-agree")}),
    ],
)
def test_algorithms_are_recognised_from_the_matched_line(rule_id, code, expected):
    assert {(d.name, d.primitive) for d in from_finding(_finding(rule_id, code))} == expected


@pytest.mark.parametrize(
    "code, name, version",
    [
        ("cfg := &tls.Config{MaxVersion: tls.VersionTLS12}", "TLSv1.2", "1.2"),
        ("ctx.maximum_version = ssl.TLSVersion.TLSv1_1", "TLSv1.1", "1.1"),
        ("maxVersion: 'TLSv1.2'", "TLSv1.2", "1.2"),
        ("ctx.max_version = :TLS1_2", "TLSv1.2", "1.2"),
        ("setMaxVersion(limit)", "TLS (capped below 1.3)", None),
    ],
)
def test_tls_version_cap(code, name, version):
    (derived,) = from_finding(_finding("go_pqc_tls_max_version", code))
    assert (derived.asset_type, derived.name, derived.protocol_version, derived.protocol_type) == ("protocol", name, version, "tls")


def test_protocol_pins():
    names = [d.name for d in from_finding(_finding("go_pqc_ssh_classical_kex", 'KeyExchanges: []string{"curve25519-sha256"}'))]
    assert names == ["SSH (classical key exchange only)"]
    derived = from_finding(_finding("go_pqc_tls_classical_groups", "CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}"))
    assert {d.name for d in derived} == {"TLS (classical key-exchange groups only)", "X25519", "EC-secp256r1"}


def test_untrusted_code_never_becomes_an_asset_name():
    derived = from_finding(_finding("go_pqc_signature", "sign(`@attacker <script>` , weird_NAME_42)"))
    assert [d.name for d in derived] == ["Classical signature (unspecified)"]


@pytest.mark.parametrize(
    "rule_id, code, expected",
    [
        ("python_lang_weak_hash_md5", "hashlib.md5(data)", ["MD5"]),
        ("go_gosec_blocklist_sha1", 'import "crypto/sha1"', ["SHA-1"]),
        ("java_lang_weak_encryption_des", 'Cipher.getInstance("DESede/CBC/PKCS5Padding")', ["3DES"]),
        ("java_lang_weak_encryption_ecb_mode", "Cipher.getInstance(mode)", ["ECB"]),
        ("ruby_lang_weak_encryption_rc4", "OpenSSL::Cipher.new(name)", ["RC4"]),
        ("go_gosec_crypto_weak_tls_version", "MinVersion: v", ["TLS (weak version or settings)"]),
        ("php_lang_weak_hash_crc32", "crc32($x)", []),
        ("some_unrelated_rule", "x()", []),
    ],
)
def test_weak_rule_hits(rule_id, code, expected):
    assert [d.name for d in from_weak_hit(WeakHit(rule_id, "f", 1, code))] == expected


def test_normalize_weak_validates():
    raw = {"low": [bearer_finding("go_lang_weak_hash_md5", "a.go", 3), bearer_finding("Bad Rule!", "a.go", 3), bearer_finding("go_lang_weak_hash_md5", "/abs", 3)]}
    hits, dropped = normalize_weak(raw)
    assert [(h.rule_id, h.path, h.line) for h in hits] == [("go_lang_weak_hash_md5", "a.go", 3)]
    assert dropped == 2
