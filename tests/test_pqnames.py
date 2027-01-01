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


@pytest.mark.parametrize(
    "line, names",
    [
        # C, as wolfSSL and OpenSSL write it.
        ("ret = wc_RsaPublicEncrypt(in, inLen, out, outLen, &key, &rng);", ["RSA"]),
        ("wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz);", ["DH"]),
        ("if (DH_generate_key(dh) != 1)", ["DH"]),
        ("#define HAVE_FFDHE_2048", ["DH"]),
        ("wc_DsaSign(hash, sig, &key, &rng);", ["DSA"]),
        ('{ "ssh-dss", KEY_DSA },', ["DSA"]),
        ("wc_Des3_CbcEncrypt(&des3, out, in, sz);", ["3DES"]),
        ("return EVP_des_ede3_cbc();", ["3DES"]),
        ("wc_Des_CbcEncrypt(&des, out, in, sz);", ["DES"]),
        ("EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", ["EC-secp256r1"]),
        ("#include <openssl/md5.h>", ["MD5"]),
        ('SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384");', ["RSA", "ECDH", "AES-256", "SHA-384"]),
        ("case WC_HASH_TYPE_BLAKE2B:", ["BLAKE2"]),
        ("ssl->encrypt.arc4 = NULL;", ["RC4"]),
        # Rust.
        ("use ed25519_dalek::{Signer, SigningKey};", ["Ed25519"]),
        ("let cipher = ChaCha20Poly1305::new(&key);", ["ChaCha20-Poly1305"]),
        ("let cipher = Aes256Gcm::new(&key);", ["AES-256"]),
        ("type HmacSha256 = Hmac<Sha256>;", ["SHA-256", "HMAC"]),
        ("let mac = HmacSha1::new_from_slice(key)?;", ["HMAC-SHA-1"]),  # deprecated, but not SHA-1 the broken hash
        ("SignatureScheme::ECDSA_NISTP384_SHA384,", ["ECDSA", "EC-secp384r1", "SHA-384"]),
        ("DHKEM_X448_HKDF_SHA512 => 0x0021,", ["X448", "SHA-512", "HKDF"]),
        ("let rng = ChaCha20Rng::from_seed(seed);", ["ChaCha20"]),
        ("let digest = sha3_256(data);", ["SHA-3"]),
        ("Argon2id", ["Argon2"]),
        ("let scheme = EdDSA;", ["EdDSA"]),
        # The classical half of a hybrid's name is not an algorithm in use on its own, whichever pair it is.
        ("x25519_mlkem768,", []),
        ("MLKEM1024X448 => 0x11ef,", []),
        ("WOLFSSL_P384_ML_KEM_768 = 12108,", []),
        ("sntrup761_x25519", []),
        ("kex = [x25519_mlkem768, X25519]", ["X25519"]),  # but named on its own, it is
        # Post-quantum signatures are not DSA, and neither is "EccDsa".
        ("MlDsaSign(key, msg)", []),
        ("slh_dsa_sign(ctx)", []),
        ("ecc_key* peerEccDsaKey;", []),
        # Switched off, not used.
        ("#define NO_MD4", []),
        ("#if !defined(NO_RSA) && defined(HAVE_ECC)", []),
        ("./configure --without-rsa --disable-des3", []),
        # Ordinary words and identifiers.
        ("int dw, dh; dh = h - old_h;", []),
        ("struct dsa_switch *ds = dsa_port_to_switch(dp);", []),
        ("le nombre des fichiers", []),
        ('const char *description = des;', []),
        ("ecc_error_correct(buf, len);", []),  # error-correcting code
        ("aesthetic_score = 1;", []),
        ("BCryptOpenAlgorithmProvider(&handle, alg, NULL, 0);", []),
        ("md5sum \"$file\"", []),
        ("let rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);", []),
    ],
)
def test_classical_names_in_a_line(line, names):
    assert pqnames.classical_names_in(line) == names


def test_every_classical_name_has_the_class_its_group_says():
    policy = classify.load_policy()
    expected = {
        "quantum-vulnerable": "RSA DSA EdDSA Ed25519 Ed448 X25519 X448 ECDSA ECDH ECIES DH ElGamal EC-secp256r1 EC-secp384r1 EC-secp521r1 EC-secp256k1",
        "weak": "DSA MD4 MD5 SHA-1 3DES DES RC4 Blowfish",
        "needs-review": "AES-128 SHA-224 HMAC-SHA-1",
        "no-known-issue": "AES AES-192 AES-256 SHA-256 SHA-384 SHA-512 SHA-3 ChaCha20 Poly1305 ChaCha20-Poly1305 HMAC HKDF PBKDF2 Argon2 BLAKE2 BLAKE3",
    }
    actual: dict[str, set[str]] = {}
    for name in pqnames.CLASSICAL_NAMES:
        for flag in policy.classify_name(name).flags:
            actual.setdefault(flag, set()).add(name)
    assert actual == {flag: set(names.split()) for flag, names in expected.items()}
    assert not set(pqnames.CLASSICAL_NAMES) & set(pqnames.NAMES)
    # Every name a pattern can produce is in the list the report stage accepts.
    produced = {name for _, name in pqnames._CLASSICAL_TOKENS if isinstance(name, str)}
    assert produced <= set(pqnames.CLASSICAL_NAMES)


def test_classical_names_are_looked_for_only_where_no_other_scanner_reads():
    assert {".c", ".h", ".cc", ".cpp", ".rs", ".cs", ".swift", ".kt"} <= pqnames.CLASSICAL_EXTENSIONS
    assert not {".go", ".java", ".py", ".js", ".ts", ".php", ".rb"} & pqnames.CLASSICAL_EXTENSIONS
    assert pqnames.reads_classical("src/tls/Handshake.CPP") and not pqnames.reads_classical("src/app.py")
    assert not pqnames.reads_classical("nginx.conf") and not pqnames.reads_classical("sshd_config")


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


def test_scan_tree_reads_classical_names_only_in_languages_nothing_else_reads(tmp_path):
    src = tmp_path / "src"
    write(src, "crypto/kex.c", "\n".join([
        "/* Key exchange. Older builds used RSA key transport,",
        "   and RC4 before that. */",
        "#include <openssl/ecdh.h>",
        "/* one line: DES */ int n = 0;",
        'const char *accept = "*/*";',  # not the end of a comment, and not the start of one
        "int agree(void) { return ECDH_compute_key(out, len, peer, key, NULL); }",
        "    /*",
        "     * MD5 is mentioned in this block only.",
        "     */",
        "int sign(void) { return ED25519_sign(sig, msg, len, key); }",
    ]) + "\n")  # fmt: skip
    write(src, "src/lib.rs", "use x25519_dalek::PublicKey;\nlet group = NamedGroup::X25519MLKEM768;\n")
    # Languages another scanner reads: classical names there are that scanner's to report, with more than a name.
    write(src, "app.py", "key = rsa.generate_private_key(65537, 2048)\n")
    write(src, "main.go", "priv, _ := rsa.GenerateKey(rand.Reader, 2048)\n")
    write(src, "nginx.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n")
    # Tests, benchmarks and documentation under any of their usual names.
    for skipped in ("docs/api.h", "doc/guide.c", "rustls-test/src/lib.rs", "openssl-tests/x.rs", "ci-bench/main.rs", "benches/b.rs", "benchmark/b.c", "src/tests.rs", "src/test.c"):
        write(src, skipped, "RSA_generate_key_ex(rsa, 2048, e, NULL);\n")

    result = pqnames.scan_tree(src)
    assert [(h["path"], h["line"], h["name"]) for h in result["hits"]] == [
        ("crypto/kex.c", 3, "ECDH"), ("crypto/kex.c", 6, "ECDH"), ("crypto/kex.c", 10, "Ed25519"),
        ("src/lib.rs", 1, "X25519"), ("src/lib.rs", 2, "X25519MLKEM768"),
    ]  # fmt: skip

    # The report stage holds the same line: a classical name on a file another scanner reads is not accepted.
    raw = {"hits": [{"path": "a.c", "line": 1, "name": "RSA"}, {"path": "a.py", "line": 1, "name": "RSA"}, {"path": "nginx.conf", "line": 1, "name": "RSA"}]}
    assert pqnames.normalize(raw) == ([pqnames.NameHit("RSA", "a.c", 1)], 2)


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
