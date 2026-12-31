"""Inventory entries derived from Bearer findings.

CBOMkit reads Java, Python and Go. For JavaScript, TypeScript, PHP and Ruby, and for library calls CBOMkit does
not model, the only evidence of an algorithm is a Bearer finding. A finding says which rule family matched; the
algorithm is recognised from names in the matched line (``RSA``, ``ES256``, ``prime256v1``). When no name is
recognisable the asset is recorded as unspecified rather than guessed.

The matched line is read here and nowhere else. It is never copied to any output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..findings import Finding, WeakHit

DETECTOR_PQC = "bearer-pqc-rules"
DETECTOR_WEAK = "bearer-rules"


@dataclass(frozen=True)
class Derived:
    name: str
    asset_type: str  # algorithm | protocol
    primitive: str | None
    path: str
    line: int
    detector: str
    rule_id: str
    family: str | None = None
    protocol_type: str | None = None
    protocol_version: str | None = None
    mode: str | None = None


def _variants(code: str) -> list[str]:
    """Upper-cased readings of a line of code, with identifiers split into words.

    ``createECDH`` reads as ``CREATE ECDH`` and ``RSAKey`` as ``RSA KEY``. Splitting an acronym from the word
    after it is a guess that is wrong for names like ``DESede`` and ``TLSv1``, so the line is also read without
    that split, and tokens are looked for in both readings.
    """
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", code)
    acronyms = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", words)
    return [acronyms.upper(), words.upper()]


def _tok(pattern: str) -> re.Pattern:
    return re.compile(rf"(?<![A-Z0-9])(?:{pattern})(?![A-Z0-9])")


# DSA on its own: not the tail of EdDSA, ML-DSA or SLH-DSA. Reading one of those as DSA would report an
# algorithm NIST disallows today where the code uses a current or post-quantum one.
_DSA = re.compile(
    r"(?<![A-Z0-9])(?<!ED[-_ ])(?<!ML[-_ ])(?<!SLH[-_ ])(?<!HASH[-_ ])(?:DSA|DSS)(?![A-Z0-9])"
)
_JWT_CURVES = {"256": "P256", "384": "P384", "512": "P521"}

# (pattern, name or callable(match) -> name, primitive or None for "depends on the rule family")
_JWT_TOKENS = [
    (_tok(r"RS(256|384|512)"), lambda m: f"RSA-PKCS1-1.5-SHA-{m.group(1)}", "signature"),
    (_tok(r"PS(256|384|512)"), lambda m: f"RSASSA-PSS-SHA-{m.group(1)}", "signature"),
    (_tok(r"ES256K"), "ECDSA-secp256k1-SHA-256", "signature"),
    # A JWT "ES" algorithm fixes the curve as well as the hash (RFC 7518), and the curve decides the NIST date.
    (_tok(r"ES(256|384|512)"), lambda m: f"ECDSA-{_JWT_CURVES[m.group(1)]}-SHA-{m.group(1)}", "signature"),
    (_tok(r"RSA[-_ ]?OAEP(?:[-_ ]?(?:256|384|512))?"), "RSA-OAEP", "pke"),
    (_tok(r"RSA1[-_]5"), "RSA-PKCS1-1.5", "pke"),
    (_tok(r"ECDH[-_ ]?ES(?:\+A\d+KW)?"), "ECDH-ES", "key-agree"),
]
_ALGO_TOKENS = [
    # Identifiers are split into words before matching, so "EdDSA" arrives as "ED DSA".
    (_tok(r"ED[-_ ]?DSA"), "EdDSA", "signature"),
    (_tok(r"ED25519"), "Ed25519", "signature"),
    (_tok(r"ED448"), "Ed448", "signature"),
    (_tok(r"X25519|CURVE25519"), "X25519", "key-agree"),
    (_tok(r"X448|CURVE448"), "X448", "key-agree"),
    (_tok(r"ECDSA"), "ECDSA", "signature"),
    (_tok(r"ECDHE?"), "ECDH", "key-agree"),
    (_tok(r"ECIES"), "ECIES", "pke"),
    (_tok(r"RSA|RSASSA|RSAES"), "RSA", None),
    (_DSA, "DSA", "signature"),
    (_tok(r"DIFFIE[-_ ]?HELLMAN|DH|DHE"), "DH", "key-agree"),
    (_tok(r"EL[-_ ]?GAMAL"), "ElGamal", "pke"),
    (_tok(r"P[-_]?256|PRIME256V1|SECP256R1|NISTP256"), "EC-secp256r1", "pke"),
    (_tok(r"P[-_]?384|SECP384R1|NISTP384"), "EC-secp384r1", "pke"),
    (_tok(r"P[-_]?521|SECP521R1|NISTP521"), "EC-secp521r1", "pke"),
    (_tok(r"SECP256K1|P256K1?"), "EC-secp256k1", "pke"),
    (_tok(r"EC|ECC"), "EC", "pke"),
]
_PRESTANDARD_TOKENS = [
    (_tok(r"(?:CRYSTALS[-_ ]?)?KYBER[-_ ]?\d*"), "Kyber", "kem"),
    (_tok(r"(?:CRYSTALS[-_ ]?)?DILITHIUM[-_ ]?\d*"), "Dilithium", "signature"),
    (_tok(r"SPHINCS\+?[A-Z0-9-]*"), "SPHINCS+", "signature"),
    (_tok(r"FALCON[-_ ]?\d*"), "Falcon", "signature"),
    (_tok(r"FRODO(?:KEM)?[A-Z0-9-]*"), "FrodoKEM", "kem"),
    (_tok(r"SIKE[A-Z0-9-]*"), "SIKE", "kem"),
    (_tok(r"C?SIDH[A-Z0-9-]*"), "SIDH", "key-agree"),
    (_tok(r"NTRU[A-Z0-9-]*"), "NTRU", "kem"),
    (_tok(r"BIKE[A-Z0-9-]*"), "BIKE", "kem"),
    (_tok(r"HQC[A-Z0-9-]*"), "HQC", "kem"),
    (_tok(r"(?:CLASSIC[-_ ]?)?MC[-_ ]?ELIECE[A-Z0-9-]*"), "Classic McEliece", "kem"),
]
_WEAK_TOKENS = [
    (_tok(r"MD2"), "MD2", "hash"),
    (_tok(r"MD4"), "MD4", "hash"),
    (_tok(r"MD5"), "MD5", "hash"),
    (_tok(r"SHA[-_]?1"), "SHA-1", "hash"),
    (_tok(r"3DES|DES[-_ ]?EDE3?|TRIPLE[-_ ]?DES|TDEA"), "3DES", "block-cipher"),
    (_tok(r"DES"), "DES", "block-cipher"),
    (_tok(r"RC4|ARC4|ARCFOUR"), "RC4", "stream-cipher"),
    (_tok(r"RC2"), "RC2", "block-cipher"),
    (_tok(r"BLOWFISH|BF"), "Blowfish", "block-cipher"),
]
# Fallbacks from the rule id of a Bearer weak-crypto rule, used when the matched line names no algorithm.
_WEAK_RULES = [
    (re.compile(r"md5|weak_hash_md$|digest_md_init"), "MD5", "hash", None),
    (re.compile(r"sha1|weak_hash_sha$|digest_sha_init"), "SHA-1", "hash", None),
    (re.compile(r"(?:^|_)des(?:_|$)"), "DES", "block-cipher", None),
    (re.compile(r"rc4"), "RC4", "stream-cipher", None),
    (re.compile(r"blowfish"), "Blowfish", "block-cipher", None),
    (re.compile(r"ecb_mode"), "ECB", "block-cipher", "ecb"),
    (re.compile(r"(?:^|_)(?:dsa|dss)(?:_|$)"), "DSA", "signature", None),
    (re.compile(r"encryption_rsa|rsa_no_padding|weak_key_strength"), "RSA", "pke", None),
]
_WEAK_TLS_RULE = re.compile(r"tls")

_RSA_BITS = _tok(r"1024|2048|3072|4096|7680|8192|15360")
_TLS_VERSION = re.compile(r"TLS ?V?1(?:[._ ]?([0-3]))?(?![0-9])")
_SSL_VERSION = re.compile(r"SSL ?V?([23])(?![0-9])")

_FAMILY_PRIMITIVE = {
    "key_agreement": "key-agree", "rsa_encryption": "pke", "signature": "signature",
    "certificate_signing": "signature", "jwt_algorithm": "signature", "kms_algorithm": "pke",
    "key_generation": "pke", "prestandard_algorithm": "other",
}  # fmt: skip
_FAMILY_FALLBACK = {
    "key_agreement": "Classical key agreement (unspecified)",
    "rsa_encryption": "RSA",
    "signature": "Classical signature (unspecified)",
    "certificate_signing": "Classical certificate signature (unspecified)",
    "jwt_algorithm": "Classical JWT algorithm (unspecified)",
    "kms_algorithm": "Classical cloud KMS key (unspecified)",
    "key_generation": "Classical key pair (unspecified)",
    "prestandard_algorithm": "Pre-standard PQC algorithm (unspecified)",
}


def _match_tokens(texts: list[str], tables: list) -> list[tuple[str, str | None]]:
    found: list[tuple[str, str | None]] = []
    for table in tables:
        for pattern, name, primitive in table:
            for text in texts:
                match = pattern.search(text)
                if match:
                    resolved = name(match) if callable(name) else name
                    if all(resolved != n for n, _ in found):
                        found.append((resolved, primitive))
                    break
    return found


def _prune(found: list[tuple[str, str | None]]) -> list[tuple[str, str | None]]:
    """Drop a general name when a more specific one was recognised on the same line."""
    names = [n for n, _ in found]
    return [(name, primitive) for name, primitive in found if not any(o != name and o.startswith(name) for o in names)]


def _tls_version(code: str) -> str | None:
    text = code.upper()
    ssl = _SSL_VERSION.search(text)
    if ssl:
        return f"SSLv{ssl.group(1)}"
    tls = _TLS_VERSION.search(text)
    if tls:
        return f"1.{tls.group(1) or '0'}"
    return None


def from_finding(finding: Finding) -> list[Derived]:
    texts = _variants(finding.code)
    family = finding.family
    base = dict(path=finding.path, line=finding.line, detector=DETECTOR_PQC, rule_id=finding.rule_id, family=family)
    out: list[Derived] = []

    if family == "tls_max_version":
        version = _tls_version(finding.code)
        if version and version.startswith("SSL"):
            out.append(Derived(version, "protocol", None, protocol_type="tls", protocol_version=version[4:] + ".0", **base))
        elif version and version != "1.3":
            out.append(Derived(f"TLSv{version}", "protocol", None, protocol_type="tls", protocol_version=version, **base))
        else:
            out.append(Derived("TLS (capped below 1.3)", "protocol", None, protocol_type="tls", **base))
        return out
    if family == "tls_classical_groups":
        out.append(Derived("TLS (classical key-exchange groups only)", "protocol", None, protocol_type="tls", **base))
    elif family == "ssh_classical_kex":
        out.append(Derived("SSH (classical key exchange only)", "protocol", None, protocol_type="ssh", **base))
        return out

    if family == "prestandard_algorithm":
        tables = [_PRESTANDARD_TOKENS]
    elif family in ("jwt_algorithm", "kms_algorithm"):
        tables = [_JWT_TOKENS, _ALGO_TOKENS]
    else:
        tables = [_ALGO_TOKENS]
    found = _prune(_match_tokens(texts, tables))

    default_primitive = _FAMILY_PRIMITIVE.get(family, "other")
    for name, primitive in found:
        if name == "RSA":
            sizes = set(_RSA_BITS.findall(texts[0]))
            if len(sizes) == 1:
                name = f"RSA-{sizes.pop()}"
        out.append(Derived(name, "algorithm", primitive or default_primitive, **base))
    if not found and family in _FAMILY_FALLBACK:
        out.append(Derived(_FAMILY_FALLBACK[family], "algorithm", default_primitive, **base))
    return out


def from_weak_hit(hit: WeakHit) -> list[Derived]:
    base = dict(path=hit.path, line=hit.line, detector=DETECTOR_WEAK, rule_id=hit.rule_id)
    if "adler32" in hit.rule_id or "crc32" in hit.rule_id:
        return []  # checksums, not cryptography
    found = _match_tokens(_variants(hit.code), [_WEAK_TOKENS])
    names = [n for n, _ in found]
    found = [(n, p) for n, p in found if not (n == "DES" and "3DES" in names)]
    if found:
        return [Derived(name, "algorithm", primitive, **base) for name, primitive in found]
    for pattern, name, primitive, mode in _WEAK_RULES:
        if pattern.search(hit.rule_id):
            return [Derived(name, "algorithm", primitive, mode=mode, **base)]
    if _WEAK_TLS_RULE.search(hit.rule_id):
        return [Derived("TLS (weak version or settings)", "protocol", None, protocol_type="tls", **base)]
    return []
