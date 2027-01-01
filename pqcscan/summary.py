"""The machine-readable summary of a scan, and the views the Markdown writers render from."""

from __future__ import annotations

import re
from collections import Counter

from . import __version__
from .cbom import classify
from .cbom.derive import DETECTOR_NAMES
from .findings import HYBRID, Finding, load_families, load_rules
from .sanitize import clean_text

SUMMARY_SCHEMA_VERSION = 1

PRIMITIVE_LABELS = {
    "pke": "public-key", "key-agree": "key agreement", "signature": "signature", "hash": "hash", "mac": "MAC",
    "block-cipher": "block cipher", "stream-cipher": "stream cipher", "ae": "authenticated encryption",
    "kdf": "key derivation", "xof": "extendable-output function", "kem": "key encapsulation",
    "drbg": "random generator", "combiner": "combiner",
}  # fmt: skip
TYPE_LABELS = {
    "algorithm": "Algorithms", "protocol": "Protocols", "certificate": "Certificates",
    "related-crypto-material": "Keys and other material",
}  # fmt: skip
_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .+()_-]{0,59}$")


def asset_views(cbom: dict) -> list[dict]:
    """Flatten CBOM components into rows for the inventory table."""
    components = cbom.get("components", [])
    by_ref = {c["bom-ref"]: c for c in components}
    views = []
    for component in components:
        crypto = component["cryptoProperties"]
        asset_type = crypto["assetType"]
        details: list[tuple[str, str]] = []  # (label, value); values are untrusted
        if asset_type == "algorithm":
            algo = crypto.get("algorithmProperties", {})
            kind = PRIMITIVE_LABELS.get(algo.get("primitive"), "algorithm")
            for key in ("parameterSetIdentifier", "curve", "mode", "padding"):
                if algo.get(key) and str(algo[key]) not in ("unknown", "other"):
                    details.append((key.replace("parameterSetIdentifier", "parameter set"), str(algo[key])))
        elif asset_type == "protocol":
            protocol = crypto.get("protocolProperties", {})
            kind = "protocol"
            if protocol.get("version"):
                details.append(("version", str(protocol["version"])))
        elif asset_type == "certificate":
            cert = crypto.get("certificateProperties", {})
            kind = "certificate"
            if cert.get("issuerName"):
                details.append(("issuer", str(cert["issuerName"])))
            if cert.get("notValidAfter"):
                details.append(("valid until", str(cert["notValidAfter"])[:10]))
            sig = by_ref.get(cert.get("signatureAlgorithmRef"))
            if sig:
                details.append(("signed with", sig["name"]))
        else:
            material = crypto.get("relatedCryptoMaterialProperties", {})
            kind = str(material.get("type") or "material").replace("-", " ")
            kind += " file" if "file" in classify.props(component, classify.P_SOURCE_KIND) else " (in code)"
            if material.get("size"):
                details.append(("size", f"{material['size']} bits"))
            algo_ref = by_ref.get(material.get("algorithmRef"))
            if algo_ref:
                details.append(("algorithm", algo_ref["name"]))
        occurrences = [(o["location"], o.get("line")) for o in component.get("evidence", {}).get("occurrences", [])]
        total = classify.props(component, "pqcscan:occurrences-total")
        transition = classify.props(component, classify.P_TRANSITION)
        views.append({
            "ref": component["bom-ref"],
            "name": component["name"],
            "asset_type": asset_type,
            "kind": kind,
            "details": details,
            "risk": classify.props(component, classify.P_RISK),
            "transition": transition[0] if transition else None,
            "reasons": classify.props(component, classify.P_REASON),
            "replacements": classify.props(component, classify.P_REPLACEMENT),
            "detectors": classify.props(component, classify.P_DETECTOR),
            "occurrences": occurrences,
            "occurrence_count": int(total[0]) if total and total[0].isdigit() else len(occurrences),
        })  # fmt: skip
    return views


def _count(n: int, singular: str, plural: str) -> str:
    return f"{n} {singular if n == 1 else plural}"


def _names(views: list[dict], limit: int = 6) -> str:
    """Asset names for a highlight sentence. Names that are not plain algorithm-like text are left out."""
    names = []
    for view in sorted(views, key=lambda v: -v["occurrence_count"]):
        name = clean_text(view["name"], 60)
        if _PLAIN_NAME.match(name) and name not in names:
            names.append(name)
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


def by_name_only(views: list[dict]) -> list[dict]:
    """Assets no scanner reported except the name search: a name written in code, with no view of how it is used."""
    return [v for v in views if v["detectors"] == [DETECTOR_NAMES]]


def highlights(findings: list[Finding], views: list[dict], coverage: dict, scanners: list[dict]) -> list[str]:
    """The few statements a reader should see first, most urgent first."""
    families = load_families()
    by_family = Counter(f.family for f in findings)
    out: list[str] = []

    # Key exchange inside a hybrid is not exposed to "record now, decrypt later", so it is counted apart.
    exposed = Counter(f.family for f in findings if f.context != HYBRID)
    hndl = [(fam, n) for fam, n in exposed.items() if families.get(fam, {}).get("hndl") and fam in ("key_agreement", "rsa_encryption")]
    if hndl:
        total = sum(n for _, n in hndl)
        parts = ", ".join(f"{families[fam]['title'].lower()} ({n})" for fam, n in sorted(hndl, key=lambda x: families[x[0]]["order"]))
        out.append(
            f"{_count(total, 'place establishes or encrypts', 'places establish or encrypt')} keys with "
            f"quantum-vulnerable algorithms: {parts}. Traffic or data "
            "protected this way can be recorded today and decrypted once a quantum computer exists."
        )
    hybrid = sum(1 for f in findings if f.context == HYBRID)
    if hybrid:
        out.append(
            f"{_count(hybrid, 'location is', 'locations are')} the classical half of a hybrid key exchange with a "
            "post-quantum KEM. NIST keeps allowing that, so they are listed at low severity."
        )
    named = [v for v in by_name_only(views) if classify.QUANTUM_VULNERABLE in v["risk"]]
    if named:
        out.append(
            f"Quantum-vulnerable algorithms are named in code the PQC rules cannot read: {_names(named)}. "
            "They are in the inventory. A name raises no finding, because the search cannot see how it is used."
        )
    pins = [(fam, by_family[fam]) for fam in ("tls_max_version", "tls_classical_groups", "ssh_classical_kex") if by_family.get(fam)]
    if pins:
        parts = ", ".join(f"{families[fam]['title']} ({n})" for fam, n in pins)
        out.append(f"TLS or SSH is pinned to classical settings in {_count(sum(n for _, n in pins), 'place', 'places')}: {parts}. These are usually the cheapest fixes.")
    weak = [v for v in views if "weak" in v["risk"]]
    if weak:
        text = f"{_count(len(weak), 'asset is', 'assets are')} classically weak or deprecated today: {_names(weak)}."
        mentions = len(by_name_only(weak))
        if mentions:
            text += f" {_count(mentions, 'is', 'are')} known only by name, which can be a protocol constant and not a use; check before acting."
        out.append(text)
    soon = [v for v in views if v["transition"] == "disallowed-after-2027"]
    if soon:
        out.append(
            f"{_count(len(soon), 'asset uses an elliptic curve', 'assets use elliptic curves')} smaller than 384 bits, "
            f"which NIST disallows for new use after 31 December 2027: {_names(soon)}."
        )
    key_files = [v for v in views if v["asset_type"] == "related-crypto-material" and v["kind"] == "private key file"]
    if key_files:
        count = sum(v["occurrence_count"] for v in key_files)
        out.append(f"{_count(count, 'private key file is', 'private key files are')} committed to the repository. Check whether any is used outside tests.")
    sigs = [(fam, by_family[fam]) for fam in ("signature", "certificate_signing", "jwt_algorithm") if by_family.get(fam)]
    if sigs:
        parts = ", ".join(f"{families[fam]['title'].lower()} ({n})" for fam, n in sigs)
        out.append(f"{_count(sum(n for _, n in sigs), 'place signs or verifies', 'places sign or verify')} with quantum-vulnerable algorithms: {parts}. Every verifier has to change before the signer does.")
    if by_family.get("prestandard_algorithm"):
        out.append(
            f"{_count(by_family['prestandard_algorithm'], 'place uses', 'places use')} a post-quantum algorithm that is "
            "not a final NIST standard. The inventory says which are early versions of one and which are not NIST's."
        )
    pq = [v for v in views if "post-quantum" in v["risk"]]
    if pq:
        out.append(f"Standardized post-quantum algorithms are named in the code: {_names(pq)}.")
    failed = [s["name"] for s in scanners if s["status"] not in ("ok", "skipped")]
    if failed:
        out.append(f"Incomplete scan: {', '.join(failed)} did not finish, so results are partial.")
    if coverage.get("total_bytes") and coverage.get("pqc_rules_percent", 0) < 50:
        out.append(
            f"Only {coverage['pqc_rules_percent']}% of the code is in a language the PQC rules read. "
            "A short findings list here does not mean the repository is free of quantum-vulnerable cryptography."
        )
    if not findings and not views and not failed:
        out.append("No cryptography was detected in the code the scanners could read.")
    return out[:10]


def build(
    target: dict, tools: dict, scanners: list[dict], coverage: dict, findings: list[Finding], dropped: int,
    cbom: dict, cbom_stats: dict, generated_at: str, links: dict,
) -> dict:  # fmt: skip
    rules, families = load_rules(), load_families()
    views = asset_views(cbom)
    policy = classify.load_policy()

    by_severity = Counter(f.severity for f in findings)
    family_rows = []
    for family, count in Counter(f.family for f in findings).items():
        meta = families.get(family, {})
        sample = next(r for r in rules.values() if r.family == family)
        family_rows.append({
            "family": family, "title": meta.get("title", family), "severity": sample.severity, "count": count,
            "hybrid": sum(1 for f in findings if f.family == family and f.context == HYBRID),
            "meaning": meta.get("meaning", ""), "action": meta.get("action", ""), "replacement": sample.replacement,
        })  # fmt: skip
    family_rows.sort(key=lambda r: families.get(r["family"], {}).get("order", 99))

    by_risk = Counter(flag for v in views for flag in v["risk"])
    by_transition = Counter(v["transition"] for v in views if v["transition"] in policy.tiers)
    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "pqcscan_version": __version__,
        "generated_at": generated_at,
        "target": target,
        "links": links,
        "tools": tools,
        "scanners": scanners,
        "coverage": coverage,
        "pqc": {
            "total": len(findings),
            "by_severity": {s: by_severity[s] for s in ("critical", "high", "medium", "low", "warning") if by_severity[s]},
            "by_family": family_rows,
            "by_language": dict(Counter(f.language for f in findings)),
            # Classical key exchange that is one half of a hybrid with a post-quantum KEM, reported at low severity.
            "hybrid_context": sum(1 for f in findings if f.context == HYBRID),
            "dropped_invalid": dropped,
        },
        "inventory": {
            "total": len(views),
            "by_type": {t: n for t, n in ((t, sum(1 for v in views if v["asset_type"] == t)) for t in TYPE_LABELS) if n},
            "by_risk": {flag: by_risk[flag] for flag in policy.order if by_risk[flag]},
            # Quantum-vulnerable assets by the date NIST stops allowing them, most urgent first.
            "by_transition": {tier: by_transition[tier] for tier in policy.tier_order if by_transition[tier]},
            "transition_source": policy.transition_source,
            "risk_policy_version": policy.version,
            # Assets known only from the name search: where a name is written, not how the algorithm is used.
            "name_search_only": len(by_name_only(views)),
            "merge": cbom_stats,
            "assets": [
                {
                    "ref": v["ref"], "name": v["name"], "type": v["asset_type"], "kind": v["kind"], "risk": v["risk"],
                    "transition": v["transition"],
                    "occurrences": v["occurrence_count"], "detectors": v["detectors"],
                }
                for v in views
            ],  # fmt: skip
        },
        "highlights": highlights(findings, views, coverage, scanners),
    }
