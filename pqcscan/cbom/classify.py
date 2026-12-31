"""Risk classification of CBOM components, driven by data/crypto-risk.yml."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

import yaml

from ..config import data_path
from ..findings import load_families, load_rules

P_RISK = "pqcscan:risk"
P_REASON = "pqcscan:risk-reason"
P_REPLACEMENT = "pqcscan:replacement"
P_TRANSITION = "pqcscan:transition"
P_DETECTOR = "pqcscan:detector"
P_PQC_RULE = "pqcscan:pqc-rule"
P_WEAK_RULE = "pqcscan:weak-rule"
P_SOURCE_KIND = "pqcscan:source-kind"

_BITS_IN_NAME = re.compile(r"(?<![A-Z0-9])(?:RSA|DSA|DH)[-_ ]?(\d{3,5})(?![0-9])")
_INHERITED = ("weak", "quantum-vulnerable", "pre-standard-pqc", "pqc-not-nist", "post-quantum")
# Classes that already say what kind of post-quantum algorithm an asset is.
_PQ_VERDICTS = ("weak", "pre-standard-pqc", "pqc-not-nist", "post-quantum")
QUANTUM_VULNERABLE = "quantum-vulnerable"
DISALLOWED_NOW = "disallowed-now"
UNDETERMINED = "undetermined"


@dataclass
class Risk:
    flags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    replacements: list[str] = field(default_factory=list)
    quantum_level: int | None = None
    transition: str | None = None  # a tier from the policy's "transitions", set only for quantum-vulnerable assets

    def add(self, flag: str, reason: str | None = None, replacement: str | None = None) -> None:
        if flag not in self.flags:
            self.flags.append(flag)
        if reason and reason not in self.reasons:
            self.reasons.append(reason)
        if replacement and replacement not in self.replacements:
            self.replacements.append(replacement)


class Policy:
    def __init__(self, data: dict):
        self.version = data["version"]
        self.classes: dict[str, dict] = data["classes"]
        self.order = list(self.classes)
        self.aliases = {k.upper(): v for k, v in data.get("aliases", {}).items()}
        self.replacements: dict[str, str] = data.get("replacements", {})
        self.rules = [self._compile(rule) for rule in data["rules"]]
        transitions = data["transitions"]
        self.transition_source: str = transitions["source"]
        self.transition_url: str = transitions["url"]
        self.tiers: dict[str, dict] = transitions["tiers"]
        self.tier_order = list(self.tiers)  # most urgent first
        self.transition_rules = [self._compile(rule) for rule in transitions["rules"]]
        if any(rule["tier"] not in self.tiers for rule in self.transition_rules):
            raise ValueError("crypto-risk.yml: a transition rule names an unknown tier")

    @staticmethod
    def _compile(rule: dict) -> dict:
        if "regex" in rule:
            pattern = re.compile(rule["regex"])
        else:
            pattern = re.compile(r"(?<![A-Z0-9])(?:" + "|".join(rule["tokens"]) + r")(?![A-Z0-9])")
        # Levels describe the algorithm itself, so they apply only when the name starts with it (not HMAC-SHA-256).
        levels = [(re.compile(r"^(?:" + k + r")(?![0-9])"), v) for k, v in rule.get("quantum_levels", {}).items()]
        return {**rule, "pattern": pattern, "unless_re": re.compile(rule["unless"]) if rule.get("unless") else None, "levels": levels}

    def canonical(self, name: str) -> str:
        return self.aliases.get(name.strip().upper(), name.strip())

    @staticmethod
    def normalize(name: str) -> str:
        text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
        text = re.sub(r"(?i)with", "-", text)
        return text.replace("_", "-").upper()

    def label(self, flag: str) -> str:
        return self.classes[flag]["label"]

    def sort_flags(self, flags: list[str]) -> list[str]:
        return sorted(flags, key=self.order.index)

    def tier_label(self, tier: str) -> str:
        return self.tiers[tier]["label"]

    def more_urgent(self, a: str | None, b: str | None) -> str | None:
        """The more urgent of two tiers. "undetermined" is last, so a known date always wins over an unknown one."""
        known = [tier for tier in (a, b) if tier in self.tiers]
        return min(known, key=self.tier_order.index) if known else None

    def transition(self, name: str, curve: str | None = None, bits: int | None = None) -> tuple[str, str | None]:
        """The transition tier of a quantum-vulnerable asset, and why. The first matching rule decides."""
        text = self.normalize(self.canonical(name))
        if bits is None:
            match = _BITS_IN_NAME.search(text)
            bits = int(match.group(1)) if match else None
        if curve:
            text += " " + self.normalize(str(curve))
        for rule in self.transition_rules:
            if not rule["pattern"].search(text):
                continue
            if rule["unless_re"] is not None and rule["unless_re"].search(text):
                continue
            if "max_bits" in rule and (bits is None or bits > rule["max_bits"]):
                continue
            return rule["tier"], rule.get("reason")
        return UNDETERMINED, None

    def set_transition(self, risk: Risk, name: str, curve: str | None = None, bits: int | None = None) -> None:
        """Give a quantum-vulnerable asset its tier. What NIST disallows today is also classed as weak."""
        if QUANTUM_VULNERABLE not in risk.flags:
            risk.transition = None
            return
        risk.transition, reason = self.transition(name, curve, bits)
        if reason and reason not in risk.reasons:
            risk.reasons.append(reason)
        if risk.transition == DISALLOWED_NOW:
            risk.add("weak")

    def classify_name(self, name: str, primitive: str | None = None, bits: int | None = None, curve: str | None = None) -> Risk:
        risk = Risk()
        text = self.normalize(self.canonical(name))
        if bits is None:
            match = _BITS_IN_NAME.search(text)
            bits = int(match.group(1)) if match else None
        for rule in self.rules:
            if not rule["pattern"].search(text):
                continue
            if rule["unless_re"] is not None and rule["unless_re"].search(text):
                continue
            if "max_bits" in rule and (bits is None or bits > rule["max_bits"]):
                continue
            if rule["class"] == "no-known-issue" and risk.flags:
                continue
            risk.add(rule["class"], rule.get("reason"), self._replacement(rule, primitive))
            if "nist_quantum_level" in rule and risk.quantum_level is None:
                risk.quantum_level = rule["nist_quantum_level"]
            for pattern, level in rule["levels"]:
                if risk.quantum_level is None and pattern.search(text):
                    risk.quantum_level = level
            if rule.get("stop"):
                break
        if QUANTUM_VULNERABLE in risk.flags:
            risk.quantum_level = 0
        self.set_transition(risk, name, curve, bits)
        return risk

    def _replacement(self, rule: dict, primitive: str | None) -> str | None:
        key = rule.get("replacement")
        if key is None and rule["class"] == "quantum-vulnerable":
            key = {"signature": "signature", "key-agree": "key-establishment", "kem": "key-establishment"}.get(
                primitive or "", "public-key"
            )
        return self.replacements.get(key) if key else None


@lru_cache(maxsize=1)
def load_policy() -> Policy:
    return Policy(yaml.safe_load(data_path("crypto-risk.yml").read_text()))


def props(component: dict, name: str) -> list[str]:
    return [p["value"] for p in component.get("properties", []) if p.get("name") == name]


def add_prop(component: dict, name: str, value: str) -> None:
    entries = component.setdefault("properties", [])
    if not any(p["name"] == name and p["value"] == value for p in entries):
        entries.append({"name": name, "value": value})


def _family_replacement(policy: Policy, family: str) -> str | None:
    key = {
        "key_agreement": "key-establishment", "rsa_encryption": "key-establishment", "signature": "signature",
        "certificate_signing": "signature", "jwt_algorithm": "signature", "tls_max_version": "protocol",
        "tls_classical_groups": "protocol", "prestandard_algorithm": "pqc-final",
    }.get(family, "public-key")  # fmt: skip
    if family == "ssh_classical_kex":
        return "A hybrid SSH key exchange such as mlkem768x25519-sha256"
    return policy.replacements.get(key)


def _apply_rule_links(component: dict, risk: Risk, policy: Policy) -> None:
    """An asset that exists because a Bearer rule matched carries that rule's verdict."""
    rules, families = load_rules(), load_families()
    for rule_id in props(component, P_PQC_RULE):
        rule = rules.get(rule_id)
        if rule is None:
            continue
        title = families.get(rule.family, {}).get("title", rule.family)
        flag = "pre-standard-pqc" if rule.family == "prestandard_algorithm" else "quantum-vulnerable"
        if flag == "pre-standard-pqc" and any(f in _PQ_VERDICTS for f in risk.flags):
            # The rule family covers every post-quantum name that is not a final standard. The name itself says
            # more: FrodoKEM is not a draft of anything, and SIKE is broken rather than merely early.
            continue
        # A replacement chosen from the algorithm's own name is more specific than the rule family's.
        replacement = None if risk.replacements else _family_replacement(policy, rule.family)
        risk.add(flag, f"Reported by pqc-rules: {title}.", replacement)
    weak = props(component, P_WEAK_RULE)
    if weak:
        risk.add("weak", "Reported by Bearer's weak-cryptography rules.")


def _bits(component: dict) -> int | None:
    crypto = component.get("cryptoProperties", {})
    size = crypto.get("relatedCryptoMaterialProperties", {}).get("size")
    if isinstance(size, int):
        return size
    algo = crypto.get("algorithmProperties", {})
    param = algo.get("parameterSetIdentifier")
    is_public_key = algo.get("primitive") in ("pke", "signature", "key-agree")
    if is_public_key and isinstance(param, str) and param.isdigit() and re.search(r"(?i)\b(RSA|DSA|DH)\b", component.get("name", "")):
        return int(param)
    return None


def _inherit(risk: Risk, other: Risk, prefix: str | None = None) -> None:
    """Carry the verdict on an algorithm over to the certificate or key that uses it."""
    if not any(flag in _INHERITED for flag in other.flags):
        return
    for flag in other.flags:
        if flag in _INHERITED:
            risk.add(flag)
    for reason in other.reasons:
        text = f"{prefix}: {reason}" if prefix else reason
        if text not in risk.reasons:
            risk.reasons.append(text)
    for replacement in other.replacements:
        if replacement not in risk.replacements:
            risk.replacements.append(replacement)


def _inherit_transition(risk: Risk, other: Risk, policy: Policy) -> None:
    """A certificate or key is due when the most urgent of its algorithms is due."""
    if QUANTUM_VULNERABLE in risk.flags:
        risk.transition = policy.more_urgent(risk.transition, other.transition) or risk.transition or other.transition


def classify_component(component: dict, by_ref: dict[str, dict], policy: Policy, now: datetime | None = None) -> Risk:
    crypto = component.get("cryptoProperties", {})
    asset_type = crypto.get("assetType")
    name = component.get("name", "")
    now = now or datetime.now(timezone.utc)

    if asset_type in ("algorithm", "protocol"):
        algo = crypto.get("algorithmProperties", {})
        primitive, curve, bits = algo.get("primitive"), algo.get("curve"), _bits(component)
        curve = curve if isinstance(curve, str) else None
        risk = policy.classify_name(name, primitive, bits, curve)
        _apply_rule_links(component, risk, policy)
        if QUANTUM_VULNERABLE in risk.flags:
            risk.quantum_level = 0
            if risk.transition is None:  # the flag came from a Bearer rule, not from the name
                policy.set_transition(risk, name, curve, bits)
        if risk.flags != ["no-known-issue"] and "no-known-issue" in risk.flags:
            risk.flags.remove("no-known-issue")
        if not risk.flags:
            risk.add("needs-review", "Not classified by the pqc-scan policy.")
        return risk

    if asset_type == "certificate":
        risk = Risk()
        cert = crypto.get("certificateProperties", {})
        for key, label in (("signatureAlgorithmRef", "Signature algorithm"), ("subjectPublicKeyRef", "Public key")):
            ref = by_ref.get(cert.get(key))
            if ref is not None:
                other = classify_component(ref, by_ref, policy, now)
                _inherit(risk, other, f"{label} {ref.get('name', '')}".strip())
                _inherit_transition(risk, other, policy)
        expiry = _parse_time(cert.get("notValidAfter"))
        if expiry is not None and expiry < now:
            risk.add("needs-review", f"Expired on {expiry.date().isoformat()}.")
        return risk

    if asset_type == "related-crypto-material":
        risk = Risk()
        material = crypto.get("relatedCryptoMaterialProperties", {})
        ref = by_ref.get(material.get("algorithmRef"))
        if ref is not None:
            other = classify_component(ref, by_ref, policy, now)
            _inherit(risk, other, f"Algorithm {ref.get('name', '')}".strip())
        else:
            # Key files are named after their algorithm ("RSA-1024", "ECDSA").
            other = policy.classify_name(name, None, _bits(component))
            _inherit(risk, other)
        _inherit_transition(risk, other, policy)
        if material.get("type") == "private-key" and "file" in props(component, P_SOURCE_KIND):
            risk.add("needs-review", "Private key file committed to the repository.")
        return risk

    return Risk()


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def apply(components: list[dict], policy: Policy | None = None, now: datetime | None = None) -> None:
    """Classify every component in place: risk properties, and ``nistQuantumSecurityLevel`` where known."""
    policy = policy or load_policy()
    by_ref = {c["bom-ref"]: c for c in components}
    for component in components:
        risk = classify_component(component, by_ref, policy, now)
        for flag in policy.sort_flags(risk.flags):
            add_prop(component, P_RISK, flag)
        for reason in risk.reasons:
            add_prop(component, P_REASON, reason)
        for replacement in risk.replacements:
            add_prop(component, P_REPLACEMENT, replacement)
        if risk.transition is not None:
            add_prop(component, P_TRANSITION, risk.transition)
        algo = component.get("cryptoProperties", {}).get("algorithmProperties")
        if isinstance(algo, dict) and risk.quantum_level is not None and "nistQuantumSecurityLevel" not in algo:
            algo["nistQuantumSecurityLevel"] = risk.quantum_level
