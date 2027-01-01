"""Merge scanner outputs into one CycloneDX 1.6 CBOM.

Inputs are CBOMkit's and theia's BOM documents (untrusted) and the assets derived from Bearer findings. Tool
components are rebuilt field by field from an allow-list, so nothing unexpected passes through, and each is
checked against the schema before it is admitted.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from .. import __version__
from ..config import LIMITS, Limits
from ..sanitize import clean_text, safe_rel_path, strip_prefix, to_int
from . import classify
from .derive import DETECTOR_NAMES, Derived
from .validate import bom_errors, component_valid

ASSET_TYPES = ("algorithm", "protocol", "related-crypto-material", "certificate")
# theia's secrets plugin also reports API keys, JWTs and passwords. Those are secrets, not cryptographic
# inventory, and are never carried into the CBOM.
SECRET_MATERIAL = {"token", "password", "credential"}
THEIA_MATERIAL = {"private-key", "public-key"}
_REF_KEYS = {"signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"}
_REF_ARRAYS = {"algorithms", "cryptoRefArray", "encr", "prf", "integ", "ke", "auth"}
_UUID_SUFFIX = re.compile(r"@[0-9a-fA-F-]{36}$")


class CbomError(Exception):
    """The merged CBOM does not validate against the CycloneDX schema."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def _clean(value: object, depth: int = 0):
    """Copy JSON data keeping only plain values, with strings sanitized and sizes capped."""
    if depth > 6:
        return None
    if isinstance(value, str):
        return clean_text(value, 300) or None
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, list):
        return [c for c in (_clean(v, depth + 1) for v in value[:200]) if c is not None]
    if isinstance(value, dict):
        out = {}
        for key, inner in list(value.items())[:100]:
            if isinstance(key, str) and (cleaned := _clean(inner, depth + 1)) is not None:
                out[clean_text(key, 80)] = cleaned
        return out
    return None


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9.+]+", "-", name.lower()).strip("-")[:60] or "asset"


class _Merger:
    def __init__(self, policy: classify.Policy, limits: Limits):
        self.policy = policy
        self.limits = limits
        self.entries: dict[tuple, dict] = {}
        self.refmap: dict[tuple[str, str], str] = {}
        self.used_refs: set[str] = set()
        self.stats = {"tool_components": {}, "dropped_invalid": 0, "dropped_filtered": 0, "derived_added": 0, "derived_skipped": 0}

    # -- tool components -------------------------------------------------------------------------------------

    def _prepare(self, raw: object, source: str, prefixes: list[str]) -> dict | None:
        if not isinstance(raw, dict) or raw.get("type") != "cryptographic-asset":
            return None
        crypto = _clean(raw.get("cryptoProperties"))
        if not isinstance(crypto, dict) or crypto.get("assetType") not in ASSET_TYPES:
            return None
        name = clean_text(raw.get("name"), 120)
        if not name:
            return None
        asset_type = crypto["assetType"]
        if asset_type == "related-crypto-material":
            material = crypto.get("relatedCryptoMaterialProperties")
            if not isinstance(material, dict):
                return None
            material.pop("value", None)  # key material and derived public keys are never carried over
            kind = material.get("type")
            if kind in SECRET_MATERIAL or (source == "theia" and kind not in THEIA_MATERIAL):
                self.stats["dropped_filtered"] += 1
                return None
            name = _UUID_SUFFIX.sub("", name)
        occurrences = set()
        evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
        for occ in (evidence.get("occurrences") or [])[: self.limits.max_occurrences_per_asset * 2]:
            if not isinstance(occ, dict) or not isinstance(occ.get("location"), str):
                continue
            path = safe_rel_path(strip_prefix(occ["location"], prefixes))
            if path:
                occurrences.add((path, to_int(occ.get("line"), 1)))
        old_ref = raw.get("bom-ref") if isinstance(raw.get("bom-ref"), str) else None
        return {"name": self.policy.canonical(name), "crypto": crypto, "occurrences": occurrences, "old_ref": old_ref}

    def _rewrite_refs(self, node: object, source: str) -> None:
        if isinstance(node, dict):
            for key in list(node):
                value = node[key]
                if key in _REF_KEYS and isinstance(value, str):
                    new = self.refmap.get((source, value))
                    if new:
                        node[key] = new
                    else:
                        del node[key]
                elif key in _REF_ARRAYS and isinstance(value, list):
                    node[key] = [self.refmap[(source, v)] for v in value if isinstance(v, str) and (source, v) in self.refmap]
                else:
                    self._rewrite_refs(value, source)
        elif isinstance(node, list):
            for item in node:
                self._rewrite_refs(item, source)

    def _key(self, name: str, crypto: dict, kind: str) -> tuple:
        asset_type = crypto["assetType"]
        if asset_type == "algorithm":
            return (asset_type, name.upper(), crypto.get("algorithmProperties", {}).get("primitive") or "")
        if asset_type == "protocol":
            return (asset_type, name.upper(), crypto.get("protocolProperties", {}).get("version") or "")
        if asset_type == "certificate":
            cert = crypto.get("certificateProperties", {})
            return (asset_type, name.upper(), *(cert.get(k) or "" for k in ("issuerName", "notValidBefore", "notValidAfter")))
        material = crypto.get("relatedCryptoMaterialProperties", {})
        return (asset_type, name.upper(), material.get("type") or "", material.get("size") or 0, material.get("algorithmRef") or "", kind)

    def _entry(self, name: str, crypto: dict, kind: str) -> dict:
        key = self._key(name, crypto, kind)
        entry = self.entries.get(key)
        if entry is None:
            base = f"crypto/{crypto['assetType']}/{_slug(name)}"
            ref, n = base, 1
            while ref in self.used_refs:
                n += 1
                ref = f"{base}-{n}"
            self.used_refs.add(ref)
            entry = {
                "ref": ref, "name": name, "crypto": crypto, "kind": kind, "occurrences": set(),
                "detectors": set(), "pqc_rules": set(), "weak_rules": set(),
            }  # fmt: skip
            self.entries[key] = entry
        return entry

    def add_source(self, source: str, bom: object, prefixes: list[str]) -> None:
        components = bom.get("components") if isinstance(bom, dict) else None
        if not isinstance(components, list):
            return
        prepared = []
        for raw in components[: self.limits.max_components]:
            item = self._prepare(raw, source, prefixes)
            if item is None:
                continue
            probe = {"type": "cryptographic-asset", "name": item["name"], "cryptoProperties": item["crypto"]}
            if not component_valid(probe):
                self.stats["dropped_invalid"] += 1
                continue
            prepared.append(item)
        prepared.sort(key=lambda i: (i["name"], json.dumps(i["crypto"], sort_keys=True)))
        kind = "file" if source == "theia" else "code"
        # Algorithms first, then what refers to them, so references can be rewritten as entries are created.
        for asset_type in ASSET_TYPES:
            for item in prepared:
                if item["crypto"]["assetType"] != asset_type:
                    continue
                self._rewrite_refs(item["crypto"], source)
                entry = self._entry(item["name"], item["crypto"], kind)
                entry["occurrences"] |= item["occurrences"]
                entry["detectors"].add("cbomkit-theia" if source == "theia" else source)
                if item["old_ref"]:
                    self.refmap[(source, item["old_ref"])] = entry["ref"]
        self.stats["tool_components"][source] = len(prepared)

    # -- assets derived from Bearer findings and from the name search ----------------------------------------

    def add_derived(self, derived: list[Derived]) -> None:
        covered = {
            occ for entry in self.entries.values()
            if entry["crypto"]["assetType"] in ("algorithm", "protocol") for occ in entry["occurrences"]
        }  # fmt: skip
        # Names last: by then every asset a scanner described with more than a name exists to be joined.
        for item in sorted(derived, key=lambda d: (d.detector == DETECTOR_NAMES, d.name, d.path, d.line, d.rule_id or "")):
            if (item.path, item.line) in covered:
                # A source-level CBOM tool already described this line, in more detail than a rule match can.
                self.stats["derived_skipped"] += 1
                continue
            if item.asset_type == "protocol":
                protocol = {"type": item.protocol_type or "other"}
                if item.protocol_version:
                    protocol["version"] = item.protocol_version
                crypto = {"assetType": "protocol", "protocolProperties": protocol}
            else:
                algorithm = {"primitive": item.primitive or "other"}
                if item.mode:
                    algorithm["mode"] = item.mode
                crypto = {"assetType": "algorithm", "algorithmProperties": algorithm}
            name = self.policy.canonical(item.name)
            entry = (self._same_name(name, crypto) if item.detector == DETECTOR_NAMES else None) or self._entry(name, crypto, "code")
            entry["occurrences"].add((item.path, item.line))
            entry["detectors"].add(item.detector)
            if item.rule_id:
                (entry["pqc_rules"] if item.family else entry["weak_rules"]).add(item.rule_id)
            self.stats["derived_added"] += 1

    def _same_name(self, name: str, crypto: dict) -> dict | None:
        """An algorithm already in the inventory under this name, whatever its primitive.

        The name search knows a name and nothing else. Whether the RSA it saw signs or encrypts is a guess, so
        its locations join the asset another scanner described, and do not start a second row with the same name.
        """
        wanted = self._key(name, crypto, "code")
        if wanted in self.entries:
            return self.entries[wanted]
        same = sorted(key for key in self.entries if key[:2] == wanted[:2])
        return self.entries[same[0]] if same else None

    # -- output ----------------------------------------------------------------------------------------------

    def components(self) -> list[dict]:
        out = []
        order = {t: i for i, t in enumerate(ASSET_TYPES)}
        for entry in sorted(self.entries.values(), key=lambda e: (order[e["crypto"]["assetType"]], e["name"].lower(), e["ref"])):
            component = {
                "type": "cryptographic-asset",
                "bom-ref": entry["ref"],
                "name": entry["name"],
                "cryptoProperties": entry["crypto"],
            }
            occurrences = sorted(entry["occurrences"], key=lambda o: (o[0], o[1] or 0))
            kept = occurrences[: self.limits.max_occurrences_per_asset]
            if kept:
                component["evidence"] = {
                    "occurrences": [{"location": p, **({"line": line} if line else {})} for p, line in kept]
                }
            properties = [{"name": classify.P_DETECTOR, "value": d} for d in sorted(entry["detectors"])]
            properties += [{"name": classify.P_PQC_RULE, "value": r} for r in sorted(entry["pqc_rules"])]
            properties += [{"name": classify.P_WEAK_RULE, "value": r} for r in sorted(entry["weak_rules"])]
            if entry["kind"] == "file":
                properties.append({"name": classify.P_SOURCE_KIND, "value": "file"})
            if len(occurrences) > len(kept):
                properties.append({"name": "pqcscan:occurrences-total", "value": str(len(occurrences))})
            component["properties"] = properties
            out.append(component)
        return out

    def dependencies(self, sources: dict[str, object]) -> list[dict]:
        merged: dict[str, dict[str, set]] = {}
        for source, bom in sources.items():
            deps = bom.get("dependencies") if isinstance(bom, dict) else None
            if not isinstance(deps, list):
                continue
            for dep in deps[: self.limits.max_components * 2]:
                if not isinstance(dep, dict) or not isinstance(dep.get("ref"), str):
                    continue
                ref = self.refmap.get((source, dep["ref"]))
                if not ref:
                    continue
                slot = merged.setdefault(ref, {"dependsOn": set(), "provides": set()})
                for field in ("dependsOn", "provides"):
                    for other in dep.get(field) or []:
                        target = self.refmap.get((source, other)) if isinstance(other, str) else None
                        if target and target != ref:
                            slot[field].add(target)
        out = []
        for ref in sorted(merged):
            row = {"ref": ref}
            for field in ("dependsOn", "provides"):
                if merged[ref][field]:
                    row[field] = sorted(merged[ref][field])
            if len(row) > 1:
                out.append(row)
        return out


def build(
    target: dict,
    sources: dict[str, object],
    derived: list[Derived],
    tools: dict[str, str],
    limits: Limits = LIMITS,
    now: datetime | None = None,
) -> tuple[dict, dict]:
    """Return ``(cbom, stats)``. Raises CbomError when the result does not validate.

    ``target`` has ``name`` and optionally ``slug``, ``sha``, ``path``. ``sources`` maps ``cbomkit`` and
    ``theia`` to their parsed BOM documents, or None when a scanner produced nothing.
    """
    now = now or datetime.now(timezone.utc)
    policy = classify.load_policy()
    merger = _Merger(policy, limits)
    path = target.get("path") or ""
    name = target.get("name") or ""
    # CBOMkit reports locations relative to the parent of the scanned directory; theia relative to it.
    prefixes = {"cbomkit": [p for p in (path, name) if p], "theia": [p for p in (path,) if p]}
    for source in ("cbomkit", "theia"):
        if sources.get(source) is not None:
            merger.add_source(source, sources[source], prefixes[source])
    merger.add_derived(derived)

    components = merger.components()
    classify.apply(components, policy, now)

    slug, sha = target.get("slug"), target.get("sha")
    identity = f"https://github.com/{slug}@{sha}" if slug and sha else f"{name}@{now.isoformat()}"
    subject = {"type": "application", "bom-ref": "target", "name": clean_text(slug or name or "target", 200)}
    if sha:
        subject["version"] = sha
    if slug:
        subject["externalReferences"] = [{"type": "vcs", "url": f"https://github.com/{slug}"}]
    tool_components = [{"type": "application", "name": "pqc-scan", "version": __version__}]
    tool_components += [{"type": "application", "name": clean_text(k, 80), "version": clean_text(v, 80)} for k, v in sorted(tools.items())]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, identity)}",
        "version": 1,
        "metadata": {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": tool_components},
            "component": subject,
            "properties": [{"name": "pqcscan:risk-policy-version", "value": str(policy.version)}],
        },
        "components": components,
    }
    dependencies = merger.dependencies(sources)
    if dependencies:
        bom["dependencies"] = dependencies

    errors = bom_errors(bom)
    if errors:
        raise CbomError(errors)
    stats = dict(merger.stats, total=len(components))
    return bom, stats
