"""PQC findings as SARIF 2.1.0."""

from __future__ import annotations

from . import __version__
from .findings import Finding, load_families, load_rules

_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "warning": "note"}
_SECURITY_SEVERITY = {"critical": "9.0", "high": "7.0", "medium": "5.0", "low": "3.0", "warning": "1.0"}


def build(findings: list[Finding], target: dict, tools: dict) -> dict:
    rules, families = load_rules(), load_families()
    used = sorted({f.rule_id for f in findings})
    index = {rule_id: i for i, rule_id in enumerate(used)}
    descriptors = []
    for rule_id in used:
        rule = rules[rule_id]
        family = families.get(rule.family, {})
        standards = "\n".join(f"- {label}: {value}" for label, value in rule.standards)
        help_text = (
            f"{family.get('meaning', '')}\n\nWhat to do: {family.get('action', '')}\n\n"
            f"Replacement: {rule.replacement}\nNIST IR 8547: {rule.nist_ir_8547}\nCNSA 2.0: {rule.cnsa_2_0}\n\n"
            f"This rule matches {rule.detects}.\n\nStandards:\n{standards}"
        )
        descriptors.append({
            "id": rule.id,
            "name": rule.id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": family.get("meaning", rule.title)},
            "help": {"text": help_text},
            "helpUri": "https://github.com/Bearer/pqc-rules/blob/main/docs/RULES.md",
            "defaultConfiguration": {"level": _LEVELS[rule.severity]},
            "properties": {
                "tags": ["security", "cryptography", "post-quantum", rule.cwe, rule.family],
                "security-severity": _SECURITY_SEVERITY[rule.severity],
            },
        })  # fmt: skip

    results = []
    for finding in findings:
        region = {"startLine": finding.line}
        if finding.end_line:
            region["endLine"] = finding.end_line
        if finding.column:
            region["startColumn"] = finding.column
        if finding.end_column and finding.end_column >= (finding.column or 1) and (finding.end_line or finding.line) == finding.line:
            region["endColumn"] = finding.end_column
        family = families.get(finding.family, {})
        result = {
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": _LEVELS[finding.severity],
            "message": {"text": f"{finding.title}. {family.get('action', '')}".strip()},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path, "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }],
        }  # fmt: skip
        if finding.context:
            # The classical half of a hybrid key exchange: reported below the rule's own severity.
            result["properties"] = {"pqcscan:context": finding.context, "pqcscan:ruleSeverity": finding.rule_severity or finding.severity}
            result["message"]["text"] += " This location is in hybrid key-exchange code, which NIST keeps allowing."
        if finding.fingerprint:
            result["partialFingerprints"] = {"bearerFingerprint/v1": finding.fingerprint}
        results.append(result)

    run = {
        "tool": {
            "driver": {
                "name": "pqc-scan",
                "informationUri": "https://github.com/AppSecHQ/pqc-scan",
                "version": __version__,
                "rules": descriptors,
                "properties": {"bearer": tools.get("bearer", ""), "pqc-rules": tools.get("pqc-rules", "")},
            }
        },
        "results": results,
        "columnKind": "unicodeCodePoints",
    }
    if target.get("slug") and target.get("sha"):
        run["versionControlProvenance"] = [
            {"repositoryUri": f"https://github.com/{target['slug']}", "revisionId": target["sha"]}
        ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
