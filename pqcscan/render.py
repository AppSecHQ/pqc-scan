"""Markdown writers: the full report and the short issue comment.

Text that comes from the scanned repository or from scanner output (paths, asset names, details) only enters
the output through ``md_text``, ``md_code`` or ``location_md``. No source code from the target is ever included.
"""

from __future__ import annotations

import html

from .cbom import classify
from .config import LIMITS, Limits
from .findings import HYBRID, Finding, load_rules
from .sanitize import html_code, location_md, md_code, md_text
from .summary import TYPE_LABELS

DISCLAIMER = (
    "Findings in this report are migration items: code that depends on cryptography with an end date. "
    "They are not vulnerabilities that can be exploited today, and the report is not a security audit."
)
_SCANNER_LABELS = {
    "bearer-pqc": "Bearer CLI + pqc-rules (PQC findings)",
    "bearer-weak": "Bearer CLI weak-cryptography rules (inventory input)",
    "cbomkit": "CBOMkit sonar-cryptography (source inventory: Java, Python, Go)",
    "theia": "CBOMkit-theia (certificates, key files, configuration)",
    "pq-names": "pqc-scan name search (post-quantum names in every language, classical names where no other scanner reads)",
}
_STATUS_LABELS = {"ok": "completed", "skipped": "not needed", "failed": "FAILED", "timeout": "TIMED OUT", "missing": "DID NOT RUN"}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _target_lines(summary: dict) -> list[str]:
    target = summary["target"]
    slug, sha = target.get("slug"), target.get("sha")
    rows = []
    if slug:
        rows.append(f"| Repository | [{md_code(slug)}](https://github.com/{slug}) |")
    else:
        rows.append(f"| Target | {md_code(target.get('name') or 'local directory')} |")
    if sha:
        commit = f"[{md_code(sha[:12])}](https://github.com/{slug}/tree/{sha})" if slug else md_code(sha[:12])
        if target.get("ref"):
            commit += f" ({md_code(target['ref'])})"
        rows.append(f"| Commit | {commit} |")
    rows.append(f"| Scanned | {md_text(summary['generated_at'].replace('T', ' ').replace('Z', ' UTC'))} |")
    if summary["links"].get("issue"):
        rows.append(f"| Request | {summary['links']['issue']} |")
    tools = summary["tools"]
    tool_text = " · ".join(f"{md_text(name)} {md_code(str(version)[:12])}" for name, version in sorted(tools.items()))
    rows.append(f"| Tools | pqc-scan {md_code(summary['pqcscan_version'])} · {tool_text} |")
    return ["| | |", "|---|---|", *rows]


def _summary_section(summary: dict) -> list[str]:
    policy = classify.load_policy()
    pqc, inventory = summary["pqc"], summary["inventory"]
    lines = ["## Summary", ""]
    severity = ", ".join(f"{n} {sev}" for sev, n in pqc["by_severity"].items())
    lines.append(f"**PQC findings: {pqc['total']}**" + (f" ({severity})" if severity else ""))
    lines.append("")
    if pqc["by_family"]:
        lines += ["| Finding | Severity | Count | In plain words |", "|---|---|---:|---|"]
        for row in pqc["by_family"]:
            count = f"{row['count']}" + (f" ({row['hybrid']} in hybrids, low)" if row.get("hybrid") else "")
            lines.append(f"| {md_text(row['title'])} | {row['severity']} | {count} | {md_text(row['meaning'], 300)} |")
        lines.append("")
    types = ", ".join(f"{n} {TYPE_LABELS[t].lower()}" for t, n in inventory["by_type"].items())
    lines.append(f"**Cryptographic inventory: {_plural(inventory['total'], 'asset')}**" + (f" ({types})" if types else ""))
    lines.append("")
    if inventory["by_risk"]:
        lines += ["| Risk class | Assets | Meaning |", "|---|---:|---|"]
        for flag, count in inventory["by_risk"].items():
            lines.append(f"| {policy.label(flag)} | {count} | {md_text(policy.classes[flag]['summary'], 300)} |")
        lines += ["", "An asset can fall into more than one class, for example a 1024-bit RSA key.", ""]
    if inventory.get("by_transition"):
        lines += ["| When NIST stops allowing it | Quantum-vulnerable assets | What this covers |", "|---|---:|---|"]
        for tier, count in inventory["by_transition"].items():
            if tier in policy.tiers:
                lines.append(f"| {policy.tier_label(tier)} | {count} | {md_text(policy.tiers[tier]['summary'], 400)} |")
        lines += [
            "",
            f"Dates are from [{md_text(policy.transition_source, 120)}]({policy.transition_url}). They replace the "
            "2030 and 2035 dates of NIST IR 8547, and apply to new signatures and new key establishment; verifying "
            "existing signatures stays permitted.",
            "",
        ]
    if summary["highlights"]:
        lines += ["### What matters most", ""]
        lines += [f"{i}. {md_text(text, 600)}" for i, text in enumerate(summary["highlights"], 1)]
        lines.append("")
    return lines


def _coverage_section(summary: dict, short: bool = False) -> list[str]:
    coverage = summary["coverage"]
    lines = ["## Coverage", ""]
    if not coverage["languages"]:
        lines += ["No source code in a recognised programming language was found.", ""]
    else:
        named = any(s["name"] == "pq-names" and s["status"] == "ok" for s in summary["scanners"])
        unread = "**names only**" if named else "**not covered**"
        lead = (
            f"The PQC rules read **{coverage['pqc_rules_percent']}%** of this repository's code; the source-level "
            f"inventory scanner reads **{coverage['cbomkit_percent']}%**."
        )
        if any(not row["scanners"] for row in coverage["languages"]):
            lead += (
                " In the other languages algorithms are found by name only: they are listed in the inventory and raise no findings."
                if named
                else " Code in other languages was not analysed."
            )
        lines.append(lead)
        lines += ["", "| Language | Share of code | PQC findings | Source inventory |", "|---|---:|---|---|"]
        rows = coverage["languages"] if not short else coverage["languages"][:6]
        for row in rows:
            pqc = "scanned" if "bearer-pqc-rules" in row["scanners"] else "**not covered**"
            inv = "scanned" if "cbomkit" in row["scanners"] else ("rule-derived only" if "bearer-pqc-rules" in row["scanners"] else unread)
            lines.append(f"| {md_text(row['name'])} | {row['percent']}% | {pqc} | {inv} |")
        if short and len(coverage["languages"]) > len(rows):
            lines.append(f"| {len(coverage['languages']) - len(rows)} more | | | |")
        lines.append("")
    lines += ["| Scanner | Result | Time |", "|---|---|---:|"]
    for scanner in summary["scanners"]:
        status = _STATUS_LABELS.get(scanner["status"], scanner["status"])
        detail = f" ({md_text(scanner['detail'], 80)})" if scanner.get("detail") else ""
        lines.append(f"| {_SCANNER_LABELS.get(scanner['name'], scanner['name'])} | {status}{detail} | {scanner['duration_s']}s |")
    lines.append("")
    if not short:
        lines += [
            "- Java is analysed from source without building the project, so calls whose types cannot be resolved may be missed.",
            "- Bearer skips files it recognises as tests. Certificates and key files are reported wherever they are, including test fixtures.",
            "- \"Rule-derived only\" means the inventory for that language comes from Bearer rule matches, which name the "
            "algorithm family but not parameters such as key size or mode.",
            "- \"Names only\" means the inventory for that language comes from pqc-scan's search for algorithm names. "
            "It shows where a name is written, not how the algorithm is used or with what key size.",
            "- The names of post-quantum algorithms are looked for in every language listed, and in configuration files.",
            "",
        ]  # fmt: skip
    return lines


def _risk_cell(view: dict, policy: classify.Policy) -> str:
    """Risk classes, with the NIST date beside "Quantum-vulnerable" when the asset has one."""
    cells = []
    for flag in view["risk"]:
        tier = view.get("transition") if flag == classify.QUANTUM_VULNERABLE else None
        cells.append(policy.label(flag) + (f" ({policy.tier_label(tier).lower()})" if tier in policy.tiers else ""))
    return "<br>".join(cells) or "n/a"


def _inventory_section(summary: dict, views: list[dict], limits: Limits) -> list[str]:
    policy = classify.load_policy()
    slug, sha = summary["target"].get("slug"), summary["target"].get("sha")
    lines = ["## Cryptographic inventory", ""]
    if not views:
        return lines + ["No cryptographic assets were detected.", ""]
    lines += [
        "The complete inventory, with every occurrence, is in `cbom.cdx.json` (CycloneDX 1.6).",
        "",
        "| Asset | Kind | Details | Risk | Recommended replacement | Found by | Uses |",
        "|---|---|---|---|---|---|---:|",
    ]
    rank = {flag: i for i, flag in enumerate(policy.order)}
    ordered = sorted(views, key=lambda v: (min((rank[f] for f in v["risk"]), default=99), v["asset_type"], v["name"].lower()))
    for view in ordered:
        details = "<br>".join(f"{label}: {md_code(value, 100)}" for label, value in view["details"])
        replacement = "<br>".join(md_text(r, 200) for r in view["replacements"])
        detectors = "<br>".join(md_text(d) for d in view["detectors"])
        lines.append(
            f"| {md_code(view['name'], 80)} | {md_text(view['kind'])} | {details} | {_risk_cell(view, policy)} | "
            f"{replacement} | {detectors} | {view['occurrence_count']} |"
        )
    lines.append("")
    lines += ["### Where each asset is used", ""]
    for view in ordered:
        if not view["occurrences"]:
            continue
        # A <summary> line is a raw HTML block: Markdown escaping does nothing there, HTML escaping is required.
        lines.append(
            f"<details><summary>{html_code(view['name'], 80)} ({html.escape(view['kind'])}): "
            f"{_plural(view['occurrence_count'], 'occurrence')}</summary>"
        )
        lines.append("")
        for reason in view["reasons"]:
            lines.append(f"> {md_text(reason, 400)}")
        if view["reasons"]:
            lines.append("")
        for path, line in view["occurrences"][: limits.max_occurrences_in_report]:
            lines.append(f"- {location_md(slug, sha, path, line)}")
        if view["occurrence_count"] > limits.max_occurrences_in_report:
            lines.append(f"- and {view['occurrence_count'] - limits.max_occurrences_in_report} more in `cbom.cdx.json`")
        lines += ["", "</details>", ""]
    return lines


def _findings_section(summary: dict, findings: list[Finding], limits: Limits) -> list[str]:
    rules = load_rules()
    slug, sha = summary["target"].get("slug"), summary["target"].get("sha")
    lines = ["## PQC findings", ""]
    if not findings:
        return lines + ["No quantum-vulnerable cryptography was reported in the code the rules could read. See Coverage above.", ""]
    lines += [
        "Machine-readable copies are in `pqc.sarif` and `pqc-findings.json`. The rules cite NIST IR 8547, whose dates "
        "NIST replaced on 30 December 2026; the dates that now apply to each algorithm are in the inventory above.",
        "",
    ]
    shown = 0
    for row in summary["pqc"]["by_family"]:
        group = [f for f in findings if f.family == row["family"]]
        sample = rules[group[0].rule_id]
        lines += [
            f"### {md_text(row['title'])}: {row['count']} ({row['severity']} severity)",
            "",
            f"{md_text(row['meaning'], 300)} **What to do:** {md_text(row['action'], 300)}",
            "",
            f"- Replacement: {md_text(sample.replacement, 200)}",
            f"- Rule references: NIST IR 8547, {md_text(sample.nist_ir_8547, 100)} · CNSA 2.0: {md_text(sample.cnsa_2_0, 120)}",
            "- Also supports: " + "; ".join(md_text(value, 120) for _, value in sample.standards),
            "",
            "<details><summary>Locations</summary>",
            "",
        ]
        if row.get("hybrid"):
            lines[-2:-2] = [
                f"{row['hybrid']} of these {'is' if row['hybrid'] == 1 else 'are'} in hybrid key-exchange code, where "
                "the classical exchange is combined with a post-quantum KEM. NIST keeps allowing a classical "
                f"exchange as one input to a hybrid, so {'it is' if row['hybrid'] == 1 else 'they are'} listed at "
                "**low** severity and marked below.",
                "",
            ]
        budget = max(0, limits.max_findings_in_report - shown)
        for finding in group[:budget]:
            note = " · hybrid, low severity" if finding.context == HYBRID else ""
            lines.append(f"- {location_md(slug, sha, finding.path, finding.line)} · {md_code(finding.rule_id)}{note}")
        shown += min(len(group), budget)
        if len(group) > budget:
            lines.append(f"- and {len(group) - budget} more in `pqc.sarif`")
        lines += ["", "</details>", ""]
    return lines


_WHERE_TO_START = [
    "## Where to start",
    "",
    "1. **High severity first.** Key exchange and RSA encryption protect secrets that can be recorded now and "
    "decrypted later. For each one, ask what data it protects and how long that data must stay secret.",
    "2. **Then the TLS and SSH findings.** Usually the cheapest fix: allow TLS 1.3, remove pinned curves and "
    "algorithm lists, update the runtime.",
    "3. **Then signatures and JWT.** Nothing breaks today, but every verifier has to change before the signer "
    "does, so start that conversation early.",
    "4. **Use the rest as your inventory.** Key generation and cloud KMS findings tell you which keys exist and "
    "will need replacing.",
    "",
]

_METHOD = [
    "## Method and limits",
    "",
    "This is static analysis of source code at one commit. Nothing in the repository was built or run.",
    "",
    "- **PQC findings** come from [Bearer CLI](https://github.com/Bearer/bearer) running "
    "[Bearer/pqc-rules](https://github.com/Bearer/pqc-rules). The rules match algorithm names written in code. "
    "An algorithm chosen through configuration or a variable is not reported.",
    "- **Test and example code is left out of the findings.** Bearer skips directories named `test`, `tests`, "
    "`spec`, `__tests__`, `fixtures`, `examples`, `mocks` and `node_modules`. Cryptography there can still appear "
    "in the inventory, because the other scanners read those files.",
    "- **The inventory** merges [CBOMkit](https://github.com/cbomkit) sonar-cryptography (Java, Python, Go source), "
    "CBOMkit-theia (certificates, key files, OpenSSL and `java.security` configuration), entries derived from "
    "Bearer rule matches, and pqc-scan's own search for algorithm names. The \"Found by\" column says which.",
    "- **The name search.** It reads source and configuration files in any language for the names of "
    "post-quantum algorithms, such as `ML-KEM-768` or `X25519MLKEM768`. In languages no other scanner reads "
    "(C, C++, Rust, C#, Swift, Kotlin and others) it also looks for the names of classical algorithms, such as "
    "`RSA`, `ECDSA`, `SHA-1` and `AES`. Comments, tests, benchmarks, documentation and vendored code are left "
    "out. It shows that a name is written there, not how the algorithm is used: a constant for a protocol value "
    "counts the same as a call. Names found this way are inventory entries, never PQC findings.",
    "- **Hybrid key exchange.** A key-exchange finding is lowered to low severity when its line names a hybrid "
    "KEM, or when its file is in a directory or file named `hybrid`, `xwing` or `composite` and code in that "
    "directory names a hybrid KEM. This is a judgement from names, so check the marked locations.",
    "- **Risk classes and dates** follow NIST's Cryptographic Algorithm Transitions tables of 30 December 2026 "
    "(which replace the dates in SP 800-131A and NIST IR 8547), the US government joint statement on post-quantum "
    "cryptography of the same day, and FIPS 203/204/205. They are applied by the versioned policy in "
    "`pqcscan/data/crypto-risk.yml`. A date is given only where the scan could see the curve, group or key size "
    "that decides it.",
    "",
    "Not visible to this scan: keys and settings inside HSMs, cloud KMS and certificate authorities; TLS "
    "terminated outside the code (load balancers, ingress, CDNs, service meshes); most configuration files; "
    "cryptography inside third-party dependencies and binaries; what a live connection actually negotiates.",
    "",
]


def report_md(summary: dict, findings: list[Finding], views: list[dict], limits: Limits = LIMITS) -> str:
    target = summary["target"]
    title = target.get("slug") or target.get("name") or "local directory"
    lines = [f"# PQC scan report: {md_code(title)}", "", *_target_lines(summary), "", f"> {DISCLAIMER}", ""]
    lines += _summary_section(summary)
    lines += _coverage_section(summary)
    lines += _inventory_section(summary, views, limits)
    lines += _findings_section(summary, findings, limits)
    lines += _WHERE_TO_START + _METHOD
    return "\n".join(lines).rstrip() + "\n"


def comment_md(summary: dict, findings: list[Finding], limits: Limits = LIMITS) -> str:
    """The issue comment: summary and coverage, with links to the full report."""
    target = summary["target"]
    slug, sha = target.get("slug"), target.get("sha")
    links = summary["links"]
    lines = [f"## PQC scan report: {md_code(slug or target.get('name') or 'target')}", ""]
    if sha:
        lines += [f"Scanned commit {md_code(sha[:12])}.", ""]
    lines += _summary_section(summary)[2:]
    high = [f for f in findings if f.severity in ("critical", "high")][:10]
    if high:
        lines += ["### High-severity locations", ""]
        lines += [f"- {md_text(f.title, 120)}: {location_md(slug, sha, f.path, f.line)}" for f in high]
        lines.append("")
    lines += _coverage_section(summary, short=True)
    lines += ["### Full report", ""]
    if links.get("report"):
        base = links["report"].rstrip("/")
        lines += [
            f"- [Report]({base}/report.md): inventory with every location, all findings, method and limits",
            f"- [CBOM]({base}/cbom.cdx.json) (CycloneDX 1.6) · [SARIF]({base}/pqc.sarif) · [summary.json]({base}/summary.json)",
        ]
    if links.get("run"):
        lines.append(f"- [Workflow run]({links['run']}) with the same files as a downloadable artifact")
    if links.get("index"):
        # Finished requests are closed, so each one points at the list of all the others.
        lines.append(f"- [All completed scans]({links['index']}): every repository scanned so far, with its latest report")
    lines += ["", f"<sub>{DISCLAIMER}</sub>", ""]
    text = "\n".join(lines)
    if len(text) > limits.max_comment_chars:
        text = text[: limits.max_comment_chars - 200].rsplit("\n", 1)[0] + "\n\n_Comment truncated. See the full report._\n"
    return text
