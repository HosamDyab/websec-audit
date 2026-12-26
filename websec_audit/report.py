"""Output formats: console text, JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import Finding, Severity, Snapshot

COLOURS = {Severity.HIGH: "\033[91m", Severity.MEDIUM: "\033[93m",
           Severity.LOW: "\033[96m", Severity.INFO: "\033[90m"}
RESET = "\033[0m"
SARIF_LEVEL = {Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}


def summary(findings: list[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    return ", ".join(f"{counts[s]} {s.name.lower()}" for s in sorted(Severity, reverse=True))


def _printable(value: str) -> str:
    # A hostile server could put terminal escape sequences in a header.
    return "".join(c if c.isprintable() else "?" for c in value)


def to_text(snapshot: Snapshot, findings: list[Finding], colour: bool = False) -> str:
    lines = [f"Target   {snapshot.url}", f"Status   {snapshot.status}"]
    if snapshot.tls and snapshot.tls.protocol:
        lines.append(f"TLS      {snapshot.tls.protocol}, {snapshot.tls.cipher}")
    lines += [f"Findings {summary(findings)}", ""]
    for f in findings:
        label = f"{f.severity.name:<6}"
        if colour:
            label = f"{COLOURS[f.severity]}{label}{RESET}"
        cwe = f"  (CWE-{f.cwe})" if f.cwe else ""
        lines += [f"{label} {f.rule_id}  {_printable(f.title)}{cwe}",
                  f"       evidence: {_printable(f.evidence)}", f"       fix:      {f.remediation}", ""]
    return "\n".join(lines).rstrip() + "\n"


def to_json(snapshot: Snapshot, findings: list[Finding]) -> str:
    return json.dumps({
        "tool": {"name": "websec-audit", "version": __version__},
        "target": snapshot.url,
        "status": snapshot.status,
        "redirects": snapshot.redirects,
        "findings": [f.to_dict() for f in findings],
    }, indent=2) + "\n"


def _cell(value: str) -> str:
    # Evidence comes from the target, so keep it from breaking out of the table.
    return value.replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")


def to_markdown(snapshot: Snapshot, findings: list[Finding]) -> str:
    lines = [f"# Security posture: {snapshot.url}", "", f"**Findings:** {summary(findings)}", "",
             "| Severity | ID | Finding | Evidence | Remediation |", "|---|---|---|---|---|"]
    lines += [f"| {f.severity.name.title()} | {f.rule_id} | {_cell(f.title)} "
              f"| {_cell(f.evidence)} | {_cell(f.remediation)} |" for f in findings]
    return "\n".join(lines) + "\n"


def to_sarif(snapshot: Snapshot, findings: list[Finding]) -> str:
    rules = {f.rule_id: {"id": f.rule_id, "shortDescription": {"text": f.title},
                         "help": {"text": f.remediation}} for f in findings}
    results = [{
        "ruleId": f.rule_id,
        "level": SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.title}. {f.evidence}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": snapshot.url}}}],
    } for f in findings]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "websec-audit", "version": __version__,
            "informationUri": "https://github.com/HosamDyab/websec-audit",
            "rules": list(rules.values())}}, "results": results}],
    }, indent=2) + "\n"


FORMATS = {"json": to_json, "markdown": to_markdown, "sarif": to_sarif, "text": to_text}
