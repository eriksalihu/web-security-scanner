"""Render a scan result as text, JSON or Markdown."""

from __future__ import annotations

import json

from webscan.checks import SEVERITIES, Finding
from webscan.scanner import ScanResult


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.passed, SEVERITIES.index(f.severity), f.check_id))


def _status(f: Finding) -> str:
    if f.passed:
        return "PASS"
    return "INFO" if f.severity == "info" else "FAIL"


def to_text(result: ScanResult) -> str:
    lines = [
        f"Target: {result.target}",
        f"Status: {result.status}",
        f"Grade:  {result.grade} (score {result.score}/100)",
        "",
    ]
    for f in _sorted(result.findings):
        sev = "" if f.passed or f.severity == "info" else f"[{f.severity}] "
        lines.append(f"{_status(f):4}  {sev}{f.title}: {f.detail}")
        if not f.passed and f.recommendation:
            lines.append(f"      fix: {f.recommendation}")
    lines.append("")
    lines.append(f"{len(result.failed)} issue(s) found")
    return "\n".join(lines)


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "target": result.target,
            "scanned_at": result.scanned_at,
            "status": result.status,
            "score": result.score,
            "grade": result.grade,
            "findings": [f.to_dict() for f in _sorted(result.findings)],
        },
        indent=2,
    )


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(result: ScanResult) -> str:
    lines = [
        f"# Security header report: {result.target}",
        "",
        f"- **Grade:** {result.grade} (score {result.score}/100)",
        f"- **HTTP status:** {result.status}",
        f"- **Scanned at:** {result.scanned_at} (UTC)",
        f"- **Issues:** {len(result.failed)}",
        "",
        "| Result | Severity | Check | Detail | Recommendation |",
        "|---|---|---|---|---|",
    ]
    for f in _sorted(result.findings):
        severity = "" if f.passed else f.severity
        recommendation = "" if f.passed else f.recommendation
        lines.append(f"| {_status(f)} | {severity} | {_md(f.title)} | {_md(f.detail)} | {_md(recommendation)} |")
    return "\n".join(lines) + "\n"


FORMATS = {"text": to_text, "json": to_json, "markdown": to_markdown}
