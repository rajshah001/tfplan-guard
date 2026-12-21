"""Output formatters for terminal table, Markdown, JSON, and OASIS SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import html
import json
import re
import textwrap
from pathlib import Path, PurePosixPath
from typing import Any

from tfplan_guard.models import (
    SARIF_LEVEL,
    SARIF_SECURITY_SEVERITY,
    SEVERITIES,
    EvaluationReport,
    Finding,
    Rule,
)

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/rajshah001/tfplan-guard"


def _safe_artifact_uri(plan_source: str) -> str:
    """Return a GitHub Code Scanning-safe relative POSIX URI for artifactLocation.uri."""
    if not plan_source or plan_source in ("-", "<stdin>", "<plan>"):
        return "terraform-plan.json"
    p = Path(plan_source)
    if p.is_absolute():
        return p.name or "terraform-plan.json"
    posix = PurePosixPath(*p.parts)
    if any(part == ".." for part in posix.parts):
        return p.name or "terraform-plan.json"
    return posix.as_posix().lstrip("./") or "terraform-plan.json"


def _fingerprint(finding: Finding) -> str:
    payload = f"{finding.rule_id}:{finding.resource_address}:{finding.attribute_path}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in reversed(SEVERITIES)}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def render_table(report: EvaluationReport) -> str:
    """Render findings as a clean, deterministic terminal table."""
    lines: list[str] = []
    if not report.findings:
        suffix = f", {len(report.ignored_findings)} ignored" if report.ignored_findings else ""
        lines.append(
            f"PASS: No policy violations found "
            f"({report.resources_evaluated} resource(s) evaluated{suffix})."
        )
        return "\n".join(lines) + "\n"

    headers = ("RULE", "SEVERITY", "RESOURCE", "ATTRIBUTE", "REMEDIATION")
    rows: list[tuple[str, str, str, str, str]] = [
        (
            f.rule_id,
            f.severity.upper(),
            f.resource_address,
            f.attribute_path,
            f.remediation,
        )
        for f in report.findings
    ]

    max_rem_width = 56
    col_widths = [
        max(len(headers[0]), *(len(r[0]) for r in rows)),
        max(len(headers[1]), *(len(r[1]) for r in rows)),
        max(len(headers[2]), *(len(r[2]) for r in rows)),
        max(len(headers[3]), *(len(r[3]) for r in rows)),
        min(max_rem_width, max(len(headers[4]), *(len(r[4]) for r in rows))),
    ]

    def _fmt_row(cols: tuple[str, str, str, str, str]) -> str:
        return "  ".join(val.ljust(col_widths[i]) for i, val in enumerate(cols)).rstrip()

    lines.append(_fmt_row(headers))
    lines.append("  ".join("-" * w for w in col_widths))

    for rule_id, sev, res_addr, attr, rem in rows:
        wrapped = textwrap.wrap(rem, width=col_widths[4]) or [""]
        lines.append(_fmt_row((rule_id, sev, res_addr, attr, wrapped[0])))
        for cont in wrapped[1:]:
            lines.append(_fmt_row(("", "", "", "", cont)))

    counts = _severity_counts(report.findings)
    breakdown = ", ".join(f"{k}={v}" for k, v in counts.items() if v > 0)
    status = "PASS" if report.passed else "FAIL"
    unique_resources = len({f.resource_address for f in report.findings})
    lines.append("")
    lines.append(
        f"{status}: {len(report.findings)} violation(s) across {unique_resources} resource(s) "
        f"[{breakdown}] (evaluated={report.resources_evaluated}, "
        f"ignored={len(report.ignored_findings)}, fail-on={report.fail_on})."
    )
    return "\n".join(lines) + "\n"


_MARKDOWN_HEADERS = ("Rule ID", "Severity", "Resource Address", "Action", "Message")
# Inline markup openers in a GitHub Flavored Markdown table cell: backslashes (which
# would otherwise escape the next character), code spans (`), emphasis (*), and
# strikethrough (~). "[" is escaped so links and images can never open; "|" is
# escaped separately because it delimits cells.
_MARKDOWN_SPECIALS_RE = re.compile(r"[\\`*~\[]")
_UNDERSCORE_RUN_RE = re.compile(r"_+")


def _escape_underscores(text: str) -> str:
    """Escape the underscore runs that can open or close emphasis in CommonMark.

    A run flanked by alphanumerics on both sides (as in aws_s3_bucket) is intraword,
    can do neither, and stays readable. Every other run is escaped as a whole because
    escaping only part of a run (e.g. only the outer underscores of "___a___") itself
    yields a strong-emphasis pair.
    """
    pieces: list[str] = []
    cursor = 0
    for match in _UNDERSCORE_RUN_RE.finditer(text):
        before = text[match.start() - 1] if match.start() else ""
        after = text[match.end()] if match.end() < len(text) else ""
        if before.isalnum() and after.isalnum():
            continue
        pieces.append(text[cursor : match.start()])
        pieces.append(r"\_" * len(match.group()))
        cursor = match.end()
    pieces.append(text[cursor:])
    return "".join(pieces)


def _markdown_cell(value: object) -> str:
    """Flatten and escape one value for safe use inside a Markdown table cell."""
    # Whitespace runs (including every line-break character) become a single space so a
    # value cannot end its row or start a new block; HTML escaping neutralizes raw HTML
    # and autolinks while keeping any literal "&...;" entity in the value exact.
    text = html.escape(" ".join(str(value).split()), quote=False)
    text = _MARKDOWN_SPECIALS_RE.sub(lambda m: "\\" + m.group(), text)
    text = text.replace("|", r"\|")
    return _escape_underscores(text)


def render_markdown(report: EvaluationReport) -> str:
    """Render findings as GitHub Flavored Markdown for a job summary or PR comment.

    The document is an H2 title, one PASS/FAIL line with per-severity counts, the
    findings table, and a single "No blocked changes" line whenever the plan passes.
    Every cell is escaped by _markdown_cell, so plan-controlled values (resource
    addresses, actions, messages) are always rendered as plain text inside their cell.
    """
    passed = report.passed
    counts = _severity_counts(report.findings)
    breakdown = ", ".join(f"{severity}={count}" for severity, count in counts.items())
    status_line = (
        f"**{'PASS' if passed else 'FAIL'}**: {len(report.findings)} finding(s) "
        f"[{breakdown}] (evaluated={report.resources_evaluated}, "
        f"ignored={len(report.ignored_findings)}, fail-on={report.fail_on})."
    )

    sections = ["## tfplan-guard", status_line]
    if passed:
        sections.append("No blocked changes.")
    if report.findings:
        rows = [
            "| " + " | ".join(_MARKDOWN_HEADERS) + " |",
            "| " + " | ".join("---" for _ in _MARKDOWN_HEADERS) + " |",
        ]
        for f in report.findings:
            cells = (f.rule_id, f.severity, f.resource_address, ", ".join(f.actions), f.message)
            rows.append("| " + " | ".join(_markdown_cell(cell) for cell in cells) + " |")
        sections.append("\n".join(rows))
    return "\n\n".join(sections) + "\n"


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    data: dict[str, Any] = {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "resource_address": finding.resource_address,
        "resource_type": finding.resource_type,
        "attribute_path": finding.attribute_path,
        "actions": list(finding.actions),
        "change_status": finding.change_status,
        "message": finding.message,
        "remediation": finding.remediation,
    }
    if finding.ignored_by is not None:
        data["ignored_by"] = {
            "owner": finding.ignored_by.owner,
            "expires": finding.ignored_by.expires.isoformat(),
            "reason": finding.ignored_by.reason,
            "source": finding.ignored_by.source,
        }
    return data


def render_json(report: EvaluationReport, *, version: str) -> str:
    """Render findings as structured, deterministic JSON."""
    payload = {
        "tool": "tfplan-guard",
        "version": version,
        "fail_on": report.fail_on,
        "passed": report.passed,
        "summary": {
            "resources_evaluated": report.resources_evaluated,
            "violations": len(report.findings),
            "failing_violations": len(report.failing_findings),
            "ignored": len(report.ignored_findings),
            "by_severity": _severity_counts(report.findings),
        },
        "results": [_finding_to_dict(f) for f in report.findings],
        "ignored_results": [_finding_to_dict(f) for f in report.ignored_findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def _rule_to_sarif(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {
            "text": (
                f"{rule.title}. Applies to {', '.join(rule.resource_types)} "
                f"(attribute: {rule.attribute_path})."
            )
        },
        "help": {
            "text": f"Remediation: {rule.remediation}",
            "markdown": f"**Remediation:** {rule.remediation}",
        },
        "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
        "properties": {
            "tags": ["security", "terraform", "opentofu", "aws"],
            "precision": "high",
            "security-severity": SARIF_SECURITY_SEVERITY[rule.severity],
            "resource_types": list(rule.resource_types),
            "attribute_path": rule.attribute_path,
        },
    }


def render_sarif(report: EvaluationReport, *, version: str) -> str:
    """Render findings as OASIS SARIF 2.1.0 compatible with GitHub Code Scanning."""
    rule_index_by_id: dict[str, int] = {}
    sarif_rules: list[dict[str, Any]] = []
    for idx, rule in enumerate(report.rules_catalog):
        rule_index_by_id[rule.id] = idx
        sarif_rules.append(_rule_to_sarif(rule))

    artifact_uri = _safe_artifact_uri(report.plan_source)
    sarif_results: list[dict[str, Any]] = []
    for finding in report.findings:
        result_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {
                "text": (
                    f"{finding.resource_address} ({finding.attribute_path}): "
                    f"{finding.message} Remediation: {finding.remediation}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri,
                        }
                    },
                    "logicalLocations": [
                        {
                            "name": finding.resource_address,
                            "fullyQualifiedName": (
                                f"{finding.resource_address}.{finding.attribute_path}"
                            ),
                            "kind": "resource",
                        }
                    ],
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(finding),
            },
            "properties": {
                "severity": finding.severity,
                "resource_address": finding.resource_address,
                "resource_type": finding.resource_type,
                "attribute_path": finding.attribute_path,
                "remediation": finding.remediation,
                "actions": list(finding.actions),
                "change_status": finding.change_status,
            },
        }
        if finding.rule_id in rule_index_by_id:
            result_entry["ruleIndex"] = rule_index_by_id[finding.rule_id]
        sarif_results.append(result_entry)

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tfplan-guard",
                        "version": version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"
