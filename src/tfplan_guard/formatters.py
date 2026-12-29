"""Output formatters for terminal table, JSON, and OASIS SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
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
            "tags": ["security", "terraform", "opentofu", "aws", *rule.cwe, *rule.cis],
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
