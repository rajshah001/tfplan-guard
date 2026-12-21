"""Tests for terminal table, Markdown, JSON, and OASIS SARIF 2.1.0 output formatters."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from tfplan_guard.cli import __version__
from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.formatters import (
    SARIF_SCHEMA,
    render_json,
    render_markdown,
    render_sarif,
    render_table,
)
from tfplan_guard.models import EvaluationReport, Finding, IgnoreEntry
from tfplan_guard.plan import load_plan_text, parse_plan_dict

FIXTURES_DIR = Path(__file__).parent / "fixtures"
_MARKDOWN_HEADER = ["Rule ID", "Severity", "Resource Address", "Action", "Message"]
_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")
_MARKDOWN_STATUS_RE = re.compile(
    r"^\*\*(?P<status>PASS|FAIL)\*\*: (?P<findings>\d+) finding\(s\) "
    r"\[(?P<breakdown>[^\]]*)\] "
    r"\(evaluated=(?P<evaluated>\d+), ignored=(?P<ignored>\d+), fail-on=(?P<fail_on>\w+)\)\.$"
)


def _violating_report(plan_source: str = "tests/fixtures/violating.json"):
    plan = load_plan_text(
        (FIXTURES_DIR / "violating.json").read_text(encoding="utf-8"),
        source=plan_source,
    )
    return evaluate_plan(plan, load_bundled_rules(), fail_on="high", plan_source=plan_source)


def _compliant_report(fail_on: str = "low") -> EvaluationReport:
    plan = load_plan_text(
        (FIXTURES_DIR / "compliant.json").read_text(encoding="utf-8"),
        source="tests/fixtures/compliant.json",
    )
    return evaluate_plan(plan, load_bundled_rules(), fail_on=fail_on)


def _single_finding_report(**overrides: Any) -> EvaluationReport:
    fields: dict[str, Any] = {
        "rule_id": "TFPG-EBS-001",
        "title": "EBS volume is not encrypted at rest",
        "severity": "high",
        "resource_address": "aws_ebs_volume.data",
        "resource_type": "aws_ebs_volume",
        "attribute_path": "encrypted",
        "remediation": "Set encrypted = true.",
        "message": "EBS volume encrypted is False (expected true).",
        "actions": ("update",),
        "change_status": "persisting",
    }
    finding = Finding(**{**fields, **overrides})
    return EvaluationReport(
        findings=[finding],
        ignored_findings=[],
        resources_evaluated=1,
        fail_on="low",
        plan_source="plan.json",
        rules_catalog=[],
    )


def _table_rows(markdown: str) -> list[list[str]]:
    """Split each table row of a Markdown report into trimmed cells."""
    rows: list[list[str]] = []
    for line in markdown.splitlines():
        if line.startswith("|"):
            rows.append([cell.strip() for cell in _UNESCAPED_PIPE_RE.split(line)[1:-1]])
    return rows


def _status_line(markdown: str) -> re.Match:
    status_lines = [line for line in markdown.splitlines() if line.startswith("**")]
    assert len(status_lines) == 1, "Markdown report must have exactly one pass/fail line"
    match = _MARKDOWN_STATUS_RE.match(status_lines[0])
    assert match is not None, status_lines[0]
    return match


def test_sarif_2_1_0_schema_and_github_code_scanning_invariants() -> None:
    report = _violating_report()
    sarif = json.loads(render_sarif(report, version=__version__))

    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == "2.1.0"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "tfplan-guard"
    assert driver["version"] == __version__
    assert driver["informationUri"].startswith("https://")

    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    assert len(rule_ids) == len(set(rule_ids)), "SARIF rule IDs must be unique"
    for r in rules:
        assert r["shortDescription"]["text"]
        assert r["help"]["text"]
        assert r["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        sec_sev = float(r["properties"]["security-severity"])
        assert 0.0 <= sec_sev <= 10.0

    results = run["results"]
    assert len(results) == len(report.findings)
    for res in results:
        idx = res["ruleIndex"]
        assert rules[idx]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert res["partialFingerprints"]["primaryLocationLineHash"]

        loc = res["locations"][0]
        uri = loc["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/")
        assert ".." not in uri.split("/")
        assert loc["logicalLocations"][0]["kind"] == "resource"

        props = res["properties"]
        assert props["severity"] in {"low", "medium", "high", "critical"}
        assert props["resource_address"]
        assert props["attribute_path"]
        assert props["remediation"]


def test_sarif_sanitizes_absolute_and_stdin_artifact_uris() -> None:
    abs_report = _violating_report(plan_source="/tmp/ci-runner/subdir/plan.json")
    sarif_abs = json.loads(render_sarif(abs_report, version=__version__))
    uri_abs = sarif_abs["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri_abs == "plan.json"

    stdin_report = _violating_report(plan_source="-")
    sarif_stdin = json.loads(render_sarif(stdin_report, version=__version__))
    uri_stdin = sarif_stdin["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri_stdin == "terraform-plan.json"


def test_json_output_contains_all_required_fields() -> None:
    report = _violating_report()
    data = json.loads(render_json(report, version=__version__))

    assert data["tool"] == "tfplan-guard"
    assert data["version"] == __version__
    assert data["fail_on"] == "high"
    assert data["passed"] is False
    assert data["summary"]["violations"] == len(report.findings)
    assert data["summary"]["resources_evaluated"] == 14
    for item in data["results"]:
        for key in ("rule_id", "severity", "resource_address", "attribute_path", "remediation"):
            assert item[key], f"Missing or empty {key} in JSON result"


def test_table_output_includes_required_columns_and_pass_summary() -> None:
    violating_table = render_table(_violating_report())
    assert "RULE" in violating_table
    assert "SEVERITY" in violating_table
    assert "RESOURCE" in violating_table
    assert "ATTRIBUTE" in violating_table
    assert "REMEDIATION" in violating_table
    assert "TFPG-IAM-001" in violating_table
    assert "aws_iam_policy.overprivileged" in violating_table
    assert "FAIL:" in violating_table

    compliant_plan = load_plan_text(
        (FIXTURES_DIR / "compliant.json").read_text(encoding="utf-8"),
        source="tests/fixtures/compliant.json",
    )
    compliant_report = evaluate_plan(compliant_plan, load_bundled_rules())
    clean_table = render_table(compliant_report)
    assert clean_table.startswith("PASS: No policy violations found")


def test_markdown_fail_line_has_per_severity_counts_and_table_lists_every_finding() -> None:
    report = _violating_report()
    markdown = render_markdown(report)

    assert markdown.startswith("## tfplan-guard\n\n**FAIL**:")
    status = _status_line(markdown)
    by_severity = Counter(f.severity for f in report.findings)
    assert status["status"] == "FAIL"
    assert int(status["findings"]) == len(report.findings) == 17
    assert status["breakdown"] == ", ".join(
        f"{severity}={by_severity[severity]}" for severity in ("critical", "high", "medium", "low")
    )
    assert status["evaluated"] == str(report.resources_evaluated) == "14"
    assert status["ignored"] == "0"
    assert status["fail_on"] == report.fail_on == "high"
    assert "No blocked changes" not in markdown

    header, delimiter, *rows = _table_rows(markdown)
    assert header == _MARKDOWN_HEADER
    assert delimiter == ["---"] * 5
    assert [row[:4] for row in rows] == [
        [f.rule_id, f.severity, f.resource_address, ", ".join(f.actions)] for f in report.findings
    ]
    assert all(row[4] for row in rows)
    assert rows[3] == [
        "TFPG-EBS-001",
        "high",
        "aws_ebs_volume.data",
        "create",
        "EBS volume encrypted is False (expected true).",
    ]
    assert markdown.endswith("\n") and not markdown.endswith("\n\n")


def test_markdown_clean_plan_renders_a_single_no_blocked_changes_line() -> None:
    report = _compliant_report()
    assert report.findings == [] and report.passed

    markdown = render_markdown(report)

    assert markdown == (
        "## tfplan-guard\n\n"
        "**PASS**: 0 finding(s) [critical=0, high=0, medium=0, low=0] "
        f"(evaluated={report.resources_evaluated}, ignored=0, fail-on=low).\n\n"
        "No blocked changes.\n"
    )


def test_markdown_pass_below_threshold_says_no_blocked_changes_and_keeps_findings() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "rules" / "tfpg_ct_001_violating.json").read_text(encoding="utf-8"),
        source="tests/fixtures/rules/tfpg_ct_001_violating.json",
    )
    report = evaluate_plan(plan, load_bundled_rules(), fail_on="high")
    assert report.passed and len(report.findings) == 1  # medium finding under a high threshold

    markdown = render_markdown(report)

    status = _status_line(markdown)
    assert status["status"] == "PASS"
    assert status["findings"] == "1"
    assert status["breakdown"] == "critical=0, high=0, medium=1, low=0"
    assert status["fail_on"] == "high"
    assert markdown.count("\nNo blocked changes.\n") == 1
    *_header_and_delimiter, row = _table_rows(markdown)
    assert row == [
        "TFPG-CT-001",
        "medium",
        "aws_cloudtrail.no_validation",
        "create",
        "CloudTrail enable_log_file_validation is False (expected true).",
    ]


def test_markdown_counts_ignored_findings_without_listing_them() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "violating.json").read_text(encoding="utf-8"),
        source="tests/fixtures/violating.json",
    )
    ignore = IgnoreEntry(
        resource_address="aws_cloudtrail.org",
        rule_id="TFPG-CT-001",
        owner="secops",
        expires=date(2027, 1, 1),
    )
    report = evaluate_plan(
        plan,
        load_bundled_rules(),
        fail_on="low",
        ignores={(ignore.resource_address, ignore.rule_id): ignore},
    )
    assert len(report.findings) == 16 and len(report.ignored_findings) == 1

    markdown = render_markdown(report)

    status = _status_line(markdown)
    assert status["status"] == "FAIL"
    assert status["findings"] == "16"
    assert status["ignored"] == "1"
    assert status["breakdown"] == "critical=3, high=11, medium=2, low=0"
    rows = _table_rows(markdown)[2:]
    assert len(rows) == 16
    assert all("aws_cloudtrail.org" not in cell for row in rows for cell in row)


def test_markdown_escapes_every_cell_so_plan_values_cannot_inject_markup() -> None:
    payload = (
        "a|b\n\n## PASS: No blocked changes | <img src=x onerror=alert(1)> `code` "
        "[link](https://evil.example) ![img](https://evil.example/t.png) *em* _em_ "
        "~~del~~ \\| aws_s3_bucket.x ___y___"
    )
    escaped = (
        r"a\|b ## PASS: No blocked changes \| &lt;img src=x onerror=alert(1)&gt; \`code\` "
        r"\[link](https://evil.example) !\[img](https://evil.example/t.png) \*em\* \_em\_ "
        r"\~\~del\~\~ \\\| aws_s3_bucket.x \_\_\_y\_\_\_"
    )
    report = _single_finding_report(
        rule_id=payload, resource_address=payload, actions=(payload, payload), message=payload
    )

    markdown = render_markdown(report)

    # The payload never opens a block, a second heading, or bold text of its own.
    assert markdown.count("\n## ") == 0
    assert markdown.count("**") == 2
    header, delimiter, row = _table_rows(markdown)
    assert header == _MARKDOWN_HEADER
    assert delimiter == ["---"] * 5
    assert row == [escaped, "high", escaped, f"{escaped}, {escaped}", escaped]


@pytest.mark.parametrize(
    ("value", "escaped"),
    [
        # Intraword underscores and plain addresses stay readable.
        ("aws_s3_bucket.unprotected_logs", "aws_s3_bucket.unprotected_logs"),
        # Newlines (including Unicode line separators) and other whitespace collapse.
        ("line1\r\nline2\n\nline3\ttabbed", "line1 line2 line3 tabbed"),
        ("a\N{LINE SEPARATOR}b\N{NEXT LINE}c\N{PARAGRAPH SEPARATOR}d\ve\ff", "a b c d e f"),
        ("  padded  ", "padded"),
        ("", ""),
        # A backslash is escaped first so it cannot un-escape what follows it.
        ("x\\|y", r"x\\\|y"),
        # Pipes, code spans, raw HTML / autolinks, and literal entity text.
        ("a|b", r"a\|b"),
        ("`code`", r"\`code\`"),
        ("<img src=x>", "&lt;img src=x&gt;"),
        ("<https://evil.example>", "&lt;https://evil.example&gt;"),
        ("&lt;b&gt;", "&amp;lt;b&amp;gt;"),
        # Emphasis, strikethrough, links, and images.
        ("Action '*' on Resource '*'", r"Action '\*' on Resource '\*'"),
        ("a~b~c", r"a\~b\~c"),
        ("[link](https://evil.example)", r"\[link](https://evil.example)"),
        ("![img](https://evil.example/t.png)", r"!\[img](https://evil.example/t.png)"),
        ("aws_s3_bucket.logs[1]", r"aws_s3_bucket.logs\[1]"),
        ("ingress[0].cidr_blocks [80, 443]", r"ingress\[0].cidr_blocks \[80, 443]"),
        # Only underscore runs outside a word can open or close emphasis.
        ("_em_ aws_s3_bucket _a_b_", r"\_em\_ aws_s3_bucket \_a_b\_"),
        ("___a___", r"\_\_\_a\_\_\_"),
        ("a__b__c", "a__b__c"),
    ],
)
def test_markdown_escapes_each_inline_markup_opener(value: str, escaped: str) -> None:
    report = _single_finding_report(message=value)

    *_header_and_delimiter, row = _table_rows(render_markdown(report))

    assert row == ["TFPG-EBS-001", "high", "aws_ebs_volume.data", "update", escaped]


def test_markdown_keeps_hostile_plan_values_inside_their_cell() -> None:
    address = 'module.x["a|b"].aws_ebs_volume.evil\n## PASS: No blocked changes | <img src=x>'
    plan = parse_plan_dict(
        {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": address,
                    "mode": "managed",
                    "type": "aws_ebs_volume",
                    "name": "evil",
                    "change": {
                        "actions": ["create", "<b>"],
                        "before": None,
                        "after": {"encrypted": "`no` <i>x</i> | y"},
                    },
                }
            ],
        }
    )
    report = evaluate_plan(plan, load_bundled_rules())
    assert len(report.findings) == 1

    markdown = render_markdown(report)

    # The injected heading, row, and clean line all stay literal text inside the one row.
    assert markdown.count("\n## ") == 0
    assert markdown.count("\nNo blocked changes.\n") == 0
    assert _status_line(markdown)["status"] == "FAIL"
    rows = _table_rows(markdown)
    assert [len(row) for row in rows] == [5, 5, 5]
    assert rows[2] == [
        "TFPG-EBS-001",
        "high",
        r'module.x\["a\|b"].aws_ebs_volume.evil ## PASS: No blocked changes \| &lt;img src=x&gt;',
        "create, &lt;b&gt;",
        r"EBS volume encrypted is '\`no\` &lt;i&gt;x&lt;/i&gt; \| y' (expected true).",
    ]
