"""Tests for terminal table, JSON, and OASIS SARIF 2.1.0 output formatters."""

from __future__ import annotations

import json
from pathlib import Path

from tfplan_guard.cli import __version__
from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.formatters import SARIF_SCHEMA, render_json, render_sarif, render_table
from tfplan_guard.plan import load_plan_text

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _violating_report(plan_source: str = "tests/fixtures/violating.json"):
    plan = load_plan_text(
        (FIXTURES_DIR / "violating.json").read_text(encoding="utf-8"),
        source=plan_source,
    )
    return evaluate_plan(plan, load_bundled_rules(), fail_on="high", plan_source=plan_source)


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
    assert data["summary"]["resources_evaluated"] == 15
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


def test_kinesis_rule_renders_as_high_severity_in_table_json_and_sarif() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "rules" / "tfpg_kinesis_001_violating.json").read_text(encoding="utf-8"),
        source="tests/fixtures/rules/tfpg_kinesis_001_violating.json",
    )
    report = evaluate_plan(plan, load_bundled_rules())
    assert not report.passed
    assert {f.rule_id for f in report.findings} == {"TFPG-KINESIS-001"}

    table = render_table(report)
    assert "TFPG-KINESIS-001  HIGH" in table
    assert "FAIL:" in table

    data = json.loads(render_json(report, version=__version__))
    assert data["passed"] is False
    assert data["summary"]["by_severity"]["high"] == len(report.findings)
    assert {item["rule_id"] for item in data["results"]} == {"TFPG-KINESIS-001"}

    sarif = json.loads(render_sarif(report, version=__version__))
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    kinesis_rule = next(r for r in rules if r["id"] == "TFPG-KINESIS-001")
    assert kinesis_rule["defaultConfiguration"]["level"] == "error"
    assert kinesis_rule["properties"]["security-severity"] == "7.5"
    assert kinesis_rule["properties"]["resource_types"] == ["aws_kinesis_stream"]
    results = sarif["runs"][0]["results"]
    assert len(results) == len(report.findings)
    for res in results:
        assert res["ruleId"] == "TFPG-KINESIS-001"
        assert rules[res["ruleIndex"]]["id"] == "TFPG-KINESIS-001"
        assert res["level"] == "error"
        assert res["properties"]["severity"] == "high"
