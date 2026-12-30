"""README rule catalog and SARIF example must match the bundled rules and the CLI's real output."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.models import Rule
from tfplan_guard.plan import load_plan_text

REPO_ROOT = Path(__file__).resolve().parent.parent
RULE_FIXTURES_DIR = Path(__file__).parent / "fixtures" / "rules"
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
_CODE_SPANS = re.compile(r"`([^`]+)`")


def _catalog_rows() -> dict[str, list[list[str]]]:
    """Map each rule ID in the Built-in Rule Catalog table to the code spans of its cells."""
    rows: dict[str, list[list[str]]] = {}
    for line in README.splitlines():
        cells = [_CODE_SPANS.findall(cell) for cell in line.split("|")[1:-1]]
        if len(cells) == 5 and len(cells[0]) == 1:
            rows[cells[0][0]] = cells
    return rows


def _fenced_block_after(heading: str, language: str) -> list[str]:
    start = README.index(f"```{language}\n", README.index(heading)) + len(language) + 4
    return README[start : README.index("```\n", start)].splitlines()


@pytest.mark.parametrize("rule", load_bundled_rules(), ids=lambda rule: rule.id)
def test_catalog_row_matches_bundled_rule(rule: Rule) -> None:
    row = _catalog_rows().get(rule.id)
    assert row is not None, f"{rule.id} has no row in the README rule catalog"
    assert row[1] == [rule.severity]
    assert row[2] == list(rule.resource_types)
    assert row[3][0] == rule.attribute_path
    fixture = RULE_FIXTURES_DIR / f"{rule.id.lower().replace('-', '_')}_violating.json"
    plan = load_plan_text(fixture.read_text(encoding="utf-8"))
    findings = evaluate_plan(plan, load_bundled_rules()).findings
    # A block index, as in ingress[0].cidr_blocks, is an instance of the documented path.
    reported = {re.sub(r"\[\d+\]", "", f.attribute_path) for f in findings}
    assert reported <= set(row[3]), "README omits an attribute path this rule reports"


def test_catalog_has_no_row_for_an_unknown_rule() -> None:
    assert set(_catalog_rows()) == {rule.id for rule in load_bundled_rules()}


def test_sarif_excerpt_is_observed_output() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tfplan_guard",
            "tests/fixtures/rules/tfpg_iam_001_violating.json",
            "--format",
            "sarif",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    # The excerpt is this document with untriggered rules and all but the first result dropped.
    document = json.loads(proc.stdout)
    run = document["runs"][0]
    run["results"] = run["results"][:1]
    triggered = {result["ruleId"] for result in run["results"]}
    driver = run["tool"]["driver"]
    driver["rules"] = [rule for rule in driver["rules"] if rule["id"] in triggered]
    excerpt = json.loads("\n".join(_fenced_block_after("### SARIF 2.1.0", "json")))
    assert excerpt == document
