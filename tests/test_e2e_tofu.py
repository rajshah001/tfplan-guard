"""End-to-end OpenTofu test using only the built-in terraform_data resource."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("tofu") is None, reason="tofu is not available on PATH")
def test_e2e_opentofu_terraform_data_plan_piped_to_tfplan_guard(tmp_path: Path) -> None:
    """Run tofu init/plan/show -json on a provider-free config and pipe into tfplan-guard."""
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "terraform_data" "example" {\n  input = "tfplan-guard-e2e"\n}\n',
        encoding="utf-8",
    )

    init_proc = subprocess.run(
        ["tofu", "init", "-backend=false", "-input=false", "-no-color"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert init_proc.returncode == 0, f"tofu init failed:\n{init_proc.stderr}"

    plan_proc = subprocess.run(
        ["tofu", "plan", "-input=false", "-no-color", "-out=tfplan"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_proc.returncode == 0, f"tofu plan failed:\n{plan_proc.stderr}"

    show_proc = subprocess.run(
        ["tofu", "show", "-json", "tfplan"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert show_proc.returncode == 0, f"tofu show -json failed:\n{show_proc.stderr}"

    # Pipe JSON plan directly into tfplan-guard (JSON format)
    guard_json = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", "--format", "json"],
        input=show_proc.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert guard_json.returncode == 0, f"tfplan-guard failed:\n{guard_json.stderr}"
    parsed = json.loads(guard_json.stdout)
    assert parsed["passed"] is True
    assert parsed["summary"]["resources_evaluated"] == 1
    assert parsed["summary"]["violations"] == 0

    # Also verify SARIF output on the real OpenTofu plan
    guard_sarif = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", "--format", "sarif"],
        input=show_proc.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert guard_sarif.returncode == 0, f"tfplan-guard sarif failed:\n{guard_sarif.stderr}"
    sarif = json.loads(guard_sarif.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []

    # Also verify the Markdown summary on the real OpenTofu plan
    guard_markdown = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", "--format", "markdown"],
        input=show_proc.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert guard_markdown.returncode == 0, f"tfplan-guard markdown failed:\n{guard_markdown.stderr}"
    assert guard_markdown.stdout == (
        "## tfplan-guard\n\n"
        "**PASS**: 0 finding(s) [critical=0, high=0, medium=0, low=0] "
        "(evaluated=1, ignored=0, fail-on=low).\n\n"
        "No blocked changes.\n"
    )
