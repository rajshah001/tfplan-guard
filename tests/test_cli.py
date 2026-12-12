"""CLI exit code, stdin piping, output file, and workflow security invariant tests."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

from tfplan_guard._yaml import safe_load
from tfplan_guard.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).parent / "fixtures"
FIXED_TODAY = date(2026, 12, 12)


class _FakeTtyStdin(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_cli_exit_codes_compliant_and_violating() -> None:
    out_clean = io.StringIO()
    err_clean = io.StringIO()
    rc_clean = main([str(FIXTURES_DIR / "compliant.json")], stdout=out_clean, stderr=err_clean)
    assert rc_clean == 0
    assert err_clean.getvalue() == ""
    assert "PASS:" in out_clean.getvalue()

    out_bad = io.StringIO()
    err_bad = io.StringIO()
    rc_bad = main(
        [str(FIXTURES_DIR / "violating.json"), "--format", "sarif"],
        stdout=out_bad,
        stderr=err_bad,
    )
    assert rc_bad == 1
    assert err_bad.getvalue() == ""
    sarif = json.loads(out_bad.getvalue())
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 17


def test_cli_fail_on_threshold_allows_lower_severity_to_pass() -> None:
    out = io.StringIO()
    err = io.StringIO()
    # CloudTrail rule is medium by default -> should pass under --fail-on high
    rc = main(
        [str(FIXTURES_DIR / "rules" / "tfpg_ct_001_violating.json"), "--fail-on", "high"],
        stdout=out,
        stderr=err,
    )
    assert rc == 0
    assert "TFPG-CT-001" in out.getvalue()
    assert "PASS:" in out.getvalue()


def test_cli_reads_from_stdin_explicit_dash_and_piped_default() -> None:
    raw = (FIXTURES_DIR / "rules" / "tfpg_ebs_001_violating.json").read_text(encoding="utf-8")

    out1 = io.StringIO()
    rc1 = main(["-", "--format", "json"], stdin=io.StringIO(raw), stdout=out1, stderr=io.StringIO())
    assert rc1 == 1
    assert json.loads(out1.getvalue())["results"][0]["rule_id"] == "TFPG-EBS-001"

    # Implicit stdin when no positional plan path is provided and stdin is piped (non-TTY)
    out2 = io.StringIO()
    rc2 = main(["--format", "json"], stdin=io.StringIO(raw), stdout=out2, stderr=io.StringIO())
    assert rc2 == 1
    assert json.loads(out2.getvalue())["results"][0]["rule_id"] == "TFPG-EBS-001"


def test_cli_usage_and_parse_errors_return_exit_code_2(tmp_path: Path) -> None:
    # Missing plan with TTY stdin
    err_tty = io.StringIO()
    assert main([], stdin=_FakeTtyStdin(""), stdout=io.StringIO(), stderr=err_tty) == 2
    assert "Missing plan JSON path" in err_tty.getvalue()

    # Non-existent file
    assert main([str(tmp_path / "missing.json")], stdout=io.StringIO(), stderr=io.StringIO()) == 2

    # Invalid JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert main([str(bad_json)], stdout=io.StringIO(), stderr=io.StringIO()) == 2

    # Valid JSON but not a Terraform plan
    non_plan = tmp_path / "non_plan.json"
    non_plan.write_text('{"hello": "world"}', encoding="utf-8")
    assert main([str(non_plan)], stdout=io.StringIO(), stderr=io.StringIO()) == 2

    # Missing owner on --ignore -> exit 2
    err_ignore = io.StringIO()
    rc_ignore = main(
        [
            str(FIXTURES_DIR / "rules" / "tfpg_ct_001_violating.json"),
            "--ignore",
            "aws_cloudtrail.no_validation=TFPG-CT-001,expires=2027-01-01",
        ],
        stdout=io.StringIO(),
        stderr=err_ignore,
        as_of=FIXED_TODAY,
    )
    assert rc_ignore == 2
    assert "owner" in err_ignore.getvalue()

    # Expired --ignore -> exit 2
    err_expired = io.StringIO()
    rc_expired = main(
        [
            str(FIXTURES_DIR / "rules" / "tfpg_ct_001_violating.json"),
            "--ignore",
            "aws_cloudtrail.no_validation=TFPG-CT-001,owner=secops,expires=2026-01-01",
        ],
        stdout=io.StringIO(),
        stderr=err_expired,
        as_of=FIXED_TODAY,
    )
    assert rc_expired == 2
    assert "expired" in err_expired.getvalue()

    # Invalid CLI flag -> argparse exit 2
    assert main(["--definitely-not-a-flag"], stdout=io.StringIO(), stderr=io.StringIO()) == 2


def test_cli_output_flag_and_list_rules(tmp_path: Path) -> None:
    out_file = tmp_path / "report.sarif"
    rc = main(
        [
            str(FIXTURES_DIR / "violating.json"),
            "--format",
            "sarif",
            "--output",
            str(out_file),
        ],
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert rc == 1
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    list_out = io.StringIO()
    assert main(["--list-rules"], stdout=list_out, stderr=io.StringIO()) == 0
    assert "TFPG-S3-001" in list_out.getvalue()
    assert "TFPG-CT-001" in list_out.getvalue()


def test_python_module_subprocess_invocation() -> None:
    proc_bad = subprocess.run(
        [
            sys.executable,
            "-m",
            "tfplan_guard",
            str(FIXTURES_DIR / "violating.json"),
            "--format",
            "sarif",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    assert json.loads(proc_bad.stdout)["version"] == "2.1.0"

    proc_ok = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", str(FIXTURES_DIR / "compliant.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0


def test_github_workflows_pin_actions_and_scope_permissions() -> None:
    sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    workflow_files = sorted(workflows_dir.glob("*.yml"))
    assert len(workflow_files) >= 2

    for wf_path in workflow_files:
        doc = safe_load(wf_path.read_text(encoding="utf-8"))
        assert doc["permissions"] == {"contents": "read"}, f"{wf_path.name} top-level permissions"
        for job_name, job in doc["jobs"].items():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    assert sha_pin_re.match(uses), (
                        f"Unpinned action {uses!r} in {wf_path.name}:{job_name}"
                    )

    gate_wf = safe_load((workflows_dir / "tfplan-guard.yml").read_text(encoding="utf-8"))
    assert gate_wf["jobs"]["plan-and-guard"]["permissions"] == {"contents": "read"}
    assert gate_wf["jobs"]["upload-sarif"]["permissions"] == {
        "contents": "read",
        "security-events": "write",
    }
