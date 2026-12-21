"""CLI exit code, stdin piping, output file, and workflow security invariant tests."""

from __future__ import annotations

import io
import json
import os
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


class _BrokenStdin(io.StringIO):
    def read(self, size: int | None = -1) -> str:
        raise OSError("broken stdin stream")


class _NonUtf8Stdin(io.StringIO):
    def read(self, size: int | None = -1) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff\xfe", 0, 1, "invalid start byte")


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


def test_cli_binary_inputs_and_stdin_errors_exit_2_without_traceback(tmp_path: Path) -> None:
    binary_plan = tmp_path / "tfplan.bin"
    binary_plan.write_bytes(b"PK\x03\x04\xff\xfe\x00\x80not-utf8-json")

    # Binary plan file via main()
    err_plan = io.StringIO()
    rc_plan = main([str(binary_plan)], stdout=io.StringIO(), stderr=err_plan)
    assert rc_plan == 2
    assert err_plan.getvalue().startswith("Error:")
    assert "show -json" in err_plan.getvalue()
    assert "Traceback" not in err_plan.getvalue()

    # Binary plan file via subprocess (verifies no uncaught exception -> exit 2, not 1)
    proc_plan = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", str(binary_plan)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_plan.returncode == 2
    assert proc_plan.stderr.startswith("Error:")
    assert "show -json" in proc_plan.stderr
    assert "Traceback" not in proc_plan.stderr

    # Binary stdin piped via subprocess under both default and strict UTF-8 IO encoding
    strict_env = {**os.environ, "PYTHONIOENCODING": "utf-8:strict"}
    for extra_args in (["-"], []):
        for env in (None, strict_env):
            proc_stdin = subprocess.run(
                [sys.executable, "-m", "tfplan_guard", *extra_args],
                input=b"PK\x03\x04\xff\xfe\x00\x80",
                capture_output=True,
                env=env,
                check=False,
            )
            stderr_text = proc_stdin.stderr.decode("utf-8", errors="replace")
            assert proc_stdin.returncode == 2
            assert stderr_text.startswith("Error:")
            assert "show -json" in stderr_text
            assert "Traceback" not in stderr_text

    # Non-UTF-8 and OSError stdin streams via main()
    err_non_utf8 = io.StringIO()
    assert main(["-"], stdin=_NonUtf8Stdin(), stdout=io.StringIO(), stderr=err_non_utf8) == 2
    assert "show -json" in err_non_utf8.getvalue()

    err_broken = io.StringIO()
    assert main(["-"], stdin=_BrokenStdin(), stdout=io.StringIO(), stderr=err_broken) == 2
    assert "Unable to read plan input from stdin" in err_broken.getvalue()

    # Binary --config file via main() and subprocess
    binary_cfg = tmp_path / "rules.bin"
    binary_cfg.write_bytes(b"\xff\xfe\x00\x80binary-config")

    err_cfg = io.StringIO()
    rc_cfg = main(
        [str(FIXTURES_DIR / "compliant.json"), "--config", str(binary_cfg)],
        stdout=io.StringIO(),
        stderr=err_cfg,
    )
    assert rc_cfg == 2
    assert err_cfg.getvalue().startswith("Error:")
    assert "UTF-8" in err_cfg.getvalue()
    assert "Traceback" not in err_cfg.getvalue()

    proc_cfg = subprocess.run(
        [
            sys.executable,
            "-m",
            "tfplan_guard",
            str(FIXTURES_DIR / "compliant.json"),
            "--config",
            str(binary_cfg),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_cfg.returncode == 2
    assert proc_cfg.stderr.startswith("Error:")
    assert "UTF-8" in proc_cfg.stderr
    assert "Traceback" not in proc_cfg.stderr

    # Config with unhashable YAML mapping key -> exit 2 cleanly
    unhashable_cfg = tmp_path / "unhashable.yaml"
    unhashable_cfg.write_text("a: {[1]: 2}\n", encoding="utf-8")
    proc_yaml = subprocess.run(
        [
            sys.executable,
            "-m",
            "tfplan_guard",
            str(FIXTURES_DIR / "compliant.json"),
            "--config",
            str(unhashable_cfg),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_yaml.returncode == 2
    assert proc_yaml.stderr.startswith("Error:")
    assert "unhashable mapping key" in proc_yaml.stderr
    assert "Traceback" not in proc_yaml.stderr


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


def test_cli_markdown_format_dispatch_and_output_file(tmp_path: Path) -> None:
    out_bad = io.StringIO()
    err_bad = io.StringIO()
    rc_bad = main(
        [str(FIXTURES_DIR / "violating.json"), "--format", "markdown", "--fail-on", "high"],
        stdout=out_bad,
        stderr=err_bad,
    )
    assert rc_bad == 1
    assert err_bad.getvalue() == ""
    assert out_bad.getvalue().startswith("## tfplan-guard\n\n**FAIL**:")
    assert "| Rule ID | Severity | Resource Address | Action | Message |" in out_bad.getvalue()

    # --output writes the summary to a file and leaves stdout empty
    out_file = tmp_path / "summary.md"
    out_empty = io.StringIO()
    rc_file = main(
        [
            str(FIXTURES_DIR / "compliant.json"),
            "--format",
            "markdown",
            "--output",
            str(out_file),
        ],
        stdout=out_empty,
        stderr=io.StringIO(),
    )
    assert rc_file == 0
    assert out_empty.getvalue() == ""
    assert out_file.read_text(encoding="utf-8").endswith("\nNo blocked changes.\n")

    # The summary format does not change the gate: a below-threshold finding still passes.
    out_below = io.StringIO()
    rc_below = main(
        [
            str(FIXTURES_DIR / "rules" / "tfpg_ct_001_violating.json"),
            "--format",
            "markdown",
            "--fail-on",
            "high",
        ],
        stdout=out_below,
        stderr=io.StringIO(),
    )
    assert rc_below == 0
    assert "TFPG-CT-001" in out_below.getvalue()
    assert "No blocked changes" in out_below.getvalue()

    help_proc = subprocess.run(
        [sys.executable, "-m", "tfplan_guard", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "{table,json,sarif,markdown}" in help_proc.stdout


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
