"""TFPG-S3-001 across plan addressing shapes, actions, and output formats.

The fixtures/s3 plans mirror `tofu show -json` (format 1.2): `resource_changes` and
`planned_values` address resource *instances* (module instance keys included), while
`configuration` addresses resources by their configuration address (keys omitted).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from tfplan_guard.cli import main
from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.formatters import render_json, render_sarif, render_table
from tfplan_guard.models import EvaluationReport
from tfplan_guard.plan import parse_plan_dict

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "s3"
PAB_TYPE = "aws_s3_bucket_public_access_block"
SSE_TYPE = "aws_s3_bucket_server_side_encryption_configuration"
ACL_TYPE = "aws_s3_bucket_acl"
PUBLIC_ACCESS_ON = {
    "block_public_acls": True,
    "block_public_policy": True,
    "ignore_public_acls": True,
    "restrict_public_buckets": True,
}
KMS_RULE = [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]
S3_001_REMEDIATION = (
    "Attach an aws_s3_bucket_public_access_block resource for this bucket with "
    "block_public_acls = true, block_public_policy = true, ignore_public_acls = true, and "
    "restrict_public_buckets = true."
)

ADDRESSING_SHAPES = [
    pytest.param("aws_s3_bucket.logs", "aws_s3_bucket_public_access_block.logs", "", id="root"),
    pytest.param(
        'aws_s3_bucket.logs["eu"]',
        'aws_s3_bucket_public_access_block.logs["eu"]',
        "",
        id="root-resource-for-each",
    ),
    pytest.param(
        "module.s3.aws_s3_bucket.logs",
        "module.s3.aws_s3_bucket_public_access_block.logs",
        "module.s3.",
        id="module",
    ),
    pytest.param(
        'module.s3["eu"].aws_s3_bucket.logs',
        'module.s3["eu"].aws_s3_bucket_public_access_block.logs',
        "module.s3.",
        id="module-for-each",
    ),
    pytest.param(
        "module.s3[0].aws_s3_bucket.logs",
        "module.s3[0].aws_s3_bucket_public_access_block.logs",
        "module.s3.",
        id="module-count",
    ),
    pytest.param(
        'module.env["prod"].module.app["eu.central-1"].aws_s3_bucket.logs',
        'module.env["prod"].module.app["eu.central-1"].aws_s3_bucket_public_access_block.logs',
        "module.env.module.app.",
        id="nested-for-each-with-dotted-key",
    ),
]


def _fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _evaluate(plan: dict[str, Any]) -> EvaluationReport:
    return evaluate_plan(parse_plan_dict(plan), load_bundled_rules())


def _name(address: str) -> str:
    return re.sub(r"\[[^\]]*\]$", "", address).rsplit(".", 1)[-1]


def _change(
    address: str,
    resource_type: str,
    actions: list[str],
    *,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": resource_type,
        "name": _name(address),
        "change": {"actions": actions, "before": before, "after": after},
    }


def _state(address: str, resource_type: str, values: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": resource_type,
        "name": _name(address),
        "values": values,
    }


def _single_change_plan(resource_type: str, after: dict[str, Any]) -> dict[str, Any]:
    """Plan JSON containing exactly one resource being created."""
    return {
        "format_version": "1.2",
        "resource_changes": [
            _change(f"{resource_type}.logs", resource_type, ["create"], after=after)
        ],
    }


def _configuration(module_prefix: str, resources: list[dict[str, Any]]) -> dict[str, Any]:
    """Nest resources under module_calls the way plan JSON does, without instance keys."""
    module: dict[str, Any] = {"resources": resources}
    for name in reversed(module_prefix.removeprefix("module.").removesuffix(".").split(".module.")):
        if name:
            module = {"module_calls": {name: {"module": module}}}
    return {"root_module": module}


def _bucket_with_companions(bucket: str, block: str, module_prefix: str) -> dict[str, Any]:
    """Bucket, public access block, and encryption created together in one plan."""
    # Configuration addresses and references are module-relative, as in real plan JSON.
    linked = {
        "expressions": {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}}
    }
    return {
        "format_version": "1.2",
        "resource_changes": [
            _change(bucket, "aws_s3_bucket", ["create"], after={"bucket": "example-logs"}),
            _change(block, PAB_TYPE, ["create"], after={"bucket": None, **PUBLIC_ACCESS_ON}),
            _change(
                block.replace(PAB_TYPE, SSE_TYPE),
                SSE_TYPE,
                ["create"],
                after={"bucket": None, "rule": KMS_RULE},
            ),
        ],
        "configuration": _configuration(
            module_prefix,
            [{"address": f"{PAB_TYPE}.logs", **linked}, {"address": f"{SSE_TYPE}.logs", **linked}],
        ),
    }


def test_hardened_bucket_module_instances_are_clean() -> None:
    """Each block's bucket is unknown until apply, so only config references link it."""
    report = _evaluate(_fixture("hardened_module_for_each.json"))

    assert report.findings == []
    assert report.resources_evaluated == 8
    assert report.passed


@pytest.mark.parametrize(("bucket", "block", "module_prefix"), ADDRESSING_SHAPES)
def test_companions_link_to_their_bucket_in_every_addressing_shape(
    bucket: str, block: str, module_prefix: str
) -> None:
    report = _evaluate(_bucket_with_companions(bucket, block, module_prefix))

    assert report.findings == [], f"Companions of {bucket} were not linked: {report.findings}"
    assert report.resources_evaluated == 3


def test_block_lookup_is_scoped_to_its_own_module_instance() -> None:
    """A hardened sibling instance must not vouch for a bucket whose own block is disabled."""
    module_prefix = "module.buckets."
    linked = {
        "expressions": {"bucket": {"references": ["aws_s3_bucket.this.id", "aws_s3_bucket.this"]}}
    }
    disabled = {**PUBLIC_ACCESS_ON, "restrict_public_buckets": False}

    def instance(key: str, *, block: dict[str, Any], encrypted: bool) -> dict[str, Any]:
        bucket_values = {"bucket": f"{key}-logs", "id": f"{key}-logs"}
        resources = [
            _state(f'module.buckets["{key}"].aws_s3_bucket.this', "aws_s3_bucket", bucket_values),
            _state(
                f'module.buckets["{key}"].{PAB_TYPE}.this', PAB_TYPE, {**bucket_values, **block}
            ),
        ]
        if encrypted:
            resources.append(
                _state(
                    f'module.buckets["{key}"].{SSE_TYPE}.this',
                    SSE_TYPE,
                    {**bucket_values, "rule": KMS_RULE},
                )
            )
        return {"address": f'module.buckets["{key}"]', "resources": resources}

    report = _evaluate(
        {
            "format_version": "1.2",
            # Only the "alpha" bucket changes; both instances' companions are unchanged.
            "resource_changes": [
                _change(
                    'module.buckets["alpha"].aws_s3_bucket.this',
                    "aws_s3_bucket",
                    ["update"],
                    before={"bucket": "alpha-logs", "id": "alpha-logs", "tags": {"v": "1"}},
                    after={"bucket": "alpha-logs", "id": "alpha-logs", "tags": {"v": "2"}},
                )
            ],
            "planned_values": {
                "root_module": {
                    "child_modules": [
                        instance("alpha", block=disabled, encrypted=False),
                        instance("beta", block=PUBLIC_ACCESS_ON, encrypted=True),
                    ]
                }
            },
            "configuration": _configuration(
                module_prefix,
                [
                    {"address": f"{PAB_TYPE}.this", **linked},
                    {"address": f"{SSE_TYPE}.this", **linked},
                ],
            ),
        }
    )

    assert [(f.rule_id, f.resource_address) for f in report.findings] == [
        ("TFPG-S3-001", 'module.buckets["alpha"].aws_s3_bucket.this'),
        ("TFPG-S3-004", 'module.buckets["alpha"].aws_s3_bucket.this'),
    ]
    assert all(f.change_status == "persisting" for f in report.findings)
    assert report.findings[0].message == (
        "Associated public access block "
        'module.buckets["alpha"].aws_s3_bucket_public_access_block.this is incomplete '
        "(disabled/unset: restrict_public_buckets)."
    )


def test_disabled_public_access_block_fixture_reports_exact_attribute() -> None:
    report = _evaluate(_fixture("disabled_public_access_block.json"))

    assert not report.passed
    assert report.resources_evaluated == 3
    assert [
        (f.rule_id, f.resource_address, f.attribute_path, f.change_status, f.actions)
        for f in report.findings
    ] == [
        (
            "TFPG-S3-001",
            "aws_s3_bucket_public_access_block.logs",
            "restrict_public_buckets",
            "created",
            ("create",),
        )
    ]
    assert report.findings[0].message == (
        "S3 public access block does not enable all protections "
        "(disabled/unset: restrict_public_buckets)."
    )
    # The bucket defers to its block instead of reporting the same defect twice.
    assert all(f.resource_type == PAB_TYPE for f in report.findings)


@pytest.mark.parametrize("field", sorted(PUBLIC_ACCESS_ON))
@pytest.mark.parametrize("state", ["false", "null", "absent"])
def test_every_disabled_protection_is_reported(field: str, state: str) -> None:
    after: dict[str, Any] = {"bucket": "example-logs", **PUBLIC_ACCESS_ON, field: False}
    if state == "null":
        after[field] = None
    elif state == "absent":
        del after[field]

    report = _evaluate(_single_change_plan(PAB_TYPE, after))

    assert [(f.rule_id, f.attribute_path) for f in report.findings] == [("TFPG-S3-001", field)]


def test_all_four_protections_disabled_lists_each_in_order() -> None:
    after = {"bucket": "example-logs", **{field: False for field in PUBLIC_ACCESS_ON}}

    [finding] = _evaluate(_single_change_plan(PAB_TYPE, after)).findings

    assert finding.attribute_path == "block_public_acls"
    assert finding.message == (
        "S3 public access block does not enable all protections (disabled/unset: "
        "block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets)."
    )


def test_destroy_and_noop_changes_never_fire() -> None:
    """Every resource here is non-compliant, but none is created, updated, or replaced."""
    report = _evaluate(_fixture("destroy_noop.json"))

    assert report.findings == []
    assert report.resources_evaluated == 0
    assert report.passed


def test_destroy_and_noop_resources_fire_once_they_become_updates() -> None:
    """Negative control: the clean result above comes from the actions, not compliant values."""
    plan = _fixture("destroy_noop.json")
    for change in plan["resource_changes"]:
        if change["address"] in ("aws_s3_bucket.untouched", "aws_s3_bucket_acl.untouched"):
            change["change"]["actions"] = ["update"]

    report = _evaluate(plan)

    assert report.resources_evaluated == 2
    # Findings sort by resource address, then rule ID.
    assert [
        (f.rule_id, f.resource_address, f.attribute_path, f.change_status, f.actions)
        for f in report.findings
    ] == [
        (
            "TFPG-S3-001",
            "aws_s3_bucket.untouched",
            "public_access_block",
            "persisting",
            ("update",),
        ),
        (
            "TFPG-S3-004",
            "aws_s3_bucket.untouched",
            "server_side_encryption_configuration",
            "persisting",
            ("update",),
        ),
        ("TFPG-S3-002", "aws_s3_bucket_acl.untouched", "acl", "persisting", ("update",)),
    ]
    assert report.findings[0].message == (
        "Associated public access block aws_s3_bucket_public_access_block.untouched is incomplete "
        "(disabled/unset: restrict_public_buckets)."
    )
    assert report.findings[2].message == "S3 bucket uses public canned ACL 'public-read'."


@pytest.mark.parametrize("acl", ["public-read", "public-read-write", "authenticated-read"])
def test_public_canned_acls_fire(acl: str) -> None:
    after = {"bucket": "example-logs", "acl": acl}

    [finding] = _evaluate(_single_change_plan(ACL_TYPE, after)).findings

    assert finding.rule_id == "TFPG-S3-002"
    assert finding.attribute_path == "acl"
    assert finding.message == f"S3 bucket uses public canned ACL {acl!r}."


@pytest.mark.parametrize("acl", ["private", "aws-exec-read", "log-delivery-write"])
def test_non_public_canned_acls_pass(acl: str) -> None:
    after = {"bucket": "example-logs", "acl": acl}

    assert _evaluate(_single_change_plan(ACL_TYPE, after)).findings == []


def test_sarif_renders_s3_001_rule_and_result() -> None:
    report = _evaluate(_fixture("disabled_public_access_block.json"))
    run = json.loads(render_sarif(report, version="0.1.0"))["runs"][0]

    rules = run["tool"]["driver"]["rules"]
    rule = next(r for r in rules if r["id"] == "TFPG-S3-001")
    assert rule["name"] == "S3PublicAccessBlock"
    assert rule["shortDescription"]["text"] == "S3 bucket missing public access block"
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["properties"]["security-severity"] == "7.5"
    assert rule["properties"]["resource_types"] == ["aws_s3_bucket", PAB_TYPE]
    assert rule["help"]["text"] == f"Remediation: {S3_001_REMEDIATION}"

    [result] = run["results"]
    assert rules[result["ruleIndex"]]["id"] == "TFPG-S3-001"
    assert result["level"] == "error"
    assert result["message"]["text"] == (
        "aws_s3_bucket_public_access_block.logs (restrict_public_buckets): S3 public access block "
        "does not enable all protections (disabled/unset: restrict_public_buckets). "
        f"Remediation: {S3_001_REMEDIATION}"
    )
    assert result["locations"][0] == {
        "physicalLocation": {"artifactLocation": {"uri": "terraform-plan.json"}},
        "logicalLocations": [
            {
                "name": "aws_s3_bucket_public_access_block.logs",
                "fullyQualifiedName": (
                    "aws_s3_bucket_public_access_block.logs.restrict_public_buckets"
                ),
                "kind": "resource",
            }
        ],
    }
    assert result["partialFingerprints"] == {
        "primaryLocationLineHash": hashlib.sha256(
            b"TFPG-S3-001:aws_s3_bucket_public_access_block.logs:restrict_public_buckets"
        ).hexdigest()[:32]
    }
    assert result["properties"] == {
        "severity": "high",
        "resource_address": "aws_s3_bucket_public_access_block.logs",
        "resource_type": PAB_TYPE,
        "attribute_path": "restrict_public_buckets",
        "remediation": S3_001_REMEDIATION,
        "actions": ["create"],
        "change_status": "created",
    }


def test_table_renders_s3_001_finding() -> None:
    report = _evaluate(_fixture("disabled_public_access_block.json"))

    assert render_table(report) == (
        "RULE         SEVERITY  RESOURCE                                ATTRIBUTE                "
        "REMEDIATION\n"
        "-----------  --------  --------------------------------------  -----------------------  "
        "--------------------------------------------------------\n"
        "TFPG-S3-001  HIGH      aws_s3_bucket_public_access_block.logs  restrict_public_buckets  "
        "Attach an aws_s3_bucket_public_access_block resource for\n"
        "                                                                                        "
        "this bucket with block_public_acls = true,\n"
        "                                                                                        "
        "block_public_policy = true, ignore_public_acls = true,\n"
        "                                                                                        "
        "and restrict_public_buckets = true.\n"
        "\n"
        "FAIL: 1 violation(s) across 1 resource(s) [high=1] "
        "(evaluated=3, ignored=0, fail-on=low).\n"
    )


def test_json_renders_s3_001_finding() -> None:
    report = _evaluate(_fixture("disabled_public_access_block.json"))

    data = json.loads(render_json(report, version="0.1.0"))

    assert data["passed"] is False
    assert data["summary"] == {
        "resources_evaluated": 3,
        "violations": 1,
        "failing_violations": 1,
        "ignored": 0,
        "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0},
    }
    assert data["results"] == [
        {
            "rule_id": "TFPG-S3-001",
            "title": "S3 bucket missing public access block",
            "severity": "high",
            "resource_address": "aws_s3_bucket_public_access_block.logs",
            "resource_type": PAB_TYPE,
            "attribute_path": "restrict_public_buckets",
            "actions": ["create"],
            "change_status": "created",
            "message": (
                "S3 public access block does not enable all protections "
                "(disabled/unset: restrict_public_buckets)."
            ),
            "remediation": S3_001_REMEDIATION,
        }
    ]


@pytest.mark.parametrize(
    ("fixture", "expected_exit_code"),
    [
        ("hardened_module_for_each.json", 0),
        ("destroy_noop.json", 0),
        ("disabled_public_access_block.json", 1),
    ],
)
def test_cli_exit_codes_for_s3_plans(fixture: str, expected_exit_code: int) -> None:
    out, err = io.StringIO(), io.StringIO()

    exit_code = main([str(FIXTURES_DIR / fixture)], stdout=out, stderr=err)

    assert exit_code == expected_exit_code
    assert err.getvalue() == ""
    assert out.getvalue().startswith("PASS:" if expected_exit_code == 0 else "RULE")
