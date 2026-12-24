"""Rule tests covering every bundled rule's violating and compliant fixtures plus edge cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.plan import load_plan_text, parse_plan_dict

FIXTURES_DIR = Path(__file__).parent / "fixtures"
RULE_FIXTURES_DIR = FIXTURES_DIR / "rules"

ALL_RULE_IDS = [r.id for r in load_bundled_rules()]

# TFPG-SG-001 intentionally overlaps TFPG-NET-001: admin ports sit outside the
# default allowed_ports allowlist, so a public SSH/RDP rule fires both rules.
EXPECTED_OVERLAPPING_RULES = {
    "TFPG-NET-001": {"TFPG-SG-001"},
    "TFPG-SG-001": {"TFPG-NET-001"},
}


def _make_plan(resource_changes: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {"format_version": "1.2", "resource_changes": resource_changes, **extra}


def _create_change(address: str, res_type: str, after: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": res_type,
        "name": address.split(".")[-1],
        "change": {"actions": ["create"], "before": None, "after": after},
    }


def _evaluate(plan_dict: dict[str, Any], *, params_override: dict[str, Any] | None = None):
    rules = load_bundled_rules()
    if params_override:
        rules = [
            r.with_overrides(params=params_override[r.id]) if r.id in params_override else r
            for r in rules
        ]
    plan = parse_plan_dict(plan_dict)
    return evaluate_plan(plan, rules)


@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_violating_fixture_fires_expected_rule(rule_id: str) -> None:
    slug = rule_id.lower().replace("-", "_")
    fixture_path = RULE_FIXTURES_DIR / f"{slug}_violating.json"
    assert fixture_path.exists(), f"Missing fixture: {fixture_path}"

    plan = load_plan_text(fixture_path.read_text(encoding="utf-8"), source=str(fixture_path))
    report = evaluate_plan(plan, load_bundled_rules())

    fired_ids = {f.rule_id for f in report.findings}
    expected_ids = {rule_id} | EXPECTED_OVERLAPPING_RULES.get(rule_id, set())
    assert fired_ids == expected_ids, f"Expected {expected_ids}, got {fired_ids}"
    assert not report.passed
    for finding in report.findings:
        assert finding.attribute_path
        assert finding.remediation
        assert finding.resource_address


@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_compliant_fixture_is_clean(rule_id: str) -> None:
    slug = rule_id.lower().replace("-", "_")
    fixture_path = RULE_FIXTURES_DIR / f"{slug}_compliant.json"
    assert fixture_path.exists(), f"Missing fixture: {fixture_path}"

    plan = load_plan_text(fixture_path.read_text(encoding="utf-8"), source=str(fixture_path))
    report = evaluate_plan(plan, load_bundled_rules())

    assert report.findings == [], f"Unexpected findings for {rule_id}: {report.findings}"
    assert report.passed


def test_combined_violating_fixture_covers_every_rule() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "violating.json").read_text(encoding="utf-8"),
        source="tests/fixtures/violating.json",
    )
    report = evaluate_plan(plan, load_bundled_rules())
    fired_ids = {f.rule_id for f in report.findings}
    assert fired_ids == set(ALL_RULE_IDS)
    assert not report.passed


def test_combined_compliant_fixture_has_zero_violations() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "compliant.json").read_text(encoding="utf-8"),
        source="tests/fixtures/compliant.json",
    )
    report = evaluate_plan(plan, load_bundled_rules())
    assert report.findings == []
    assert report.passed


def test_s3_pab_linked_via_configuration_references_when_after_bucket_unknown() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket.logs",
                "aws_s3_bucket",
                {
                    "bucket": "example-ref-logs",
                    "server_side_encryption_configuration": [
                        {
                            "rule": [
                                {
                                    "apply_server_side_encryption_by_default": [
                                        {"sse_algorithm": "AES256"}
                                    ]
                                }
                            ]
                        }
                    ],
                },
            ),
            _create_change(
                "aws_s3_bucket_public_access_block.logs",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": None,
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            ),
        ],
        configuration={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket_public_access_block.logs",
                        "expressions": {
                            "bucket": {
                                "references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]
                            }
                        },
                    }
                ]
            }
        },
    )
    report = _evaluate(plan_dict)
    assert report.findings == []


def test_s3_pab_partial_flags_reports_exact_failing_attribute() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket_public_access_block.partial",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": "example-partial",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": False,
                },
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "TFPG-S3-001"
    assert report.findings[0].attribute_path == "restrict_public_buckets"


def test_s3_acl_all_users_grant_uri_triggers_rule() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket_acl.grant_public",
                "aws_s3_bucket_acl",
                {
                    "bucket": "example-grants",
                    "access_control_policy": [
                        {
                            "grant": [
                                {
                                    "grantee": [
                                        {
                                            "type": "Group",
                                            "uri": "http://acs.amazonaws.com/groups/global/AllUsers",
                                        }
                                    ],
                                    "permission": "READ",
                                }
                            ]
                        }
                    ],
                },
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.rule_id for f in report.findings] == ["TFPG-S3-002"]
    assert report.findings[0].attribute_path == "access_control_policy.grant"


def test_s3_policy_scoped_by_org_id_is_compliant() -> None:
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::example-org/*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example123"}},
                }
            ],
        }
    )
    report = _evaluate(
        _make_plan(
            [_create_change("aws_s3_bucket_policy.org", "aws_s3_bucket_policy", {"policy": policy})]
        )
    )
    assert report.findings == []


def test_security_group_variants_and_port_allowlist_edge_cases() -> None:
    # Port range 80-443 includes non-allowlisted ports 81..442 -> must violate
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_security_group.range_bad",
                "aws_security_group",
                {
                    "ingress": [
                        {
                            "from_port": 80,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ]
                },
            ),
            _create_change(
                "aws_security_group_rule.egress_ok",
                "aws_security_group_rule",
                {
                    "type": "egress",
                    "from_port": 0,
                    "to_port": 0,
                    "protocol": "-1",
                    "cidr_blocks": ["0.0.0.0/0"],
                },
            ),
            _create_change(
                "aws_security_group_rule.ingress_pg",
                "aws_security_group_rule",
                {
                    "type": "ingress",
                    "from_port": 5432,
                    "to_port": 5432,
                    "protocol": "tcp",
                    "ipv6_cidr_blocks": ["::/0"],
                },
            ),
            _create_change(
                "aws_vpc_security_group_ingress_rule.all_proto",
                "aws_vpc_security_group_ingress_rule",
                {
                    "ip_protocol": "-1",
                    "cidr_ipv4": "0.0.0.0/0",
                },
            ),
        ]
    )
    report = _evaluate(plan_dict)
    by_addr = {f.resource_address: f for f in report.findings}
    assert set(by_addr) == {
        "aws_security_group.range_bad",
        "aws_security_group_rule.ingress_pg",
        "aws_vpc_security_group_ingress_rule.all_proto",
    }
    assert by_addr["aws_security_group_rule.ingress_pg"].attribute_path == "ipv6_cidr_blocks"
    assert by_addr["aws_vpc_security_group_ingress_rule.all_proto"].attribute_path == "cidr_ipv4"


def test_security_group_custom_allowed_ports_blocks_port_80() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_security_group.http",
                "aws_security_group",
                {
                    "ingress": [
                        {
                            "from_port": 80,
                            "to_port": 80,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ]
                },
            )
        ]
    )
    assert _evaluate(plan_dict).findings == []
    restricted = _evaluate(plan_dict, params_override={"TFPG-NET-001": {"allowed_ports": [443]}})
    assert [f.rule_id for f in restricted.findings] == ["TFPG-NET-001"]


def test_sg_001_fixture_flags_inline_and_standalone_admin_port_rules() -> None:
    fixture_path = RULE_FIXTURES_DIR / "tfpg_sg_001_violating.json"
    report = _evaluate(json.loads(fixture_path.read_text(encoding="utf-8")))

    findings = {f.resource_address: f for f in report.findings if f.rule_id == "TFPG-SG-001"}
    assert {address: f.attribute_path for address, f in findings.items()} == {
        "aws_security_group.open_ssh": "ingress[0].cidr_blocks",
        "aws_security_group_rule.open_rdp": "cidr_blocks",
    }
    assert all(f.severity == "critical" and f.change_status == "created" for f in findings.values())


@pytest.mark.parametrize(
    "res_type,values,expected_path,expected_message",
    [
        pytest.param(
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 20,
                        "to_port": 25,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    }
                ]
            },
            "ingress[0].cidr_blocks",
            "Security group ingress allows 0.0.0.0/0 on ports 20-25 (tcp), "
            "covering admin port 22 (SSH).",
            id="inline-range-covering-ssh",
        ),
        pytest.param(
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 0,
                        "to_port": 65535,
                        "protocol": "udp",
                        "ipv6_cidr_blocks": ["::/0"],
                    }
                ]
            },
            "ingress[0].ipv6_cidr_blocks",
            "Security group ingress allows ::/0 on ports 0-65535 (udp), "
            "covering admin ports 22 (SSH), 3389 (RDP).",
            id="inline-full-port-range-ipv6",
        ),
        pytest.param(
            "aws_security_group",
            {
                "ingress": [
                    {"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}
                ]
            },
            "ingress[0].cidr_blocks",
            "Security group ingress allows 0.0.0.0/0 on all protocols/ports (-1), "
            "covering admin ports 22 (SSH), 3389 (RDP).",
            id="inline-all-protocols",
        ),
        pytest.param(
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "cidr_blocks": ["10.0.0.0/8"],
                    },
                    {
                        "from_port": 3389,
                        "to_port": 3389,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    },
                ]
            },
            "ingress[1].cidr_blocks",
            "Security group ingress allows 0.0.0.0/0 on port 3389 (tcp), "
            "covering admin port 3389 (RDP).",
            id="inline-second-block-after-private-block",
        ),
        pytest.param(
            "aws_security_group",
            {
                "ingress": [
                    {"from_port": 22, "to_port": 22, "protocol": None, "cidr_blocks": ["0.0.0.0/0"]}
                ]
            },
            "ingress[0].cidr_blocks",
            "Security group ingress allows 0.0.0.0/0 on port 22 (unspecified protocol), "
            "covering admin port 22 (SSH).",
            id="inline-unresolved-protocol",
        ),
        pytest.param(
            # aws_vpc_security_group_ingress_rule passes ip_protocol through as written.
            "aws_vpc_security_group_ingress_rule",
            {"ip_protocol": "6", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"},
            "cidr_ipv4",
            "VPC security group ingress rule allows 0.0.0.0/0 on port 22 (tcp), "
            "covering admin port 22 (SSH).",
            id="vpc-rule-numeric-tcp-protocol",
        ),
        pytest.param(
            "aws_security_group_rule",
            {
                "type": "ingress",
                "from_port": 3389,
                "to_port": 3389,
                "protocol": "udp",
                "ipv6_cidr_blocks": ["::/0"],
            },
            "ipv6_cidr_blocks",
            "Security group ingress rule allows ::/0 on port 3389 (udp), "
            "covering admin port 3389 (RDP).",
            id="standalone-rule-udp-rdp-ipv6",
        ),
        pytest.param(
            "aws_security_group_rule",
            {
                "type": "ingress",
                "from_port": -1,
                "to_port": -1,
                "protocol": "tcp",
                "cidr_blocks": ["0.0.0.0/0"],
            },
            "cidr_blocks",
            "Security group ingress rule allows 0.0.0.0/0 on port -1 (tcp), "
            "covering admin ports 22 (SSH), 3389 (RDP).",
            id="standalone-rule-negative-ports",
        ),
        pytest.param(
            "aws_vpc_security_group_ingress_rule",
            {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"},
            "cidr_ipv4",
            "VPC security group ingress rule allows 0.0.0.0/0 on port 22 (tcp), "
            "covering admin port 22 (SSH).",
            id="vpc-rule-ssh",
        ),
        pytest.param(
            # Ports absent from the plan leave the range unspecified, which fails closed.
            "aws_vpc_security_group_ingress_rule",
            {"ip_protocol": "tcp", "from_port": None, "to_port": None, "cidr_ipv4": "0.0.0.0/0"},
            "cidr_ipv4",
            "VPC security group ingress rule allows 0.0.0.0/0 on "
            "an unspecified port range (tcp), covering admin ports 22 (SSH), 3389 (RDP).",
            id="vpc-rule-omitted-ports",
        ),
        pytest.param(
            "aws_vpc_security_group_ingress_rule",
            {"ip_protocol": "-1", "cidr_ipv6": "::/0"},
            "cidr_ipv6",
            "VPC security group ingress rule allows ::/0 on all protocols/ports (-1), "
            "covering admin ports 22 (SSH), 3389 (RDP).",
            id="vpc-rule-all-protocols-ipv6",
        ),
    ],
)
def test_sg_001_flags_public_ingress_covering_admin_ports(
    res_type: str, values: dict[str, Any], expected_path: str, expected_message: str
) -> None:
    report = _evaluate(
        _make_plan([_create_change("aws_security_group.candidate", res_type, values)])
    )

    sg_findings = [f for f in report.findings if f.rule_id == "TFPG-SG-001"]
    assert len(sg_findings) == 1
    assert sg_findings[0].severity == "critical"
    assert sg_findings[0].attribute_path == expected_path
    assert sg_findings[0].message == expected_message


def test_sg_001_ignores_private_sources_non_admin_ports_and_egress() -> None:
    public_tcp = {"protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    changes = [
        _create_change(
            "aws_security_group.private_admin",
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "cidr_blocks": ["10.0.0.0/8"],
                    },
                    {
                        "from_port": 3389,
                        "to_port": 3389,
                        "protocol": "tcp",
                        "cidr_blocks": ["172.16.0.0/12"],
                    },
                ]
            },
        ),
        _create_change(
            "aws_security_group.group_sources",
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "security_groups": ["sg-0123456789abcdef0"],
                    },
                    {"from_port": 3389, "to_port": 3389, "protocol": "tcp", "self": True},
                ]
            },
        ),
        _create_change(
            "aws_security_group.egress_only",
            "aws_security_group",
            {"egress": [{"from_port": 22, "to_port": 22, **public_tcp}]},
        ),
        _create_change(
            "aws_security_group.web_range",
            "aws_security_group",
            {"ingress": [{"from_port": 80, "to_port": 443, **public_tcp}]},
        ),
        _create_change(
            "aws_security_group.between_admin_ports",
            "aws_security_group",
            {"ingress": [{"from_port": 23, "to_port": 3388, **public_tcp}]},
        ),
        _create_change(
            "aws_security_group.icmp",
            "aws_security_group",
            {
                "ingress": [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "icmp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    }
                ]
            },
        ),
        _create_change(
            "aws_security_group_rule.egress_ssh",
            "aws_security_group_rule",
            {"type": "egress", "from_port": 22, "to_port": 22, **public_tcp},
        ),
        _create_change(
            "aws_vpc_security_group_ingress_rule.prefix_list",
            "aws_vpc_security_group_ingress_rule",
            {
                "ip_protocol": "tcp",
                "from_port": 22,
                "to_port": 22,
                "prefix_list_id": "pl-0123456789abcdef0",
            },
        ),
        _create_change(
            "aws_vpc_security_group_egress_rule.ssh",
            "aws_vpc_security_group_egress_rule",
            {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"},
        ),
    ]
    report = _evaluate(_make_plan(changes))

    assert report.resources_evaluated == len(changes)
    assert [f.resource_address for f in report.findings if f.rule_id == "TFPG-SG-001"] == []
    # Public TCP ranges that miss the admin ports stay TFPG-NET-001 findings only.
    net_001_addresses = {f.resource_address for f in report.findings if f.rule_id == "TFPG-NET-001"}
    assert {"aws_security_group.web_range", "aws_security_group.between_admin_ports"} <= (
        net_001_addresses
    )


def test_sg_001_update_reports_regression_persisting_and_remediation() -> None:
    def _update(address: str, before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict:
        return {
            "address": address,
            "mode": "managed",
            "type": "aws_security_group",
            "name": address.split(".")[-1],
            "change": {
                "actions": ["update"],
                "before": {"ingress": before},
                "after": {"ingress": after},
            },
        }

    private_ssh = {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}
    public_ssh = {**private_ssh, "cidr_blocks": ["0.0.0.0/0"]}
    report = _evaluate(
        _make_plan(
            [
                _update("aws_security_group.regressed", [private_ssh], [public_ssh]),
                _update("aws_security_group.persisting", [public_ssh], [public_ssh]),
                _update("aws_security_group.remediated", [public_ssh], [private_ssh]),
            ]
        )
    )

    findings = {
        f.resource_address: f.change_status for f in report.findings if f.rule_id == "TFPG-SG-001"
    }
    assert findings == {
        "aws_security_group.regressed": "regression",
        "aws_security_group.persisting": "persisting",
    }


def test_ec2_imds_disabled_is_compliant_and_missing_block_violates() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_instance.disabled_imds",
                "aws_instance",
                {"metadata_options": [{"http_endpoint": "disabled"}]},
            ),
            _create_change("aws_instance.missing_opts", "aws_instance", {}),
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.resource_address for f in report.findings] == ["aws_instance.missing_opts"]


def test_efs_mount_target_unknown_filesystem_or_config_ref() -> None:
    # Mount target referencing unknown FS ID not present in plan -> fails
    unknown_mt = _make_plan(
        [
            _create_change(
                "aws_efs_mount_target.orphan",
                "aws_efs_mount_target",
                {"file_system_id": "fs-unknown", "subnet_id": "subnet-1"},
            )
        ]
    )
    report = _evaluate(unknown_mt)
    assert [f.rule_id for f in report.findings] == ["TFPG-EFS-001"]
    assert report.findings[0].attribute_path == "file_system_id"

    # Mount target linked to encrypted FS via configuration references (unknown ID at plan time)
    ref_ok = _make_plan(
        [
            _create_change("aws_efs_file_system.enc", "aws_efs_file_system", {"encrypted": True}),
            _create_change(
                "aws_efs_mount_target.enc_a",
                "aws_efs_mount_target",
                {"file_system_id": None, "subnet_id": "subnet-1"},
            ),
        ],
        configuration={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_efs_mount_target.enc_a",
                        "expressions": {
                            "file_system_id": {
                                "references": [
                                    "aws_efs_file_system.enc.id",
                                    "aws_efs_file_system.enc",
                                ]
                            }
                        },
                    }
                ]
            }
        },
    )
    assert _evaluate(ref_ok).findings == []


def test_iam_policy_variants_inline_role_policy_and_deny_statement() -> None:
    wildcard_role_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["*:*"], "Resource": ["*"]}],
        }
    )
    deny_wildcard = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
        }
    )
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_iam_role_policy.admin_inline",
                "aws_iam_role_policy",
                {"policy": wildcard_role_policy},
            ),
            _create_change("aws_iam_policy.deny_all", "aws_iam_policy", {"policy": deny_wildcard}),
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.resource_address for f in report.findings] == ["aws_iam_role_policy.admin_inline"]


def test_eks_missing_vpc_config_and_partial_logs() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_eks_cluster.defaults",
                "aws_eks_cluster",
                {"name": "defaults-cluster", "enabled_cluster_log_types": ["authenticator"]},
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert {f.rule_id for f in report.findings} == {"TFPG-EKS-001", "TFPG-EKS-002"}
