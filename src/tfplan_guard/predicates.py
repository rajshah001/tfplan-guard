"""Python rule predicates paired with declarative rules in rules.yaml."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from tfplan_guard.models import PredicateViolation
from tfplan_guard.plan import PlanContext

PredicateFn = Callable[
    [str, dict[str, Any], str, PlanContext, str, dict[str, Any]],
    PredicateViolation | None,
]

_PUBLIC_S3_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})
_PUBLIC_S3_GRANT_URIS = frozenset(
    {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
)
_PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_VALID_S3_SSE_ALGORITHMS = frozenset({"AES256", "aws:kms", "aws:kms:dsse"})
_PAB_FIELDS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
_SCOPING_CONDITION_KEYS = frozenset(
    {
        "aws:principalorgid",
        "aws:principalaccount",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourcevpc",
        "aws:sourcevpce",
    }
)
_INSTANCE_EBS_BLOCK_ATTRS = ("root_block_device", "ebs_block_device")


def _as_block_list(value: Any) -> list[dict[str, Any]]:
    """Normalize Terraform block attributes (list of dicts or single dict) to list[dict]."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _parse_policy_doc(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _policy_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    raw_stmts = doc.get("Statement")
    if isinstance(raw_stmts, dict):
        return [raw_stmts]
    if isinstance(raw_stmts, list):
        return [s for s in raw_stmts if isinstance(s, dict)]
    return []


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _has_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, list):
        return any(item == "*" for item in principal)
    if isinstance(principal, dict):
        for val in principal.values():
            if val == "*":
                return True
            if isinstance(val, list) and any(item == "*" for item in val):
                return True
    return False


def _has_scoping_condition(stmt: dict[str, Any]) -> bool:
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    for op_map in cond.values():
        if not isinstance(op_map, dict):
            continue
        for key in op_map:
            if isinstance(key, str) and key.lower() in _SCOPING_CONDITION_KEYS:
                return True
    return False


def _check_pab_values(values: dict[str, Any]) -> list[str]:
    return [field for field in _PAB_FIELDS if values.get(field) is not True]


def s3_public_access_block(
    resource_type: str,
    values: dict[str, Any],
    resource_address: str,
    plan: PlanContext,
    phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if resource_type == "aws_s3_bucket_public_access_block":
        missing = _check_pab_values(values)
        if missing:
            return PredicateViolation(
                attribute_path=missing[0],
                message=(
                    "S3 public access block does not enable all protections "
                    f"(disabled/unset: {', '.join(missing)})."
                ),
            )
        return None

    # aws_s3_bucket
    companions = plan.find_s3_companions(
        resource_address, values, "aws_s3_bucket_public_access_block", phase
    )
    if not companions:
        return PredicateViolation(
            attribute_path="public_access_block",
            message="S3 bucket has no associated aws_s3_bucket_public_access_block resource.",
        )

    for comp in companions:
        if not _check_pab_values(comp.values):
            return None

    # Avoid duplicate findings in the 'after' phase when the companion block itself
    # is being evaluated in resource_changes; still evaluate accurately for 'before'.
    if phase == "after" and any(plan.is_evaluated_change(c.address) for c in companions):
        return None

    missing = _check_pab_values(companions[0].values)
    return PredicateViolation(
        attribute_path="public_access_block",
        message=(
            f"Associated public access block {companions[0].address} is incomplete "
            f"(disabled/unset: {', '.join(missing)})."
        ),
    )


def s3_public_acl(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    acl = values.get("acl")
    if isinstance(acl, str) and acl.lower() in _PUBLIC_S3_ACLS:
        return PredicateViolation(
            attribute_path="acl",
            message=f"S3 bucket uses public canned ACL {acl!r}.",
        )

    for acp in _as_block_list(values.get("access_control_policy")):
        for grant in _as_block_list(acp.get("grant")):
            for grantee in _as_block_list(grant.get("grantee")):
                uri = grantee.get("uri")
                if isinstance(uri, str) and uri in _PUBLIC_S3_GRANT_URIS:
                    return PredicateViolation(
                        attribute_path="access_control_policy.grant",
                        message=f"S3 ACL grants access to public group URI {uri!r}.",
                    )
    return None


def s3_public_policy(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    doc = _parse_policy_doc(values.get("policy"))
    if doc is None:
        return None
    for stmt in _policy_statements(doc):
        effect = str(stmt.get("Effect", "")).lower()
        if effect != "allow":
            continue
        if _has_wildcard_principal(stmt.get("Principal")) and not _has_scoping_condition(stmt):
            return PredicateViolation(
                attribute_path="policy",
                message="S3 bucket policy allows public access with wildcard Principal '*'.",
            )
    return None


def _has_valid_s3_sse_rules(rules_raw: Any) -> bool:
    for rule_block in _as_block_list(rules_raw):
        for default_block in _as_block_list(
            rule_block.get("apply_server_side_encryption_by_default")
        ):
            alg = default_block.get("sse_algorithm")
            if isinstance(alg, str) and alg in _VALID_S3_SSE_ALGORITHMS:
                return True
    return False


def s3_encryption(
    resource_type: str,
    values: dict[str, Any],
    resource_address: str,
    plan: PlanContext,
    phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if resource_type == "aws_s3_bucket_server_side_encryption_configuration":
        if _has_valid_s3_sse_rules(values.get("rule")):
            return None
        return PredicateViolation(
            attribute_path="rule.apply_server_side_encryption_by_default.sse_algorithm",
            message=(
                "S3 encryption configuration does not specify a valid sse_algorithm "
                "(AES256, aws:kms, or aws:kms:dsse)."
            ),
        )

    # aws_s3_bucket: check legacy inline configuration first
    for inline_cfg in _as_block_list(values.get("server_side_encryption_configuration")):
        if _has_valid_s3_sse_rules(inline_cfg.get("rule")):
            return None

    companions = plan.find_s3_companions(
        resource_address,
        values,
        "aws_s3_bucket_server_side_encryption_configuration",
        phase,
    )
    if not companions:
        return PredicateViolation(
            attribute_path="server_side_encryption_configuration",
            message="S3 bucket has no server-side encryption configuration.",
        )

    if any(_has_valid_s3_sse_rules(comp.values.get("rule")) for comp in companions):
        return None

    if phase == "after" and any(plan.is_evaluated_change(c.address) for c in companions):
        return None

    return PredicateViolation(
        attribute_path="server_side_encryption_configuration",
        message=(
            f"Associated encryption configuration {companions[0].address} "
            "does not specify a valid sse_algorithm."
        ),
    )


def _ports_violate_allowlist(
    from_port: Any,
    to_port: Any,
    protocol: Any,
    allowed_ports: set[int],
) -> str | None:
    proto = str(protocol).lower() if protocol is not None else ""
    if proto in ("-1", "all"):
        return "all protocols/ports (-1)"
    if (
        isinstance(from_port, bool)
        or isinstance(to_port, bool)
        or not isinstance(from_port, int)
        or not isinstance(to_port, int)
    ):
        return "unspecified port range"
    if from_port < 0 or to_port < 0 or from_port > to_port:
        return f"port range {from_port}-{to_port}"
    span = to_port - from_port + 1
    if span > len(allowed_ports):
        return f"ports {from_port}-{to_port}"
    disallowed = [p for p in range(from_port, to_port + 1) if p not in allowed_ports]
    if disallowed:
        if from_port == to_port:
            return f"port {from_port}"
        return f"ports {from_port}-{to_port}"
    return None


def _find_public_cidrs(rule_block: dict[str, Any]) -> tuple[list[str], str]:
    found: list[str] = []
    attr = "cidr_blocks"
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        for cidr in _as_str_list(rule_block.get(key)):
            if cidr in _PUBLIC_CIDRS:
                if not found:
                    attr = key
                found.append(cidr)
    for key in ("cidr_ipv4", "cidr_ipv6"):
        val = rule_block.get(key)
        if isinstance(val, str) and val in _PUBLIC_CIDRS:
            if not found:
                attr = key
            found.append(val)
    return found, attr


def security_group_public_ingress(
    resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    params: dict[str, Any],
) -> PredicateViolation | None:
    raw_allowed = params.get("allowed_ports", [80, 443])
    allowed_ports = {int(p) for p in raw_allowed}

    if resource_type == "aws_security_group":
        for idx, ingress in enumerate(_as_block_list(values.get("ingress"))):
            public_cidrs, cidr_attr = _find_public_cidrs(ingress)
            if not public_cidrs:
                continue
            bad_ports = _ports_violate_allowlist(
                ingress.get("from_port"),
                ingress.get("to_port"),
                ingress.get("protocol"),
                allowed_ports,
            )
            if bad_ports is not None:
                return PredicateViolation(
                    attribute_path=f"ingress[{idx}].{cidr_attr}",
                    message=(
                        f"Security group ingress allows {', '.join(public_cidrs)} on "
                        f"{bad_ports} (outside allowlist {sorted(allowed_ports)})."
                    ),
                )
        return None

    if resource_type == "aws_security_group_rule":
        if str(values.get("type", "")).lower() != "ingress":
            return None
        public_cidrs, cidr_attr = _find_public_cidrs(values)
        if not public_cidrs:
            return None
        bad_ports = _ports_violate_allowlist(
            values.get("from_port"),
            values.get("to_port"),
            values.get("protocol"),
            allowed_ports,
        )
        if bad_ports is not None:
            return PredicateViolation(
                attribute_path=cidr_attr,
                message=(
                    f"Security group ingress rule allows {', '.join(public_cidrs)} on "
                    f"{bad_ports} (outside allowlist {sorted(allowed_ports)})."
                ),
            )
        return None

    # aws_vpc_security_group_ingress_rule
    public_cidrs, cidr_attr = _find_public_cidrs(values)
    if not public_cidrs:
        return None
    bad_ports = _ports_violate_allowlist(
        values.get("from_port"),
        values.get("to_port"),
        values.get("ip_protocol"),
        allowed_ports,
    )
    if bad_ports is not None:
        return PredicateViolation(
            attribute_path=cidr_attr,
            message=(
                f"VPC security group ingress rule allows {', '.join(public_cidrs)} on "
                f"{bad_ports} (outside allowlist {sorted(allowed_ports)})."
            ),
        )
    return None


def ec2_imdsv2(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    blocks = _as_block_list(values.get("metadata_options"))
    if not blocks:
        return PredicateViolation(
            attribute_path="metadata_options.http_tokens",
            message=(
                "EC2 instance does not configure metadata_options with http_tokens = 'required'."
            ),
        )
    opts = blocks[0]
    if str(opts.get("http_endpoint", "")).lower() == "disabled":
        return None
    tokens = opts.get("http_tokens")
    if isinstance(tokens, str) and tokens.lower() == "required":
        return None
    return PredicateViolation(
        attribute_path="metadata_options.http_tokens",
        message=f"EC2 instance metadata_options.http_tokens is {tokens!r} (expected 'required').",
    )


def ebs_encrypted(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if values.get("encrypted") is True:
        return None
    return PredicateViolation(
        attribute_path="encrypted",
        message=f"EBS volume encrypted is {values.get('encrypted')!r} (expected true).",
    )


def ebs_block_device_encryption(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    params: dict[str, Any],
) -> PredicateViolation | None:
    # Plan JSON omits `encrypted` from `after` when it is left to the AMI or the
    # account-level EBS default, so an undeclared value reads as None.
    flag_omitted = params.get("flag_omitted", True) is not False
    offending: list[str] = []
    attribute_path = ""
    for attr in _INSTANCE_EBS_BLOCK_ATTRS:
        blocks = _as_block_list(values.get(attr))
        if not blocks:
            if attr == "root_block_device" and flag_omitted:
                if _as_block_list(values.get("launch_template")):
                    offending.append(
                        "root_block_device is omitted and the instance uses a launch_template, "
                        "so volume encryption is defined by the template and cannot be "
                        "verified in this plan"
                    )
                else:
                    offending.append("root_block_device is omitted")
                attribute_path = "root_block_device.encrypted"
            continue
        for idx, block in enumerate(blocks):
            # root_block_device is limited to one block, so it is addressed without an index.
            path = (
                f"{attr}.encrypted" if attr == "root_block_device" else f"{attr}[{idx}].encrypted"
            )
            encrypted = block.get("encrypted")
            if encrypted is True or (encrypted is not False and not flag_omitted):
                continue
            offending.append(f"{path} is {encrypted!r} (expected true)")
            attribute_path = attribute_path or path
    if not offending:
        return None
    return PredicateViolation(
        attribute_path=attribute_path,
        message=(
            "EC2 instance EBS volumes are unencrypted or encryption is undeclared: "
            + "; ".join(offending)
            + "."
        ),
    )


def rds_encrypted(
    resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if values.get("storage_encrypted") is True:
        return None
    label = "Aurora/RDS cluster" if resource_type == "aws_rds_cluster" else "RDS instance"
    return PredicateViolation(
        attribute_path="storage_encrypted",
        message=(
            f"{label} storage_encrypted is {values.get('storage_encrypted')!r} (expected true)."
        ),
    )


def elasticache_encrypted(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if values.get("at_rest_encryption_enabled") is True:
        return None
    return PredicateViolation(
        attribute_path="at_rest_encryption_enabled",
        message=(
            "ElastiCache replication group at_rest_encryption_enabled is "
            f"{values.get('at_rest_encryption_enabled')!r} (expected true)."
        ),
    )


def dynamodb_encrypted(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    blocks = _as_block_list(values.get("server_side_encryption"))
    if any(block.get("enabled") is True for block in blocks):
        return None
    return PredicateViolation(
        attribute_path="server_side_encryption.enabled",
        message="DynamoDB table does not set server_side_encryption.enabled = true.",
    )


def efs_encrypted(
    resource_type: str,
    values: dict[str, Any],
    resource_address: str,
    plan: PlanContext,
    phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if resource_type == "aws_efs_file_system":
        if values.get("encrypted") is True:
            return None
        return PredicateViolation(
            attribute_path="encrypted",
            message=f"EFS file system encrypted is {values.get('encrypted')!r} (expected true).",
        )

    # aws_efs_mount_target
    if isinstance(values.get("encrypted"), bool):
        if values["encrypted"] is True:
            return None
        return PredicateViolation(
            attribute_path="encrypted",
            message="EFS mount target encrypted is False (expected true).",
        )

    fs = plan.find_efs_file_system(resource_address, values, phase)
    if fs is None:
        return PredicateViolation(
            attribute_path="file_system_id",
            message=(
                "EFS mount target references a file system whose encryption cannot be "
                "verified as enabled in this plan."
            ),
        )
    if fs.values.get("encrypted") is True:
        return None
    return PredicateViolation(
        attribute_path="file_system_id",
        message=(
            f"EFS mount target attaches to unencrypted file system {fs.address} "
            f"(encrypted={fs.values.get('encrypted')!r})."
        ),
    )


def iam_wildcard_policy(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    doc = _parse_policy_doc(values.get("policy"))
    if doc is None:
        return None
    for stmt in _policy_statements(doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = _as_str_list(stmt.get("Action"))
        resources = _as_str_list(stmt.get("Resource"))
        has_wild_action = any(a in ("*", "*:*") for a in actions)
        has_wild_resource = any(r == "*" for r in resources)
        if has_wild_action and has_wild_resource:
            return PredicateViolation(
                attribute_path="policy",
                message="IAM policy statement allows Action '*' on Resource '*'.",
            )
    return None


def iam_wildcard_trust_principal(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    doc = _parse_policy_doc(values.get("assume_role_policy"))
    if doc is None:
        return None
    for stmt in _policy_statements(doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        if _has_wildcard_principal(stmt.get("Principal")):
            return PredicateViolation(
                attribute_path="assume_role_policy",
                message="IAM role trust policy allows a wildcard Principal '*'.",
            )
    return None


def eks_public_endpoint(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    vpc_configs = _as_block_list(values.get("vpc_config"))
    if not vpc_configs:
        return PredicateViolation(
            attribute_path="vpc_config.public_access_cidrs",
            message=(
                "EKS cluster omits vpc_config; endpoint_public_access defaults to true "
                "without CIDR restrictions."
            ),
        )
    cfg = vpc_configs[0]
    if cfg.get("endpoint_public_access") is False:
        return None

    cidrs = _as_str_list(cfg.get("public_access_cidrs"))
    if not cidrs:
        return PredicateViolation(
            attribute_path="vpc_config.public_access_cidrs",
            message=(
                "EKS cluster has a public endpoint enabled with no public_access_cidrs "
                "restriction (defaults to 0.0.0.0/0)."
            ),
        )
    open_cidrs = [c for c in cidrs if c in _PUBLIC_CIDRS]
    if open_cidrs:
        return PredicateViolation(
            attribute_path="vpc_config.public_access_cidrs",
            message=(
                "EKS cluster public endpoint allows unrestricted access from "
                f"{', '.join(open_cidrs)}."
            ),
        )
    return None


def eks_control_plane_logs(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    enabled = {item.lower() for item in _as_str_list(values.get("enabled_cluster_log_types"))}
    required = ("api", "audit", "authenticator")
    missing = [log_type for log_type in required if log_type not in enabled]
    if not missing:
        return None
    return PredicateViolation(
        attribute_path="enabled_cluster_log_types",
        message=(
            f"EKS cluster is missing required control plane log type(s): {', '.join(missing)}."
        ),
    )


def cloudtrail_log_validation(
    _resource_type: str,
    values: dict[str, Any],
    _resource_address: str,
    _plan: PlanContext,
    _phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    if values.get("enable_log_file_validation") is True:
        return None
    return PredicateViolation(
        attribute_path="enable_log_file_validation",
        message=(
            "CloudTrail enable_log_file_validation is "
            f"{values.get('enable_log_file_validation')!r} (expected true)."
        ),
    )


def cloudtrail_kms_encryption(
    _resource_type: str,
    values: dict[str, Any],
    resource_address: str,
    plan: PlanContext,
    phase: str,
    _params: dict[str, Any],
) -> PredicateViolation | None:
    kms_key_id = values.get("kms_key_id")
    if isinstance(kms_key_id, str) and kms_key_id:
        return None
    # Plan JSON leaves a value out of change.after and marks it in after_unknown when it is
    # still unknown, e.g. kms_key_id = aws_kms_key.trail.arn for a key created in this plan.
    if phase == "after" and plan.is_unknown_after(resource_address, "kms_key_id"):
        return None
    return PredicateViolation(
        attribute_path="kms_key_id",
        message=(
            "CloudTrail kms_key_id is "
            f"{kms_key_id!r} (expected a customer-managed KMS key ARN, ID, or alias)."
        ),
    )


PREDICATES: dict[str, PredicateFn] = {
    "s3_public_access_block": s3_public_access_block,
    "s3_public_acl": s3_public_acl,
    "s3_public_policy": s3_public_policy,
    "s3_encryption": s3_encryption,
    "security_group_public_ingress": security_group_public_ingress,
    "ec2_imdsv2": ec2_imdsv2,
    "ebs_encrypted": ebs_encrypted,
    "ebs_block_device_encryption": ebs_block_device_encryption,
    "rds_encrypted": rds_encrypted,
    "elasticache_encrypted": elasticache_encrypted,
    "dynamodb_encrypted": dynamodb_encrypted,
    "efs_encrypted": efs_encrypted,
    "iam_wildcard_policy": iam_wildcard_policy,
    "iam_wildcard_trust_principal": iam_wildcard_trust_principal,
    "eks_public_endpoint": eks_public_endpoint,
    "eks_control_plane_logs": eks_control_plane_logs,
    "cloudtrail_log_validation": cloudtrail_log_validation,
    "cloudtrail_kms_encryption": cloudtrail_kms_encryption,
}
