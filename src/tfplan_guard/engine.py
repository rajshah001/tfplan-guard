"""Rule evaluation engine with create/update/replace vs. delete action semantics."""

from __future__ import annotations

from tfplan_guard.models import (
    SEVERITY_RANK,
    ConfigError,
    EvaluationReport,
    Finding,
    IgnoreEntry,
    Rule,
)
from tfplan_guard.plan import PlanContext, ResourceChange
from tfplan_guard.predicates import PREDICATES


def _classify_action(actions: tuple[str, ...]) -> str | None:
    """Classify Terraform change.actions into 'create', 'update', or None (ignored)."""
    action_set = set(actions)
    if not action_set:
        return None
    if action_set == {"delete"} or action_set == {"no-op"} or action_set == {"read"}:
        return None
    if "update" in action_set:
        return "update"
    if "create" in action_set:
        # Replace (["delete", "create"] or ["create", "delete"]) carries both before & after.
        if "delete" in action_set:
            return "replace"
        return "create"
    return None


def _evaluate_change_against_rule(
    rc: ResourceChange,
    rule: Rule,
    action_kind: str,
    plan: PlanContext,
) -> Finding | None:
    predicate = PREDICATES.get(rule.predicate)
    if predicate is None:
        raise ConfigError(f"Rule {rule.id} references unknown predicate {rule.predicate!r}.")

    after_values = rc.after if isinstance(rc.after, dict) else {}
    after_violation = predicate(
        rc.resource_type,
        after_values,
        rc.address,
        plan,
        "after",
        rule.params,
    )
    if after_violation is None:
        return None

    if action_kind == "create":
        change_status = "created"
    else:
        # For update and replace, compare change.before with change.after so we
        # distinguish regressions (removing protection) from persisting issues.
        before_values = rc.before if isinstance(rc.before, dict) else {}
        before_violation = predicate(
            rc.resource_type,
            before_values,
            rc.address,
            plan,
            "before",
            rule.params,
        )
        change_status = "regression" if before_violation is None else "persisting"

    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        resource_address=rc.address,
        resource_type=rc.resource_type,
        attribute_path=after_violation.attribute_path or rule.attribute_path,
        remediation=rule.remediation,
        message=after_violation.message,
        actions=rc.actions,
        change_status=change_status,
    )


def evaluate_plan(
    plan: PlanContext,
    rules: list[Rule],
    *,
    fail_on: str = "low",
    ignores: dict[tuple[str, str], IgnoreEntry] | None = None,
    plan_source: str = "<plan>",
) -> EvaluationReport:
    """Evaluate all create/update/replace managed resource changes against active rules."""
    active_rules = [r for r in rules if r.enabled]
    rules_by_type: dict[str, list[Rule]] = {}
    for rule in active_rules:
        for res_type in rule.resource_types:
            rules_by_type.setdefault(res_type, []).append(rule)

    ignore_map = ignores or {}
    address_patterns = [entry for entry in ignore_map.values() if entry.is_pattern]
    findings: list[Finding] = []
    ignored_findings: list[Finding] = []
    resources_evaluated = 0

    for rc in plan.resource_changes:
        if rc.mode != "managed":
            continue
        action_kind = _classify_action(rc.actions)
        if action_kind is None:
            continue
        resources_evaluated += 1

        matching_rules = rules_by_type.get(rc.resource_type, [])
        for rule in matching_rules:
            finding = _evaluate_change_against_rule(rc, rule, action_kind, plan)
            if finding is None:
                continue
            ignore_entry = ignore_map.get((finding.resource_address, finding.rule_id))
            if ignore_entry is None:
                ignore_entry = next(
                    (
                        entry
                        for entry in address_patterns
                        if entry.matches(finding.resource_address, finding.rule_id)
                    ),
                    None,
                )
            if ignore_entry is not None:
                ignored_findings.append(
                    Finding(
                        rule_id=finding.rule_id,
                        title=finding.title,
                        severity=finding.severity,
                        resource_address=finding.resource_address,
                        resource_type=finding.resource_type,
                        attribute_path=finding.attribute_path,
                        remediation=finding.remediation,
                        message=finding.message,
                        actions=finding.actions,
                        change_status=finding.change_status,
                        ignored_by=ignore_entry,
                    )
                )
            else:
                findings.append(finding)

    def _sort_key(item: Finding) -> tuple[int, str, str, str]:
        return (
            -SEVERITY_RANK[item.severity],
            item.resource_address,
            item.rule_id,
            item.attribute_path,
        )

    findings.sort(key=_sort_key)
    ignored_findings.sort(key=_sort_key)

    return EvaluationReport(
        findings=findings,
        ignored_findings=ignored_findings,
        resources_evaluated=resources_evaluated,
        fail_on=fail_on,
        plan_source=plan_source,
        rules_catalog=active_rules,
    )
