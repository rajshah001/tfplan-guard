"""Terraform / OpenTofu JSON plan parser and cross-resource index."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from tfplan_guard.models import PlanParseError

_INDEX_SUFFIX_RE = re.compile(r"\[[^\]]+\]$")
_INSTANCE_KEY_RE = re.compile(r"\[[^\]]*\]")


@dataclass(frozen=True)
class ResourceSnapshot:
    """State snapshot of a managed resource in the before or after plan view."""

    address: str
    resource_type: str
    values: dict[str, Any]


@dataclass(frozen=True)
class ResourceChange:
    """Parsed managed resource change entry from a Terraform/OpenTofu plan."""

    address: str
    resource_type: str
    mode: str
    actions: tuple[str, ...]
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    after_unknown: dict[str, Any]


class PlanContext:
    """Parsed plan with before/after snapshots and configuration references."""

    def __init__(
        self,
        *,
        resource_changes: list[ResourceChange],
        before_resources: dict[str, ResourceSnapshot],
        after_resources: dict[str, ResourceSnapshot],
        config_refs: dict[str, dict[str, list[str]]],
        configured_attrs: dict[str, frozenset[str]],
    ) -> None:
        self.resource_changes = resource_changes
        self.before_resources = before_resources
        self.after_resources = after_resources
        self.config_refs = config_refs
        self._configured_attrs = configured_attrs
        self._evaluated_addresses: set[str] = {
            rc.address
            for rc in resource_changes
            if rc.mode == "managed" and ("create" in rc.actions or "update" in rc.actions)
        }
        self._after_unknown: dict[str, dict[str, Any]] = {
            rc.address: rc.after_unknown for rc in resource_changes if rc.after_unknown
        }

    def is_evaluated_change(self, address: str) -> bool:
        """Return True if the resource at address is being evaluated (create/update/replace)."""
        return address in self._evaluated_addresses

    def is_unknown_attribute(self, resource_address: str, attribute: str, phase: str) -> bool:
        """Return True if the attribute's value for this phase is not known at plan time."""
        if phase != "after":
            return False
        return self._after_unknown.get(resource_address, {}).get(attribute) is True

    def is_attribute_unset_in_config(self, resource_address: str, attribute: str) -> bool:
        """Return True if the resource's configuration entry does not set the attribute.

        Returns False when the plan has no configuration entry for the resource. Instances
        of a count/for_each resource or module share one configuration entry.
        """
        attrs = self._configured_attrs.get(_INSTANCE_KEY_RE.sub("", resource_address))
        return attrs is not None and attribute not in attrs

    def resources_for_phase(self, phase: str) -> dict[str, ResourceSnapshot]:
        return self.before_resources if phase == "before" else self.after_resources

    def _ref_matches_target(self, source_addr: str, attr_name: str, target_addr: str) -> bool:
        """Check whether config expression references link source_addr.attr to target_addr."""
        source_match = _INDEX_SUFFIX_RE.search(source_addr)
        target_match = _INDEX_SUFFIX_RE.search(target_addr)
        source_idx = source_match.group(0) if source_match else None
        target_idx = target_match.group(0) if target_match else None

        base_source = _INDEX_SUFFIX_RE.sub("", source_addr)
        refs = self.config_refs.get(source_addr) or self.config_refs.get(base_source)
        if not refs:
            return False
        attr_refs = refs.get(attr_name, [])
        base_target = _INDEX_SUFFIX_RE.sub("", target_addr)
        for ref in attr_refs:
            if ref == target_addr or ref.startswith(f"{target_addr}."):
                return True
            if (source_idx is None or target_idx is None or source_idx == target_idx) and (
                ref == base_target or ref.startswith(f"{base_target}.")
            ):
                return True
        return False

    def find_s3_companions(
        self,
        bucket_address: str,
        bucket_values: dict[str, Any],
        companion_type: str,
        phase: str,
    ) -> list[ResourceSnapshot]:
        """Locate companion S3 resources (public access block, encryption) for a bucket."""
        bucket_keys = {
            v
            for v in (bucket_values.get("bucket"), bucket_values.get("id"), bucket_address)
            if isinstance(v, str) and v
        }
        matches: list[ResourceSnapshot] = []
        for snap in self.resources_for_phase(phase).values():
            if snap.resource_type != companion_type:
                continue
            comp_bucket = snap.values.get("bucket")
            if isinstance(comp_bucket, str) and comp_bucket and comp_bucket in bucket_keys:
                matches.append(snap)
                continue
            if self._ref_matches_target(snap.address, "bucket", bucket_address):
                matches.append(snap)
        return matches

    def find_efs_file_system(
        self,
        mount_target_address: str,
        mount_target_values: dict[str, Any],
        phase: str,
    ) -> ResourceSnapshot | None:
        """Locate the aws_efs_file_system referenced by an aws_efs_mount_target."""
        fs_id = mount_target_values.get("file_system_id")
        snapshots = self.resources_for_phase(phase)
        for snap in snapshots.values():
            if snap.resource_type != "aws_efs_file_system":
                continue
            if isinstance(fs_id, str) and fs_id:
                snap_ids = {
                    v for v in (snap.values.get("id"), snap.address) if isinstance(v, str) and v
                }
                if fs_id in snap_ids:
                    return snap
            if self._ref_matches_target(mount_target_address, "file_system_id", snap.address):
                return snap
        return None


def _collect_module_resources(
    module: Any,
    target: dict[str, ResourceSnapshot],
) -> None:
    if not isinstance(module, dict):
        return
    for res in module.get("resources") or []:
        if not isinstance(res, dict):
            continue
        if res.get("mode", "managed") != "managed":
            continue
        address = res.get("address")
        res_type = res.get("type")
        values = res.get("values")
        if isinstance(address, str) and isinstance(res_type, str) and isinstance(values, dict):
            target[address] = ResourceSnapshot(
                address=address,
                resource_type=res_type,
                values=values,
            )
    for child in module.get("child_modules") or []:
        _collect_module_resources(child, target)


def _configured_attribute_names(expressions: Any) -> frozenset[str]:
    """Names of the attributes a configuration entry sets; a literal null leaves it unset."""
    if not isinstance(expressions, dict):
        return frozenset()
    return frozenset(
        name
        for name, expr in expressions.items()
        if not (
            isinstance(expr, dict) and "constant_value" in expr and expr["constant_value"] is None
        )
    )


def _collect_config_refs(
    module: Any,
    prefix: str,
    target: dict[str, dict[str, list[str]]],
    configured_attrs: dict[str, frozenset[str]],
) -> None:
    if not isinstance(module, dict):
        return
    for res in module.get("resources") or []:
        if not isinstance(res, dict):
            continue
        raw_addr = res.get("address")
        if not isinstance(raw_addr, str):
            continue
        full_addr = f"{prefix}{raw_addr}"
        configured_attrs[full_addr] = _configured_attribute_names(res.get("expressions"))
        expressions = res.get("expressions")
        if isinstance(expressions, dict):
            attr_map: dict[str, list[str]] = {}
            for attr_name, expr in expressions.items():
                if isinstance(expr, dict) and isinstance(expr.get("references"), list):
                    refs = [
                        f"{prefix}{ref}" if prefix and not ref.startswith("module.") else ref
                        for ref in expr["references"]
                        if isinstance(ref, str)
                    ]
                    if refs:
                        attr_map[attr_name] = refs
            if attr_map:
                target[full_addr] = attr_map

    module_calls = module.get("module_calls")
    if isinstance(module_calls, dict):
        for call_name, call_body in module_calls.items():
            if isinstance(call_body, dict) and isinstance(call_body.get("module"), dict):
                child_prefix = f"{prefix}module.{call_name}."
                _collect_config_refs(call_body["module"], child_prefix, target, configured_attrs)


def load_plan_text(text: str, *, source: str = "<stdin>") -> PlanContext:
    """Parse raw JSON text from `terraform show -json` or `tofu show -json`."""
    if not text.strip():
        raise PlanParseError(f"Plan input ({source}) is empty.")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PlanParseError(f"Failed to parse JSON from {source}: {exc}") from exc
    return parse_plan_dict(data, source=source)


def parse_plan_dict(data: Any, *, source: str = "<plan>") -> PlanContext:
    """Validate and index a parsed Terraform/OpenTofu plan JSON dictionary."""
    if not isinstance(data, dict):
        raise PlanParseError(f"Plan JSON ({source}) must be a top-level JSON object.")

    recognized_keys = {"resource_changes", "planned_values", "prior_state", "format_version"}
    if not any(k in data for k in recognized_keys):
        raise PlanParseError(
            f"JSON input ({source}) does not appear to be a Terraform/OpenTofu plan "
            "(missing 'resource_changes', 'planned_values', and 'format_version')."
        )

    raw_changes = data.get("resource_changes")
    if raw_changes is None:
        raw_changes = []
    if not isinstance(raw_changes, list):
        raise PlanParseError(f"'resource_changes' in {source} must be a JSON array.")

    before_resources: dict[str, ResourceSnapshot] = {}
    after_resources: dict[str, ResourceSnapshot] = {}

    prior_state = data.get("prior_state")
    if isinstance(prior_state, dict) and isinstance(prior_state.get("values"), dict):
        _collect_module_resources(prior_state["values"].get("root_module"), before_resources)
        _collect_module_resources(prior_state["values"].get("root_module"), after_resources)

    planned_values = data.get("planned_values")
    if isinstance(planned_values, dict):
        _collect_module_resources(planned_values.get("root_module"), after_resources)

    parsed_changes: list[ResourceChange] = []
    for idx, entry in enumerate(raw_changes):
        if not isinstance(entry, dict):
            raise PlanParseError(f"resource_changes[{idx}] in {source} must be an object.")
        address = entry.get("address")
        res_type = entry.get("type")
        mode = entry.get("mode", "managed")
        change = entry.get("change")
        if not isinstance(address, str) or not address:
            raise PlanParseError(f"resource_changes[{idx}] in {source} is missing 'address'.")
        if not isinstance(res_type, str) or not res_type:
            raise PlanParseError(
                f"resource_changes[{idx}] ({address}) in {source} is missing 'type'."
            )
        if not isinstance(change, dict):
            raise PlanParseError(
                f"resource_changes[{idx}] ({address}) in {source} is missing 'change' object."
            )
        raw_actions = change.get("actions")
        if not isinstance(raw_actions, list) or not all(isinstance(a, str) for a in raw_actions):
            raise PlanParseError(
                f"resource_changes[{idx}] ({address}) in {source} has invalid 'change.actions'."
            )
        before = change.get("before")
        after = change.get("after")
        after_unknown = change.get("after_unknown")
        if before is not None and not isinstance(before, dict):
            raise PlanParseError(
                f"resource_changes[{idx}] ({address}) in {source} has non-object 'change.before'."
            )
        if after is not None and not isinstance(after, dict):
            raise PlanParseError(
                f"resource_changes[{idx}] ({address}) in {source} has non-object 'change.after'."
            )
        if not isinstance(after_unknown, dict):
            after_unknown = {}

        actions = tuple(raw_actions)
        rc = ResourceChange(
            address=address,
            resource_type=res_type,
            mode=str(mode),
            actions=actions,
            before=before,
            after=after,
            after_unknown=after_unknown,
        )
        parsed_changes.append(rc)

        if rc.mode == "managed":
            if before is not None:
                before_resources[address] = ResourceSnapshot(
                    address=address,
                    resource_type=res_type,
                    values=before,
                )
            if actions == ("delete",):
                after_resources.pop(address, None)
            elif after is not None:
                after_resources[address] = ResourceSnapshot(
                    address=address,
                    resource_type=res_type,
                    values=after,
                )

    config_refs: dict[str, dict[str, list[str]]] = {}
    configured_attrs: dict[str, frozenset[str]] = {}
    configuration = data.get("configuration")
    if isinstance(configuration, dict):
        _collect_config_refs(configuration.get("root_module"), "", config_refs, configured_attrs)

    return PlanContext(
        resource_changes=parsed_changes,
        before_resources=before_resources,
        after_resources=after_resources,
        config_refs=config_refs,
        configured_attrs=configured_attrs,
    )
