"""Tests for plan parsing, including fail-closed rejection of errored (incomplete) plans."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from tfplan_guard.cli import main
from tfplan_guard.models import PlanParseError
from tfplan_guard.plan import parse_plan_dict

ADDRESS = "aws_ebs_volume.encrypted"


def _plan(errored: bool | None = None) -> dict[str, Any]:
    """Build a plan carrying a single compliant change, with an optional 'errored' flag."""
    data: dict[str, Any] = {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": ADDRESS,
                "mode": "managed",
                "type": "aws_ebs_volume",
                "name": "encrypted",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"availability_zone": "us-east-1a", "size": 20, "encrypted": True},
                },
            }
        ],
    }
    if errored is not None:
        data["errored"] = errored
    return data


def test_errored_plan_raises_instead_of_indexing_partial_changes() -> None:
    with pytest.raises(PlanParseError) as excinfo:
        parse_plan_dict(_plan(errored=True), source="plan.json")

    message = str(excinfo.value)
    assert "plan.json" in message
    assert "incomplete" in message
    assert "rerun" in message


@pytest.mark.parametrize("errored", [False, None], ids=["false", "absent"])
def test_unerrored_plan_parses_as_before(errored: bool | None) -> None:
    plan = parse_plan_dict(_plan(errored))

    assert [rc.address for rc in plan.resource_changes] == [ADDRESS]
    assert list(plan.after_resources) == [ADDRESS]
    assert plan.is_evaluated_change(ADDRESS)


def test_cli_exits_2_on_errored_plan() -> None:
    # The changes are clean on their own, so 'errored' is the only signal that the plan is partial.
    out = io.StringIO()
    rc_clean = main(["-"], stdin=io.StringIO(json.dumps(_plan())), stdout=out, stderr=io.StringIO())
    assert rc_clean == 0
    assert "PASS:" in out.getvalue()

    out = io.StringIO()
    err = io.StringIO()
    rc = main(["-"], stdin=io.StringIO(json.dumps(_plan(errored=True))), stdout=out, stderr=err)

    assert rc == 2
    assert out.getvalue() == ""
    assert err.getvalue().startswith("Error:")
    assert "incomplete" in err.getvalue()
