"""Guards for .github: SHA-pinned actions, workflow-level permissions, and Dependabot coverage."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tfplan_guard._yaml import safe_load

GITHUB_DIR = Path(__file__).resolve().parents[1] / ".github"
WORKFLOWS = sorted((GITHUB_DIR / "workflows").glob("*.y*ml"))
DEPENDABOT = GITHUB_DIR / "dependabot.yml"

_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
# `uses:` as the first key on a line, so comments and `run:` script text are skipped.
_USES_RE = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.*?)\s*$")
# Dependabot only refreshes a version comment that ends the line, hence the `$` anchor.
_PIN_RE = re.compile(r"^\S+@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+$")
# Workflow-level `permissions:` is a top-level key; a per-job block is indented.
_WORKFLOW_PERMISSIONS_RE = re.compile(r"^permissions\s*:", re.MULTILINE)
_COVERING_DIRECTORIES = ("/", ".github/workflows", "/.github/workflows")


def _unpinned_uses(text: str) -> list[str]:
    """Return `line N: value` for every `uses:` that is not `<action>@<full SHA> # vX.Y.Z`."""
    violations = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        match = _USES_RE.match(line)
        if match and not _PIN_RE.match(match[1]):
            violations.append(f"line {line_no}: {match[1]}")
    return violations


def _has_workflow_level_permissions(text: str) -> bool:
    return _WORKFLOW_PERMISSIONS_RE.search(text) is not None


def _covers_workflows(config: object) -> bool:
    """True when a parsed dependabot.yml has a github-actions entry that scans /.github/workflows.

    Dependabot scans that directory for the repository root; for any other `directory` it scans
    only the directory given, so other values leave the pinned actions without update pull requests.
    """
    if not isinstance(config, dict):
        return False
    updates = config.get("updates")
    if not isinstance(updates, list):
        return False
    return any(
        isinstance(entry, dict)
        and entry.get("package-ecosystem") == "github-actions"
        and entry.get("directory") in _COVERING_DIRECTORIES
        for entry in updates
    )


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_every_action_is_pinned_to_a_full_sha_with_version_comment(workflow: Path) -> None:
    violations = _unpinned_uses(workflow.read_text(encoding="utf-8"))
    assert violations == [], f"expected `<action>@<full SHA> # vX.Y.Z`: {violations}"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_workflow_declares_workflow_level_permissions(workflow: Path) -> None:
    text = workflow.read_text(encoding="utf-8")
    assert _has_workflow_level_permissions(text), (
        f"{workflow.name} needs a top-level permissions: block"
    )


def test_dependabot_covers_github_workflows() -> None:
    assert DEPENDABOT.is_file(), f"{DEPENDABOT} is missing"
    config = safe_load(DEPENDABOT.read_text(encoding="utf-8"))
    assert _covers_workflows(config), "needs a github-actions update with directory: /"


@pytest.mark.parametrize(
    "uses",
    [
        f"owner/action@{_SHA} # v1.2.3",
        f"owner/action/nested@{_SHA} # v1.2.3",
        f"owner/action@{_SHA}   #  v1.2.3",
    ],
)
def test_full_sha_pin_with_version_comment_passes(uses: str) -> None:
    assert _unpinned_uses(f"      - uses: {uses}\n") == []


@pytest.mark.parametrize(
    "uses",
    [
        "owner/action@v1",
        "owner/action@main",
        f"owner/action@{_SHA[:12]}",
        f"owner/action@{_SHA}",
        f"owner/action@{_SHA} # v1",
        f"owner/action@{_SHA} # 1.2.3",
    ],
)
def test_floating_short_or_uncommented_uses_are_reported(uses: str) -> None:
    assert _unpinned_uses(f"        uses: {uses}\n") == [f"line 1: {uses}"]


def test_uses_text_in_comments_and_run_scripts_is_ignored() -> None:
    text = "# uses: owner/action@v1\nrun: |\n  echo 'uses: owner/action@v1'\n"
    assert _unpinned_uses(text) == []


def test_job_level_or_commented_out_permissions_is_not_workflow_level() -> None:
    text = """
on: push
# permissions:
#   contents: read
jobs:
  build:
    permissions:
      contents: read
"""
    assert not _has_workflow_level_permissions(text)


@pytest.mark.parametrize("directory", _COVERING_DIRECTORIES)
def test_directories_from_which_dependabot_scans_workflows_pass(directory: str) -> None:
    config = safe_load(
        f"version: 2\nupdates:\n  - package-ecosystem: github-actions\n"
        f'    directory: "{directory}"\n'
    )
    assert _covers_workflows(config)


@pytest.mark.parametrize(
    "config",
    [
        "",
        "version: 2\n",
        "version: 2\nupdates: []\n",
        "version: 2\nupdates:\n  - package-ecosystem: github-actions\n",
        'version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: "/.github"\n',
        'version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: "/"\n',
    ],
)
def test_dependabot_config_that_misses_workflows_fails_the_guard(config: str) -> None:
    assert not _covers_workflows(safe_load(config))
