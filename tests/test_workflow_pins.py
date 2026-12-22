"""Guards the GitHub Actions workflows: pinned actions and least-privilege permissions.

A full commit SHA cannot be re-pointed like a tag, the ``# vX.Y.Z`` comment names the pinned
release and is what Dependabot rewrites on bump PRs, and an explicit ``permissions:`` caps what
a compromised step can do with ``GITHUB_TOKEN``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
WORKFLOWS = sorted(path for path in WORKFLOW_DIR.glob("*.y*ml") if path.is_file())

KEY = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z_][\w-]*) *:")
USES = re.compile(r"^ *(?:- *)?uses *: *(?P<value>\S+)")
SHA_PINNED = re.compile(r"[\w.-]+/[\w.-]+@[0-9a-fA-F]{40}")
VERSION_COMMENT = re.compile(r"# *v\d")

UNPINNED = "must be `owner/repo@<40-hex SHA>` or start with `./`"
UNTAGGED = "missing `# vX.Y.Z` version comment"
NEEDS_PERMISSIONS = "has no `permissions:` and none is set at workflow level"

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
INEFFECTIVE_PERMISSIONS = """\
jobs:
  build:
    strategy:
      permissions: write-all
    steps:
      - run: |
          permissions: write-all
  test:
    runs-on: ubuntu-latest
"""


def unpinned_uses(text: str) -> list[tuple[int, str]]:
    """Report ``(line, reason)`` for each ``uses:`` that is not pinned and release-tagged."""
    violations = []
    for lineno, line in enumerate(text.splitlines(), 1):
        uses = USES.match(line)
        if uses is None:
            continue
        value = uses["value"]
        if not value.startswith("./") and SHA_PINNED.fullmatch(value) is None:
            violations.append((lineno, f"`{value}` {UNPINNED}"))
        if VERSION_COMMENT.search(line) is None:
            violations.append((lineno, UNTAGGED))
    return violations


def unscoped_jobs(text: str) -> list[tuple[int, str]]:
    """Report ``(line, reason)`` for each job with no ``permissions:`` in scope."""
    workflow_scoped = in_jobs = False
    job_indent = child_indent = None
    current = ""
    unscoped: dict[str, int] = {}  # job name -> line
    for lineno, line in enumerate(text.splitlines(), 1):
        match = KEY.match(line)
        if match is None:
            continue
        indent, key = len(match["indent"]), match["key"]
        if indent == 0:
            in_jobs = key == "jobs"
            job_indent = child_indent = None
            if key == "permissions":
                workflow_scoped = True
        elif in_jobs:
            if job_indent is None or indent <= job_indent:
                job_indent, child_indent = indent, None
                current = key
                unscoped[key] = lineno
            elif child_indent is None or indent == child_indent:
                child_indent = indent
                if key == "permissions":
                    del unscoped[current]
    if workflow_scoped:
        return []
    return [(lineno, f"job `{job}` {NEEDS_PERMISSIONS}") for job, lineno in unscoped.items()]


def test_finds_workflows_to_guard() -> None:
    assert WORKFLOWS, f"no workflows found under {WORKFLOW_DIR}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_workflow_pins(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    violations = [*unpinned_uses(text), *unscoped_jobs(text)]
    assert not violations, "\n".join(
        f"{path.relative_to(REPO_ROOT)}:{line}: {reason}" for line, reason in violations
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"uses: actions/checkout@{SHA} # v7.0.1", []),
        (f"  - uses: actions/checkout@{SHA} # v7.0.1", []),
        ("uses: ./.github/actions/setup # v1", []),
        ("uses: actions/checkout@v4 # v7.0.1", [UNPINNED]),
        ("uses: actions/checkout@main # v7.0.1", [UNPINNED]),
        ("uses: actions/checkout # v7.0.1", [UNPINNED]),
        (f"uses: actions/checkout@{SHA[:12]} # v7.0.1", [UNPINNED]),
        (f"uses: actions/checkout@{SHA} # pinned", [UNTAGGED]),
        (f"uses: actions/checkout@{SHA}", [UNTAGGED]),
        ("uses: actions/checkout@v4", [UNPINNED, UNTAGGED]),
    ],
)
def test_uses_must_be_sha_pinned_and_tagged(line: str, expected: list[str]) -> None:
    violations = unpinned_uses(line)
    assert [lineno for lineno, _ in violations] == [1] * len(expected)
    assert all(
        fragment in reason for fragment, (_, reason) in zip(expected, violations, strict=True)
    )


@pytest.mark.parametrize(
    "text",
    [
        "permissions: read-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
        "jobs:\n  build:\n    runs-on: ubuntu-latest\npermissions: read-all\n",
        "jobs:\n  build:\n    permissions: read-all\n"
        "  test:\n    permissions:\n      contents: read\n",
        "permissions: read-all\n" + INEFFECTIVE_PERMISSIONS,
    ],
    ids=["workflow-level", "workflow-level-after-jobs", "per-job", "workflow-level-with-decoys"],
)
def test_unscoped_jobs_accepts_workflow_level_or_per_job_permissions(text: str) -> None:
    assert unscoped_jobs(text) == []


def test_unscoped_jobs_ignores_permissions_that_do_not_apply_to_the_job() -> None:
    assert unscoped_jobs(INEFFECTIVE_PERMISSIONS) == [
        (2, f"job `build` {NEEDS_PERMISSIONS}"),
        (8, f"job `test` {NEEDS_PERMISSIONS}"),
    ]


def test_unscoped_jobs_reports_only_the_jobs_lacking_permissions() -> None:
    scoped_build = INEFFECTIVE_PERMISSIONS.replace(
        "  build:\n", "  build:\n    permissions: read-all\n"
    )
    assert unscoped_jobs(scoped_build) == [(9, f"job `test` {NEEDS_PERMISSIONS}")]
