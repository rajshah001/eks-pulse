"""Unit tests for collectors, mocked live collection, CLI exit codes, and end-to-end HTML."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import LIVE_COMMANDS, OPTIONAL_LIVE_COMMANDS, collect_dir, collect_live
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
runner = CliRunner()

_EMPTY_LIST = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})


def _completed(stdout: str) -> MagicMock:
    fake = MagicMock(spec=subprocess.CompletedProcess)
    fake.stdout = stdout
    fake.stderr = ""
    fake.returncode = 0
    return fake


def test_collect_dir_loads_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    assert len(snapshot.pods) == 2
    assert len(snapshot.nodes) == 2
    assert len(snapshot.namespaces) == 2
    assert len(snapshot.cluster_role_bindings) == 2
    assert snapshot.ec2_instances is not None
    assert len(snapshot.ec2_instances) == 2


def test_collect_dir_errors_on_missing_dir_or_missing_manifest(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        collect_dir(tmp_path / "does-not-exist")

    with pytest.raises(FileNotFoundError):
        collect_dir(tmp_path)


def test_collect_dir_allows_missing_optional_ec2_file(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    snapshot = collect_dir(tmp_path)
    assert snapshot.ec2_instances is None
    assert snapshot.ec2_node_classes is None
    assert snapshot.node_pools is None
    assert snapshot.pods == []


def test_collect_dir_loads_optional_karpenter_manifests(tmp_path: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(_EMPTY_LIST, encoding="utf-8")
    (tmp_path / "ec2nodeclasses.json").write_text(
        '{"kind": "List", "items": [{"metadata": {"name": "general"}}]}', encoding="utf-8"
    )

    only_node_classes = collect_dir(tmp_path)
    assert [item["metadata"]["name"] for item in only_node_classes.ec2_node_classes] == ["general"]
    assert only_node_classes.node_pools is None

    (tmp_path / "nodepools.json").write_text(_EMPTY_LIST, encoding="utf-8")
    both = collect_dir(tmp_path)
    assert len(both.ec2_node_classes) == 1
    assert both.node_pools == []

    (tmp_path / "nodepools.json").write_text('{"kind": "List", "items": [null]}', encoding="utf-8")
    with pytest.raises(ValueError, match="item at index 0"):
        collect_dir(tmp_path)


def test_collect_live_runs_readonly_kubectl_commands_without_shell(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    fake_completed = MagicMock(spec=subprocess.CompletedProcess)
    fake_completed.stdout = empty_list
    fake_completed.stderr = ""
    fake_completed.returncode = 0

    with patch("eks_pulse.collect.subprocess.run", return_value=fake_completed) as mock_run:
        snapshot = collect_live(tmp_path, context="staging-eks")

    assert snapshot.pods == []
    assert mock_run.call_count == len(LIVE_COMMANDS) + len(OPTIONAL_LIVE_COMMANDS)

    for call_args, (filename, expected_base) in zip(
        mock_run.call_args_list, (*LIVE_COMMANDS, *OPTIONAL_LIVE_COMMANDS), strict=True
    ):
        argv = call_args.args[0]
        kwargs = call_args.kwargs
        assert isinstance(argv, list)
        assert argv == [*expected_base, "--context", "staging-eks"]
        assert argv[0] == "kubectl"
        assert argv[1] == "get"
        assert kwargs.get("shell") is False
        assert kwargs.get("check") is True
        assert (tmp_path / filename).is_file()


def test_optional_live_commands_match_the_documented_karpenter_commands() -> None:
    assert OPTIONAL_LIVE_COMMANDS == (
        ("ec2nodeclasses.json", ("kubectl", "get", "ec2nodeclasses", "-o", "json")),
        ("nodepools.json", ("kubectl", "get", "nodepools", "-o", "json")),
    )


@pytest.mark.parametrize("failing", ["ec2nodeclasses", "nodepools", "both"])
def test_collect_live_skips_karpenter_manifests_when_crds_are_absent(
    tmp_path: Path, failing: str
) -> None:
    missing = {"ec2nodeclasses", "nodepools"} if failing == "both" else {failing}
    for filename in ("ec2nodeclasses.json", "nodepools.json"):
        # Stale manifests from an earlier scan of a cluster that had Karpenter installed
        (tmp_path / filename).write_text("{not json", encoding="utf-8")

    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if argv[2] in missing:
            # Verbatim kubectl output when the cluster does not serve the resource type.
            stderr = f'error: the server doesn\'t have a resource type "{argv[2]}"'
            raise subprocess.CalledProcessError(1, argv, stderr=stderr)
        return _completed(_EMPTY_LIST)

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run) as mock_run:
        snapshot = collect_live(tmp_path)

    assert mock_run.call_count == len(LIVE_COMMANDS) + len(OPTIONAL_LIVE_COMMANDS)
    node_classes_collected = "ec2nodeclasses" not in missing
    assert (tmp_path / "ec2nodeclasses.json").is_file() is node_classes_collected
    assert snapshot.ec2_node_classes == ([] if node_classes_collected else None)
    node_pools_collected = "nodepools" not in missing
    assert (tmp_path / "nodepools.json").is_file() is node_pools_collected
    assert snapshot.node_pools == ([] if node_pools_collected else None)


@pytest.mark.parametrize(
    "stderr",
    [
        "Error from server (Forbidden): nodepools.karpenter.sh is forbidden: "
        'User "auditor" cannot list resource "nodepools" in API group '
        '"karpenter.sh" at the cluster scope',
        "error: You must be logged in to the server (Unauthorized)",
    ],
)
def test_collect_live_fails_on_karpenter_errors_other_than_missing_crds(
    tmp_path: Path, stderr: str
) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if argv[2] == "nodepools":
            raise subprocess.CalledProcessError(1, argv, stderr=stderr)
        return _completed(_EMPTY_LIST)

    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="kubectl get nodepools"),
    ):
        collect_live(tmp_path)


def test_collect_live_fails_when_karpenter_collection_times_out(tmp_path: Path) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if argv[2] == "ec2nodeclasses":
            raise subprocess.TimeoutExpired(argv, 60)
        return _completed(_EMPTY_LIST)

    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="timed out after 60s"),
    ):
        collect_live(tmp_path)


def test_collect_live_rejects_flag_like_context(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Invalid kubectl context"):
        collect_live(tmp_path, context="--kubeconfig=/etc/passwd")


def test_cli_exit_code_2_below_min_score_and_writes_report(tmp_path: Path) -> None:
    report_path = tmp_path / "scorecard.html"
    res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--output",
            str(report_path),
            "--min-score",
            "80",
        ],
    )
    assert res.exit_code == 2
    assert report_path.is_file()


def test_cli_exit_code_0_when_score_meets_min_score(tmp_path: Path) -> None:
    report_path = tmp_path / "scorecard.html"
    res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--output",
            str(report_path),
            "--min-score",
            "40",
        ],
    )
    assert res.exit_code == 0
    assert report_path.is_file()


def test_cli_exit_code_1_when_input_dir_missing_or_invalid(tmp_path: Path) -> None:
    no_arg = runner.invoke(app, ["scan"])
    assert no_arg.exit_code == 1

    missing = runner.invoke(app, ["scan", "--input-dir", str(tmp_path / "missing")])
    assert missing.exit_code == 1


def test_cli_json_and_table_formats() -> None:
    json_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--format",
            "json",
            "--min-score",
            "0",
        ],
    )
    assert json_res.exit_code == 0
    parsed = json.loads(json_res.stdout)
    assert "overall_score" in parsed
    assert "security" in parsed["categories"]
    assert "finops" in parsed["categories"]

    table_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--format",
            "table",
            "--expect-karpenter",
            "--min-score",
            "0",
        ],
    )
    assert table_res.exit_code == 0
    assert table_res.stdout.count("eks-pulse Overall Score:") == 1
    assert "Category Summary" in table_res.stdout
    assert "Node Inventory" in table_res.stdout


def test_end_to_end_html_contains_overall_score_and_all_fail_resources(tmp_path: Path) -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    expected_results = [
        *run_security_checks(snapshot),
        *run_finops_checks(snapshot).results,
    ]
    expected_score = compute_score(expected_results)
    fail_resources = {r.resource for r in expected_results if r.status == "FAIL"}
    assert len(fail_resources) >= 5

    report_path = tmp_path / "eks-pulse-report.html"
    cli_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--output",
            str(report_path),
            "--format",
            "html",
            "--min-score",
            "80",
        ],
    )
    assert cli_res.exit_code == 2
    html_text = report_path.read_text(encoding="utf-8")

    assert f"{expected_score.overall_score:.1f}%" in html_text
    for resource_id in fail_resources:
        assert resource_id in html_text
    assert "<script" not in html_text.lower()
    assert "<link" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()
