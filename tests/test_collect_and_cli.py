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
from eks_pulse.collect import (
    LIVE_COMMANDS,
    OPTIONAL_COMMANDS,
    REQUIRED_COMMANDS,
    ClusterSnapshot,
    collect_dir,
    collect_live,
)
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
RBAC_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "rbac-pod-exec"
SEC052_FAILING_RESOURCES = frozenset(
    {
        "clusterrole/ci-exec-debug",
        "clusterrole/support-portforward",
        "role/prod/attach-debugger",
        "role/dev/wildcard-admin",
    }
)
runner = CliRunner()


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
    assert snapshot.pods == []


def test_collect_live_runs_readonly_kubectl_commands_without_shell(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    fake_completed = MagicMock(spec=subprocess.CompletedProcess)
    fake_completed.stdout = empty_list
    fake_completed.stderr = ""
    fake_completed.returncode = 0

    with patch("eks_pulse.collect.subprocess.run", return_value=fake_completed) as mock_run:
        snapshot = collect_live(tmp_path, context="staging-eks")

    assert snapshot.pods == []
    assert mock_run.call_count == len(LIVE_COMMANDS)

    for call_args, (filename, expected_base) in zip(
        mock_run.call_args_list, LIVE_COMMANDS, strict=True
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


# --- Optional RBAC role manifests and SEC-052 ---


def test_collect_dir_defaults_absent_rbac_manifests_to_empty_lists() -> None:
    # The legacy fixture predates RBAC role collection and carries no role manifests.
    snapshot = collect_dir(FIXTURE_DIR)
    assert snapshot.cluster_roles == []
    assert snapshot.roles == []
    assert snapshot.role_bindings == []
    assert not [r for r in run_security_checks(snapshot) if r.check_id == "SEC-052"]

    # Snapshots built without the new fields get independent empty lists, never a shared one.
    def bare() -> ClusterSnapshot:
        return ClusterSnapshot(pods=[], nodes=[], namespaces=[], cluster_role_bindings=[])

    assert bare().cluster_roles == []
    assert bare().cluster_roles is not bare().cluster_roles


def test_collect_dir_loads_optional_rbac_manifests() -> None:
    snapshot = collect_dir(RBAC_FIXTURE_DIR)
    assert len(snapshot.cluster_roles) == 7
    assert len(snapshot.roles) == 6
    assert len(snapshot.role_bindings) == 6
    assert snapshot.ec2_instances is None


@pytest.mark.parametrize(
    "payload",
    ['{"items": [', '{"items": "not-a-list"}', '["not-an-object"]'],
)
def test_collect_dir_rejects_invalid_present_rbac_manifest(tmp_path: Path, payload: str) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in REQUIRED_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")
    (tmp_path / "roles.json").write_text(payload, encoding="utf-8")

    # An optional manifest that is present but broken must fail loudly, not silently skip SEC-052.
    with pytest.raises(ValueError, match=r"roles\.json"):
        collect_dir(tmp_path)


def test_collect_live_saves_and_loads_optional_rbac_manifests(tmp_path: Path) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        completed = MagicMock(spec=subprocess.CompletedProcess)
        items = [{"kind": "ClusterRole", "metadata": {"name": "ci-exec-debug"}}]
        completed.stdout = json.dumps(
            {
                "apiVersion": "v1",
                "kind": "List",
                "items": items if argv[2] == "clusterroles" else [],
            }
        )
        completed.stderr = ""
        completed.returncode = 0
        return completed

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run):
        snapshot = collect_live(tmp_path)

    assert [role["metadata"]["name"] for role in snapshot.cluster_roles] == ["ci-exec-debug"]
    assert snapshot.roles == []
    assert snapshot.role_bindings == []
    for filename, _ in OPTIONAL_COMMANDS:
        assert (tmp_path / filename).is_file()


def test_cli_live_scan_exits_1_when_optional_rbac_command_fails(tmp_path: Path) -> None:
    # "Optional" means optional offline only: a live collection that could not read the
    # RBAC roles must fail the scan rather than silently report no SEC-052 findings.
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if argv[2] == "clusterroles":
            raise subprocess.CalledProcessError(1, argv, stderr="Error from server (Forbidden)")
        completed = MagicMock(spec=subprocess.CompletedProcess)
        completed.stdout = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
        completed.stderr = ""
        completed.returncode = 0
        return completed

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run):
        res = runner.invoke(app, ["scan", "--live", "--input-dir", str(tmp_path)])

    assert res.exit_code == 1
    assert "kubectl get clusterroles -o json" in res.output
    assert "Forbidden" in res.output


def test_cli_scores_sec052_from_rbac_manifests_in_every_format(tmp_path: Path) -> None:
    json_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(RBAC_FIXTURE_DIR), "--format", "json", "--min-score", "0"],
    )
    assert json_res.exit_code == 0
    sec052 = {
        r["resource"]: r
        for r in json.loads(json_res.stdout)["results"]
        if r["check_id"] == "SEC-052"
    }
    failing = {res for res, r in sec052.items() if r["status"] == "FAIL"}
    assert failing == SEC052_FAILING_RESOURCES
    assert len(sec052) == 10
    assert {r["severity"] for r in sec052.values()} == {"HIGH"}
    assert sec052["clusterrole/ci-exec-debug"]["detail"] == (
        "ClusterRole grants create on pods/exec; "
        "bound to Group:contractors, User:bob, ServiceAccount:dev/ci-runner."
    )
    assert sec052["role/dev/wildcard-admin"]["detail"] == (
        "Role grants * on pods/exec, pods/attach, pods/portforward, pods/proxy; "
        "bound to ServiceAccount:dev/deploy-bot."
    )

    report_path = tmp_path / "scorecard.html"
    html_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(RBAC_FIXTURE_DIR),
            "--output",
            str(report_path),
            "--min-score",
            "80",
        ],
    )
    assert html_res.exit_code == 2
    html_text = report_path.read_text(encoding="utf-8")
    assert "RBAC role grants pods/exec, attach, portforward, or proxy access" in html_text
    for resource in SEC052_FAILING_RESOURCES:
        assert resource in html_text
    # Built-in and system roles are skipped, so they never appear as resources.
    assert "clusterrole/edit" not in html_text
    assert "role/kube-system/" not in html_text

    table_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(RBAC_FIXTURE_DIR), "--format", "table", "--min-score", "0"],
    )
    assert table_res.exit_code == 0
    assert "SEC-052" in table_res.stdout
    assert "ci-exec-debug" in table_res.stdout


def test_cli_emits_no_sec052_for_legacy_snapshot_without_rbac_manifests() -> None:
    res = runner.invoke(
        app, ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "json", "--min-score", "0"]
    )
    assert res.exit_code == 0
    assert not [r for r in json.loads(res.stdout)["results"] if r["check_id"] == "SEC-052"]
