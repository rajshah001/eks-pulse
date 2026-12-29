"""Unit tests for collectors, mocked live collection, CLI exit codes, and end-to-end HTML."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import CHECK_DESCRIPTIONS, run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import LIVE_COMMANDS, collect_dir, collect_live
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
EKS_CLUSTER_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "eks-cluster"
EKS_DESCRIBE_CLUSTER_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "eks-describe-cluster"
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


def test_collect_dir_loads_optional_cluster_json(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    assert collect_dir(tmp_path).cluster is None

    cluster_path = tmp_path / "cluster.json"
    cluster_path.write_text(json.dumps({"cluster": {"name": "prod"}}), encoding="utf-8")
    assert collect_dir(tmp_path).cluster == {"name": "prod"}

    cluster_path.write_text(json.dumps({"clusters": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="'cluster' object"):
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


def test_cli_reports_sec058_for_eks_cluster_fixture(tmp_path: Path) -> None:
    scan_args = ["scan", "--input-dir", str(EKS_CLUSTER_FIXTURE_DIR), "--min-score", "0"]

    json_res = runner.invoke(app, [*scan_args, "--format", "json"])
    assert json_res.exit_code == 0
    results = json.loads(json_res.stdout)["results"]
    assert [(r["check_id"], r["severity"], r["status"]) for r in results] == [
        ("SEC-058", "HIGH", "FAIL")
    ]
    assert results[0]["resource"] == "cluster/prod-us-east-1"
    assert results[0]["category"] == "security"

    table_res = runner.invoke(app, [*scan_args, "--format", "table"])
    assert table_res.exit_code == 0
    assert table_res.stdout.count("SEC-058") == 1

    report_path = tmp_path / "scorecard.html"
    html_res = runner.invoke(
        app, ["scan", "--input-dir", str(EKS_CLUSTER_FIXTURE_DIR), "--output", str(report_path)]
    )
    assert html_res.exit_code == 2  # the only result is a FAIL, below the default 80% gate
    html_text = report_path.read_text(encoding="utf-8")
    assert "SEC-058" in html_text
    assert CHECK_DESCRIPTIONS["SEC-058"][2] in html_text


def test_cli_sec058_passing_cluster_meets_gate(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshot"
    shutil.copytree(EKS_CLUSTER_FIXTURE_DIR, snapshot_dir)
    shutil.copyfile(
        EKS_DESCRIBE_CLUSTER_FIXTURE_DIR / "pass_private.json", snapshot_dir / "cluster.json"
    )

    res = runner.invoke(
        app, ["scan", "--input-dir", str(snapshot_dir), "--output", str(tmp_path / "r.html")]
    )

    assert res.exit_code == 0
    assert "Overall score: 100.0% (1 PASS, 0 WARN, 0 FAIL)" in res.stdout
