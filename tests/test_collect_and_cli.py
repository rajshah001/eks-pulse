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
    AWS_AUTH_COMMAND,
    AWS_AUTH_FILENAME,
    LIVE_COMMANDS,
    collect_dir,
    collect_live,
)
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
runner = CliRunner()


def test_collect_dir_loads_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    assert len(snapshot.pods) == 2
    assert len(snapshot.nodes) == 2
    assert len(snapshot.namespaces) == 2
    assert len(snapshot.cluster_role_bindings) == 2
    assert snapshot.ec2_instances is not None
    assert len(snapshot.ec2_instances) == 2
    assert snapshot.aws_auth is not None
    assert set(snapshot.aws_auth["data"]) == {"mapUsers", "mapRoles"}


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
    assert snapshot.aws_auth is None
    assert snapshot.pods == []


def test_collect_dir_loads_optional_aws_auth_configmap(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")
    aws_auth_path = tmp_path / AWS_AUTH_FILENAME

    aws_auth_path.write_text('{"data": {"mapUsers": "|\\n"}}', encoding="utf-8")
    assert collect_dir(tmp_path).aws_auth == {"data": {"mapUsers": "|\n"}}

    # What a shell redirect of `kubectl get ... --ignore-not-found` leaves behind.
    aws_auth_path.write_text("", encoding="utf-8")
    assert collect_dir(tmp_path).aws_auth is None

    aws_auth_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="expected a ConfigMap JSON object"):
        collect_dir(tmp_path)


def _fake_completed(argv: list[str], stdout: str) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")


def test_collect_live_runs_readonly_kubectl_commands_without_shell(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    fake_completed = MagicMock(spec=subprocess.CompletedProcess)
    fake_completed.stdout = empty_list
    fake_completed.stderr = ""
    fake_completed.returncode = 0

    with patch("eks_pulse.collect.subprocess.run", return_value=fake_completed) as mock_run:
        snapshot = collect_live(tmp_path, context="staging-eks")

    expected_calls = (*LIVE_COMMANDS, (AWS_AUTH_FILENAME, AWS_AUTH_COMMAND))
    assert snapshot.pods == []
    assert mock_run.call_count == len(expected_calls)

    for call_args, (filename, expected_base) in zip(
        mock_run.call_args_list, expected_calls, strict=True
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


def test_collect_live_saves_aws_auth_configmap(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    configmap = json.dumps({"kind": "ConfigMap", "data": {"mapRoles": "|-\n"}})
    outputs = iter([empty_list, empty_list, empty_list, empty_list, configmap])

    with patch(
        "eks_pulse.collect.subprocess.run",
        side_effect=lambda argv, **_: _fake_completed(argv, next(outputs)),
    ):
        snapshot = collect_live(tmp_path)

    assert snapshot.aws_auth == {"kind": "ConfigMap", "data": {"mapRoles": "|-\n"}}


def test_collect_live_tolerates_missing_aws_auth_configmap(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    stale = tmp_path / AWS_AUTH_FILENAME
    stale.write_text('{"data": {"mapUsers": "|\\n"}}', encoding="utf-8")

    def kubectl(argv: list[str], **_: object) -> subprocess.CompletedProcess:
        missing = argv[2] == "configmap"
        return _fake_completed(argv, "" if missing else empty_list)

    with patch("eks_pulse.collect.subprocess.run", side_effect=kubectl):
        snapshot = collect_live(tmp_path)

    assert snapshot.aws_auth is None
    assert not stale.exists()


def test_collect_live_fails_loudly_when_aws_auth_read_is_denied(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    allowed = [_fake_completed(["kubectl"], empty_list) for _ in LIVE_COMMANDS]
    denied = subprocess.CalledProcessError(1, "kubectl", stderr="Error from server (Forbidden)")

    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=[*allowed, denied]),
        pytest.raises(RuntimeError, match="Forbidden"),
    ):
        collect_live(tmp_path)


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


def test_cli_reports_sec043_from_fixture_in_json_and_table() -> None:
    json_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "json", "--min-score", "0"],
    )
    assert json_res.exit_code == 0
    sec043 = [r for r in json.loads(json_res.stdout)["results"] if r["check_id"] == "SEC-043"]
    assert sorted(r["status"] for r in sec043) == ["FAIL", "FAIL", "PASS", "PASS"]
    assert {r["resource"] for r in sec043 if r["status"] == "FAIL"} == {
        "kube-system/aws-auth/mapUsers/arn:aws:iam::111122223333:user_platform-admin-fail",
        "kube-system/aws-auth/mapRoles/arn:aws:iam::111122223333:role_platform-admin-role-fail",
    }

    table_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "table", "--min-score", "0"],
    )
    assert table_res.exit_code == 0
    assert "SEC-043" in table_res.stdout


def test_cli_skips_sec043_when_aws_auth_configmap_is_absent(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    res = runner.invoke(
        app, ["scan", "--input-dir", str(tmp_path), "--format", "json", "--min-score", "0"]
    )

    assert res.exit_code == 0
    assert not [r for r in json.loads(res.stdout)["results"] if r["check_id"] == "SEC-043"]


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
