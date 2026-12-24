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
from eks_pulse.collect import (
    KARPENTER_EC2NODECLASSES_FILENAME,
    KARPENTER_LIVE_COMMAND,
    LIVE_COMMANDS,
    collect_dir,
    collect_live,
)
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
runner = CliRunner()

_EMPTY_LIST_JSON = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
_KARPENTER_RESOURCE = "ec2nodeclasses.karpenter.k8s.aws"


def _completed_process(stdout: str, stderr: str = "", returncode: int = 0) -> MagicMock:
    fake = MagicMock(spec=subprocess.CompletedProcess)
    fake.stdout = stdout
    fake.stderr = stderr
    fake.returncode = returncode
    return fake


def test_collect_dir_loads_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    assert len(snapshot.pods) == 2
    assert len(snapshot.nodes) == 2
    assert len(snapshot.namespaces) == 2
    assert len(snapshot.cluster_role_bindings) == 2
    assert snapshot.ec2_instances is not None
    assert len(snapshot.ec2_instances) == 2
    assert snapshot.karpenter_ec2nodeclasses is not None
    assert len(snapshot.karpenter_ec2nodeclasses) == 2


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


def test_collect_dir_treats_karpenter_ec2nodeclasses_as_optional(tmp_path: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(_EMPTY_LIST_JSON, encoding="utf-8")

    assert collect_dir(tmp_path).karpenter_ec2nodeclasses is None

    nodeclass_path = tmp_path / KARPENTER_EC2NODECLASSES_FILENAME
    nodeclass_path.write_text(_EMPTY_LIST_JSON, encoding="utf-8")
    assert collect_dir(tmp_path).karpenter_ec2nodeclasses == []

    nodeclass_path.write_text('{"items": [{"metadata": {"name": "general"}}]}', encoding="utf-8")
    assert collect_dir(tmp_path).karpenter_ec2nodeclasses == [{"metadata": {"name": "general"}}]

    nodeclass_path.write_text('{"items": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError, match="'items' must be a JSON array"):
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
    assert snapshot.karpenter_ec2nodeclasses == []
    # Four required reads plus the optional Karpenter EC2NodeClass read.
    assert mock_run.call_count == len(LIVE_COMMANDS) + 1

    for call_args, (filename, expected_base) in zip(
        mock_run.call_args_list, (*LIVE_COMMANDS, KARPENTER_LIVE_COMMAND), strict=True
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


@pytest.mark.parametrize(
    "stderr",
    [
        'error: the server doesn\'t have a resource type "ec2nodeclasses" '
        'in group "karpenter.k8s.aws"\n',
        "Error from server (NotFound): the server could not find the requested resource\n",
        "Error from server (NoResourceFound): the server could not find the requested resource\n",
    ],
)
def test_collect_live_skips_karpenter_read_when_crd_is_missing(tmp_path: Path, stderr: str) -> None:
    stale_path = tmp_path / KARPENTER_EC2NODECLASSES_FILENAME
    stale_path.write_text('{"items": [{"metadata": {"name": "stale"}}]}', encoding="utf-8")

    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if _KARPENTER_RESOURCE in argv:
            raise subprocess.CalledProcessError(1, argv, stderr=stderr)
        return _completed_process(_EMPTY_LIST_JSON)

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run):
        snapshot = collect_live(tmp_path)

    assert snapshot.karpenter_ec2nodeclasses is None
    assert not stale_path.exists()


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (
            subprocess.CalledProcessError(
                1,
                ["kubectl"],
                stderr=(
                    "Error from server (Forbidden): ec2nodeclasses.karpenter.k8s.aws is forbidden: "
                    'User "viewer" cannot list resource "ec2nodeclasses" '
                    'in API group "karpenter.k8s.aws"\n'
                ),
            ),
            r"Command kubectl get ec2nodeclasses\.karpenter\.k8s\.aws -o json failed \(exit 1\): "
            r"Error from server \(Forbidden\)",
        ),
        (subprocess.TimeoutExpired(["kubectl"], 60), "timed out after 60s"),
    ],
)
def test_collect_live_raises_when_karpenter_read_fails_for_another_reason(
    tmp_path: Path, failure: Exception, message: str
) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if _KARPENTER_RESOURCE in argv:
            raise failure
        return _completed_process(_EMPTY_LIST_JSON)

    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match=message),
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
    assert "SEC-043" in table_res.stdout


def test_cli_output_wires_sec043_from_fixture_and_registry() -> None:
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
    sec043 = [res for res in json.loads(json_res.stdout)["results"] if res["check_id"] == "SEC-043"]
    assert [(res["resource"], res["status"]) for res in sec043] == [
        ("ec2nodeclass/general-encrypted-clean", "PASS"),
        ("ec2nodeclass/legacy-unencrypted-fail", "FAIL"),
    ]

    findings = [res for res in sec043 if res["status"] != "PASS"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "blockDeviceMappings[0]" in findings[0]["detail"]

    table_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--format",
            "table",
            "--min-score",
            "0",
        ],
    )
    assert table_res.exit_code == 0
    assert "SEC-043" in table_res.stdout
    assert "ec2nodeclass/legacy-unencrypted-fail" in table_res.stdout

    html_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--format",
            "html",
            "--min-score",
            "0",
        ],
    )
    assert html_res.exit_code == 0
    assert CHECK_DESCRIPTIONS["SEC-043"][2] in html_res.stdout


def test_cli_skips_sec043_without_an_ec2nodeclass_snapshot(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshot"
    shutil.copytree(FIXTURE_DIR, snapshot_dir)
    nodeclass_path = snapshot_dir / KARPENTER_EC2NODECLASSES_FILENAME
    nodeclass_path.unlink()

    for nodeclass_json in (None, _EMPTY_LIST_JSON):
        if nodeclass_json is not None:
            nodeclass_path.write_text(nodeclass_json, encoding="utf-8")
        res = runner.invoke(
            app,
            [
                "scan",
                "--input-dir",
                str(snapshot_dir),
                "--format",
                "json",
                "--min-score",
                "0",
            ],
        )
        assert res.exit_code == 0
        results = json.loads(res.stdout)["results"]
        assert [r for r in results if r["check_id"] == "SEC-043"] == []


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
