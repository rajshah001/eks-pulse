"""Unit tests for collectors, mocked live collection, CLI exit codes, and end-to-end HTML."""

from __future__ import annotations

import html
import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import CHECK_DESCRIPTIONS, run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import LIVE_COMMANDS, OPTIONAL_LIVE_COMMANDS, collect_dir, collect_live
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
KARPENTER_SECURE_DIR = Path(__file__).parent / "fixtures" / "karpenter-secure"
KARPENTER_MISCONFIGURED_DIR = Path(__file__).parent / "fixtures" / "karpenter-misconfigured"
KARPENTER_NOT_INSTALLED_DIR = Path(__file__).parent / "fixtures" / "karpenter-not-installed"
runner = CliRunner()
EMPTY_LIST = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})


def _completed_process(stdout: str) -> MagicMock:
    completed = MagicMock(spec=subprocess.CompletedProcess)
    completed.stdout = stdout
    completed.stderr = ""
    completed.returncode = 0
    return completed


def _karpenter_list(kind: str, name: str) -> str:
    return json.dumps(
        {
            "apiVersion": "karpenter.sh/v1",
            "kind": f"{kind}List",
            "items": [{"apiVersion": "karpenter.sh/v1", "kind": kind, "metadata": {"name": name}}],
        }
    )


def _kubectl_stub(optional_error: str = "") -> Callable[..., subprocess.CompletedProcess]:
    """Stand in for subprocess.run; optional Karpenter lookups fail with optional_error."""
    optional_argv = [list(base) for _, base in OPTIONAL_LIVE_COMMANDS]

    def run(argv: list[str], **_: object) -> MagicMock:
        if optional_error and any(argv[: len(base)] == base for base in optional_argv):
            raise subprocess.CalledProcessError(1, argv, stderr=optional_error)
        return _completed_process(EMPTY_LIST)

    return run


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


def test_collect_dir_loads_optional_karpenter_manifests(tmp_path: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(EMPTY_LIST, encoding="utf-8")
    (tmp_path / "ec2nodeclasses.json").write_text(
        _karpenter_list("EC2NodeClass", "default"), encoding="utf-8"
    )
    (tmp_path / "nodepools.json").write_text(
        _karpenter_list("NodePool", "general"), encoding="utf-8"
    )

    snapshot = collect_dir(tmp_path)
    assert [nc["metadata"]["name"] for nc in snapshot.ec2_node_classes] == ["default"]
    assert [np["metadata"]["name"] for np in snapshot.node_pools] == ["general"]


def test_collect_dir_without_karpenter_manifests_reports_them_absent(tmp_path: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(EMPTY_LIST, encoding="utf-8")

    snapshot = collect_dir(tmp_path)
    assert snapshot.ec2_node_classes is None
    assert snapshot.node_pools is None


def test_collect_live_runs_readonly_kubectl_commands_without_shell(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    fake_completed = MagicMock(spec=subprocess.CompletedProcess)
    fake_completed.stdout = empty_list
    fake_completed.stderr = ""
    fake_completed.returncode = 0

    with patch("eks_pulse.collect.subprocess.run", return_value=fake_completed) as mock_run:
        snapshot = collect_live(tmp_path, context="staging-eks")

    assert snapshot.pods == []
    all_commands = LIVE_COMMANDS + OPTIONAL_LIVE_COMMANDS
    assert mock_run.call_count == len(all_commands)

    for call_args, (filename, expected_base) in zip(
        mock_run.call_args_list, all_commands, strict=True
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
        'error: the server doesn\'t have a resource type "nodepools"',
        "Error from server (NotFound): the server could not find the requested resource",
    ],
)
def test_collect_live_tolerates_missing_karpenter_crds(tmp_path: Path, stderr: str) -> None:
    stale = tmp_path / "nodepools.json"
    stale.write_text(_karpenter_list("NodePool", "stale"), encoding="utf-8")

    with patch("eks_pulse.collect.subprocess.run", side_effect=_kubectl_stub(stderr)):
        snapshot = collect_live(tmp_path)

    assert snapshot.pods == []
    assert snapshot.ec2_node_classes is None
    assert snapshot.node_pools is None
    assert (tmp_path / "pods.json").is_file()
    assert not (tmp_path / "ec2nodeclasses.json").exists()
    assert not stale.exists()


@pytest.mark.parametrize(
    "stderr",
    [
        "Error from server (Forbidden): nodepools.karpenter.sh is forbidden",
        "error: You must be logged in to the server (Unauthorized)",
    ],
)
def test_collect_live_fails_when_karpenter_manifests_cannot_be_read(
    tmp_path: Path, stderr: str
) -> None:
    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=_kubectl_stub(stderr)),
        pytest.raises(RuntimeError, match="failed"),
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


def _scan_json(input_dir: Path) -> tuple[int, dict]:
    result = runner.invoke(app, ["scan", "--input-dir", str(input_dir), "--format", "json"])
    assert result.exit_code in (0, 2), result.output
    return result.exit_code, json.loads(result.stdout)


def _sec064(payload: dict) -> dict[str, tuple[str, str]]:
    return {
        r["resource"]: (r["status"], r["detail"])
        for r in payload["results"]
        if r["check_id"] == "SEC-064"
    }


def test_cli_karpenter_secure_fixture_passes_sec064_and_gate() -> None:
    exit_code, payload = _scan_json(KARPENTER_SECURE_DIR)
    assert exit_code == 0
    assert payload["overall_score"] == 100.0
    assert {resource: status for resource, (status, _) in _sec064(payload).items()} == {
        "ec2nodeclass/default": "PASS",
        "nodepool/general": "PASS",
    }


def test_cli_karpenter_misconfigured_fixture_fails_sec064_and_gate() -> None:
    exit_code, payload = _scan_json(KARPENTER_MISCONFIGURED_DIR)
    assert exit_code == 2
    assert payload["gate_passed"] is False
    assert payload["overall_score"] == 75.6

    sec064 = _sec064(payload)
    assert {resource: status for resource, (status, _) in sec064.items()} == {
        "ec2nodeclass/default": "FAIL",
        "ec2nodeclass/gpu": "FAIL",
        "ec2nodeclass/no-ebs": "WARN",
        "nodepool/general": "FAIL",
        "nodepool/bounded": "PASS",
    }
    assert sec064["ec2nodeclass/default"] == (
        "FAIL",
        "metadataOptions.httpTokens must be 'required' (got 'optional'); "
        "metadataOptions.httpPutResponseHopLimit must be 1 (got 2).",
    )
    assert sec064["ec2nodeclass/gpu"] == (
        "FAIL",
        "metadataOptions.httpTokens must be 'required' (got unset); "
        "blockDeviceMappings[].ebs.encrypted must be true (1/2 are not).",
    )
    assert sec064["nodepool/general"] == (
        "FAIL",
        "spec.limits is missing. Set spec.limits (for example cpu and memory) "
        "to bound autoscaling cost.",
    )


def test_cli_karpenter_not_installed_fixture_emits_no_sec064() -> None:
    exit_code, payload = _scan_json(KARPENTER_NOT_INSTALLED_DIR)
    assert exit_code == 0
    assert payload["overall_score"] == 100.0
    assert _sec064(payload) == {}

    # The cluster is identical to the secure one apart from its Karpenter manifests.
    _, secure = _scan_json(KARPENTER_SECURE_DIR)
    assert payload["results"] == [r for r in secure["results"] if r["check_id"] != "SEC-064"]


def test_cli_karpenter_table_and_html_show_sec064_findings(tmp_path: Path) -> None:
    table = runner.invoke(
        app,
        ["scan", "--input-dir", str(KARPENTER_MISCONFIGURED_DIR), "--format", "table"],
    )
    assert table.exit_code == 2
    assert "eks-pulse Overall Score: 75.6% (11 PASS, 1 WARN, 3 FAIL) | Gate (80%): FAIL" in (
        table.stdout
    )
    assert table.stdout.count("SEC-064") == 4
    for resource in (
        "ec2nodeclass/default",
        "ec2nodeclass/gpu",
        "ec2nodeclass/no-ebs",
        "nodepool/general",
    ):
        assert resource in table.stdout

    report_path = tmp_path / "karpenter.html"
    html_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(KARPENTER_MISCONFIGURED_DIR),
            "--output",
            str(report_path),
        ],
    )
    assert html_res.exit_code == 2
    html_text = report_path.read_text(encoding="utf-8")
    assert CHECK_DESCRIPTIONS["SEC-064"][2] in html_text
    # Every finding keeps its full remediation guidance in the HTML report.
    for status, detail in _sec064(_scan_json(KARPENTER_MISCONFIGURED_DIR)[1]).values():
        if status != "PASS":
            assert html.escape(detail, quote=True) in html_text
