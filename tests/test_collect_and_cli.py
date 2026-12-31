"""Unit tests for collectors, mocked live collection, CLI exit codes, and end-to-end HTML."""

from __future__ import annotations

import json
import subprocess
from html import escape
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import LIVE_COMMANDS, collect_dir, collect_live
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
    assert len(snapshot.service_accounts) == 3
    assert snapshot.iam_roles is None
    assert snapshot.ec2_instances is not None
    assert len(snapshot.ec2_instances) == 2


def test_collect_dir_iam_roles_optional_and_accepts_get_role_list_roles_and_array(
    tmp_path: Path,
) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        if filename != "serviceaccounts.json":
            (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    with pytest.raises(FileNotFoundError, match="serviceaccounts.json"):
        collect_dir(tmp_path)

    (tmp_path / "serviceaccounts.json").write_text(empty_list, encoding="utf-8")
    snapshot = collect_dir(tmp_path)
    assert snapshot.service_accounts == []
    assert snapshot.iam_roles is None

    role = {"RoleName": "s3-reader", "Arn": "arn:aws:iam::111122223333:role/s3-reader"}
    iam_path = tmp_path / "iam_roles.json"
    for document in ({"Role": role}, {"Roles": [role]}, [role]):
        iam_path.write_text(json.dumps(document), encoding="utf-8")
        assert collect_dir(tmp_path).iam_roles == [role]

    for malformed in ('{"Roles": "s3-reader"}', "[1]", '{"Account": {}}', "[] []"):
        iam_path.write_text(malformed, encoding="utf-8")
        with pytest.raises(ValueError):
            collect_dir(tmp_path)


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


IRSA_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "irsa-cluster"
# ServiceAccounts without an IRSA annotation, or bound to a role without an EKS OIDC
# grant, produce no SEC-062 result at all.
EXPECTED_IRSA_STATUSES = {
    "serviceaccount/payments/s3-reader": "PASS",
    "serviceaccount/payments/invoice-worker": "WARN",
    "serviceaccount/payments/queue-poller": "WARN",
    "serviceaccount/legacy/cluster-reader": "FAIL",
    "serviceaccount/legacy/aud-only": "FAIL",
    "serviceaccount/legacy/report-generator": "WARN",
}
CLUSTER_READER_REMEDIATION = (
    '{"StringEquals": {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:sub": '
    '"system:serviceaccount:legacy:cluster-reader", '
    '"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:aud": "sts.amazonaws.com"}}'
)


def test_sec062_statuses_and_skips_through_run_security_checks() -> None:
    snapshot = collect_dir(IRSA_FIXTURE_DIR)
    assert len(snapshot.service_accounts) == 9
    assert len(snapshot.iam_roles) == 6

    results = {r.resource: r for r in run_security_checks(snapshot) if r.check_id == "SEC-062"}
    assert {resource: r.status for resource, r in results.items()} == EXPECTED_IRSA_STATUSES
    assert all(r.severity == "HIGH" and r.category == "security" for r in results.values())
    assert CLUSTER_READER_REMEDIATION in results["serviceaccount/legacy/cluster-reader"].detail
    # The remediation block names the ServiceAccount being reported on.
    assert CLUSTER_READER_REMEDIATION not in results["serviceaccount/legacy/aud-only"].detail
    missing_export = results["serviceaccount/legacy/report-generator"].detail
    assert "aws iam get-role --role-name report-generator --output json" in missing_export


def test_sec062_cli_json_html_and_table_carry_full_remediation(tmp_path: Path) -> None:
    scan_args = ["scan", "--input-dir", str(IRSA_FIXTURE_DIR), "--min-score", "0"]

    json_res = runner.invoke(app, [*scan_args, "--format", "json"])
    assert json_res.exit_code == 0
    payload = json.loads(json_res.stdout)
    sec062 = {r["resource"]: r for r in payload["results"] if r["check_id"] == "SEC-062"}
    assert {resource: r["status"] for resource, r in sec062.items()} == EXPECTED_IRSA_STATUSES
    assert CLUSTER_READER_REMEDIATION in sec062["serviceaccount/legacy/cluster-reader"]["detail"]

    report_path = tmp_path / "irsa-report.html"
    html_res = runner.invoke(app, [*scan_args, "--format", "html", "--output", str(report_path)])
    assert html_res.exit_code == 0
    html_text = report_path.read_text(encoding="utf-8")
    assert '<td class="mono">SEC-062</td>' in html_text
    for result in sec062.values():
        if result["status"] != "PASS":
            # The whole finding, including its exact remediation block, reaches the report.
            assert f"<td>{escape(result['detail'], quote=True)}</td>" in html_text

    table_res = runner.invoke(app, [*scan_args, "--format", "table"])
    assert table_res.exit_code == 0
    assert "SEC-062" in table_res.stdout
