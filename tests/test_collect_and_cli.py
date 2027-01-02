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
from eks_pulse.collect import LIVE_COMMANDS, REQUIRED_MANIFEST_FILES, collect_dir, collect_live
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
IMDS_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "imds-netpol-cluster"
runner = CliRunner()


def test_collect_dir_loads_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    assert len(snapshot.pods) == 2
    assert len(snapshot.nodes) == 2
    assert len(snapshot.namespaces) == 2
    assert len(snapshot.cluster_role_bindings) == 2
    assert snapshot.network_policies is not None
    assert len(snapshot.network_policies) == 2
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
    assert snapshot.network_policies == []
    assert snapshot.cluster_metadata is None
    assert snapshot.pods == []


def test_collect_dir_allows_legacy_snapshot_without_networkpolicies_and_loads_metadata(
    tmp_path: Path,
) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename in REQUIRED_MANIFEST_FILES:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    snapshot = collect_dir(tmp_path)
    assert snapshot.network_policies is None
    assert snapshot.cluster_metadata is None

    (tmp_path / "cluster_metadata.json").write_text(
        json.dumps({"vpc_cni_network_policy_enabled": True}),
        encoding="utf-8",
    )
    snapshot_with_meta = collect_dir(tmp_path)
    assert snapshot_with_meta.cluster_metadata == {"vpc_cni_network_policy_enabled": True}

    (tmp_path / "cluster_metadata.json").write_text(json.dumps(["bad"]), encoding="utf-8")
    with pytest.raises(ValueError, match="expected a JSON object"):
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
    assert "SEC-066" in html_text
    assert "169.254.169.254/32" in html_text


def test_imds_netpol_cluster_fixture_end_to_end(tmp_path: Path) -> None:
    snapshot = collect_dir(IMDS_FIXTURE_DIR)
    sec_results = [r for r in run_security_checks(snapshot) if r.check_id == "SEC-066"]
    by_ns = {r.resource: r for r in sec_results}

    assert set(by_ns) == {
        "namespace/unprotected-ns",
        "namespace/ingress-only-ns",
        "namespace/open-imds-ns",
        "namespace/egress-only-ns",
        "namespace/hardened-ns",
    }
    assert by_ns["namespace/unprotected-ns"].status == "FAIL"
    assert by_ns["namespace/ingress-only-ns"].status == "FAIL"
    assert by_ns["namespace/open-imds-ns"].status == "FAIL"
    assert by_ns["namespace/egress-only-ns"].status == "WARN"
    assert by_ns["namespace/hardened-ns"].status == "PASS"
    assert "VPC CNI network policy enforcement enabled (strict mode)" in (
        by_ns["namespace/hardened-ns"].detail
    )

    json_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(IMDS_FIXTURE_DIR),
            "--format",
            "json",
            "--min-score",
            "0",
        ],
    )
    assert json_res.exit_code == 0
    payload = json.loads(json_res.stdout)
    sec066_json = {
        item["resource"]: item for item in payload["results"] if item["check_id"] == "SEC-066"
    }
    assert "remediation" in sec066_json["namespace/unprotected-ns"]
    assert "169.254.169.254/32" in sec066_json["namespace/unprotected-ns"]["remediation"]
    assert "remediation" not in sec066_json["namespace/hardened-ns"]

    # CLI --exclude-namespace and --target-namespace flags
    excluded_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(IMDS_FIXTURE_DIR),
            "--format",
            "json",
            "--exclude-namespace",
            "unprotected-ns",
            "--min-score",
            "0",
        ],
    )
    assert excluded_res.exit_code == 0
    excluded_sec066 = {
        item["resource"]
        for item in json.loads(excluded_res.stdout)["results"]
        if item["check_id"] == "SEC-066"
    }
    assert "namespace/unprotected-ns" not in excluded_sec066

    targeted_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(IMDS_FIXTURE_DIR),
            "--format",
            "json",
            "--target-namespace",
            "kube-system",
            "--min-score",
            "0",
        ],
    )
    assert targeted_res.exit_code == 0
    targeted_sec066 = [
        item for item in json.loads(targeted_res.stdout)["results"] if item["check_id"] == "SEC-066"
    ]
    assert [item["resource"] for item in targeted_sec066] == ["namespace/kube-system"]
    assert targeted_sec066[0]["status"] == "FAIL"

    # HTML scorecard remains strictly self-contained with remediation YAML embedded
    html_path = tmp_path / "imds-scorecard.html"
    html_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(IMDS_FIXTURE_DIR),
            "--output",
            str(html_path),
            "--format",
            "html",
            "--min-score",
            "0",
        ],
    )
    assert html_res.exit_code == 0
    html_text = html_path.read_text(encoding="utf-8")
    assert "Remediation YAML" in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()


def test_cli_checks_catalog_and_remediation() -> None:
    list_res = runner.invoke(app, ["checks"])
    assert list_res.exit_code == 0
    assert "SEC-066" in list_res.stdout
    assert "SEC-001" in list_res.stdout
    assert "FIN-004" in list_res.stdout

    rem_res = runner.invoke(app, ["checks", "--check-id", "sec-066", "--remediation"])
    assert rem_res.exit_code == 0
    assert "SEC-066" in rem_res.stdout
    assert "kind: NetworkPolicy" in rem_res.stdout
    assert "169.254.169.254/32" in rem_res.stdout

    json_res = runner.invoke(
        app,
        ["checks", "--check-id", "SEC-066", "--remediation", "--format", "json"],
    )
    assert json_res.exit_code == 0
    data = json.loads(json_res.stdout)
    assert len(data["checks"]) == 1
    assert data["checks"][0]["check_id"] == "SEC-066"
    assert "default-deny-all" in data["checks"][0]["remediation"]

    bad_res = runner.invoke(app, ["checks", "--check-id", "SEC-999"])
    assert bad_res.exit_code == 1
