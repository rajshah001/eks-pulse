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


def _write_required_manifests(directory: Path) -> None:
    """Write empty versions of every required manifest file into ``directory``."""
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (directory / filename).write_text(empty_list, encoding="utf-8")


def test_collect_dir_loads_optional_network_policies_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    policy = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny", "namespace": "payments"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
    }
    policies_path = tmp_path / "networkpolicies.json"

    policies_path.write_text(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": [policy]}),
        encoding="utf-8",
    )
    snapshot = collect_dir(tmp_path)
    assert snapshot.network_policies == [policy]

    # A bare JSON array is accepted as well, matching the other Kubernetes manifests.
    policies_path.write_text(json.dumps([policy]), encoding="utf-8")
    assert collect_dir(tmp_path).network_policies == [policy]


def test_collect_dir_allows_missing_optional_network_policies_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)

    snapshot = collect_dir(tmp_path)
    assert snapshot.network_policies is None


def test_collect_dir_rejects_malformed_network_policies_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    policies_path = tmp_path / "networkpolicies.json"

    policies_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON in"):
        collect_dir(tmp_path)

    policies_path.write_text(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": {}}),
        encoding="utf-8",
    )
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


def _write_clean_snapshot(directory: Path) -> None:
    """Write a snapshot whose single Running pod passes every other security check."""
    _write_required_manifests(directory)
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "api", "namespace": "payments", "labels": {"app": "api"}},
        "spec": {
            "serviceAccountName": "api-sa",
            "automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True},
            "containers": [
                {
                    "name": "api",
                    "securityContext": {
                        "privileged": False,
                        "allowPrivilegeEscalation": False,
                    },
                    "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
                }
            ],
        },
        "status": {"phase": "Running"},
    }
    namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "payments",
            "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
        },
    }
    (directory / "pods.json").write_text(json.dumps({"items": [pod]}), encoding="utf-8")
    (directory / "namespaces.json").write_text(
        json.dumps({"items": [namespace]}),
        encoding="utf-8",
    )


def _write_network_policies(directory: Path, policies: list[dict]) -> None:
    (directory / "networkpolicies.json").write_text(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": policies}),
        encoding="utf-8",
    )


def _scan_json(directory: Path) -> tuple[int, dict]:
    """Scan ``directory`` as JSON behind a 100% gate and return (exit_code, payload)."""
    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(directory), "--format", "json", "--min-score", "100"],
    )
    assert res.exit_code in (0, 2), res.output
    return res.exit_code, json.loads(res.stdout)


def _sec009_results(payload: dict) -> list[dict]:
    return [r for r in payload["results"] if r["check_id"] == "SEC-009"]


def test_cli_skips_sec009_when_network_policies_file_is_missing(tmp_path: Path) -> None:
    _write_clean_snapshot(tmp_path)

    exit_code, payload = _scan_json(tmp_path)

    assert _sec009_results(payload) == []
    # A missing file skips the check instead of failing it: the gate still passes.
    assert payload["overall_score"] == 100.0
    assert payload["gate_passed"] is True
    assert exit_code == 0


def test_cli_sec009_passes_when_ingress_policy_selects_pod(tmp_path: Path) -> None:
    _write_clean_snapshot(tmp_path)
    _write_network_policies(
        tmp_path,
        [
            {
                "metadata": {"name": "allow-api", "namespace": "payments"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "api"}},
                    "policyTypes": ["Ingress"],
                },
            }
        ],
    )

    exit_code, payload = _scan_json(tmp_path)

    sec009 = _sec009_results(payload)
    assert [(r["resource"], r["status"]) for r in sec009] == [("payments/api", "PASS")]
    assert sec009[0]["severity"] == "MEDIUM"
    assert sec009[0]["category"] == "security"
    assert payload["overall_score"] == 100.0
    assert exit_code == 0


def test_cli_sec009_fails_when_no_ingress_policy_selects_pod(tmp_path: Path) -> None:
    _write_clean_snapshot(tmp_path)
    _write_network_policies(
        tmp_path,
        [
            {
                "metadata": {"name": "egress-only", "namespace": "payments"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "api"}},
                    "policyTypes": ["Egress"],
                },
            }
        ],
    )

    exit_code, payload = _scan_json(tmp_path)

    sec009 = _sec009_results(payload)
    assert [(r["resource"], r["status"]) for r in sec009] == [("payments/api", "FAIL")]
    assert "not selected by any ingress NetworkPolicy" in sec009[0]["detail"]
    # One failed MEDIUM check costs 2 of 21 weight units: 19/21 = 90.5%.
    assert payload["overall_score"] == 90.5
    assert payload["gate_passed"] is False
    assert exit_code == 2

    # The finding reaches the HTML scorecard under its registered description.
    html_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(tmp_path), "--format", "html", "--min-score", "100"],
    )
    assert html_res.exit_code == 2
    assert "90.5%" in html_res.stdout
    assert "Pod not selected by any ingress NetworkPolicy" in html_res.stdout
    assert "payments/api" in html_res.stdout
