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
COMPLIANT_PSS_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "pss-logging-compliant"
NONCOMPLIANT_PSS_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "pss-logging-noncompliant"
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


def test_collect_dir_loads_optional_cluster_json_and_validates_shape(tmp_path: Path) -> None:
    compliant = collect_dir(COMPLIANT_PSS_FIXTURE_DIR)
    assert compliant.cluster is not None
    assert compliant.cluster["name"] == "prod-secure-eks"

    small = collect_dir(FIXTURE_DIR)
    assert small.cluster is None

    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    (tmp_path / "cluster.json").write_text(
        json.dumps({"name": "missing-wrapper"}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="expected AWS describe-cluster JSON"):
        collect_dir(tmp_path)

    (tmp_path / "cluster.json").write_text(
        json.dumps({"cluster": "not-an-object"}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="expected AWS describe-cluster JSON"):
        collect_dir(tmp_path)


def test_cli_sec065_compliant_fixture_scores_100_and_exits_0() -> None:
    res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(COMPLIANT_PSS_FIXTURE_DIR),
            "--format",
            "json",
            "--min-score",
            "80",
        ],
    )
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["overall_score"] == 100.0
    assert payload["gate_passed"] is True

    sec065 = {r["resource"]: r for r in payload["results"] if r["check_id"] == "SEC-065"}
    assert set(sec065) == {
        "namespace/payments",
        "namespace/analytics",
        "cluster/prod-secure-eks/control-plane-logging",
        "cluster/prod-secure-eks/secrets-encryption",
    }
    assert all(r["status"] == "PASS" for r in sec065.values())


def test_cli_sec065_noncompliant_fixture_flags_findings_and_remediation(tmp_path: Path) -> None:
    html_path = tmp_path / "noncompliant.html"
    json_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(NONCOMPLIANT_PSS_FIXTURE_DIR),
            "--format",
            "json",
            "--min-score",
            "80",
        ],
    )
    assert json_res.exit_code == 2
    payload = json.loads(json_res.stdout)
    sec065 = {r["resource"]: r for r in payload["results"] if r["check_id"] == "SEC-065"}

    # System namespaces are excluded from SEC-065
    assert "namespace/kube-system" not in sec065
    assert "namespace/kube-public" not in sec065
    assert "namespace/kube-node-lease" not in sec065

    assert sec065["namespace/payments"]["status"] == "PASS"
    assert sec065["namespace/staging"]["status"] == "PASS"
    assert sec065["namespace/gpu-ops"]["status"] == "PASS"
    assert sec065["namespace/unrestricted-app"]["status"] == "FAIL"
    assert sec065["namespace/legacy"]["status"] == "FAIL"
    assert sec065["cluster/prod-legacy-eks/control-plane-logging"]["status"] == "FAIL"
    assert sec065["cluster/prod-legacy-eks/secrets-encryption"]["status"] == "FAIL"

    html_res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(NONCOMPLIANT_PSS_FIXTURE_DIR),
            "--output",
            str(html_path),
            "--format",
            "html",
            "--min-score",
            "80",
        ],
    )
    assert html_res.exit_code == 2
    html_text = html_path.read_text(encoding="utf-8")
    assert "SEC-065" in html_text
    assert "kubectl label ns legacy" in html_text
    assert "aws eks update-cluster-config --name prod-legacy-eks" in html_text
    assert "aws eks associate-encryption-config --cluster-name prod-legacy-eks" in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()


def test_cli_sec065_partial_logging_warns_end_to_end(tmp_path: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename in ("pods.json", "nodes.json", "clusterrolebindings.json"):
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")

    (tmp_path / "namespaces.json").write_text(
        json.dumps(
            {
                "apiVersion": "v1",
                "kind": "List",
                "items": [
                    {"metadata": {"name": "kube-system"}},
                    {
                        "metadata": {
                            "name": "app",
                            "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                        }
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "cluster.json").write_text(
        json.dumps(
            {
                "cluster": {
                    "name": "staging-eks",
                    "logging": {
                        "clusterLogging": [
                            {"types": ["audit"], "enabled": True},
                            {"types": ["api", "authenticator"], "enabled": False},
                        ]
                    },
                    "encryptionConfig": [
                        {
                            "resources": ["secrets"],
                            "provider": {
                                "keyArn": (
                                    "arn:aws:kms:us-east-1:111122223333:"
                                    "key/1234abcd-12ab-34cd-56ef-1234567890ab"
                                )
                            },
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(tmp_path), "--format", "json", "--min-score", "0"],
    )
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    sec065 = {r["resource"]: r for r in payload["results"] if r["check_id"] == "SEC-065"}
    assert "namespace/kube-system" not in sec065
    assert sec065["namespace/app"]["status"] == "PASS"
    assert sec065["cluster/staging-eks/control-plane-logging"]["status"] == "WARN"
    assert sec065["cluster/staging-eks/secrets-encryption"]["status"] == "PASS"


def test_cli_deterministic_rendering_across_formats() -> None:
    for fmt in ("json", "html", "table"):
        first = runner.invoke(
            app,
            [
                "scan",
                "--input-dir",
                str(NONCOMPLIANT_PSS_FIXTURE_DIR),
                "--format",
                fmt,
                "--min-score",
                "0",
            ],
        )
        second = runner.invoke(
            app,
            [
                "scan",
                "--input-dir",
                str(NONCOMPLIANT_PSS_FIXTURE_DIR),
                "--format",
                fmt,
                "--min-score",
                "0",
            ],
        )
        assert first.exit_code == 0
        assert second.exit_code == 0
        assert first.stdout == second.stdout
