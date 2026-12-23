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
    OPTIONAL_LIVE_COMMANDS,
    collect_dir,
    collect_live,
)
from eks_pulse.finops import run_finops_checks
from eks_pulse.score import compute_score

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
runner = CliRunner()
_EMPTY_LIST = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})


def _completed(stdout: str = _EMPTY_LIST) -> MagicMock:
    completed = MagicMock(spec=subprocess.CompletedProcess)
    completed.stdout = stdout
    return completed


def test_collect_dir_loads_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    assert len(snapshot.pods) == 2
    assert len(snapshot.nodes) == 2
    assert len(snapshot.namespaces) == 2
    assert len(snapshot.cluster_role_bindings) == 2
    assert snapshot.ec2_instances is not None
    assert len(snapshot.ec2_instances) == 2
    assert len(snapshot.jobs) == 2
    assert len(snapshot.cronjobs) == 2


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


def test_collect_dir_treats_job_manifests_as_optional(tmp_path: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(_EMPTY_LIST, encoding="utf-8")

    assert collect_dir(tmp_path).jobs is None
    assert collect_dir(tmp_path).cronjobs is None

    (tmp_path / "jobs.json").write_text(_EMPTY_LIST, encoding="utf-8")
    snapshot = collect_dir(tmp_path)
    assert snapshot.jobs == []
    assert snapshot.cronjobs is None

    (tmp_path / "jobs.json").write_text('{"items": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError, match="'items' must be a JSON array"):
        collect_dir(tmp_path)


def test_collect_live_runs_readonly_kubectl_commands_without_shell(tmp_path: Path) -> None:
    fake_completed = MagicMock(spec=subprocess.CompletedProcess)
    fake_completed.stdout = _EMPTY_LIST
    fake_completed.stderr = ""
    fake_completed.returncode = 0

    with patch("eks_pulse.collect.subprocess.run", return_value=fake_completed) as mock_run:
        snapshot = collect_live(tmp_path, context="staging-eks")

    all_commands = (*LIVE_COMMANDS, *OPTIONAL_LIVE_COMMANDS)
    assert snapshot.pods == []
    assert snapshot.jobs == []
    assert snapshot.cronjobs == []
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


def test_collect_live_fetches_jobs_and_cronjobs_cluster_wide(tmp_path: Path) -> None:
    with patch("eks_pulse.collect.subprocess.run", return_value=_completed()) as mock_run:
        collect_live(tmp_path)

    argvs = [call.args[0] for call in mock_run.call_args_list]
    assert ["kubectl", "get", "jobs.batch", "-A", "-o", "json"] in argvs
    assert ["kubectl", "get", "cronjobs.batch", "-A", "-o", "json"] in argvs


def test_collect_live_rejects_flag_like_context(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Invalid kubectl context"):
        collect_live(tmp_path, context="--kubeconfig=/etc/passwd")


@pytest.mark.parametrize("failed_resource", ["jobs.batch", "cronjobs.batch"])
@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(
            subprocess.CalledProcessError(
                1,
                "kubectl",
                stderr="Error from server (Forbidden): resource is forbidden at the cluster scope",
            ),
            id="forbidden",
        ),
        pytest.param(
            subprocess.CalledProcessError(
                1,
                "kubectl",
                stderr="Error from server (NotFound): the server could not find the resource",
            ),
            id="missing-api",
        ),
        pytest.param(subprocess.TimeoutExpired("kubectl", 60), id="timeout"),
        pytest.param("{not json", id="invalid-json"),
    ],
)
def test_collect_live_skips_optional_manifest_when_kubectl_fails(
    tmp_path: Path,
    failure: Exception | str,
    failed_resource: str,
) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if failed_resource not in argv:
            return _completed()
        if isinstance(failure, Exception):
            raise failure
        return _completed(failure)

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run):
        snapshot = collect_live(tmp_path, context="staging-eks")

    skipped, kept = (
        ("jobs", "cronjobs") if failed_resource == "jobs.batch" else ("cronjobs", "jobs")
    )
    assert getattr(snapshot, skipped) is None
    assert not (tmp_path / f"{skipped}.json").exists()
    assert getattr(snapshot, kept) == []
    assert (tmp_path / f"{kept}.json").is_file()


def test_collect_live_removes_stale_optional_manifests_when_kubectl_fails(
    tmp_path: Path,
) -> None:
    # Left by an earlier run: each holds a workload SEC-039 would report if loaded.
    for filename, kind in (("jobs.json", "Job"), ("cronjobs.json", "CronJob")):
        stale = {"items": [{"kind": kind, "metadata": {"name": "no-ttl", "namespace": "legacy"}}]}
        (tmp_path / filename).write_text(json.dumps(stale), encoding="utf-8")

    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        if "jobs.batch" in argv or "cronjobs.batch" in argv:
            raise subprocess.CalledProcessError(1, argv, stderr="Error from server (Forbidden)")
        return _completed()

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run):
        snapshot = collect_live(tmp_path)

    assert snapshot.jobs is None
    assert snapshot.cronjobs is None
    assert not (tmp_path / "jobs.json").exists()
    assert not (tmp_path / "cronjobs.json").exists()


def test_collect_live_still_fails_when_a_required_command_fails(tmp_path: Path) -> None:
    def fake_run(argv: list[str], **_kwargs: object) -> MagicMock:
        raise subprocess.CalledProcessError(
            1,
            argv,
            stderr="Error from server (Forbidden): pods is forbidden",
        )

    with (
        patch("eks_pulse.collect.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="pods is forbidden"),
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


def test_cli_reports_sec039_for_violating_jobs_and_cronjobs_only() -> None:
    json_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "json", "--min-score", "0"],
    )
    assert json_res.exit_code == 0
    sec039 = [r for r in json.loads(json_res.stdout)["results"] if r["check_id"] == "SEC-039"]
    assert [(r["resource"], r["status"], r["severity"], r["category"]) for r in sec039] == [
        ("job/legacy/db-migrate-fail", "FAIL", "MEDIUM", "security"),
        ("cronjob/legacy/log-rotate-fail", "FAIL", "MEDIUM", "security"),
    ]

    table_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "table", "--min-score", "0"],
    )
    assert table_res.exit_code == 0
    assert table_res.stdout.count("SEC-039") == 2
    assert "report-sync-clean" not in table_res.stdout
    assert "coredns-reload" not in table_res.stdout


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
    assert html_text.count("SEC-039") == 3
    assert "<script" not in html_text.lower()
    assert "<link" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()
