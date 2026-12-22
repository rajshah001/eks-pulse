"""Unit tests for the Karpenter NodePool snapshot loader, live read, and SEC-011 check."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import CHECK_DESCRIPTIONS, check_karpenter_nodepools, run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import (
    KARPENTER_LIVE_COMMAND,
    KARPENTER_NODEPOOLS_FILENAME,
    LIVE_COMMANDS,
    ClusterSnapshot,
    collect_dir,
    collect_live,
)
from eks_pulse.score import compute_score

runner = CliRunner()

_EMPTY_LIST = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})


def _nodepool(
    name: str = "default",
    metadata_options: dict | None = None,
    **template_spec: object,
) -> dict:
    """Build a NodePool whose ``spec.template.spec`` holds ``metadata_options`` and extras."""
    spec: dict = dict(template_spec)
    if metadata_options is not None:
        spec["metadataOptions"] = metadata_options
    return {
        "apiVersion": "karpenter.sh/v1",
        "kind": "NodePool",
        "metadata": {"name": name},
        "spec": {"template": {"spec": spec}},
    }


def _check(nodepool: dict) -> object:
    """Run SEC-011 on one NodePool and return its single result."""
    (result,) = check_karpenter_nodepools([nodepool])
    return result


def _write_required_manifests(directory: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (directory / filename).write_text(_EMPTY_LIST, encoding="utf-8")


def _write_nodepools(directory: Path, payload: object) -> None:
    (directory / KARPENTER_NODEPOOLS_FILENAME).write_text(json.dumps(payload), encoding="utf-8")


def _scan_json(directory: Path) -> tuple[int, dict]:
    """Scan ``directory`` as JSON behind a 100% gate and return (exit_code, payload)."""
    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(directory), "--format", "json", "--min-score", "100"],
    )
    assert res.exit_code in (0, 2), res.output
    return res.exit_code, json.loads(res.stdout)


# --- SEC-011: Karpenter NodePool instance metadata exposure ---


def test_sec011_absent_or_empty_input_gives_no_results() -> None:
    # No karpenter_nodepools.json, or an empty list: the check is skipped, never failed.
    assert check_karpenter_nodepools(None) == []
    assert check_karpenter_nodepools([]) == []


def test_sec011_fails_when_http_tokens_is_optional() -> None:
    for tokens in ("Optional", "optional", "OPTIONAL"):
        result = _check(_nodepool("imds-v1", {"httpTokens": tokens, "httpPutResponseHopLimit": 1}))
        assert result.check_id == "SEC-011"
        assert result.severity == "MEDIUM"
        assert result.category == "security"
        assert result.resource == "nodepool/imds-v1"
        assert result.status == "FAIL"
        assert "httpTokens=optional" in result.detail


def test_sec011_warns_on_hop_limit_above_one() -> None:
    result = _check(_nodepool("wide-hop", {"httpTokens": "required", "httpPutResponseHopLimit": 2}))
    assert result.status == "WARN"
    assert "httpPutResponseHopLimit=2" in result.detail


def test_sec011_warns_when_ssh_local_port_is_set() -> None:
    result = _check(_nodepool("ssh", {"httpTokens": "required"}, ssh={"localPort": 22}))
    assert result.status == "WARN"
    assert "ssh.localPort" in result.detail


@pytest.mark.parametrize(
    "nodepool",
    [
        pytest.param(
            _nodepool("explicit", {"httpTokens": "Required", "httpPutResponseHopLimit": 1}),
            id="explicit",
        ),
        # Karpenter defaults to httpTokens=required and a hop limit of 1.
        pytest.param(_nodepool("defaults"), id="omitted-metadata-options"),
        pytest.param(_nodepool("tokens-only", {"httpTokens": "required"}), id="tokens-only"),
        pytest.param(_nodepool("empty-ssh", {"httpTokens": "required"}, ssh={}), id="empty-ssh"),
        pytest.param(
            _nodepool("null-ssh", {"httpTokens": "required"}, ssh={"localPort": None}),
            id="null-local-port",
        ),
    ],
)
def test_sec011_passes_required_tokens_with_one_hop_limit(nodepool: dict) -> None:
    assert _check(nodepool).status == "PASS"


def test_sec011_fail_outranks_warn_and_warn_lists_every_reason() -> None:
    failing = _check(
        _nodepool(
            "bad",
            {"httpTokens": "optional", "httpPutResponseHopLimit": 3},
            ssh={"localPort": 2222},
        )
    )
    assert failing.status == "FAIL"
    assert "httpTokens=optional" in failing.detail
    assert "httpPutResponseHopLimit" not in failing.detail
    assert "ssh.localPort" not in failing.detail

    warning = _check(
        _nodepool(
            "wide", {"httpTokens": "required", "httpPutResponseHopLimit": 2}, ssh={"localPort": 22}
        )
    )
    assert warning.status == "WARN"
    assert "httpPutResponseHopLimit=2" in warning.detail
    assert "ssh.localPort" in warning.detail


def test_sec011_malformed_nodepools_never_crash_or_flag() -> None:
    odd_shapes = [
        {},
        {"metadata": "nameless", "spec": "not-an-object"},
        _nodepool("tokens-not-string", {"httpTokens": ["optional"]}),
        _nodepool("tokens-unknown", {"httpTokens": "sometimes"}),
        _nodepool("hop-not-number", {"httpTokens": "required", "httpPutResponseHopLimit": "2"}),
        _nodepool("hop-bool", {"httpTokens": "required", "httpPutResponseHopLimit": True}),
        {
            "metadata": {"name": "options-not-object"},
            "spec": {"template": {"spec": {"metadataOptions": "optional"}}},
        },
        _nodepool("ssh-not-object", {"httpTokens": "required"}, ssh="localPort"),
    ]
    results = [check_karpenter_nodepools([shape])[0] for shape in odd_shapes]
    assert [r.status for r in results] == ["PASS"] * len(odd_shapes)
    assert results[0].resource == "nodepool/unknown-nodepool"


def test_sec011_emits_one_result_per_nodepool_in_order() -> None:
    results = check_karpenter_nodepools(
        [
            _nodepool("clean", {"httpTokens": "required"}),
            _nodepool("legacy", {"httpTokens": "optional"}),
        ]
    )
    assert [(r.resource, r.status) for r in results] == [
        ("nodepool/clean", "PASS"),
        ("nodepool/legacy", "FAIL"),
    ]


def test_sec011_is_registered_and_picked_up_by_run_security_checks() -> None:
    assert CHECK_DESCRIPTIONS["SEC-011"][:2] == ("security", "MEDIUM")

    def _snapshot(karpenter_nodepools: list[dict] | None) -> ClusterSnapshot:
        return ClusterSnapshot(
            pods=[],
            nodes=[],
            namespaces=[],
            cluster_role_bindings=[],
            karpenter_nodepools=karpenter_nodepools,
        )

    assert not any(r.check_id == "SEC-011" for r in run_security_checks(_snapshot(None)))
    assert not any(r.check_id == "SEC-011" for r in run_security_checks(_snapshot([])))

    flagged = run_security_checks(_snapshot([_nodepool("legacy", {"httpTokens": "optional"})]))
    assert [(r.check_id, r.status) for r in flagged] == [("SEC-011", "FAIL")]
    summary = compute_score(flagged)
    assert (summary.total, summary.failed, summary.overall_score) == (1, 1, 0.0)


# --- Snapshot loading ---


def test_collect_dir_missing_file_leaves_none(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    assert collect_dir(tmp_path).karpenter_nodepools is None


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        pytest.param(
            {"apiVersion": "karpenter.sh/v1", "kind": "NodePoolList", "items": []},
            [],
            id="empty-list",
        ),
        pytest.param({"items": [_nodepool()]}, [_nodepool()], id="list-object"),
        pytest.param([_nodepool()], [_nodepool()], id="bare-array"),
    ],
)
def test_collect_dir_loads_nodepools_file(
    tmp_path: Path, payload: object, expected: list[dict]
) -> None:
    _write_required_manifests(tmp_path)
    _write_nodepools(tmp_path, payload)
    assert collect_dir(tmp_path).karpenter_nodepools == expected


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("{not json", id="invalid-json"),
        pytest.param('{"kind": "NodePoolList"}', id="missing-items"),
        pytest.param('{"items": {}}', id="items-not-array"),
        pytest.param(f'{{"items": [{json.dumps(_nodepool())}, "default"]}}', id="item-not-object"),
    ],
)
def test_collect_dir_rejects_malformed_nodepools_file(tmp_path: Path, text: str) -> None:
    _write_required_manifests(tmp_path)
    (tmp_path / KARPENTER_NODEPOOLS_FILENAME).write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=KARPENTER_NODEPOOLS_FILENAME):
        collect_dir(tmp_path)


# --- Live collection ---


def _collect_live_with(
    output_dir: Path, nodepool_read: str | Exception
) -> tuple[ClusterSnapshot, object]:
    """Run collect_live behind a fake kubectl whose NodePool read returns or raises."""

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
        if "nodepools.karpenter.sh" in argv:
            if isinstance(nodepool_read, Exception):
                raise nodepool_read
            return subprocess.CompletedProcess(argv, 0, stdout=nodepool_read, stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout=_EMPTY_LIST, stderr="")

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run) as mock_run:
        return collect_live(output_dir, context="staging-eks"), mock_run


def test_collect_live_reads_nodepools_when_crd_is_installed(tmp_path: Path) -> None:
    nodepool_list = json.dumps(
        {"apiVersion": "karpenter.sh/v1", "kind": "NodePoolList", "items": [_nodepool()]}
    )

    snapshot, mock_run = _collect_live_with(tmp_path, nodepool_list)

    assert snapshot.karpenter_nodepools == [_nodepool()]
    filename, base_argv = KARPENTER_LIVE_COMMAND
    assert (tmp_path / filename).read_text(encoding="utf-8") == nodepool_list
    assert mock_run.call_count == len(LIVE_COMMANDS) + 1
    argv = mock_run.call_args_list[-1].args[0]
    kwargs = mock_run.call_args_list[-1].kwargs
    assert argv == [*base_argv, "--context", "staging-eks"]
    assert argv[:2] == ["kubectl", "get"]
    assert kwargs.get("shell") is False
    assert kwargs.get("check") is True


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(
            subprocess.CalledProcessError(
                1, "kubectl", stderr='error: the server doesn\'t have a resource type "nodepools"'
            ),
            id="crd-absent",
        ),
        pytest.param(
            subprocess.CalledProcessError(1, "kubectl", stderr="Forbidden"), id="forbidden"
        ),
        pytest.param(subprocess.TimeoutExpired("kubectl", 60), id="timeout"),
    ],
)
def test_collect_live_skips_nodepools_when_optional_read_fails(
    tmp_path: Path, failure: Exception
) -> None:
    snapshot, _ = _collect_live_with(tmp_path, failure)

    assert snapshot.karpenter_nodepools is None
    assert not (tmp_path / KARPENTER_NODEPOOLS_FILENAME).exists()
    # The required manifests are still collected and returned.
    assert snapshot.pods == []


# --- End to end ---


def test_cli_skips_sec011_when_nodepools_file_is_missing_or_empty(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)

    exit_code, payload = _scan_json(tmp_path)
    assert payload["results"] == []
    assert (payload["overall_score"], exit_code) == (100.0, 0)

    _write_nodepools(tmp_path, {"kind": "NodePoolList", "items": []})
    exit_code, payload = _scan_json(tmp_path)
    assert payload["results"] == []
    assert (payload["overall_score"], exit_code) == (100.0, 0)


def test_cli_reports_sec011_from_nodepool_snapshot(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    _write_nodepools(
        tmp_path,
        [
            _nodepool("clean", {"httpTokens": "required", "httpPutResponseHopLimit": 1}),
            _nodepool("legacy", {"httpTokens": "optional"}),
        ],
    )

    exit_code, payload = _scan_json(tmp_path)

    assert [(r["resource"], r["status"]) for r in payload["results"]] == [
        ("nodepool/clean", "PASS"),
        ("nodepool/legacy", "FAIL"),
    ]
    assert payload["totals"] == {"total": 2, "passed": 1, "warned": 0, "failed": 1}
    assert (payload["gate_passed"], exit_code) == (False, 2)


def test_cli_exits_1_on_malformed_nodepools_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    _write_nodepools(tmp_path, {"items": {}})

    res = runner.invoke(app, ["scan", "--input-dir", str(tmp_path), "--format", "json"])

    assert res.exit_code == 1
    assert "'items' must be a JSON array" in res.output
