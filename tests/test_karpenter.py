"""Unit tests for the Karpenter EC2NodeClass snapshot loader, live read, and SEC-011 check."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_karpenter_ec2nodeclasses,
    run_security_checks,
)
from eks_pulse.cli import app
from eks_pulse.collect import (
    KARPENTER_EC2NODECLASSES_FILENAME,
    KARPENTER_LIVE_COMMAND,
    LIVE_COMMANDS,
    ClusterSnapshot,
    collect_dir,
    collect_live,
)
from eks_pulse.score import compute_score

runner = CliRunner()

_EMPTY_LIST = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})

# What `kubectl get` returns for a class that never set metadataOptions: the API server
# fills in the EC2NodeClass CRD defaults.
_CRD_DEFAULTS = {
    "httpEndpoint": "enabled",
    "httpProtocolIPv6": "disabled",
    "httpPutResponseHopLimit": 1,
    "httpTokens": "required",
}

_FAIL_DETAIL = "EC2NodeClass sets metadataOptions.httpTokens=optional, allowing IMDSv1."

_DEFAULTS_DETAIL = (
    "EC2NodeClass relies on the CRD default for metadataOptions.httpTokens "
    "(required, so IMDSv2) and relies on the CRD default for httpPutResponseHopLimit (1 on v1)."
)


def _nodeclass(name: str = "default", metadata_options: dict | None = None) -> dict:
    """Build an EC2NodeClass, omitting ``spec.metadataOptions`` when it is ``None``."""
    spec: dict = {"amiSelectorTerms": [{"alias": "al2023@latest"}], "role": "KarpenterNodeRole"}
    if metadata_options is not None:
        spec["metadataOptions"] = metadata_options
    return {
        "apiVersion": "karpenter.k8s.aws/v1",
        "kind": "EC2NodeClass",
        "metadata": {"name": name},
        "spec": spec,
    }


def _check(nodeclass: dict) -> object:
    """Run SEC-011 on one EC2NodeClass and return its single result."""
    (result,) = check_karpenter_ec2nodeclasses([nodeclass])
    return result


def _write_required_manifests(directory: Path) -> None:
    for filename, _ in LIVE_COMMANDS:
        (directory / filename).write_text(_EMPTY_LIST, encoding="utf-8")


def _write_ec2nodeclasses(directory: Path, payload: object) -> None:
    (directory / KARPENTER_EC2NODECLASSES_FILENAME).write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _scan_json(directory: Path) -> tuple[int, dict]:
    """Scan ``directory`` as JSON behind a 100% gate and return (exit_code, payload)."""
    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(directory), "--format", "json", "--min-score", "100"],
    )
    assert res.exit_code in (0, 2), res.output
    return res.exit_code, json.loads(res.stdout)


# --- SEC-011: Karpenter EC2NodeClass instance metadata exposure ---


def test_sec011_absent_or_empty_input_gives_no_results() -> None:
    # No karpenter_ec2nodeclasses.json, or an empty list: the check is skipped, never failed.
    assert check_karpenter_ec2nodeclasses(None) == []
    assert check_karpenter_ec2nodeclasses([]) == []


@pytest.mark.parametrize("tokens", ["optional", "Optional", "OPTIONAL"])
def test_sec011_fails_when_http_tokens_is_optional(tokens: str) -> None:
    result = _check(_nodeclass("imds-v1", {"httpTokens": tokens, "httpPutResponseHopLimit": 1}))

    assert result.check_id == "SEC-011"
    assert result.severity == "MEDIUM"
    assert result.category == "security"
    assert result.resource == "ec2nodeclass/imds-v1"
    assert result.status == "FAIL"
    assert result.detail == _FAIL_DETAIL


def test_sec011_fail_outranks_warn() -> None:
    result = _check(_nodeclass("bad", {"httpTokens": "optional", "httpPutResponseHopLimit": 3}))

    assert result.status == "FAIL"
    assert result.detail == _FAIL_DETAIL


@pytest.mark.parametrize("hop_limit", [2, 64, 2.5])
def test_sec011_warns_on_hop_limit_above_one(hop_limit: object) -> None:
    result = _check(
        _nodeclass("wide-hop", {"httpTokens": "required", "httpPutResponseHopLimit": hop_limit})
    )

    assert result.status == "WARN"
    assert result.detail == (
        f"EC2NodeClass sets metadataOptions.httpPutResponseHopLimit={hop_limit}, "
        "exposing instance metadata beyond one hop."
    )


@pytest.mark.parametrize(
    ("metadata_options", "detail"),
    [
        pytest.param(
            {"httpTokens": "required", "httpPutResponseHopLimit": 1},
            "EC2NodeClass requires IMDSv2 (metadataOptions.httpTokens=required) "
            "and sets httpPutResponseHopLimit=1.",
            id="both-explicit",
        ),
        pytest.param(
            {"httpTokens": "Required"},
            "EC2NodeClass requires IMDSv2 (metadataOptions.httpTokens=required) "
            "and relies on the CRD default for httpPutResponseHopLimit (1 on v1).",
            id="tokens-explicit",
        ),
        pytest.param(
            {"httpPutResponseHopLimit": 1},
            "EC2NodeClass relies on the CRD default for metadataOptions.httpTokens "
            "(required, so IMDSv2) and sets httpPutResponseHopLimit=1.",
            id="hop-explicit",
        ),
        pytest.param(None, _DEFAULTS_DETAIL, id="metadata-options-omitted"),
        pytest.param({}, _DEFAULTS_DETAIL, id="empty-metadata-options"),
        pytest.param({"httpEndpoint": "enabled"}, _DEFAULTS_DETAIL, id="http-tokens-omitted"),
        pytest.param({"httpTokens": None}, _DEFAULTS_DETAIL, id="http-tokens-null"),
    ],
)
def test_sec011_pass_detail_reports_only_what_the_object_sets(
    metadata_options: dict | None, detail: str
) -> None:
    result = _check(_nodeclass("defaulted", metadata_options))

    assert (result.status, result.detail) == ("PASS", detail)
    if "httpTokens" not in (metadata_options or {}):
        assert "requires" not in result.detail


@pytest.mark.parametrize(
    ("metadata_options", "unrecognized"),
    [
        pytest.param({"httpTokens": "sometimes"}, "httpTokens=sometimes", id="unknown-tokens"),
        pytest.param({"httpTokens": ["optional"]}, "httpTokens=unknown", id="tokens-not-a-string"),
        pytest.param({"httpTokens": ""}, "httpTokens=unknown", id="empty-tokens"),
        pytest.param(
            {"httpPutResponseHopLimit": "2"}, "httpPutResponseHopLimit=2", id="hop-not-a-number"
        ),
        pytest.param(
            {"httpPutResponseHopLimit": True}, "httpPutResponseHopLimit=unknown", id="hop-bool"
        ),
        pytest.param(
            {"httpTokens": "sometimes", "httpPutResponseHopLimit": "2"},
            "httpTokens=sometimes, httpPutResponseHopLimit=2",
            id="both",
        ),
    ],
)
def test_sec011_warns_on_values_it_cannot_interpret(
    metadata_options: dict, unrecognized: str
) -> None:
    result = _check(_nodeclass("odd", metadata_options))

    assert (result.status, result.detail) == (
        "WARN",
        f"EC2NodeClass sets metadataOptions values eks-pulse does not recognize: {unrecognized}.",
    )


def test_sec011_warns_on_a_wide_hop_limit_before_an_unrecognized_value() -> None:
    result = _check(_nodeclass("odd", {"httpTokens": "sometimes", "httpPutResponseHopLimit": 2}))

    assert result.status == "WARN"
    assert "httpPutResponseHopLimit=2, exposing instance metadata beyond one hop" in result.detail


def test_sec011_sanitizes_untrusted_names_and_values() -> None:
    result = _check(
        _nodeclass("evil\n</td><script>alert(1)</script>", {"httpTokens": "<b>sometimes</b>"})
    )

    assert result.resource == "ec2nodeclass/evil_td_script_alert_1_script"
    assert "httpTokens=b_sometimes_b" in result.detail
    assert "<" not in result.detail


@pytest.mark.parametrize(
    "nodeclass",
    [
        pytest.param({}, id="empty-object"),
        pytest.param({"metadata": "nameless", "spec": "not-an-object"}, id="non-object-fields"),
        pytest.param({"metadata": {"name": "<>"}}, id="name-that-sanitizes-to-nothing"),
        pytest.param(
            {"spec": {"metadataOptions": "optional"}}, id="metadata-options-not-an-object"
        ),
    ],
)
def test_sec011_treats_malformed_objects_as_unset(nodeclass: dict) -> None:
    result = _check(nodeclass)

    assert (result.status, result.resource) == ("PASS", "ec2nodeclass/unknown-ec2nodeclass")


def test_sec011_emits_one_result_per_nodeclass_in_order() -> None:
    results = check_karpenter_ec2nodeclasses(
        [
            _nodeclass("clean", _CRD_DEFAULTS),
            _nodeclass("legacy", {"httpTokens": "optional"}),
            _nodeclass("wide", {"httpTokens": "required", "httpPutResponseHopLimit": 2}),
        ]
    )

    assert [(r.resource, r.status) for r in results] == [
        ("ec2nodeclass/clean", "PASS"),
        ("ec2nodeclass/legacy", "FAIL"),
        ("ec2nodeclass/wide", "WARN"),
    ]


def test_sec011_is_registered_and_picked_up_by_run_security_checks() -> None:
    assert CHECK_DESCRIPTIONS["SEC-011"] == (
        "security",
        "MEDIUM",
        "Karpenter EC2NodeClass allows IMDSv1 or exposes instance metadata beyond one hop",
    )

    def _snapshot(karpenter_ec2nodeclasses: list[dict] | None) -> ClusterSnapshot:
        return ClusterSnapshot(
            pods=[],
            nodes=[],
            namespaces=[],
            cluster_role_bindings=[],
            karpenter_ec2nodeclasses=karpenter_ec2nodeclasses,
        )

    assert not any(r.check_id == "SEC-011" for r in run_security_checks(_snapshot(None)))
    assert not any(r.check_id == "SEC-011" for r in run_security_checks(_snapshot([])))

    flagged = run_security_checks(_snapshot([_nodeclass("legacy", {"httpTokens": "optional"})]))
    assert [(r.check_id, r.status) for r in flagged] == [("SEC-011", "FAIL")]
    summary = compute_score(flagged)
    assert (summary.total, summary.failed, summary.overall_score) == (1, 1, 0.0)


# --- Snapshot loading ---


def test_collect_dir_missing_file_leaves_none(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    assert collect_dir(tmp_path).karpenter_ec2nodeclasses is None


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        pytest.param(
            {"apiVersion": "karpenter.k8s.aws/v1", "kind": "EC2NodeClassList", "items": []},
            [],
            id="empty-list",
        ),
        pytest.param({"items": [_nodeclass()]}, [_nodeclass()], id="list-object"),
        pytest.param([_nodeclass()], [_nodeclass()], id="bare-array"),
    ],
)
def test_collect_dir_loads_ec2nodeclasses_file(
    tmp_path: Path, payload: object, expected: list[dict]
) -> None:
    _write_required_manifests(tmp_path)
    _write_ec2nodeclasses(tmp_path, payload)

    assert collect_dir(tmp_path).karpenter_ec2nodeclasses == expected


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("{not json", id="invalid-json"),
        pytest.param('{"kind": "EC2NodeClassList"}', id="missing-items"),
        pytest.param('{"items": {}}', id="items-not-array"),
        pytest.param(f'{{"items": [{json.dumps(_nodeclass())}, "default"]}}', id="item-not-object"),
    ],
)
def test_collect_dir_rejects_malformed_ec2nodeclasses_file(tmp_path: Path, text: str) -> None:
    _write_required_manifests(tmp_path)
    (tmp_path / KARPENTER_EC2NODECLASSES_FILENAME).write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match=KARPENTER_EC2NODECLASSES_FILENAME):
        collect_dir(tmp_path)


# --- Live collection ---


def test_live_command_reads_ec2nodeclasses() -> None:
    assert KARPENTER_EC2NODECLASSES_FILENAME == "karpenter_ec2nodeclasses.json"
    assert KARPENTER_LIVE_COMMAND == (
        KARPENTER_EC2NODECLASSES_FILENAME,
        ("kubectl", "get", "ec2nodeclasses.karpenter.k8s.aws", "-o", "json"),
    )


def _collect_live_with(
    output_dir: Path, nodeclass_read: str | Exception
) -> tuple[ClusterSnapshot, object]:
    """Run collect_live behind a fake kubectl whose EC2NodeClass read returns or raises."""

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
        if "ec2nodeclasses.karpenter.k8s.aws" in argv:
            if isinstance(nodeclass_read, Exception):
                raise nodeclass_read
            return subprocess.CompletedProcess(argv, 0, stdout=nodeclass_read, stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout=_EMPTY_LIST, stderr="")

    with patch("eks_pulse.collect.subprocess.run", side_effect=fake_run) as mock_run:
        return collect_live(output_dir, context="staging-eks"), mock_run


def test_collect_live_reads_ec2nodeclasses_when_crd_is_installed(tmp_path: Path) -> None:
    nodeclass_list = json.dumps(
        {"apiVersion": "karpenter.k8s.aws/v1", "kind": "EC2NodeClassList", "items": [_nodeclass()]}
    )
    # Left behind by an earlier live run; a successful read replaces it.
    _write_ec2nodeclasses(tmp_path, {"items": [_nodeclass("stale", {"httpTokens": "optional"})]})

    snapshot, mock_run = _collect_live_with(tmp_path, nodeclass_list)

    assert snapshot.karpenter_ec2nodeclasses == [_nodeclass()]
    filename, base_argv = KARPENTER_LIVE_COMMAND
    assert (tmp_path / filename).read_text(encoding="utf-8") == nodeclass_list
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
                1,
                "kubectl",
                stderr='error: the server doesn\'t have a resource type "ec2nodeclasses"',
            ),
            id="crd-absent",
        ),
        pytest.param(
            subprocess.CalledProcessError(1, "kubectl", stderr="Forbidden"), id="forbidden"
        ),
        pytest.param(subprocess.TimeoutExpired("kubectl", 60), id="timeout"),
    ],
)
def test_collect_live_skips_ec2nodeclasses_when_optional_read_fails(
    tmp_path: Path, failure: Exception
) -> None:
    snapshot, _ = _collect_live_with(tmp_path, failure)

    assert snapshot.karpenter_ec2nodeclasses is None
    assert not (tmp_path / KARPENTER_EC2NODECLASSES_FILENAME).exists()
    # The required manifests are still collected and returned.
    assert snapshot.pods == []


def test_collect_live_drops_a_stale_snapshot_when_optional_read_fails(tmp_path: Path) -> None:
    # An earlier `--live --input-dir` run saved a class that has since been deleted.
    _write_ec2nodeclasses(tmp_path, {"items": [_nodeclass("gone", {"httpTokens": "optional"})]})

    snapshot, _ = _collect_live_with(
        tmp_path, subprocess.CalledProcessError(1, "kubectl", stderr="no resource type")
    )

    assert snapshot.karpenter_ec2nodeclasses is None
    assert not (tmp_path / KARPENTER_EC2NODECLASSES_FILENAME).exists()


# --- End to end ---


def test_cli_skips_sec011_when_ec2nodeclasses_file_is_missing_or_empty(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)

    exit_code, payload = _scan_json(tmp_path)
    assert payload["results"] == []
    assert (payload["overall_score"], exit_code) == (100.0, 0)

    _write_ec2nodeclasses(tmp_path, {"kind": "EC2NodeClassList", "items": []})
    exit_code, payload = _scan_json(tmp_path)
    assert payload["results"] == []
    assert (payload["overall_score"], exit_code) == (100.0, 0)


def test_cli_reports_sec011_from_ec2nodeclass_snapshot(tmp_path: Path) -> None:
    """Feed a list shaped like real ``kubectl get ec2nodeclasses -o json`` output."""
    _write_required_manifests(tmp_path)
    _write_ec2nodeclasses(
        tmp_path,
        {
            "apiVersion": "karpenter.k8s.aws/v1",
            "kind": "EC2NodeClassList",
            "items": [
                {**_nodeclass("clean"), "spec": {"metadataOptions": _CRD_DEFAULTS}, "status": {}},
                {
                    **_nodeclass("legacy"),
                    "spec": {"metadataOptions": {**_CRD_DEFAULTS, "httpTokens": "optional"}},
                },
                {
                    **_nodeclass("wide"),
                    "spec": {"metadataOptions": {**_CRD_DEFAULTS, "httpPutResponseHopLimit": 2}},
                },
            ],
        },
    )

    exit_code, payload = _scan_json(tmp_path)

    assert [(r["resource"], r["status"]) for r in payload["results"]] == [
        ("ec2nodeclass/clean", "PASS"),
        ("ec2nodeclass/legacy", "FAIL"),
        ("ec2nodeclass/wide", "WARN"),
    ]
    assert payload["totals"] == {"total": 3, "passed": 1, "warned": 1, "failed": 1}
    # PASS earns the full MEDIUM weight, WARN half, FAIL nothing: (2 + 0 + 1) / 6.
    assert (payload["overall_score"], payload["gate_passed"], exit_code) == (50.0, False, 2)


def test_cli_exits_1_on_malformed_ec2nodeclasses_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    _write_ec2nodeclasses(tmp_path, {"items": {}})

    res = runner.invoke(app, ["scan", "--input-dir", str(tmp_path), "--format", "json"])

    assert res.exit_code == 1
    assert f"{KARPENTER_EC2NODECLASSES_FILENAME}: 'items' must be a JSON array" in res.output
