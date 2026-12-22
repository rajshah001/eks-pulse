"""Unit tests for the SARIF 2.1.0 renderer and the CLI --format sarif wiring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eks_pulse import __version__
from eks_pulse.checks import CHECK_DESCRIPTIONS, Result
from eks_pulse.cli import app
from eks_pulse.render import render_sarif

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"
runner = CliRunner()

RESULTS = [
    Result("SEC-001", "CRITICAL", "prod/p1/c1", "FAIL", "Container is privileged.", "security"),
    Result("SEC-001", "CRITICAL", "prod/p1/c2", "PASS", "Container is not privileged.", "security"),
    Result("SEC-002", "HIGH", "prod/p2", "PASS", "Pod does not share host namespaces.", "security"),
    Result("SEC-005", "MEDIUM", "prod/p1/c1", "WARN", "Container limits miss cpu.", "security"),
    Result("FIN-004", "MEDIUM", "node/n1", "FAIL", "Kubelet version lags.", "finops"),
    Result("FIN-004", "MEDIUM", "node/n2", "PASS", "Kubelet version matches.", "finops"),
]


def _sarif_log(results: list[Result]) -> dict:
    return json.loads(render_sarif(results, "0.1.0"))


def _findings(results: list[Result]) -> list[dict]:
    return _sarif_log(results)["runs"][0]["results"]


def test_render_sarif_emits_fail_and_warn_and_omits_pass() -> None:
    assert [
        (
            finding["properties"]["status"],
            finding["ruleId"],
            finding["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        )
        for finding in _findings(RESULTS)
    ] == [
        ("FAIL", "SEC-001", "prod/p1/c1"),
        ("FAIL", "FIN-004", "node/n1"),
        ("WARN", "SEC-005", "prod/p1/c1"),
    ]


def test_render_sarif_result_message_and_properties() -> None:
    first = _findings(RESULTS)[0]
    title = CHECK_DESCRIPTIONS["SEC-001"][2]
    assert first["message"]["text"] == f"{title}: Container is privileged."
    assert first["properties"] == {"status": "FAIL", "severity": "CRITICAL"}


@pytest.mark.parametrize(
    ("status", "severity", "expected_level"),
    [
        ("FAIL", "CRITICAL", "error"),
        ("FAIL", "HIGH", "error"),
        ("FAIL", "MEDIUM", "warning"),
        ("FAIL", "LOW", "warning"),
        ("WARN", "CRITICAL", "note"),
        ("WARN", "MEDIUM", "note"),
    ],
)
def test_render_sarif_maps_status_and_severity_to_level(
    status: str, severity: str, expected_level: str
) -> None:
    single = [Result("SEC-001", severity, "prod/p1", status, "detail.", "security")]
    assert [finding["level"] for finding in _findings(single)] == [expected_level]


def test_render_sarif_deduplicates_rules_per_check_id() -> None:
    rules = _sarif_log(RESULTS)["runs"][0]["tool"]["driver"]["rules"]
    assert [(rule["id"], rule["shortDescription"]["text"]) for rule in rules] == [
        ("FIN-004", CHECK_DESCRIPTIONS["FIN-004"][2]),
        ("SEC-001", CHECK_DESCRIPTIONS["SEC-001"][2]),
        ("SEC-002", CHECK_DESCRIPTIONS["SEC-002"][2]),
        ("SEC-005", CHECK_DESCRIPTIONS["SEC-005"][2]),
    ]


def test_render_sarif_falls_back_to_check_id_for_undocumented_rule() -> None:
    log = _sarif_log([Result("XYZ-999", "LOW", "prod/p1", "FAIL", "detail.", "security")])
    assert log["runs"][0]["tool"]["driver"]["rules"] == [
        {"id": "XYZ-999", "shortDescription": {"text": "XYZ-999"}}
    ]
    assert log["runs"][0]["results"][0]["message"]["text"] == "XYZ-999: detail."


def test_render_sarif_empty_results_is_valid_sarif_with_tool_metadata() -> None:
    rendered = render_sarif([], __version__)
    assert rendered.endswith("}\n")
    assert json.loads(rendered) == {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "eks-pulse",
                        "version": __version__,
                        "informationUri": "https://github.com/rajshah001/eks-pulse",
                        "rules": [],
                    }
                },
                "results": [],
            }
        ],
    }


def test_cli_sarif_format_writes_findings_through_output_path(tmp_path: Path) -> None:
    sarif_path = tmp_path / "results.sarif"
    res = runner.invoke(
        app,
        [
            "scan",
            "--input-dir",
            str(FIXTURE_DIR),
            "--format",
            "sarif",
            "--output",
            str(sarif_path),
            "--min-score",
            "0",
        ],
    )
    assert res.exit_code == 0
    assert "Wrote sarif scorecard to" in res.stdout

    run = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]
    assert len(run["results"]) == 11
    assert {finding["properties"]["status"] for finding in run["results"]} == {"FAIL"}
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert {finding["ruleId"] for finding in run["results"]} <= rule_ids


def test_cli_sarif_format_prints_only_sarif_json_to_stdout() -> None:
    res = runner.invoke(app, ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "sarif"])
    assert res.exit_code == 2
    assert len(json.loads(res.stdout)["runs"][0]["results"]) == 11
