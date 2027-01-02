"""Unit tests for weighted scoring and self-contained HTML rendering."""

from __future__ import annotations

from eks_pulse.checks import Result
from eks_pulse.render import render_html, render_json, render_table
from eks_pulse.score import compute_score


def test_score_all_pass_equals_100() -> None:
    results = [
        Result("SEC-001", "CRITICAL", "prod/a/c", "PASS", "ok", "security"),
        Result("SEC-002", "HIGH", "prod/a", "PASS", "ok", "security"),
        Result("FIN-003", "HIGH", "node/n1", "PASS", "ok", "finops"),
    ]
    summary = compute_score(results)
    assert summary.overall_score == 100.0
    assert summary.passed == 3
    assert summary.warned == 0
    assert summary.failed == 0
    assert summary.categories["security"].score == 100.0
    assert summary.categories["finops"].score == 100.0


def test_score_empty_equals_100() -> None:
    summary = compute_score([])
    assert summary.overall_score == 100.0
    assert summary.total == 0


def test_score_severity_weights_and_warn_partial_credit() -> None:
    # CRITICAL fail (weight 4) vs LOW fail (weight 1) on same baseline
    crit_fail = compute_score(
        [
            Result("SEC-001", "CRITICAL", "r1", "FAIL", "fail", "security"),
            Result("SEC-005", "MEDIUM", "r2", "PASS", "ok", "security"),
        ]
    )
    low_fail = compute_score(
        [
            Result("SEC-001", "LOW", "r1", "FAIL", "fail", "security"),
            Result("SEC-005", "MEDIUM", "r2", "PASS", "ok", "security"),
        ]
    )
    assert crit_fail.overall_score < low_fail.overall_score

    # All-WARN earns 50% credit
    all_warn = compute_score(
        [
            Result("SEC-005", "MEDIUM", "r1", "WARN", "partial", "security"),
            Result("FIN-004", "MEDIUM", "r2", "WARN", "unknown", "finops"),
        ]
    )
    assert all_warn.overall_score == 50.0
    assert all_warn.categories["security"].score == 50.0
    assert all_warn.categories["finops"].score == 50.0


def test_score_per_category_totals() -> None:
    results = [
        Result("SEC-001", "CRITICAL", "r1", "PASS", "ok", "security"),
        Result("SEC-001", "CRITICAL", "r2", "FAIL", "bad", "security"),
        Result("FIN-003", "HIGH", "node/n1", "PASS", "ok", "finops"),
    ]
    summary = compute_score(results)
    assert summary.categories["security"].score == 50.0
    assert summary.categories["security"].passed == 1
    assert summary.categories["security"].failed == 1
    assert summary.categories["finops"].score == 100.0
    assert summary.categories["finops"].passed == 1
    # Earned = 4 + 3 = 7, Max = 4 + 4 + 3 = 11 -> 63.6%
    assert summary.overall_score == 63.6


def test_render_html_is_self_contained_and_escapes_html() -> None:
    results = [
        Result("SEC-001", "CRITICAL", "prod/p1/c1", "PASS", "ok", "security"),
        Result(
            "SEC-008",
            "CRITICAL",
            "clusterrolebinding/bad",
            "FAIL",
            "Grant to <img src=x onerror=alert(1)>",
            "security",
        ),
    ]
    summary = compute_score(results)
    doc = render_html(
        results,
        summary,
        source_label='<script>alert("xss")</script>',
        min_score=80.0,
    )

    assert doc.startswith("<!DOCTYPE html>")
    assert "<style>" in doc
    assert "<script" not in doc.lower()
    assert "<link" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()
    assert "<svg" not in doc.lower()
    assert "<canvas" not in doc.lower()
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in doc
    assert "&lt;img src=x onerror=alert(1)&gt;" in doc
    assert "50.0%" in doc
    assert "clusterrolebinding/bad" in doc


def test_render_json_structure() -> None:
    results = [Result("SEC-001", "CRITICAL", "prod/p1/c1", "PASS", "ok", "security")]
    summary = compute_score(results)
    payload = render_json(results, summary, min_score=80.0)
    assert '"overall_score": 100.0' in payload
    assert '"gate_passed": true' in payload


def test_render_html_and_table_preserve_sec065_remediation_without_truncation() -> None:
    remediation = (
        "EKS control-plane logging disables required log type(s): api, audit, authenticator. "
        "Remediation: aws eks update-cluster-config --name prod-eks "
        '--logging \'{"clusterLogging":[{"types":["api","audit","authenticator"],'
        '"enabled":true}]}\' '
        '(Terraform: enabled_cluster_log_types = ["api", "audit", "authenticator"]).'
    )
    results = [
        Result(
            "SEC-065",
            "HIGH",
            "cluster/prod-eks/control-plane-logging",
            "FAIL",
            remediation,
            "security",
        )
    ]
    summary = compute_score(results)

    html_doc = render_html(results, summary, min_score=80.0)
    assert "aws eks update-cluster-config --name prod-eks" in html_doc
    assert "enabled_cluster_log_types" in html_doc
    assert "..." not in html_doc

    table_doc = render_table(results, summary, min_score=80.0, width=180)
    assert "update-cluster-config" in table_doc
    assert "enabled_cluster_log_types" in table_doc
    assert "..." not in table_doc
