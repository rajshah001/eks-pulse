"""Unit tests for weighted scoring and self-contained HTML rendering."""

from __future__ import annotations

import html
import json

from eks_pulse.checks import CHECK_DESCRIPTIONS, Result, run_security_checks
from eks_pulse.collect import ClusterSnapshot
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


def test_sec038_is_scored_and_reported_like_sec007() -> None:
    snapshot = ClusterSnapshot(
        pods=[
            {
                "metadata": {"name": "shadow", "namespace": "prod"},
                "spec": {"hostAliases": [{"ip": "10.0.0.1", "hostnames": ["kubernetes.default"]}]},
            },
            {"metadata": {"name": "clean", "namespace": "prod"}, "spec": {}},
        ],
        nodes=[],
        # The unlabeled namespace gives SEC-007 a failing row to compare against.
        namespaces=[{"metadata": {"name": "prod"}}],
        cluster_role_bindings=[],
    )
    results = run_security_checks(snapshot)
    summary = compute_score(results)

    sec038 = [r for r in results if r.check_id == "SEC-038"]
    assert [(r.resource, r.status) for r in sec038] == [
        ("prod/shadow", "FAIL"),
        ("prod/clean", "PASS"),
    ]
    assert CHECK_DESCRIPTIONS["SEC-038"][:2] == ("security", "MEDIUM")
    assert all((r.category, r.severity) == CHECK_DESCRIPTIONS["SEC-038"][:2] for r in sec038)
    assert compute_score(sec038).categories["security"].score == 50.0

    def check_row(check_id: str, passed: int, failed: int) -> str:
        return (
            f'<td class="mono">{check_id}</td>'
            f"<td>{html.escape(CHECK_DESCRIPTIONS[check_id][2])}</td>"
            '<td><span class="badge sev-medium">MEDIUM</span></td>'
            f'<td class="num">{passed}</td><td class="num">0</td><td class="num">{failed}</td>'
            '<td><span class="badge status-fail">FAIL</span></td>'
        )

    doc = render_html(results, summary)
    assert check_row("SEC-007", 0, 1) in doc
    assert check_row("SEC-038", 1, 1) in doc
    assert (
        '<td class="mono">SEC-038</td><td class="mono">prod/shadow</td>'
        "<td>Pod defines spec.hostAliases: kubernetes.default.</td>"
    ) in doc

    payload = json.loads(render_json(results, summary))
    assert [r["resource"] for r in payload["results"] if r["check_id"] == "SEC-038"] == [
        "prod/shadow",
        "prod/clean",
    ]

    table = render_table(results, summary)
    assert "SEC-038" in table
    assert "kubernetes.default" in table
