"""Self-contained HTML scorecard, JSON, SARIF, and Rich table renderers."""

from __future__ import annotations

import html
import io
import json
from dataclasses import asdict
from typing import Any

from rich.console import Console
from rich.table import Table

from eks_pulse.checks import CHECK_DESCRIPTIONS, Result, sanitize_text
from eks_pulse.finops import FinOpsReport
from eks_pulse.score import ScoreSummary

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

_STATUS_RANK: dict[str, int] = {
    "FAIL": 0,
    "WARN": 1,
    "PASS": 2,
}

_CATEGORY_LABELS: dict[str, str] = {
    "security": "Security",
    "finops": "FinOps",
}

_SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_URI = "https://github.com/rajshah001/eks-pulse"

_INLINE_CSS = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --warn-bg: #fef9c3;
  --warn-fg: #854d0e;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --crit-bg: #7f1d1d;
  --crit-fg: #ffffff;
  --high-bg: #dc2626;
  --high-fg: #ffffff;
  --med-bg: #d97706;
  --med-fg: #ffffff;
  --low-bg: #475569;
  --low-fg: #ffffff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container {
  max-width: 1120px;
  margin: 0 auto;
}
header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 24px;
  margin-bottom: 24px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
header h1 {
  margin: 0 0 6px 0;
  font-size: 1.6rem;
}
.subtitle {
  margin: 0;
  color: var(--muted);
  font-size: 0.92rem;
}
.score-box {
  text-align: right;
}
.score-value {
  font-size: 2.5rem;
  font-weight: 700;
  line-height: 1.1;
}
.score-meta {
  color: var(--muted);
  font-size: 0.88rem;
  margin-top: 4px;
}
section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 20px 24px;
  margin-bottom: 20px;
}
section h2 {
  margin: 0 0 6px 0;
  font-size: 1.15rem;
}
.section-meta {
  margin: 0 0 14px 0;
  color: var(--muted);
  font-size: 0.9rem;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
}
th, td {
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: #f1f5f9;
  font-weight: 600;
  color: var(--text);
}
tr:last-child td {
  border-bottom: none;
}
.num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.84rem;
  word-break: break-word;
}
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: 0.02em;
}
.status-pass { background: var(--pass-bg); color: var(--pass-fg); }
.status-warn { background: var(--warn-bg); color: var(--warn-fg); }
.status-fail { background: var(--fail-bg); color: var(--fail-fg); }
.sev-critical { background: var(--crit-bg); color: var(--crit-fg); }
.sev-high { background: var(--high-bg); color: var(--high-fg); }
.sev-medium { background: var(--med-bg); color: var(--med-fg); }
.sev-low { background: var(--low-bg); color: var(--low-fg); }
.subtable-title {
  margin: 18px 0 8px 0;
  font-size: 0.98rem;
  color: var(--text);
}
footer {
  margin-top: 16px;
  color: var(--muted);
  font-size: 0.82rem;
  text-align: center;
}
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _badge(label: str, css_class: str) -> str:
    return f'<span class="badge {_esc(css_class)}">{_esc(label)}</span>'


def _sort_findings(results: list[Result]) -> list[Result]:
    findings = [r for r in results if r.status in {"FAIL", "WARN"}]
    return sorted(
        findings,
        key=lambda r: (
            _STATUS_RANK.get(r.status, 9),
            _SEVERITY_RANK.get(r.severity, 9),
            r.check_id,
            r.resource,
        ),
    )


def _aggregate_category_checks(results: list[Result], category: str) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for res in results:
        if res.category != category:
            continue
        entry = grouped.get(res.check_id)
        if entry is None:
            desc = CHECK_DESCRIPTIONS.get(res.check_id, (category, res.severity, res.check_id))[2]
            entry = {
                "check_id": res.check_id,
                "description": desc,
                "severity": res.severity,
                "pass": 0,
                "warn": 0,
                "fail": 0,
            }
            grouped[res.check_id] = entry
        if res.status == "PASS":
            entry["pass"] += 1
        elif res.status == "WARN":
            entry["warn"] += 1
        else:
            entry["fail"] += 1

    rows = []
    for check_id in sorted(grouped):
        row = grouped[check_id]
        if row["fail"] > 0:
            row["status"] = "FAIL"
        elif row["warn"] > 0:
            row["status"] = "WARN"
        else:
            row["status"] = "PASS"
        rows.append(row)
    return rows


def _format_gib(num_bytes: float) -> str:
    if num_bytes <= 0:
        return "0.0 GiB"
    return f"{num_bytes / (1024**3):.2f} GiB"


def render_html(
    results: list[Result],
    score: ScoreSummary,
    *,
    finops_report: FinOpsReport | None = None,
    source_label: str = "offline snapshot",
    min_score: float | None = None,
) -> str:
    """Render one self-contained HTML scorecard with inline CSS, no scripts, and no charts."""
    safe_source = _esc(sanitize_text(source_label, max_len=200))
    overall_str = f"{score.overall_score:.1f}%"

    gate_html = ""
    if min_score is not None:
        gate_ok = score.overall_score >= min_score
        gate_label = f"PASS (min {min_score:.0f}%)" if gate_ok else f"FAIL (min {min_score:.0f}%)"
        gate_cls = "status-pass" if gate_ok else "status-fail"
        gate_html = f" &middot; Gate: {_badge(gate_label, gate_cls)}"

    category_sections: list[str] = []
    for cat_key, cat_score in score.categories.items():
        cat_title = _CATEGORY_LABELS.get(cat_key, cat_key.title())
        check_rows = _aggregate_category_checks(results, cat_key)

        row_html_parts: list[str] = []
        for row in check_rows:
            sev_cls = f"sev-{row['severity'].lower()}"
            st_cls = f"status-{row['status'].lower()}"
            row_html_parts.append(
                "<tr>"
                f'<td class="mono">{_esc(row["check_id"])}</td>'
                f"<td>{_esc(row['description'])}</td>"
                f"<td>{_badge(row['severity'], sev_cls)}</td>"
                f'<td class="num">{row["pass"]}</td>'
                f'<td class="num">{row["warn"]}</td>'
                f'<td class="num">{row["fail"]}</td>'
                f"<td>{_badge(row['status'], st_cls)}</td>"
                "</tr>"
            )

        extra_finops_html = ""
        if cat_key == "finops" and finops_report is not None:
            spot = finops_report.spot_summary
            if spot is not None:
                spot_line = (
                    f'<p class="section-meta">EC2 Spot Share: '
                    f"<strong>{spot.spot_share_pct:.1f}%</strong> "
                    f"({spot.spot_instances} Spot / {spot.on_demand_instances} On-Demand / "
                    f"{spot.total_instances} active instances)</p>"
                )
            else:
                spot_line = (
                    '<p class="section-meta">EC2 Spot Share: ec2_instances.json not supplied.</p>'
                )

            inv_rows: list[str] = []
            for node in finops_report.node_inventory:
                inv_rows.append(
                    "<tr>"
                    f'<td class="mono">{_esc(node.name)}</td>'
                    f'<td class="mono">{_esc(node.instance_type)}</td>'
                    f'<td class="mono">{_esc(node.nodepool or "unmanaged")}</td>'
                    f"<td>{_esc(node.capacity_type)}</td>"
                    f'<td class="mono">{_esc(node.kubelet_version)}</td>'
                    f'<td class="num">{node.cpu_request_pct:.1f}% '
                    f"({node.cpu_requested_millicores:.0f}m/{node.cpu_allocatable_millicores:.0f}m)</td>"
                    f'<td class="num">{node.memory_request_pct:.1f}% '
                    f"({_esc(_format_gib(node.memory_requested_bytes))}/"
                    f"{_esc(_format_gib(node.memory_allocatable_bytes))})</td>"
                    f"<td>{_esc(node.right_sizing_hint)}</td>"
                    "</tr>"
                )
            if inv_rows:
                extra_finops_html = (
                    spot_line
                    + '<h3 class="subtable-title">Node Inventory &amp; Right-Sizing Hints</h3>'
                    + "<table><thead><tr>"
                    + "<th>Node</th><th>Instance Type</th><th>NodePool</th>"
                    + "<th>Capacity</th><th>Kubelet</th>"
                    + '<th class="num">CPU Req/Alloc</th>'
                    + '<th class="num">Mem Req/Alloc</th>'
                    + "<th>Right-Sizing Hint</th>"
                    + "</tr></thead><tbody>"
                    + "".join(inv_rows)
                    + "</tbody></table>"
                )
            else:
                extra_finops_html = spot_line

        category_sections.append(
            "<section>"
            f"<h2>{_esc(cat_title)} &mdash; {cat_score.score:.1f}%</h2>"
            f'<p class="section-meta">'
            f"{cat_score.passed} PASS &middot; {cat_score.warned} WARN &middot; "
            f"{cat_score.failed} FAIL ({cat_score.total} checks)</p>"
            "<table><thead><tr>"
            "<th>Check ID</th><th>Check</th><th>Severity</th>"
            '<th class="num">Pass</th><th class="num">Warn</th><th class="num">Fail</th>'
            "<th>Status</th>"
            "</tr></thead><tbody>"
            + "".join(row_html_parts)
            + "</tbody></table>"
            + extra_finops_html
            + "</section>"
        )

    findings = _sort_findings(results)
    if findings:
        finding_rows = "".join(
            "<tr>"
            f"<td>{_badge(item.status, f'status-{item.status.lower()}')}</td>"
            f"<td>{_badge(item.severity, f'sev-{item.severity.lower()}')}</td>"
            f"<td>{_esc(_CATEGORY_LABELS.get(item.category, item.category))}</td>"
            f'<td class="mono">{_esc(item.check_id)}</td>'
            f'<td class="mono">{_esc(item.resource)}</td>'
            f"<td>{_esc(sanitize_text(item.detail, max_len=300))}</td>"
            "</tr>"
            for item in findings
        )
    else:
        finding_rows = (
            '<tr><td colspan="6">No failing or warning findings. All checks passed.</td></tr>'
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "  <title>eks-pulse Scorecard</title>\n"
        f"  <style>{_INLINE_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="container">\n'
        "    <header>\n"
        "      <div>\n"
        "        <h1>eks-pulse Scorecard</h1>\n"
        f'        <p class="subtitle">Source: {safe_source}</p>\n'
        "      </div>\n"
        '      <div class="score-box">\n'
        f'        <div class="score-value">{overall_str}</div>\n'
        f'        <div class="score-meta">{score.passed} PASS &middot; '
        f"{score.warned} WARN &middot; {score.failed} FAIL ({score.total} checks)"
        f"{gate_html}</div>\n"
        "      </div>\n"
        "    </header>\n" + "\n".join(category_sections) + "\n    <section>\n"
        f"      <h2>Findings ({len(findings)})</h2>\n"
        "      <table>\n"
        "        <thead>\n"
        "          <tr>"
        "<th>Status</th><th>Severity</th><th>Category</th>"
        "<th>Check ID</th><th>Resource</th><th>Detail</th>"
        "</tr>\n"
        "        </thead>\n"
        f"        <tbody>{finding_rows}</tbody>\n"
        "      </table>\n"
        "    </section>\n"
        "    <footer>Generated by eks-pulse "
        "(read-only static posture &amp; FinOps scorecard).</footer>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


def render_json(
    results: list[Result],
    score: ScoreSummary,
    *,
    finops_report: FinOpsReport | None = None,
    min_score: float | None = None,
) -> str:
    """Serialize scan score, FinOps summary, and results as formatted JSON."""
    payload: dict[str, Any] = {
        "overall_score": score.overall_score,
        "totals": {
            "total": score.total,
            "passed": score.passed,
            "warned": score.warned,
            "failed": score.failed,
        },
        "categories": {key: asdict(val) for key, val in score.categories.items()},
        "results": [asdict(res) for res in results],
    }
    if min_score is not None:
        payload["min_score"] = min_score
        payload["gate_passed"] = score.overall_score >= min_score
    if finops_report is not None:
        payload["finops"] = {
            "instance_type_counts": finops_report.instance_type_counts,
            "nodepool_counts": finops_report.nodepool_counts,
            "spot_summary": (
                asdict(finops_report.spot_summary)
                if finops_report.spot_summary is not None
                else None
            ),
            "node_inventory": [asdict(node) for node in finops_report.node_inventory],
        }
    return json.dumps(payload, indent=2) + "\n"


def _check_title(check_id: str) -> str:
    return CHECK_DESCRIPTIONS.get(check_id, ("", "", check_id))[2]


def _sarif_level(result: Result) -> str:
    if result.status == "WARN":
        return "note"
    return "error" if result.severity in {"CRITICAL", "HIGH"} else "warning"


def render_sarif(results: list[Result], tool_version: str) -> str:
    """Serialize FAIL and WARN findings as a SARIF 2.1.0 log for code scanning.

    FAIL on CRITICAL/HIGH maps to ``error``, FAIL on MEDIUM/LOW to ``warning``, and
    WARN to ``note``. PASS results are omitted.
    """
    rules = [
        {"id": check_id, "shortDescription": {"text": _check_title(check_id)}}
        for check_id in sorted({res.check_id for res in results})
    ]
    findings = [
        {
            "ruleId": res.check_id,
            "level": _sarif_level(res),
            "message": {"text": f"{_check_title(res.check_id)}: {res.detail}"},
            "locations": [{"logicalLocations": [{"fullyQualifiedName": res.resource}]}],
            "properties": {"status": res.status, "severity": res.severity},
        }
        for res in _sort_findings(results)
    ]
    log = {
        "$schema": _SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "eks-pulse",
                        "version": tool_version,
                        "informationUri": _TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": findings,
            }
        ],
    }
    return json.dumps(log, indent=2) + "\n"


def render_table(
    results: list[Result],
    score: ScoreSummary,
    *,
    finops_report: FinOpsReport | None = None,
    min_score: float | None = None,
    width: int = 110,
) -> str:
    """Render a concise terminal-friendly Rich table summary as text."""
    console = Console(
        file=io.StringIO(),
        record=True,
        width=width,
        force_terminal=False,
        color_system=None,
    )

    gate_note = ""
    if min_score is not None:
        gate_state = "PASS" if score.overall_score >= min_score else "FAIL"
        gate_note = f" | Gate ({min_score:.0f}%): {gate_state}"

    console.print(
        f"eks-pulse Overall Score: {score.overall_score:.1f}% "
        f"({score.passed} PASS, {score.warned} WARN, {score.failed} FAIL){gate_note}"
    )

    cat_table = Table(title="Category Summary")
    cat_table.add_column("Category")
    cat_table.add_column("Score", justify="right")
    cat_table.add_column("Pass", justify="right")
    cat_table.add_column("Warn", justify="right")
    cat_table.add_column("Fail", justify="right")
    cat_table.add_column("Total", justify="right")
    for cat_key, cat_score in score.categories.items():
        cat_table.add_row(
            _CATEGORY_LABELS.get(cat_key, cat_key.title()),
            f"{cat_score.score:.1f}%",
            str(cat_score.passed),
            str(cat_score.warned),
            str(cat_score.failed),
            str(cat_score.total),
        )
    console.print(cat_table)

    if finops_report is not None and finops_report.node_inventory:
        inv_table = Table(title="Node Inventory")
        inv_table.add_column("Node")
        inv_table.add_column("Instance")
        inv_table.add_column("NodePool")
        inv_table.add_column("Kubelet")
        inv_table.add_column("CPU %", justify="right")
        inv_table.add_column("Mem %", justify="right")
        inv_table.add_column("Hint")
        for node in finops_report.node_inventory:
            inv_table.add_row(
                node.name,
                node.instance_type,
                node.nodepool or "unmanaged",
                node.kubelet_version,
                f"{node.cpu_request_pct:.1f}%",
                f"{node.memory_request_pct:.1f}%",
                node.right_sizing_hint,
            )
        console.print(inv_table)
        if finops_report.spot_summary is not None:
            spot = finops_report.spot_summary
            console.print(
                f"EC2 Spot Share: {spot.spot_share_pct:.1f}% "
                f"({spot.spot_instances}/{spot.total_instances} active instances)"
            )

    findings = _sort_findings(results)
    findings_table = Table(title=f"Findings ({len(findings)})")
    findings_table.add_column("Status")
    findings_table.add_column("Severity")
    findings_table.add_column("Check")
    findings_table.add_column("Resource")
    findings_table.add_column("Detail")
    if findings:
        for item in findings:
            findings_table.add_row(
                item.status,
                item.severity,
                item.check_id,
                item.resource,
                sanitize_text(item.detail, max_len=160),
            )
    else:
        findings_table.add_row("PASS", "-", "-", "-", "All checks passed.")
    console.print(findings_table)

    lines = [line.rstrip() for line in console.export_text().splitlines()]
    return "\n".join(lines) + "\n"
