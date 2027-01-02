"""Typer CLI entrypoint for eks-pulse."""

import io
import json
import sys
import tempfile
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from eks_pulse import __version__
from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    CHECK_REMEDIATIONS,
    DEFAULT_SYSTEM_NAMESPACES,
    run_security_checks,
)
from eks_pulse.collect import collect_dir, collect_live
from eks_pulse.finops import run_finops_checks
from eks_pulse.render import render_html, render_json, render_table
from eks_pulse.score import compute_score

app = typer.Typer(
    name="eks-pulse",
    help="Read-only EKS security posture and Karpenter/Spot FinOps scorecard CLI.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    """Supported report output formats."""

    html = "html"
    json = "json"
    table = "table"


class CatalogFormat(StrEnum):
    """Supported check catalog output formats."""

    table = "table"
    json = "json"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"eks-pulse {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show eks-pulse version and exit.",
        ),
    ] = False,
) -> None:
    """Read-only EKS security and FinOps scorecard CLI."""


@app.command()
def scan(
    input_dir: Annotated[
        Path | None,
        typer.Option(
            "--input-dir",
            help="Directory containing saved Kubernetes/EC2 JSON manifests "
            "(or output directory when --live is set).",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write the generated report to this file path.",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            help="Output format: html, json, or table.",
        ),
    ] = OutputFormat.html,
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Run read-only kubectl get commands against the active cluster context.",
        ),
    ] = False,
    expect_karpenter: Annotated[
        bool,
        typer.Option(
            "--expect-karpenter",
            help="Fail FinOps check if no node carries a karpenter.sh/nodepool label.",
        ),
    ] = False,
    min_score: Annotated[
        float,
        typer.Option(
            "--min-score",
            min=0.0,
            max=100.0,
            help="Minimum passing overall score (0-100); exits with code 2 when below.",
        ),
    ] = 80.0,
    exclude_namespace: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-namespace",
            help="Additional namespace to exclude from SEC-066 workload audits (repeatable).",
        ),
    ] = None,
    target_namespace: Annotated[
        list[str] | None,
        typer.Option(
            "--target-namespace",
            help="Explicitly target namespace(s) for SEC-066 audits, including system namespaces.",
        ),
    ] = None,
) -> None:
    """Scan an EKS cluster snapshot (or live read-only cluster) and emit a scorecard."""
    try:
        if live:
            if input_dir is not None:
                snapshot = collect_live(input_dir)
                source_label = f"live cluster ({input_dir})"
            else:
                with tempfile.TemporaryDirectory(prefix="eks-pulse-live-") as tmpdir:
                    snapshot = collect_live(tmpdir)
                source_label = "live cluster"
        else:
            if input_dir is None:
                typer.echo(
                    "Error: --input-dir is required unless --live is specified.",
                    err=True,
                )
                raise typer.Exit(code=1)
            snapshot = collect_dir(input_dir)
            source_label = str(input_dir)
    except typer.Exit:
        raise
    except (FileNotFoundError, NotADirectoryError, ValueError, RuntimeError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    system_ns = DEFAULT_SYSTEM_NAMESPACES | set(exclude_namespace) if exclude_namespace else None
    security_results = run_security_checks(
        snapshot,
        system_namespaces=system_ns,
        target_namespaces=target_namespace,
    )
    finops_report = run_finops_checks(snapshot, expect_karpenter=expect_karpenter)
    all_results = [*security_results, *finops_report.results]
    score = compute_score(all_results)

    if output_format is OutputFormat.html:
        rendered = render_html(
            all_results,
            score,
            finops_report=finops_report,
            source_label=source_label,
            min_score=min_score,
        )
    elif output_format is OutputFormat.json:
        rendered = render_json(
            all_results,
            score,
            finops_report=finops_report,
            min_score=min_score,
        )
    else:
        rendered = render_table(
            all_results,
            score,
            finops_report=finops_report,
            min_score=min_score,
        )

    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            typer.echo(f"Error writing output file {output}: {exc}", err=True)
            raise typer.Exit(code=1) from exc

        labels = {"security": "Security", "finops": "FinOps"}
        cat_parts = [
            f"{labels.get(name, name.title())}: {cat.score:.1f}%"
            for name, cat in score.categories.items()
        ]
        typer.echo(
            f"Overall score: {score.overall_score:.1f}% "
            f"({score.passed} PASS, {score.warned} WARN, {score.failed} FAIL)"
        )
        if cat_parts:
            typer.echo(" | ".join(cat_parts))
        typer.echo(f"Wrote {output_format.value} scorecard to {output}")
    else:
        sys.stdout.write(rendered)

    if score.overall_score < min_score:
        raise typer.Exit(code=2)


@app.command()
def checks(
    check_id: Annotated[
        str | None,
        typer.Option(
            "--check-id",
            help="Filter catalog to a single check ID (e.g. SEC-066).",
        ),
    ] = None,
    remediation: Annotated[
        bool,
        typer.Option(
            "--remediation",
            help="Include actionable YAML remediation snippets where available.",
        ),
    ] = False,
    output_format: Annotated[
        CatalogFormat,
        typer.Option(
            "--format",
            help="Catalog output format: table or json.",
        ),
    ] = CatalogFormat.table,
) -> None:
    """List registered security and FinOps checks and optional remediation snippets."""
    selected_ids = list(CHECK_DESCRIPTIONS)
    if check_id is not None:
        normalized = check_id.strip().upper()
        if normalized not in CHECK_DESCRIPTIONS:
            typer.echo(f"Error: Unknown check ID '{check_id}'.", err=True)
            raise typer.Exit(code=1)
        selected_ids = [normalized]

    entries = []
    for cid in selected_ids:
        category, severity, description = CHECK_DESCRIPTIONS[cid]
        entry: dict[str, str | None] = {
            "check_id": cid,
            "category": category,
            "severity": severity,
            "description": description,
        }
        if remediation and cid in CHECK_REMEDIATIONS:
            entry["remediation"] = CHECK_REMEDIATIONS[cid]
        entries.append(entry)

    if output_format is CatalogFormat.json:
        sys.stdout.write(json.dumps({"checks": entries}, indent=2) + "\n")
        return

    console = Console(
        file=io.StringIO(),
        record=True,
        width=110,
        force_terminal=False,
        color_system=None,
    )
    table = Table(title=f"Registered Checks ({len(entries)})")
    table.add_column("Check ID")
    table.add_column("Category")
    table.add_column("Severity")
    table.add_column("Description")
    cat_labels = {"security": "Security", "finops": "FinOps"}
    for entry in entries:
        table.add_row(
            str(entry["check_id"]),
            cat_labels.get(str(entry["category"]), str(entry["category"]).title()),
            str(entry["severity"]),
            str(entry["description"]),
        )
    console.print(table)
    lines = [line.rstrip() for line in console.export_text().splitlines()]
    sys.stdout.write("\n".join(lines) + "\n")

    if remediation:
        for entry in entries:
            snippet = entry.get("remediation")
            if snippet:
                sys.stdout.write(f"\n# Remediation ({entry['check_id']})\n{snippet}\n")
