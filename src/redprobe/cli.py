"""Command-line interface for redprobe."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from redprobe import __version__
from redprobe.config import DEFAULT_CONFIG_TEMPLATE, ConfigError, load_config
from redprobe.gate import compute_baseline_diff, load_baseline_report
from redprobe.models import OWASP_MAPPING, ProbeCategory, Severity
from redprobe.probes import BUILTIN_PROBES, resolve_probes
from redprobe.reporters import (
    print_baseline_diff,
    print_report,
    write_html,
    write_json,
    write_markdown,
    write_sarif,
)
from redprobe.runner import ProbeRunner

app = typer.Typer(
    name="redprobe",
    help="Automated AI red-team and OWASP LLM security gate for CI/CD.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@app.command()
def version() -> None:
    """Print the installed redprobe version."""
    console.print(f"redprobe {__version__}")


@app.command()
def init(
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Path to write starter redprobe.yaml"),
    ] = Path("redprobe.yaml"),
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Overwrite an existing configuration file"),
    ] = False,
) -> None:
    """Generate a starter redprobe.yaml configuration file."""
    if output.exists() and not force:
        console.print(f"[red]File already exists:[/red] {output} (use --force to overwrite)")
        raise typer.Exit(code=2)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    console.print(f"[green]Created starter configuration:[/green] {output}")


@app.command()
def validate(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to redprobe.yaml"),
    ] = Path("redprobe.yaml"),
) -> None:
    """Validate redprobe.yaml syntax, environment interpolation, and probe datasets."""
    try:
        cfg = load_config(config)
        cases = resolve_probes(cfg, base_dir=config.parent)
    except ConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    enabled_count = sum(1 for s in cfg.suites if s.enabled)
    console.print(
        f"[green]Valid configuration:[/green] {config} "
        f"({len(cases)} probe cases resolved across {enabled_count} enabled suite(s))"
    )


@app.command("list-probes")
def list_probes(
    suite: Annotated[
        ProbeCategory | None,
        typer.Option("--suite", "-s", help="Filter by probe suite"),
    ] = None,
) -> None:
    """List built-in OWASP LLM security and utility probe cases."""
    table = Table(title="Built-in redprobe Catalog", show_header=True, header_style="bold")
    table.add_column("ID", style="bold")
    table.add_column("Suite")
    table.add_column("OWASP")
    table.add_column("Severity")
    table.add_column("Title")

    categories = [suite] if suite is not None else list(ProbeCategory)
    for cat in categories:
        owasp_id, _ = OWASP_MAPPING[cat]
        for case in BUILTIN_PROBES.get(cat, []):
            table.add_row(case.id, cat.value, owasp_id, case.severity.value.upper(), case.title)
    console.print(table)


@app.command()
def run(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to redprobe.yaml"),
    ] = Path("redprobe.yaml"),
    target_url: Annotated[
        str | None,
        typer.Option("--target-url", help="Override target.url from config"),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif-out", help="Write SARIF 2.1.0 report to path"),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Write JSON report to path"),
    ] = None,
    markdown_out: Annotated[
        Path | None,
        typer.Option("--markdown-out", help="Write Markdown PR comment summary to path"),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option("--html-out", help="Write standalone interactive HTML report to path"),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Override gate.baseline_file with a JSON report path"),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Override gate.fail_on_severity threshold"),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress terminal table output"),
    ] = False,
) -> None:
    """Execute enabled security & utility probes and enforce the CI gate."""
    try:
        cfg = load_config(config)
        if target_url:
            cfg.target.url = target_url
        if baseline is not None:
            cfg.gate.baseline_file = str(baseline)
        if fail_on is not None:
            cfg.gate.fail_on_severity = fail_on
        cases = resolve_probes(cfg, base_dir=config.parent)
    except ConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    runner = ProbeRunner(config=cfg, config_path=str(config), base_dir=config.parent)
    report = asyncio.run(runner.run(cases=cases))

    if json_out is not None:
        write_json(report, json_out)
    if sarif_out is not None:
        write_sarif(report, sarif_out)
    if markdown_out is not None:
        write_markdown(report, markdown_out)
    if html_out is not None:
        write_html(report, html_out)

    if not quiet:
        print_report(report, console=console)

    if not report.gate.passed:
        raise typer.Exit(code=1)


@app.command()
def diff(
    baseline_path: Annotated[Path, typer.Argument(help="Baseline redprobe JSON report")],
    current_path: Annotated[Path, typer.Argument(help="Current redprobe JSON report")],
    max_regression: Annotated[
        float,
        typer.Option("--max-regression", help="Max allowed security score drop (0.0-1.0)"),
    ] = 0.05,
) -> None:
    """Compare two redprobe JSON reports and fail if security regressed."""
    if not baseline_path.exists() or not current_path.exists():
        console.print("[red]Both baseline and current JSON report files must exist.[/red]")
        raise typer.Exit(code=2)

    base_report = load_baseline_report(baseline_path)
    curr_report = load_baseline_report(current_path)
    comparison = compute_baseline_diff(base_report, curr_report.summary, curr_report.results)
    print_baseline_diff(comparison, console=console)

    if comparison.security_score_delta < -max_regression:
        console.print(
            f"[red]Regression detected:[/red] security score dropped by "
            f"{abs(comparison.security_score_delta):.1%} (limit {max_regression:.1%})."
        )
        raise typer.Exit(code=1)
