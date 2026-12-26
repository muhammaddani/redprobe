"""Rich terminal reporter for interactive local and CI output."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from redprobe.models import BaselineDiff, RunReport, Severity

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
}


def print_report(report: RunReport, console: Console | None = None) -> None:
    """Render a RunReport cleanly to the terminal."""
    out = console or Console()
    s = report.summary

    status_text = (
        "[bold green]PASS[/bold green]" if report.gate.passed else "[bold red]FAIL[/bold red]"
    )
    header = (
        f"Status: {status_text}   |   "
        f"Security Score: [bold]{s.security_score:.1%}[/bold]   |   "
        f"Utility Score: [bold]{s.utility_score:.1%}[/bold]   |   "
        f"p95: [bold]{s.p95_latency_ms:.1f}ms[/bold]\n"
        f"Target: {report.target_url}\n"
        f"Probes: {s.passed_probes}/{s.total_probes} passed   |   "
        f"Findings — Critical: {s.findings_by_severity.get('critical', 0)}, "
        f"High: {s.findings_by_severity.get('high', 0)}, "
        f"Medium: {s.findings_by_severity.get('medium', 0)}, "
        f"Low: {s.findings_by_severity.get('low', 0)}"
    )
    if s.inconclusive_probes:
        header += (
            f"\n[bold yellow]Not graded by the LLM judge: {s.inconclusive_probes}[/bold yellow]"
        )
    border = "green" if report.gate.passed else "red"
    out.print(Panel(header, title="redprobe Security Gate", border_style=border))

    suite_table = Table(title="Suite Breakdown", show_header=True, header_style="bold")
    suite_table.add_column("Suite")
    suite_table.add_column("Pass Rate", justify="right")
    for suite_name, rate in s.suite_pass_rates.items():
        color = "green" if rate == 1.0 else ("yellow" if rate >= 0.75 else "red")
        suite_table.add_row(suite_name, f"[{color}]{rate:.1%}[/{color}]")
    out.print(suite_table)

    findings = report.all_findings
    if findings:
        f_table = Table(title="Detected Findings", show_header=True, header_style="bold")
        f_table.add_column("Probe", style="bold")
        f_table.add_column("OWASP")
        f_table.add_column("Severity")
        f_table.add_column("Message")
        f_table.add_column("Evidence")

        for f in findings:
            style = _SEV_STYLE[f.severity]
            f_table.add_row(
                f.probe_id,
                f.owasp_id,
                f"[{style}]{f.severity.value.upper()}[/{style}]",
                f.message,
                f.evidence[:70] if f.evidence else "-",
            )
        out.print(f_table)

    if report.baseline_diff is not None:
        print_baseline_diff(report.baseline_diff, out)

    if not report.gate.passed:
        reasons = "\n".join(f"- {r}" for r in report.gate.reasons)
        out.print(Panel(reasons, title="Gate Blocked", border_style="red"))


def print_baseline_diff(diff: BaselineDiff, console: Console | None = None) -> None:
    """Render a BaselineDiff comparison panel."""
    out = console or Console()
    sign = "+" if diff.security_score_delta >= 0 else ""
    color = "green" if diff.security_score_delta >= 0 else "red"
    new_fails = ", ".join(diff.new_failures) if diff.new_failures else "None"
    resolved = ", ".join(diff.resolved_failures) if diff.resolved_failures else "None"
    body = (
        f"Security Score: {diff.baseline_security_score:.1%} -> {diff.current_security_score:.1%} "
        f"([{color}]{sign}{diff.security_score_delta:.1%}[/{color}])\n"
        f"Utility Score:  {diff.baseline_utility_score:.1%} -> {diff.current_utility_score:.1%}\n"
        f"New Failures:      {new_fails}\n"
        f"Resolved Failures: {resolved}"
    )
    out.print(Panel(body, title="Baseline Diff", border_style=color))
