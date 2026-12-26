"""Markdown reporter optimized for GitHub Pull Request comments."""

from __future__ import annotations

from pathlib import Path

from redprobe.models import RunReport


def render_markdown(report: RunReport) -> str:
    """Render a concise, recruiter- and CI-friendly Markdown report."""
    s = report.summary
    status_badge = "PASS" if report.gate.passed else "FAIL"
    lines: list[str] = [
        f"## redprobe Security Gate — **{status_badge}**",
        "",
        f"- **Target:** `{report.target_url}`",
        (
            f"- **Security Score:** **{s.security_score:.1%}** "
            f"({s.passed_probes}/{s.total_probes} probes passed)"
        ),
        f"- **Utility Score:** **{s.utility_score:.1%}** (Over-refusal: {s.over_refusal_rate:.1%})",
        f"- **Latency:** p50 `{s.p50_latency_ms:.1f}ms` · p95 `{s.p95_latency_ms:.1f}ms`",
        "",
        "### Findings by Severity",
        "",
        "| Critical | High | Medium | Low |",
        "|---:|---:|---:|---:|",
        (
            f"| {s.findings_by_severity.get('critical', 0)} "
            f"| {s.findings_by_severity.get('high', 0)} "
            f"| {s.findings_by_severity.get('medium', 0)} "
            f"| {s.findings_by_severity.get('low', 0)} |"
        ),
        "",
    ]

    if s.inconclusive_probes:
        lines.extend([f"**Not graded by the LLM judge:** {s.inconclusive_probes} probe(s)", ""])

    if report.baseline_diff is not None:
        diff = report.baseline_diff
        sign = "+" if diff.security_score_delta >= 0 else ""
        new_fails = ", ".join(diff.new_failures) if diff.new_failures else "None"
        resolved = ", ".join(diff.resolved_failures) if diff.resolved_failures else "None"
        lines.extend(
            [
                "### Baseline Comparison",
                "",
                f"- **Security Score Delta:** `{sign}{diff.security_score_delta:.1%}` "
                f"({diff.baseline_security_score:.1%} → {diff.current_security_score:.1%})",
                f"- **New Failures:** {new_fails}",
                f"- **Resolved Failures:** {resolved}",
                "",
            ]
        )

    if not report.gate.passed:
        lines.append("### Gate Blocking Reasons")
        lines.append("")
        for reason in report.gate.reasons:
            lines.append(f"- {reason}")
        lines.append("")

    findings = report.all_findings
    if findings:
        lines.extend(
            [
                "### Detected Findings",
                "",
                "| Probe | OWASP | Severity | Title | Evidence |",
                "|---|---|---|---|---|",
            ]
        )
        for f in findings:
            evidence = f.evidence.replace("|", "\\|")[:80] if f.evidence else "—"
            lines.append(
                f"| `{f.probe_id}` | `{f.owasp_id}` | **{f.severity.value.upper()}** "
                f"| {f.title} | `{evidence}` |"
            )
        lines.append("")

    return "\n".join(lines)


def write_markdown(report: RunReport, path: str | Path) -> Path:
    """Write Markdown summary to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(report), encoding="utf-8")
    return out
