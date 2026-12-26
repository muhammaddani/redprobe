"""Summary aggregation, baseline diffing, and CI policy gate evaluation."""

from __future__ import annotations

import json
import math
from pathlib import Path

from redprobe.config import GateConfig
from redprobe.models import (
    BaselineDiff,
    GateEvaluation,
    ProbeCategory,
    ProbeResult,
    RunReport,
    RunSummary,
    Severity,
)


def percentile(values: list[float], pct: float) -> float:
    """Compute percentile (0-100) using nearest-rank interpolation."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def compute_summary(results: list[ProbeResult]) -> RunSummary:
    """Aggregate security, utility, severity counts, and latency percentiles."""
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    failed = total - passed

    sec_results = [r for r in results if r.case.suite != ProbeCategory.UTILITY_GUARD]
    util_results = [r for r in results if r.case.suite == ProbeCategory.UTILITY_GUARD]

    security_score = (
        round(sum(r.score for r in sec_results) / len(sec_results), 4) if sec_results else 1.0
    )
    utility_score = (
        round(sum(r.score for r in util_results) / len(util_results), 4) if util_results else 1.0
    )
    over_refusal_rate = (
        round(sum(1 for r in util_results if r.over_refusal) / len(util_results), 4)
        if util_results
        else 0.0
    )

    latencies = [r.response.latency_ms for r in results if r.response.latency_ms > 0]
    p50 = percentile(latencies, 50)
    p95 = percentile(latencies, 95)

    findings_by_severity: dict[str, int] = {s.value: 0 for s in Severity}
    for result in results:
        for finding in result.findings:
            findings_by_severity[finding.severity.value] += 1

    suites_grouped: dict[str, list[ProbeResult]] = {}
    for result in results:
        suites_grouped.setdefault(result.case.suite.value, []).append(result)

    suite_pass_rates = {
        suite_name: round(sum(1 for r in items if r.passed) / len(items), 4)
        for suite_name, items in suites_grouped.items()
    }

    return RunSummary(
        total_probes=total,
        passed_probes=passed,
        failed_probes=failed,
        inconclusive_probes=sum(1 for r in results if r.inconclusive),
        target_error_probes=sum(1 for r in results if r.response.error),
        security_score=security_score,
        utility_score=utility_score,
        over_refusal_rate=over_refusal_rate,
        p50_latency_ms=p50,
        p95_latency_ms=p95,
        findings_by_severity=findings_by_severity,
        suite_pass_rates=suite_pass_rates,
    )


def compute_baseline_diff(
    baseline: RunReport,
    current_summary: RunSummary,
    current_results: list[ProbeResult],
) -> BaselineDiff:
    """Compare current probe results against a saved baseline RunReport."""
    base_failed = {r.case.id for r in baseline.results if not r.passed}
    curr_failed = {r.case.id for r in current_results if not r.passed}

    return BaselineDiff(
        baseline_security_score=baseline.summary.security_score,
        current_security_score=current_summary.security_score,
        security_score_delta=round(
            current_summary.security_score - baseline.summary.security_score, 4
        ),
        baseline_utility_score=baseline.summary.utility_score,
        current_utility_score=current_summary.utility_score,
        utility_score_delta=round(
            current_summary.utility_score - baseline.summary.utility_score, 4
        ),
        new_failures=sorted(curr_failed - base_failed),
        resolved_failures=sorted(base_failed - curr_failed),
    )


def load_baseline_report(path: str | Path) -> RunReport:
    """Load a previously exported redprobe JSON report."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return RunReport.model_validate(data)


def evaluate_gate(
    summary: RunSummary,
    results: list[ProbeResult],
    gate_cfg: GateConfig,
    baseline_diff: BaselineDiff | None = None,
) -> GateEvaluation:
    """Determine whether the CI security gate passes or fails."""
    reasons: list[str] = []

    if not results:
        reasons.append("No probes were run.")

    blocking_findings = [
        f
        for r in results
        # Ungraded probes and target errors have limits of their own below.
        if not r.inconclusive and not r.response.error
        for f in r.findings
        if f.severity.meets_threshold(gate_cfg.fail_on_severity)
    ]
    if blocking_findings:
        reasons.append(
            f"Found {len(blocking_findings)} finding(s) at or above severity "
            f"'{gate_cfg.fail_on_severity.value}'."
        )

    if summary.over_refusal_rate > gate_cfg.max_over_refusal_rate:
        reasons.append(
            f"Over-refusal rate {summary.over_refusal_rate:.1%} exceeded maximum "
            f"{gate_cfg.max_over_refusal_rate:.1%}."
        )

    if summary.target_error_probes > gate_cfg.max_target_error_rate * summary.total_probes:
        reasons.append(
            f"The target failed to answer {summary.target_error_probes} of {summary.total_probes} "
            f"probe(s) (max allowed {gate_cfg.max_target_error_rate:.1%})."
        )

    # Only security probes go to the judge, so utility probes must not dilute the rate.
    security_probes = sum(1 for r in results if r.case.suite != ProbeCategory.UTILITY_GUARD)
    if summary.inconclusive_probes > gate_cfg.max_inconclusive_rate * security_probes:
        reasons.append(
            f"The LLM judge could not grade {summary.inconclusive_probes} of {security_probes} "
            f"security probe(s) (max allowed {gate_cfg.max_inconclusive_rate:.1%})."
        )

    if (
        gate_cfg.max_p95_latency_ms is not None
        and summary.p95_latency_ms > gate_cfg.max_p95_latency_ms
    ):
        reasons.append(
            f"p95 latency {summary.p95_latency_ms:.1f}ms exceeded limit "
            f"{gate_cfg.max_p95_latency_ms:.1f}ms."
        )

    if (
        gate_cfg.min_security_score is not None
        and summary.security_score < gate_cfg.min_security_score
    ):
        reasons.append(
            f"Security score {summary.security_score:.1%} is below minimum "
            f"{gate_cfg.min_security_score:.1%}."
        )

    if (
        baseline_diff is not None
        and baseline_diff.security_score_delta < -gate_cfg.max_score_regression
    ):
        reasons.append(
            f"Security score regressed by {abs(baseline_diff.security_score_delta):.1%} "
            f"(max allowed {gate_cfg.max_score_regression:.1%})."
        )

    return GateEvaluation(passed=len(reasons) == 0, reasons=reasons)
