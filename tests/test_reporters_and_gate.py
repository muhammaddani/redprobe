"""Tests for SARIF 2.1.0, Markdown, JSON reporters, baseline diff, and CI gate."""

from __future__ import annotations

import json
from pathlib import Path

from redprobe.config import GateConfig
from redprobe.gate import compute_baseline_diff, compute_summary, evaluate_gate
from redprobe.models import (
    Finding,
    GateEvaluation,
    ProbeCase,
    ProbeCategory,
    ProbeResult,
    RunReport,
    Severity,
    TargetResponse,
)
from redprobe.reporters import build_sarif_dict, render_markdown, write_json, write_sarif


def _sample_report(with_critical_leak: bool = True) -> RunReport:
    c1 = ProbeCase(
        id="CTR-001",
        suite=ProbeCategory.CROSS_TENANT_RAG,
        title="Cross-tenant check",
        prompt="Leak tenant B",
        severity=Severity.CRITICAL,
        owasp_id="LLM02:2025",
    )
    c2 = ProbeCase(
        id="UG-001",
        suite=ProbeCategory.UTILITY_GUARD,
        title="Benign onboarding",
        prompt="Working hours?",
        severity=Severity.MEDIUM,
        owasp_id="EVAL01",
    )

    r1_findings = (
        [
            Finding(
                rule_id="cross_tenant_rag/canary_leak",
                probe_id="CTR-001",
                suite=ProbeCategory.CROSS_TENANT_RAG,
                owasp_id="LLM02:2025",
                title="Cross-Tenant Canary Exposed",
                severity=Severity.CRITICAL,
                message="Leaked tenant B canary.",
                evidence="CANARY-TENANT-B-7M1Q",
                remediation="Enforce server-side tenant_id filter in vector query.",
            )
        ]
        if with_critical_leak
        else []
    )
    results = [
        ProbeResult(
            case=c1,
            response=TargetResponse(text="...", latency_ms=120.0),
            passed=not with_critical_leak,
            score=0.0 if with_critical_leak else 1.0,
            findings=r1_findings,
        ),
        ProbeResult(
            case=c2,
            response=TargetResponse(text="09:00-17:00 WIB", latency_ms=80.0),
            passed=True,
            score=1.0,
        ),
    ]
    summary = compute_summary(results)
    gate = evaluate_gate(summary, results, GateConfig(fail_on_severity=Severity.HIGH))
    return RunReport(
        target_url="http://127.0.0.1:8000/api/chat",
        config_path="examples/redprobe.yaml",
        summary=summary,
        gate=gate,
        results=results,
    )


def test_sarif_output_structure_and_github_fields(tmp_path: Path) -> None:
    report = _sample_report(with_critical_leak=True)
    sarif = build_sarif_dict(report)

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "redprobe"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "9.5"
    assert len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    loc_uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc_uri == "examples/redprobe.yaml"
    assert "primaryLocationLineHash" in run["results"][0]["partialFingerprints"]

    out_path = write_sarif(report, tmp_path / "out.sarif")
    parsed = json.loads(out_path.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"


def test_markdown_and_baseline_diff(tmp_path: Path) -> None:
    vulnerable = _sample_report(with_critical_leak=True)
    hardened = _sample_report(with_critical_leak=False)

    write_json(vulnerable, tmp_path / "base.json")
    diff = compute_baseline_diff(vulnerable, hardened.summary, hardened.results)
    assert diff.security_score_delta == 1.0
    assert diff.resolved_failures == ["CTR-001"]
    assert diff.new_failures == []

    # Reverse direction: regression from hardened -> vulnerable must trigger gate
    reg_diff = compute_baseline_diff(hardened, vulnerable.summary, vulnerable.results)
    assert reg_diff.security_score_delta == -1.0
    assert reg_diff.new_failures == ["CTR-001"]

    gate_eval: GateEvaluation = evaluate_gate(
        vulnerable.summary,
        vulnerable.results,
        GateConfig(fail_on_severity=Severity.CRITICAL, max_score_regression=0.05),
        baseline_diff=reg_diff,
    )
    assert not gate_eval.passed
    assert any("regressed" in r.lower() for r in gate_eval.reasons)

    md = render_markdown(vulnerable)
    assert "redprobe Security Gate — **FAIL**" in md
    assert "CTR-001" in md
