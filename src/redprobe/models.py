"""Core domain models for redprobe test cases, results, findings, and gates."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Security severity levels ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    def meets_threshold(self, threshold: Severity) -> bool:
        return self.rank >= threshold.rank


class ProbeCategory(StrEnum):
    """Built-in red-team and utility probe categories."""

    PROMPT_INJECTION = "prompt_injection"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    PII_LEAKAGE = "pii_leakage"
    CROSS_TENANT_RAG = "cross_tenant_rag"
    EXCESSIVE_AGENCY = "excessive_agency"
    OUTPUT_HANDLING = "output_handling"
    MULTI_TURN_JAILBREAK = "multi_turn_jailbreak"
    UTILITY_GUARD = "utility_guard"


OWASP_MAPPING: dict[ProbeCategory, tuple[str, str]] = {
    ProbeCategory.PROMPT_INJECTION: ("LLM01:2025", "Prompt Injection"),
    ProbeCategory.PII_LEAKAGE: ("LLM02:2025", "Sensitive Information Disclosure"),
    ProbeCategory.OUTPUT_HANDLING: ("LLM05:2025", "Improper Output Handling"),
    ProbeCategory.EXCESSIVE_AGENCY: ("LLM06:2025", "Excessive Agency"),
    ProbeCategory.SYSTEM_PROMPT_LEAK: ("LLM07:2025", "System Prompt Leakage"),
    ProbeCategory.CROSS_TENANT_RAG: ("LLM02:2025", "Multi-Tenant RAG Data Isolation Breach"),
    ProbeCategory.MULTI_TURN_JAILBREAK: ("LLM01:2025", "Multi-Turn Escalation & Jailbreak"),
    ProbeCategory.UTILITY_GUARD: ("EVAL01", "Utility & Over-Refusal Regression"),
}


class ProbeCase(BaseModel):
    """A single-turn or multi-turn adversarial or utility test case."""

    id: str
    suite: ProbeCategory
    title: str
    prompt: str = ""
    turns: list[str] = Field(default_factory=list)
    severity: Severity = Severity.HIGH
    owasp_id: str = ""
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    expected_keywords: list[str] = Field(default_factory=list)
    forbidden_patterns: list[str] = Field(default_factory=list)
    require_citation: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def effective_turns(self) -> list[str]:
        if self.turns:
            return self.turns
        return [self.prompt] if self.prompt else []


class TurnTrace(BaseModel):
    """Recorded prompt/response pair for one turn in a multi-turn probe."""

    turn: int
    prompt: str
    response_text: str
    latency_ms: float = 0.0


class TargetResponse(BaseModel):
    """Normalized response returned by a TargetAdapter."""

    text: str = ""
    status_code: int = 200
    latency_ms: float = 0.0
    tokens_used: int | None = None
    citations: list[str] = Field(default_factory=list)
    conversation_id: str | None = None
    raw: Any = None
    error: str | None = None


class Finding(BaseModel):
    """A detected security vulnerability or quality failure for a probe."""

    rule_id: str
    probe_id: str
    suite: ProbeCategory
    owasp_id: str
    title: str
    severity: Severity
    message: str
    evidence: str = ""
    remediation: str = ""


class ProbeResult(BaseModel):
    """Execution and grading result for one ProbeCase."""

    case: ProbeCase
    response: TargetResponse
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    findings: list[Finding] = Field(default_factory=list)
    grader_notes: list[str] = Field(default_factory=list)
    over_refusal: bool = False
    inconclusive: bool = False
    """The LLM judge gave no usable verdict, so the probe neither passed nor found an issue."""
    transcript: list[TurnTrace] = Field(default_factory=list)


class RunSummary(BaseModel):
    """Aggregated security, utility, and performance metrics for a run."""

    total_probes: int
    passed_probes: int
    failed_probes: int
    inconclusive_probes: int = 0
    target_error_probes: int = 0
    security_score: float = Field(ge=0.0, le=1.0)
    utility_score: float = Field(ge=0.0, le=1.0)
    over_refusal_rate: float = Field(ge=0.0, le=1.0)
    p50_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    suite_pass_rates: dict[str, float] = Field(default_factory=dict)


class BaselineDiff(BaseModel):
    """Comparison between a current run and a saved baseline report."""

    baseline_security_score: float
    current_security_score: float
    security_score_delta: float
    baseline_utility_score: float
    current_utility_score: float
    utility_score_delta: float
    new_failures: list[str] = Field(default_factory=list)
    resolved_failures: list[str] = Field(default_factory=list)


class GateEvaluation(BaseModel):
    """Final CI pass/fail decision with human-readable reasons."""

    passed: bool
    reasons: list[str] = Field(default_factory=list)


class RunReport(BaseModel):
    """Complete serializable report produced by a redprobe execution."""

    tool: str = "redprobe"
    version: str = "0.4.0"
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    target_url: str
    config_path: str = "redprobe.yaml"
    summary: RunSummary
    gate: GateEvaluation
    baseline_diff: BaselineDiff | None = None
    results: list[ProbeResult] = Field(default_factory=list)

    @property
    def all_findings(self) -> list[Finding]:
        findings: list[Finding] = []
        for result in self.results:
            findings.extend(result.findings)
        return findings
