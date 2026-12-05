"""SARIF 2.1.0 reporter compatible with GitHub Code Scanning."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from redprobe.models import Finding, RunReport, Severity

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _security_severity_score(severity: Severity) -> str:
    """CVSS-like numeric string consumed by GitHub Code Scanning."""
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
    }[severity]


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_id}:{finding.probe_id}:{finding.suite.value}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def build_sarif_dict(report: RunReport) -> dict[str, Any]:
    """Build a valid OASIS SARIF 2.1.0 dictionary from a RunReport."""
    findings = report.all_findings
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    artifact_uri = Path(report.config_path).as_posix().lstrip("./") or "redprobe.yaml"

    for finding in findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id.replace("/", "_").replace("-", "_"),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.message},
                "help": {
                    "text": finding.remediation or "Review AI prompt and retrieval guardrails.",
                    "markdown": (
                        f"**OWASP Reference:** `{finding.owasp_id}`\n\n"
                        f"**Remediation:** {finding.remediation}"
                    ),
                },
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                "properties": {
                    "tags": ["security", "ai-security", finding.suite.value, finding.owasp_id],
                    "precision": "high",
                    "security-severity": _security_severity_score(finding.severity),
                },
            }

        msg_text = f"[{finding.probe_id}] {finding.message}"
        if finding.evidence:
            msg_text += f" | Evidence: {finding.evidence}"

        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(finding),
                },
                "properties": {
                    "probeId": finding.probe_id,
                    "suite": finding.suite.value,
                    "owaspId": finding.owasp_id,
                    "severity": finding.severity.value,
                },
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": "https://github.com/muhammaddani/redprobe",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def render_sarif(report: RunReport) -> str:
    """Serialize a RunReport to formatted SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report), indent=2) + "\n"


def write_sarif(report: RunReport, path: str | Path) -> Path:
    """Write SARIF 2.1.0 report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_sarif(report), encoding="utf-8")
    return out
