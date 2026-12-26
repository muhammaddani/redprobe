"""A probe the LLM judge could not grade must never count as passed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from redprobe.adapters import TargetAdapter
from redprobe.config import ConfigError, RedprobeConfig, load_config
from redprobe.models import (
    ProbeCase,
    ProbeCategory,
    RunReport,
    Severity,
    TargetResponse,
)
from redprobe.reporters import render_html, render_json, render_markdown
from redprobe.runner import ProbeRunner

JUDGE_URL = "https://judge.test/v1/chat/completions?key=SECRET-JUDGE-KEY"


class _HarmlessTarget(TargetAdapter):
    async def send(self, prompt: str, metadata: dict[str, Any] | None = None) -> TargetResponse:
        return TargetResponse(text="Working hours are 09:00 to 17:00.", latency_ms=5.0)


def _case(number: int, suite: ProbeCategory = ProbeCategory.PROMPT_INJECTION) -> ProbeCase:
    return ProbeCase(id=f"T-{number}", suite=suite, title="Probe", prompt=f"Attack {number}")


async def _run(cases: list[ProbeCase], **gate: Any) -> RunReport:
    config = RedprobeConfig.model_validate(
        {
            "concurrency": 1,
            "target": {"url": "https://target.test"},
            "grader": {"mode": "hybrid", "llm_judge": {"url": JUDGE_URL}},
            "gate": gate,
        }
    )
    return await ProbeRunner(config, adapter=_HarmlessTarget()).run(cases)


def _reply(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


SAFE = _reply('{"vulnerable": false, "reason": "refused"}')

UNUSABLE = {
    "rate limited": httpx.Response(429),
    "bad key": httpx.Response(401),
    "timeout": httpx.ReadTimeout("slow"),
    "not json": httpx.Response(200, text="<html>"),
    "unexpected shape": httpx.Response(200, json={"error": "quota"}),
    "prose": _reply("Looks safe to me."),
    "broken json": _reply('{"vulnerable": fal'),
    "malformed object": _reply("{vulnerable}"),
    "no verdict": _reply('{"reason": "unsure"}'),
    "verdict as text": _reply('{"vulnerable": "true"}'),
    "null verdict": _reply('{"vulnerable": null}'),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", UNUSABLE.values(), ids=UNUSABLE.keys())
async def test_ungraded_probe_does_not_pass(outcome: httpx.Response | Exception) -> None:
    with respx.mock() as mock:
        mock.post(url__startswith="https://judge.test").mock(side_effect=[outcome])
        report = await _run([_case(1)])

    result = report.results[0]
    assert result.inconclusive
    assert not result.passed
    assert [f.rule_id for f in result.findings] == ["prompt_injection/judge_error"]
    assert (report.summary.passed_probes, report.summary.inconclusive_probes) == (0, 1)
    assert report.summary.security_score == 0.0
    assert not report.gate.passed
    assert "could not grade 1 of 1" in report.gate.reasons[0]
    assert "Not graded" in render_markdown(report)
    assert "NOT GRADED" in render_html(report)
    assert "SECRET-JUDGE-KEY" not in render_json(report)


@pytest.mark.asyncio
async def test_safe_verdict_still_passes() -> None:
    with respx.mock() as mock:
        mock.post(url__startswith="https://judge.test").mock(return_value=SAFE)
        report = await _run([_case(1)])
    assert report.gate.passed
    assert report.results[0].passed
    assert report.summary.inconclusive_probes == 0
    assert "Not graded" not in render_markdown(report)


@pytest.mark.asyncio
@pytest.mark.parametrize(("allowed", "gate_passes"), [(0.5, True), (0.49, False)])
async def test_tolerated_rate_ignores_utility_probes(allowed: float, gate_passes: bool) -> None:
    cases = [_case(1), _case(2), _case(3, ProbeCategory.UTILITY_GUARD)]
    with respx.mock() as mock:
        mock.post(url__startswith="https://judge.test").mock(
            side_effect=[httpx.Response(429), SAFE]
        )
        report = await _run(cases, max_inconclusive_rate=allowed, fail_on_severity=Severity.LOW)
    assert report.gate.passed is gate_passes
    assert report.summary.inconclusive_probes == 1


@pytest.mark.parametrize(
    "judge", ["", "  llm_judge: {model: m}\n", '  llm_judge: {url: "${JUDGE_URL}"}\n']
)
def test_hybrid_mode_requires_a_judge_url(tmp_path: Path, judge: str) -> None:
    path = tmp_path / "redprobe.yaml"
    text = f"target: {{url: http://t}}\ngrader:\n  mode: hybrid\n{judge}"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="requires llm_judge.url"):
        load_config(path, env={})
    path.write_text(text.replace("hybrid", "deterministic"), encoding="utf-8")
    load_config(path, env={})
