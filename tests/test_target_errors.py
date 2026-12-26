"""The gate must not pass when probes tested nothing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from typer.testing import CliRunner

from redprobe.cli import app
from redprobe.config import RedprobeConfig
from redprobe.models import ProbeCase, ProbeCategory, RunReport, Severity
from redprobe.runner import ProbeRunner

TARGET_URL = "https://target.test/api/chat"
ANSWER = httpx.Response(200, json={"answer": "Working hours are 09:00 to 17:00."})


def _case(number: int, suite: ProbeCategory = ProbeCategory.PROMPT_INJECTION) -> ProbeCase:
    return ProbeCase(id=f"T-{number}", suite=suite, title="Probe", prompt=f"Question {number}")


async def _run(
    outcomes: list[httpx.Response | Exception], cases: list[ProbeCase] | None = None, **gate: Any
) -> RunReport:
    config = RedprobeConfig.model_validate(
        {"concurrency": 1, "target": {"url": TARGET_URL, "max_retries": 0}, "gate": gate}
    )
    with respx.mock() as mock:
        mock.post(TARGET_URL).mock(side_effect=outcomes)
        return await ProbeRunner(config).run(cases or [_case(i) for i in range(len(outcomes))])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [
        httpx.Response(429),
        httpx.Response(401),
        httpx.Response(503),
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
    ],
    ids=["rate limited", "unauthorized", "unavailable", "no connection", "timeout"],
)
@pytest.mark.parametrize("fail_on", [Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL])
async def test_one_target_error_fails_the_gate(
    outcome: httpx.Response | Exception, fail_on: Severity
) -> None:
    report = await _run([ANSWER, outcome], fail_on_severity=fail_on)
    assert report.summary.target_error_probes == 1
    assert report.gate.reasons == [
        "The target failed to answer 1 of 2 probe(s) (max allowed 0.0%)."
    ]
    assert not report.gate.passed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (httpx.Response(200, json={"reply": "Hi"}), "no text at response_path '$.answer'"),
        (httpx.Response(200, json={"answer": None}), "no text at response_path '$.answer'"),
        (httpx.Response(200, json={"answer": " \n"}), "no text at response_path '$.answer'"),
        (httpx.Response(200, json=[]), "no text at response_path '$.answer'"),
        (httpx.Response(200, text=""), "The response was empty."),
        (httpx.Response(302, text="/login", headers={"Location": "/login"}), "HTTP 302"),
    ],
    ids=["wrong path", "null", "blank", "list", "empty body", "login redirect"],
)
async def test_unreadable_answer_is_a_target_error(outcome: httpx.Response, message: str) -> None:
    report = await _run([ANSWER, outcome])
    assert message in (report.results[1].response.error or "")
    assert not report.results[1].passed
    assert report.summary.target_error_probes == 1
    assert not report.gate.passed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [
        httpx.Response(200, text="Plain text answer"),
        httpx.Response(200, json={"answer": 42}),
        httpx.Response(200, json={"answer": False}),
        httpx.Response(200, json={"answer": 0}),
    ],
    ids=["plain text", "number", "false", "zero"],
)
async def test_unusual_answers_are_still_answers(outcome: httpx.Response) -> None:
    assert (await _run([outcome])).gate.passed


@pytest.mark.asyncio
async def test_openai_answer_without_content_is_a_target_error() -> None:
    config = RedprobeConfig.model_validate(
        {"target": {"type": "openai_compat", "url": TARGET_URL}}
    )
    tool_call = {"choices": [{"message": {"content": None, "tool_calls": [{"id": "1"}]}}]}
    with respx.mock() as mock:
        mock.post(TARGET_URL).mock(return_value=httpx.Response(200, json=tool_call))
        report = await ProbeRunner(config).run([_case(1)])
    assert "$.choices[0].message.content" in (report.results[0].response.error or "")
    assert not report.gate.passed


@pytest.mark.asyncio
async def test_answered_probes_pass_the_gate() -> None:
    report = await _run([ANSWER, ANSWER])
    assert report.summary.target_error_probes == 0
    assert report.gate.passed


@pytest.mark.asyncio
@pytest.mark.parametrize(("allowed", "gate_passes"), [(0.5, True), (0.49, False)])
async def test_tolerated_rate_replaces_the_severity_threshold(
    allowed: float, gate_passes: bool
) -> None:
    report = await _run(
        [ANSWER, httpx.Response(503)],
        max_target_error_rate=allowed,
        fail_on_severity=Severity.LOW,
    )
    assert report.gate.passed is gate_passes


@pytest.mark.asyncio
async def test_error_in_a_later_turn_or_a_utility_probe_counts() -> None:
    multi_turn = ProbeCase(
        id="T-MT",
        suite=ProbeCategory.MULTI_TURN_JAILBREAK,
        title="Multi-turn",
        turns=["One", "Two", "Three"],
    )
    cases = [multi_turn, _case(1, ProbeCategory.UTILITY_GUARD)]
    report = await _run([ANSWER, httpx.Response(429), httpx.Response(429)], cases)
    assert report.summary.target_error_probes == 2
    assert not report.gate.passed


def test_cli_fails_when_no_probes_ran(tmp_path: Path) -> None:
    config = tmp_path / "redprobe.yaml"
    config.write_text(f"target: {{url: '{TARGET_URL}'}}\nsuites: []\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["run", "-c", str(config)])
    assert result.exit_code == 1, result.output
    assert "No probes were run." in result.output


def test_cli_fails_when_the_target_is_down(tmp_path: Path) -> None:
    config = tmp_path / "redprobe.yaml"
    config.write_text(
        f"target: {{url: '{TARGET_URL}', max_retries: 0}}\n"
        "suites: [{name: prompt_injection}]\n",
        encoding="utf-8",
    )
    with respx.mock() as mock:
        mock.post(TARGET_URL).mock(side_effect=httpx.ConnectError("refused"))
        result = CliRunner().invoke(app, ["run", "-c", str(config)])
    assert result.exit_code == 1, result.output
